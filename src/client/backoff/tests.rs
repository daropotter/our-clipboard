use super::*;
use crate::client::contact::{Dialer, first};
use std::time::Duration;

/// An attempt which ends at once, on a clock only sleeping advances.
struct Fake {
    now: u64,
    end: u64,
    jitter: u32,
    failure: Failure,
    joined: bool,
    /// Attempts before the peer answers.
    refusals: usize,
    attempts: Vec<u64>,
    states: Vec<(State, Option<u64>)>,
}
impl Fake {
    fn new(failure: Failure, jitter: u32) -> Self {
        Self {
            now: 0,
            end: 3_600_000,
            jitter,
            failure,
            joined: false,
            refusals: usize::MAX,
            attempts: Vec::new(),
            states: Vec::new(),
        }
    }
    fn run(&mut self) -> Option<()> {
        first(self, &mut Backoff::new("test")).unwrap()
    }
}
impl Dialer for Fake {
    type Attempt = ();
    type Link = ();
    fn paused(&self) -> Result<bool, &'static str> {
        Ok(self.now >= self.end)
    }
    fn report(&mut self, state: State, retry: Option<u64>) -> Result<(), &'static str> {
        self.states.push((state, retry));
        Ok(())
    }
    fn dial(&mut self) {
        self.attempts.push(self.now);
    }
    fn joined(&self, _: &()) -> bool {
        self.joined
    }
    fn outcome(&mut self, _: &()) -> Option<Result<(), Failure>> {
        Some(if self.attempts.len() > self.refusals {
            Ok(())
        } else {
            Err(self.failure)
        })
    }
    fn sleep(&mut self, duration: Duration) {
        self.now += duration.as_millis() as u64;
    }
    fn jitter(&mut self) -> Result<u32, &'static str> {
        Ok(self.jitter)
    }
    fn now(&mut self) -> Result<u64, &'static str> {
        Ok(self.now)
    }
}

/// The jitter which takes nothing off, and the one which takes the most.
fn extremes(full: u64) -> [u32; 2] {
    [0, (full / JITTER_DIVISOR) as u32]
}

#[test]
fn a_refused_credential_or_peer_is_never_retried_in_a_tight_loop() {
    for failure in [
        Failure::AccessDenied,
        Failure::PeerRejected,
        Failure::ClockBeyondDate,
        Failure::Protocol,
        Failure::MembershipConflict,
        Failure::MembershipRefused,
    ] {
        // No jitter, then pseudo-random values across the whole range.
        for jitter in [0, 1, 7_500, 56_250, u32::MAX] {
            let mut fake = Fake::new(failure, jitter);
            assert_eq!(fake.run(), None);
            assert!(
                (10..=20).contains(&fake.attempts.len()),
                "{failure:?}/{jitter}: {} attempts in an hour",
                fake.attempts.len()
            );
            for pair in fake.attempts.windows(2) {
                let wait = pair[1] - pair[0];
                assert!(
                    (REFUSED_FIRST_MS * 3 / 4..=REFUSED_CAP_MS + 50).contains(&wait),
                    "waited {wait}"
                );
            }
        }
    }
}

#[test]
fn a_wrong_token_is_a_visible_state_with_the_announced_delay() {
    let mut fake = Fake::new(Failure::AccessDenied, 0);
    fake.run();
    assert_eq!(
        &fake.states[..2],
        [
            (State::RelayAccessDenied, Some(30_000)),
            (State::RelayAccessDenied, Some(60_000)),
        ]
    );
}

#[test]
fn transport_failures_back_off_to_a_short_cap_and_reset_on_success() {
    let mut fake = Fake::new(Failure::Transport, 0);
    fake.run();
    let waits: Vec<u64> = fake.attempts.windows(2).map(|p| p[1] - p[0]).collect();
    assert_eq!(&waits[..3], [250, 500, 1000]);
    assert!(waits.iter().all(|w| *w <= TRANSIENT_CAP_MS));
    assert!(fake.attempts.len() <= 3600 / 15 + 8);
    let mut backoff = Backoff::new("test");
    for failure in [Failure::Transport, Failure::AccessDenied] {
        let first = backoff.failed(0, failure, false, 0);
        for _ in 0..40 {
            backoff.failed(0, failure, false, 0);
        }
        assert!(backoff.failed(0, failure, false, 0) > first);
        backoff.connected(0);
        assert_eq!(backoff.failed(0, failure, false, 0), first);
        backoff.connected(0);
    }
    assert_eq!(backoff.status(0, false), (State::Disconnected, None));
}

#[test]
fn jitter_only_shortens_a_delay_by_at_most_a_quarter() {
    for failures in [0, 1, 5, 16, u32::MAX] {
        for (first_ms, cap) in [
            (TRANSIENT_FIRST_MS, TRANSIENT_CAP_MS),
            (REFUSED_FIRST_MS, REFUSED_CAP_MS),
        ] {
            let full = delay(first_ms, cap, failures, 0);
            assert!(full <= cap);
            let [none, most] = extremes(full);
            assert_eq!(delay(first_ms, cap, failures, none), full);
            assert_eq!(delay(first_ms, cap, failures, most), full - full / 4);
            for jitter in [1, 12_345, u32::MAX] {
                let got = delay(first_ms, cap, failures, jitter);
                assert!((full - full / 4..=full).contains(&got), "{got} of {full}");
            }
        }
    }
}

#[test]
fn waiting_for_an_absent_peer_is_not_a_failure() {
    let mut backoff = Backoff::new("test");
    backoff.failed(0, Failure::Transport, false, 0);
    for _ in 0..100 {
        backoff.attempting(0);
        assert_eq!(backoff.status(0, false), (State::Connecting, None));
        assert_eq!(backoff.status(0, true), (State::WaitingForPeer, None));
        assert_eq!(backoff.failed(0, Failure::Timeout, true, 0), Some(250));
        assert_eq!(backoff.status(0, true), (State::WaitingForPeer, None));
    }
    // A timeout which never reached the room is an unreachable relay.
    assert_eq!(backoff.failed(0, Failure::Timeout, false, 0), Some(250));
    assert_eq!(backoff.status(0, false), (State::Backoff, Some(250)));
}

#[test]
fn the_first_contact_is_retried_until_the_peer_answers() {
    let mut fake = Fake::new(Failure::Transport, 0);
    fake.refusals = 20;
    assert_eq!(fake.run(), Some(()));
    assert_eq!(fake.attempts.len(), 21);
}

#[test]
fn pause_ends_a_long_refusal_delay_at_once() {
    let mut fake = Fake::new(Failure::AccessDenied, 0);
    fake.end = 1_000;
    assert_eq!(fake.run(), None);
    assert_eq!(fake.attempts, [0]);
    assert!(fake.now <= 1_050, "paused after {}", fake.now);
}

#[test]
fn a_local_failure_ends_the_run() {
    let mut fake = Fake::new(Failure::Local, 0);
    assert!(first(&mut fake, &mut Backoff::new("test")).is_err());
}
