//! The schedule against a simulated clock and link. Replies are real signed
//! samples judged by the shipped bounds; no test sleeps or reads a clock.
use super::*;
use crate::{
    events::{EventContext, SessionId, SignedTextEvent},
    freshness::{
        ClockBinding, ClockError, ClockEstimate, ClockPolicy, ClockReply, Freshness,
        ReceiverBinding, ReceiverSession,
    },
    identity::DeviceIdentity,
};
use std::collections::VecDeque;

/// The shortest round trip which is rejected. Its reply still finds its probe.
const TOO_LONG_MS: u64 = wire::CLOCK_MAX_RTT_MS + 1;

/// The source's boot clock runs this far ahead of the local one.
const SOURCE_AHEAD_MS: u64 = 10_000;
const TTL_MS: u32 = 3000;

struct Simulation {
    source: DeviceIdentity,
    binding: ClockBinding,
    schedule: ProbeSchedule,
    /// Signed replies on the wire with their arrival times. They keep their order.
    in_flight: VecDeque<(u64, ClockReply)>,
    sent: Vec<u64>,
    reports: u32,
    estimate: Option<(u64, ClockEstimate)>,
}
impl Simulation {
    fn new(now: u64) -> Self {
        let source = DeviceIdentity::from_test_seed(1);
        let binding = ClockBinding {
            group: [1; 32],
            membership: [2; 32],
            source: source.id(),
            source_session: SessionId([3; 16]),
            receiver: DeviceIdentity::from_test_seed(2).id(),
            receiver_session: SessionId([4; 16]),
        };
        Self {
            source,
            binding,
            schedule: ProbeSchedule::new(now),
            in_flight: VecDeque::new(),
            sent: Vec::new(),
            reports: 0,
            estimate: None,
        }
    }
    /// A probe of this time and a reply to it.
    fn answered(&self, now: u64) -> (ClockProbe, ClockReply) {
        let probe = ClockProbe::start(self.binding, now).unwrap();
        let reply = ClockReply::sign(probe.request(), &self.source, now, now).unwrap();
        (probe, reply)
    }
    /// Millisecond ticks; `rtt` of the n-th probe, or `None` if it is lost.
    fn run(&mut self, from: u64, until: u64, rtt: impl Fn(usize) -> Option<u64>) {
        let policy = ClockPolicy::new(
            wire::CLOCK_MAX_RTT_MS,
            wire::CLOCK_SAMPLE_LIFETIME_MS,
            Some(1000),
            Some(1),
        )
        .unwrap();
        for now in from..until {
            if let Some((_, reply)) = self.in_flight.pop_front_if(|(at, _)| now >= *at)
                && let Some(probe) = self.schedule.take(&reply)
            {
                match probe.finish(&reply, &self.source.public_key(), now, policy) {
                    Ok(estimate) => {
                        self.schedule.accepted(now);
                        self.estimate = Some((now, estimate));
                    }
                    Err(error) => {
                        // In this order, as the session does it.
                        assert_eq!(error, ClockError::RoundTripTooLong);
                        self.schedule.rejected(now);
                        self.reports += u32::from(self.schedule.late(now));
                    }
                }
            }
            if self.schedule.due(now) {
                let probe = ClockProbe::start(self.binding, now).unwrap();
                if let Some(rtt) = rtt(self.sent.len()) {
                    let remote = now + rtt / 2 + SOURCE_AHEAD_MS;
                    let reply =
                        ClockReply::sign(probe.request(), &self.source, remote, remote).unwrap();
                    let previous = self.in_flight.back().map_or(0, |(at, _)| *at);
                    self.in_flight.push_back(((now + rtt).max(previous), reply));
                }
                self.sent.push(now);
                self.schedule.sent(probe, now);
            }
        }
    }
    /// A copy made on the source at local time `created`, judged at `now`.
    fn assess(&self, created: u64, now: u64) -> Freshness {
        let event = SignedTextEvent::sign(
            EventContext {
                group: self.binding.group,
                membership: self.binding.membership,
                session: self.binding.source_session,
                sequence: 1,
                lamport: 1,
                created_unix_ms: 1,
                created_boot_ms: created + SOURCE_AHEAD_MS,
                ttl_ms: TTL_MS,
            },
            "synthetic copy",
            &self.source,
        )
        .unwrap();
        let receiver = ReceiverSession::after_authenticated_handshake(
            ReceiverBinding {
                group: self.binding.group,
                membership: self.binding.membership,
                receiver: self.binding.receiver,
                session: self.binding.receiver_session,
            },
            0,
            TTL_MS,
        )
        .unwrap();
        let verified = event
            .verify_with_trusted_key(&self.source.public_key())
            .unwrap();
        let (_, estimate) = self.estimate.as_ref().expect("no calibration");
        estimate.assess(&verified, &receiver, now).unwrap()
    }
}

#[test]
fn a_rejected_first_sample_is_repeated_while_the_pending_copy_is_still_fresh() {
    let mut link = Simulation::new(40_000);
    // One late reply right after a reconnect, then a normal link.
    link.run(40_000, 42_000, |n| {
        Some(if n == 0 { TOO_LONG_MS } else { 20 })
    });
    assert_eq!(link.sent, [40_000, 41_251]);
    let (calibrated_at, _) = link.estimate.as_ref().unwrap();
    assert_eq!(*calibrated_at, 41_271);
    // Copied while offline; still inside its TTL when it can first be judged.
    assert_eq!(link.assess(39_500, 41_291), Freshness::Fresh);
}

/// Before, the late reply used up the second probe, whose reply used up the third, and so on.
#[test]
fn one_late_reply_does_not_keep_an_acceptable_link_uncalibrated() {
    let mut link = Simulation::new(0);
    link.run(0, 60_000, |n| Some(if n == 0 { 1150 } else { 700 }));
    // Neither a lasting confusion nor an extra probe after the recovery.
    assert_eq!(link.sent[..4], [0, 1001, 6001, 11_001]);
    assert!(link.estimate.is_some());
    assert_eq!(link.reports, 0);
}

#[test]
fn a_reply_to_nothing_which_was_asked_changes_nothing() {
    let peer = Simulation::new(0);
    let mut schedule = ProbeSchedule::new(0);
    let (probe, reply) = peer.answered(0);
    schedule.sent(probe, 0);
    for _ in 0..5 {
        assert!(schedule.take(&peer.answered(0).1).is_none());
    }
    // An abandoned probe is still known, once, and the current one stays outstanding.
    assert!(schedule.due(1001));
    let (current, answer) = peer.answered(1001);
    schedule.sent(current, 1001);
    assert!(schedule.take(&reply).is_some());
    assert!(schedule.take(&reply).is_none());
    assert!(schedule.take(&answer).is_some());
}

#[test]
fn a_slow_link_is_reported_once_and_only_while_nothing_can_be_judged() {
    let mut schedule = ProbeSchedule::new(0);
    assert_eq!(
        [(); 5].map(|()| schedule.late(0)),
        [false, false, true, false, false]
    );
    schedule.accepted(0);
    assert_eq!([(); 4].map(|()| schedule.late(1000)), [false; 4]);
    let expired = wire::CLOCK_SAMPLE_LIFETIME_MS;
    assert_eq!([(); 2].map(|()| schedule.late(expired)), [true, false]);
    schedule.reset(0);
    assert_eq!([(); 3].map(|()| schedule.late(0)), [false, false, true]);
}

#[test]
fn a_calibrated_session_keeps_the_regular_interval_even_after_a_rejection() {
    let mut link = Simulation::new(0);
    link.run(0, 16_000, |n| Some(if n == 1 { TOO_LONG_MS } else { 20 }));
    assert_eq!(link.sent, [0, 5000, 10_000, 15_000]);
}

#[test]
fn losing_the_calibration_brings_the_short_delay_back() {
    let mut link = Simulation::new(0);
    // Only the first sample, accepted at 20 ms, is ever usable.
    link.run(0, 23_000, |n| Some(if n == 0 { 20 } else { TOO_LONG_MS }));
    assert_eq!(link.sent, [0, 5000, 10_000, 15_000, 20_000, 21_251, 22_502]);

    // A rejection shortly before the lifetime ends waits no longer than that.
    let mut schedule = ProbeSchedule::new(0);
    schedule.accepted(20);
    let (probe, reply) = Simulation::new(0).answered(18_000);
    schedule.sent(probe, 18_000);
    assert!(schedule.take(&reply).is_some());
    schedule.rejected(18_150);
    assert!(!schedule.due(20_019));
    assert!(schedule.due(20_020));
}

#[test]
fn a_link_that_never_passes_stays_uncalibrated_at_a_bounded_rate() {
    for (rtt, most) in [
        // Just above the bound: one probe per round trip and delay.
        (Some(TOO_LONG_MS), 60_000 / (TOO_LONG_MS + 250) + 1),
        // Later than the timeout or lost: one a second.
        (Some(TOO_LONG_MS + 1), 60_000 / 1001 + 1),
        (Some(5000), 60_000 / 1001 + 1),
        (None, 60_000 / 1001 + 1),
    ] {
        let mut link = Simulation::new(0);
        link.run(0, 60_000, |_| rtt);
        assert!(link.estimate.is_none());
        // Also if several probes are under way at once; silence is no evidence of slowness.
        assert_eq!(link.reports, u32::from(rtt.is_some()));
        assert!(link.sent.len() as u64 <= most, "{}", link.sent.len());
        assert!(
            link.sent.len() as u64 >= most - 2,
            "stopped asking: {}",
            link.sent.len()
        );
    }
}

#[test]
fn replies_rejected_at_once_are_still_answered_at_most_four_times_a_second() {
    let mut schedule = ProbeSchedule::new(0);
    let peer = Simulation::new(0);
    let mut reply = None;
    let mut sent = 0;
    for now in 0..60_000 {
        if schedule.due(now) {
            let (probe, answer) = peer.answered(now);
            schedule.sent(probe, now);
            reply = Some(answer);
            sent += 1;
        } else if reply.take().is_some_and(|r| schedule.take(&r).is_some()) {
            schedule.rejected(now);
        }
    }
    assert!((230..=240).contains(&sent), "{sent}");
}
