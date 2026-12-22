//! The schedule against a simulated clock and link. Replies are real signed
//! samples judged by the shipped bounds; no test sleeps or reads a clock.
use super::*;
use crate::{
    events::{EventContext, SessionId, SignedTextEvent},
    freshness::{
        ClockBinding, ClockEstimate, ClockPolicy, ClockReply, Freshness, ReceiverBinding,
        ReceiverSession,
    },
    identity::DeviceIdentity,
};

/// The source's boot clock runs this far ahead of the local one.
const SOURCE_AHEAD_MS: u64 = 10_000;
const TTL_MS: u32 = 3000;

struct Simulation {
    source: DeviceIdentity,
    binding: ClockBinding,
    schedule: ProbeSchedule,
    /// Probe on the wire, its arrival time and the signed reply.
    in_flight: Option<(u64, ClockReply)>,
    sent: Vec<u64>,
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
            in_flight: None,
            sent: Vec::new(),
            estimate: None,
        }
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
            if self.in_flight.as_ref().is_some_and(|(at, _)| now >= *at)
                && let Some((_, reply)) = self.in_flight.take()
                && let Some(probe) = self.schedule.take()
            {
                match probe.finish(&reply, &self.source.public_key(), now, policy) {
                    Ok(estimate) => {
                        self.schedule.accepted(now);
                        self.estimate = Some((now, estimate));
                    }
                    Err(_) => self.schedule.rejected(now),
                }
            }
            if self.schedule.due(now) {
                let probe = ClockProbe::start(self.binding, now).unwrap();
                if let Some(rtt) = rtt(self.sent.len()) {
                    let remote = now + rtt / 2 + SOURCE_AHEAD_MS;
                    let reply =
                        ClockReply::sign(probe.request(), &self.source, remote, remote).unwrap();
                    self.in_flight = Some((now + rtt, reply));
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
    link.run(40_000, 41_000, |n| Some(if n == 0 { 150 } else { 20 }));
    assert_eq!(link.sent, [40_000, 40_400]);
    let (calibrated_at, _) = link.estimate.as_ref().unwrap();
    assert_eq!(*calibrated_at, 40_420);
    // Copied while offline; still inside its TTL when it can first be judged.
    assert_eq!(link.assess(39_500, 40_440), Freshness::Fresh);
}

#[test]
fn a_calibrated_session_keeps_the_regular_interval_even_after_a_rejection() {
    let mut link = Simulation::new(0);
    link.run(0, 16_000, |n| Some(if n == 1 { 150 } else { 20 }));
    assert_eq!(link.sent, [0, 5000, 10_000, 15_000]);
}

#[test]
fn losing_the_calibration_brings_the_short_delay_back() {
    let mut link = Simulation::new(0);
    // Only the first sample, accepted at 20 ms, is ever usable.
    link.run(0, 21_000, |n| Some(if n == 0 { 20 } else { 150 }));
    assert_eq!(link.sent, [0, 5000, 10_000, 15_000, 20_000, 20_400, 20_800]);

    // A rejection shortly before the lifetime ends waits no longer than that.
    let mut schedule = ProbeSchedule::new(0);
    schedule.accepted(20);
    let probe = ClockProbe::start(Simulation::new(0).binding, 18_000).unwrap();
    schedule.sent(probe, 18_000);
    assert!(schedule.take().is_some());
    schedule.rejected(18_150);
    assert!(!schedule.due(20_019));
    assert!(schedule.due(20_020));
}

#[test]
fn a_link_that_never_passes_stays_uncalibrated_at_a_bounded_rate() {
    for (rtt, most) in [
        // Just above the bound: one probe per round trip and delay.
        (Some(101), 60_000 / (101 + 250) + 1),
        // Lost or later than the timeout: unchanged, one a second.
        (None, 60_000 / 1001 + 1),
    ] {
        let mut link = Simulation::new(0);
        link.run(0, 60_000, |_| rtt);
        assert!(link.estimate.is_none());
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
    let binding = Simulation::new(0).binding;
    let mut sent = 0;
    for now in 0..60_000 {
        if schedule.due(now) {
            schedule.sent(ClockProbe::start(binding, now).unwrap(), now);
            sent += 1;
        } else if schedule.take().is_some() {
            schedule.rejected(now);
        }
    }
    assert!((230..=240).contains(&sent), "{sent}");
}
