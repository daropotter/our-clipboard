use super::*;
use crate::events::{EventContext, SignedTextEvent};
pub(super) struct Fixture {
    pub(super) source: DeviceIdentity,
    pub(super) binding: ClockBinding,
}
impl Fixture {
    pub(super) fn new() -> Self {
        let source = DeviceIdentity::generate().unwrap();
        let receiver = DeviceIdentity::generate().unwrap();
        let binding = ClockBinding {
            group: [1; 32],
            membership: [2; 32],
            source: source.id(),
            source_session: SessionId([3; 16]),
            receiver: receiver.id(),
            receiver_session: SessionId([4; 16]),
        };
        Self { source, binding }
    }
    fn policy() -> ClockPolicy {
        ClockPolicy::new(100, 120_000, Some(0), Some(0)).unwrap()
    }
    pub(super) fn estimate(&self) -> ClockEstimate {
        self.sample(40_000, 40_000, 50_000, 50_000)
    }
    /// The reply took 800 ms of the round trip.
    pub(super) fn slow_estimate(&self) -> ClockEstimate {
        let probe = ClockProbe::start(self.binding, 40_000).unwrap();
        let reply = ClockReply::sign(probe.request(), &self.source, 50_000, 50_000).unwrap();
        let policy = ClockPolicy::new(1000, 120_000, Some(0), Some(0)).unwrap();
        probe
            .finish(&reply, &self.source.public_key(), 40_800, policy)
            .unwrap()
    }
    fn sample(
        &self,
        sent: u64,
        received: u64,
        remote_received: u64,
        remote_sent: u64,
    ) -> ClockEstimate {
        let probe = ClockProbe::start(self.binding, sent).unwrap();
        let reply =
            ClockReply::sign(probe.request(), &self.source, remote_received, remote_sent).unwrap();
        probe
            .finish(&reply, &self.source.public_key(), received, Self::policy())
            .unwrap()
    }
    pub(super) fn receiver(&self, ready: u64) -> ReceiverSession {
        ReceiverSession::after_authenticated_handshake(
            ReceiverBinding {
                group: self.binding.group,
                membership: self.binding.membership,
                receiver: self.binding.receiver,
                session: self.binding.receiver_session,
            },
            ready,
            30_000,
        )
        .unwrap()
    }
    pub(super) fn event(
        &self,
        sequence: u64,
        lamport: u64,
        boot: u64,
        utc: u64,
    ) -> SignedTextEvent {
        SignedTextEvent::sign(
            EventContext {
                group: self.binding.group,
                membership: self.binding.membership,
                session: self.binding.source_session,
                sequence,
                lamport,
                created_boot_ms: boot,
                created_unix_ms: utc,
                ttl_ms: 30_000,
            },
            "synthetic test",
            &self.source,
        )
        .unwrap()
    }
    fn admission(&self) -> Admission {
        let mut a = Admission::new(self.receiver(0), 2, LamportClock::default());
        a.activate_authenticated_source(SessionBinding {
            group: self.binding.group,
            membership: self.binding.membership,
            source: self.binding.source,
            session: self.binding.source_session,
        })
        .unwrap();
        a
    }
}
#[test]
fn ttl_boundary_sleep_and_utc_are_independent() {
    let f = Fixture::new();
    let estimate = f.estimate();
    let receiver = f.receiver(0);
    for utc in [0, u64::MAX - 30_000] {
        let event = f.event(1, 1, 60_000, utc);
        let v = event
            .verify_with_trusted_key(&f.source.public_key())
            .unwrap();
        assert_eq!(estimate.assess(&v, &receiver, 79_999), Ok(Freshness::Fresh));
        assert_eq!(
            estimate.assess(&v, &receiver, 80_000),
            Ok(Freshness::Expired)
        );
        assert_eq!(
            estimate.assess(&v, &receiver, 90_000),
            Ok(Freshness::Expired)
        );
    }
}
#[test]
fn uncertain_age_is_never_fresh() {
    let f = Fixture::new();
    let e = f.sample(40_000, 40_020, 50_005, 50_015);
    let event = f.event(1, 1, 60_000, 1);
    let v = event
        .verify_with_trusted_key(&f.source.public_key())
        .unwrap();
    assert_eq!(
        e.assess(&v, &f.receiver(0), 80_000),
        Ok(Freshness::Uncertain)
    );
}
#[test]
fn session_quiet_period_context_and_stale_estimate() {
    let f = Fixture::new();
    let e = f.estimate();
    let event = f.event(1, 1, 60_000, 1);
    let v = event
        .verify_with_trusted_key(&f.source.public_key())
        .unwrap();
    assert_eq!(
        e.assess(&v, &f.receiver(40_000), 50_001),
        Ok(Freshness::Muted)
    );
    assert_eq!(
        e.assess(&v, &f.receiver(40_000), 70_001),
        Ok(Freshness::BeforeSession)
    );
    assert_eq!(
        e.assess(&v, &f.receiver(0), 39_999),
        Err(ClockError::ClockRegressed)
    );
    assert_eq!(
        e.assess(&v, &f.receiver(0), 160_001),
        Err(ClockError::StaleCalibration)
    );
    let mut receiver = f.receiver(0);
    receiver.binding.session = SessionId([9; 16]);
    assert_eq!(
        e.assess(&v, &receiver, 50_001),
        Err(ClockError::WrongContext)
    );
    let future = f.event(2, 2, 80_000, 1);
    assert_eq!(
        e.assess(
            &future
                .verify_with_trusted_key(&f.source.public_key())
                .unwrap(),
            &f.receiver(0),
            50_001
        ),
        Ok(Freshness::Future)
    );
}
#[test]
fn signed_clock_wire_roundtrip_and_every_byte_tamper() {
    let f = Fixture::new();
    let probe = ClockProbe::start(f.binding, 40_000).unwrap();
    let request = ClockRequest::from_wire(&probe.request().to_wire()).unwrap();
    assert!(request == *probe.request());
    let reply = ClockReply::sign(&request, &f.source, 50_000, 50_000).unwrap();
    let bytes = reply.to_wire();
    let decoded = ClockReply::from_wire(&bytes).unwrap();
    assert!(
        probe
            .finish(&decoded, &f.source.public_key(), 40_000, Fixture::policy())
            .is_ok()
    );
    for index in 0..bytes.len() {
        let probe = ClockProbe::start(f.binding, 40_000).unwrap();
        let reply = ClockReply::sign(probe.request(), &f.source, 50_000, 50_000).unwrap();
        let mut changed = reply.to_wire();
        changed[index] ^= 1;
        if let Ok(reply) = ClockReply::from_wire(&changed) {
            assert!(
                probe
                    .finish(&reply, &f.source.public_key(), 40_000, Fixture::policy())
                    .is_err()
            );
        }
    }
    assert!(ClockReply::from_wire(&bytes[..bytes.len() - 1]).is_err());
    let mut trailing = bytes;
    trailing.push(0);
    assert!(ClockReply::from_wire(&trailing).is_err());
}
#[test]
fn old_reply_wrong_key_regression_and_excess_rtt_fail() {
    let f = Fixture::new();
    let probe = ClockProbe::start(f.binding, 40_000).unwrap();
    let reply = ClockReply::sign(probe.request(), &f.source, 50_000, 50_000).unwrap();
    assert!(
        ClockProbe::start(f.binding, 40_000)
            .unwrap()
            .finish(&reply, &f.source.public_key(), 40_000, Fixture::policy())
            .is_err()
    );
    for (now, key) in [
        (39_999, f.source.public_key()),
        (40_101, f.source.public_key()),
        (40_000, DeviceIdentity::generate().unwrap().public_key()),
    ] {
        let probe = ClockProbe::start(f.binding, 40_000).unwrap();
        let reply = ClockReply::sign(probe.request(), &f.source, 50_000, 50_000).unwrap();
        assert!(probe.finish(&reply, &key, now, Fixture::policy()).is_err());
    }
    assert!(ClockPolicy::new(100, 100, None, Some(1)).is_err());
    assert!(ClockPolicy::new(100, 100, Some(1_000_000), Some(1)).is_err());
}
#[test]
fn expired_event_cannot_poison_replay_or_clock_and_duplicate_does_not_advance() {
    let f = Fixture::new();
    let e = f.estimate();
    let mut a = f.admission();
    let old = f.event(100, 1000, 40_000, 1);
    assert_eq!(
        a.admit(
            &old.verify_with_trusted_key(&f.source.public_key()).unwrap(),
            &e,
            70_001
        ),
        Ok(AdmissionDecision::Skipped(Freshness::Expired))
    );
    assert_eq!(a.clock(), 0);
    let event = f.event(1, 1, 80_000, 1);
    let v = event
        .verify_with_trusted_key(&f.source.public_key())
        .unwrap();
    assert_eq!(
        a.admit(&v, &e, 70_001),
        Ok(AdmissionDecision::WinnerSelected)
    );
    assert_eq!(a.clock(), 2);
    assert_eq!(a.admit(&v, &e, 70_001), Ok(AdmissionDecision::Duplicate));
    assert_eq!(a.clock(), 2);
}
#[test]
fn concurrent_sources_converge_independent_of_arrival_order() {
    let f = Fixture::new();
    let mut g = Fixture::new();
    g.binding.receiver = f.binding.receiver;
    g.binding.receiver_session = f.binding.receiver_session;
    let a_event = f.event(1, 5, 60_000, 1);
    let b_event = g.event(1, 5, 60_000, 1);
    let av = a_event
        .verify_with_trusted_key(&f.source.public_key())
        .unwrap();
    let bv = b_event
        .verify_with_trusted_key(&g.source.public_key())
        .unwrap();
    let ae = f.estimate();
    let be = g.estimate();
    for reverse in [false, true] {
        let mut a = f.admission();
        a.activate_authenticated_source(SessionBinding {
            group: g.binding.group,
            membership: g.binding.membership,
            source: g.binding.source,
            session: g.binding.source_session,
        })
        .unwrap();
        let pair = if reverse {
            [(&bv, &be), (&av, &ae)]
        } else {
            [(&av, &ae), (&bv, &be)]
        };
        for (event, estimate) in pair {
            a.admit(event, estimate, 50_001).unwrap();
        }
        assert_eq!(a.winner_source(), Some(f.source.id().max(g.source.id())));
    }
}
#[test]
fn overflow_does_not_mutate_admission() {
    let f = Fixture::new();
    let mut a = f.admission();
    let e = f.estimate();
    let huge = f.event(1, u64::MAX, 60_000, 1);
    assert_eq!(
        a.admit(
            &huge
                .verify_with_trusted_key(&f.source.public_key())
                .unwrap(),
            &e,
            50_001
        ),
        Err(AdmissionError::LogicalClockExhausted)
    );
    assert_eq!(a.clock(), 0);
    assert_eq!(a.winner_source(), None);
    let normal = f.event(1, 1, 60_000, 1);
    assert_eq!(
        a.admit(
            &normal
                .verify_with_trusted_key(&f.source.public_key())
                .unwrap(),
            &e,
            50_001
        ),
        Ok(AdmissionDecision::WinnerSelected)
    );
}

#[test]
fn explicit_drift_bound_grows_uncertainty() {
    let f = Fixture::new();
    let probe = ClockProbe::start(f.binding, 40_000).unwrap();
    let reply = ClockReply::sign(probe.request(), &f.source, 50_000, 50_000).unwrap();
    let estimate = probe
        .finish(
            &reply,
            &f.source.public_key(),
            40_000,
            ClockPolicy::new(100, 120_000, Some(1000), Some(1)).unwrap(),
        )
        .unwrap();
    let event = f.event(1, 1, 60_000, 1);
    let verified = event
        .verify_with_trusted_key(&f.source.public_key())
        .unwrap();
    assert_eq!(
        estimate.assess(&verified, &f.receiver(0), 50_100),
        Ok(Freshness::Fresh)
    );
    assert_eq!(
        estimate.assess(&verified, &f.receiver(0), 79_999),
        Ok(Freshness::Uncertain)
    );
}

#[test]
fn source_restart_cannot_reset_its_lamport_watermark() {
    let mut f = Fixture::new();
    let mut a = f.admission();
    let event = f.event(1, 50, 60_000, 1);
    a.admit(
        &event
            .verify_with_trusted_key(&f.source.public_key())
            .unwrap(),
        &f.estimate(),
        50_001,
    )
    .unwrap();
    f.binding.source_session = SessionId([9; 16]);
    a.activate_authenticated_source(SessionBinding {
        group: f.binding.group,
        membership: f.binding.membership,
        source: f.binding.source,
        session: f.binding.source_session,
    })
    .unwrap();
    let old = f.event(1, 1, 60_000, 1);
    assert_eq!(
        a.admit(
            &old.verify_with_trusted_key(&f.source.public_key()).unwrap(),
            &f.estimate(),
            50_001
        ),
        Err(AdmissionError::Replay(EventError::ClockNotAdvanced))
    );
    let new = f.event(1, 51, 60_000, 1);
    assert_eq!(
        a.admit(
            &new.verify_with_trusted_key(&f.source.public_key()).unwrap(),
            &f.estimate(),
            50_001
        ),
        Ok(AdmissionDecision::WinnerSelected)
    );
}

#[test]
fn duplicate_remains_duplicate_when_local_lamport_is_exhausted() {
    let f = Fixture::new();
    let mut a = f.admission();
    let estimate = f.estimate();
    let event = f.event(1, u64::MAX - 1, 60_000, 1);
    let verified = event
        .verify_with_trusted_key(&f.source.public_key())
        .unwrap();
    assert_eq!(
        a.admit(&verified, &estimate, 50_001),
        Ok(AdmissionDecision::WinnerSelected)
    );
    assert_eq!(a.clock(), u64::MAX);
    assert_eq!(
        a.admit(&verified, &estimate, 50_001),
        Ok(AdmissionDecision::Duplicate)
    );
}

#[test]
fn watermark_only_moves_the_clock_forward_and_orders_the_next_tick_after_it() {
    let mut clock = LamportClock::from_watermark(5);
    clock.observe_watermark(3).unwrap();
    assert_eq!(clock.current(), 5);
    clock.observe_watermark(5).unwrap();
    assert_eq!(clock.current(), 5);
    clock.observe_watermark(9).unwrap();
    clock.observe_watermark(0).unwrap();
    assert_eq!(clock.tick(), Ok(10));
}

#[test]
fn exhausted_watermark_is_rejected_without_moving_the_clock() {
    let mut clock = LamportClock::from_watermark(5);
    assert_eq!(
        clock.observe_watermark(u64::MAX),
        Err(AdmissionError::LogicalClockExhausted)
    );
    assert_eq!(clock.current(), 5);
    clock.observe_watermark(u64::MAX - 1).unwrap();
    assert_eq!(clock.tick(), Ok(u64::MAX));
    assert_eq!(clock.tick(), Err(AdmissionError::LogicalClockExhausted));
}

/// The bounds in docs/PILOT.md: 1 s (100 ms before), 20 s, 1000 ppm and 1 ms.
fn documented(max_rtt_ms: u64) -> ClockPolicy {
    ClockPolicy::new(max_rtt_ms, 20_000, Some(1000), Some(1)).unwrap()
}
fn documented_sample(f: &Fixture, sent: u64, received: u64, remote: u64) -> ClockEstimate {
    let probe = ClockProbe::start(f.binding, sent).unwrap();
    let reply = ClockReply::sign(probe.request(), &f.source, remote, remote).unwrap();
    probe
        .finish(&reply, &f.source.public_key(), received, documented(1000))
        .unwrap()
}

#[test]
fn a_round_trip_exactly_at_the_bound_is_accepted_and_one_above_is_not() {
    let f = Fixture::new();
    for (received, accepted) in [(40_100, true), (40_101, false)] {
        let probe = ClockProbe::start(f.binding, 40_000).unwrap();
        let reply = ClockReply::sign(probe.request(), &f.source, 50_000, 50_000).unwrap();
        let result = probe.finish(&reply, &f.source.public_key(), received, Fixture::policy());
        assert_eq!(result.is_ok(), accepted, "{received}");
    }
}

/// Two clocks with a known relation, in microseconds of the receiver's clock.
struct Truth {
    /// The source runs faster by this much, at most the declared bound of 1000 ppm.
    ppm: i64,
}
impl Truth {
    /// What the receiver reads at `at`; both clocks round down to a millisecond.
    fn local(at: i64) -> u64 {
        u64::try_from(at / 1000).unwrap()
    }
    fn source(&self, at: i64) -> u64 {
        Self::local(7_000_000_000 + at + at * self.ppm / 1_000_000)
    }
    /// A probe sent at `at` whose request and reply take these times.
    fn sample(
        &self,
        f: &Fixture,
        at: i64,
        (request, reply): (i64, i64),
        max_rtt_ms: u64,
    ) -> Result<ClockEstimate, ClockError> {
        let probe = ClockProbe::start(f.binding, Self::local(at)).unwrap();
        let remote = self.source(at + request);
        let signed = ClockReply::sign(probe.request(), &f.source, remote, remote).unwrap();
        let received = Self::local(at + request + reply);
        probe.finish(
            &signed,
            &f.source.public_key(),
            received,
            documented(max_rtt_ms),
        )
    }
}
/// The bound of docs/PILOT.md for the width of an age interval.
fn width(rtt: i64, horizon: i64) -> i64 {
    rtt + 8 + 2 * (horizon + 998) / 999
}

/// The invariant and its price. Whatever the round trip, how it is divided between the two
/// directions, and the drift: text past its TTL is never fresh, and text is fresh if it is
/// further than the uncertainty inside its TTL.
#[test]
fn no_accepted_round_trip_makes_expired_text_fresh_or_wastes_more_than_the_uncertainty() {
    const TTL_US: i64 = 30_000_000;
    let f = Fixture::new();
    let receiver = f.receiver(0);
    let key = f.source.public_key();
    let probed = 100_000_999;
    let (mut fresh, mut sequence) = (0, 0);
    for max_rtt in [100, 1000] {
        for rtt in [0, 100, 101, 999, 1000, 1001] {
            for request in [0, rtt / 2, rtt] {
                for ppm in [-1000, 0, 1000] {
                    let truth = Truth { ppm };
                    let legs = (request * 1000, (rtt - request) * 1000);
                    let sample = truth.sample(&f, probed, legs, max_rtt);
                    if rtt > i64::try_from(max_rtt).unwrap() {
                        assert_eq!(sample.err(), Some(ClockError::RoundTripTooLong));
                        continue;
                    }
                    let sample = sample.unwrap();
                    let sampled = probed + rtt * 1000;
                    // Copied before, during and after the measurement.
                    for created in [-29_000_000, -1_000_000, 0, 500_001, 19_000_000] {
                        let created = sampled + created;
                        sequence += 1;
                        let event = f.event(sequence, sequence, truth.source(created), 1);
                        let event = event.verify_with_trusted_key(&key).unwrap();
                        let distance = (created - sampled).abs();
                        let w = width(rtt, (20_000_000 + rtt * 1000 + distance) / 1000 + 1) * 1000;
                        let edges = [0, w, TTL_US - w, TTL_US];
                        for age in edges.iter().flat_map(|edge| {
                            [-w, -1000, -999, -1, 0, 1, 1000, w].map(|step| edge + step)
                        }) {
                            let now = created + age;
                            if age < 0 || !(sampled..=sampled + 20_000_000).contains(&now) {
                                continue;
                            }
                            let context = (max_rtt, rtt, request, ppm, created, age);
                            let result = sample.assess(&event, &receiver, Truth::local(now));
                            let result = result.unwrap();
                            if age >= TTL_US {
                                assert_ne!(result, Freshness::Fresh, "expired: {context:?}");
                                assert_ne!(result, Freshness::TooYoung, "held: {context:?}");
                            } else {
                                assert_ne!(result, Freshness::Expired, "{context:?}");
                            }
                            if age > w && age < TTL_US - w {
                                assert_eq!(result, Freshness::Fresh, "wasted: {context:?}");
                                fresh += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(fresh > 500, "too few cases: {fresh}");
}

#[test]
fn the_documented_worst_case_uncertainty_holds() {
    let f = Fixture::new();
    // The whole sample lifetime, for something created at its end.
    for (rtt, expected) in [(0, 90), (100, 190), (1000, 1092)] {
        let sample = documented_sample(&f, 60_000, 60_000 + rtt, 70_000);
        assert_eq!(sample.uncertainty_ms(80_000 + rtt), Ok(expected));
    }
}

/// The claim that nothing can pass is made exactly from the TTL on at which it is true.
#[test]
fn a_ttl_is_too_short_for_a_link_exactly_when_no_text_is_fresh_on_arrival() {
    const HOLDBACK: i64 = 299;
    let f = Fixture::new();
    let truth = Truth { ppm: 0 };
    let probed = 100_000_000;
    let mut sequence = 0;
    for rtt in [0, 100, 700, 1000] {
        for reply in [0, rtt / 2, rtt] {
            let legs = ((rtt - reply) * 1000, reply * 1000);
            let sample = truth.sample(&f, probed, legs, 1000).unwrap();
            for later in [0, 5000, 18_000] {
                let created = probed + (rtt + later) * 1000;
                sequence += 1;
                let event = f.event(sequence, sequence, truth.source(created), 1);
                let event = event
                    .verify_with_trusted_key(&f.source.public_key())
                    .unwrap();
                let arrival = Truth::local(created + (HOLDBACK + reply) * 1000);
                let age = sample.age_on_arrival_ms(HOLDBACK as u64, Truth::local(created));
                let age = u32::try_from(age.unwrap()).unwrap();
                let context = (rtt, reply, later, age);
                // About round trip and holdback, not the width of the interval.
                let nominal = u32::try_from(rtt + HOLDBACK).unwrap();
                assert!((nominal + 4..=nominal + 50).contains(&age), "{context:?}");
                let fresh = |ttl| {
                    let binding = f.receiver(0).binding;
                    let receiver =
                        ReceiverSession::after_authenticated_handshake(binding, 0, ttl).unwrap();
                    sample.assess(&event, &receiver, arrival) == Ok(Freshness::Fresh)
                };
                assert!(!fresh(age), "said nothing: {context:?}");
                assert!(!fresh(age - 1), "said nothing: {context:?}");
                // A few milliseconds of drift and rounding depend on how the round trip divides.
                assert!(fresh(age + 1 + 3), "false alarm: {context:?}");
            }
        }
    }
}

#[test]
fn text_is_too_young_only_until_its_age_is_certain_and_never_when_it_may_have_expired() {
    let f = Fixture::new();
    // The reply was measured to take up to a second, but the event arrives at once.
    let sample = documented_sample(&f, 60_000, 61_000, 70_000);
    let receiver = f.receiver(0);
    let key = f.source.public_key();
    let event = f.event(1, 1, 71_000, 1);
    let event = event.verify_with_trusted_key(&key).unwrap();
    for (now, expected) in [
        (61_000, Freshness::TooYoung),
        // 1000 ms of the round trip, 4 ms of granularity and 4 ms of drift.
        (62_007, Freshness::TooYoung),
        (62_008, Freshness::Fresh),
    ] {
        assert_eq!(sample.assess(&event, &receiver, now), Ok(expected), "{now}");
    }
    // A TTL shorter than the uncertainty is never certain at either end.
    let receiver = ReceiverSession::after_authenticated_handshake(receiver.binding, 0, 900);
    let receiver = receiver.unwrap();
    let results: Vec<_> = (61_000..64_000)
        .map(|now| sample.assess(&event, &receiver, now).unwrap())
        .collect();
    assert!(!results.contains(&Freshness::Fresh));
    let last = results.iter().rposition(|r| *r == Freshness::TooYoung);
    let uncertain = results.iter().position(|r| *r == Freshness::Uncertain);
    assert!(last < uncertain, "{last:?} {uncertain:?}");
    assert_eq!(results.last(), Some(&Freshness::Expired));
}

#[test]
fn a_slower_sample_does_not_replace_a_better_one_within_its_lifetime() {
    let mut f = Fixture::new();
    let fast = documented_sample(&f, 60_000, 60_010, 70_005);
    let slow = |f: &Fixture, at| documented_sample(f, at, at + 900, at + 10_450);
    let alone = slow(&f, 65_000);
    let both = slow(&f, 65_000).keeping_best_of(Some(&fast));
    assert!(alone.uncertainty_ms(65_900).unwrap() > 900);
    assert!(both.uncertainty_ms(65_900).unwrap() < 50);
    // Kept through several slow samples, until its own lifetime ends; the newest still serves.
    let later = slow(&f, 70_000).keeping_best_of(Some(&both));
    assert_eq!(later.uncertainty_ms(80_010), Ok(100));
    assert!(later.uncertainty_ms(80_011).unwrap() > 900);
    // A better one replaces it, an outdated or foreign one is not taken over.
    let better = documented_sample(&f, 75_000, 75_000, 85_000).keeping_best_of(Some(&later));
    assert!(better.uncertainty_ms(75_000).unwrap() < 10);
    let expired = slow(&f, 80_000).keeping_best_of(Some(&fast));
    assert!(expired.uncertainty_ms(80_900).unwrap() > 900);
    let receiver = f.receiver(0);
    let event = f.event(1, 1, 75_900, 1);
    let event = event
        .verify_with_trusted_key(&f.source.public_key())
        .unwrap();
    assert_eq!(
        alone.assess(&event, &receiver, 66_000),
        Ok(Freshness::TooYoung)
    );
    assert_eq!(both.assess(&event, &receiver, 66_000), Ok(Freshness::Fresh));
    // The source clock jumped by a minute: the older sample contradicts the newer one.
    let jumped = documented_sample(&f, 65_000, 65_900, 135_450).keeping_best_of(Some(&fast));
    let event = f.event(2, 2, 105_450, 1);
    let event = event
        .verify_with_trusted_key(&f.source.public_key())
        .unwrap();
    assert_ne!(
        jumped.assess(&event, &receiver, 66_000),
        Ok(Freshness::Fresh)
    );
    f.binding.source_session = SessionId([9; 16]);
    let other = slow(&f, 65_000).keeping_best_of(Some(&fast));
    assert!(other.uncertainty_ms(65_900).unwrap() > 900);
}

#[test]
fn drift_allowance_grows_over_the_calibration_lifetime() {
    let f = Fixture::new();
    let estimate = documented_sample(&f, 60_000, 60_000, 70_000);
    let receiver = f.receiver(0);
    // Copied 20 s of source time before the sample, expiring 10 s after it.
    let event = f.event(1, 1, 50_000, 1);
    let v = event
        .verify_with_trusted_key(&f.source.public_key())
        .unwrap();
    // Without drift and granularity the edge would be 70 000. At that horizon
    // 1000 ppm adds 31 ms and granularity, sample and reading, 4 ms.
    for (now, expected) in [
        (69_965, Freshness::Fresh),
        (69_966, Freshness::Uncertain),
        (70_034, Freshness::Uncertain),
        (70_035, Freshness::Expired),
    ] {
        assert_eq!(estimate.assess(&v, &receiver, now), Ok(expected), "{now}");
    }
}

#[test]
fn a_calibration_ends_with_its_lifetime_and_a_suspend_counts_against_it() {
    let f = Fixture::new();
    let estimate = documented_sample(&f, 40_000, 40_000, 50_000);
    let receiver = f.receiver(0);
    let event = f.event(1, 1, 60_000, 1);
    let v = event
        .verify_with_trusted_key(&f.source.public_key())
        .unwrap();
    assert_eq!(estimate.assess(&v, &receiver, 60_000), Ok(Freshness::Fresh));
    // The boot clock includes suspend, so waking later is just a large step.
    for now in [60_001, 3_660_000] {
        assert_eq!(
            estimate.assess(&v, &receiver, now),
            Err(ClockError::StaleCalibration)
        );
    }
    assert_eq!(
        estimate.assess(&v, &receiver, 39_999),
        Err(ClockError::ClockRegressed)
    );
}

/// Once the connection to the source is gone, there is no newer sample, and one of the computers may
/// have been suspended.
#[test]
fn a_retained_sample_never_makes_expired_text_fresh_even_after_a_suspension_of_each_side() {
    const TTL_MS: i64 = 30_000;
    let f = Fixture::new();
    let receiver = f.receiver(0);
    let key = f.source.public_key();
    let (mut fresh, mut sequence) = (0, 0);
    for ppm in [-1000, 0, 1000] {
        for request in [0, 500, 1000] {
            let truth = Truth { ppm };
            let legs = (request * 1000, (1000 - request) * 1000);
            let sample = truth.sample(&f, 100_000_999, legs, 1000).unwrap();
            let mut sample = sample.retainable();
            sample.retain();
            let sampled = 101_000_999;
            // By how much the two clocks are wrong together since the sample was taken.
            for jump in [-2000, 0, 2000] {
                for later in [-20_000, 0, 19_000, 150_000, 269_000] {
                    let created = sampled + later * 1000;
                    let since = if later > 0 { jump } else { 0 };
                    let shown = truth.source(created).saturating_add_signed(since);
                    sequence += 1;
                    let event = f.event(sequence, sequence, shown, 1);
                    let event = event.verify_with_trusted_key(&key).unwrap();
                    for age in (0..=TTL_MS + 6_000).step_by(499).chain([TTL_MS]) {
                        let now = created + age * 1000;
                        if !(sampled..sampled + 299_000_000).contains(&now) {
                            continue;
                        }
                        let context = (ppm, request, jump, later, age);
                        let result = sample.assess(&event, &receiver, Truth::local(now));
                        let result = result.unwrap();
                        if age >= TTL_MS {
                            assert_ne!(result, Freshness::Fresh, "expired: {context:?}");
                            assert_ne!(result, Freshness::TooYoung, "held: {context:?}");
                        } else {
                            assert_ne!(result, Freshness::Expired, "{context:?}");
                        }
                        // The documented width.
                        if (6_200..TTL_MS - 6_200).contains(&age) {
                            assert_eq!(result, Freshness::Fresh, "wasted: {context:?}");
                            fresh += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(fresh > 500, "too few cases: {fresh}");
}
#[test]
fn a_sample_is_retained_for_five_minutes_and_not_mixed_with_a_new_one() {
    let f = Fixture::new();
    let mut usual = documented_sample(&f, 60_000, 60_000, 70_000);
    let mut sample = usual.retainable();
    let receiver = f.receiver(0);
    let assess = |sample: &ClockEstimate, now: u64| {
        let event = f.event(now, now, now + 10_000 - 5_000, 1);
        let event = event.verify_with_trusted_key(&f.source.public_key());
        sample.assess(&event.unwrap(), &receiver, now)
    };
    let (fresh, stale) = (Ok(Freshness::Fresh), Err(ClockError::StaleCalibration));
    // There is no moment in between at which it is of no use, whether or not the connection was found
    // to be dead by then. It is counted from when it was taken, however often the connection ends.
    for _ in 0..3 {
        assert_eq!(
            [80_001, 80_500, 360_000, 360_001].map(|now| assess(&sample, now)),
            [fresh, fresh, fresh, stale]
        );
        sample.retain();
    }
    // Others end after their usual time.
    for _ in 0..2 {
        assert_eq!(assess(&usual, 80_001), stale);
        usual.retain();
    }
    // 1 s of a slow sample, drift, granularity and twice 2 s for the suspensions.
    let mut slow = documented_sample(&f, 60_000, 61_000, 70_500).retainable();
    slow.retain();
    let width = slow.uncertainty_ms(361_000).unwrap();
    assert!((5_000..=6_250).contains(&width), "{width}");
    let next = documented_sample(&f, 70_000, 70_900, 80_450).keeping_best_of(Some(&sample));
    assert!(next.uncertainty_ms(70_900).unwrap() > 900);
}
/// The source makes a text and is suspended for longer than the connection lasts, for which its clock is
/// wrong by a second. The samples of the next connection are right, and do not show that.
#[test]
fn a_new_sample_does_not_hide_a_suspension_since_the_text_was_made() {
    let f = Fixture::new();
    let receiver = f.receiver(0);
    // It was made at 70 000 of the receiver's clock, and at 80 000 of the own one.
    let event = f.event(1, 1, 80_000, 1);
    let event = event
        .verify_with_trusted_key(&f.source.public_key())
        .unwrap();
    let mut before = documented_sample(&f, 69_000, 69_000, 79_000).retainable();
    before.retain();
    // From now on the clocks are 9 s apart and not 10.
    let sample = |at| documented_sample(&f, at, at, at + 9_000).retainable();
    let first = sample(95_000).keeping_best_of(Some(&before));
    let later = sample(99_500).keeping_best_of(Some(&first));
    assert_eq!(
        first.assess(&event, &receiver, 97_000),
        Ok(Freshness::Fresh)
    );
    for estimate in [first, later] {
        for now in [100_000, 100_500] {
            // It is not said to be expired for certain either.
            let result = estimate.assess(&event, &receiver, now);
            assert_eq!(result, Ok(Freshness::Uncertain), "{now}");
        }
    }
    // What is made after the first sample has the usual bounds, whichever sample it is judged with.
    let next = f.event(2, 2, 104_001, 1);
    let next = next
        .verify_with_trusted_key(&f.source.public_key())
        .unwrap();
    for estimate in [first, later] {
        assert_eq!(
            estimate.assess(&next, &receiver, 99_500),
            Ok(Freshness::Fresh)
        );
    }
}
