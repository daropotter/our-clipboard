use super::*;
use crate::freshness::tests::Fixture;
use std::cell::Cell;
struct Clock(Cell<u64>);
impl BootClock for Clock {
    fn now_ms(&self) -> Result<u64, ClockError> {
        Ok(self.0.get())
    }
}
fn setup() -> (tempfile::TempDir, Fixture, BufferedDelivery) {
    let dir = tempfile::tempdir().unwrap();
    crate::private::restrict(dir.path()).unwrap();
    let f = Fixture::new();
    let mut b = BufferedDelivery::new(
        DeliveryReceiver::new(DurableAdmission::initialize(dir.path(), f.receiver(0), 2).unwrap()),
        1000,
    )
    .unwrap();
    b.activate_authenticated_source(SessionBinding {
        group: f.binding.group,
        membership: f.binding.membership,
        source: f.source.id(),
        session: f.binding.source_session,
    })
    .unwrap();
    (dir, f, b)
}
#[test]
fn idle_keeps_only_latest_and_resumes_without_new_ttl_or_session() {
    let _l = STATE_TEST_LOCK.lock().unwrap();
    let (_d, f, mut b) = setup();
    let clock = Clock(Cell::new(50_001));
    let estimate = f.estimate();
    b.set_idle(true).unwrap();
    for n in 1..=3 {
        let e = f.event(n, n, 60_000, 1);
        assert_eq!(
            b.receive(&e, &f.source.public_key(), &estimate, &clock, |_| panic!(
                "Idle write"
            )),
            Ok(DeliveryDecision::BufferedIdle {
                envelope_hash: e.envelope_hash()
            })
        );
    }
    assert_eq!(b.reserve_publication(), Err(BufferError::Idle));
    clock.0.set(75_000);
    b.set_idle(false).unwrap();
    let mut count = 0;
    assert!(matches!(
        b.retry_pending(&estimate, &clock, |_| {
            count += 1;
            Ok(())
        }),
        Ok(Some(DeliveryDecision::Applied { .. }))
    ));
    assert_eq!(count, 1);
    assert_eq!(b.pending_source(), None);
}
#[test]
fn expiry_close_and_invalid_inputs_never_replay_payload() {
    let _l = STATE_TEST_LOCK.lock().unwrap();
    let (_d, f, mut b) = setup();
    let clock = Clock(Cell::new(50_001));
    let estimate = f.estimate();
    let e = f.event(1, 1, 60_000, 1);
    b.set_idle(true).unwrap();
    b.receive(&e, &f.source.public_key(), &estimate, &clock, |_| panic!())
        .unwrap();
    assert!(
        b.receive(&e, &[9; 32], &estimate, &clock, |_| panic!())
            .is_err()
    );
    assert!(b.pending_source().is_some());
    clock.0.set(80_000);
    let dropped = b.maintain(&estimate, &clock);
    assert_eq!(dropped, Ok(Some(Freshness::Expired)));
    assert_eq!(b.pending_source(), None);
    b.set_idle(false).unwrap();
    assert_eq!(b.retry_pending(&estimate, &clock, |_| panic!()), Ok(None));
    b.close();
    assert_eq!(
        b.receive(&e, &f.source.public_key(), &estimate, &clock, |_| panic!()),
        Err(BufferError::Closed)
    );
}
#[test]
fn failed_write_retries_identical_envelope_and_capacity_precedes_mutation() {
    let _l = STATE_TEST_LOCK.lock().unwrap();
    let (_d, f, mut b) = setup();
    let clock = Clock(Cell::new(50_001));
    let estimate = f.estimate();
    let e = f.event(1, 1, 60_000, 1);
    assert_eq!(
        b.receive(&e, &f.source.public_key(), &estimate, &clock, |_| Err(())),
        Err(BufferError::Delivery(DeliveryError::ApplyFailed))
    );
    let wire = b.pending.as_ref().unwrap().wire.to_vec();
    assert!(matches!(
        b.retry_pending(&estimate, &clock, |_| Ok(())),
        Ok(Some(DeliveryDecision::Applied { .. }))
    ));
    assert_eq!(wire, e.to_wire());
    let (_d, f, mut b) = setup();
    b.limit = 223;
    assert_eq!(
        b.receive(
            &f.event(100, 100, 60_000, 1),
            &f.source.public_key(),
            &f.estimate(),
            &clock,
            |_| panic!()
        ),
        Err(BufferError::Capacity)
    );
    assert_eq!(b.delivery.reserve_publication(), Ok((1, 1)));
}
/// Whoever answers for the event must not call it expired: with a better sample it can be fresh.
#[test]
fn a_buffered_event_dropped_for_an_uncertain_age_is_not_called_expired() {
    let _l = STATE_TEST_LOCK.lock().unwrap();
    let (_d, f, mut b) = setup();
    let clock = Clock(Cell::new(50_001));
    let key = f.source.public_key();
    let e = f.event(1, 1, 60_000, 1);
    b.set_idle(true).unwrap();
    b.receive(&e, &key, &f.estimate(), &clock, |_| panic!())
        .unwrap();
    let wide = f.slow_estimate();
    let verified = e.verify_with_trusted_key(&key).unwrap();
    let uncertain = (50_001..90_000)
        .find(|now| b.delivery.assess(&verified, &wide, *now) == Ok(Freshness::Uncertain))
        .unwrap();
    clock.0.set(uncertain);
    assert_eq!(b.maintain(&wide, &clock), Ok(Some(Freshness::Uncertain)));
    assert_eq!(b.pending_source(), None);
}
/// A wider clock sample can make a buffered event look too young for a while. It is not lost.
#[test]
fn a_buffered_event_survives_a_wider_sample_until_its_age_is_certain_again() {
    let _l = STATE_TEST_LOCK.lock().unwrap();
    let (_d, f, mut b) = setup();
    let clock = Clock(Cell::new(50_001));
    let key = f.source.public_key();
    let e = f.event(1, 1, 60_000, 1);
    // Too young from the start: neither admitted nor buffered here.
    let wide = f.slow_estimate();
    let too_young = Ok(DeliveryDecision::Skipped(Freshness::TooYoung));
    assert_eq!(b.receive(&e, &key, &wide, &clock, |_| panic!()), too_young);
    assert_eq!((b.pending_source(), b.clock()), (None, 0));
    b.set_idle(true).unwrap();
    b.receive(&e, &key, &f.estimate(), &clock, |_| panic!())
        .unwrap();
    assert_eq!(b.maintain(&wide, &clock), Ok(None));
    b.set_idle(false).unwrap();
    let retried = b.retry_pending(&wide, &clock, |_| panic!());
    assert_eq!(retried, too_young.map(Some));
    assert!(b.pending_source().is_some());
    clock.0.set(50_800);
    assert!(matches!(
        b.retry_pending(&wide, &clock, |_| Ok(())),
        Ok(Some(DeliveryDecision::Applied { .. }))
    ));
    assert_eq!(b.pending_source(), None);
}
/// The peer stays a member at a new head: only what belongs to the old one is lost.
#[test]
fn rebinding_drops_the_buffered_event_and_keeps_session_order_and_boundary() {
    let _l = STATE_TEST_LOCK.lock().unwrap();
    let (dir, mut f, mut b) = setup();
    let clock = Clock(Cell::new(50_001));
    let old = f.event(1, 5, 60_000, 1);
    let key = f.source.public_key();
    b.set_idle(true).unwrap();
    b.receive(&old, &key, &f.estimate(), &clock, |_| panic!())
        .unwrap();
    assert!(b.pending_source().is_some());

    let stale = f.binding.membership;
    f.binding.membership = [7; 32];
    let source = SessionBinding {
        group: f.binding.group,
        membership: f.binding.membership,
        source: f.source.id(),
        session: f.binding.source_session,
    };
    // Sources of another state or group change nothing.
    for wrong in [
        SessionBinding {
            membership: stale,
            ..source
        },
        SessionBinding {
            group: [9; 32],
            ..source
        },
    ] {
        assert!(b.delivery.rebind_membership([7; 32], &[wrong]).is_err());
    }
    let before = b.clock();
    b.rebind_membership([7; 32], &[source]).unwrap();
    assert_eq!(b.pending_source(), None);
    assert!(b.is_idle());
    assert_eq!(b.clock(), before);
    b.set_idle(false).unwrap();
    let apply = |_: &str| Ok(());
    // The old event does not come back, under either clock sample.
    assert!(b.receive(&old, &key, &f.estimate(), &clock, apply).is_err());
    // The same peer session continues: its used sequence and clock stay used.
    let repeated = f.event(1, 6, 60_000, 1);
    let sequence = b.receive(&repeated, &key, &f.estimate(), &clock, apply);
    assert!(!matches!(sequence, Ok(DeliveryDecision::Applied { .. })));
    let behind = f.event(2, 5, 60_000, 1);
    assert!(
        b.receive(&behind, &key, &f.estimate(), &clock, apply)
            .is_err()
    );
    let next = f.event(2, 6, 60_000, 1);
    assert!(matches!(
        b.receive(&next, &key, &f.estimate(), &clock, apply),
        Ok(DeliveryDecision::Applied { .. })
    ));
    // A device which is not at the new head any more has no active session.
    b.rebind_membership([8; 32], &[]).unwrap();
    f.binding.membership = [8; 32];
    let removed = f.event(3, 9, 60_000, 1);
    assert!(
        b.receive(&removed, &key, &f.estimate(), &clock, apply)
            .is_err()
    );
    // All of it was committed, and is accepted when the state is opened again.
    let clock = b.clock();
    drop(b);
    f.binding.receiver_session = SessionId([6; 16]);
    let reopened = DurableAdmission::open(dir.path(), f.receiver(0), 2).unwrap();
    assert_eq!(reopened.clock(), clock);
}
#[test]
fn a_failed_rebind_leaves_no_usable_state() {
    let _l = STATE_TEST_LOCK.lock().unwrap();
    let directory = tempfile::tempdir().unwrap();
    crate::private::restrict(directory.path()).unwrap();
    let f = Fixture::new();
    let mut state = DurableAdmission::initialize(directory.path(), f.receiver(0), 2).unwrap();
    state.fail_writes_for_test();
    assert_eq!(
        state.rebind_membership([7; 32], &[]),
        Err(StateError::Storage)
    );
    assert_eq!(state.reserve_publication(), Err(StateError::Poisoned));
}
#[test]
fn a_candidate_which_waits_for_a_new_sample_ends_only_when_it_has_expired_for_certain() {
    let _l = STATE_TEST_LOCK.lock().unwrap();
    // Made at 40 000 of this clock, and here ten seconds later.
    let (_d, f, mut b) = setup();
    let e = f.event(1, 1, 50_000, 1);
    let key = f.source.public_key();
    let probe = ClockProbe::start(f.binding, 40_000).unwrap();
    let reply = ClockReply::sign(probe.request(), &f.source, 50_000, 50_000).unwrap();
    let policy = ClockPolicy::new(100, 20_000, Some(0), Some(0)).unwrap();
    let too_old = probe.finish(&reply, &key, 40_000, policy).unwrap();
    b.set_idle(true).unwrap();
    for (sample, last) in [(f.estimate(), 69_999), (too_old, 80_000)] {
        // Sent twice, which does not make it arrive later.
        for now in [50_001, 60_000] {
            let clock = Clock(Cell::new(now));
            let buffered = b.receive(&e, &key, &f.estimate(), &clock, |_| panic!());
            assert!(matches!(
                buffered,
                Ok(DeliveryDecision::BufferedIdle { .. })
            ));
        }
        let expire = |b: &mut BufferedDelivery, now| b.expire(&sample, &Clock(Cell::new(now)));
        assert_eq!(expire(&mut b, last), Ok(false));
        assert!(b.pending_source().is_some());
        assert_eq!(expire(&mut b, last + 1), Ok(true));
        assert_eq!(b.pending_source(), None);
        assert_eq!(expire(&mut b, last + 1), Ok(false));
    }
}
#[test]
fn a_waiting_candidate_does_not_stay_longer_than_the_ttl_of_the_receiver() {
    let _l = STATE_TEST_LOCK.lock().unwrap();
    let (_d, f, mut b) = setup();
    let context = crate::events::EventContext {
        ttl_ms: u32::MAX,
        ..f.event(1, 1, 50_000, 1).context()
    };
    let e = SignedTextEvent::sign(context, "synthetic test", &f.source).unwrap();
    let key = f.source.public_key();
    let probe = ClockProbe::start(f.binding, 40_000).unwrap();
    let reply = ClockReply::sign(probe.request(), &f.source, 50_000, 50_000).unwrap();
    let policy = ClockPolicy::new(100, 20_000, Some(0), Some(0)).unwrap();
    let too_old = probe.finish(&reply, &key, 40_000, policy).unwrap();
    b.set_idle(true).unwrap();
    let arrival = Clock(Cell::new(50_001));
    b.receive(&e, &key, &f.estimate(), &arrival, |_| panic!())
        .unwrap();
    let expire = |b: &mut BufferedDelivery, now| b.expire(&too_old, &Clock(Cell::new(now)));
    assert_eq!(expire(&mut b, 80_000), Ok(false));
    assert_eq!(expire(&mut b, 80_001), Ok(true));
    assert_eq!(b.pending_source(), None);
}
