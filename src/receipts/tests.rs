use super::*;
use crate::{
    events::{EventContext, SignedTextEvent},
    freshness::Freshness,
};
fn event(source: &DeviceIdentity) -> SignedTextEvent {
    SignedTextEvent::sign(
        EventContext {
            group: [1; 32],
            membership: [2; 32],
            session: SessionId([3; 16]),
            sequence: 1,
            lamport: 1,
            created_unix_ms: 1,
            created_boot_ms: 1,
            ttl_ms: 30_000,
        },
        "synthetic receipt test",
        source,
    )
    .unwrap()
}
fn receipt(
    event: &VerifiedTextEvent<'_>,
    receiver: &DeviceIdentity,
    session: SessionId,
) -> SignedApplicationReceipt {
    SignedApplicationReceipt::sign_applied(
        event,
        DeliveryDecision::Applied {
            envelope_hash: event.envelope_hash(),
        },
        receiver,
        session,
    )
    .unwrap()
}
#[test]
fn every_byte_tampering_wrong_key_and_noncanonical_wire_fail() {
    let s = DeviceIdentity::generate().unwrap();
    let r = DeviceIdentity::generate().unwrap();
    let e = event(&s);
    let v = e.verify_with_trusted_key(&s.public_key()).unwrap();
    let a = receipt(&v, &r, SessionId([4; 16]));
    let bytes = a.to_wire();
    assert_eq!(bytes.len(), RECEIPT_BYTES);
    let parsed = SignedApplicationReceipt::from_wire(&bytes).unwrap();
    assert_eq!(
        parsed
            .verify_with_trusted_key(&r.public_key())
            .unwrap()
            .context(),
        a.context()
    );
    for index in 0..bytes.len() {
        let mut b = bytes.clone();
        b[index] ^= 1;
        if let Ok(a) = SignedApplicationReceipt::from_wire(&b) {
            assert!(a.verify_with_trusted_key(&r.public_key()).is_err());
        }
    }
    assert!(a.verify_with_trusted_key(&s.public_key()).is_err());
    assert!(SignedApplicationReceipt::from_wire(&bytes[..bytes.len() - 1]).is_err());
    let mut trailing = bytes;
    trailing.push(0);
    assert!(SignedApplicationReceipt::from_wire(&trailing).is_err());
}
#[test]
fn non_application_decisions_and_wrong_hash_cannot_be_signed() {
    let s = DeviceIdentity::generate().unwrap();
    let r = DeviceIdentity::generate().unwrap();
    let e = event(&s);
    let v = e.verify_with_trusted_key(&s.public_key()).unwrap();
    for d in [
        DeliveryDecision::BufferedIdle {
            envelope_hash: v.envelope_hash(),
        },
        DeliveryDecision::OlderCandidate,
        DeliveryDecision::RetiredSequence,
        DeliveryDecision::Skipped(Freshness::Expired),
    ] {
        assert!(matches!(
            SignedApplicationReceipt::sign_applied(&v, d, &r, SessionId([4; 16])),
            Err(ReceiptError::NotApplied)
        ));
    }
    assert!(matches!(
        SignedApplicationReceipt::sign_applied(
            &v,
            DeliveryDecision::Applied {
                envelope_hash: [9; 32]
            },
            &r,
            SessionId([4; 16])
        ),
        Err(ReceiptError::WrongContext)
    ));
}
#[test]
fn neighbor_ack_does_not_confirm_other_targets_and_forwarded_original_is_accepted() {
    let a = DeviceIdentity::generate().unwrap();
    let b = DeviceIdentity::generate().unwrap();
    let c = DeviceIdentity::generate().unwrap();
    let e = event(&a);
    let v = e.verify_with_trusted_key(&a.public_key()).unwrap();
    let session = SessionId([4; 16]);
    let mut ledger = DeliveryTracker::new(
        &v,
        &[
            ExpectedReceiver {
                device: b.id(),
                session,
            },
            ExpectedReceiver {
                device: c.id(),
                session,
            },
        ],
    )
    .unwrap();
    let br = receipt(&v, &b, session);
    let bv = br.verify_with_trusted_key(&b.public_key()).unwrap();
    assert_eq!(ledger.observe(&bv), Ok(ReceiptDecision::New));
    assert_eq!(ledger.observe(&bv), Ok(ReceiptDecision::Duplicate));
    assert!(!ledger.progress().complete());
    assert_eq!(ledger.is_applied(c.id()), Some(false));
    // B cannot replace C's signature or count its own ACK again on C's behalf.
    assert!(br.verify_with_trusted_key(&c.public_key()).is_err());
    let cr = receipt(&v, &c, session);
    let original = cr.to_wire();
    let forwarded = SignedApplicationReceipt::from_wire(&original).unwrap();
    assert_eq!(forwarded.to_wire(), original);
    assert_eq!(
        ledger.observe(&forwarded.verify_with_trusted_key(&c.public_key()).unwrap()),
        Ok(ReceiptDecision::New)
    );
    assert!(ledger.progress().complete());
}
#[test]
fn wrong_receiver_session_event_membership_and_source_do_not_mutate_ledger() {
    let s = DeviceIdentity::generate().unwrap();
    let r = DeviceIdentity::generate().unwrap();
    let other = DeviceIdentity::generate().unwrap();
    let e = event(&s);
    let v = e.verify_with_trusted_key(&s.public_key()).unwrap();
    let session = SessionId([4; 16]);
    let mut ledger = DeliveryTracker::new(
        &v,
        &[ExpectedReceiver {
            device: r.id(),
            session,
        }],
    )
    .unwrap();
    for (who, sess) in [(&r, SessionId([5; 16])), (&other, session)] {
        let a = receipt(&v, who, sess);
        assert!(
            ledger
                .observe(&a.verify_with_trusted_key(&who.public_key()).unwrap())
                .is_err()
        );
    }
    for change in 0..5 {
        let mut context = e.context();
        match change {
            0 => context.group = [9; 32],
            1 => context.membership = [9; 32],
            2 => context.session = SessionId([9; 16]),
            3 => context.sequence = 2,
            _ => context.lamport = 2,
        }
        let other_event = SignedTextEvent::sign(context, "other", &s).unwrap();
        let v = other_event
            .verify_with_trusted_key(&s.public_key())
            .unwrap();
        let a = receipt(&v, &r, session);
        assert_eq!(
            ledger.observe(&a.verify_with_trusted_key(&r.public_key()).unwrap()),
            Err(ReceiptError::WrongContext)
        );
    }
    assert_eq!(
        ledger.progress(),
        DeliveryProgress {
            expected: 1,
            applied: 0
        }
    );
}
#[test]
fn bounded_targets_are_fixed_and_duplicate_devices_rejected() {
    let s = DeviceIdentity::generate().unwrap();
    let e = event(&s);
    let v = e.verify_with_trusted_key(&s.public_key()).unwrap();
    let target = ExpectedReceiver {
        device: s.id(),
        session: SessionId([4; 16]),
    };
    assert!(matches!(
        DeliveryTracker::new(&v, &[]),
        Err(ReceiptError::Capacity)
    ));
    assert!(matches!(
        DeliveryTracker::new(&v, &vec![target; 1025]),
        Err(ReceiptError::Capacity)
    ));
    assert!(matches!(
        DeliveryTracker::new(&v, &[target, target]),
        Err(ReceiptError::DuplicateTarget)
    ));
}

#[test]
fn other_source_and_late_original_receipts_are_distinct() {
    let source = DeviceIdentity::generate().unwrap();
    let other = DeviceIdentity::generate().unwrap();
    let receiver = DeviceIdentity::generate().unwrap();
    let e = event(&source);
    let v = e.verify_with_trusted_key(&source.public_key()).unwrap();
    let session = SessionId([4; 16]);
    let mut ledger = DeliveryTracker::new(
        &v,
        &[ExpectedReceiver {
            device: receiver.id(),
            session,
        }],
    )
    .unwrap();
    let other_event = event(&other);
    let other_verified = other_event
        .verify_with_trusted_key(&other.public_key())
        .unwrap();
    let wrong = receipt(&other_verified, &receiver, session);
    assert_eq!(
        ledger.observe(
            &wrong
                .verify_with_trusted_key(&receiver.public_key())
                .unwrap()
        ),
        Err(ReceiptError::WrongContext)
    );
    // TTL governs text application, not arrival of an original historical ACK.
    // The ledger intentionally has no current-time input or timeout-to-success transition.
    let original = receipt(&v, &receiver, session).to_wire();
    let delayed = SignedApplicationReceipt::from_wire(&original).unwrap();
    assert_eq!(
        ledger.observe(
            &delayed
                .verify_with_trusted_key(&receiver.public_key())
                .unwrap()
        ),
        Ok(ReceiptDecision::New)
    );
    assert!(ledger.progress().complete());
}
/// A group: the members become ready one after another, and each confirms for itself.
#[test]
fn receivers_are_expected_and_withdrawn_one_by_one() {
    let source = DeviceIdentity::generate().unwrap();
    let [a, b] = [(); 2].map(|_| DeviceIdentity::generate().unwrap());
    let event = event(&source);
    let v = event.verify_with_trusted_key(&source.public_key()).unwrap();
    let target = |device: &DeviceIdentity, session| ExpectedReceiver {
        device: device.id(),
        session: SessionId([session; 16]),
    };
    let observe = |tracker: &mut DeliveryTracker, from: &DeviceIdentity, session| {
        let receipt = receipt(&v, from, SessionId([session; 16]));
        tracker.observe(&receipt.verify_with_trusted_key(&from.public_key()).unwrap())
    };
    let mut tracker = DeliveryTracker::without_targets(&v);
    assert!(!tracker.progress().complete(), "nobody has confirmed");
    assert_eq!(
        observe(&mut tracker, &a, 1),
        Err(ReceiptError::UnknownTarget)
    );
    tracker.expect(target(&a, 1)).unwrap();
    assert_eq!(observe(&mut tracker, &a, 1), Ok(ReceiptDecision::New));
    assert!(tracker.progress().complete());
    // Repeating an expectation keeps its receipt; a second session of the device is refused.
    tracker.expect(target(&a, 1)).unwrap();
    assert_eq!(tracker.is_applied(a.id()), Some(true));
    assert_eq!(
        tracker.expect(target(&a, 2)),
        Err(ReceiptError::DuplicateTarget)
    );
    tracker.expect(target(&b, 1)).unwrap();
    assert_eq!(
        tracker.progress(),
        DeliveryProgress {
            expected: 2,
            applied: 1
        }
    );
    // The other one restarted: it no longer counts, and its old session cannot confirm.
    tracker.withdraw(b.id());
    assert_eq!(
        observe(&mut tracker, &b, 1),
        Err(ReceiptError::UnknownTarget)
    );
    assert!(tracker.progress().complete());
}

const SESSION: SessionId = SessionId([4; 16]);
fn context(event: &VerifiedTextEvent<'_>, receiver: &DeviceIdentity) -> ReceiptContext {
    receipt(event, receiver, SESSION).context()
}
fn signed(
    event: &VerifiedTextEvent<'_>,
    receiver: &DeviceIdentity,
    outcome: DeliveryOutcome,
) -> SignedReceipt {
    SignedReceipt::sign(context(event, receiver), outcome, receiver).unwrap()
}
fn skipped(reason: SkipReason) -> DeliveryOutcome {
    DeliveryOutcome::Skipped(reason)
}
const EVERY_OUTCOME: [DeliveryOutcome; 8] = [
    DeliveryOutcome::Applied,
    DeliveryOutcome::Buffered,
    DeliveryOutcome::Failed,
    DeliveryOutcome::Skipped(SkipReason::Older),
    DeliveryOutcome::Skipped(SkipReason::Expired),
    DeliveryOutcome::Skipped(SkipReason::AgeUnknown),
    DeliveryOutcome::Skipped(SkipReason::BeforeSession),
    DeliveryOutcome::Skipped(SkipReason::NoClipboard),
];
#[test]
fn second_version_has_one_encoding_for_each_outcome_and_detects_every_change() {
    let [source, receiver, other] = [(); 3].map(|_| DeviceIdentity::generate().unwrap());
    let event = event(&source);
    let event = event.verify_with_trusted_key(&source.public_key()).unwrap();
    for outcome in EVERY_OUTCOME {
        let receipt = signed(&event, &receiver, outcome);
        let bytes = receipt.to_wire();
        assert_eq!(bytes.len(), RECEIPT_V2_BYTES);
        assert_eq!(&bytes[..5], b"OCAR\x02");
        let parsed = SignedReceipt::from_wire(&bytes).unwrap();
        let verified = parsed.verify_with_trusted_key(&receiver.public_key());
        assert_eq!(verified.unwrap().outcome(), outcome);
        assert_eq!(verified.unwrap().context(), context(&event, &receiver));
        assert_eq!(parsed.to_wire(), bytes);
        for index in 0..bytes.len() {
            for bit in 0..8 {
                let mut changed = bytes.clone();
                changed[index] ^= 1 << bit;
                if let Ok(parsed) = SignedReceipt::from_wire(&changed) {
                    let key = receiver.public_key();
                    assert!(parsed.verify_with_trusted_key(&key).is_err());
                }
            }
        }
        assert_eq!(
            parsed.verify_with_trusted_key(&other.public_key()),
            Err(ReceiptError::WrongContext)
        );
        for length in [0, 5, RECEIPT_BYTES, RECEIPT_V2_BYTES - 1] {
            assert!(SignedReceipt::from_wire(&bytes[..length]).is_err());
        }
        let longer = [bytes.as_slice(), &[0]].concat();
        assert!(SignedReceipt::from_wire(&longer).is_err());
    }
    // Nobody can sign for another device.
    let context = context(&event, &receiver);
    assert!(matches!(
        SignedReceipt::sign(context, DeliveryOutcome::Applied, &other),
        Err(ReceiptError::WrongContext)
    ));
}
#[test]
fn unknown_outcomes_and_reasons_are_refused_before_the_signature() {
    let [source, receiver] = [(); 2].map(|_| DeviceIdentity::generate().unwrap());
    let event = event(&source);
    let event = event.verify_with_trusted_key(&source.public_key()).unwrap();
    let mut bytes = signed(&event, &receiver, DeliveryOutcome::Applied).to_wire();
    let accepted: Vec<_> = (0..=u16::MAX)
        .filter(|code| {
            bytes[205..207].copy_from_slice(&code.to_be_bytes());
            SignedReceipt::from_wire(&bytes).is_ok()
        })
        .collect();
    let known = [0x100, 0x200, 0x301, 0x302, 0x303, 0x304, 0x305, 0x400];
    assert_eq!(accepted, known);
}
#[test]
fn a_receipt_of_one_version_is_nothing_in_the_other() {
    let [source, receiver] = [(); 2].map(|_| DeviceIdentity::generate().unwrap());
    let event = event(&source);
    let event = event.verify_with_trusted_key(&source.public_key()).unwrap();
    let first = receipt(&event, &receiver, SESSION).to_wire();
    let second = signed(&event, &receiver, DeliveryOutcome::Applied).to_wire();
    assert!(SignedReceipt::from_wire(&first).is_err());
    assert!(SignedApplicationReceipt::from_wire(&second).is_err());
    // Also with a corrected layout: the signature is for one version.
    let mut upgraded = [&first[..206], &[0], &first[206..]].concat();
    upgraded[4] = 2;
    let upgraded = SignedReceipt::from_wire(&upgraded).unwrap();
    assert_eq!(
        upgraded.verify_with_trusted_key(&receiver.public_key()),
        Err(ReceiptError::Signature)
    );
    let mut lowered = [&second[..206], &second[207..]].concat();
    lowered[4] = 1;
    let lowered = SignedApplicationReceipt::from_wire(&lowered).unwrap();
    assert_eq!(
        lowered.verify_with_trusted_key(&receiver.public_key()),
        Err(ReceiptError::Signature)
    );
}
#[test]
fn the_highest_rank_counts_in_any_order() {
    let [source, a, b] = [(); 3].map(|_| DeviceIdentity::generate().unwrap());
    let event = event(&source);
    let event = event.verify_with_trusted_key(&source.public_key()).unwrap();
    let older = skipped(SkipReason::Older);
    let (buffered, applied) = (DeliveryOutcome::Buffered, DeliveryOutcome::Applied);
    for order in [
        [buffered, older, applied],
        [buffered, applied, older],
        [older, buffered, applied],
        [older, applied, buffered],
        [applied, buffered, older],
        [applied, older, buffered],
    ] {
        let mut tracker = DeliveryTracker::without_targets(&event);
        for device in [&a, &b] {
            let device = device.id();
            let session = SESSION;
            tracker
                .expect(ExpectedReceiver { device, session })
                .unwrap();
        }
        let mut highest = 0;
        for outcome in order {
            let receipt = signed(&event, &a, outcome);
            let receipt = receipt.verify_with_trusted_key(&a.public_key()).unwrap();
            let new = outcome.rank() > highest;
            highest = highest.max(outcome.rank());
            for new in [new, false] {
                let expected = match new {
                    true => ReceiptDecision::New,
                    false => ReceiptDecision::Duplicate,
                };
                assert_eq!(tracker.observe(&receipt), Ok(expected));
            }
        }
        assert_eq!(tracker.outcome(a.id()), Some(applied));
        assert_eq!(tracker.outcome(b.id()), None);
        let counts = OutcomeCounts {
            applied: 1,
            unconfirmed: 2,
            ..OutcomeCounts::default()
        };
        assert_eq!(tracker.outcomes(3), counts);
    }
}
#[test]
fn only_an_outcome_which_a_repetition_can_change_is_not_settled() {
    let unsettled: Vec<_> = EVERY_OUTCOME.into_iter().filter(|o| !o.settled()).collect();
    let age_unknown = skipped(SkipReason::AgeUnknown);
    assert_eq!(unsettled, [DeliveryOutcome::Failed, age_unknown]);
    // What is only put off is not reported at all.
    for freshness in [Freshness::TooYoung, Freshness::Muted] {
        let decision = Some(DeliveryDecision::Skipped(freshness));
        assert_eq!(DeliveryOutcome::of(decision), None);
    }
    assert_eq!(DeliveryOutcome::of(None), Some(DeliveryOutcome::Failed));
}
fn numbered(source: &DeviceIdentity, sequence: u64) -> SignedTextEvent {
    let context = EventContext {
        sequence,
        lamport: sequence,
        ..event(source).context()
    };
    SignedTextEvent::sign(context, "numbered", source).unwrap()
}
#[test]
fn the_ledger_keeps_a_limited_number_of_events_for_a_limited_time() {
    let [source, receiver] = [(); 2].map(|_| DeviceIdentity::generate().unwrap());
    let mut ledger = DeliveryLedger::default();
    let count = MAX_ENDED_EVENTS as u64 + 3;
    let events: Vec<_> = (1..=count).map(|n| numbered(&source, n)).collect();
    let verified = |event: &SignedTextEvent, outcome| {
        let key = source.public_key();
        let receipt = signed(
            &event.verify_with_trusted_key(&key).unwrap(),
            &receiver,
            outcome,
        );
        receipt
            .verify_with_trusted_key(&receiver.public_key())
            .unwrap()
    };
    let target = ExpectedReceiver {
        device: receiver.id(),
        session: SESSION,
    };
    for (event, copy) in events.iter().zip(1..) {
        let key = source.public_key();
        let event = event.verify_with_trusted_key(&key).unwrap();
        let tracker = DeliveryTracker::new(&event, &[target]).unwrap();
        ledger.add(tracker, copy, 100 + copy);
        assert!(ledger.len() <= MAX_ENDED_EVENTS);
    }
    // The three oldest had to go.
    for (event, copy) in events.iter().zip(1..=count) {
        let receipt = verified(event, DeliveryOutcome::Buffered);
        let seen = ledger.observe(&receipt).map(|(_, copy)| copy);
        assert_eq!(seen, (copy > 3).then_some(copy));
        assert!(ledger.observe(&receipt).is_none(), "counted twice");
    }
    let last = &events[count as usize - 1];
    ledger.prune(100 + count - 1);
    assert_eq!(ledger.len(), 1);
    let (tracker, _) = ledger
        .observe(&verified(last, DeliveryOutcome::Applied))
        .unwrap();
    assert_eq!(tracker.outcomes(1).applied, 1);
    ledger.withdraw(receiver.id());
    let again = verified(last, DeliveryOutcome::Applied);
    assert!(ledger.observe(&again).is_none(), "its session has ended");
    ledger.prune(100 + count);
    assert!(ledger.is_empty());
}
#[test]
fn the_outbox_sends_each_rank_once_and_the_latest_again_on_a_new_connection() {
    let [source, receiver] = [(); 2].map(|_| DeviceIdentity::generate().unwrap());
    let receipt = |n, outcome| {
        let event = numbered(&source, n);
        let key = source.public_key();
        signed(
            &event.verify_with_trusted_key(&key).unwrap(),
            &receiver,
            outcome,
        )
    };
    let outcomes = |outbox: &mut ReceiptOutbox, room: usize| {
        let mut sent = Vec::new();
        let send = |wire: Vec<u8>| {
            if sent.len() < room {
                sent.push(SignedReceipt::from_wire(&wire).unwrap());
                return Ok::<_, ()>(true);
            }
            Ok(false)
        };
        outbox.flush(send).unwrap();
        let said = |r: &SignedReceipt| (r.context.event.sequence, r.outcome);
        sent.iter().map(said).collect::<Vec<_>>()
    };
    let (buffered, applied) = (DeliveryOutcome::Buffered, DeliveryOutcome::Applied);
    let mut outbox = ReceiptOutbox::default();
    for _ in 0..2 {
        outbox.record(&receipt(1, buffered), 100);
    }
    outbox.record(&receipt(2, buffered), 100);
    // What did not fit is kept.
    assert_eq!(outcomes(&mut outbox, 1), [(1, buffered)]);
    assert_eq!(outcomes(&mut outbox, 9), [(2, buffered)]);
    assert_eq!(outcomes(&mut outbox, 9), []);
    outbox.record(&receipt(1, applied), 500);
    outbox.record(&receipt(1, skipped(SkipReason::Older)), 500);
    assert_eq!(outcomes(&mut outbox, 9), [(1, applied)]);
    let waiting: Vec<_> = outbox.buffered().map(|c| c.event.sequence).collect();
    assert_eq!(waiting, [2]);
    outbox.send_again();
    assert_eq!(outcomes(&mut outbox, 9), [(1, applied), (2, buffered)]);
    // A later receipt does not renew the time for the event.
    outbox.prune(100);
    assert!(outbox.is_empty());
    for n in 1..=MAX_REPORTED_EVENTS as u64 + 2 {
        outbox.record(&receipt(n, buffered), 100);
        assert!(outbox.len() <= MAX_REPORTED_EVENTS);
    }
    assert_eq!(outcomes(&mut outbox, 99)[0], (3, buffered));
}
