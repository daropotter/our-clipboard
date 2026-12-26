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
    numbered_answer(event, receiver, outcome, 1)
}
fn numbered_answer(
    event: &VerifiedTextEvent<'_>,
    receiver: &DeviceIdentity,
    outcome: DeliveryOutcome,
    number: u8,
) -> SignedReceipt {
    let answer = Answer { outcome, number };
    SignedReceipt::sign(context(event, receiver), answer, receiver).unwrap()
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
        SignedReceipt::sign(context, Answer::first(DeliveryOutcome::Applied), &other),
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
    let mut bytes = signed(&event, &receiver, DeliveryOutcome::Applied).to_wire();
    let accepted: Vec<_> = (0..=u8::MAX)
        .filter(|number| {
            bytes[207] = *number;
            SignedReceipt::from_wire(&bytes).is_ok()
        })
        .collect();
    assert_eq!(accepted, Vec::from_iter(1..=MAX_ANSWERS));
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
    let mut upgraded = [&first[..206], &[0, 1], &first[206..]].concat();
    upgraded[4] = 2;
    let upgraded = SignedReceipt::from_wire(&upgraded).unwrap();
    assert_eq!(
        upgraded.verify_with_trusted_key(&receiver.public_key()),
        Err(ReceiptError::Signature)
    );
    let mut lowered = [&second[..206], &second[208..]].concat();
    lowered[4] = 1;
    let lowered = SignedApplicationReceipt::from_wire(&lowered).unwrap();
    assert_eq!(
        lowered.verify_with_trusted_key(&receiver.public_key()),
        Err(ReceiptError::Signature)
    );
}
fn permutations<T: Copy>(items: &[T]) -> Vec<Vec<T>> {
    if items.is_empty() {
        return vec![Vec::new()];
    }
    let mut all = Vec::new();
    for at in 0..items.len() {
        let mut rest = items.to_vec();
        let first = rest.remove(at);
        for mut order in permutations(&rest) {
            order.insert(0, first);
            all.push(order);
        }
    }
    all
}
/// Each history is one which a receiver can have. In whatever order its receipts arrive, and however
/// often, the last one wins, and a final answer is never opened again.
#[test]
fn the_latest_answer_wins_in_any_order() {
    let [source, a, b] = [(); 3].map(|_| DeviceIdentity::generate().unwrap());
    let event = event(&source);
    let event = event.verify_with_trusted_key(&source.public_key()).unwrap();
    let (buffered, failed) = (DeliveryOutcome::Buffered, DeliveryOutcome::Failed);
    let applied = DeliveryOutcome::Applied;
    let [older, expired, unknown] = [
        SkipReason::Older,
        SkipReason::Expired,
        SkipReason::AgeUnknown,
    ]
    .map(skipped);
    let histories: [&[DeliveryOutcome]; 8] = [
        &[failed, older],
        &[failed, buffered],
        &[unknown, expired],
        &[unknown, buffered, applied],
        &[failed, unknown, failed],
        &[buffered, failed, buffered, failed],
        &[buffered, unknown, buffered, unknown, buffered],
        &[buffered, failed, buffered, older, applied],
    ];
    for history in histories {
        let mut known = None;
        let answers = history.iter().map(|outcome| {
            assert!(Answer::after(known, *outcome).is_some());
            known = Answer::after(known, *outcome);
            assert_eq!(Answer::after(known, *outcome), None, "nothing new");
            known.unwrap()
        });
        for order in permutations(&Vec::from_iter(answers)) {
            let mut tracker = DeliveryTracker::without_targets(&event);
            for device in [&a, &b] {
                let device = device.id();
                let session = SESSION;
                tracker
                    .expect(ExpectedReceiver { device, session })
                    .unwrap();
            }
            let mut closed = false;
            for answer in order.iter().chain(&order) {
                let receipt = numbered_answer(&event, &a, answer.outcome, answer.number);
                let receipt = receipt.verify_with_trusted_key(&a.public_key()).unwrap();
                tracker.observe(&receipt).unwrap();
                assert_eq!(tracker.observe(&receipt), Ok(ReceiptDecision::Duplicate));
                let now = tracker.outcome(a.id()).unwrap();
                let is_final = now == applied || now == older || now == expired;
                assert!(is_final || !closed, "{history:?} was opened again");
                closed = is_final;
            }
            assert_eq!(tracker.outcome(a.id()), history.last().copied());
            assert_eq!(tracker.outcome(b.id()), None);
            assert_eq!(tracker.outcomes(3).unconfirmed, 2);
        }
    }
}
/// A receiver which keeps losing a text has the last word for a loss.
#[test]
fn the_answers_end_with_one_after_which_the_text_is_sent_again() {
    let mut known = None;
    let mut last = 0;
    for _ in 0..20 {
        for outcome in [DeliveryOutcome::Buffered, DeliveryOutcome::Failed] {
            if let Some(next) = Answer::after(known, outcome) {
                assert!(next.number > last && next.number <= MAX_ANSWERS);
                last = next.number;
                known = Some(next);
            }
        }
    }
    let known = known.unwrap();
    assert!(!known.outcome.settled());
    // It can still be settled for good.
    for outcome in [skipped(SkipReason::Expired), DeliveryOutcome::Applied] {
        let next = Answer::after(Some(known), outcome).unwrap();
        assert!(next.number <= MAX_ANSWERS && next.outcome.settled());
    }
}
/// The session of a receiver ends after it has confirmed. The event does not wait for it, and
/// the receiver is not taken for one which said nothing.
#[test]
fn a_withdrawn_receiver_is_still_counted_with_what_it_said() {
    let [source, a, b, c] = [(); 4].map(|_| DeviceIdentity::generate().unwrap());
    let event = event(&source);
    let event = event.verify_with_trusted_key(&source.public_key()).unwrap();
    let mut tracker = DeliveryTracker::without_targets(&event);
    let target = |device: &DeviceIdentity, session| ExpectedReceiver {
        device: device.id(),
        session,
    };
    for device in [&a, &b, &c] {
        tracker.expect(target(device, SESSION)).unwrap();
    }
    let applied = |device: &DeviceIdentity| {
        let receipt = signed(&event, device, DeliveryOutcome::Applied);
        let key = device.public_key();
        receipt.verify_with_trusted_key(&key).unwrap()
    };
    let counts = |applied, unconfirmed| OutcomeCounts {
        applied,
        unconfirmed,
        ..OutcomeCounts::default()
    };
    tracker.observe(&applied(&a)).unwrap();
    for device in [&a, &a, &b] {
        tracker.withdraw(device.id());
    }
    assert_eq!(tracker.outcomes(3), counts(1, 2));
    // Neither expected nor heard any more.
    let progress = (tracker.progress().expected, tracker.progress().applied);
    assert_eq!(progress, (1, 0));
    assert_eq!(
        (tracker.outcome(a.id()), tracker.is_applied(a.id())),
        (None, None)
    );
    for device in [&a, &b] {
        let late = tracker.observe(&applied(device));
        assert_eq!(late, Err(ReceiptError::UnknownTarget));
    }
    tracker.observe(&applied(&c)).unwrap();
    assert_eq!(tracker.outcomes(3), counts(2, 1));
    assert!(tracker.progress().complete());
    // Unlike one which is no member any more.
    tracker.forget(a.id());
    assert_eq!(tracker.outcomes(2), counts(1, 1));
    assert!(tracker.confirmed());
    // The last one is withdrawn too; what it said is enough until it is forgotten.
    tracker.withdraw(c.id());
    assert!(!tracker.progress().complete() && tracker.confirmed());
    // If it is expected again, only its new session speaks for it.
    tracker.expect(target(&c, SessionId([5; 16]))).unwrap();
    assert_eq!(tracker.outcomes(3), counts(0, 3));
    assert!(!tracker.confirmed());
    tracker.forget(c.id());
    assert!(!tracker.confirmed());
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
fn the_outbox_sends_each_answer_once_and_the_latest_again_on_a_new_connection() {
    let [source, receiver] = [(); 2].map(|_| DeviceIdentity::generate().unwrap());
    let say = |outbox: &mut ReceiptOutbox, n, outcome, until| {
        let event = numbered(&source, n);
        let event = event.verify_with_trusted_key(&source.public_key()).unwrap();
        if let Some(answer) = outbox.next(&event.envelope_hash(), outcome) {
            let context = context(&event, &receiver);
            let receipt = SignedReceipt::sign(context, answer, &receiver).unwrap();
            outbox.record(&receipt, until);
        }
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
        let said = |r: &SignedReceipt| (r.context.event.sequence, r.answer.outcome);
        sent.iter().map(said).collect::<Vec<_>>()
    };
    let (buffered, applied) = (DeliveryOutcome::Buffered, DeliveryOutcome::Applied);
    let mut outbox = ReceiptOutbox::default();
    for _ in 0..2 {
        say(&mut outbox, 1, buffered, 100);
    }
    say(&mut outbox, 2, buffered, 100);
    // What did not fit is kept.
    assert_eq!(outcomes(&mut outbox, 1), [(1, buffered)]);
    assert_eq!(outcomes(&mut outbox, 9), [(2, buffered)]);
    assert_eq!(outcomes(&mut outbox, 9), []);
    say(&mut outbox, 1, applied, 500);
    say(&mut outbox, 1, skipped(SkipReason::Older), 500);
    assert_eq!(outcomes(&mut outbox, 9), [(1, applied)]);
    let waiting: Vec<_> = outbox.buffered().map(|c| c.event.sequence).collect();
    assert_eq!(waiting, [2]);
    // Lost and buffered again: the source has to hear of both.
    let failed = DeliveryOutcome::Failed;
    say(&mut outbox, 2, failed, 500);
    assert_eq!(outcomes(&mut outbox, 9), [(2, failed)]);
    say(&mut outbox, 2, buffered, 500);
    assert_eq!(outcomes(&mut outbox, 9), [(2, buffered)]);
    outbox.send_again();
    assert_eq!(outcomes(&mut outbox, 9), [(1, applied), (2, buffered)]);
    // A later receipt does not renew the time for the event.
    outbox.prune(100);
    assert!(outbox.is_empty());
    for n in 1..=MAX_REPORTED_EVENTS as u64 + 2 {
        say(&mut outbox, n, buffered, 100);
        assert!(outbox.len() <= MAX_REPORTED_EVENTS);
    }
    assert_eq!(outcomes(&mut outbox, 99)[0], (3, buffered));
    // One which is buffered goes last.
    let mut outbox = ReceiptOutbox::default();
    say(&mut outbox, 1, skipped(SkipReason::Older), 100);
    say(&mut outbox, 2, buffered, 100);
    for n in 3..=100 {
        say(&mut outbox, n, skipped(SkipReason::Older), 100);
        assert!(outbox.len() <= MAX_REPORTED_EVENTS);
    }
    let waiting: Vec<_> = outbox.buffered().map(|c| c.event.sequence).collect();
    assert_eq!(waiting, [2]);
    assert_eq!(outcomes(&mut outbox, 99)[1].0, 86);
}
#[test]
fn receipts_of_others_are_passed_once_on_each_link_and_never_come_back_for_good() {
    let [source, one, two] = [(); 3].map(|_| DeviceIdentity::generate().unwrap());
    let take = |passed: &mut PassedReceipts, by: &DeviceIdentity, n, answer, (link, until)| {
        let event = numbered(&source, n);
        let event = event.verify_with_trusted_key(&source.public_key()).unwrap();
        let receipt = SignedReceipt::sign(context(&event, by), answer, by).unwrap();
        let verified = receipt.verify_with_trusted_key(&by.public_key()).unwrap();
        let wire = receipt.to_wire();
        if !passed.knows(&receipt.context(), receipt.answer(), &wire, link) {
            passed.take(&verified, wire, link, until);
        }
    };
    let read = |passed: &mut PassedReceipts, link, reader: DeviceId, room| {
        let mut sent = Vec::new();
        loop {
            let send = |wire: Vec<u8>| {
                if sent.len() < room {
                    sent.push(SignedReceipt::from_wire(&wire).unwrap());
                    return Ok::<_, ()>(true);
                }
                Ok(false)
            };
            if passed.pass(link, reader, send) != Ok(Some(true)) {
                break;
            }
        }
        let said = |r: &SignedReceipt| (r.context.event.sequence, r.answer.outcome);
        sent.iter().map(said).collect::<Vec<_>>()
    };
    let (buffered, applied) = (DeliveryOutcome::Buffered, DeliveryOutcome::Applied);
    let [first, last] = [buffered, applied].map(Answer::first);
    let nobody = source.id();
    let mut passed = PassedReceipts::default();
    take(&mut passed, &one, 1, first, (1, 100));
    take(&mut passed, &two, 1, last, (2, 100));
    // Neither back nor to who has signed it.
    assert_eq!(read(&mut passed, 1, nobody, 9), [(1, applied)]);
    assert_eq!(read(&mut passed, 3, two.id(), 9), [(1, buffered)]);
    assert_eq!(read(&mut passed, 3, nobody, 0), []);
    assert_eq!(read(&mut passed, 3, nobody, 9), [(1, applied)]);
    assert_eq!(read(&mut passed, 3, nobody, 9), []);
    // The same one from another link, and then a later and an earlier answer.
    take(&mut passed, &one, 1, first, (4, 100));
    assert_eq!(read(&mut passed, 4, two.id(), 9), []);
    take(&mut passed, &one, 1, last, (3, 900));
    take(&mut passed, &one, 1, first, (4, 900));
    assert_eq!(read(&mut passed, 3, nobody, 9), []);
    assert_eq!(read(&mut passed, 4, two.id(), 9), [(1, applied)]);
    passed.send_again(4);
    assert_eq!(read(&mut passed, 4, two.id(), 9), [(1, applied)]);
    assert_eq!(read(&mut passed, 3, nobody, 9), []);
    // A later answer does not renew the time, and what has ended does not begin again.
    passed.prune(100);
    assert!(passed.is_empty());
    for n in [1, 2] {
        take(&mut passed, &one, n, last, (1, 200));
    }
    assert_eq!(read(&mut passed, 5, nobody, 9), [(2, applied)]);
    // One receiver only pushes out its own.
    take(&mut passed, &two, 2, last, (1, 200));
    for n in 3..100 {
        take(&mut passed, &one, n, last, (1, 200));
        assert!(passed.len() <= MAX_PASSED_EVENTS + 1);
    }
    // Whoever has signed fewer does not wait for all of those.
    let left = [96, 2, 97, 98, 99].map(|n| (n, applied));
    assert_eq!(read(&mut passed, 6, nobody, 9), left);
    take(&mut passed, &one, 95, last, (1, 200));
    take(&mut passed, &one, u64::MAX, last, (1, 200));
    take(&mut passed, &two, 3, last, (1, 200));
    assert_eq!(
        read(&mut passed, 6, nobody, 9),
        [(3, applied), (u64::MAX, applied)]
    );
    passed.forget(one.id());
    passed.send_again(6);
    assert_eq!(
        read(&mut passed, 6, nobody, 9),
        [(2, applied), (3, applied)]
    );
}
#[test]
fn own_receipts_are_passed_to_others_apart_from_the_source() {
    let [source, receiver] = [(); 2].map(|_| DeviceIdentity::generate().unwrap());
    let event = numbered(&source, 1);
    let event = event.verify_with_trusted_key(&source.public_key()).unwrap();
    let mut outbox = ReceiptOutbox::default();
    let say = |outbox: &mut ReceiptOutbox, outcome| {
        let answer = outbox.next(&event.envelope_hash(), outcome).unwrap();
        let receipt = SignedReceipt::sign(context(&event, &receiver), answer, &receiver);
        outbox.record(&receipt.unwrap(), 100);
    };
    let count = |outbox: &mut ReceiptOutbox, link: Option<usize>| {
        let mut count = 0;
        let send = |_| {
            count += 1;
            Ok::<_, ()>(true)
        };
        match link {
            Some(link) => assert!(outbox.pass(link, send).is_ok()),
            None => outbox.flush(send).unwrap(),
        }
        count
    };
    say(&mut outbox, DeliveryOutcome::Buffered);
    for (link, sent) in [
        (None, 1),
        (Some(1), 1),
        (Some(1), 0),
        (Some(2), 1),
        (None, 0),
    ] {
        assert_eq!(count(&mut outbox, link), sent, "{link:?}");
    }
    outbox.pass_again(1);
    for (link, sent) in [(Some(1), 1), (Some(2), 0), (None, 0)] {
        assert_eq!(count(&mut outbox, link), sent, "{link:?}");
    }
    say(&mut outbox, DeliveryOutcome::Applied);
    for (link, sent) in [(Some(1), 1), (Some(2), 1), (None, 1)] {
        assert_eq!(count(&mut outbox, link), sent, "{link:?}");
    }
}
#[test]
fn a_member_which_was_not_sent_the_event_is_expected_once_it_has_answered() {
    let [source, receiver] = [(); 2].map(|_| DeviceIdentity::generate().unwrap());
    let [event, other] = [1, 2].map(|n| numbered(&source, n));
    let verify = |event: &SignedTextEvent, outcome| {
        let event = event.verify_with_trusted_key(&source.public_key()).unwrap();
        let receipt = signed(&event, &receiver, outcome);
        receipt
            .verify_with_trusted_key(&receiver.public_key())
            .unwrap()
    };
    let verified = event.verify_with_trusted_key(&source.public_key()).unwrap();
    let mut tracker = DeliveryTracker::without_targets(&verified);
    let applied = verify(&event, DeliveryOutcome::Applied);
    assert!(tracker.observe(&applied).is_err());
    tracker.reached(&verify(&other, DeliveryOutcome::Applied));
    assert_eq!(tracker.progress().expected, 0);
    tracker.reached(&applied);
    assert_eq!(tracker.observe(&applied), Ok(ReceiptDecision::New));
    assert!(tracker.progress().complete());
    // What was said before its connection was closed stays its last word.
    tracker.withdraw(receiver.id());
    tracker.reached(&applied);
    assert!(tracker.observe(&applied).is_err());
    assert_eq!(tracker.outcomes(1).applied, 1);
}
/// It has said that it will never apply anything, so nobody has to wait for it.
#[test]
fn a_member_without_a_clipboard_is_counted_as_skipped_and_not_expected() {
    let [source, a, b] = [(); 3].map(|_| DeviceIdentity::generate().unwrap());
    let event = event(&source);
    let event = event.verify_with_trusted_key(&source.public_key()).unwrap();
    let says = |tracker: &mut DeliveryTracker, device: &DeviceIdentity, outcome| {
        let receipt = signed(&event, device, outcome);
        let receipt = receipt.verify_with_trusted_key(&device.public_key());
        assert_eq!(tracker.observe(&receipt.unwrap()), Ok(ReceiptDecision::New));
    };
    let mut tracker = DeliveryTracker::without_targets(&event);
    for device in [&a, &b] {
        let session = SESSION;
        let device = device.id();
        tracker
            .expect(ExpectedReceiver { device, session })
            .unwrap();
    }
    says(&mut tracker, &b, skipped(SkipReason::NoClipboard));
    let progress = |tracker: &DeliveryTracker| {
        let DeliveryProgress { expected, applied } = tracker.progress();
        (expected, applied, tracker.confirmed())
    };
    assert_eq!(progress(&tracker), (1, 0, false));
    says(&mut tracker, &a, DeliveryOutcome::Applied);
    assert_eq!(progress(&tracker), (1, 1, true));
    assert_eq!(tracker.is_applied(b.id()), Some(false));
    let counts = tracker.outcomes(2);
    assert_eq!((counts.applied, counts.skipped), (1, 1));
    // What the other one has said stays true after it has left. Alone it is no confirmation.
    tracker.withdraw(a.id());
    assert_eq!(progress(&tracker), (0, 0, true));
    tracker.forget(a.id());
    assert_eq!(progress(&tracker), (0, 0, false));
}
