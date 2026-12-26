//! How the receipts of a member come back to a source which it is not linked to, step by step. Device 1
//! is the source, the receiver or in between.
use super::asking::of_four;
use super::passing::*;
use super::receipts::{Counts, at_third, sign, sign_all};
use super::several::*;
use super::*;
use crate::events::EventContext;
use crate::receipts::{Answer, SkipReason};
use crate::transport::pilot::group::tests::append;

const APPLIED: DeliveryOutcome = DeliveryOutcome::Applied;
const BUFFERED: DeliveryOutcome = DeliveryOutcome::Buffered;
const OLDER: DeliveryOutcome = DeliveryOutcome::Skipped(SkipReason::Older);

pub(super) fn passed(frames: Vec<Frame>) -> Vec<Vec<u8>> {
    let frames = frames.into_iter();
    let passed = frames.filter(|(kind, _)| *kind == Kind::PassedReceipt);
    passed.map(|(_, bytes)| bytes).collect()
}
pub(super) fn pass_receipt(receipt: &[u8]) -> Frame {
    (Kind::PassedReceipt, receipt.to_vec())
}
/// Of device `seed` in this session for this event.
fn receipt_by(peer: PublicPeer, seed: u8, event: &SignedTextEvent, answer: Answer) -> Vec<u8> {
    let context = ReceiptContext {
        event: event.key(),
        membership: event.context().membership,
        envelope_hash: event.envelope_hash(),
        receiver: DeviceId::from_public_key(&peer.key),
        receiver_session: peer.session,
    };
    let receipt = SignedReceipt::sign(context, answer, &process(seed).identity);
    receipt.unwrap().to_wire()
}
pub(super) fn applied_by(peer: PublicPeer, seed: u8, event: &SignedTextEvent) -> Vec<u8> {
    receipt_by(peer, seed, event, Answer::first(APPLIED))
}
impl Steps<'_, '_> {
    fn waiting_receipts(&mut self, source: u8) -> usize {
        self.source(source).passed.len()
    }
}

/// Device 3 has lost its link to this device, and got the copy from device 2.
#[test]
fn the_source_counts_a_receipt_which_comes_through_another_member() {
    let _alone = alone();
    let mut records: Vec<Counts> = Vec::new();
    Steps::pass_on(|steps, b, c| {
        steps.loses(3);
        steps.local_copy("text");
        steps.pass_copy();
        let context = at_third(steps, c);
        let [buffered, applied] = &sign_all(c, context, &[BUFFERED, APPLIED])[..] else {
            unreachable!()
        };
        for (receipt, outcome) in [
            (buffered, BUFFERED),
            (buffered, BUFFERED),
            (applied, APPLIED),
            // Late, and about what is over.
            (buffered, APPLIED),
            (applied, APPLIED),
        ] {
            steps.gives(2, pass_receipt(receipt)).unwrap();
            assert_eq!(steps.told(), Some(outcome));
        }
        // It returns and is not sent the text again.
        let input = steps.meet_third_again(c.protocol.own());
        c.input = Box::new(Taken::from(input));
        assert!(
            steps
                .says(3, c)
                .iter()
                .all(|(kind, _)| *kind != Kind::Event)
        );
        assert!(steps.session.outgoing.is_some());
        let own = applied_by(
            b.protocol.own(),
            2,
            &steps.session.outgoing.as_ref().unwrap().event,
        );
        steps.gives(2, (Kind::Receipt, own)).unwrap();
        // Every member at the head has it.
        assert!(steps.session.outgoing.is_none());
        records = steps.deliveries();
    });
    // applied, buffered, skipped, failed, unconfirmed, later copies
    let expected = [[0, 1, 0, 0, 1, 0], [1, 0, 0, 0, 1, 0], [2, 0, 0, 0, 0, 0]];
    assert_eq!(records, expected);
}
#[test]
fn a_late_receipt_through_another_member_counts_for_a_replaced_copy() {
    let _alone = alone();
    Steps::pass_on(|steps, _, c| {
        steps.loses(3);
        steps.local_copy("replaced");
        steps.pass_copy();
        let receipt = sign(c, at_third(steps, c), OLDER);
        steps.local_copy("the latest one");
        steps.gives(2, pass_receipt(&receipt)).unwrap();
        assert_eq!(steps.deliveries(), [[0, 0, 1, 0, 1, 1]]);
        // One more TTL after the first, and no longer.
        let late = sign(c, at_third(steps, c), OLDER);
        pass(2 * u64::from(steps_ttl()) + 300);
        steps.session.publish(wire::now().unwrap()).unwrap();
        steps.gives(2, pass_receipt(&late)).unwrap();
        assert_eq!(steps.deliveries().len(), 1);
    });
}
/// It speaks for nobody but its signer, about one event, and only in its present session.
#[test]
fn a_receipt_which_does_not_belong_here_counts_for_nothing_and_a_forged_one_closes_the_link() {
    let _alone = alone();
    Steps::pass_on_in(of_four(), Version::Second, |steps, _, c| {
        steps.loses(3);
        steps.local_copy("text");
        steps.pass_copy();
        let right = at_third(steps, c);
        let own = steps.session.own.peer;
        type Change = fn(&mut ReceiptContext);
        let wrong: [(&str, Change); 5] = [
            ("another event", |c| c.event.sequence += 1),
            ("another hash", |c| c.envelope_hash = [9; 32]),
            ("another head", |c| c.membership = [9; 32]),
            ("another group", |c| c.event.group = [9; 32]),
            ("another session", |c| {
                c.receiver_session = SessionId([9; 16])
            }),
        ];
        for (what, change) in wrong {
            let mut context = right;
            change(&mut context);
            steps
                .gives(2, pass_receipt(&sign(c, context, APPLIED)))
                .unwrap();
            assert_eq!(steps.told(), None, "{what}");
        }
        // Of a stranger, of a member which was never met, and of this device itself.
        let event =
            SignedTextEvent::from_wire(&steps.session.outgoing.as_ref().unwrap().event.to_wire());
        let event = event.unwrap();
        for seed in [9, 4] {
            let receipt = applied_by(process(seed).public(), seed, &event);
            steps.gives(2, pass_receipt(&receipt)).unwrap();
        }
        steps
            .gives(2, pass_receipt(&applied_by(own, 1, &event)))
            .unwrap();
        assert!(steps.link_is_open(2));
        assert_eq!(steps.deliveries(), [] as [Counts; 0]);
        // Device 2 says it in the name of device 3.
        let forged = receipt_by(c.protocol.own(), 3, &event, Answer::first(BUFFERED));
        let signature = forged.len() - 64;
        let by_second = applied_by(process(2).public(), 2, &event);
        let forged = [&forged[..signature], &by_second[signature..]].concat();
        let result = steps.gives(2, pass_receipt(&forged));
        assert_eq!((result, steps.told()), (Err(Error::Frame), None));
        assert!(!steps.link_is_open(2));
    });
}

/// Device 2 is the source.
#[test]
fn a_receipt_goes_unchanged_to_its_source_and_only_there_while_that_is_linked() {
    let _alone = alone();
    Steps::pass_on_in(of_four(), Version::Second, |steps, b, c| {
        let away = steps.has_met_fourth();
        let event = made(b, 1, "text");
        let [first, second] =
            [(c.protocol.own(), 3), (away, 4)].map(|(peer, seed)| applied_by(peer, seed, &event));
        steps.gives(3, pass_receipt(&first)).unwrap();
        steps.gives(3, pass_receipt(&first)).unwrap();
        assert_eq!(passed(steps.says(2, b)), [first]);
        steps.gives(3, pass_receipt(&second)).unwrap();
        // Also while Idle, like everything else of others.
        steps.session.set_idle(true).unwrap();
        assert_eq!(passed(steps.says(2, b)), [second]);
        steps.session.set_idle(false).unwrap();
        assert_eq!(passed(steps.says(3, c)), [] as [Vec<u8>; 0]);
        // Whoever has brought it: the source is linked, so nobody else needs it.
        let event = made(b, 5, "text");
        steps
            .gives(2, pass_receipt(&applied_by(away, 4, &event)))
            .unwrap();
        assert_eq!(passed(steps.says(3, c)), [] as [Vec<u8>; 0]);
        // A buffered one which is applied later, twice in the wrong order.
        let event = made(b, 6, "next");
        let applied = applied_by(away, 4, &event);
        let buffered = receipt_by(away, 4, &event, Answer::first(BUFFERED));
        steps.gives(3, pass_receipt(&applied)).unwrap();
        steps.gives(3, pass_receipt(&buffered)).unwrap();
        assert_eq!(passed(steps.says(2, b)), [applied]);
        assert_eq!(passed(steps.says(2, b)), [] as [Vec<u8>; 0]);
    });
}
/// Device 4 is the source and away. Device 3 may be nearer to it.
#[test]
fn a_receipt_goes_to_everybody_else_while_its_source_is_away_and_again_on_a_new_connection() {
    let _alone = alone();
    Steps::pass_on_in(of_four(), Version::Second, |steps, b, c| {
        let away = steps.has_met_fourth();
        let event = steps.made_by(away, 4, 1, "text");
        let receipt = applied_by(b.protocol.own(), 2, &event);
        steps.gives(2, pass_receipt(&receipt)).unwrap();
        assert_eq!(passed(steps.says(3, c)), std::slice::from_ref(&receipt));
        assert_eq!(passed(steps.says(2, b)), [] as [Vec<u8>; 0]);
        // It comes back over a cycle.
        steps.gives(3, pass_receipt(&receipt)).unwrap();
        for _ in 0..3 {
            pass(1_000);
            assert_eq!(passed(steps.says(3, c)), [] as [Vec<u8>; 0]);
            assert_eq!(passed(steps.says(2, b)), [] as [Vec<u8>; 0]);
        }
        let again = |steps: &mut Steps, c: &mut Peer| {
            steps.loses(3);
            let input = steps.meet_third_again(c.protocol.own());
            c.input = Box::new(Taken::from(input));
            passed(steps.says(3, c))
        };
        assert_eq!(again(steps, c), std::slice::from_ref(&receipt));
        // Two TTLs after it came, wherever it still goes round.
        pass(2 * u64::from(steps_ttl()));
        assert_eq!(again(steps, c), [] as [Vec<u8>; 0]);
        steps.gives(3, pass_receipt(&receipt)).unwrap();
        assert_eq!(passed(steps.says(2, b)), [] as [Vec<u8>; 0]);
        assert_eq!(steps.waiting_receipts(4), 0);
    });
}
/// Device 4 is the source and away. Device 5 signs all the time, and device 2 once.
#[test]
fn receipts_of_one_member_neither_flood_others_nor_shut_out_theirs() {
    let _alone = alone();
    Steps::pass_on_in(members_up_to(5), Version::Second, |steps, b, c| {
        let away = steps.has_met_fourth();
        let flooding = process(5).public();
        let say = |frames: Vec<Frame>| -> Vec<DeviceId> {
            let receipts = passed(frames).into_iter();
            receipts
                .map(|bytes| SignedReceipt::from_wire(&bytes).unwrap().context().receiver)
                .collect()
        };
        let [second, fifth] = [2, 5].map(|seed| DeviceId::from_public_key(&members::key(seed)));
        let receipt = |steps: &Steps, peer, seed, clock| {
            let event = steps.made_by(away, 4, clock, "-");
            applied_by(peer, seed, &event)
        };
        for clock in 1..=4 {
            let receipt = receipt(steps, flooding, 5, clock);
            steps.gives(2, pass_receipt(&receipt)).unwrap();
        }
        let once = receipt(steps, b.protocol.own(), 2, 1);
        // Neither repetitions nor forgeries count for who has signed the true one.
        for _ in 0..50 {
            steps.gives(2, pass_receipt(&once)).unwrap();
        }
        let next = receipt(steps, b.protocol.own(), 2, 2);
        steps.gives(2, pass_receipt(&next)).unwrap();
        // They take turns.
        let expected = [fifth, second, fifth, second, fifth, fifth];
        assert_eq!(say(steps.says(3, c)), expected);
        let mut count = 4;
        for clock in 5..=100 {
            let receipt = receipt(steps, flooding, 5, clock);
            steps.gives(2, pass_receipt(&receipt)).unwrap();
            count += say(steps.says(3, c)).len();
        }
        assert_eq!(count, 16);
        for clock in 101..=300 {
            pass(10);
            let receipt = receipt(steps, flooding, 5, clock);
            steps.gives(2, pass_receipt(&receipt)).unwrap();
            count += say(steps.says(3, c)).len();
        }
        assert_eq!(count, 16 + 8);
        // What is beyond the limit is not even checked. Otherwise a forgery is found.
        let mut forged = receipt(steps, flooding, 5, 301);
        *forged.last_mut().unwrap() ^= 1;
        steps.gives(2, pass_receipt(&forged)).unwrap();
        pass(250);
        let result = steps.gives(2, pass_receipt(&forged));
        assert_eq!(result, Err(Error::Frame));
    });
}
/// Device 3 has collected old receipts of device 2 which this device has never seen, and sends them all
/// just before device 2 has something new to say about device 4.
#[test]
fn old_receipts_from_somebody_else_do_not_keep_back_a_new_one_from_its_signer() {
    let _alone = alone();
    Steps::pass_on_in(of_four(), Version::Second, |steps, b, c| {
        let away = steps.has_met_fourth();
        let signer = b.protocol.own();
        let receipt = |steps: &Steps, clock| {
            let event = steps.made_by(away, 4, clock, "-");
            applied_by(signer, 2, &event)
        };
        for clock in 1..=30 {
            let old = receipt(steps, clock);
            steps.gives(3, pass_receipt(&old)).unwrap();
        }
        // They have a limit as well: the last four of the first 16 are left.
        assert_eq!(steps.waiting_receipts(4), 4);
        let more = receipt(steps, 31);
        steps.gives(3, pass_receipt(&more)).unwrap();
        assert!(!passed(steps.says(3, c)).contains(&more));
        let new = receipt(steps, 32);
        steps.gives(2, pass_receipt(&new)).unwrap();
        assert_eq!(passed(steps.says(3, c)), [new]);
        // What the signer brings itself does not go on for ever either.
        let brought = (33..=100).filter(|clock| {
            let next = receipt(steps, *clock);
            steps.gives(2, pass_receipt(&next)).unwrap();
            passed(steps.says(3, c)) == [next]
        });
        assert_eq!(brought.count(), 15);
    });
}
/// Devices 2 and 4 are sources, and both away in the end.
#[test]
fn receipts_for_several_sources_take_turns_on_a_link() {
    let _alone = alone();
    Steps::pass_on_in(of_four(), Version::Second, |steps, b, c| {
        let away = steps.has_met_fourth();
        for clock in 1..=4 {
            let event = steps.made_by(away, 4, clock, "-");
            let receipt = applied_by(b.protocol.own(), 2, &event);
            steps.gives(2, pass_receipt(&receipt)).unwrap();
        }
        steps.loses(2);
        for clock in 1..=2 {
            let event = made(b, clock, "-");
            steps.session.event(steps.passed_on(), &event).unwrap();
        }
        let sources: Vec<_> = (passed(steps.says(3, c)).iter())
            .map(|bytes| {
                SignedReceipt::from_wire(bytes)
                    .unwrap()
                    .context()
                    .event
                    .source
            })
            .collect();
        assert_eq!(sources.len(), 6);
        assert!(
            sources[..4].windows(2).all(|two| two[0] != two[1]),
            "no turns"
        );
    });
}
/// Device 3 was away when the copy was made, got it from device 2 and is linked to its source by now.
#[test]
fn a_receipt_on_its_own_link_counts_as_well_if_the_source_has_not_sent_the_copy() {
    let _alone = alone();
    for idle in [false, true] {
        Steps::pass_on(|steps, _, c| {
            steps.loses(3);
            steps.local_copy("text");
            steps.pass_copy();
            let context = at_third(steps, c);
            if idle {
                steps.session.set_idle(true).unwrap();
                assert!(steps.session.outgoing.is_none());
            }
            let input = steps.meet_third_again(c.protocol.own());
            c.input = Box::new(Taken::from(input));
            let other = ReceiptContext {
                receiver_session: SessionId([9; 16]),
                ..context
            };
            for (context, count) in [(other, 0), (context, 1)] {
                let receipt = (Kind::Receipt, sign(c, context, APPLIED));
                steps.gives(3, receipt).unwrap();
                assert_eq!(steps.deliveries().len(), count);
            }
            assert_eq!(steps.deliveries(), [[1, 0, 0, 0, 1, 0]]);
            // Nor does the source send it after that.
            let said = steps.says(3, c);
            assert!(said.iter().all(|(kind, _)| *kind != Kind::Event));
        });
    }
}
#[test]
fn receipts_of_others_are_kept_only_where_they_can_be_of_use() {
    let _alone = alone();
    type Then<'a> = &'a dyn Fn(&mut Steps);
    let ends: [(&str, Then); 3] = [
        ("a new session of the source", &|steps| {
            steps.source(4).restarted();
        }),
        ("a new head", &|steps| steps.source(4).head_moved()),
        ("its signer was removed", &|steps| {
            let removed = DeviceId::from_public_key(&members::key(2));
            steps.source(4).passed.forget(removed);
        }),
    ];
    Steps::pass_on_in(of_four(), Version::Second, |steps, b, c| {
        let away = steps.has_met_fourth();
        let signer = b.protocol.own();
        let event = steps.made_by(away, 4, 1, "text");
        let receipt = applied_by(signer, 2, &event);
        for (what, end) in ends {
            steps.gives(2, pass_receipt(&receipt)).unwrap();
            assert_eq!(steps.waiting_receipts(4), 1);
            end(steps);
            assert_eq!(steps.waiting_receipts(4), 0, "{what}");
        }
        // For a session or a head which this device does not know, of who is no member, and about the own
        // event.
        let other = steps.made_by(process(4).public(), 4, 1, "text");
        let own = steps.made_by(signer, 2, 1, "text");
        let context = EventContext {
            membership: [9; 32],
            ..event.context()
        };
        let old = SignedTextEvent::sign(context, "text", &process(4).identity).unwrap();
        for receipt in [
            applied_by(signer, 2, &other),
            applied_by(signer, 2, &old),
            applied_by(process(9).public(), 9, &event),
            applied_by(signer, 2, &own),
        ] {
            steps.gives(3, pass_receipt(&receipt)).unwrap();
        }
        assert_eq!([2, 4].map(|seed| steps.waiting_receipts(seed)), [0, 0]);
        // A source with the first version could not read it.
        let at = steps.at(4);
        steps.session.peers.channels[at].version = Version::First;
        steps.gives(2, pass_receipt(&receipt)).unwrap();
        assert_eq!(steps.waiting_receipts(4), 0);
        // Whatever device 3 signs, it does not cost the receipts of others their place.
        steps.session.peers.channels[at].version = Version::Second;
        steps.gives(2, pass_receipt(&receipt)).unwrap();
        for sequence in 1..50 {
            let flood = steps.made_by(away, 4, sequence, "flood");
            let receipt = applied_by(c.protocol.own(), 3, &flood);
            steps.gives(3, pass_receipt(&receipt)).unwrap();
        }
        assert_eq!(steps.waiting_receipts(4), 1 + 4);
        assert!(steps.link_is_open(2) && steps.link_is_open(3));
    });
}

/// Device 3 was removed on a branch which this device does not follow, so its own head stays.
#[test]
fn receipts_of_a_member_removed_on_another_branch_are_not_passed_on() {
    let _alone = alone();
    let Mode::Group(history) = members_up_to(3) else {
        unreachable!()
    };
    Steps::pass_on_in(of_four(), Version::Second, |steps, b, c| {
        let away = steps.has_met_fourth();
        let event = steps.made_by(away, 4, 1, "text");
        for (seed, signer) in [(2, b.protocol.own()), (3, c.protocol.own())] {
            let receipt = applied_by(signer, seed, &event);
            steps.gives(seed, pass_receipt(&receipt)).unwrap();
        }
        assert_eq!(steps.waiting_receipts(4), 2);
        let head = steps.session.protocol.membership();
        let removal = members::remove(history.last().unwrap(), 2, 3);
        append(&steps.member, &[removal]);
        steps.session.follow(wire::now().unwrap()).unwrap();
        assert_eq!(steps.session.protocol.membership(), head);
        assert_eq!(steps.waiting_receipts(4), 1);
        // Device 2 is met again and told. Nor is another one taken from it, which it may have had from
        // before.
        let input = steps.meets(of_four(), 2, b.protocol.own());
        b.input = Box::new(Taken::from(input));
        let receipt = applied_by(c.protocol.own(), 3, &event);
        steps.gives(2, pass_receipt(&receipt)).unwrap();
        assert_eq!(steps.waiting_receipts(4), 1);
        assert_eq!(passed(steps.says(2, b)), [] as [Vec<u8>; 0]);
    });
}

/// Device 2 has made the event and is gone.
#[test]
fn an_own_receipt_goes_through_another_member_and_to_the_source_when_it_returns() {
    let _alone = alone();
    for second in [true, false] {
        Steps::pass_on(|steps, b, c| {
            let at = steps.at(3);
            if !second {
                steps.session.peers.channels[at].version = Version::First;
                steps.link(3).version = Version::First;
            }
            steps.loses(2);
            steps.session.set_idle(true).unwrap();
            let event = made(b, 1, "text");
            steps.session.event(steps.passed_on(), &event).unwrap();
            let said = |frames: Vec<Frame>| {
                let receipts = passed(frames).into_iter().map(|bytes| {
                    let receipt = SignedReceipt::from_wire(&bytes).unwrap();
                    let key = members::key(1);
                    let receipt = receipt.verify_with_trusted_key(&key).unwrap();
                    assert_eq!(receipt.context().envelope_hash, event.envelope_hash());
                    receipt.outcome()
                });
                receipts.collect::<Vec<_>>()
            };
            // Also while Idle, since it is its own.
            let expected = |outcome| if second { vec![outcome] } else { vec![] };
            assert_eq!(said(steps.says(3, c)), expected(BUFFERED));
            steps.session.set_idle(false).unwrap();
            assert_eq!(said(steps.says(3, c)), expected(APPLIED));
            assert_eq!(said(steps.says(3, c)), []);
            if second {
                steps.loses(3);
                let input = steps.meet_third_again(c.protocol.own());
                c.input = Box::new(Taken::from(input));
                assert_eq!(said(steps.says(3, c)), [APPLIED]);
            }
            // It waits for the source as well.
            let reports = &mut steps.source(2).reports;
            let mut waiting = 0;
            let count = |_| {
                waiting += 1;
                Ok::<_, ()>(false)
            };
            reports.flush(count).unwrap();
            assert_eq!(waiting, 1);
        });
    }
}
