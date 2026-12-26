//! A long text which this device or the peer has copied itself: it is offered and sent in pieces to who
//! understands that, and everybody else gets it as before.
use super::fetching::*;
use super::flood::event_made;
use super::passing::*;
use super::pieces::*;
use super::receipts::answers;
use super::several::*;
use super::*;
use crate::transport::{
    chunks::CHUNK_BYTES,
    offer::{Offer, Wish},
    pilot::group::tests::append,
};

const TTL_MS: u32 = 30_000;
const OLDER: DeliveryOutcome = DeliveryOutcome::Skipped(SkipReason::Older);
const EXPIRED: DeliveryOutcome = DeliveryOutcome::Skipped(SkipReason::Expired);

/// Copied text has to live as long as the test.
fn copied(wire: usize) -> &'static str {
    Box::leak(text_for(wire).into_boxed_str())
}
fn events(said: &[Frame]) -> Vec<Vec<u8>> {
    let events = said.iter().filter(|(kind, _)| *kind == Kind::Event);
    events.map(|(_, bytes)| bytes.clone()).collect()
}
impl Steps<'_, '_> {
    /// Both links are of the second version, and device 3 understands pieces.
    fn copies(test: impl FnOnce(&mut Steps, &mut Ends)) -> [Vec<Frame>; 2] {
        Self::run_for(TTL_MS, members_up_to(3), Version::Second, |steps, b, c| {
            pass(5_000);
            steps.gives(3, able()).unwrap();
            test(steps, &mut Ends { b, c });
        })
    }
    /// Text which is older than its TTL can still be from after the start of this session.
    fn lasts(&mut self, ends: &Ends) {
        pass(2 * u64::from(TTL_MS));
        self.is_sampled(2, ends.b);
        self.is_sampled(3, ends.c);
    }
    fn own(&self) -> Event {
        let out = self.session.outgoing.as_ref().unwrap();
        Arc::new(SignedTextEvent::from_wire(&out.event.to_wire()).unwrap())
    }
    /// The text is copied, and its regular time to leave has come.
    fn copies_long(&mut self, wire: usize) -> Event {
        self.local_copy(copied(wire));
        pass(send_holdback_ms(self.session.o));
        self.own()
    }
}

#[test]
fn an_own_text_is_offered_only_if_it_is_long_and_the_peer_understands_pieces() {
    let _alone = alone();
    for (size, in_pieces) in [
        (wire::MAX_FORWARD_BYTES, false),
        (wire::MAX_FORWARD_BYTES + 1, true),
        (LARGEST, true),
    ] {
        Steps::copies(|steps, ends| {
            steps.local_copy(copied(size));
            // Nobody hears of it before its time.
            let early = [steps.says(2, ends.b), steps.says(3, ends.c)];
            assert!(early.iter().all(Vec::is_empty), "{size}");
            assert!(!steps.session.outgoing.as_ref().unwrap().published);
            pass(send_holdback_ms(steps.session.o));
            let event = steps.own();
            let [older, able] = [steps.says(2, ends.b), steps.says(3, ends.c)];
            // A frame of any size, as before.
            assert!(events(&older) == [event.to_wire()] && passing(older).is_empty());
            if !in_pieces {
                assert!(events(&able) == [event.to_wire()] && passing(able).is_empty());
                return;
            }
            assert!(events(&able).is_empty() && passing(able) == [offer(&event)]);
            assert!(steps.session.outgoing.as_ref().unwrap().published);
            assert_eq!(steps.source(3).knows, event.context().lamport);
            // It is not sent twice a second, only offered again, until there is an answer.
            pass(1_900);
            assert!(steps.says(3, ends.c).is_empty());
            pass(100);
            assert!(passing(steps.says(3, ends.c)) == [offer(&event)]);
            steps.gives(3, fetch(1, &event, 0, size)).unwrap();
            let said = passing(steps.says(3, ends.c));
            let sent: usize = said.iter().map(|(_, bytes)| bytes.len() - 8).sum();
            assert!(sent == size && said.len() == size.div_ceil(CHUNK_BYTES));
            pass(3_000);
            assert!(steps.says(3, ends.c).is_empty());
        });
    }
}
#[test]
fn on_a_connection_of_the_first_version_nothing_has_changed() {
    let _alone = alone();
    let mode = members_up_to(3);
    let said = Steps::run_for(TTL_MS, mode, Version::First, |steps, b, c| {
        pass(5_000);
        let event = steps.copies_long(LARGEST);
        for (seed, end) in [(2, b), (3, c)] {
            let said = steps.says(seed, end);
            assert!(events(&said) == [event.to_wire()] && said.len() == 1);
        }
    });
    assert!(said.iter().flatten().all(|(kind, _)| (*kind as u8) < 8));
}
/// Each time a part of it has left.
#[test]
fn an_own_text_stops_before_the_next_piece() {
    let _alone = alone();
    let Mode::Group(more) = next(&members_up_to(3), |head| {
        members::join(head, members::OWNER, 4, false)
    }) else {
        unreachable!()
    };
    type Then<'a> = &'a dyn Fn(&mut Steps, &mut Ends, &Event);
    let receipt = |steps: &mut Steps, event: &Event, outcome| {
        let own = steps.session.protocol.receipt_context(event);
        let receiver = process(3);
        let at = steps.at(3);
        let known = steps.session.peers.channels[at].source.known.unwrap().0;
        let context = ReceiptContext {
            receiver: receiver.identity.id(),
            receiver_session: known.session,
            ..own
        };
        let answer = crate::receipts::Answer::first(outcome);
        let receipt = SignedReceipt::sign(context, answer, &receiver.identity);
        steps
            .gives(3, (Kind::Receipt, receipt.unwrap().to_wire()))
            .unwrap();
    };
    let cases: [(&str, Then, bool); 11] = [
        ("expired", &|_, _, _| pass(u64::from(TTL_MS)), true),
        (
            "a newer own one",
            &|steps, _, _| steps.local_copy("newer"),
            true,
        ),
        (
            "a newer long one",
            &|steps, _, _| {
                steps.copies_long(80_000);
            },
            true,
        ),
        (
            "a newer one of another member",
            &|steps, ends, event| {
                let newer = made(ends.b, event.context().lamport + 1, "newer");
                steps.gives(2, (Kind::Event, newer.to_wire())).unwrap();
                assert_eq!(steps.is_applied(), ["newer"]);
            },
            true,
        ),
        (
            "a newer one of another member while Idle",
            &|steps, ends, event| {
                steps.session.set_idle(true).unwrap();
                let newer = made(ends.b, event.context().lamport + 1, "newer");
                steps.gives(2, (Kind::Event, newer.to_wire())).unwrap();
            },
            true,
        ),
        (
            "the receiver has it from somebody else",
            &|steps, _, event| receipt(steps, event, DeliveryOutcome::Applied),
            true,
        ),
        (
            "the receiver has something newer",
            &|steps, _, event| receipt(steps, event, OLDER),
            true,
        ),
        (
            "the receiver does not need it",
            &|steps, _, event| steps.gives(3, answer(event, Wish::Have)).unwrap(),
            false,
        ),
        (
            "the head moves just now",
            &|steps, _, _| append(&steps.member, &more[more.len() - 1..]),
            false,
        ),
        (
            "the head has moved",
            &|steps, _, _| {
                append(&steps.member, &more[more.len() - 1..]);
                steps.session.follow(wire::now().unwrap()).unwrap();
            },
            false,
        ),
        (
            "the receiver was removed",
            &|steps, _, _| steps.remove_third(),
            false,
        ),
    ];
    for (what, then, told) in cases {
        Steps::copies(|steps, ends| {
            let event = steps.copies_long(1_000_000);
            assert!(ends.hears(steps, 3) == [offer(&event)]);
            steps.gives(3, fetch(1, &event, 0, 100)).unwrap();
            assert!(ends.hears(steps, 3) == [piece(1, 0, &event.to_wire()[..100])]);
            steps.gives(3, room(1, 1_000_000)).unwrap();
            then(steps, ends, &event);
            let said = ends.hears(steps, 3);
            let pieces = said.iter().filter(|(kind, _)| *kind == Kind::Chunk);
            let expected = told.then(|| end(1));
            assert!(pieces.eq(expected.as_slice()), "{what}");
        });
    }
}
/// The user copies and locks the screen. A short text has left by then.
#[test]
fn a_long_copy_which_has_begun_to_go_out_still_reaches_everybody_while_idle() {
    let _alone = alone();
    for ends_idle in [false, true] {
        Steps::copies(|steps, ends| {
            steps.gives(2, able()).unwrap();
            steps.loses(2);
            let event = steps.copies_long(300_000);
            assert!(ends.hears(steps, 3) == [offer(&event)]);
            steps.gives(3, fetch(1, &event, 0, 100)).unwrap();
            ends.hears(steps, 3);
            steps.session.set_idle(true).unwrap();
            // Its receiver gets the rest, and is asked for nothing new.
            steps.gives(3, room(1, 300_000)).unwrap();
            if ends_idle {
                steps.session.set_idle(false).unwrap();
            }
            let said = ends.hears(steps, 3);
            let sent = said.iter().map(|(_, bytes)| bytes.len() - 8);
            assert_eq!(sent.sum::<usize>(), 300_000 - 100);
            // It is still offered again, like before, until its TTL.
            let input = steps.meet_third_again(ends.c.protocol.own());
            ends.c.input = Box::new(Taken::from(input));
            steps.gives(3, able()).unwrap();
            assert!(ends.hears(steps, 3) == [offer(&event)]);
            pass(u64::from(TTL_MS));
            steps.gives(3, fetch(1, &event, 0, 100)).unwrap();
            assert!(ends.hears(steps, 3) == [end(1)]);
            assert!(steps.session.outgoing.is_none() && steps.session.slot.is_none());
        });
    }
}
/// Nobody has heard of it before Idle, or it needs no time to go out.
#[test]
fn nothing_new_goes_out_while_idle() {
    let _alone = alone();
    // Not offered yet.
    Steps::copies(|steps, ends| {
        steps.local_copy(copied(300_000));
        steps.session.set_idle(true).unwrap();
        pass(1_000);
        assert!(steps.says(3, ends.c).is_empty() && steps.says(2, ends.b).is_empty());
        assert!(steps.session.outgoing.is_none());
    });
    // Device 2 gets all of it in one frame, which is not repeated any more. Neither is a short one.
    for size in [300_000, 1_000] {
        Steps::copies(|steps, ends| {
            let event = steps.copies_long(size);
            assert!(events(&steps.says(2, ends.b)) == [event.to_wire()]);
            let first = steps.says(3, ends.c);
            assert_eq!(events(&first).is_empty(), size > 65_536);
            for idle in [true, false] {
                steps.session.set_idle(idle).unwrap();
                pass(1_000);
                assert!(events(&steps.says(2, ends.b)).is_empty(), "{size}");
                assert!(events(&steps.says(3, ends.c)).is_empty(), "{size}");
            }
            assert_eq!(steps.session.outgoing.is_some(), size > 65_536);
            // The next copy takes its place.
            steps.local_copy("newer");
            assert_eq!(steps.session.copies, 2);
        });
    }
}
/// As for every other text of before.
#[test]
fn an_own_text_is_not_offered_to_who_was_not_there_when_it_was_copied() {
    let _alone = alone();
    Steps::copies(|steps, ends| {
        let event = steps.copies_long(80_000);
        assert!(ends.hears(steps, 3) == [offer(&event)]);
        for (theirs, again) in [(ends.c.protocol.own(), true), (process(3).public(), false)] {
            let input = steps.meet_third_again(theirs);
            ends.c.input = Box::new(Taken::from(input));
            steps.gives(3, able()).unwrap();
            let expected = again.then(|| offer(&event));
            assert!(ends.hears(steps, 3) == Vec::from_iter(expected));
        }
    });
}
/// It would repeat a short one until it hears that.
#[test]
fn a_source_hears_what_became_of_a_text_which_nobody_fetches() {
    let _alone = alone();
    Steps::copies(|steps, ends| {
        steps.lasts(ends);
        let at =
            |c: &Peer, clock, created| Offer::of(&event_made(c, clock, &text_for(80_000), created));
        let now = wire::now().unwrap();
        // The first one is older than what wins here, and the source has not known that.
        let winner = made(ends.b, 7, "of device 2");
        steps.gives(2, (Kind::Event, winner.to_wire())).unwrap();
        let older = at(ends.c, 5, now - 1_000);
        steps.gives(3, (Kind::Offer, older.to_wire())).unwrap();
        assert_eq!(steps.source(3).copied, 5);
        let said = ends.hears(steps, 3);
        assert!(said.contains(&offer(&winner)), "it needs that one");
        assert!(steps.source(3).behind && steps.source(3).announced.is_empty());
        // Too old, and one which is offered for so long that it becomes too old.
        let expired = at(ends.c, 8, now - u64::from(TTL_MS) - 200);
        steps.gives(3, (Kind::Offer, expired.to_wire())).unwrap();
        ends.hears(steps, 3);
        let wanted = at(ends.c, 9, now - 20_000);
        steps.gives(3, (Kind::Offer, wanted.to_wire())).unwrap();
        assert!(ends.asked(steps, 3).is_some());
        assert_eq!(steps.source(3).announced, [wanted]);
        // What the source says about its clock counts at once.
        assert_eq!(steps.session.clock(), 9);
        steps.gives(3, end(1)).unwrap();
        for _ in 0..12 {
            ends.hears(steps, 3);
            pass(1_000);
        }
        assert!(steps.source(3).announced.is_empty());
        assert!(steps.link_is_open(3));
    });
}
#[test]
fn those_receipts_say_why() {
    let _alone = alone();
    let mut told = Vec::new();
    Steps::copies(|steps, ends| {
        steps.lasts(ends);
        let now = wire::now().unwrap();
        let text = text_for(80_000);
        let winner = made(ends.b, 7, "of device 2");
        steps.gives(2, (Kind::Event, winner.to_wire())).unwrap();
        for (clock, age) in [
            (5, 1_000),
            (6, u64::from(TTL_MS) + 200),
            (8, u64::from(TTL_MS) + 200),
        ] {
            let offered = Offer::of(&event_made(ends.c, clock, &text, now - age));
            // Repeated, as long as it has no answer.
            for _ in 0..2 {
                steps.gives(3, (Kind::Offer, offered.to_wire())).unwrap();
                told.extend(answers(&steps.says(3, ends.c)));
            }
        }
        // While a copy can still be taken back, nobody can say that something is older than that.
        steps.local_copy("not sent yet");
        let own = steps.own().context().lamport;
        let offered = Offer::of(&event_made(ends.c, own - 1, &text, now - 1_000));
        steps.gives(3, (Kind::Offer, offered.to_wire())).unwrap();
        assert!(answers(&steps.says(3, ends.c)).is_empty());
        pass(send_holdback_ms(steps.session.o));
        told.extend(answers(&steps.says(3, ends.c)));
        assert_eq!(told.pop(), Some((own - 1, OLDER)));
    });
    assert_eq!(told, [(5, OLDER), (6, OLDER), (8, EXPIRED)]);
}
/// Most texts which are never fetched are replaced by the next copy on the same device.
#[test]
fn a_source_hears_that_a_long_text_was_older_than_its_next_one() {
    let _alone = alone();
    for next_size in [1_000, 90_000] {
        for (asked, used_up) in [(true, false), (false, true)] {
            Steps::copies(|steps, ends| {
                let mut clock = 0;
                if used_up {
                    // Two large ones, so that the next one has to wait before it is fetched.
                    for _ in 0..2 {
                        clock += 1;
                        let event = long(ends.c, clock, 1_100_000);
                        steps.gives(3, offer(&event)).unwrap();
                        let (number, _) = ends.asked(steps, 3).unwrap();
                        steps.finishes(ends, 3, number, &event, 0);
                    }
                    steps.says(3, ends.c);
                }
                clock += 1;
                let replaced = long(ends.c, clock, 1_100_000);
                steps.gives(3, offer(&replaced)).unwrap();
                assert_eq!(ends.asked(steps, 3).is_some(), asked);
                let hash = replaced.envelope_hash();
                assert!(steps.source(3).reports.next(&hash, OLDER).is_some());
                let next = long(ends.c, clock + 1, next_size);
                if next_size > 65_536 {
                    steps.gives(3, offer(&next)).unwrap();
                    let (number, _) = ends.asked(steps, 3).unwrap();
                    steps.finishes(ends, 3, number, &next, 0);
                } else {
                    steps.gives(3, (Kind::Event, next.to_wire())).unwrap();
                }
                steps.says(3, ends.c);
                // That was said, and could only be followed by the word that it was applied.
                let reports = &steps.source(3).reports;
                let what = format!("{next_size}, asked: {asked}");
                assert!(reports.next(&hash, OLDER).is_none(), "{what}");
                assert!(
                    reports.next(&hash, DeliveryOutcome::Applied).is_some(),
                    "{what}"
                );
                assert!(steps.source(3).announced.is_empty());
            });
        }
    }
}
/// As with events which it sends.
#[test]
fn a_flood_of_offers_gets_a_limited_number_of_receipts() {
    let _alone = alone();
    let mut told = 0;
    Steps::copies(|steps, ends| {
        let winner = made(ends.b, 5_000, "of device 2");
        steps.gives(2, (Kind::Event, winner.to_wire())).unwrap();
        let first = Offer::of(&long(ends.c, 1, 80_000));
        for number in 1..=300 {
            let offered = Offer {
                sequence: number,
                lamport: number,
                hash: [number as u8; 32],
                ..first
            };
            steps.gives(3, (Kind::Offer, offered.to_wire())).unwrap();
            told += answers(&steps.says(3, ends.c)).len();
            assert!(steps.source(3).announced.len() <= 8);
            pass(10);
        }
        assert!(steps.link_is_open(3));
    });
    // Five at once and two each second.
    assert_eq!(told, 5 + 5);
}
/// It could say the same in its hello or with the event itself.
#[test]
fn an_offer_of_the_source_itself_which_cannot_be_true_closes_its_link() {
    let _alone = alone();
    type Change = fn(&mut Offer, u64);
    let cases: [(&str, Change, bool); 4] = [
        ("true", |_, _| {}, true),
        (
            "a clock for later",
            |o, ceiling| o.lamport = ceiling + 1,
            true,
        ),
        ("an absurd clock", |o, _| o.lamport = u64::MAX, false),
        (
            "another session",
            |o, _| o.session = SessionId([9; 16]),
            false,
        ),
    ];
    for (what, change, open) in cases {
        Steps::copies(|steps, ends| {
            let mut offered = Offer::of(&long(ends.c, 1, 80_000));
            change(&mut offered, steps.session.own.wall.ceiling());
            let result = steps.gives(3, (Kind::Offer, offered.to_wire()));
            assert_eq!(result.is_ok(), open, "{what}");
            assert_eq!((steps.link_is_open(2), steps.link_is_open(3)), (true, open));
            let asks = open && ends.asked(steps, 3).is_some();
            assert_eq!(asks, what == "true", "{what}");
            let clock = steps.session.clock();
            assert_eq!(clock, u64::from(what == "true"), "{what}");
        });
    }
}
/// That is no fault, unlike for somebody who passes on what others have made.
#[test]
fn a_source_which_copies_something_newer_in_between_is_asked_for_that_at_once() {
    let _alone = alone();
    Steps::copies(|steps, ends| {
        steps.gives(2, able()).unwrap();
        let first = long(ends.c, 1, 1_000_000);
        steps.gives(3, offer(&first)).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((1, 0)));
        steps.sends(3, 1, &first, (0, CHUNK_BYTES)).unwrap();
        // Device 2 has it and could go on, but nobody needs it any more.
        steps.gives(2, offer(&first)).unwrap();
        let second = long(ends.c, 2, 900_000);
        steps.gives(3, offer(&second)).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((2, 0)));
        assert!(ends.hears(steps, 2) == [answer(&first, Wish::Have)]);
        assert_eq!(steps.downloads(), 1);
        steps.gives(2, offer(&second)).unwrap();
        pass(2_000);
        assert_eq!(ends.asked(steps, 2), None, "one supplier is enough");
        steps.finishes(ends, 3, 2, &second, 0);
        assert!(steps.has_applied(&second));
    });
}
/// Its source does not send it a second time by itself.
#[test]
fn a_fetched_text_waits_for_an_own_copy_which_was_never_shown() {
    let _alone = alone();
    let id = |seed| DeviceId::from_public_key(&members::key(seed));
    assert!(id(3) > id(1));
    Steps::copies(|steps, ends| {
        for seed in [2, 3] {
            let at = steps.at(seed);
            steps.session.peers.channels[at].since = u64::MAX;
        }
        steps.local_copy("never shown");
        let own = steps.own().context();
        let event = long(ends.c, own.lamport, 80_000);
        steps.gives(3, offer(&event)).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((1, 0)));
        steps.finishes(ends, 3, 1, &event, 0);
        assert_eq!(steps.is_applied(), [""; 0]);
        assert!(steps.remembered(3).held);
        assert!(ends.hears(steps, 3).is_empty());
    });
}
/// The event of the other one is about to be ordered against it.
#[test]
fn a_long_copy_is_offered_early_if_its_place_in_the_order_is_needed() {
    let _alone = alone();
    Steps::copies(|steps, ends| {
        steps.session.stated = 5;
        steps.local_copy(copied(80_000));
        let own = steps.own();
        let event = made(ends.b, own.context().lamport - 1, "older");
        steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
        assert!(steps.session.outgoing.as_ref().unwrap().published);
        assert!(ends.hears(steps, 3) == [offer(&own)]);
        assert_eq!(steps.is_applied(), [""; 0]);
    });
}
/// The word that it is ready would let the peer send its texts in one frame.
#[test]
fn a_device_which_could_not_say_what_it_understands_is_not_ready_yet() {
    let _alone = alone();
    Steps::copies(|steps, ends| {
        let at = steps.at(3);
        steps.is_sampled(3, ends.c);
        let channel = &mut steps.session.peers.channels[at];
        (channel.said_abilities, channel.sent_ready) = (false, false);
        channel.link.as_ref().unwrap().refuses.set(1);
        let now = wire::now().unwrap();
        steps.session.greet(at, now).unwrap();
        let channel = &steps.session.peers.channels[at];
        assert!(!channel.said_abilities && !channel.sent_ready);
        let mut kinds = Vec::new();
        while !steps.session.peers.channels[at].sent_ready {
            steps.session.greet(at, now).unwrap();
        }
        while kinds.last() != Some(&Kind::Ready) {
            kinds.push(ends.c.read().unwrap().0);
        }
        assert_eq!(kinds, [Kind::Abilities, Kind::Ready]);
    });
}
/// The place for a message can be taken by the word that there is more room. Without the reply the peer
/// would send no text for a second.
#[test]
fn a_clock_reply_which_finds_no_room_is_sent_as_soon_as_there_is_some() {
    let _alone = alone();
    Steps::copies(|steps, ends| {
        let session = ends.c.session;
        let probe = ends.c.protocol.start_probe(&session).unwrap();
        steps.link(3).refuses.set(1);
        steps
            .gives(3, (Kind::Request, probe.request().to_wire()))
            .unwrap();
        let at = steps.at(3);
        assert!(steps.session.peers.channels[at].reply.is_some());
        steps.session.greet(at, wire::now().unwrap()).unwrap();
        let (kind, bytes) = ends.c.read().unwrap();
        assert_eq!(kind, Kind::Reply);
        let reply = ClockReply::from_wire(&bytes).unwrap();
        let sample = ends.c.protocol.finish_probe(probe, &reply, &session);
        assert!(sample.is_ok() && steps.session.peers.channels[at].reply.is_none());
        // Not twice, and not on the next connection.
        let said = steps.says(3, ends.c);
        assert!(said.iter().all(|(kind, _)| *kind != Kind::Reply));
        steps.session.peers.channels[at].reply = Some(bytes);
        steps.loses(3);
        assert!(steps.session.peers.channels[at].reply.is_none());
    });
}
/// Before a peer can send anything. One which does not say it gets every text in one frame.
#[test]
fn a_device_says_that_it_understands_pieces_before_it_is_ready() {
    let _alone = alone();
    let relay = Harness::new();
    let mode = members_up_to(3);
    let a = start_with(&mode, 1, &relay, PATIENT);
    let end =
        ApprovedPair::in_group_up_to(2, process(3).identity, members::group(), members::key(1));
    let (mut c, _guard) = Peer::dial(&end.unwrap(), &mode, 3, &relay);
    assert_eq!(c.version, Version::Second);
    let mut kinds = Vec::new();
    while kinds.last() != Some(&Kind::Ready) {
        let (kind, bytes) = c.read().unwrap();
        if kind == Kind::Request {
            let reply = c.protocol.clock_reply(&bytes, &c.session).unwrap();
            wire::send(&mut c.output, Kind::Reply, &reply).unwrap();
        }
        if kind == Kind::Abilities {
            assert_eq!(bytes, able().1);
        }
        kinds.push(kind);
    }
    let said = kinds.iter().filter(|kind| **kind == Kind::Abilities);
    assert_eq!(said.count(), 1);
    drop(c);
    stop_all([a]);
}

const LASTING: How = How {
    ttl: Some(10_000),
    ..PATIENT
};
/// Waits for real devices while time is moved by hand. It passes ten times as slowly then, or a slow
/// computer would use up the TTL.
fn slowly(device: &Device, done: impl Fn(&Device) -> bool) {
    for _ in 0..1_000 {
        if done(device) {
            return;
        }
        pass(5);
        thread::sleep(Duration::from_millis(50));
    }
    panic!("the long text never came: {:#?}", device.records());
}
/// Real devices over a relay. Device 4 is of an older build which knows only the first version.
#[test]
fn a_text_of_the_greatest_length_reaches_everybody_and_no_link_is_lost() {
    let _alone = alone();
    let relay = Harness::new();
    let mode = members_up_to(4);
    let devices: Vec<_> = (1..=4)
        .map(|seed| {
            let how = How {
                first_version_only: seed == 4,
                ..LASTING
            };
            start_with(&mode, seed, &relay, how)
        })
        .collect();
    devices.iter().for_each(|device| device.wait_ready_links(3));
    let time = scenario::by_hand();
    for (from, size) in [(0, LARGEST), (3, 2_000_000)] {
        let text = copied(size);
        devices[from].copy(text);
        for device in &devices {
            slowly(device, |device| device.content() == text);
        }
        slowly(&devices[from], |d| {
            d.confirmations().last() == Some(&(3, 3))
        });
    }
    drop(time);
    assert!(devices.iter().all(|device| device.lost_links() == 0));
    let applied = devices.iter().map(|d| d.count("local_applied"));
    assert_eq!(applied.collect::<Vec<_>>(), [1, 2, 2, 1]);
    stop_all(devices);
}
/// Device 2 passes it on once it has all of it.
#[test]
fn a_long_text_goes_through_another_member() {
    let _alone = alone();
    let relay = Harness::new();
    let devices = start_all_with(3, &relay, LASTING);
    // By a retained clock sample a text made right after the quiet period could be from before it.
    pass(3_000);
    let [a, b, c] = &devices[..] else {
        unreachable!()
    };
    for (device, other) in [(a, 3), (c, 1)] {
        device.cuts.lock().unwrap().insert(members::key(other));
        device.wait_ready_links(1);
    }
    let time = scenario::by_hand();
    let text = copied(3_000_000);
    a.copy(text);
    for device in [b, c] {
        slowly(device, |device| device.content() == text);
    }
    slowly(a, |a| a.deliveries().last() == Some(&[2, 0, 0, 0, 0, 0]));
    drop(time);
    let lost = devices.iter().map(Device::lost_links);
    assert_eq!(lost.collect::<Vec<_>>(), [1, 0, 1]);
    stop_all(devices);
}
