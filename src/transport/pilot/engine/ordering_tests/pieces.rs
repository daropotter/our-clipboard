//! How a long text passes in pieces, step by step. Device 1 is the one which is looked at. Time passes
//! only as a test says, and nothing depends on how fast frames are written.
use super::passing::*;
use super::several::*;
use super::*;
use crate::events::TEXT_EVENT_WIRE_OVERHEAD;
use crate::text::MAX_TEXT_BYTES;
use crate::transport::chunks::{CHUNK_BYTES, CHUNKS, Chunk, Fetch, Room, hash_of};
use crate::transport::{offer::Wish, pilot::group::tests::append};

pub(super) const LARGEST: usize = MAX_TEXT_BYTES + TEXT_EVENT_WIRE_OVERHEAD;
/// Text of an event which has so many bytes on the wire. No two pieces of it are the same.
pub(super) fn text_for(wire: usize) -> String {
    let length = wire - TEXT_EVENT_WIRE_OVERHEAD;
    let mut text = String::with_capacity(length + 8);
    for n in 0.. {
        if text.len() >= length {
            break;
        }
        text += &format!("{n:07} ");
    }
    text.truncate(length);
    text
}
pub(super) fn long(peer: &Peer, clock: u64, wire: usize) -> Event {
    let event = made(peer, clock, &text_for(wire));
    assert_eq!(event.to_wire().len(), wire);
    event
}
pub(super) fn able() -> Frame {
    (Kind::Abilities, CHUNKS.to_be_bytes().to_vec())
}
/// Asks for the event, of which so many bytes are said to be there already.
pub(super) fn fetch(number: u32, event: &SignedTextEvent, from: usize, room: usize) -> Frame {
    let part = (from as u32, hash_of(&event.to_wire()[..from]));
    let fetch = Fetch {
        number,
        hash: event.envelope_hash(),
        room: room as u32,
        piece: CHUNK_BYTES as u32,
        parts: Vec::from_iter((from > 0).then_some(part)),
    };
    (Kind::Fetch, fetch.to_wire())
}
pub(super) fn room(number: u32, until: usize) -> Frame {
    let (until, piece) = (until as u32, CHUNK_BYTES as u32);
    let room = Room {
        number,
        until,
        piece,
    };
    (Kind::Room, room.to_wire())
}
pub(super) fn piece(number: u32, offset: usize, bytes: &[u8]) -> Frame {
    let offset = offset as u32;
    let piece = Chunk {
        number,
        offset,
        bytes,
    };
    (Kind::Chunk, piece.to_wire())
}
/// The word that no more will come.
pub(super) fn end(number: u32) -> Frame {
    piece(number, 0, &[])
}
/// The frame which carries this part of the event.
fn part(number: u32, event: &SignedTextEvent, from: usize, to: usize) -> Frame {
    piece(number, from, &event.to_wire()[from..to])
}
/// Failing with a megabyte of text in the message helps nobody.
fn same(said: &[Frame], expected: &[Frame], what: &str) {
    let short = |frames: &[Frame]| {
        let head =
            |(kind, bytes): &Frame| (*kind, bytes.len(), bytes[..bytes.len().min(8)].to_vec());
        frames.iter().map(head).collect::<Vec<_>>()
    };
    assert_eq!(short(said), short(expected), "{what}");
    assert!(said == expected, "{what}: another text");
}
impl Steps<'_, '_> {
    fn is_sending(&self, seed: u8) -> bool {
        let channel = &self.session.peers.channels[self.at(seed)];
        channel.exchange.is_sending()
    }
}
/// Device 2 has made an event of this size, and device 3 is told of it in the way which it understands.
fn holds_long(steps: &mut Steps, b: &Peer, wire: usize) -> Event {
    steps.gives(3, able()).unwrap();
    let event = long(b, 1, wire);
    steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
    assert_eq!(steps.is_applied().len(), 1);
    event
}

#[test]
fn a_text_which_needs_more_than_one_frame_is_sent_in_pieces_and_no_other_one() {
    let _alone = alone();
    let whole = wire::MAX_FORWARD_BYTES;
    for size in [whole, whole + 1, 1_000_000, LARGEST] {
        Steps::pass_on(|steps, b, c| {
            let event = holds_long(steps, b, size);
            same(&passing(steps.says(3, c)), &[offer(&event)], "offer");
            if size == whole {
                steps.gives(3, answer(&event, Wish::Want)).unwrap();
                same(&passing(steps.says(3, c)), &[forward(&event)], "in one");
                return;
            }
            // One frame could not carry it, so this is no way to ask for it.
            steps.gives(3, answer(&event, Wish::Want)).unwrap();
            same(&passing(steps.says(3, c)), &[], "asked for in one");
            assert!(steps.link_is_open(3));
            steps.gives(3, fetch(1, &event, 0, size)).unwrap();
            let expected: Vec<_> = (0..size)
                .step_by(CHUNK_BYTES)
                .map(|from| part(1, &event, from, size.min(from + CHUNK_BYTES)))
                .collect();
            assert_eq!(steps.source(3).knows, 0);
            same(&passing(steps.says(3, c)), &expected, "all of it");
            assert_eq!(steps.source(3).knows, 1);
            pass(3_000);
            same(&passing(steps.says(3, c)), &[], "after it");
        });
    }
}
/// Whoever does not say it is of an older build, which would not answer and not be hurt either.
#[test]
fn a_long_text_is_offered_only_to_who_understands_pieces() {
    let _alone = alone();
    let size = wire::MAX_FORWARD_BYTES + 1;
    Steps::pass_on(|steps, b, c| {
        let event = long(b, 1, size);
        steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
        same(&passing(steps.says(3, c)), &[], "not said");
        // Something which a later build may understand.
        steps.gives(3, (Kind::Abilities, vec![0, 0, 0, 2])).unwrap();
        same(&passing(steps.says(3, c)), &[], "something else");
        steps.gives(3, (Kind::Abilities, vec![255; 4])).unwrap();
        same(&passing(steps.says(3, c)), &[offer(&event)], "said");
        // That holds for one connection.
        let input = steps.meet_third_again(c.protocol.own());
        c.input = Box::new(Taken::from(input));
        same(&passing(steps.says(3, c)), &[], "a new connection");
        steps.gives(3, able()).unwrap();
        same(&passing(steps.says(3, c)), &[offer(&event)], "said again");
    });
}
#[test]
fn a_piece_is_sent_only_where_there_is_room_for_it() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        let event = holds_long(steps, b, 1_000_000);
        steps.says(3, c);
        // The first part has come from somebody else.
        steps.gives(3, fetch(1, &event, 100_000, 10_000)).unwrap();
        same(
            &passing(steps.says(3, c)),
            &[part(1, &event, 100_000, 110_000)],
            "the rest",
        );
        for (number, until, expected) in [
            (1, 110_000, None),
            (2, 200_000, None),
            (1, 110_001, Some(110_001)),
        ] {
            steps.gives(3, room(number, until)).unwrap();
            let expected = expected.map(|to| part(1, &event, 110_000, to));
            same(&passing(steps.says(3, c)), expected.as_slice(), "more room");
        }
        // Another request takes the place of the first one. This part is not of the same event.
        let (kind, mut bytes) = fetch(2, &event, 100_000, 5_000);
        *bytes.last_mut().unwrap() ^= 1;
        steps.gives(3, (kind, bytes)).unwrap();
        same(
            &passing(steps.says(3, c)),
            &[part(2, &event, 0, 5_000)],
            "from the start",
        );
        steps.gives(3, room(1, 1_000_000)).unwrap();
        same(&passing(steps.says(3, c)), &[], "room for the old request");
        // Members can take turns, so it is asked again, but not for ever.
        for number in 3..=12 {
            steps.gives(3, fetch(number, &event, 0, 5_000)).unwrap();
            let expected = [part(number, &event, 0, 5_000)];
            same(&passing(steps.says(3, c)), &expected, "once more");
        }
        steps.gives(3, fetch(13, &event, 0, 5_000)).unwrap();
        same(&passing(steps.says(3, c)), &[end(13)], "too often");
        steps.gives(3, room(12, 1_000_000)).unwrap();
        same(&passing(steps.says(3, c)), &[], "given up");
        // Nobody has offered this one.
        steps
            .gives(3, fetch(14, &long(b, 9, 70_000), 0, 5_000))
            .unwrap();
        same(&passing(steps.says(3, c)), &[end(14)], "unknown");
        assert!(steps.link_is_open(3));
        for kind in [Kind::Fetch, Kind::Room, Kind::Abilities] {
            assert_eq!(steps.gives(3, (kind, vec![1])), Err(Error::Frame));
            assert!(steps.link_is_open(2) && !steps.link_is_open(3));
            steps.meet_third_again(c.protocol.own());
        }
    });
}
/// All of it twice, however it was asked for.
#[test]
fn a_text_is_not_sent_more_than_twice_on_one_connection() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        let event = holds_long(steps, b, 300_000);
        steps.says(3, c);
        let mut sent = Vec::new();
        for number in 1..=4 {
            steps.gives(3, fetch(number, &event, 0, 290_000)).unwrap();
            let said = passing(steps.says(3, c));
            let bytes = said.iter().map(|(_, bytes)| bytes.len() - 8);
            sent.push((bytes.sum::<usize>(), said.last() == Some(&end(number))));
        }
        // It is told as soon as there will be no more.
        let expected = [
            (290_000, false),
            (290_000, false),
            (20_000, true),
            (0, true),
        ];
        assert_eq!(sent, expected);
    });
}
/// The last piece waits behind the one before, which the connection does not take yet. A message would
/// go before it, and then the peer would hear of the next text before it has all of this one.
#[test]
fn a_new_offer_does_not_overtake_the_last_piece() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        let event = long(b, 1, 2 * CHUNK_BYTES);
        steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
        // Nobody reads there for now.
        let input = steps.meet_third_again(c.protocol.own());
        steps.gives(3, able()).unwrap();
        steps
            .gives(3, fetch(1, &event, 0, 2 * CHUNK_BYTES))
            .unwrap();
        let send = |steps: &mut Steps| steps.session.send(wire::now().unwrap()).unwrap();
        let until = Instant::now() + WAIT;
        while !steps.link(3).piece_waits() || steps.is_sending(3) {
            assert!(Instant::now() < until, "the last piece does not wait");
            send(steps);
        }
        let newer = made(b, 2, "newer");
        steps.gives(2, (Kind::Event, newer.to_wire())).unwrap();
        send(steps);
        c.input = Box::new(Taken::from(input));
        let said = passing(steps.says(3, c));
        let expected = [
            part(1, &event, 0, CHUNK_BYTES),
            part(1, &event, CHUNK_BYTES, 2 * CHUNK_BYTES),
            offer(&newer),
        ];
        same(&said, &expected, "in this order");
    });
}
/// Whatever ends it, not one more piece leaves after that, and the peer hears of it so that it can ask
/// somebody else at once.
#[test]
fn whatever_ends_a_text_stops_it_before_the_next_piece() {
    let _alone = alone();
    let Mode::Group(more) = next(&members_up_to(3), |head| {
        members::join(head, members::OWNER, 4, false)
    }) else {
        unreachable!()
    };
    type End<'a> = &'a dyn Fn(&mut Steps, &Peer);
    let ends: [(&str, End, bool); 9] = [
        ("its TTL has passed", &|_, _| pass(7_000), true),
        ("a local copy", &|steps, _| steps.local_copy("newer"), true),
        (
            "a newer one of the source",
            &|steps, b| {
                let newer = made(b, 2, "newer");
                steps.gives(2, (Kind::Event, newer.to_wire())).unwrap();
            },
            true,
        ),
        (
            "Idle",
            &|steps, _| steps.session.set_idle(true).unwrap(),
            true,
        ),
        (
            "the source has a new session",
            &|steps, _| steps.source(2).known = Some((process(2).public(), steps_ttl())),
            true,
        ),
        (
            "the source is not trusted any more",
            &|steps, _| {
                let roster = steps.session.peers.roster.as_mut().unwrap();
                assert!(roster.standing.peers.remove(&members::key(2)));
            },
            true,
        ),
        (
            "the head moves just now",
            &|steps, _| append(&steps.member, &more[more.len() - 1..]),
            false,
        ),
        (
            "the head has moved",
            &|steps, _| {
                append(&steps.member, &more[more.len() - 1..]);
                steps.session.follow(wire::now().unwrap()).unwrap();
            },
            false,
        ),
        (
            "the receiver was removed",
            &|steps, _| steps.remove_third(),
            false,
        ),
    ];
    for (what, ends, told) in ends {
        Steps::pass_on(|steps, b, c| {
            let event = holds_long(steps, b, 1_000_000);
            steps.says(3, c);
            steps.gives(3, fetch(1, &event, 0, 100)).unwrap();
            same(&passing(steps.says(3, c)), &[part(1, &event, 0, 100)], what);
            steps.gives(3, room(1, 1_000_000)).unwrap();
            ends(steps, b);
            let said = passing(steps.says(3, c));
            let pieces = said.iter().filter(|(kind, _)| *kind == Kind::Chunk);
            let expected = told.then(|| end(1));
            same(
                &pieces.cloned().collect::<Vec<_>>(),
                expected.as_slice(),
                what,
            );
            // Before a new offer.
            assert!(!told || said.first() == Some(&end(1)), "{what}");
        });
    }
}
#[test]
fn a_text_which_idle_has_stopped_is_offered_again_after_it() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        let event = holds_long(steps, b, 1_000_000);
        steps.says(3, c);
        steps.gives(3, fetch(1, &event, 0, 100)).unwrap();
        steps.says(3, c);
        steps.session.set_idle(true).unwrap();
        same(&passing(steps.says(3, c)), &[end(1)], "Idle");
        steps.gives(3, fetch(2, &event, 100, 100)).unwrap();
        same(&passing(steps.says(3, c)), &[end(2)], "asked while Idle");
        steps.session.set_idle(false).unwrap();
        same(&passing(steps.says(3, c)), &[offer(&event)], "after Idle");
        steps.gives(3, fetch(3, &event, 100, 100)).unwrap();
        same(
            &passing(steps.says(3, c)),
            &[part(3, &event, 100, 200)],
            "goes on",
        );
    });
}
/// The next one would come after the rest of the text again.
#[test]
fn no_piece_is_sent_while_a_clock_probe_is_repeated() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        let event = holds_long(steps, b, 1_000_000);
        steps.says(3, c);
        steps.gives(3, fetch(1, &event, 0, 100)).unwrap();
        steps.says(3, c);
        let at = steps.at(3);
        let peer = c.protocol.own();
        let probes = |steps: &mut Steps| {
            let probe = steps.session.protocol.start_probe(&peer).unwrap();
            let now = wire::now().unwrap();
            assert!(steps.session.peers.channels[at].probes.due(now));
            steps.session.peers.channels[at].probes.sent(probe, now);
        };
        pass(5_000);
        probes(steps);
        steps.gives(3, room(1, 200)).unwrap();
        same(
            &passing(steps.says(3, c)),
            &[part(1, &event, 100, 200)],
            "the first probe",
        );
        pass(1_001);
        probes(steps);
        steps.gives(3, room(1, 300)).unwrap();
        same(&passing(steps.says(3, c)), &[], "the second one");
        steps.is_sampled(3, c);
        same(
            &passing(steps.says(3, c)),
            &[part(1, &event, 200, 300)],
            "answered",
        );
    });
}
