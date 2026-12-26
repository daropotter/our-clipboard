//! How a member gets a long text in pieces, step by step: whom it asks, for how long it waits, what it
//! makes of what comes, and when it stops. Device 1 is the receiver. Time passes only as a test says.
use super::asking::of_four;
use super::passing::*;
use super::pieces::*;
use super::several::*;
use super::*;
use crate::transport::{
    chunks::{CHUNK_BYTES, Fetch},
    offer::Offer,
    pilot::flow::Flow,
};

pub(super) const LASTING: u32 = 30_000;
/// So much may be sent at first.
pub(super) const FIRST: usize = 2 * CHUNK_BYTES;
pub(super) const MEGABYTE: usize = 1_000_000;

/// The number of the request and how much is said to be here, if there is one among these frames.
pub(super) fn asked(said: &[Frame]) -> Option<(u32, usize)> {
    let mut fetches = said.iter().filter(|(kind, _)| *kind == Kind::Fetch);
    let (_, bytes) = fetches.next()?;
    assert!(fetches.next().is_none(), "asked twice");
    let fetch = Fetch::from_wire(bytes).unwrap();
    let parts = fetch.parts.iter().map(|(length, _)| *length as usize);
    Some((fetch.number, parts.max().unwrap_or(0)))
}
/// Devices 2 and 3 as the test drives them.
pub(super) struct Ends<'a> {
    pub(super) b: &'a mut Peer,
    pub(super) c: &'a mut Peer,
}
impl Ends<'_> {
    pub(super) fn hears(&mut self, steps: &mut Steps, seed: u8) -> Vec<Frame> {
        let end = if seed == 2 {
            &mut *self.b
        } else {
            &mut *self.c
        };
        passing(steps.says(seed, end))
    }
    /// The next request to this device.
    pub(super) fn asked(&mut self, steps: &mut Steps, seed: u8) -> Option<(u32, usize)> {
        asked(&self.hears(steps, seed))
    }
}
impl Steps<'_, '_> {
    /// Device 4 has made events of these sizes and is away. Devices 2 and 3 understand pieces.
    pub(super) fn fetches(test: impl FnOnce(&mut Steps, &mut Ends, PublicPeer)) {
        Self::run_for(LASTING, of_four(), Version::Second, |steps, b, c| {
            pass(5_000);
            let away = steps.has_met_fourth();
            for seed in [2, 3] {
                steps.gives(seed, able()).unwrap();
                steps.is_fast(seed);
            }
            test(steps, &mut Ends { b, c }, away);
        });
    }
    /// The connection is known to hold the first window.
    pub(super) fn is_fast(&mut self, seed: u8) {
        let at = self.at(seed);
        self.session.peers.channels[at].exchange.flow = Flow::known();
    }
    pub(super) fn long_by(&self, away: PublicPeer, clock: u64, wire: usize) -> Event {
        self.made_by(away, 4, clock, &text_for(wire))
    }
    /// Device `seed` sends this part of the event for this request.
    pub(super) fn sends(
        &mut self,
        seed: u8,
        number: u32,
        event: &SignedTextEvent,
        (from, to): (usize, usize),
    ) -> Result<()> {
        let wire = event.to_wire();
        let mut at = from;
        while at < to {
            let end = to.min(at + CHUNK_BYTES);
            self.gives(seed, piece(number, at, &wire[at..end]))?;
            at = end;
        }
        Ok(())
    }
    /// Device `seed` sends the rest from here on as far as it is given room, until all of it is sent.
    pub(super) fn finishes(
        &mut self,
        ends: &mut Ends,
        seed: u8,
        number: u32,
        event: &Event,
        from: usize,
    ) {
        let size = event.to_wire().len();
        let mut downloads = self.session.downloads.iter();
        let download = downloads.find(|d| d.offer == Offer::of(event)).unwrap();
        let (mut at, mut until) = (from, size.min(download.room_from(from)));
        while at < size {
            assert!(at < until, "no more room at {at}");
            self.sends(seed, number, event, (at, until)).unwrap();
            at = until;
            for (kind, bytes) in ends.hears(self, seed) {
                if kind == Kind::Room {
                    let room = crate::transport::chunks::Room::from_wire(&bytes).unwrap();
                    assert_eq!(room.number, number);
                    until = until.max(room.until as usize);
                }
            }
            assert!(until <= size && until - at <= 16 * CHUNK_BYTES);
        }
    }
    pub(super) fn has_applied(&mut self, event: &SignedTextEvent) -> bool {
        let key = [1, 2, 3, 4, 9].map(members::key);
        let mut key = key
            .iter()
            .filter_map(|k| event.verify_with_trusted_key(k).ok());
        let text = key.next().unwrap().text().to_owned();
        self.is_applied() == [text]
    }
    pub(super) fn downloads(&self) -> usize {
        self.session.downloads.len()
    }
    /// What has come so far of the only text which is on its way.
    pub(super) fn here(&self) -> usize {
        assert_eq!(self.downloads(), 1);
        self.session.downloads[0].here()
    }
}

#[test]
fn a_long_text_is_fetched_in_pieces_and_counts_only_once_all_of_it_is_here() {
    let _alone = alone();
    let longest_whole = wire::MAX_FORWARD_BYTES;
    for (size, idle) in [
        (longest_whole + 1, false),
        (FIRST, true),
        (FIRST + 1, false),
        (MEGABYTE, true),
        (LARGEST, false),
    ] {
        Steps::fetches(|steps, ends, away| {
            steps.session.set_idle(idle).unwrap();
            let event = steps.long_by(away, 1, size);
            steps.gives(3, offer(&event)).unwrap();
            let said = ends.hears(steps, 3);
            assert!(said.len() == 1);
            let first = Fetch::from_wire(&said[0].1).unwrap();
            assert_eq!((first.number, first.hash), (1, event.envelope_hash()));
            assert_eq!((first.room as usize, first.parts.len()), (FIRST, 0));
            let last = size - 1;
            let before = (steps.session.clock(), steps.source(3).knows);
            // All but one byte.
            let mut at = 0;
            let mut until = size.min(FIRST);
            while at < last {
                steps.sends(3, 1, &event, (at, until.min(last))).unwrap();
                at = until.min(last);
                let more = ends.hears(steps, 3);
                let more = more.iter().filter(|(kind, _)| *kind == Kind::Room);
                let more = more.map(|(_, b)| u32::from_be_bytes(b[4..8].try_into().unwrap()));
                until = until.max(more.max().unwrap_or(0) as usize);
            }
            assert_eq!((steps.session.clock(), steps.source(3).knows), before);
            assert_eq!(steps.is_applied(), [""; 0]);
            assert!(!steps.holds_for_others() && !steps.remembered(4).buffered);
            assert_eq!(steps.source(4).reports.len(), 0);
            steps.sends(3, 1, &event, (last, size)).unwrap();
            assert_eq!(steps.downloads(), 0);
            assert_eq!(steps.remembered(4).buffered, idle);
            steps.session.set_idle(false).unwrap();
            steps.maintains();
            assert!(steps.has_applied(&event));
            // Device 2 may need it, and device 3 has it.
            let said = [ends.hears(steps, 2), ends.hears(steps, 3)];
            assert!(said == [vec![offer(&event)], vec![]], "{size}");
            assert_eq!(steps.source(4).reports.len(), 1);
        });
    }
}
/// Its window never fills within a turn, so only the end of the turn can show how slow the connection is. If
/// nobody learned from it, each turn would again ask for much which comes too late and is lost.
#[test]
fn a_member_whose_turn_ends_before_its_window_has_come_is_given_less_room_in_the_next_one() {
    let _alone = alone();
    const TICK_MS: u64 = 100;
    /// 160 kbit/s.
    const IN_A_TICK: usize = 2_000;
    Steps::fetches(|steps, ends, away| {
        let event = steps.long_by(away, 1, MEGABYTE);
        for seed in [2, 3] {
            steps.gives(seed, offer(&event)).unwrap();
        }
        // Of each device: its request, where it goes on, and the room of all of its requests.
        let mut turns = [2, 3].map(|seed| (seed, 0, 0, Vec::new()));
        for _ in 0..80 {
            for (seed, number, at, rooms) in &mut turns {
                for (kind, bytes) in ends.hears(steps, *seed) {
                    if kind != Kind::Fetch {
                        // More room, although it does not even use up the first one.
                        assert_eq!(kind, Kind::Room);
                        continue;
                    }
                    let fetch = Fetch::from_wire(&bytes).unwrap();
                    let parts = fetch.parts.iter().map(|(length, _)| *length as usize);
                    (*number, *at) = (fetch.number, parts.max().unwrap_or(0));
                    rooms.push(fetch.room as usize);
                }
                if *number > 0 {
                    let to = *at + IN_A_TICK;
                    steps.sends(*seed, *number, &event, (*at, to)).unwrap();
                    *at = to;
                }
            }
            pass(TICK_MS);
        }
        let [(.., one), (.., other)] = turns;
        assert_eq!((one.len(), other.len()), (2, 1), "{one:?} {other:?}");
        assert_eq!((one[0], other[0]), (FIRST, FIRST));
        // No more than comes in the turn, which was not even half of it.
        let turn = 30 * IN_A_TICK;
        assert!(one[1] <= turn && turn < FIRST / 2, "{one:?}");
    });
}
/// An honest member never does this, so the link of who does it is closed, and only that one.
#[test]
fn a_piece_out_of_its_place_closes_only_the_link_which_has_brought_it() {
    let _alone = alone();
    type Wrong = fn(&[u8]) -> Frame;
    let cases: [(&str, Wrong); 7] = [
        ("a gap", |w| {
            piece(1, CHUNK_BYTES + 1, &w[CHUNK_BYTES + 1..][..9])
        }),
        ("the one before", |w| piece(1, 0, &w[..CHUNK_BYTES])),
        ("an overlapping one", |w| {
            piece(1, CHUNK_BYTES - 1, &w[CHUNK_BYTES - 1..][..9])
        }),
        ("more than there is room for", |w| {
            piece(1, CHUNK_BYTES, &w[..CHUNK_BYTES])
        }),
        ("for a request which was never made", |w| {
            piece(2, CHUNK_BYTES, &w[CHUNK_BYTES..][..9])
        }),
        ("too long a frame", |w| {
            piece(1, CHUNK_BYTES, &w[..CHUNK_BYTES + 1])
        }),
        ("no piece", |_| (Kind::Chunk, vec![0; 7])),
    ];
    for (what, wrong) in cases {
        Steps::fetches(|steps, ends, away| {
            let event = steps.long_by(away, 1, FIRST - 10);
            steps.gives(3, offer(&event)).unwrap();
            assert_eq!(ends.asked(steps, 3), Some((1, 0)));
            steps.sends(3, 1, &event, (0, CHUNK_BYTES)).unwrap();
            let refused = steps.gives(3, wrong(&event.to_wire()));
            assert_eq!(refused, Err(Error::Frame), "{what}");
            assert!(steps.link_is_open(2) && !steps.link_is_open(3), "{what}");
            // The part which was right is still good.
            steps.gives(2, offer(&event)).unwrap();
            assert_eq!(ends.asked(steps, 2), Some((1, CHUNK_BYTES)), "{what}");
            steps.finishes(ends, 2, 1, &event, CHUNK_BYTES);
            assert!(steps.has_applied(&event), "{what}");
        });
    }
}
/// Whoever sends the last piece answers for the whole.
#[test]
fn a_text_which_is_not_what_was_offered_closes_the_link_and_is_never_applied() {
    let _alone = alone();
    type Sent = fn(&SignedTextEvent) -> (Offer, Vec<u8>);
    let cases: [(&str, Sent); 7] = [
        ("rubbish", |event| {
            (Offer::of(event), vec![7; event.to_wire().len()])
        }),
        ("one changed letter", |event| {
            let mut bytes = event.to_wire();
            bytes[90_000] ^= 1;
            (Offer::of(event), bytes)
        }),
        ("one which its source has not signed", |event| {
            let mut bytes = event.to_wire();
            bytes[90_000] ^= 1;
            let altered = SignedTextEvent::from_wire(&bytes).unwrap();
            (Offer::of(&altered), bytes)
        }),
        ("a longer one", |event| {
            let size = event.to_wire().len() as u32 - 5;
            let offer = Offer {
                size,
                ..Offer::of(event)
            };
            (offer, event.to_wire()[..size as usize].to_vec())
        }),
        ("a shorter one", |event| {
            let size = event.to_wire().len() as u32 + 5;
            let offer = Offer {
                size,
                ..Offer::of(event)
            };
            (offer, [event.to_wire(), vec![b'x'; 5]].concat())
        }),
        ("one with another clock", |event| {
            let offer = Offer {
                lamport: 9,
                ..Offer::of(event)
            };
            (offer, event.to_wire())
        }),
        ("one with another age", |event| {
            let offer = Offer::of(event);
            let created_boot_ms = offer.created_boot_ms + 10;
            let offer = Offer {
                created_boot_ms,
                ..offer
            };
            (offer, event.to_wire())
        }),
    ];
    for (what, sent) in cases {
        Steps::fetches(|steps, ends, away| {
            let event = steps.long_by(away, 1, FIRST - 100);
            let (offered, bytes) = sent(&event);
            steps.gives(3, (Kind::Offer, offered.to_wire())).unwrap();
            assert_eq!(ends.asked(steps, 3), Some((1, 0)), "{what}");
            let (first, rest) = bytes.split_at(CHUNK_BYTES);
            steps.gives(3, piece(1, 0, first)).unwrap();
            let refused = steps.gives(3, piece(1, CHUNK_BYTES, rest));
            assert_eq!(refused, Err(Error::Frame), "{what}");
            assert!(steps.link_is_open(2) && !steps.link_is_open(3), "{what}");
            assert_eq!(steps.is_applied(), [""; 0], "{what}");
            ends.hears(steps, 2);
            assert_eq!((steps.downloads(), steps.session.clock()), (0, 0), "{what}");
            // Nothing of it is in the way of the true one.
            steps.gives(2, offer(&event)).unwrap();
            assert_eq!(ends.asked(steps, 2), Some((1, 0)), "{what}");
            steps.finishes(ends, 2, 1, &event, 0);
            assert!(steps.has_applied(&event), "{what}");
        });
    }
}
/// The first one stops at every stage, in every way.
#[test]
fn another_member_goes_on_where_the_first_one_has_stopped() {
    let _alone = alone();
    let size = MEGABYTE;
    let stages = [0, 1, CHUNK_BYTES, FIRST, size - 1];
    for (first, second) in [(3, 2), (2, 3)] {
        for (stage, how) in stages
            .iter()
            .flat_map(|s| ["silent", "lost", "says so"].map(|h| (s, h)))
        {
            Steps::fetches(|steps, ends, away| {
                let event = steps.long_by(away, 1, size);
                for seed in [first, second] {
                    steps.gives(seed, offer(&event)).unwrap();
                    let expected = (seed == first).then_some((1, 0));
                    assert_eq!(ends.asked(steps, seed), expected);
                }
                let (mut at, mut until) = (0, FIRST);
                while at < *stage {
                    steps
                        .sends(first, 1, &event, (at, until.min(*stage)))
                        .unwrap();
                    at = until.min(*stage);
                    let more = ends.hears(steps, first);
                    let more = more.iter().filter(|(kind, _)| *kind == Kind::Room);
                    let more = more.map(|(_, b)| u32::from_be_bytes(b[4..8].try_into().unwrap()));
                    until = until.max(more.max().unwrap_or(0) as usize);
                }
                match how {
                    "silent" => {
                        pass(2_999);
                        assert_eq!(ends.asked(steps, second), None, "too early");
                        pass(1);
                    }
                    "lost" => steps.loses(first),
                    _ => steps.gives(first, end(1)).unwrap(),
                }
                let what = format!("{how} after {stage}");
                assert_eq!(ends.asked(steps, second), Some((1, *stage)), "{what}");
                if how != "lost" {
                    // What was still on its way from the first one is neither used nor held against it.
                    let late = piece(1, *stage, &event.to_wire()[*stage..][..1]);
                    steps.gives(first, late).unwrap();
                    assert!(
                        steps.link_is_open(first) && steps.here() == *stage,
                        "{what}"
                    );
                    assert_eq!(ends.asked(steps, first), None, "{what}");
                }
                steps.finishes(ends, second, 1, &event, *stage);
                assert!(steps.has_applied(&event), "{what}");
            });
        }
    }
}
/// The second one finds that by the hash. It cannot be blamed for what the first one has sent, and
/// nobody can tell which of the two is wrong before the end.
#[test]
fn a_part_which_the_next_member_does_not_have_like_that_is_not_gone_on_with() {
    let _alone = alone();
    Steps::fetches(|steps, ends, away| {
        let event = steps.long_by(away, 1, MEGABYTE);
        for seed in [3, 2] {
            steps.gives(seed, offer(&event)).unwrap();
        }
        // Device 2 comes first in each round, so it is the one which is asked.
        assert_eq!(ends.asked(steps, 2), Some((1, 0)));
        steps.gives(2, piece(1, 0, &vec![7; CHUNK_BYTES])).unwrap();
        pass(3_000);
        assert_eq!(ends.asked(steps, 3), Some((1, CHUNK_BYTES)));
        steps.finishes(ends, 3, 1, &event, 0);
        assert!(steps.has_applied(&event));
        assert!(steps.link_is_open(2) && steps.link_is_open(3));
        // This one goes on after a wrong part, so it is wrong as well.
        let event = steps.long_by(away, 2, FIRST);
        for seed in [2, 3] {
            steps.is_fast(seed);
            steps.gives(seed, offer(&event)).unwrap();
        }
        assert_eq!(ends.asked(steps, 2), Some((2, 0)));
        steps.gives(2, piece(2, 0, &vec![7; CHUNK_BYTES])).unwrap();
        steps.gives(2, end(2)).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((2, CHUNK_BYTES)));
        let refused = steps.sends(3, 2, &event, (CHUNK_BYTES, FIRST));
        assert_eq!(refused, Err(Error::Frame));
        assert!(!steps.link_is_open(3) && steps.link_is_open(2));
        assert_eq!(steps.is_applied(), [""; 0]);
    });
}
/// Device 3 promises something newer and then sends it slowly. Its offer is not signed, so that cannot
/// be a reason not to take the older text.
#[test]
fn a_slow_or_false_promise_of_one_member_does_not_keep_out_the_text_of_another_one() {
    let _alone = alone();
    Steps::fetches(|steps, ends, away| {
        let promised = steps.long_by(away, 9, LARGEST);
        steps.gives(3, offer(&promised)).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((1, 0)));
        steps.sends(3, 1, &promised, (0, 1)).unwrap();
        let event = steps.long_by(away, 1, MEGABYTE);
        steps.gives(2, offer(&event)).unwrap();
        assert_eq!(ends.asked(steps, 2), Some((1, 0)));
        assert_eq!(steps.downloads(), 2);
        // The same one is not fetched twice.
        steps.gives(2, offer(&promised)).unwrap();
        assert_eq!(ends.asked(steps, 2), None);
        steps.gives(2, offer(&event)).unwrap();
        assert_eq!(ends.asked(steps, 2), Some((2, 0)));
        steps.finishes(ends, 2, 2, &event, 0);
        assert!(steps.has_applied(&event));
        assert_eq!(steps.downloads(), 1);
    });
}
/// Never more of them than connections, whatever they are offered.
#[test]
fn unfinished_texts_are_limited_in_number() {
    let _alone = alone();
    Steps::fetches(|steps, ends, away| {
        let mut most = 0;
        for clock in 1..=10 {
            for seed in [2, 3] {
                let event = steps.long_by(away, 2 * clock + u64::from(seed), MEGABYTE);
                steps.gives(seed, offer(&event)).unwrap();
                let (number, from) = ends.asked(steps, seed).unwrap();
                steps.sends(seed, number, &event, (from, 9)).unwrap();
                let supplied = steps.session.downloads.iter();
                assert!(supplied.filter(|d| d.supplier().is_some()).count() <= 2);
                most = most.max(steps.downloads());
            }
        }
        assert_eq!(most, 2);
        // The TTL ends for those which nobody sends any more as well.
        pass(u64::from(LASTING));
        ends.hears(steps, 2);
        assert_eq!(steps.downloads(), 0);
    });
}
