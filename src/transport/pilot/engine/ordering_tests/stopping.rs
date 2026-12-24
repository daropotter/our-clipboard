//! When a member stops fetching a long text, or does not begin, step by step: device 1 is the receiver.
//! Time passes only as a test says.
use super::asking::of_four;
use super::fetching::*;
use super::passing::*;
use super::pieces::*;
use super::several::*;
use super::*;
use crate::transport::{
    chunks::CHUNK_BYTES,
    offer::{Offer, Wish},
    pilot::group::tests::append,
};

fn wishes(said: &[Frame]) -> Vec<Frame> {
    let answers = said.iter().filter(|(kind, _)| *kind == Kind::Answer);
    answers.cloned().collect()
}
#[test]
fn a_member_which_is_too_slow_is_left_while_there_is_time_for_somebody_else() {
    let _alone = alone();
    // Two bytes each two seconds are progress, but not enough. The rest of the time is measured by a
    // retained clock sample, which leaves more than two seconds of the TTL out.
    Steps::fetches(|steps, ends, away| {
        let event = steps.long_by(away, 1, MEGABYTE);
        steps.gives(3, offer(&event)).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((1, 0)));
        steps.gives(2, offer(&event)).unwrap();
        pass(2_000);
        steps.sends(3, 1, &event, (0, 2)).unwrap();
        assert_eq!(ends.asked(steps, 2), None);
        pass(1_000);
        assert_eq!(ends.asked(steps, 2), Some((1, 2)));
        steps.finishes(ends, 2, 1, &event, 2);
        assert!(steps.has_applied(&event));
    });
    // This one is fast enough to be in time, but nobody has seen what it sends.
    for others in [true, false] {
        Steps::fetches(|steps, ends, away| {
            let event = steps.long_by(away, 1, LARGEST);
            steps.gives(3, offer(&event)).unwrap();
            assert_eq!(ends.asked(steps, 3), Some((1, 0)));
            if others {
                steps.gives(2, offer(&event)).unwrap();
            }
            let left = steps.session.downloads[0].offer;
            let estimate = steps.source(4).estimate.unwrap();
            let left = steps.session.protocol.left_ms(&left, &estimate).unwrap();
            assert!((20_000..28_000).contains(&left), "{left}");
            let (mut at, mut until) = (0, FIRST);
            let mut taken_over = None;
            for waited in (0..left / 2 + 600).step_by(100) {
                let to = until.min(at + 40_000);
                steps.sends(3, 1, &event, (at, to)).unwrap();
                at = to;
                for (kind, bytes) in ends.hears(steps, 3) {
                    if kind == Kind::Room {
                        until = u32::from_be_bytes(bytes[4..].try_into().unwrap()) as usize;
                    }
                }
                if let Some(asked) = ends.asked(steps, 2) {
                    taken_over = Some((waited, asked));
                    break;
                }
                pass(100);
            }
            assert_eq!(taken_over.is_some(), others);
            if let Some((waited, asked)) = taken_over {
                assert_eq!(asked, (1, at));
                assert!(waited.abs_diff(left / 2) <= 100, "{waited} of {left}");
                steps.finishes(ends, 2, 1, &event, at);
                assert!(steps.has_applied(&event));
            }
        });
    }
}
/// The source itself can only harm its own text.
#[test]
fn the_source_keeps_its_turn_and_is_asked_before_others() {
    let _alone = alone();
    Steps::run_for(LASTING, members_up_to(3), Version::Second, |steps, b, c| {
        pass(5_000);
        let mut ends = Ends { b, c };
        for seed in [2, 3] {
            steps.gives(seed, able()).unwrap();
        }
        let event = long(ends.c, 1, LARGEST);
        // Device 2 has it already. The source has a second to offer it itself.
        steps.gives(2, offer(&event)).unwrap();
        pass(900);
        assert_eq!(ends.asked(steps, 2), None);
        steps.gives(3, offer(&event)).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((1, 0)));
        let (mut at, mut until) = (0, FIRST);
        for _ in 0..200 {
            let to = until.min(at + 40_000);
            steps.sends(3, 1, &event, (at, to)).unwrap();
            at = to;
            for (kind, bytes) in ends.hears(steps, 3) {
                if kind == Kind::Room {
                    until = u32::from_be_bytes(bytes[4..].try_into().unwrap()) as usize;
                }
            }
            pass(100);
        }
        assert_eq!(ends.asked(steps, 2), None);
        steps.finishes_from(&mut ends, 3, 1, &event, (at, until));
        assert!(steps.has_applied(&event));
    });
}
impl Steps<'_, '_> {
    fn finishes_from(
        &mut self,
        ends: &mut Ends,
        seed: u8,
        number: u32,
        event: &Event,
        (at, until): (usize, usize),
    ) {
        self.sends(seed, number, event, (at, until)).unwrap();
        let size = event.to_wire().len();
        let (mut at, mut until) = (until, until);
        while at < size {
            for (kind, bytes) in ends.hears(self, seed) {
                if kind == Kind::Room {
                    until = u32::from_be_bytes(bytes[4..].try_into().unwrap()) as usize;
                }
            }
            assert!(at < until, "no more room at {at}");
            self.sends(seed, number, event, (at, until)).unwrap();
            at = until;
        }
    }
}
/// Each time a part is here and more is on its way.
#[test]
fn a_text_which_is_not_needed_any_more_is_stopped_and_what_comes_late_is_not_used() {
    let _alone = alone();
    let Mode::Group(more) = next(&of_four(), |head| {
        members::join(head, members::OWNER, 5, false)
    }) else {
        unreachable!()
    };
    type Then<'a> = &'a dyn Fn(&mut Steps, &mut Ends, PublicPeer);
    // Whether the supplier is told that this device needs it no more.
    let cases: [(&str, Then, Option<bool>); 9] = [
        ("expired", &|_, _, _| pass(25_000), Some(true)),
        (
            "a local copy",
            &|steps, _, _| {
                steps.session.stated = 1;
                steps.local_copy("newer");
            },
            Some(true),
        ),
        (
            "a newer one of another member",
            &|steps, ends, _| {
                let newer = made(ends.b, 5, "newer");
                steps.gives(2, (Kind::Event, newer.to_wire())).unwrap();
                assert_eq!(steps.is_applied(), ["newer"]);
            },
            Some(true),
        ),
        (
            "all of it from somebody else",
            &|steps, _, away| {
                // As if it had come from its source.
                let event = steps.long_by(away, 1, MEGABYTE);
                let event = SignedTextEvent::from_wire(&event.to_wire()).unwrap();
                let at = steps.at(4);
                let source = DeviceId::from_public_key(&members::key(4));
                let link = steps.session.peers.channels[steps.at(2)].id;
                assert!(at != steps.at(2));
                let arrival = Arrival { link, source };
                steps.session.event(arrival, &Arc::new(event)).unwrap();
                assert_eq!(steps.is_applied().len(), 1);
            },
            Some(true),
        ),
        (
            "the source has a new session",
            &|steps, _, _| {
                let peer = process(4).public();
                assert_eq!(steps.session.protocol.admit_member(peer), Ok(true));
                steps.source(4).known = Some((peer, LASTING));
                steps.source(4).estimate = None;
            },
            Some(false),
        ),
        (
            "the source was removed",
            &|steps, _, _| {
                let roster = steps.session.peers.roster.as_mut().unwrap();
                assert!(roster.standing.peers.remove(&members::key(4)));
            },
            Some(false),
        ),
        (
            "the clock of the source is not known any more",
            &|steps, _, _| steps.source(4).estimate = None,
            Some(false),
        ),
        (
            "the head has moved",
            &|steps, _, _| {
                append(&steps.member, &more[more.len() - 1..]);
                steps.session.follow(wire::now().unwrap()).unwrap();
                assert_eq!(steps.downloads(), 0);
            },
            None,
        ),
        (
            "the supplier was removed",
            &|steps, _, _| {
                let roster = steps.session.peers.roster.as_mut().unwrap();
                assert!(roster.standing.peers.remove(&members::key(3)));
                let at = steps.at(3);
                let mut gone = steps.session.peers.channels.remove(at);
                gone.reset(wire::now().unwrap());
            },
            None,
        ),
    ];
    for (what, then, told) in cases {
        Steps::fetches(|steps, ends, away| {
            let event = steps.long_by(away, 1, MEGABYTE);
            steps.gives(3, offer(&event)).unwrap();
            assert_eq!(ends.asked(steps, 3), Some((1, 0)));
            steps.sends(3, 1, &event, (0, CHUNK_BYTES)).unwrap();
            then(steps, ends, away);
            let Some(told) = told else {
                // There is no link which it could come on.
                ends.hears(steps, 2);
                assert_eq!(steps.is_applied(), [""; 0], "{what}");
                let left = steps.session.downloads.iter();
                assert!(left.clone().all(|d| d.supplier().is_none()), "{what}");
                return;
            };
            // It was on its way before the supplier could hear of that. If the text has expired, or is
            // replaced, all of it is of no use, whether or not this round has noticed that.
            let said = ends.hears(steps, 3);
            let expected = told.then(|| answer(&event, Wish::Have));
            assert!(wishes(&said) == Vec::from_iter(expected), "{what}");
            assert_eq!(steps.downloads(), 0, "{what}");
            steps.sends(3, 1, &event, (CHUNK_BYTES, FIRST)).unwrap();
            assert!(steps.link_is_open(3), "{what}");
            assert_eq!(steps.downloads(), 0, "{what}");
            ends.hears(steps, 3);
            assert_eq!(steps.is_applied(), [""; 0], "{what}");
        });
    }
}
/// Neither at the end of the transfer nor with a part of it.
#[test]
fn a_text_whose_last_piece_comes_after_its_ttl_is_not_applied() {
    let _alone = alone();
    Steps::fetches(|steps, ends, away| {
        let event = steps.long_by(away, 1, FIRST);
        steps.gives(3, offer(&event)).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((1, 0)));
        steps.sends(3, 1, &event, (0, CHUNK_BYTES)).unwrap();
        pass(25_000);
        // Before the session has looked at the time.
        steps.sends(3, 1, &event, (CHUNK_BYTES, FIRST)).unwrap();
        assert_eq!(steps.is_applied(), [""; 0]);
        ends.hears(steps, 3);
        assert_eq!(steps.is_applied(), [""; 0]);
        assert!(!steps.holds_for_others() && steps.link_is_open(3));
    });
}
/// A connection has stored a change which the session has not followed yet.
#[test]
fn no_piece_is_taken_and_none_is_asked_for_once_the_head_has_moved() {
    let _alone = alone();
    for stage in [0, 1] {
        Steps::run_for(LASTING, members_up_to(3), Version::Second, |steps, b, c| {
            pass(5_000);
            let mut ends = Ends { b, c };
            steps.gives(3, able()).unwrap();
            steps.loses(2);
            let event = long(ends.b, 1, FIRST);
            steps.gives(3, offer(&event)).unwrap();
            if stage == 1 {
                assert_eq!(ends.asked(steps, 3), Some((1, 0)));
                steps.sends(3, 1, &event, (0, CHUNK_BYTES)).unwrap();
            }
            steps.remove_third();
            if stage == 1 {
                let before = steps.here();
                let bytes = &event.to_wire()[CHUNK_BYTES..];
                steps.gives(3, piece(1, CHUNK_BYTES, bytes)).unwrap();
                assert!(steps.link(3).incoming.try_recv().is_ok(), "was read");
                assert_eq!(steps.here(), before);
            }
            assert_eq!(ends.hears(steps, 3).len(), 0);
            steps.session.follow(wire::now().unwrap()).unwrap();
            assert_eq!(steps.downloads(), 0);
            assert_eq!(steps.is_applied(), [""; 0]);
        });
    }
}
/// The third large text within the time of two has to wait. It is not here meanwhile, so nobody is told
/// that it is.
#[test]
fn what_is_over_the_limit_or_cannot_come_in_time_is_not_asked_for() {
    let _alone = alone();
    Steps::fetches(|steps, ends, away| {
        let size = MEGABYTE + 1_000;
        for clock in 1..=2 {
            let event = steps.long_by(away, clock, size);
            steps.gives(3, offer(&event)).unwrap();
            let (number, _) = ends.asked(steps, 3).unwrap();
            steps.finishes(ends, 3, number, &event, 0);
            assert!(steps.has_applied(&event));
        }
        let third = steps.long_by(away, 3, size);
        steps.gives(3, offer(&third)).unwrap();
        let reports = steps.source(4).reports.len();
        for _ in 0..14 {
            assert!(ends.hears(steps, 3).is_empty());
            pass(1_000);
        }
        assert_eq!(steps.source(4).reports.len(), reports);
        // One of ordinary length is no large one.
        let event = steps.long_by(away, 4, MEGABYTE - 1_000);
        steps.gives(2, offer(&event)).unwrap();
        let (number, _) = ends.asked(steps, 2).unwrap();
        steps.finishes(ends, 2, number, &event, 0);
        assert!(steps.has_applied(&event));
        let next = steps.long_by(away, 5, size);
        steps.gives(3, offer(&next)).unwrap();
        assert_eq!(ends.asked(steps, 3), None);
        pass(1_000);
        assert!(ends.asked(steps, 3).is_some());
    });
    // 10 MB within less than a second.
    for (left, comes) in [(1_100, true), (900, false)] {
        Steps::fetches(|steps, ends, away| {
            let event = steps.long_by(away, 1, LARGEST);
            let estimate = steps.source(4).estimate.unwrap();
            let offered = Offer::of(&event);
            let valid = steps.session.protocol.left_ms(&offered, &estimate);
            pass(valid.unwrap() - left);
            steps.gives(3, offer(&event)).unwrap();
            assert_eq!(ends.asked(steps, 3).is_some(), comes, "{left} ms");
        });
    }
}
/// What has come before is not lost with the connection.
#[test]
fn a_text_goes_on_after_a_reconnect() {
    let _alone = alone();
    Steps::run_for(LASTING, members_up_to(3), Version::Second, |steps, b, c| {
        pass(5_000);
        let mut ends = Ends { b, c };
        steps.gives(3, able()).unwrap();
        let event = long(ends.b, 1, MEGABYTE);
        steps.loses(2);
        steps.gives(3, offer(&event)).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((1, 0)));
        steps.sends(3, 1, &event, (0, CHUNK_BYTES)).unwrap();
        steps.loses(3);
        let input = steps.meet_third_again(ends.c.protocol.own());
        ends.c.input = Box::new(Taken::from(input));
        assert_eq!(ends.hears(steps, 3).len(), 0);
        steps.gives(3, able()).unwrap();
        steps.gives(3, offer(&event)).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((1, CHUNK_BYTES)));
        steps.finishes(&mut ends, 3, 1, &event, CHUNK_BYTES);
        assert!(steps.has_applied(&event));
        // A connection starts with no request, so a piece from before it is none.
        steps.loses(3);
        steps.meet_third_again(ends.c.protocol.own());
        let late = piece(1, 0, &event.to_wire()[..9]);
        assert_eq!(steps.gives(3, late), Err(Error::Frame));
    });
}
/// Clock replies have to come through on a connection which is slower than expected. The supplier is
/// not to blame for what it was not given room for.
#[test]
fn no_room_is_given_while_a_clock_probe_is_repeated() {
    let _alone = alone();
    Steps::fetches(|steps, ends, away| {
        let event = steps.long_by(away, 1, MEGABYTE);
        steps.gives(3, offer(&event)).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((1, 0)));
        let (at, peer) = (steps.at(3), ends.c.protocol.own());
        let probes = |steps: &mut Steps| {
            let probe = steps.session.protocol.start_probe(&peer).unwrap();
            let now = wire::now().unwrap();
            assert!(steps.session.peers.channels[at].probes.due(now));
            steps.session.peers.channels[at].probes.sent(probe, now);
        };
        steps.session.peers.channels[at].probes.reset(0);
        probes(steps);
        pass(1_001);
        probes(steps);
        steps.sends(3, 1, &event, (0, FIRST)).unwrap();
        assert_eq!(ends.hears(steps, 3).len(), 0);
        pass(900);
        assert_eq!(ends.hears(steps, 3).len(), 0);
        steps.is_sampled(3, ends.c);
        let said = ends.hears(steps, 3);
        assert!(said.len() == 1 && said[0].0 == Kind::Room);
        // Three seconds from now on.
        steps.gives(2, offer(&event)).unwrap();
        pass(2_999);
        assert_eq!(ends.asked(steps, 2), None);
        pass(1);
        assert_eq!(ends.asked(steps, 2), Some((1, FIRST)));
    });
}
/// It sends all of it in one frame, for as long as that takes.
#[test]
fn nobody_else_is_asked_while_a_source_of_an_older_build_is_connected() {
    let _alone = alone();
    Steps::run_for(LASTING, members_up_to(3), Version::Second, |steps, b, c| {
        pass(5_000);
        let mut ends = Ends { b, c };
        steps.gives(3, able()).unwrap();
        let event = long(ends.b, 1, MEGABYTE);
        steps.gives(3, offer(&event)).unwrap();
        pass(10_000);
        assert_eq!(ends.hears(steps, 3).len(), 0);
        steps.loses(2);
        assert_eq!(ends.asked(steps, 3), Some((1, 0)));
    });
    // It offers no long text itself, and nobody asks it for one.
    Steps::run_for(LASTING, members_up_to(3), Version::Second, |steps, b, c| {
        pass(5_000);
        let mut ends = Ends { b, c };
        let event = long(ends.b, 1, MEGABYTE);
        steps.loses(2);
        steps.gives(3, offer(&event)).unwrap();
        assert_eq!(ends.hears(steps, 3).len(), 0);
    });
}
/// Its own word on what it has copied last is good enough, unlike that of anybody else.
#[test]
fn an_older_text_of_a_source_is_not_fetched_once_that_has_made_another_one() {
    let _alone = alone();
    Steps::fetches(|steps, ends, away| {
        let event = steps.long_by(away, 1, MEGABYTE);
        steps.gives(3, offer(&event)).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((1, 0)));
        steps.source(4).copied = 2;
        assert!(wishes(&ends.hears(steps, 3)) == [answer(&event, Wish::Have)]);
        assert_eq!(steps.downloads(), 0);
    });
}
/// Most of the text can be here, and the connection may only have stopped for a moment.
#[test]
fn a_member_which_stops_is_waited_for_as_long_as_there_is_nobody_else() {
    let _alone = alone();
    Steps::fetches(|steps, ends, away| {
        let event = steps.long_by(away, 1, MEGABYTE);
        steps.gives(3, offer(&event)).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((1, 0)));
        for _ in 0..3 {
            pass(4_000);
            assert_eq!(ends.asked(steps, 3), None);
        }
        steps.sends(3, 1, &event, (0, FIRST)).unwrap();
        ends.hears(steps, 3);
        pass(3_000);
        // It may be asked twice for one text, and so may device 2.
        steps.gives(2, offer(&event)).unwrap();
        for (seed, number) in [(2, 1), (3, 2), (2, 2)] {
            assert_eq!(ends.asked(steps, seed), Some((number, FIRST)));
            assert_eq!(ends.asked(steps, 5 - seed), None);
            pass(3_000);
        }
        assert_eq!(ends.asked(steps, 3), None);
        steps.sends(2, 2, &event, (FIRST, FIRST + 9)).unwrap();
        assert_eq!(steps.here(), FIRST + 9);
    });
}
/// It has become Idle, or only says so. Each request costs a look at all which is here.
#[test]
fn a_member_which_ends_a_text_is_asked_again_only_if_it_offers_it_again_and_not_for_ever() {
    let _alone = alone();
    Steps::fetches(|steps, ends, away| {
        let event = steps.long_by(away, 1, MEGABYTE);
        steps.gives(2, offer(&event)).unwrap();
        for number in 1..=2 {
            assert_eq!(ends.asked(steps, 2), Some((number, 0)));
            steps.gives(2, end(number)).unwrap();
            assert_eq!(ends.asked(steps, 2), None);
            steps.gives(2, offer(&event)).unwrap();
        }
        for _ in 0..3 {
            assert_eq!(ends.asked(steps, 2), None);
            steps.gives(2, offer(&event)).unwrap();
            pass(1_000);
        }
        // Whoever has not done that comes first, whatever its number.
        let event = steps.long_by(away, 2, MEGABYTE);
        for seed in [2, 3] {
            steps.gives(seed, offer(&event)).unwrap();
        }
        assert_eq!(ends.asked(steps, 3), Some((1, 0)));
        steps.gives(3, end(1)).unwrap();
        assert!(ends.asked(steps, 2).is_some());
    });
}
