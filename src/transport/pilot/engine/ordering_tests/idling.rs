//! A member in Idle passes on what others have copied, and never touches its clipboard for that. Step by
//! step, where device 1 is the one in Idle, and in running sessions, where it is device 2.
use super::passing::*;
use super::pieces::*;
use super::receipts::Counts;
use super::relayed::{LASTING, cut, pass_first_moments, separate};
use super::returning::*;
use super::several::*;
use super::*;
use crate::transport::{chunks::CHUNK_BYTES, offer::Wish, pilot::group::tests::append};

impl Steps<'_, '_> {
    /// Idle since the start, so that there is not even a clipboard which could be used.
    pub(super) fn starts_idle(&mut self) {
        self.session.clipboard = None;
        self.session.set_idle(true).unwrap();
    }
    pub(super) fn has_no_clipboard(&self) {
        assert!(self.session.clipboard.is_none(), "the clipboard was opened");
        assert_eq!(self.is_applied(), [""; 0]);
    }
}

#[test]
fn a_short_text_and_its_receipts_pass_through_a_member_which_has_been_idle_since_the_start() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        steps.starts_idle();
        let event = made(b, 1, "from device 2");
        steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
        assert_eq!(passing(steps.says(3, c)), [offer(&event)]);
        steps.gives(3, answer(&event, Wish::Want)).unwrap();
        assert_eq!(passing(steps.says(3, c)), [forward(&event)]);
        // Never to its source.
        assert_eq!(passing(steps.says(2, b)), []);
        let receipt = applied_by(c.protocol.own(), 3, &event);
        steps.gives(3, pass_receipt(&receipt)).unwrap();
        assert_eq!(passed(steps.says(2, b)), [receipt]);
        assert!(steps.remembered(2).buffered);
        steps.has_no_clipboard();
    });
}
/// Idle begins and ends all the time, in the middle of what is sent and of what comes.
#[test]
fn a_long_text_goes_on_through_a_member_which_becomes_idle_and_active_again() {
    let _alone = alone();
    Steps::fetches(|steps, ends, away| {
        let size = 10 * CHUNK_BYTES;
        let event = steps.long_by(away, 1, size);
        steps.gives(3, offer(&event)).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((1, 0)));
        steps.sends(3, 1, &event, (0, CHUNK_BYTES)).unwrap();
        steps.session.set_idle(true).unwrap();
        ends.hears(steps, 3);
        steps.session.set_idle(false).unwrap();
        ends.hears(steps, 3);
        steps.session.set_idle(true).unwrap();
        steps.finishes(ends, 3, 1, &event, CHUNK_BYTES);
        assert!(steps.remembered(4).buffered);
        same(&ends.hears(steps, 2), &[offer(&event)], "Idle");
        steps.gives(2, fetch(1, &event, 0, size)).unwrap();
        let mut said = Vec::new();
        for idle in [false, true, false, true] {
            said.extend(ends.hears(steps, 2));
            steps.session.set_idle(idle).unwrap();
        }
        let expected: Vec<_> = (0..size)
            .step_by(CHUNK_BYTES)
            .map(|from| part(1, &event, from, size.min(from + CHUNK_BYTES)))
            .collect();
        same(&said, &expected, "all of it, once");
        // It was applied here as soon as that was possible, and only once.
        assert!(steps.has_applied(&event));
        steps.maintains();
        assert_eq!(steps.is_applied(), [""; 0]);
    });
}
#[test]
fn a_transfer_goes_on_when_the_member_which_sends_it_becomes_idle() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        let event = holds_long(steps, b, 1_000_000);
        steps.says(3, c);
        steps.gives(3, fetch(1, &event, 0, 100)).unwrap();
        steps.says(3, c);
        steps.session.set_idle(true).unwrap();
        same(&passing(steps.says(3, c)), &[], "no room");
        steps.gives(3, room(1, 200)).unwrap();
        same(
            &passing(steps.says(3, c)),
            &[part(1, &event, 100, 200)],
            "goes on",
        );
        // Also with another request, as for one which has lost its turn meanwhile.
        steps.gives(3, fetch(2, &event, 200, 100)).unwrap();
        same(
            &passing(steps.says(3, c)),
            &[part(2, &event, 200, 300)],
            "asked while Idle",
        );
    });
}

#[test]
fn an_idle_member_passes_nothing_on_which_is_not_valid_any_more() {
    let _alone = alone();
    passes_on_only_what_is_valid(|steps| steps.starts_idle());
}
/// The same ends as for a member which is in use.
pub(super) fn passes_on_only_what_is_valid(starts: fn(&mut Steps)) {
    let Mode::Group(more) = next(&members_up_to(3), |head| {
        members::join(head, members::OWNER, 4, false)
    }) else {
        unreachable!()
    };
    type End<'a> = &'a dyn Fn(&mut Steps);
    let ends: [(&str, End); 6] = [
        // Also if the computer slept: the clock which this is judged with goes on meanwhile.
        ("its TTL has passed", &|_| pass(7_000)),
        ("the head has moved", &|steps| {
            append(&steps.member, &more[more.len() - 1..]);
            steps.session.follow(wire::now().unwrap()).unwrap();
        }),
        ("the source was removed", &|steps| {
            let roster = steps.session.peers.roster.as_mut().unwrap();
            assert!(roster.standing.peers.remove(&members::key(2)));
        }),
        ("the receiver was removed", &|steps| steps.remove_third()),
        ("the source has a new session", &|steps| {
            steps.source(2).known = Some((process(2).public(), steps_ttl()));
        }),
        ("there is no clock sample of the source", &|steps| {
            steps.source(2).estimate = None;
        }),
    ];
    for long in [false, true] {
        for (what, end) in &ends {
            Steps::pass_on(|steps, b, c| {
                starts(steps);
                steps.gives(3, able()).unwrap();
                let text = text_for(if long { 1_000_000 } else { 1_000 });
                let event = made(b, 1, &text);
                steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
                same(&passing(steps.says(3, c)), &[offer(&event)], what);
                let asks = match long {
                    true => fetch(1, &event, 0, 1_000_000),
                    false => answer(&event, Wish::Want),
                };
                steps.gives(3, asks).unwrap();
                end(steps);
                let said = passing(steps.says(3, c));
                let empty = |(kind, bytes): &Frame| *kind == Kind::Chunk && bytes.len() == 8;
                assert!(said.iter().all(empty), "{what}: {}", said.len());
                steps.session.follow(wire::now().unwrap()).unwrap();
                steps.maintains();
                assert!(!steps.holds_for_others(), "{what}");
                steps.has_no_clipboard();
            });
        }
    }
}
/// Neither one which was made before, nor one which is made meanwhile.
#[test]
fn a_member_in_idle_starts_no_copy_of_its_own() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        let first = made(b, 1, "from device 2");
        steps.gives(2, (Kind::Event, first.to_wire())).unwrap();
        steps.says(3, c);
        steps.local_copy("locked right after it");
        steps.session.set_idle(true).unwrap();
        for _ in 0..6 {
            pass(500);
            for said in [steps.says(2, b), steps.says(3, c)] {
                let own = |(kind, _): &Frame| [Kind::Event, Kind::Offer].contains(kind);
                assert!(!said.iter().any(own));
            }
        }
        // What others copy after that passes.
        let next = made(b, 2, "the next one");
        steps.gives(2, (Kind::Event, next.to_wire())).unwrap();
        assert_eq!(passing(steps.says(3, c)), [offer(&next)]);
    });
}
#[test]
fn an_idle_member_passes_nothing_on_over_a_connection_of_the_first_version() {
    let _alone = alone();
    Steps::pass_on_in(members_up_to(3), Version::First, |steps, b, c| {
        steps.starts_idle();
        let event = made(b, 1, "text");
        steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
        assert!(steps.remembered(2).buffered && !steps.holds_for_others());
        assert_eq!(passing(steps.says(3, c)), []);
    });
}
/// Device 3 gets all of what it was offered, and device 2 hears that. The limit is only for the next one.
fn reaches_third(steps: &mut Steps, b: &mut Peer, c: &mut Peer, event: &Event) {
    let size = event.to_wire().len();
    steps.gives(3, fetch(1, event, 0, size)).unwrap();
    let pieces = (0..size).step_by(CHUNK_BYTES);
    let expected: Vec<_> = pieces
        .map(|from| part(1, event, from, size.min(from + CHUNK_BYTES)))
        .collect();
    let mut said = Vec::new();
    for _ in 0..expected.len() {
        said.extend(passing(steps.says(3, c)));
    }
    same(&said, &expected, "all of it");
    let receipt = applied_by(c.protocol.own(), 3, event);
    steps.gives(3, pass_receipt(&receipt)).unwrap();
    assert_eq!(passed(steps.says(2, b)), [receipt]);
}
/// It buffers each of them at once, like before, but sends no more of them than one which is in use.
#[test]
fn an_idle_member_passes_on_only_as_many_large_texts_of_a_source_as_an_active_one() {
    let _alone = alone();
    Steps::run_for(
        fetching::LASTING,
        members_up_to(3),
        Version::Second,
        |steps, b, c| {
            pass(5_000);
            steps.starts_idle();
            steps.gives(3, able()).unwrap();
            let large = |b: &Peer, clock| made(b, clock, &text_for(1_001_000));
            let mut offered = Vec::new();
            for clock in 1..=4 {
                pass(500);
                let event = large(b, clock);
                steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
                assert!(steps.remembered(2).buffered && steps.source(2).held.is_none());
                let is_offered = passing(steps.says(3, c)) == [offer(&event)];
                offered.push(is_offered);
                if is_offered {
                    reaches_third(steps, b, c, &event);
                }
            }
            assert_eq!(offered, [true, true, false, false]);
            // Any other one passes, and takes its place.
            pass(500);
            let small = made(b, 5, "small");
            steps.gives(2, (Kind::Event, small.to_wire())).unwrap();
            assert_eq!(passing(steps.says(3, c)), [offer(&small)]);
            // The next one has its turn 15 seconds after the second one.
            let event = large(b, 6);
            steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
            let hash = event.envelope_hash();
            assert_eq!(steps.session.slot.as_ref().unwrap().offer.hash, hash);
            pass(12_400);
            same(&passing(steps.says(3, c)), &[], "too early");
            pass(700);
            same(&passing(steps.says(3, c)), &[offer(&event)], "its turn");
            reaches_third(steps, b, c, &event);
            steps.has_no_clipboard();
        },
    );
}

/// As long as nobody is there who could need them, they use up nothing.
#[test]
fn large_texts_which_nobody_was_offered_do_not_hold_up_the_next_one() {
    let _alone = alone();
    Steps::run_for(
        fetching::LASTING,
        members_up_to(3),
        Version::Second,
        |steps, b, c| {
            pass(5_000);
            steps.starts_idle();
            steps.loses(3);
            let mut latest = None;
            for clock in 1..=4 {
                pass(500);
                let event = made(b, clock, &text_for(1_001_000));
                steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
                assert_eq!(passing(steps.says(2, b)), []);
                latest = Some(event);
            }
            let input = steps.meet_third_again(c.protocol.own());
            c.input = Box::new(Taken::from(input));
            steps.gives(3, able()).unwrap();
            let expected = [offer(&latest.unwrap())];
            same(&passing(steps.says(3, c)), &expected, "at once");
        },
    );
}

pub(super) const WITHOUT: How = How {
    no_clipboard: true,
    ..LASTING
};
fn has(device: &Device, text: &str, what: &str) {
    device.until(what, |device| device.content() == text);
}
/// Devices 1 and 3 have met and lost each other. Device 2 has no clipboard, or has been Idle since its
/// start.
pub(super) fn line(relay: &Harness, without: bool) -> [Device; 3] {
    let mode = members_up_to(3);
    let devices = [1, 2, 3].map(|seed| {
        let how = if without && seed == 2 {
            WITHOUT
        } else {
            LASTING
        };
        start_with(&mode, seed, relay, how)
    });
    let [a, b, c] = &devices;
    if !without {
        b.go_idle();
    }
    devices.iter().for_each(|device| device.wait_ready_links(2));
    pass_first_moments();
    cut((a, 1), (c, 3));
    a.wait_ready_links(1);
    c.wait_ready_links(1);
    devices
}
/// Short and long copies pass in both directions, and each source hears this about the other two.
pub(super) fn pass_through([a, b, c]: &[Device; 3], said: Counts) {
    let long: &'static str = Box::leak(text_for(300_000).into_boxed_str());
    for (n, (from, to, text)) in [(a, c, "short"), (c, a, long), (a, c, long), (c, a, "back")]
        .into_iter()
        .enumerate()
    {
        from.copy(text);
        // The same text twice in a row would not show that it has come.
        to.until("the text at the other end", |to| {
            to.count("local_applied") == n / 2 + 1 && to.content() == text
        });
        from.wait_delivery(said);
        assert!(!b.opened.load(Ordering::Relaxed));
    }
}
#[test]
fn copies_pass_in_both_directions_through_a_member_behind_a_locked_screen() {
    let _alone = alone();
    let relay = Harness::new();
    let devices = line(&relay, false);
    pass_through(&devices, [1, 1, 0, 0, 0, 0]);
    let [_, b, c] = &devices;
    // Afterwards it has the latest one.
    b.end_idle();
    has(b, "back", "the buffered text");
    c.wait_delivery([2, 0, 0, 0, 0, 0]);
    assert_eq!(b.count("local_applied"), 1);
    stop_all(devices);
}
/// Device 1 has copied something and left. Only device 2 could still have it.
#[test]
fn nothing_passes_through_an_idle_member_after_pause_or_the_ttl() {
    let _alone = alone();
    for (pauses, without) in [(true, false), (false, false), (true, true), (false, true)] {
        let relay = Harness::new();
        let [a, b, c] = line(&relay, without);
        cut((&b, 2), (&c, 3));
        c.wait_ready_links(0);
        a.copy("text");
        let (buffered, skipped) = (u64::from(!without), u64::from(without));
        a.wait_delivery([0, buffered, skipped, 0, 1, 0]);
        a.stop().unwrap();
        let mut left = vec![c];
        let c = &left[0];
        if pauses {
            // The client starts again at once, and has met device 3 before.
            b.stop().unwrap();
            let how = if without { WITHOUT } else { LASTING };
            let b = start_with(&members_up_to(3), 2, &relay, how);
            c.cuts.lock().unwrap().remove(&members::key(2));
            c.wait_ready_links(1);
            pass(2_500);
            left.push(b);
        } else {
            pass(10_000);
            separate((&b, 2), (c, 3), false);
            c.wait_ready_links(1);
            pass(2_500);
            left.push(b);
        }
        assert_eq!(left[0].count("local_applied"), 0);
        stop_all(left);
    }
}
