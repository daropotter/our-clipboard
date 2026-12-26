//! What a member does with a text for others while it does not know for certain how old that is. The link to
//! the source was lost, so its clock sample has wider bounds until there is a new one. Device 1 passes on what
//! device 2 has made, right after the quiet period of device 1, and device 3 can get it only there.
use super::fetching::asked;
use super::flood::event_made;
use super::passing::*;
use super::pieces::*;
use super::several::*;
use super::sources::LONG_TTL;
use super::*;
use crate::transport::{chunks::CHUNK_BYTES, offer::Wish};

const TTL_MS: u64 = LONG_TTL as u64;
const LONG: usize = 4 * CHUNK_BYTES;

type Start = fn(&mut Steps);
/// Without a clipboard, Idle and active.
const MEMBERS: [(&str, Start); 3] = [
    ("without a clipboard", |steps| {
        steps.works_without_clipboard()
    }),
    ("Idle", |steps| steps.starts_idle()),
    ("active", |_| {}),
];

/// Runs `test` one second after the quiet period.
fn right_after_the_start(test: impl FnOnce(&mut Steps, &mut Peer, &mut Peer)) {
    Steps::run_for(
        LONG_TTL,
        members_up_to(3),
        Version::Second,
        |steps, b, c| {
            pass(1_000);
            steps.gives(3, able()).unwrap();
            test(steps, b, c);
        },
    );
}
/// Device 2 has made this so long ago, and it arrives now.
fn arrives(steps: &mut Steps, b: &Peer, text: &str, ago_ms: u64) -> Event {
    let created = wire::now().unwrap() - ago_ms;
    let event = Arc::new(event_made(b, 1, text, created));
    steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
    assert!(steps.holds_for_others());
    event
}
impl Steps<'_, '_> {
    /// Its new link brings a new clock sample.
    fn meets_source_again(&mut self, b: &mut Peer) {
        let input = self.meets(members_up_to(3), 2, b.protocol.own());
        b.input = Box::new(Taken::from(input));
        self.gives(2, able()).unwrap();
    }
    fn is_uncertain(&self) -> bool {
        self.session.slot.as_ref().unwrap().uncertain
    }
}

/// Its source has its answer and does not send it again, so it must not get lost here.
#[test]
fn a_text_passes_on_once_the_lost_link_to_its_source_is_back() {
    let _alone = alone();
    for (what, starts) in MEMBERS {
        right_after_the_start(|steps, b, c| {
            starts(steps);
            let event = arrives(steps, b, "short", 200);
            assert_eq!(passing(steps.says(3, c)), [offer(&event)], "{what}");
            steps.loses(2);
            steps.gives(3, answer(&event, Wish::Want)).unwrap();
            for _ in 0..6 {
                assert_eq!(passing(steps.says(3, c)), [], "{what}");
                assert!(steps.is_uncertain(), "{what}");
                pass(500);
            }
            steps.meets_source_again(b);
            // Its source does not have to send it again, and is not asked to.
            assert_eq!(passing(steps.says(2, b)), [], "{what}");
            assert_eq!(passing(steps.says(3, c)), [forward(&event)], "{what}");
            assert!(!steps.is_uncertain(), "{what}");
        });
    }
}
/// A request which is open ends, and one which comes meanwhile gets nothing.
#[test]
fn a_long_text_stops_while_its_age_is_uncertain_and_is_offered_again_after_that() {
    let _alone = alone();
    for (what, starts) in MEMBERS {
        right_after_the_start(|steps, b, c| {
            starts(steps);
            let event = arrives(steps, b, &text_for(LONG), 200);
            same(&passing(steps.says(3, c)), &[offer(&event)], what);
            steps.gives(3, fetch(1, &event, 0, CHUNK_BYTES)).unwrap();
            let first = part(1, &event, 0, CHUNK_BYTES);
            same(&passing(steps.says(3, c)), &[first], what);
            steps.loses(2);
            steps.gives(3, room(1, LONG)).unwrap();
            same(&passing(steps.says(3, c)), &[end(1)], what);
            steps.gives(3, fetch(2, &event, CHUNK_BYTES, LONG)).unwrap();
            same(&passing(steps.says(3, c)), &[end(2)], what);
            pass(3_000);
            same(&passing(steps.says(3, c)), &[], what);
            assert!(steps.is_uncertain(), "{what}");
            steps.meets_source_again(b);
            assert!(asked(&passing(steps.says(2, b))).is_none(), "{what}");
            same(&passing(steps.says(3, c)), &[offer(&event)], what);
            steps.gives(3, fetch(3, &event, CHUNK_BYTES, LONG)).unwrap();
            let rest = [1, 2, 3].map(|n| n * CHUNK_BYTES);
            let rest = rest.map(|from| part(3, &event, from, from + CHUNK_BYTES));
            same(&passing(steps.says(3, c)), &rest, what);
        });
    }
}
/// Its source never comes back. The text was not made after it arrived, so its TTL is over by then.
#[test]
fn a_text_of_uncertain_age_is_wiped_one_ttl_after_it_arrived_at_the_latest() {
    let _alone = alone();
    // By the sample alone the first two could still be valid then: one could be from before this session for
    // ever, and the other one just in time. The third one is surely too old even before that.
    for (later_ms, ago_ms, most_ms) in [
        (0, 200, TTL_MS),
        (5_000, 200, TTL_MS),
        (5_000, 2_900, TTL_MS - 500),
    ] {
        for (what, starts) in MEMBERS {
            right_after_the_start(|steps, b, c| {
                pass(later_ms);
                starts(steps);
                let event = arrives(steps, b, "text", ago_ms);
                assert_eq!(passing(steps.says(3, c)), [offer(&event)], "{what}");
                steps.gives(3, answer(&event, Wish::Want)).unwrap();
                steps.loses(2);
                // It is certain at first if it was made long enough after the quiet period.
                let mut over = 0;
                while over < most_ms - 1 {
                    let step = (most_ms - 1 - over).min(500);
                    pass(step);
                    over += step;
                    if later_ms == 0 || ago_ms + over + 2_000 >= TTL_MS {
                        assert_eq!(passing(steps.says(3, c)), [], "{what}: {over}");
                    } else {
                        passing(steps.says(3, c));
                    }
                }
                if ago_ms == 200 {
                    assert!(steps.is_uncertain(), "{what}");
                }
                pass(1);
                assert_eq!(passing(steps.says(3, c)), [], "{what}");
                assert!(!steps.holds_for_others(), "{what}");
                // A new sample does not bring it back.
                steps.meets_source_again(b);
                assert_eq!(passing(steps.says(3, c)), [], "{what}");
                assert!(!steps.holds_for_others(), "{what}");
            });
        }
    }
}
/// A new sample can also say that it is too late.
#[test]
fn a_text_which_has_expired_while_its_age_was_uncertain_is_not_passed_on() {
    let _alone = alone();
    for (what, starts) in MEMBERS {
        right_after_the_start(|steps, b, c| {
            starts(steps);
            let event = arrives(steps, b, "text", 200);
            assert_eq!(passing(steps.says(3, c)), [offer(&event)], "{what}");
            steps.loses(2);
            steps.gives(3, answer(&event, Wish::Want)).unwrap();
            pass(TTL_MS - 150);
            assert_eq!(passing(steps.says(3, c)), [], "{what}");
            assert!(steps.is_uncertain(), "{what}");
            steps.meets_source_again(b);
            pass(49);
            assert_eq!(passing(steps.says(3, c)), [], "{what}");
            assert!(!steps.holds_for_others(), "{what}");
        });
    }
}
