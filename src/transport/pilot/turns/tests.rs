use super::*;
use crate::{events::SessionId, identity::DeviceId};

fn text(clock: u64) -> Offer {
    Offer {
        source: DeviceId([1; 32]),
        session: SessionId([2; 16]),
        sequence: clock,
        lamport: clock,
        created_boot_ms: 5,
        ttl_ms: 30_000,
        hash: [6; 32],
        size: 100_000,
    }
}
#[test]
fn a_turn_is_remembered_until_its_text_has_expired() {
    let mut turns = Turns::default();
    let last = |turns: &Turns| [1, 2].map(|link| turns.last(link, &text(1)));
    assert_eq!(last(&turns), [0, 0]);
    turns.asked(1, &text(1), 100, 30_000);
    // It has not ended yet.
    assert_eq!(last(&turns), [0, 0]);
    turns.ended(1, &text(1), 3_100);
    assert_eq!(last(&turns), [3_100, 0]);
    assert_eq!(turns.last(1, &text(2)), 0, "of another text");
    turns.asked(1, &text(1), 9_000, 30_000);
    turns.prune(30_099);
    assert_eq!(last(&turns), [3_100, 0]);
    turns.prune(30_100);
    assert_eq!((last(&turns), turns.len()), ([0, 0], 0));
    // By the shorter TTL.
    turns.asked(1, &text(1), 100, 1_000);
    turns.prune(1_100);
    assert_eq!(turns.len(), 0);
}
#[test]
fn a_member_is_asked_for_one_text_a_limited_number_of_times() {
    let mut turns = Turns::default();
    for asked in 0..MAX_REQUESTS {
        assert!(turns.may_ask(1, &text(1)), "{asked}");
        turns.asked(1, &text(1), 0, 30_000);
        // One which is asked again without having had a turn is not at fault.
        turns.asked(1, &text(1), 0, 30_000);
        turns.ended(1, &text(1), 0);
    }
    assert!(!turns.may_ask(1, &text(1)));
    assert!(turns.may_ask(1, &text(2)) && turns.may_ask(2, &text(1)));
    turns.asked(2, &text(1), 0, 30_000);
    turns.never_again(2, &text(1));
    assert!(!turns.may_ask(2, &text(1)));
}
/// It could go first again and again otherwise.
#[test]
fn offers_of_other_texts_do_not_make_a_member_one_which_had_no_turn() {
    let mut turns = Turns::default();
    for clock in 1..=100 {
        for link in [1, 2] {
            turns.asked(link, &text(clock), clock * 10, 30_000);
            turns.ended(link, &text(clock), clock * 10 + 5);
        }
        assert!(turns.len() <= 2 * MAX_TEXTS);
    }
    // The first one is not remembered. The last one which was forgotten is counted for it.
    assert_eq!(turns.last(1, &text(1)), 925);
    assert_eq!(turns.last(1, &text(100)), 1_005);
    assert_eq!(turns.last(3, &text(1)), 0);
    turns.asked(1, &text(1), 2_000, 30_000);
    assert_eq!(turns.last(1, &text(1)), 935);
}
