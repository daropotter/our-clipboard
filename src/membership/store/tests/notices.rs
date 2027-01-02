//! Notices of devices which have left: which membership they end, and that they are kept.
use super::{rooms::detour, *};
use crate::membership::room::tests::SMALL;
use std::slice::from_ref;

const MANAGER: u8 = 2;
const LEAVER: u8 = 3;

fn trusts(store: &MembershipStore, seed: u8) -> bool {
    store.trusted_members().unwrap().contains(&key(seed))
}
fn departed(store: &MembershipStore) -> Vec<LeaveNotice> {
    store.departed().unwrap().into_iter().cloned().collect()
}
fn of(directory: &tempfile::TempDir, history: &[Revision]) -> MembershipStore {
    create(directory.path(), history).unwrap()
}

#[test]
fn a_notice_ends_the_membership_at_once_and_leaves_the_list_as_it_is() {
    let _serial = serial();
    let history = base();
    let directory = profile();
    let mut store = of(&directory, &history);
    let head = store.head().unwrap();
    let notice = leaves(LEAVER, &history[2], &history[2]);
    let entries = store.entries().unwrap();
    for _ in 0..2 {
        store.depart(std::slice::from_ref(&notice)).unwrap();
        assert!(!trusts(&store, LEAVER) && trusts(&store, MANAGER));
        assert_eq!(departed(&store), std::slice::from_ref(&notice));
        // So a running session sees that there is something new, once.
        assert_eq!(store.entries().unwrap(), entries + 1);
        assert_eq!(store.head().unwrap(), head);
        assert_eq!(store.revisions().unwrap().len(), 3);
    }
    drop(store);
    let store = open(directory.path()).unwrap();
    assert!(!trusts(&store, LEAVER));
    assert_eq!(departed(&store), [notice]);
}

#[test]
fn a_notice_which_is_not_by_the_device_for_this_group_is_refused() {
    let _serial = serial();
    let history = base();
    let directory = profile();
    let mut store = of(&directory, &history);
    let good = leaves(LEAVER, &history[2], &history[2]);
    let mut by_another = good.clone();
    by_another.device = key(MANAGER);
    let mut elsewhere = good.clone();
    elsewhere.group = GroupId([4; 32]);
    let (admission, other) = (id_of(&history[2]), GroupId([4; 32]));
    let for_another = LeaveNotice::sign(&device(LEAVER), other, admission, admission);
    for bad in [by_another, elsewhere, for_another] {
        // Nor does a good one count beside it.
        let refused = store.depart(&[good.clone(), bad]);
        assert_eq!(refused, Err(E::Rejected(Rejection::InvalidSignature)));
        assert!(trusts(&store, LEAVER) && trusts(&store, MANAGER));
    }
    // These name no revision which has added the device.
    let later = join(&history[2], OWNER, 8, false);
    let unknown = join(&later, OWNER, 9, false);
    store.append(std::slice::from_ref(&later)).unwrap();
    for admission in [&history[0], &history[1], &later, &unknown] {
        let notice = leaves(LEAVER, admission, &history[2]);
        store.depart(&[notice]).unwrap();
        assert!(trusts(&store, LEAVER));
        assert_eq!(store.entries(), Ok(4));
    }
}

/// The founder has no other revision which added it.
#[test]
fn the_founder_can_leave_as_well() {
    let _serial = serial();
    let history = base();
    let directory = profile();
    let mut store =
        MembershipStore::initialize(directory.path(), key(MANAGER), group(), &history).unwrap();
    let notice = leaves(OWNER, &history[0], &history[2]);
    store.depart(&[notice]).unwrap();
    assert!(!trusts(&store, OWNER) && trusts(&store, MANAGER));
}

#[test]
fn an_old_notice_has_no_effect_once_the_device_has_joined_again() {
    let _serial = serial();
    let mut history = base();
    let notice = leaves(LEAVER, &history[2], &history[2]);
    history.push(remove(&history[2], OWNER, LEAVER));
    history.push(join(&history[3], OWNER, LEAVER, false));
    let directory = profile();
    let mut store = of(&directory, &history);
    store.depart(std::slice::from_ref(&notice)).unwrap();
    assert!(trusts(&store, LEAVER));
    assert_eq!(departed(&store), []);
    // A session takes a change of this number for news, and connects again.
    assert_eq!(store.entries(), Ok(history.len()));
    // Nor inside of a revision.
    let later = join(&history[4], OWNER, 9, false);
    store.append(std::slice::from_ref(&later)).unwrap();
    store
        .append(&[remove_with(&later, OWNER, 9, notice)])
        .unwrap();
    assert!(trusts(&store, LEAVER));
    drop(store);
    assert!(trusts(&open(directory.path()).unwrap(), LEAVER));
    // One about the new membership does.
    let again = leaves(LEAVER, &history[4], &history[4]);
    open(directory.path()).unwrap().depart(&[again]).unwrap();
    assert!(!trusts(&open(directory.path()).unwrap(), LEAVER));
}

/// The removal of one device carries the notice of another one, which goes on to change the list. Those who
/// were there and those who come later have to see the same.
#[test]
fn a_new_device_follows_the_same_changes_as_all_others() {
    let _serial = serial();
    let history = base();
    let notice = leaves(MANAGER, &history[1], &history[2]);
    let gone = remove_with(&history[2], OWNER, LEAVER, notice);
    let added = join(&gone, MANAGER, 9, false);
    let whole = [&history[..], &[gone, added.clone()]].concat();
    let (old, new) = (profile(), profile());
    let mut before = of(&old, &history);
    before.append(&whole).unwrap();
    let after = of(&new, &whole);
    assert_eq!(before.head(), after.head());
    assert_eq!(after.head(), Ok(id_of(&added)));
    assert_eq!(before.trusted_members(), after.trusted_members());
}

/// The device has left once, was paired again, and removed after that. So its word is out of date.
#[test]
fn only_a_notice_about_the_last_membership_of_its_device_is_in_force() {
    let _serial = serial();
    let mut history = base();
    let old = leaves(LEAVER, &history[2], &history[2]);
    let directory = profile();
    let mut store = of(&directory, &history);
    store.depart(from_ref(&old)).unwrap();
    assert_eq!(store.is_over(&old), Ok(true));
    // Others name the same membership: a member, and a device which has never been one.
    for seed in [MANAGER, 50] {
        let foreign = leaves(seed, &history[2], &history[2]);
        assert_eq!(store.is_over(&foreign), Ok(false));
    }
    history.push(remove(&history[2], OWNER, LEAVER));
    store.append(&history).unwrap();
    assert_eq!(store.is_over(&old), Ok(true));
    history.push(join(&history[3], OWNER, LEAVER, false));
    store.append(&history).unwrap();
    assert_eq!(store.is_over(&old), Ok(false));
    history.push(remove(&history[4], OWNER, LEAVER));
    store.append(&history).unwrap();
    assert!(!trusts(&store, LEAVER));
    assert_eq!(store.is_over(&old), Ok(false));

    // On another branch it has left, but it still is a member here.
    let elsewhere = join(&history[1], MANAGER, LEAVER, false);
    let notice = leaves(LEAVER, &elsewhere, &elsewhere);
    let directory = profile();
    let mut store = of(&directory, &history[..3]);
    store.append(&[elsewhere]).unwrap();
    store.depart(from_ref(&notice)).unwrap();
    assert!(trusts(&store, LEAVER));
    assert_eq!(store.is_over(&notice), Ok(false));
}

/// Whoever makes a revision can put anything into it. A notice counts by its own signature, and its
/// revision by the rules for it.
#[test]
fn a_notice_inside_a_revision_counts_only_if_it_is_good_and_never_spoils_it() {
    let _serial = serial();
    let history = base();
    let base = &history[2];
    let good = leaves(MANAGER, &history[1], base);
    let mut forged = good.clone();
    forged.signature[0] ^= 1;
    // On another branch, so that device 2 is still listed.
    let ours = join(base, OWNER, 5, false);
    for (gone, notice, left) in [
        (MANAGER, good.clone(), true),
        (MANAGER, forged, false),
        // It is good, but has no place there.
        (LEAVER, good, false),
    ] {
        let directory = profile();
        let mut store = of(&directory, &history);
        store.append(std::slice::from_ref(&ours)).unwrap();
        let revision = remove_with(base, OWNER, gone, notice);
        store.append(std::slice::from_ref(&revision)).unwrap();
        assert!(store.revisions().unwrap().contains(&revision));
        for _ in 0..2 {
            for seed in [MANAGER, LEAVER] {
                assert_eq!(trusts(&store, seed), seed != gone);
            }
            assert_eq!(departed(&store).len(), usize::from(left));
            drop(store);
            store = open(directory.path()).unwrap();
        }
    }
}

#[test]
fn a_notice_inside_of_a_revision_counts_beside_many_others() {
    let _serial = serial();
    let history = base();
    let directory = profile();
    let mut store = of(&directory, &history);
    let base = &history[2];
    store.append(&[join(base, OWNER, 5, false)]).unwrap();
    let others: Vec<_> = (10..17)
        .map(|new| join(&history[0], OWNER, new, false))
        .collect();
    store.append(&others).unwrap();
    let notice = leaves(MANAGER, &history[1], base);
    let revision = remove_with(base, OWNER, MANAGER, notice.clone());
    store.append(&[revision]).unwrap();
    assert!(!trusts(&store, MANAGER));
    assert_eq!(departed(&store), [notice]);
    drop(store);
    assert!(!trusts(&open(directory.path()).unwrap(), MANAGER));
}

/// What it signs up to the head which its notice names still counts: see below.
#[test]
fn what_a_device_signs_after_it_has_left_has_no_effect() {
    let _serial = serial();
    let history = base();
    let base = &history[2];
    let ours = join(base, OWNER, 5, false);
    let revenge = remove(base, MANAGER, LEAVER);
    let notice = leaves(MANAGER, &history[1], base);
    let directory = profile();
    let mut store = of(&directory, &history);
    store.append(from_ref(&ours)).unwrap();
    store.depart(from_ref(&notice)).unwrap();
    store.append(from_ref(&revenge)).unwrap();
    assert!(trusts(&store, LEAVER));
    // A removal which was applied before stays in force, as after a removal of its signer.
    let directory = profile();
    let mut store = of(&directory, &history);
    store.append(&[ours]).unwrap();
    store.append(&[revenge]).unwrap();
    store.depart(&[notice]).unwrap();
    assert!(!trusts(&store, LEAVER));
}

/// No earlier version has looked at the notice in such a revision.
#[test]
fn a_store_of_an_earlier_version_takes_over_the_notices_which_it_has() {
    let _serial = serial();
    let history = base();
    let base = &history[2];
    let notice = leaves(MANAGER, &history[1], base);
    let carried = remove_with(base, OWNER, MANAGER, notice.clone());
    let ours = join(base, OWNER, 5, false);
    for earlier in [1, 2, 4] {
        let directory = profile();
        let mut store = of(&directory, &history);
        store.append(std::slice::from_ref(&ours)).unwrap();
        store.append(std::slice::from_ref(&carried)).unwrap();
        drop(store);
        match earlier {
            1 => removals::first_version(directory.path()),
            2 => removals::second_version(directory.path(), &[]),
            _ => removals::fourth_version(directory.path()),
        }
        // Once to convert it, and once more.
        for _ in 0..2 {
            let store = open(directory.path()).unwrap();
            assert!(!trusts(&store, MANAGER));
            assert_eq!(departed(&store), std::slice::from_ref(&notice));
        }
    }
}

#[test]
fn a_stored_notice_cannot_be_lost_or_changed_unnoticed() {
    let _serial = serial();
    let history = base();
    let directory = profile();
    let mut store = of(&directory, &history);
    store
        .depart(&[leaves(LEAVER, &history[2], &history[2])])
        .unwrap();
    drop(store);
    let saved = std::fs::read(database(directory.path())).unwrap();
    for change in [
        "DELETE FROM notices",
        "UPDATE notices SET wire=zeroblob(197)",
        "UPDATE notices SET admission=zeroblob(32)",
    ] {
        let connection = Connection::open(database(directory.path())).unwrap();
        connection.execute_batch(change).unwrap();
        drop(connection);
        assert_eq!(open_error(directory.path()), E::InvalidState, "{change}");
        std::fs::write(database(directory.path()), &saved).unwrap();
    }
    open(directory.path()).unwrap();
}

/// It knows that it has left. An earlier removal, after which it had come back, is no news either.
#[test]
fn nobody_looks_for_a_device_which_has_left() {
    let _serial = serial();
    let mut history = base();
    history.push(remove(&history[2], OWNER, LEAVER));
    history.push(join(&history[3], OWNER, LEAVER, false));
    let directory = profile();
    let mut store = of(&directory, &history);
    let notice = leaves(LEAVER, &history[4], &history[4]);
    store.depart(std::slice::from_ref(&notice)).unwrap();
    assert_eq!(store.dismissed(), Ok(vec![]));
    let gone = remove_with(&history[4], OWNER, LEAVER, notice);
    store.append(&[gone]).unwrap();
    assert_eq!(store.dismissed(), Ok(vec![]));
}

/// Whoever signs a removal can put anything into it. Only the word of the device about this membership
/// shows that it knows.
#[test]
fn a_notice_which_ends_nothing_does_not_hide_that_a_device_was_removed() {
    let _serial = serial();
    let mut history = base();
    let outdated = leaves(LEAVER, &history[2], &history[2]);
    history.push(remove(&history[2], OWNER, LEAVER));
    history.push(join(&history[3], OWNER, LEAVER, false));
    let good = leaves(LEAVER, &history[4], &history[4]);
    let mut forged = good.clone();
    forged.signature[0] ^= 1;
    for (notice, told) in [(outdated, true), (forged, true), (good, false)] {
        let gone = remove_with(&history[4], OWNER, LEAVER, notice);
        let ours = join(&history[4], OWNER, 9, false);
        // In the own history, and beside it.
        for first in [vec![], vec![ours]] {
            let directory = profile();
            let mut store = of(&directory, &history);
            store.append(&first).unwrap();
            store.append(std::slice::from_ref(&gone)).unwrap();
            assert!(!trusts(&store, LEAVER));
            let expected = told.then(|| (key(LEAVER), gone.clone()));
            assert_eq!(store.dismissed(), Ok(Vec::from_iter(expected)));
        }
    }
}

/// The device says up to where it knew the history, so it does not matter which of the two comes first.
#[test]
fn what_a_device_has_signed_before_it_left_counts_in_every_order() {
    let _serial = serial();
    let history = base();
    let base = &history[2];
    // Device 2 has gone on alone, and then left.
    let own = join(base, MANAGER, 6, false);
    let own_removal = remove(&own, MANAGER, LEAVER);
    let notice = leaves(MANAGER, &history[1], &own_removal);
    let ours = join(base, OWNER, 5, false);
    let changes = [own.clone(), own_removal.clone()];
    for notice_first in [false, true] {
        for on_our_own in [false, true] {
            let directory = profile();
            let mut store = of(&directory, &history);
            if on_our_own {
                store.append(std::slice::from_ref(&ours)).unwrap();
            }
            if notice_first {
                store.depart(std::slice::from_ref(&notice)).unwrap();
            }
            store.append(&changes).unwrap();
            store.depart(std::slice::from_ref(&notice)).unwrap();
            assert!(!trusts(&store, MANAGER) && !trusts(&store, LEAVER));
            let head = if on_our_own { &ours } else { &own_removal };
            assert_eq!(store.head(), Ok(id_of(head)));
            // Nothing which it signs after that.
            store
                .append(&[join(&own_removal, MANAGER, 7, false)])
                .unwrap();
            assert_eq!(store.head(), Ok(id_of(head)));
            drop(store);
            assert_eq!(open(directory.path()).unwrap().head(), Ok(id_of(head)));
        }
    }
}

/// It has left once, and was removed after it had come back. Only the last end is told.
#[test]
fn a_device_is_told_only_how_its_last_membership_has_ended() {
    let _serial = serial();
    let mut history = base();
    let notice = leaves(LEAVER, &history[2], &history[2]);
    history.push(remove_with(&history[2], OWNER, LEAVER, notice.clone()));
    let directory = profile();
    let mut store = of(&directory, &history);
    assert_eq!(store.farewells(), Ok(vec![&notice]));
    assert_eq!(store.dismissed(), Ok(vec![]));
    let back = join(&history[3], OWNER, LEAVER, false);
    store.append(std::slice::from_ref(&back)).unwrap();
    assert_eq!(store.farewells(), Ok(vec![]));
    let gone = remove(&back, OWNER, LEAVER);
    store.append(std::slice::from_ref(&gone)).unwrap();
    assert_eq!(store.farewells(), Ok(vec![]));
    assert_eq!(store.dismissed(), Ok(vec![(key(LEAVER), gone)]));
    // Or it has left twice.
    let directory = profile();
    let mut store = of(&directory, &history);
    let again = leaves(LEAVER, &back, &back);
    store.append(&[back]).unwrap();
    store.depart(std::slice::from_ref(&again)).unwrap();
    assert_eq!(store.farewells(), Ok(vec![&again]));
}

/// There is no room for the pairing of a device which has left again, because the member which has added it has
/// signed too much. Then its notice means nothing here, and a store which kept it would not open any more.
#[test]
fn a_notice_is_not_kept_without_the_membership_which_it_ends() {
    let _serial = serial();
    let history = base();
    let directory = profile();
    let mut store = of(&directory, &history);
    let base = &history[2];
    store.append(&[join(base, OWNER, 5, false)]).unwrap();
    let others: Vec<_> = (10..10 + room::MAX_BRANCH_REVISIONS as u8)
        .map(|new| join(&history[0], OWNER, new, false))
        .collect();
    store.append(&others).unwrap();
    let far = join(&others[0], OWNER, 100, false);
    let added = join(&far, OWNER, 8, false);
    let notice = leaves(8, &added, &added);
    let entries = store.entries();
    store
        .append_with(&[], &[far, added], from_ref(&notice))
        .unwrap();
    assert_eq!(store.entries(), entries);
    drop(store);
    let store = open(directory.path()).unwrap();
    assert!(departed(&store).is_empty() && store.revoked().unwrap().left.is_empty());
}

/// The notice says what came before it, so nothing depends on whether the two arrive together.
#[test]
fn a_change_after_leaving_leads_nowhere_also_if_it_arrives_with_the_notice() {
    let _serial = serial();
    let history = base();
    let base = &history[2];
    let notice = leaves(MANAGER, &history[1], base);
    for after in [
        remove(base, MANAGER, LEAVER),
        join(base, MANAGER, 8, true),
        remove(base, MANAGER, OWNER),
    ] {
        let directory = profile();
        let mut store = of(&directory, &history);
        let both = (from_ref(&after), from_ref(&notice));
        store.append_with(both.0, &[], both.1).unwrap();
        assert_eq!(store.head(), Ok(id_of(base)));
        assert!(trusts(&store, OWNER) && trusts(&store, LEAVER));
        assert!(!trusts(&store, MANAGER) && !trusts(&store, 8));
        // Nor beside another change.
        let directory = profile();
        let mut store = of(&directory, &history);
        store.append(&[join(base, OWNER, 5, false)]).unwrap();
        store.append_with(&[], both.0, both.1).unwrap();
        assert!(trusts(&store, OWNER) && trusts(&store, LEAVER));
    }
}

/// The device has left after a change which it has told to nobody. Those which it did tell to somebody have
/// to count for the others as well, or the members could not agree any more.
#[test]
fn a_notice_which_names_an_unknown_head_stops_no_change_of_its_device() {
    let _serial = serial();
    let history = base();
    let told = join(&history[2], MANAGER, 5, false);
    let not_told = join(&told, MANAGER, 6, false);
    let notice = leaves(MANAGER, &history[1], &not_told);
    let directory = profile();
    let mut store = of(&directory, &history);
    store.depart(from_ref(&notice)).unwrap();
    assert!(!trusts(&store, MANAGER));
    store.append(from_ref(&told)).unwrap();
    assert_eq!(store.head(), Ok(id_of(&told)));
    store.append(from_ref(&not_told)).unwrap();
    assert_eq!(store.head(), Ok(id_of(&not_told)));
    // From then on it is known what came later.
    store.append(&[join(&not_told, MANAGER, 7, false)]).unwrap();
    assert_eq!(store.head(), Ok(id_of(&not_told)));
    assert!(!trusts(&store, MANAGER) && trusts(&store, 6));
}

/// A device has left, and its notice names a change by somebody else. Another member shows more than there is room for.
/// If the change were dropped by that, nobody could tell what came later, and the key of the device could let somebody in.
/// The device can also be listed only in the version to which this one goes on later.
#[test]
fn the_last_change_which_a_device_has_known_is_kept_beside_many_others() {
    let _serial = serial();
    let (friend, new) = (4, 9);
    for is_listed in [true, false] {
        let mut history = vec![genesis()];
        for seed in [MANAGER, friend] {
            history.push(join(history.last().unwrap(), OWNER, seed, true));
        }
        let admission = join(&history[2], OWNER, LEAVER, true);
        if is_listed {
            history.push(admission.clone());
        }
        let base = history.last().unwrap().clone();
        let directory = profile();
        let mut store = of(&directory, &history);
        // This device stays before them.
        let ways = [50, 51].map(|new| join(&base, MANAGER, new, false));
        store.append_with(&[], &ways, &[]).unwrap();
        if !is_listed {
            store.append(from_ref(&admission)).unwrap();
        }
        let known = detour(&admission, MANAGER, 30, 3);
        let notice = leaves(LEAVER, &admission, &known[2]);
        store.append_with(&[], &known, &[notice]).unwrap();
        let more = (100..170).map(|new| join(&admission, MANAGER, new, false));
        store
            .append_with(&[], &more.collect::<Vec<_>>(), &[])
            .unwrap();
        assert!(store.revisions().unwrap().len() < history.len() + 80);
        assert_eq!(store.head(), Ok(id_of(&base)));
        assert!(store.ids.contains(&id_of(&known[2])));

        drop(store);
        let mut store = open(directory.path()).unwrap();
        // By a member which has not heard that the device has left.
        let next = remove(&admission, friend, MANAGER);
        store.append_with(&[], from_ref(&next), &[]).unwrap();
        assert_eq!(store.head(), Ok(id_of(&next)));
        let later = join(&next, LEAVER, new, true);
        store.append_with(&[], &[later], &[]).unwrap();
        assert_eq!(store.head(), Ok(id_of(&next)));
        assert!(!trusts(&store, LEAVER) && !trusts(&store, new));
    }
}

/// A member could otherwise lose its removals to devices which it has let in, and which name changes far away.
#[test]
fn a_device_which_was_let_in_does_not_take_the_room_of_a_removal_by_leaving() {
    let _serial = serial();
    let (friend, new) = (4, 9);
    let mut history = vec![genesis()];
    for seed in [MANAGER, friend] {
        history.push(join(history.last().unwrap(), OWNER, seed, true));
    }
    let base = history.last().unwrap();
    let directory = profile();
    let mut store = of(&directory, &history);
    let let_in = join(base, MANAGER, new, true);
    let known = detour(&let_in, new, 30, 4);
    let notice = leaves(new, &let_in, &known[3]);
    let own = join(base, OWNER, 50, false);
    let shown = [&[own, let_in][..], &known].concat();
    SMALL.set(Some((6, 1)));
    store.append_with(&[], &shown, &[notice]).unwrap();
    assert!(store.ids.contains(&id_of(&known[3])));
    let mut line = detour(base, MANAGER, 31, 2);
    line.push(remove(&line[1], MANAGER, friend));
    store.append_with(&[], &line, &[]).unwrap();
    SMALL.set(None);
    assert!(store.ids.contains(&id_of(&line[2])) && !trusts(&store, friend));
    assert!(!store.ids.contains(&id_of(&known[3])));
}

#[test]
fn last_heads_keep_their_dependencies_across_rooms() {
    let _serial = serial();
    let mut history = base();
    let base = history.last().unwrap();
    let (earlier_room, later_room) = if key(OWNER) < key(MANAGER) {
        (OWNER, MANAGER)
    } else {
        (MANAGER, OWNER)
    };
    let first = join(base, later_room, 4, false);
    let second = join(&first, earlier_room, 5, false);
    let last = join(&second, later_room, 6, false);
    let notices = [
        leaves(LEAVER, base, &first),
        leaves(4, &first, &second),
        leaves(5, &second, &last),
    ];
    history.push(join(base, OWNER, 7, false));
    let directory = profile();
    let mut store = of(&directory, &history);
    // There is room for the last heads, but no ordinary room for either admission. The notice
    // in the later room keeps the admission needed by the earlier room.
    SMALL.set(Some((3, 0)));
    let (admission, last_head) = (id_of(&second), id_of(&last));
    store
        .append_with(&[], &[first, second, last], &notices)
        .unwrap();
    for _ in 0..2 {
        assert_eq!(store.head(), Ok(id_of(history.last().unwrap())));
        assert_eq!(
            store.revoked().unwrap().left.get(&admission),
            Some(&Some(last_head))
        );
        drop(store);
        store = open(directory.path()).unwrap();
    }
    SMALL.set(None);
}

/// It is out of the list already, so nothing that it signs can follow that. There is no room for each device which
/// was a member once.
#[test]
fn a_device_which_is_out_of_the_list_gets_no_room_by_leaving() {
    let _serial = serial();
    let mut history = base();
    // Only the last change of these has no room any more, and it would fit into one of its own.
    let known = detour(&history[2], MANAGER, 30, 3);
    let more = detour(&history[2], MANAGER, 31, 2);
    let notice = leaves(LEAVER, &history[2], &known[2]);
    history.push(remove_with(&history[2], OWNER, LEAVER, notice.clone()));
    let directory = profile();
    let mut store = of(&directory, &history);
    SMALL.set(Some((4, 0)));
    let shown = [&known[..], &more].concat();
    store.append_with(&[], &shown, &[notice]).unwrap();
    SMALL.set(None);
    let kept = [&known[0], &known[1], &more[0], &more[1]];
    assert!(kept.iter().all(|change| store.ids.contains(&id_of(change))));
    assert_eq!(store.ids.len(), history.len() + kept.len());
}
