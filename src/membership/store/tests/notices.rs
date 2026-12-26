//! Notices of devices which have left: which membership they end, and that they are kept.
use super::*;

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
    // On another branch, so that only the notice says anything about device 2.
    let ours = join(base, OWNER, 5, false);
    for (notice, left) in [(good, true), (forged, false)] {
        let directory = profile();
        let mut store = of(&directory, &history);
        store.append(std::slice::from_ref(&ours)).unwrap();
        let revision = remove_with(base, OWNER, LEAVER, notice);
        store.append(std::slice::from_ref(&revision)).unwrap();
        assert!(store.revisions().unwrap().contains(&revision));
        assert!(!trusts(&store, LEAVER));
        assert_eq!(trusts(&store, MANAGER), !left);
        assert_eq!(departed(&store).len(), usize::from(left));
        drop(store);
        let store = open(directory.path()).unwrap();
        assert_eq!(trusts(&store, MANAGER), !left);
    }
}

#[test]
fn a_notice_counts_although_there_is_no_room_for_its_revision() {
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
    let revision = remove_with(base, OWNER, LEAVER, notice.clone());
    assert_eq!(store.append(&[revision]), Err(E::TooManyBranches));
    assert!(!trusts(&store, LEAVER) && !trusts(&store, MANAGER));
    assert_eq!(departed(&store), [notice]);
    drop(store);
    assert!(!trusts(&open(directory.path()).unwrap(), MANAGER));
}

/// What a device has signed before it left still counts, if both are heard of together.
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
    store.append(&[ours]).unwrap();
    store.depart(&[notice]).unwrap();
    store.append(&[revenge]).unwrap();
    assert!(trusts(&store, LEAVER));
}

/// The second version has kept such a revision, and not looked at the notice in it.
#[test]
fn a_store_of_the_second_version_takes_over_the_notices_which_it_has() {
    let _serial = serial();
    let history = base();
    let base = &history[2];
    let notice = leaves(MANAGER, &history[1], base);
    let carried = remove_with(base, OWNER, LEAVER, notice.clone());
    let ours = join(base, OWNER, 5, false);
    let downgrade = |directory: &Path, revoked: &Revoked| {
        let connection = Connection::open(database(directory)).unwrap();
        let head: [u8; 32] = connection
            .query_row("SELECT head FROM local", [], |row| row.get(0))
            .unwrap();
        let ids = read_ids(&connection, "SELECT id FROM revisions").unwrap();
        connection
            .execute_batch("DROP TABLE notices; DELETE FROM ended; PRAGMA user_version=2;")
            .unwrap();
        let digest = second_digest_of(RevisionId(head), &ids, revoked);
        connection
            .execute("UPDATE local SET digest=?1", params![digest])
            .unwrap();
    };
    let directory = profile();
    let mut store = of(&directory, &history);
    store.append(&[ours]).unwrap();
    store.append(&[carried]).unwrap();
    let revoked = Revoked {
        admissions: BTreeSet::new(),
        ..store.revoked().unwrap().clone()
    };
    drop(store);
    downgrade(directory.path(), &revoked);
    // Once to convert it, and once more.
    for _ in 0..2 {
        let store = open(directory.path()).unwrap();
        assert!(!trusts(&store, MANAGER) && !trusts(&store, LEAVER));
        assert_eq!(departed(&store), std::slice::from_ref(&notice));
    }
    // A wrong digest is not carried over.
    downgrade(directory.path(), &Revoked::default());
    assert_eq!(open_error(directory.path()), E::InvalidState);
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
        "DELETE FROM ended",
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
