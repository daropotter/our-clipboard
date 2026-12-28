//! Removals on other branches: which ones take effect, and that they stay in effect.
use super::*;
use crate::membership::change::{ChangeError, JoinOffer, NO_RIGHTS};

/// The members of [`start`], and one which joins later. `LOST` is the one to be removed.
const OTHER: u8 = 2;
const LOST: u8 = 3;
const FRIEND: u8 = 4;
const NEW: u8 = 5;

/// Four devices; all but the lost one manage members.
fn start() -> Vec<Revision> {
    let mut history = vec![genesis()];
    for (new, manages) in [(OTHER, true), (LOST, false), (FRIEND, true)] {
        history.push(join(history.last().unwrap(), OWNER, new, manages));
    }
    history
}
/// The own branch, and what may arrive there.
struct Fork {
    history: Vec<Revision>,
    /// The own next change, so that everything else is on another branch.
    ours: Revision,
    /// It is followed by the removal of the other device, by the owner.
    without_other: Revision,
    /// The other device removes the lost one, without knowing of any of this.
    removal: Revision,
}
fn fork() -> Fork {
    let history = start();
    let base = history.last().unwrap();
    let ours = join(base, OWNER, NEW, false);
    Fork {
        without_other: remove(&ours, OWNER, OTHER),
        removal: remove(base, OTHER, LOST),
        ours,
        history,
    }
}
pub(super) fn trusts(store: &MembershipStore, seed: u8) -> bool {
    store.trusted_members().unwrap().contains(&key(seed))
}
pub(super) fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.is_empty() {
        return vec![vec![]];
    }
    let mut all = Vec::new();
    for first in 0..items.len() {
        let mut rest = items.to_vec();
        let item = rest.remove(first);
        for mut order in permutations(&rest) {
            order.insert(0, item.clone());
            all.push(order);
        }
    }
    all
}

#[test]
fn an_accepted_removal_outlasts_its_signer() {
    let _serial = serial();
    let fork = fork();
    let directory = profile();
    let mut store = create(directory.path(), &fork.history).unwrap();
    store.append(std::slice::from_ref(&fork.ours)).unwrap();
    assert!(trusts(&store, LOST));
    store.append(std::slice::from_ref(&fork.removal)).unwrap();
    assert!(!trusts(&store, LOST));
    store
        .append(std::slice::from_ref(&fork.without_other))
        .unwrap();
    assert_eq!(store.head(), Ok(id_of(&fork.without_other)));
    assert!(!trusts(&store, LOST) && !trusts(&store, OTHER));
    // Neither a restart nor the same revisions once more nor later changes bring it back.
    drop(store);
    let mut store = open(directory.path()).unwrap();
    assert!(!trusts(&store, LOST));
    store.append(&fork.history).unwrap();
    store
        .append(&[remove(&fork.without_other, OWNER, NEW)])
        .unwrap();
    assert!(!trusts(&store, LOST) && trusts(&store, FRIEND));
}

/// It does not end with the membership of its signer either, and a new one of the signer does not lift it. Only
/// a new pairing of the removed device does. If the removal arrives after all that, it has no effect.
#[test]
fn an_accepted_removal_outlasts_a_new_pairing_of_its_signer() {
    let _serial = serial();
    let fork = fork();
    let again = join(&fork.without_other, OWNER, OTHER, true);
    let own = [fork.ours.clone(), fork.without_other.clone(), again.clone()];
    for known_before in [true, false] {
        let directory = profile();
        let mut store = create(directory.path(), &fork.history).unwrap();
        store.append(&own[..1]).unwrap();
        let removal = std::slice::from_ref(&fork.removal);
        if known_before {
            store.append(removal).unwrap();
        }
        store.append(&own[1..2]).unwrap();
        store.append(&own[2..]).unwrap();
        store.append(removal).unwrap();
        assert_eq!(store.head(), Ok(id_of(&again)));
        assert!(trusts(&store, OTHER));
        assert_eq!(trusts(&store, LOST), !known_before);
        drop(store);
        let mut store = open(directory.path()).unwrap();
        assert_eq!(trusts(&store, LOST), !known_before);
        // The way back: the list says it as well, and then the device is paired again.
        let without = remove(&again, OWNER, LOST);
        store.append(std::slice::from_ref(&without)).unwrap();
        assert!(!trusts(&store, LOST));
        store.append(&[join(&without, OWNER, LOST, false)]).unwrap();
        assert!(trusts(&store, LOST));
    }
}

#[test]
fn the_revenge_of_a_removed_device_has_no_effect() {
    let _serial = serial();
    let fork = fork();
    let directory = profile();
    let mut store = create(directory.path(), &fork.history).unwrap();
    store
        .append(&[fork.ours.clone(), fork.without_other.clone()])
        .unwrap();
    store.append(std::slice::from_ref(&fork.removal)).unwrap();
    assert!(trusts(&store, LOST));
    assert!(store.revoked().unwrap().is_empty());
    drop(store);
    assert!(trusts(&open(directory.path()).unwrap(), LOST));

    // The same for a device which was put out by a removal on another branch.
    let directory = profile();
    let mut store = create(directory.path(), &fork.history).unwrap();
    let base = fork.history.last().unwrap();
    store.append(std::slice::from_ref(&fork.ours)).unwrap();
    store.append(&[remove(base, FRIEND, OTHER)]).unwrap();
    store.append(std::slice::from_ref(&fork.removal)).unwrap();
    assert!(!trusts(&store, OTHER) && trusts(&store, LOST));
}

/// A device can learn of a removal and of the one of its signer in one step. Then it counts, in
/// whatever order the two are given.
#[test]
fn a_removal_which_arrives_with_that_of_its_signer_counts_in_every_order() {
    let _serial = serial();
    let fork = fork();
    let together = [
        fork.ours.clone(),
        fork.without_other.clone(),
        fork.removal.clone(),
    ];
    let mut seen = 0;
    for order in permutations(&together) {
        // With all three the device has no own branch yet, so it stays where it is.
        for ours_is_known in [true, false] {
            let directory = profile();
            let mut store = create(directory.path(), &fork.history).unwrap();
            if ours_is_known {
                store.append(std::slice::from_ref(&fork.ours)).unwrap();
            }
            store.append(&order).unwrap();
            assert!(!trusts(&store, LOST), "{ours_is_known}");
            assert!(!trusts(&store, OTHER), "{ours_is_known}");
            seen += 1;
        }
    }
    assert_eq!(seen, 12);
}

#[test]
fn a_new_pairing_is_not_undone_by_an_earlier_removal() {
    let _serial = serial();
    let fork = fork();
    let without = remove(&fork.ours, OWNER, LOST);
    let again = join(&without, OWNER, LOST, false);
    let own = [fork.ours.clone(), without.clone(), again.clone()];
    // The removal arrives before the device was removed here as well, before it came back, or after.
    for before in 1..=own.len() {
        let directory = profile();
        let mut store = create(directory.path(), &fork.history).unwrap();
        for (number, next) in own.iter().enumerate() {
            store.append(std::slice::from_ref(next)).unwrap();
            if number + 1 == before {
                store.append(std::slice::from_ref(&fork.removal)).unwrap();
                assert_eq!(trusts(&store, LOST), before == 3);
            }
        }
        assert!(trusts(&store, LOST), "{before}");
        let applied = store.revoked().unwrap().removals.len();
        assert_eq!(applied, usize::from(before == 1));
        drop(store);
        assert!(trusts(&open(directory.path()).unwrap(), LOST), "{before}");
    }
    // One made after that ends the new membership too.
    let directory = profile();
    let mut store = create(directory.path(), &fork.history).unwrap();
    store.append(&own).unwrap();
    let ahead = join(&again, OWNER, 6, false);
    store.append(std::slice::from_ref(&ahead)).unwrap();
    store.append(&[remove(&again, OTHER, LOST)]).unwrap();
    assert!(!trusts(&store, LOST));
}

/// Two branches have added the same device, each with a pairing of its own.
#[test]
fn a_removal_ends_only_the_membership_which_its_signer_knew() {
    let _serial = serial();
    let history = start();
    let base = history.last().unwrap();
    let theirs = join(base, OTHER, NEW, false);
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    store.append(&[join(base, OWNER, NEW, true)]).unwrap();
    store
        .append(&[theirs.clone(), remove(&theirs, OTHER, NEW)])
        .unwrap();
    assert!(trusts(&store, NEW));

    // Removed there, added again and removed again: it is out here in any case.
    let gone = remove(base, OTHER, LOST);
    let back = join(&gone, OTHER, LOST, false);
    store
        .append(&[gone, back.clone(), remove(&back, OTHER, LOST)])
        .unwrap();
    assert!(!trusts(&store, LOST));
}

/// A removal of a device which is no member here has nothing to do.
#[test]
fn a_removal_of_somebody_else_is_kept_only_as_a_revision() {
    let _serial = serial();
    let fork = fork();
    let theirs = join(fork.history.last().unwrap(), OTHER, 6, false);
    let directory = profile();
    let mut store = create(directory.path(), &fork.history).unwrap();
    let without = remove(&fork.ours, OWNER, LOST);
    store.append(&[fork.ours.clone(), without]).unwrap();
    store
        .append(&[theirs.clone(), remove(&theirs, OTHER, 6), fork.removal])
        .unwrap();
    assert!(store.revoked().unwrap().is_empty());
    drop(store);
    open(directory.path()).unwrap();
}

/// Turns the store into one of the second version, with these removals which it has not kept: whom each takes out,
/// the last kept revision which its signer knew, and which one it is.
pub(super) fn second_version(directory: &Path, unkept: &[([u8; 32], RevisionId, RevisionId)]) {
    let connection = Connection::open(database(directory)).unwrap();
    let head: [u8; 32] = connection
        .query_row("SELECT head FROM local", [], |row| row.get(0))
        .unwrap();
    let ids = read_ids(&connection, "SELECT id FROM revisions").unwrap();
    let revoked = Revoked {
        removals: read_ids(&connection, "SELECT id FROM removals").unwrap(),
        ..Revoked::default()
    };
    let digest = second_digest_of(RevisionId(head), &ids, &revoked);
    connection
        .execute_batch(
            "DROP TABLE notices;
            CREATE TABLE unkept (
                gone BLOB NOT NULL, known BLOB NOT NULL, removal BLOB NOT NULL,
                PRIMARY KEY (gone, known, removal)
            );
            PRAGMA user_version=2;",
        )
        .unwrap();
    for (gone, known, removal) in unkept {
        let row = params![gone, known.0, removal.0];
        let sql = "INSERT INTO unkept VALUES (?1,?2,?3)";
        connection.execute(sql, row).unwrap();
    }
    connection
        .execute("UPDATE local SET digest=?1", params![digest])
        .unwrap();
}

/// Turns the store into one of the fourth version, which had no notices.
pub(super) fn fourth_version(directory: &Path) {
    let connection = Connection::open(database(directory)).unwrap();
    let head: [u8; 32] = connection
        .query_row("SELECT head FROM local", [], |row| row.get(0))
        .unwrap();
    let ids = read_ids(&connection, "SELECT id FROM revisions").unwrap();
    let revoked = Revoked {
        removals: read_ids(&connection, "SELECT id FROM removals").unwrap(),
        ..Revoked::default()
    };
    connection
        .execute(
            "UPDATE local SET digest=?1",
            params![fourth_digest_of(RevisionId(head), &ids, &revoked)],
        )
        .unwrap();
    connection
        .execute_batch("DROP TABLE notices; PRAGMA user_version=4;")
        .unwrap();
}

/// Turns the store into one of the first version, whose application kept only the revisions.
pub(super) fn first_version(directory: &Path) {
    let connection = Connection::open(database(directory)).unwrap();
    let head: [u8; 32] = connection
        .query_row("SELECT head FROM local", [], |row| row.get(0))
        .unwrap();
    let ids = read_ids(&connection, "SELECT id FROM revisions").unwrap();
    connection
        .execute(
            "UPDATE local SET digest=?1",
            params![first_digest_of(RevisionId(head), &ids)],
        )
        .unwrap();
    connection
        .execute_batch("DROP TABLE removals; DROP TABLE notices; PRAGMA user_version=1;")
        .unwrap();
}
fn version(directory: &Path) -> i64 {
    number(
        &Connection::open(database(directory)).unwrap(),
        "PRAGMA user_version",
    )
    .unwrap()
}

#[test]
fn a_store_of_the_first_version_keeps_the_removals_in_force() {
    let _serial = serial();
    let fork = fork();
    let directory = profile();
    let mut store = create(directory.path(), &fork.history).unwrap();
    store
        .append(&[fork.ours.clone(), fork.removal.clone()])
        .unwrap();
    // Without a head of its own the device is at the fork. Give it one, as before.
    drop(store);
    std::fs::remove_dir_all(directory.path()).unwrap();
    let directory = profile();
    let mut store = create(directory.path(), &fork.history).unwrap();
    store.append(std::slice::from_ref(&fork.ours)).unwrap();
    store.append(std::slice::from_ref(&fork.removal)).unwrap();
    let saved = state(&store);
    drop(store);
    first_version(directory.path());
    assert_eq!(version(directory.path()), 1);

    // A crash before the new version is committed leaves the old one, which can still be opened.
    helper(directory.path(), "change 0", false);
    let mut store = open(directory.path()).unwrap();
    assert_eq!(state(&store), saved);
    assert_eq!(
        store.revoked().unwrap().removals,
        [id_of(&fork.removal)].into()
    );
    store
        .append(std::slice::from_ref(&fork.without_other))
        .unwrap();
    assert!(!trusts(&store, LOST));
    drop(store);
    assert_eq!(version(directory.path()), SCHEMA_VERSION);
    assert!(!trusts(&open(directory.path()).unwrap(), LOST));

    // One which had no effect in the first version gets none now.
    let directory = profile();
    let mut store = create(directory.path(), &fork.history).unwrap();
    store
        .append(&[fork.ours.clone(), fork.without_other.clone()])
        .unwrap();
    store.append(&[fork.removal]).unwrap();
    drop(store);
    first_version(directory.path());
    assert!(trusts(&open(directory.path()).unwrap(), LOST));
}

/// Stores what no store takes any more, as an earlier version did. The last one is the head then.
fn force(directory: &Path, refused: &[Revision], version: i64) {
    let connection = Connection::open(database(directory)).unwrap();
    for revision in refused {
        connection
            .execute(
                "INSERT INTO revisions VALUES (?1,?2)",
                params![id_of(revision).0, revision.to_wire()],
            )
            .unwrap();
    }
    let head = id_of(refused.last().unwrap());
    let ids = read_ids(&connection, "SELECT id FROM revisions").unwrap();
    connection
        .execute(
            "UPDATE local SET head=?1,digest=?2",
            params![head.0, digest_of(head, &ids, &Revoked::default())],
        )
        .unwrap();
    match version {
        1 => first_version(directory),
        2 => second_version(directory, &[]),
        4 => fourth_version(directory),
        _ => assert_eq!(version, SCHEMA_VERSION),
    }
}

/// A member with a modified program had signed it, and the version of that time had nothing against it. That is no
/// damage. The group cannot go on, and a new one can be made after its two files were deleted.
#[test]
fn a_change_which_only_the_present_rules_refuse_is_not_called_damage() {
    use crate::membership::{chain::MAX_JOIN_HEIGHT, pending::LocalGroup};
    let _serial = serial();
    let history = start();
    let base = history.last().unwrap();
    let notice = |seed: u8| LeaveNotice {
        group: group(),
        device: key(seed),
        admitted_at: id_of(base),
        last_head: id_of(base),
        signature: [1; 64],
    };
    let with_notices = |revision: Revision, count: usize| {
        let mut body = revision.body().clone();
        body.leave_notices = [notice(LOST), notice(FRIEND)][..count].to_vec();
        body.leave_notices.sort_by_key(|notice| notice.device);
        sign(body)
    };
    let mut long = history.clone();
    while (long.last().unwrap().body().height) < MAX_JOIN_HEIGHT {
        let last = long.last().unwrap();
        let next = match long.len() % 2 {
            0 => join(last, OWNER, 9, false),
            _ => remove(last, OWNER, 9),
        };
        long.push(next);
    }
    let late = join(long.last().unwrap(), OWNER, NEW, false);
    for (history, refused) in [
        (&history, with_notices(join(base, OTHER, NEW, false), 1)),
        (&history, with_notices(remove(base, OTHER, LOST), 2)),
        (&long, late),
    ] {
        // What builds on it makes no difference.
        let next = remove(&refused, OWNER, FRIEND);
        for refused in [&[refused.clone()][..], &[refused.clone(), next]] {
            for version in [1, 2, 4, SCHEMA_VERSION] {
                let directory = profile();
                drop(create(directory.path(), history).unwrap());
                force(directory.path(), refused, version);
                let path = directory.path();
                let before = std::fs::read(database(path)).unwrap();
                assert_eq!(open_error(path), E::NotAllowedAnyMore);
                let group = LocalGroup::open(path, key(OWNER));
                assert!(matches!(group, Err(E::NotAllowedAnyMore)));
                assert_eq!(std::fs::read(database(path)).unwrap(), before);

                std::fs::remove_dir_all(path.join(DIRECTORY)).unwrap();
                std::fs::remove_file(path.join(RECORD)).unwrap();
                assert_eq!(open_error(path), E::NotInitialized);
                drop(create(path, &history[..1]).unwrap());
                open(path).unwrap();
            }
        }
    }

    // Whatever else is wrong with it is still damage.
    let refused = with_notices(join(base, OTHER, NEW, false), 1);
    let not_allowed = join(base, LOST, NEW, false);
    for (stored, statement) in [
        (vec![&refused], "UPDATE local SET digest=zeroblob(32)"),
        (vec![&refused], "DELETE FROM revisions WHERE rowid=1"),
        (vec![&not_allowed], ""),
        (vec![&not_allowed, &refused], ""),
    ] {
        for version in [1, 2, 4, SCHEMA_VERSION] {
            let directory = profile();
            drop(create(directory.path(), &history).unwrap());
            let stored: Vec<_> = stored.iter().map(|r| (*r).clone()).collect();
            force(directory.path(), &stored, version);
            sql(directory.path(), statement);
            assert_eq!(open_error(directory.path()), E::InvalidState);
        }
    }
}

/// The same for the two versions after that.
#[test]
fn a_store_of_a_later_version_keeps_the_removals_in_force() {
    let _serial = serial();
    let fork = fork();
    for earlier in [2, 4] {
        let directory = profile();
        let mut store = create(directory.path(), &fork.history).unwrap();
        // The signer of the removal in force is out by now, so the revisions alone would not tell it.
        for change in [&fork.ours, &fork.removal, &fork.without_other] {
            store.append(std::slice::from_ref(change)).unwrap();
        }
        let saved = (state(&store), store.revoked().unwrap().clone());
        assert!(!trusts(&store, LOST) && !trusts(&store, OTHER));
        drop(store);
        match earlier {
            2 => second_version(directory.path(), &[]),
            _ => fourth_version(directory.path()),
        }
        assert_eq!(version(directory.path()), earlier);
        // A crash before the new version is committed leaves the old one, which can still be opened.
        helper(directory.path(), "change 0", false);
        assert_eq!(version(directory.path()), earlier);
        for _ in 0..2 {
            let store = open(directory.path()).unwrap();
            assert_eq!((state(&store), store.revoked().unwrap().clone()), saved);
            assert!(!trusts(&store, LOST));
            drop(store);
            assert_eq!(version(directory.path()), SCHEMA_VERSION);
        }
    }
}

/// Without that removal the device would be trusted again, so the store is refused, and stays as it is.
#[test]
fn a_store_with_a_removal_which_was_not_kept_is_refused() {
    let _serial = serial();
    let fork = fork();
    let last = id_of(fork.history.last().unwrap());
    // Which one it is, or only that there was one.
    for removal in [id_of(&fork.removal), last] {
        let directory = profile();
        let mut store = create(directory.path(), &fork.history).unwrap();
        store.append(std::slice::from_ref(&fork.ours)).unwrap();
        assert!(trusts(&store, LOST));
        drop(store);
        second_version(directory.path(), &[(key(LOST), last, removal)]);
        let before = fs::read(database(directory.path())).unwrap();
        for _ in 0..2 {
            assert_eq!(open_error(directory.path()), E::RemovalNotKept);
        }
        assert_eq!(fs::read(database(directory.path())).unwrap(), before);
        assert_eq!(version(directory.path()), 2);
    }
}

#[test]
fn a_damaged_store_of_a_later_version_is_not_migrated() {
    let _serial = serial();
    let fork = fork();
    for statement in [
        "UPDATE local SET digest=zeroblob(32)",
        "DELETE FROM removals",
        "DROP TABLE removals",
        "INSERT INTO removals VALUES (zeroblob(32))",
    ] {
        for earlier in [2, 4] {
            let directory = profile();
            let mut store = create(directory.path(), &fork.history).unwrap();
            store.append(std::slice::from_ref(&fork.ours)).unwrap();
            store.append(std::slice::from_ref(&fork.removal)).unwrap();
            drop(store);
            match earlier {
                2 => second_version(directory.path(), &[]),
                _ => fourth_version(directory.path()),
            }
            sql(directory.path(), statement);
            assert_eq!(open_error(directory.path()), E::InvalidState, "{statement}");
            assert_eq!(version(directory.path()), earlier);
        }
    }
    // Nor without the table which would tell that a removal was not kept.
    let (directory, _) = populated();
    second_version(directory.path(), &[]);
    sql(directory.path(), "DROP TABLE unkept");
    assert_eq!(open_error(directory.path()), E::InvalidState);
}

/// A removal has taken out its signer, and builds on a removal by that one. The fourth version did not count that
/// one then. This one does, as for whoever hears of both only now. That is no damage.
#[test]
fn a_store_of_an_earlier_version_is_judged_by_the_present_rules() {
    let _serial = serial();
    let mut history = fork().history;
    history.push(join(history.last().unwrap(), OWNER, 30, true));
    let without_it = remove(history.last().unwrap(), FRIEND, 30);
    history.push(join(history.last().unwrap(), OWNER, 31, false));
    let base = history.last().unwrap();
    let joined = join(base, OWNER, NEW, false);
    let earlier = remove(&joined, OTHER, NEW);
    let later = remove(&earlier, FRIEND, OTHER);
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    let way = join(base, 30, 20, false);
    let known = [joined.clone(), way, earlier.clone(), later.clone()];
    store.append(&known).unwrap();
    assert_eq!(store.head(), Ok(id_of(base)));
    assert_eq!(store.revoked().unwrap().removals, [id_of(&later)].into());
    // With that member out only one way is left, up to the next two.
    let next = join(&joined, OWNER, 21, false);
    store.append(&[next, without_it]).unwrap();
    assert_eq!(store.head(), Ok(id_of(&joined)));
    let trusted = store.trusted_members().unwrap();
    let removals = store.revoked().unwrap().removals.clone();
    assert!(removals.contains(&id_of(&earlier)) && !trusts(&store, NEW));
    drop(store);
    let connection = Connection::open(database(directory.path())).unwrap();
    let row = params![id_of(&earlier).0];
    let sql = "DELETE FROM removals WHERE id=?1";
    assert_eq!(connection.execute(sql, row), Ok(1));
    drop(connection);
    fourth_version(directory.path());
    for _ in 0..2 {
        let store = open(directory.path()).unwrap();
        assert_eq!(store.revoked().unwrap().removals, removals);
        assert_eq!(store.trusted_members().unwrap(), trusted);
    }
}

#[test]
fn a_damaged_store_of_the_first_version_is_not_migrated() {
    let _serial = serial();
    let (directory, _) = populated();
    first_version(directory.path());
    sql(directory.path(), "UPDATE local SET digest=zeroblob(32)");
    assert_eq!(open_error(directory.path()), E::InvalidState);
    assert_eq!(version(directory.path()), 1);
    // Nor is the present version taken for the first one.
    let (directory, _) = populated();
    sql(directory.path(), "PRAGMA user_version=1");
    assert_eq!(open_error(directory.path()), E::InvalidState);
}

#[test]
fn applied_removals_cannot_be_lost_from_the_store_unnoticed() {
    let _serial = serial();
    let fork = fork();
    let redone = |directory: &Path, revoked: &Revoked| {
        let connection = Connection::open(database(directory)).unwrap();
        let ids = read_ids(&connection, "SELECT id FROM revisions").unwrap();
        let digest = digest_of(id_of(&fork.ours), &ids, revoked);
        connection
            .execute("UPDATE local SET digest=?1", params![digest])
            .unwrap();
    };
    for statement in [
        "DELETE FROM removals",
        "DROP TABLE removals",
        "INSERT INTO removals VALUES (zeroblob(32))",
        "UPDATE removals SET id=x'00'",
    ] {
        let directory = profile();
        let mut store = create(directory.path(), &fork.history).unwrap();
        store.append(std::slice::from_ref(&fork.ours)).unwrap();
        store.append(std::slice::from_ref(&fork.removal)).unwrap();
        drop(store);
        sql(directory.path(), statement);
        assert_eq!(open_error(directory.path()), E::InvalidState, "{statement}");
        // Also with a digest which fits: its signer may remove here, so it has to be in force.
        if statement == "DELETE FROM removals" {
            redone(directory.path(), &Revoked::default());
            assert_eq!(open_error(directory.path()), E::InvalidState);
        }
    }
    // Nor can there be one which is no removal on another branch, whatever the digest says.
    let applied = id_of(&fork.removal);
    let nobody = join(&fork.ours, OWNER, 9, false);
    let more = |id: &Revision| Revoked {
        removals: [applied, id_of(id)].into(),
        ..Revoked::default()
    };
    let own_removal = remove(fork.history.last().unwrap(), OWNER, 9);
    let last = fork.history.last().unwrap();
    let none = Revoked {
        removals: [applied].into(),
        ..Revoked::default()
    };
    for (revoked, fits) in [
        (more(last), false),
        (more(&fork.history[0]), false),
        (more(&fork.ours), false),
        (more(&nobody), false),
        (more(&own_removal), false),
        (none, true),
    ] {
        let directory = profile();
        let mut store = create(directory.path(), &fork.history).unwrap();
        store.append(std::slice::from_ref(&fork.ours)).unwrap();
        store.append(std::slice::from_ref(&fork.removal)).unwrap();
        drop(store);
        let connection = Connection::open(database(directory.path())).unwrap();
        for id in &revoked.removals {
            let sql = "INSERT OR IGNORE INTO removals VALUES (?1)";
            connection.execute(sql, params![id.0]).unwrap();
        }
        drop(connection);
        redone(directory.path(), &revoked);
        assert_eq!(open(directory.path()).is_ok(), fits, "{revoked:?}");
    }
}

/// Run by the crash helper: appends the removal, or only opens the store, and dies after so many
/// crash points.
pub(super) fn die_in_a_change(directory: &Path, after: u32) {
    CRASH_AFTER.set(Some(after));
    let mut store = open(directory).unwrap();
    let _ = store.append(&[fork().removal]);
    panic!("no crash");
}

/// The revision and its effect are stored together: a crash leaves both or neither.
#[test]
fn a_crash_leaves_a_removal_with_its_effect_or_not_at_all() {
    let _serial = serial();
    let fork = fork();
    for (after, stored) in [(0, false), (1, true)] {
        let directory = profile();
        let mut store = create(directory.path(), &fork.history).unwrap();
        store.append(std::slice::from_ref(&fork.ours)).unwrap();
        drop(store);
        helper(directory.path(), &format!("change {after}"), false);
        let mut store = open(directory.path()).unwrap();
        assert_eq!(store.ids.contains(&id_of(&fork.removal)), stored);
        assert_eq!(trusts(&store, LOST), !stored);
        store
            .append(std::slice::from_ref(&fork.without_other))
            .unwrap();
        assert_eq!(trusts(&store, LOST), !stored);
    }
}

/// Another member has used up its room. That is not the room of the one which has signed the removal.
#[test]
fn a_removal_is_kept_although_another_member_has_shown_too_much() {
    let _serial = serial();
    let fork = fork();
    // As many as may be kept, beside each other or one after the other.
    let short: Vec<_> = (10..10 + room::MAX_BRANCH_REVISIONS as u8)
        .map(|new| join(&fork.history[0], OWNER, new, false))
        .collect();
    let mut long = vec![join(&fork.history[0], OWNER, 10, false)];
    while long.len() < room::MAX_BRANCH_REVISIONS {
        let new = 10 + long.len() as u8;
        long.push(join(long.last().unwrap(), OWNER, new, false));
        if long.last().unwrap().body().members.len() == MAX_MEMBERS {
            break;
        }
    }
    let rest = room::MAX_BRANCH_REVISIONS - long.len();
    long.extend((0..rest as u8).map(|new| join(&fork.history[0], OWNER, 150 + new, false)));
    for others in [short, long] {
        let directory = profile();
        let mut store = create(directory.path(), &fork.history).unwrap();
        store.append(std::slice::from_ref(&fork.ours)).unwrap();
        store.append(&others).unwrap();
        let before = store.revisions().unwrap().len();
        // Neither a further one nor what somebody without the right has signed.
        let more = join(&others[0], OWNER, 100, false);
        store.append(&[more]).unwrap();
        assert_eq!(store.revisions().unwrap().len(), before);
        let entries = store.entries().unwrap();
        for _ in 0..2 {
            store.append(std::slice::from_ref(&fork.removal)).unwrap();
            assert!(store.revisions().unwrap().contains(&fork.removal));
            assert_eq!(store.revisions().unwrap().len(), before + 1);
            assert!(!trusts(&store, LOST));
            // The session notices it once: the change, and that it is in force.
            assert_eq!(store.entries(), Ok(entries + 2));
        }
        store
            .append(std::slice::from_ref(&fork.without_other))
            .unwrap();
        drop(store);
        let mut store = open(directory.path()).unwrap();
        assert!(!trusts(&store, LOST) && trusts(&store, FRIEND));
        // It ends this membership and no later one.
        let without = remove(&fork.without_other, OWNER, LOST);
        store
            .append(&[without.clone(), join(&without, OWNER, LOST, false)])
            .unwrap();
        assert!(trusts(&store, LOST));
    }
}

/// A removal in force counts against its target also when that one's revenge arrives beside many others.
#[test]
fn the_revenge_of_a_removed_device_has_no_effect_beside_many_others_either() {
    let _serial = serial();
    let fork = fork();
    let base = fork.history.last().unwrap();
    let directory = profile();
    let mut store = create(directory.path(), &fork.history).unwrap();
    store.append(std::slice::from_ref(&fork.ours)).unwrap();
    store.append(&[remove(base, FRIEND, OTHER)]).unwrap();
    assert!(!trusts(&store, OTHER));
    let others: Vec<_> = (10..16)
        .map(|new| join(&fork.history[0], OWNER, new, false))
        .collect();
    store.append(&others).unwrap();
    let entries = store.entries();
    // The removal is signed by OTHER.
    store.append(std::slice::from_ref(&fork.removal)).unwrap();
    assert!(trusts(&store, LOST));
    assert_eq!(store.entries(), entries.map(|entries| entries + 1));
}

/// Whom the members look for, and what they show it.
#[test]
fn the_latest_removal_of_each_device_which_is_out_can_be_shown_to_it() {
    let _serial = serial();
    let fork = fork();
    let directory = profile();
    let mut store = create(directory.path(), &fork.history).unwrap();
    let mut add = |revision: &Revision| {
        store.append(std::slice::from_ref(revision)).unwrap();
        let dismissed = store.dismissed().unwrap();
        let seed = |wanted: [u8; 32]| (1..40).find(|seed| key(*seed) == wanted).unwrap();
        let of = |(key, by): &([u8; 32], Revision)| (seed(*key), id_of(by));
        dismissed.iter().map(of).collect::<Vec<_>>()
    };
    assert_eq!(add(&fork.ours), []);
    // On another branch, of a device which is still listed here.
    let elsewhere = (LOST, id_of(&fork.removal));
    assert_eq!(add(&fork.removal), [elsewhere]);
    let gone = (OTHER, id_of(&fork.without_other));
    assert_eq!(add(&fork.without_other), [gone, elsewhere]);
    // The own history says it as well. The device may know that branch or this one.
    let without = remove(&fork.without_other, OWNER, LOST);
    assert_eq!(add(&without), [(LOST, id_of(&without)), gone]);
    // It is a member again, and then out again.
    let back = join(&without, OWNER, LOST, false);
    assert_eq!(add(&back), [gone]);
    let again = remove(&back, OWNER, LOST);
    assert_eq!(add(&again), [(LOST, id_of(&again)), gone]);
    let mut tip = again;
    // Several branches put out the same device, which is still listed. The one which is furthest on counts,
    // whatever its ID is.
    for new in [40, 41, 42] {
        let directory = profile();
        let mut store = create(directory.path(), &fork.history).unwrap();
        let base = fork.history.last().unwrap();
        let further = join(base, OTHER, new, false);
        let removals = [remove(base, OTHER, LOST), remove(&further, OTHER, LOST)];
        store.append(std::slice::from_ref(&fork.ours)).unwrap();
        store
            .append(&[further, removals[0].clone(), removals[1].clone()])
            .unwrap();
        assert_eq!(
            store.dismissed(),
            Ok(vec![(key(LOST), removals[1].clone())])
        );
    }
    for seed in 20..30 {
        let joined = join(&tip, OWNER, seed, false);
        add(&joined);
        tip = remove(&joined, OWNER, seed);
        add(&tip);
    }
    let left: Vec<u8> = add(&tip).into_iter().map(|(seed, _)| seed).collect();
    assert_eq!(left, [29, 28, 27, 26, 25, 24, 23, 22]);
}

/// Also if everybody is trusted everywhere: the other side could not learn of the new device.
#[test]
fn nobody_can_be_added_while_the_history_is_split() {
    let _serial = serial();
    let fork = fork();
    let directory = profile();
    let mut store = create(directory.path(), &fork.history).unwrap();
    let offer = |store: &_| JoinOffer::new(store, key(OWNER), NO_RIGHTS).map(|_| ());
    store.append(std::slice::from_ref(&fork.ours)).unwrap();
    assert_eq!(offer(&store), Ok(()));
    let base = fork.history.last().unwrap();
    store.append(&[join(base, OWNER, 9, false)]).unwrap();
    assert!(store.revoked().unwrap().is_empty());
    assert_eq!(offer(&store), Err(ChangeError::Conflict));
}

/// What a device knows, without a disk.
pub(super) struct InMemory {
    pub revisions: Vec<Revision>,
    pub head: RevisionId,
    pub revoked: Revoked,
    pub trusted: BTreeSet<[u8; 32]>,
    /// The memberships at its head, by their admissions, with whether they are trusted.
    memberships: Vec<(RevisionId, bool)>,
}
impl InMemory {
    pub fn new(history: &[Revision]) -> Self {
        let mut device = Self {
            head: id_of(&history[0]),
            revisions: Vec::new(),
            revoked: Revoked::default(),
            trusted: BTreeSet::new(),
            memberships: Vec::new(),
        };
        device.take(history);
        device
    }
    pub fn take(&mut self, new: &[Revision]) {
        let all = self.revisions.len() + new.len();
        self.hear(new);
        assert_eq!(self.revisions.len(), all, "nobody says too much here");
    }
    /// Any revisions, also known ones and more than can be kept.
    pub fn hear(&mut self, new: &[Revision]) {
        for revision in new {
            if !self.revisions.contains(revision) {
                self.revisions.push(revision.clone());
            }
        }
        let chain = judge(group(), &self.revisions).unwrap();
        let place = settle_down(
            chain.clone(),
            &chain.ids().collect(),
            self.head,
            &self.revoked.removals,
            &Notices::new(),
            None,
            MAX_ROUNDS,
        );
        (self.head, self.revoked) = (place.head, place.revoked);
        assert!(is_consistent(&chain, self.head, &self.revoked));
        self.trusted = chain.trusted_members(self.head, &self.revoked);
        let members = &chain.revision(self.head).unwrap().members;
        self.memberships = (members.iter())
            .map(|member| {
                let admission = chain.admission(self.head, &member.key).unwrap();
                (admission, self.trusted.contains(&member.key))
            })
            .collect();
        drop(chain);
        (self.revisions).retain(|revision| place.kept.contains(&id_of(revision)));
    }
}

/// Devices which have seen the same revisions, whatever the order: how those differ which stand at the
/// same head. Says how many pairs did.
fn differences(devices: &[InMemory]) -> usize {
    let mut found = 0;
    let chain = judge(group(), &devices[0].revisions).unwrap();
    for (number, one) in devices.iter().enumerate() {
        for other in &devices[..number] {
            if one.head != other.head || one.revoked == other.revoked {
                continue;
            }
            for (has, lacks) in [(one, other), (other, one)] {
                for removal in has.revoked.removals.difference(&lacks.revoked.removals) {
                    // It can have been overtaken by the common history.
                    if !chain.ends_at(lacks.head, *removal) {
                        continue;
                    }
                    // Who lacks it does not trust its signer any more, or only by a later pairing. It
                    // learned so before it had the removal, and the other device after it.
                    let body = chain.revision(*removal).unwrap();
                    let signer = body.signers[0];
                    let signed_as = chain.admission(body.parents[0], &signer);
                    let same = chain.admission(lacks.head, &signer) == signed_as;
                    assert!(!same || !lacks.trusted.contains(&signer));
                }
            }
            found += usize::from(one.trusted != other.trusted);
        }
    }
    found
}

/// Every order in which the parts of a fork can arrive, one by one.
#[test]
fn devices_differ_only_about_the_removals_of_a_removed_device() {
    let fork = fork();
    let base = fork.history.last().unwrap();
    let parts = |removal: &Revision| {
        [
            fork.ours.clone(),
            fork.without_other.clone(),
            removal.clone(),
        ]
    };
    let arrive = |parts: &[Revision]| -> Vec<InMemory> {
        let in_order = |order: &Vec<Revision>| {
            let at = |wanted: &Revision| order.iter().position(|known| known == wanted);
            at(&fork.ours) < at(&fork.without_other) && at(&fork.ours) == Some(0)
        };
        let orders = permutations(parts);
        (orders.iter().filter(|order| in_order(order)))
            .map(|order| {
                let mut device = InMemory::new(&fork.history);
                for next in order {
                    device.take(std::slice::from_ref(next));
                }
                device
            })
            .collect()
    };
    // The other device is removed here, so what it has removed depends on the order.
    let devices = arrive(&parts(&fork.removal));
    assert_eq!(devices.len(), 2);
    assert_eq!(differences(&devices), 1);
    // The friend stays, so that all agree about what it has removed.
    let devices = arrive(&parts(&remove(base, FRIEND, LOST)));
    assert_eq!(differences(&devices), 0);
    assert!(devices.iter().all(|d| !d.trusted.contains(&key(LOST))));
    // Here the friend removes the owner as well, on a branch of its own.
    let mut more = parts(&fork.removal).to_vec();
    more.push(remove(base, FRIEND, OWNER));
    let devices = arrive(&more);
    assert_eq!(devices.len(), 6);
    assert!(devices.iter().all(|d| !d.trusted.contains(&key(OWNER))));
    differences(&devices);
}

/// Deterministic test randomness (xorshift).
pub(super) struct Random(u64);
impl Random {
    pub fn new(case: u64) -> Self {
        Self(case.wrapping_mul(0x9E37_79B9_7F4A_7C15))
    }
    pub fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit as u64) as usize
    }
}
/// Random histories, which several devices get in random orders and portions.
#[test]
fn random_orders_of_arrival_differ_only_in_that_way() {
    let mut found = [0; 2];
    for case in 1..=40u64 {
        let mut random = Random::new(case);
        let mut history = start();
        while history.len() < 13 {
            let parent = &history[history.len() - 1 - random.below(4)];
            let members = &parent.body().members;
            let seeds: Vec<u8> = (1..=6)
                .filter(|s| members.iter().any(|m| m.key == key(*s)))
                .collect();
            let managers = members.iter().filter(|m| m.rights.may_remove);
            let managers: Vec<u8> = managers
                .filter_map(|m| (1..=6).find(|seed| key(*seed) == m.key))
                .collect();
            if managers.is_empty() {
                continue;
            }
            let by = managers[random.below(managers.len())];
            let target = 1 + random.below(6) as u8;
            if target == by {
                continue;
            }
            let next = match seeds.contains(&target) {
                true => remove(parent, by, target),
                false => join(parent, by, target, random.below(3) > 0),
            };
            if !history.contains(&next) {
                history.push(next);
            }
        }
        let devices: Vec<InMemory> = (0..4)
            .map(|_| {
                let mut device = InMemory::new(&history[..1]);
                let mut left = history[1..].to_vec();
                let mut ended: BTreeSet<RevisionId> = BTreeSet::new();
                while !left.is_empty() {
                    // Some of those whose parents are there, together.
                    let mut portion: Vec<Revision> = Vec::new();
                    for _ in 0..=random.below(3) {
                        let known = |id: &RevisionId| {
                            (device.revisions.iter().chain(&portion))
                                .any(|known| id_of(known) == *id)
                        };
                        let possible: Vec<usize> = (0..left.len())
                            .filter(|i| left[*i].body().parents.iter().all(known))
                            .collect();
                        if possible.is_empty() {
                            break;
                        }
                        portion.push(left.remove(possible[random.below(possible.len())]));
                    }
                    device.take(&portion);
                    // Who is out stays out, unless there is a new pairing.
                    for (admission, trusted) in &device.memberships {
                        if !trusted {
                            ended.insert(*admission);
                        }
                        assert_eq!(*trusted, !ended.contains(admission));
                    }
                }
                device
            })
            .collect();
        let differ = differences(&devices);
        found[0] += differ;
        found[1] += usize::from(devices.iter().any(|d| !d.revoked.is_empty()));
    }
    // Both have to happen for this to say anything.
    assert!(found[0] > 0 && found[1] > 10, "{found:?}");
}
