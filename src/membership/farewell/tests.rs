use super::*;
use crate::membership::{
    change,
    pending::LocalGroup,
    store::tests::{self as members, helper, key, serial},
};

const OWNER: u8 = 1;
const LEAVER: u8 = 3;

fn device(seed: u8) -> DeviceIdentity {
    DeviceIdentity::from_test_seed(seed)
}
/// Devices 1, 2 and 3.
fn history() -> Vec<Revision> {
    let first = members::genesis();
    let second = members::join(&first, OWNER, 2, true);
    let third = members::join(&second, OWNER, LEAVER, false);
    vec![first, second, third]
}
fn member(seed: u8, history: &[Revision]) -> tempfile::TempDir {
    let directory = members::profile();
    let group = members::group();
    MembershipStore::initialize(directory.path(), key(seed), group, history).unwrap();
    directory
}
fn open(profile: &tempfile::TempDir, seed: u8) -> Option<MembershipStore> {
    match LocalGroup::open(profile.path(), key(seed)).unwrap() {
        LocalGroup::Member(store) => Some(store),
        LocalGroup::None => None,
        LocalGroup::Pending(_) => panic!("pending"),
    }
}
fn farewell(profile: &tempfile::TempDir, seed: u8) -> Option<Farewell> {
    Farewell::load(profile.path(), key(seed)).unwrap()
}
fn file(profile: &tempfile::TempDir) -> std::path::PathBuf {
    profile.path().join(store::DIRECTORY).join(FILE)
}

#[test]
fn a_device_which_leaves_keeps_only_its_notice_and_can_have_another_group() {
    let _serial = serial();
    let history = history();
    let profile = member(LEAVER, &history);
    fs::write(profile.path().join("of another part"), b"x").unwrap();
    let left = leave(
        profile.path(),
        open(&profile, LEAVER).unwrap(),
        &device(LEAVER),
    )
    .unwrap();
    assert_eq!(farewell(&profile, LEAVER), Some(left.clone()));
    let goodbye = left.goodbye.unwrap();
    let mut others = vec![key(OWNER), key(2)];
    others.sort();
    assert_eq!((goodbye.height, goodbye.peers), (2, others));

    let mut names: Vec<_> = [profile.path().to_owned(), profile.path().join("membership")]
        .iter()
        .flat_map(|directory| fs::read_dir(directory).unwrap())
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    let kept = [
        "farewell",
        "membership",
        "membership.lock",
        "of another part",
    ];
    assert_eq!(names, kept);

    // Another member takes its word for it.
    let other = member(2, &history);
    let mut store = open(&other, 2).unwrap();
    store.depart(&[goodbye.notice]).unwrap();
    assert!(!store.trusted_members().unwrap().contains(&key(LEAVER)));

    // Another group does not depend on who was told about this one.
    assert!(open(&profile, LEAVER).is_none());
    let genesis = change::found(&device(LEAVER), "Mine", "").unwrap();
    let group = genesis.body().group_id().unwrap();
    MembershipStore::initialize(profile.path(), key(LEAVER), group, &[genesis]).unwrap();
    assert_eq!(open(&profile, LEAVER).unwrap().group(), group);
    assert!(farewell(&profile, LEAVER).is_some());
}

#[test]
fn whoever_joins_the_same_group_again_has_not_left_it() {
    let _serial = serial();
    let mut history = history();
    let profile = member(LEAVER, &history);
    leave(
        profile.path(),
        open(&profile, LEAVER).unwrap(),
        &device(LEAVER),
    )
    .unwrap();
    history.push(members::remove(&history[2], OWNER, LEAVER));
    history.push(members::join(&history[3], OWNER, LEAVER, false));
    let group = members::group();
    MembershipStore::initialize(profile.path(), key(LEAVER), group, &history).unwrap();
    for _ in 0..2 {
        let store = open(&profile, LEAVER).unwrap();
        assert_eq!(
            store.head(),
            history[4].body().id().map_err(|_| unreachable!())
        );
        assert!(farewell(&profile, LEAVER).is_none());
    }
}

/// A device without others, and one which was removed, have nobody to tell.
#[test]
fn nothing_is_left_of_a_group_in_which_nobody_has_to_hear_it() {
    let _serial = serial();
    let history = history();
    let mut without = history.clone();
    without.push(members::remove(&history[2], OWNER, LEAVER));
    let removed = member(LEAVER, &history);
    open(&removed, LEAVER)
        .unwrap()
        .append(&without[3..])
        .unwrap();
    // Its own list can still name it, if it was removed on another branch.
    let mut elsewhere = history.clone();
    elsewhere.push(members::join(&history[2], OWNER, 5, false));
    let listed = member(LEAVER, &elsewhere);
    open(&listed, LEAVER)
        .unwrap()
        .append(&without[3..])
        .unwrap();
    let alone = member(OWNER, &history[..1]);
    for (profile, seed) in [(alone, OWNER), (removed, LEAVER), (listed, LEAVER)] {
        let store = open(&profile, seed).unwrap();
        let left = leave(profile.path(), store, &device(seed)).unwrap();
        assert_eq!(left.goodbye, None);
        assert!(open(&profile, seed).is_none() && farewell(&profile, seed).is_none());
    }
}

pub(crate) fn die_while_leaving(profile: &Path, after: u32) {
    let store = MembershipStore::open(profile, key(LEAVER)).unwrap();
    members::crash_after(after);
    let _ = leave(profile, store, &device(LEAVER));
    panic!("no crash");
}
/// It is a member with everything as before, or it has left and can say so. Nothing in between trusts
/// anybody or needs to be repaired by hand.
#[test]
fn a_crash_while_leaving_leaves_a_member_or_none() {
    let _serial = serial();
    let history = history();
    for (after, left) in [(0, false), (1, true), (2, true), (3, true)] {
        let profile = member(LEAVER, &history);
        helper(profile.path(), &format!("leave {after}"), false);
        // A client asks for the group in the same way.
        for _ in 0..2 {
            let store = open(&profile, LEAVER);
            assert_eq!(store.is_none(), left, "after {after}");
            if let Some(store) = store {
                assert_eq!(store.trusted_members().unwrap().len(), 3);
            }
            let told = farewell(&profile, LEAVER).and_then(|farewell| farewell.goodbye);
            assert_eq!(told.is_some(), left, "after {after}");
        }
        if left {
            member_again(&profile);
        }
    }
}
/// Two processes find the same interrupted leave. The second one gets the lock when the first one is ready.
#[test]
fn a_leave_can_be_finished_by_two_at_once() {
    let _serial = serial();
    let profile = member(LEAVER, &history());
    // The database is gone, and its record is still there.
    helper(profile.path(), "leave 2", false);
    assert_eq!(opened_now(&profile), Err(StoreError::Missing));
    let first = MembershipStore::open(profile.path(), key(LEAVER));
    let second = MembershipStore::open(profile.path(), key(LEAVER));
    let other = GroupId([9; 32]);
    let erased = MembershipStore::erase_rest(profile.path(), key(LEAVER), other);
    assert_eq!(erased, Err(StoreError::Missing));
    for opened in [first, second] {
        let settled = settle(profile.path(), key(LEAVER), opened).map(|_| ());
        assert_eq!(settled, Err(StoreError::NotInitialized));
        assert_eq!(opened_now(&profile), Err(StoreError::NotInitialized));
    }
    let left = farewell(&profile, LEAVER).unwrap();
    assert!(left.goodbye.is_some());
}
fn opened_now(profile: &tempfile::TempDir) -> Result<(), StoreError> {
    MembershipStore::open(profile.path(), key(LEAVER)).map(|_| ())
}
fn member_again(profile: &tempfile::TempDir) {
    let genesis = change::found(&device(LEAVER), "Mine", "").unwrap();
    let group = genesis.body().group_id().unwrap();
    MembershipStore::initialize(profile.path(), key(LEAVER), group, &[genesis]).unwrap();
}

#[test]
fn a_damaged_file_never_makes_a_member_again() {
    let _serial = serial();
    let history = history();
    let profile = member(LEAVER, &history);
    let whole = open(&profile, LEAVER).unwrap();
    let left = Farewell::new(&whole, &device(LEAVER)).unwrap();
    drop(whole);
    left.save(profile.path()).unwrap();
    let good = fs::read(file(&profile)).unwrap();
    // The group, the head, the notice and the peers. With another head it would look like a later membership.
    let changed = [40, 70, HEAD + 10, HEAD + NOTICE_BYTES + 10].map(|at| {
        let mut changed = good.clone();
        changed[at] ^= 1;
        changed
    });
    let mut later = good.clone();
    later[4] = 2;
    let long = [&good[..], &[0; 40]].concat();
    let mut damaged = vec![&[][..], &good[..good.len() - 1], &later, &long];
    damaged.extend(changed.iter().map(Vec::as_slice));
    for bad in damaged {
        fs::write(file(&profile), bad).unwrap();
        // The store is still there, and it is not known any more whether this device has left.
        assert!(LocalGroup::open(profile.path(), key(LEAVER)).is_err());
    }
    // It belongs to another device.
    fs::write(file(&profile), &good).unwrap();
    let other = Farewell::load(profile.path(), key(2));
    assert_eq!(other, Err(StoreError::WrongScope));

    assert!(open(&profile, LEAVER).is_none());
    // Without the store there is nothing to protect. Only nobody can be told any more.
    fs::write(file(&profile), &changed[1]).unwrap();
    assert!(open(&profile, LEAVER).is_none());
    assert!(farewell(&profile, LEAVER).is_none());
}
