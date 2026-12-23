use super::*;
use crate::freshness::{DurableAdmission, STATE_TEST_LOCK, pair_group};
use std::{collections::BTreeMap, fs};

const OWN: [u8; 32] = [1; 32];
const PEER: [u8; 32] = [2; 32];
const GROUP: GroupId = GroupId([7; 32]);

fn session(state: PeerState, group: [u8; 32]) -> DurableAdmission {
    let binding = ReceiverBinding {
        group,
        membership: [3; 32],
        receiver: DeviceId::from_public_key(&OWN),
        session: SessionId::random().unwrap(),
    };
    state
        .open(ReceiverSession::after_authenticated_handshake(binding, 0, 30_000).unwrap())
        .unwrap()
}
/// Runs a session of the pair which makes `copies`; returns the last sequence and clock.
fn pair_session(profile: &Path, peer: [u8; 32], copies: usize) -> (u64, u64) {
    let state = PeerState::acquire(profile, OWN, peer).unwrap();
    let mut state = session(state, pair_group(OWN, peer));
    let last = (0..copies).map(|_| state.reserve_publication().unwrap());
    last.last().unwrap()
}
fn group_state(profile: &Path) -> PeerState {
    PeerState::acquire_group(profile, OWN, GROUP.0).unwrap()
}
fn go_on(profile: &Path, members: &[[u8; 32]]) -> Result<(), StateError> {
    continue_clock(profile, OWN, GROUP, members.iter().copied(), 1 << 50)
}
fn files(directory: &Path) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            found.insert(path.clone(), fs::read(path).unwrap());
        }
    }
    found
}

#[test]
fn a_group_continues_the_order_of_its_pairs_and_leaves_them_alone() {
    let _serial = STATE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = tempfile::tempdir().unwrap();
    crate::private::restrict(root.path()).unwrap();
    let profile = root.path();
    // Without a pair there is nothing to continue, and nothing is created.
    go_on(profile, &[PEER]).unwrap();
    assert!(files(profile).is_empty());

    let other = [4; 32];
    assert_eq!(pair_session(profile, other, 9), (9, 9));
    assert_eq!(pair_session(profile, PEER, 5), (5, 5));
    let before = files(profile);
    go_on(profile, &[PEER]).unwrap();
    let mut state = session(group_state(profile), GROUP.0);
    // The clock goes on; the sequence belongs to the new group and starts again.
    assert_eq!(state.reserve_publication(), Ok((1, 6)));
    drop(state);
    // Repeated, it changes nothing.
    let stored = files(profile);
    go_on(profile, &[PEER]).unwrap();
    assert_eq!(files(profile), stored);

    // The pair is used once more before the next group session.
    assert_eq!(pair_session(profile, PEER, 5), (10, 10));
    go_on(profile, &[PEER]).unwrap();
    assert_eq!(group_state(profile).watermark(), 10);
    // Never backwards, whichever pair is asked about.
    go_on(profile, &[other]).unwrap();
    assert_eq!(group_state(profile).watermark(), 10);
    assert_eq!(pair_session(profile, other, 3), (12, 12));
    go_on(profile, &[PEER, other]).unwrap();
    let mut state = session(group_state(profile), GROUP.0);
    assert_eq!(state.reserve_publication(), Ok((2, 13)));
    drop(state);

    // Only sessions of the pair have changed its files; its record never changes.
    for (path, bytes) in before {
        if path.extension().is_some_and(|end| end == "state") {
            assert_eq!(fs::read(path).unwrap(), bytes);
        }
    }
    assert_eq!(pair_session(profile, PEER, 1), (11, 11));
}
#[test]
fn unusable_counters_of_a_pair_stop_the_group_and_are_not_reset() {
    let _serial = STATE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = tempfile::tempdir().unwrap();
    crate::private::restrict(root.path()).unwrap();
    let profile = root.path();
    pair_session(profile, PEER, 5);
    let running = PeerState::acquire(profile, OWN, PEER).unwrap();
    assert_eq!(go_on(profile, &[PEER]), Err(StateError::Busy));
    drop(running);
    let database = profile
        .join("state")
        .join(PeerState::identifier(OWN, PEER))
        .join("admission.sqlite3");
    let good = fs::read(&database).unwrap();
    fs::write(&database, b"damaged").unwrap();
    assert!(go_on(profile, &[PEER]).is_err());
    assert_eq!(fs::read(&database).unwrap(), b"damaged");
    fs::remove_file(&database).unwrap();
    assert_eq!(go_on(profile, &[PEER]), Err(StateError::Missing));
    assert_eq!(group_state(profile).watermark(), 0);
    fs::write(&database, good).unwrap();
    crate::private::restrict(&database).unwrap();
    go_on(profile, &[PEER]).unwrap();
    assert_eq!(group_state(profile).watermark(), 5);
}
/// The approved peer has raised it. The other members would refuse this device for it.
#[test]
fn an_implausible_clock_of_a_pair_is_not_continued() {
    let _serial = STATE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = tempfile::tempdir().unwrap();
    crate::private::restrict(root.path()).unwrap();
    let profile = root.path();
    pair_session(profile, PEER, 5);
    pair_session(profile, [4; 32], 3);
    let go_on = |ceiling| continue_clock(profile, OWN, GROUP, [PEER, [4; 32]], ceiling);
    go_on(4).unwrap();
    assert_eq!(group_state(profile).watermark(), 3);
    go_on(5).unwrap();
    assert_eq!(group_state(profile).watermark(), 5);
}
