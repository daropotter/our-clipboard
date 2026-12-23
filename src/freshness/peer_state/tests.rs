// Same serialization as the other durable-state tests: see `STATE_TEST_LOCK`.
use super::super::STATE_TEST_LOCK as SERIAL;
use super::*;
use crate::events::{EventContext, SignedTextEvent};

fn profile() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    crate::private::restrict(directory.path()).unwrap();
    directory
}
fn key() -> [u8; 32] {
    DeviceIdentity::generate().unwrap().public_key()
}
fn gate(owner: [u8; 32], peer: [u8; 32]) -> ReceiverSession {
    ReceiverSession::after_authenticated_handshake(
        ReceiverBinding {
            group: pair_group(owner, peer),
            membership: [2; 32],
            receiver: DeviceId::from_public_key(&owner),
            session: SessionId::random().unwrap(),
        },
        0,
        30_000,
    )
    .unwrap()
}
fn create(root: &Path, owner: [u8; 32], peer: [u8; 32]) -> (u64, u64) {
    let pending = PeerState::acquire(root, owner, peer).unwrap();
    pending
        .open(gate(owner, peer))
        .unwrap()
        .reserve_publication()
        .unwrap()
}
fn database(root: &Path, owner: [u8; 32], peer: [u8; 32]) -> PathBuf {
    root.join("state")
        .join(PeerState::identifier(owner, peer))
        .join(DATABASE)
}
fn record(root: &Path, owner: [u8; 32], peer: [u8; 32]) -> PathBuf {
    let id = PeerState::identifier(owner, peer);
    root.join("peers").join(format!("{id}.state"))
}
fn failure(root: &Path, owner: [u8; 32], peer: [u8; 32]) -> StateError {
    let inspected = PeerState::inspect(root, owner, peer).err().unwrap();
    let acquired = PeerState::acquire(root, owner, peer).err().unwrap();
    assert_eq!(inspected, acquired);
    acquired
}

#[test]
fn never_created_is_absent_and_inspection_creates_nothing() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let root = profile();
    let (owner, peer) = (key(), key());
    assert_eq!(
        PeerState::inspect(root.path(), owner, peer),
        Ok(PeerStateStatus::Absent)
    );
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    // A handshake that never completes leaves no counters and no record.
    let pending = PeerState::acquire(root.path(), owner, peer).unwrap();
    assert_eq!(pending.watermark(), 0);
    drop(pending);
    assert!(!database(root.path(), owner, peer).exists());
    assert!(!record(root.path(), owner, peer).exists());
    assert_eq!(
        PeerState::inspect(root.path(), owner, peer),
        Ok(PeerStateStatus::Absent)
    );
    assert_eq!(pair_group(owner, peer), pair_group(peer, owner));
}

#[test]
fn reopening_continues_counters_and_advertises_the_stored_clock() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let root = profile();
    let (owner, peer) = (key(), key());
    assert_eq!(create(root.path(), owner, peer), (1, 1));
    assert!(record(root.path(), owner, peer).is_file());
    assert_eq!(
        PeerState::inspect(root.path(), owner, peer),
        Ok(PeerStateStatus::Present)
    );
    let pending = PeerState::acquire(root.path(), owner, peer).unwrap();
    assert_eq!(pending.watermark(), 1);
    assert_eq!(
        PeerState::inspect(root.path(), owner, peer),
        Err(StateError::Busy)
    );
    assert!(matches!(
        PeerState::acquire(root.path(), owner, peer),
        Err(StateError::Busy)
    ));
    let mut state = pending.open(gate(owner, peer)).unwrap();
    assert_eq!(state.reserve_publication(), Ok((2, 2)));
}

#[test]
fn state_missing_after_creation_fails_closed_and_is_not_recreated() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let root = profile();
    let (owner, peer) = (key(), key());
    create(root.path(), owner, peer);
    let path = database(root.path(), owner, peer);
    fs::remove_file(&path).unwrap();
    assert_eq!(failure(root.path(), owner, peer), StateError::Missing);
    assert!(!path.exists());
    fs::remove_dir_all(root.path().join("state")).unwrap();
    assert_eq!(failure(root.path(), owner, peer), StateError::Missing);
    assert!(!root.path().join("state").exists());
    // Removing the record too is the deliberate reset.
    fs::remove_file(record(root.path(), owner, peer)).unwrap();
    assert_eq!(create(root.path(), owner, peer), (1, 1));
}

#[test]
fn a_database_without_its_record_is_adopted_not_reset() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let root = profile();
    let (owner, peer) = (key(), key());
    create(root.path(), owner, peer);
    fs::remove_file(record(root.path(), owner, peer)).unwrap();
    assert_eq!(create(root.path(), owner, peer), (2, 2));
    assert!(record(root.path(), owner, peer).is_file());
}

#[test]
fn another_pair_owner_or_record_is_rejected_and_left_untouched() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let root = profile();
    let (owner, peer, other) = (key(), key(), key());
    create(root.path(), owner, peer);
    // Another peer has its own directory and starts from zero.
    assert_eq!(create(root.path(), owner, other), (1, 1));
    let path = database(root.path(), owner, peer);
    let original = fs::read(&path).unwrap();
    fs::copy(database(root.path(), owner, other), &path).unwrap();
    assert_eq!(failure(root.path(), owner, peer), StateError::WrongScope);
    // The same pair seen by the other device is also a different scope.
    let remote = profile();
    create(remote.path(), peer, owner);
    fs::copy(database(remote.path(), peer, owner), &path).unwrap();
    assert_eq!(failure(root.path(), owner, peer), StateError::WrongScope);
    fs::write(&path, &original).unwrap();

    let marker = record(root.path(), owner, peer);
    let saved = fs::read(&marker).unwrap();
    fs::copy(record(root.path(), owner, other), &marker).unwrap();
    assert_eq!(failure(root.path(), owner, peer), StateError::WrongScope);
    fs::write(&marker, b"broken").unwrap();
    assert_eq!(failure(root.path(), owner, peer), StateError::InvalidState);
    fs::write(&marker, saved).unwrap();
    fs::write(&path, b"not a database").unwrap();
    assert!(PeerState::inspect(root.path(), owner, peer).is_err());
    assert!(PeerState::acquire(root.path(), owner, peer).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"not a database");

    let pending = PeerState::acquire(root.path(), owner, other).unwrap();
    assert!(matches!(
        pending.open(gate(owner, peer)),
        Err(StateError::WrongScope)
    ));
}

#[test]
fn an_interrupted_write_is_reported_without_rolling_it_back() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let root = profile();
    let (owner, peer) = (key(), key());
    create(root.path(), owner, peer);
    let journal = database(root.path(), owner, peer).with_file_name("admission.sqlite3-journal");
    fs::write(&journal, []).unwrap();
    assert_eq!(
        PeerState::inspect(root.path(), owner, peer),
        Ok(PeerStateStatus::RecoveryPending)
    );
    assert!(journal.exists());
}

#[test]
fn stored_metadata_never_contains_clipboard_text() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let root = profile();
    let device = DeviceIdentity::generate().unwrap();
    let (owner, peer) = (device.public_key(), key());
    let gate = gate(owner, peer);
    let binding = gate.binding;
    let mut state = PeerState::acquire(root.path(), owner, peer)
        .unwrap()
        .open(gate)
        .unwrap();
    let (sequence, lamport) = state.reserve_publication().unwrap();
    let text = "synthetic-text-that-must-stay-off-disk";
    let event = SignedTextEvent::sign(
        EventContext {
            group: binding.group,
            membership: binding.membership,
            session: binding.session,
            sequence,
            lamport,
            created_unix_ms: 1,
            created_boot_ms: 1,
            ttl_ms: 30_000,
        },
        text,
        &device,
    )
    .unwrap();
    state
        .record_local_event(&event.verify_with_trusted_key(&owner).unwrap())
        .unwrap();
    let directory = database(root.path(), owner, peer);
    for entry in fs::read_dir(directory.parent().unwrap()).unwrap() {
        let bytes = fs::read(entry.unwrap().path()).unwrap_or_default();
        assert!(!bytes.windows(text.len()).any(|w| w == text.as_bytes()));
    }
}

#[cfg(unix)]
#[test]
fn files_are_owner_only_and_exposed_or_linked_paths_are_rejected() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let root = profile();
    let (owner, peer) = (key(), key());
    create(root.path(), owner, peer);
    let path = database(root.path(), owner, peer);
    let directory = path.parent().unwrap();
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    for private in [directory, directory.parent().unwrap()] {
        assert_eq!(mode(private), 0o700);
    }
    assert_eq!(mode(&root.path().join("peers")), 0o700);
    for private in [
        path.clone(),
        directory.join(LOCK_FILE),
        record(root.path(), owner, peer),
    ] {
        assert_eq!(mode(&private), 0o600);
    }
    for exposed in [directory, directory.parent().unwrap()] {
        fs::set_permissions(exposed, fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(
            failure(root.path(), owner, peer),
            StateError::InvalidDirectory
        );
        fs::set_permissions(exposed, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let moved = root.path().join("moved");
    fs::rename(&path, &moved).unwrap();
    symlink(&moved, &path).unwrap();
    assert_eq!(failure(root.path(), owner, peer), StateError::InvalidState);
}

#[test]
fn a_group_has_its_own_state_which_is_never_mistaken_for_a_pair() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let root = profile();
    let (owner, group) = (key(), [7; 32]);
    let gate = || {
        let mut gate = gate(owner, key());
        gate.binding.group = group;
        gate
    };
    let acquire = || PeerState::acquire_group(root.path(), owner, group);
    let state = acquire().unwrap();
    assert!(matches!(acquire(), Err(StateError::Busy)));
    assert_eq!(
        state.open(gate()).unwrap().reserve_publication(),
        Ok((1, 1))
    );
    let again = acquire().unwrap();
    assert_eq!(again.watermark(), 1);
    drop(again);
    // The same file names a group and an owner, and no pair can claim it.
    let marker = root
        .path()
        .join(format!("peers/{}.state", Scope::id(group)));
    let saved = fs::read(&marker).unwrap();
    assert_eq!(saved, [&b"OCGS\x01"[..], &owner, &group].concat());
    fs::write(&marker, [&b"OCAS\x01"[..], &owner, &group].concat()).unwrap();
    assert!(matches!(acquire(), Err(StateError::InvalidState)));
    fs::write(&marker, saved).unwrap();
    // A lost database is not a new group.
    fs::remove_dir_all(root.path().join("state")).unwrap();
    assert!(matches!(acquire(), Err(StateError::Missing)));
}
#[cfg(feature = "clipboard")]
#[test]
fn a_group_session_shares_its_profile_with_no_other_session() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let root = profile();
    let lock = |group| super::super::lock_runtime(root.path(), group);
    let busy = |result| matches!(result, Err(StateError::Busy));
    let (one, two) = (lock(false).unwrap(), lock(false).unwrap());
    assert!(busy(lock(true)));
    drop((one, two));
    let group = lock(true).unwrap();
    assert!(busy(lock(true)) && busy(lock(false)));
    drop(group);
    assert!(lock(false).is_ok());
}
