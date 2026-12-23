use super::*;
use crate::{
    freshness::STATE_TEST_LOCK,
    membership::change::{NO_RIGHTS, found, join_body},
};
use StoreError as E;

fn device(seed: u8) -> DeviceIdentity {
    DeviceIdentity::from_test_seed(seed)
}
fn profile() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    directory
}
fn body() -> RevisionBody {
    let genesis = found(&device(1), "Home", "desk").unwrap();
    let joiner = Member {
        key: device(2).public_key(),
        rights: NO_RIGHTS,
        label: "laptop".into(),
    };
    let group = genesis.body().group_id().unwrap();
    let pairing = ([1; 16], [2; 32]);
    join_body(
        group,
        genesis.body(),
        joiner,
        device(1).public_key(),
        pairing,
    )
    .unwrap()
}

#[test]
fn a_pending_join_survives_a_restart_and_any_damage_is_noticed() {
    let _serial = STATE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (owner, approver) = (device(2).public_key(), device(1).public_key());
    let directory = profile();
    let path = directory.path();
    assert_eq!(PendingJoin::load(path, owner), Ok(None));
    assert_eq!(PendingJoin::discard(path), Ok(false));
    let pending = PendingJoin::new(owner, approver, body()).unwrap();
    pending.save(path).unwrap();
    assert_eq!(PendingJoin::load(path, owner), Ok(Some(pending.clone())));
    assert_eq!(PendingJoin::load(path, approver), Err(E::WrongScope));

    let file = path.join(store::DIRECTORY).join(FILE);
    let good = fs::read(&file).unwrap();
    for index in (0..good.len()).step_by(7).chain([good.len() - 1]) {
        let mut bad = good.clone();
        bad[index] ^= 1;
        fs::write(&file, bad).unwrap();
        assert!(PendingJoin::load(path, owner).is_err(), "{index}");
    }
    for end in [0, 5, HEAD, good.len() - 1] {
        fs::write(&file, &good[..end]).unwrap();
        assert_eq!(PendingJoin::load(path, owner), Err(E::InvalidState));
        assert!(matches!(
            LocalGroup::open(path, owner),
            Err(E::InvalidState)
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(&file, &good).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(PendingJoin::load(path, owner), Err(E::InvalidDirectory));
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let elsewhere = path.join("elsewhere");
        fs::rename(&file, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &file).unwrap();
        assert_eq!(PendingJoin::load(path, owner), Err(E::InvalidDirectory));
        assert_eq!(PendingJoin::discard(path), Err(E::InvalidDirectory));
        fs::remove_file(&file).unwrap();
        fs::rename(&elsewhere, &file).unwrap();
        fs::write(&file, b"damaged").unwrap();
    }
    // Its user can always discard it.
    assert_eq!(PendingJoin::discard(path), Ok(true));
    assert!(matches!(
        LocalGroup::open(path, owner),
        Ok(LocalGroup::None)
    ));
}
#[test]
fn only_a_join_of_these_two_devices_can_be_pending() {
    let [one, two, three] = [1, 2, 3].map(|seed| device(seed).public_key());
    assert!(PendingJoin::new(two, one, body()).is_some());
    assert!(PendingJoin::new(three, one, body()).is_none());
    assert!(PendingJoin::new(two, three, body()).is_none());
    let genesis = found(&device(1), "Home", "").unwrap();
    assert!(PendingJoin::new(one, one, genesis.body().clone()).is_none());
}
#[test]
fn a_group_needs_a_name_and_a_label_no_control_characters() {
    for (name, label) in [("", ""), (" ", ""), ("a\nb", ""), ("a", "\u{1b}[2J")] {
        assert!(found(&device(1), name, label).is_err());
    }
    assert!(found(&device(1), &"x".repeat(65), "").is_err());
    let (one, two) = (found(&device(1), "a", ""), found(&device(1), "a", ""));
    assert_ne!(one.unwrap().body(), two.unwrap().body());
}
