use super::*;
use crate::{
    freshness::STATE_TEST_LOCK,
    membership::change::{NO_RIGHTS, join_body},
};

fn args(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}
fn device(seed: u8) -> DeviceIdentity {
    DeviceIdentity::from_test_seed(seed)
}
fn profile() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    crate::private::restrict(directory.path()).unwrap();
    directory
}
fn add(parent: &Revision, group: GroupId, seed: u8, rights: Rights) -> Revision {
    let joiner = Member {
        key: device(seed).public_key(),
        rights,
        label: format!("device {seed}"),
    };
    let by = device(1).public_key();
    let body = join_body(group, parent.body(), joiner, by, ([1; 16], [2; 32])).unwrap();
    let signers = [device(1), device(seed)];
    let signatures = body
        .signers
        .iter()
        .map(|key| signers.iter().find(|d| d.public_key() == *key).unwrap())
        .map(|signer| body.sign(signer).unwrap())
        .collect();
    Revision::assemble(body, signatures).unwrap()
}

#[test]
fn options_and_actions_are_strict_and_fail_before_the_identity_is_opened() {
    for wrong in [
        "",
        "create",
        "create --label x",
        "create --name",
        "create --name a --name b",
        "show --name a",
        "cancel-join --label a",
        "delete",
        "show --verbose yes",
    ] {
        assert!(run(&args(wrong)).is_err(), "{wrong}");
    }
    assert!(run(&args("--help")).unwrap().contains("EXPERIMENTAL"));
}
#[test]
fn a_profile_gets_one_group_and_shows_it() {
    let _serial = STATE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (directory, identity) = (profile(), device(1));
    let (path, own) = (directory.path(), identity.public_key());
    let show = || describe(&LocalGroup::open(path, own).unwrap(), &own).unwrap();
    assert_eq!(show(), "This profile has no group.");
    assert!(create(path, &identity, "a\nb", "").is_err());
    assert_eq!(show(), "This profile has no group.");
    let created = create(path, &identity, "Home", "desk").unwrap();
    assert_eq!(created, format!("Group created.\n{}", show()));
    let fingerprint = identity.id().fingerprint();
    for part in [
        "Group: \"Home\"\nGroup fingerprint: ocgroup-sha256-v1:",
        "(change 0)\nState: no conflict, no pending join\nMembers: 1\n",
        &format!("{fingerprint} \"desk\", manages members (this device)"),
    ] {
        assert!(created.contains(part), "{created}");
    }
    assert!(create(path, &identity, "Other", "").is_err());
    assert!(cancel_join(path, own).is_err());

    // Two members were added on separate branches.
    let LocalGroup::Member(mut store) = LocalGroup::open(path, own).unwrap() else {
        panic!("no member")
    };
    let genesis = store.revisions().unwrap()[0].clone();
    let group = store.group();
    let branches = [2, 3].map(|seed| add(&genesis, group, seed, NO_RIGHTS));
    store.append(&branches).unwrap();
    drop(store);
    assert!(show().contains("State: CONFLICT between 2 versions"));
}
#[test]
fn a_member_which_another_version_removes_is_shown_as_not_trusted() {
    use crate::membership::store::tests as members;
    let _serial = members::serial();
    let directory = members::profile();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let base = members::join(&second, 1, 3, false);
    let mut store = members::create(directory.path(), &[first, second, base.clone()]).unwrap();
    store.append(&[members::join(&base, 1, 4, false)]).unwrap();
    let show = |store| describe(&LocalGroup::Member(store), &members::key(1)).unwrap();
    assert!(!show(store).contains("REMOVED"));
    let mut store = MembershipStore::open(directory.path(), members::key(1)).unwrap();
    store.append(&[members::remove(&base, 2, 3)]).unwrap();
    let removed = DeviceId::from_public_key(&members::key(3)).fingerprint();
    let text = show(store);
    let (_, listed) = text.split_once("\nREMOVED in another version").unwrap();
    assert!(listed.ends_with(&format!(":\n  {removed}")), "{text}");
}
#[test]
fn a_pending_join_is_never_shown_as_membership_and_can_be_discarded() {
    let _serial = STATE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (directory, identity) = (profile(), device(2));
    let (path, own) = (directory.path(), identity.public_key());
    assert!(cancel_join(path, own).is_err());
    let genesis = change::found(&device(1), "Home", "desk").unwrap();
    let group = genesis.body().group_id().unwrap();
    let body = add(&genesis, group, 2, NO_RIGHTS).body().clone();
    let pending = PendingJoin::new(own, device(1).public_key(), body).unwrap();
    pending.save(path).unwrap();
    let local = LocalGroup::open(path, own).unwrap();
    let text = describe(&local, &own).unwrap();
    assert!(text.starts_with("Join: PENDING. This device is NOT a member yet."));
    assert!(text.contains("\"device 2\", does not manage members (this device) (NEW)"));
    assert!(create(path, &identity, "Mine", "").is_err());
    // Another process may be about to complete it.
    let lock = crate::freshness::lock_file(&path.join("membership"), "membership.lock").unwrap();
    assert_eq!(cancel_join(path, own), Err(StoreError::Busy.message()));
    drop(lock);
    assert!(cancel_join(path, own).unwrap().contains("not a member"));
    // Damaged data says nothing about membership, but can be removed.
    pending.save(path).unwrap();
    std::fs::write(path.join("membership/pending-join"), b"damaged").unwrap();
    let text = cancel_join(path, own).unwrap();
    assert!(
        text.starts_with("Unusable")
            && !text.contains("not a member")
            && text.contains("still names")
    );
    assert!(matches!(LocalGroup::open(path, own), Ok(LocalGroup::None)));
    create(path, &identity, "Mine", "").unwrap();
}
