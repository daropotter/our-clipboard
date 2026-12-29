use super::*;
use crate::{
    freshness::STATE_TEST_LOCK,
    membership::{
        change::{NO_RIGHTS, join_body},
        store::tests as members,
    },
};
use std::slice::from_ref;

mod replaced;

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
        "remove",
        "remove --profile default",
        "remove laptop --name a",
        "remove laptop desk",
        "remove laptop --relay wss://localhost/",
        "leave laptop",
        "leave --relay-ca file",
        "leave --name a",
        "notify",
    ] {
        assert!(run(&args(wrong)).is_err(), "{wrong}");
    }
    assert!(run(&args("--help")).unwrap().contains("EXPERIMENTAL"));
    // The name of the profile is not valid either, so that no real one could be opened.
    for asks in ["remove laptop --profile ../none", "leave --profile ../none"] {
        assert!(run_in(&args(asks), false).unwrap_err().contains("terminal"));
        assert!(!run_in(&args(asks), true).unwrap_err().contains("terminal"));
    }
    for tells in ["leave", "notify"] {
        let command = format!("{tells} --relay wss://localhost --profile ../none");
        assert_eq!(run_in(&args(&command), true), Err(WRONG_RELAY));
    }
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

/// A device of a group whose store the members' test helpers have made. Device 1 is this one.
fn group_of(history: &[Revision]) -> tempfile::TempDir {
    let directory = members::profile();
    drop(members::create(directory.path(), history).unwrap());
    directory
}

#[test]
fn a_device_is_removed_only_after_its_exact_result_was_confirmed() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let third = members::join(&second, 1, 3, false);
    let directory = group_of(&[first, second, third.clone()]);
    let (path, own) = (directory.path(), members::key(1));
    let identity = device(1);
    let fingerprint = DeviceId::from_public_key(&members::key(3)).fingerprint();
    let head = || MembershipStore::open(path, own).unwrap().head().unwrap();
    let before = head();

    let mut shown = String::new();
    let refused = remove(path, &identity, &fingerprint, |text, _| {
        // Nobody can change the list between the question and the answer.
        assert!(matches!(LocalGroup::open(path, own), Err(StoreError::Busy)));
        shown = text.to_owned();
        false
    });
    assert_eq!(refused, Err("Nothing was changed."));
    assert_eq!(head(), before);

    let done = remove(path, &identity, &fingerprint, |text, _| {
        assert_eq!(text, shown);
        true
    })
    .unwrap();
    let store = MembershipStore::open(path, own).unwrap();
    let chain = store.chain().unwrap();
    let body = chain.revision(store.head().unwrap()).unwrap();
    assert_eq!(body.kind, RevisionKind::Remove);
    assert_eq!(body.parents, [third.body().id().unwrap()]);
    let list = member_lines(&body.members, &own, None);
    assert!(!list.contains(&fingerprint) && body.members.len() == 2);
    assert!(shown.starts_with(&format!("Remove {fingerprint}")));
    assert!(shown.contains(&list) && done.contains(&list), "{shown}");
    assert!(!store.trusted_members().unwrap().contains(&members::key(3)));
}

#[test]
fn a_removal_which_is_not_allowed_or_not_clear_is_refused_without_a_question() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let base = members::join(&second, 1, 3, false);
    let history = [first, second, base.clone()];
    let fingerprint = |seed| DeviceId::from_public_key(&members::key(seed)).fingerprint();
    let refused = |history: &[&[Revision]], seed: u8, target: &str, why: &str| {
        let directory = members::profile();
        let own = members::key(seed);
        let (group, first) = (members::group(), history[0]);
        let mut store = MembershipStore::initialize(directory.path(), own, group, first).unwrap();
        for more in &history[1..] {
            store.append(more).unwrap();
        }
        let head = store.head();
        let ask = |_: &str, _: &str| panic!("asked");
        let busy = remove(directory.path(), &device(seed), target, ask);
        assert_eq!(busy, Err(IN_USE));
        drop(store);
        let error = remove(directory.path(), &device(seed), target, ask).unwrap_err();
        assert!(error.contains(why), "{error}");
        let store = MembershipStore::open(directory.path(), own).unwrap();
        assert_eq!(store.head(), head);
    };
    refused(&[&history], 1, &fingerprint(1), "itself");
    refused(&[&history], 1, &fingerprint(9), "No member");
    refused(&[&history], 3, &fingerprint(2), "may not manage");
    let gone = members::remove(&base, 1, 2);
    refused(&[&history, &[gone]], 2, &fingerprint(3), "not a member");
    // It is out by another version of the list.
    let ours = members::join(&base, 1, 4, false);
    let theirs = members::remove(&base, 1, 2);
    refused(
        &[&history, &[ours], &[theirs]],
        2,
        &fingerprint(3),
        "not a member",
    );

    let empty = members::profile();
    let none = remove(empty.path(), &device(1), "x", |_, _| true);
    assert!(none.unwrap_err().contains("no group"));
}

/// Device 2 has shown two changes of the list at once, one of them signed with another key of its owner.
#[test]
fn a_removal_where_the_history_splits_says_what_is_left_to_do() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let base = members::join(&second, 2, 3, true);
    let directory = group_of(&[first, second, base.clone()]);
    let (path, own) = (directory.path(), members::key(1));
    let mut store = MembershipStore::open(path, own).unwrap();
    let ways = [(2, 10), (3, 11)].map(|(by, new)| members::join(&base, by, new, false));
    store.append(&ways).unwrap();
    let head = store.head();
    drop(store);
    let [this, target, spare] =
        [1, 2, 3].map(|s| DeviceId::from_public_key(&members::key(s)).fingerprint());
    let line = |text: &str, fingerprint: &str| {
        let (_, stopped) = text.split_once("\nSTOPPED here").unwrap_or_default();
        stopped.contains(&format!("\n  {fingerprint} "))
    };

    let shown = describe(&open_group(path, own).unwrap(), &own).unwrap();
    assert!(line(&shown, &target) && line(&shown, &spare) && !line(&shown, &this));
    let done = remove(path, &device(1), &target, |text, _| {
        assert!(text.contains("Members: 2"));
        true
    })
    .unwrap();
    assert!(done.contains(STOPPED) && done.contains("REMOVED in another version"));
    assert!(!line(&done, &target) && line(&done, &spare) && line(&done, &this));
    let store = MembershipStore::open(path, own).unwrap();
    assert_eq!(store.head(), head);
    assert_eq!(
        store.trusted_members().unwrap(),
        [1, 3].map(members::key).into()
    );
    drop(store);
    // The list still names it.
    let again = remove(path, &device(1), &target, |_, _| panic!("asked"));
    assert_eq!(again, Err(REMOVED_ALREADY));

    // The other one follows that change, so nothing is left to choose.
    let done = remove(path, &device(1), &spare, |_, _| true).unwrap();
    assert!(!done.contains("STOPPED") && !done.contains(STOPPED) && !done.contains("REMOVED"));
    assert!(done.contains("only member now") && !done.contains("The other members"));
    let store = MembershipStore::open(path, own).unwrap();
    assert_eq!(store.trusted_members().unwrap(), [own].into());
    assert_eq!(store.history().unwrap().len(), 5);
}

/// After the first removal the other hostile device adds members to the own version of the list, whose labels are
/// those of others. The command must not say of a device which is still trusted that it is out.
#[test]
fn a_repeated_label_does_not_pass_for_a_removed_device() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let third = members::join(&second, 2, 3, true);
    let base = members::join(&third, 1, 4, false);
    let history = [first, second, third, base.clone()];
    let own = members::key(1);
    let of = |seed| DeviceId::from_public_key(&members::key(seed)).fingerprint();
    const SEVERAL: &str = "Several members have this label";
    // The label of the hostile device itself, that of an honest member, and that of this device.
    for label in ["device 2", "device 4", "device 1"] {
        let directory = group_of(&history);
        let path = directory.path();
        let mut store = MembershipStore::open(path, own).unwrap();
        let ways = [(2, 10), (3, 11)].map(|(by, new)| members::join(&base, by, new, false));
        store.append(&ways).unwrap();
        drop(store);
        let done = remove(path, &device(1), &of(3), |_, _| true).unwrap();
        assert!(done.contains(STOPPED));
        let mut store = MembershipStore::open(path, own).unwrap();
        let tip = store.own_tip(&own).unwrap();
        let ours = store.revisions().unwrap().iter();
        let ours = ours.into_iter().find(|r| r.body().id() == Ok(tip)).unwrap();
        let mut body = members::join(ours, 2, 12, false).body().clone();
        let new = body.members.iter_mut().find(|m| m.key == members::key(12));
        new.unwrap().label = label.into();
        store.append(&[members::sign(body)]).unwrap();
        assert_ne!(store.own_tip(&own).unwrap(), tip);
        drop(store);

        let refused = remove(path, &device(1), label, |_, _| panic!("asked")).unwrap_err();
        assert!(refused.contains(SEVERAL), "{label}: {refused}");
        // One which is out is still said to be out.
        let again = remove(path, &device(1), &of(3), |_, _| panic!("asked"));
        assert_eq!(again, Err(REMOVED_ALREADY));
        remove(path, &device(1), &of(2), |text, _| {
            // The new member was let in by the device which goes, so it does not come in.
            assert!(
                !text.contains(&of(12)) && !text.contains("REMOVED"),
                "{text}"
            );
            true
        })
        .unwrap();
        let store = MembershipStore::open(path, own).unwrap();
        assert!(!store.trusted_members().unwrap().contains(&members::key(2)));
    }
}

/// The own list has two members with the label of the device which is out, and the followed one has that device.
#[test]
fn a_label_which_is_repeated_in_the_own_list_is_not_said_to_be_out() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let base = members::join(&second, 2, 3, true);
    let directory = group_of(&[first, second, base.clone()]);
    let (path, own) = (directory.path(), members::key(1));
    let mut store = MembershipStore::open(path, own).unwrap();
    let ways = [(2, 10), (3, 11)].map(|(by, new)| members::join(&base, by, new, false));
    store.append(&ways).unwrap();
    drop(store);
    remove(path, &device(1), "device 3", |_, _| true).unwrap();
    let again = remove(path, &device(1), "device 3", |_, _| panic!("asked"));
    assert_eq!(again, Err(REMOVED_ALREADY));

    let mut store = MembershipStore::open(path, own).unwrap();
    for new in [12, 13] {
        let tip = store.own_tip(&own).unwrap();
        let ours = store.revisions().unwrap().iter();
        let ours = ours.into_iter().find(|r| r.body().id() == Ok(tip)).unwrap();
        let mut body = members::join(ours, 2, new, false).body().clone();
        let new = body.members.iter_mut().find(|m| m.key == members::key(new));
        new.unwrap().label = "device 3".into();
        store.append(&[members::sign(body)]).unwrap();
    }
    drop(store);
    let refused = remove(path, &device(1), "device 3", |_, _| panic!("asked"));
    assert!(
        refused
            .unwrap_err()
            .contains("Several members have this label")
    );
}

/// Another member has removed device 3 already, but the own version of the list still has it, and there a new key has
/// taken out that member. To remove device 3 again would make that count. The new key cannot be removed either, but
/// the command says who has let it in, and with that one it goes.
#[test]
fn a_removal_which_would_lose_somebody_is_refused_with_the_reason() {
    let _serial = members::serial();
    let mut history = vec![members::genesis()];
    for (new, manages) in [(2, true), (4, true), (5, false), (3, true), (9, true)] {
        history.push(members::join(history.last().unwrap(), 1, new, manages));
    }
    let base = history.last().unwrap();
    let own = members::key(1);
    let fingerprint = |seed| DeviceId::from_public_key(&members::key(seed)).fingerprint();
    for let_in_by in [9, 4] {
        let directory = group_of(&history);
        let path = directory.path();
        let run = |seed| remove(path, &device(1), &fingerprint(seed), |_, _| true);
        let trusts = |seeds: &[u8]| {
            let store = MembershipStore::open(path, own).unwrap();
            let expected: BTreeSet<_> = seeds.iter().map(|seed| members::key(*seed)).collect();
            store.trusted_members().unwrap() == expected
        };
        let mut store = MembershipStore::open(path, own).unwrap();
        let ways = [70, 71].map(|new| members::join(base, 9, new, false));
        store.append(&ways).unwrap();
        drop(store);
        assert!(run(5).unwrap().contains(STOPPED));
        let mut store = MembershipStore::open(path, own).unwrap();
        let tip = store.own_tip(&own).unwrap();
        let known = store.revisions().unwrap();
        let last = known.iter().find(|r| r.body().id() == Ok(tip)).unwrap();
        let joined = members::join(last, let_in_by, 20, true);
        let gone = members::remove(&joined, 20, 2);
        let theirs = members::remove(base, 2, 3);
        store.append(&[joined, gone, theirs]).unwrap();
        let before = store.revisions().unwrap().len();
        drop(store);
        assert!(trusts(&[1, 2, 4, 9]));

        assert_eq!(run(3), Err(ChangeError::OutAlready.message()));
        let refused = run(20).unwrap_err();
        let hint = format!("If you do not trust {} either", fingerprint(let_in_by));
        assert!(refused.contains(&hint), "{refused}");
        let store = MembershipStore::open(path, own).unwrap();
        assert_eq!(store.revisions().unwrap().len(), before);
        drop(store);
        assert!(trusts(&[1, 2, 4, 9]));

        run(let_in_by).unwrap();
        let left: Vec<u8> = [1, 2, 4, 9]
            .into_iter()
            .filter(|s| *s != let_in_by)
            .collect();
        assert!(trusts(&left));
        // Device 3 can be taken off the list as well now. That loses nobody any more.
        assert!(run(20).is_err());
        run(3).unwrap();
        assert!(trusts(&left));
    }

    // Whoever has let the new key in is out already, so nothing is left to do here.
    let directory = group_of(&history);
    let path = directory.path();
    let run = |seed| remove(path, &device(1), &fingerprint(seed), |_, _| true);
    let open = || MembershipStore::open(path, own).unwrap();
    let ways = [(4, 70), (9, 71)].map(|(by, new)| members::join(base, by, new, false));
    open().append(&ways).unwrap();
    run(5).unwrap();
    let joined = members::join(&members::remove(base, 1, 5), 9, 20, true);
    let without_9 = members::remove(&joined, 2, 9);
    let gone = members::remove(&without_9, 20, 3);
    open().append(&[joined, without_9, gone]).unwrap();
    let left = [1, 2, 3, 4].map(members::key);
    assert_eq!(open().trusted_members().unwrap(), left.into());
    let refused = run(20).unwrap_err();
    let hint = format!("{} is out here already", fingerprint(9));
    assert!(refused.contains(&hint), "{refused}");
    assert!(!refused.contains("remove that one"), "{refused}");
    assert_eq!(run(9), Err(REMOVED_ALREADY));
}

/// Members which do not know this device do not connect to it, so they do not hear of what it has removed.
#[test]
fn the_question_warns_if_the_removed_device_has_let_this_one_in() {
    let _serial = members::serial();
    let mut history = vec![members::genesis()];
    for (by, new) in [(1, 2), (1, 3), (3, 4)] {
        history.push(members::join(history.last().unwrap(), by, new, true));
    }
    for (own, target, count, warns) in [
        (3, 1, 4, true),
        (4, 3, 4, true),
        // Not the one which has let it in, or nobody is left who could know it.
        (4, 1, 4, false),
        (1, 2, 4, false),
        (2, 1, 2, false),
    ] {
        let directory = profile();
        let known = &history[..count];
        let own_key = members::key(own);
        MembershipStore::initialize(directory.path(), own_key, members::group(), known).unwrap();
        let target = DeviceId::from_public_key(&members::key(target)).fingerprint();
        let mut asked = String::new();
        let ask = |text: &str, _: &str| {
            asked = text.into();
            true
        };
        remove(directory.path(), &device(own), &target, ask).unwrap();
        assert_eq!(asked.contains(NOT_KNOWN_YET), warns, "{own}: {asked}");
    }
}

/// Device 2 has shown two changes at once, the second one signed by `spare`, and this device has removed another one
/// after that. Then a new key of the owner of device 2 takes `victims` out of the own version of the list. `label`
/// is that of one more device which it adds. Returns the profile.
fn taken_out_of_the_own_list(
    history: &[Revision],
    spare: u8,
    removed: &str,
    victims: &[u8],
    label: Option<&str>,
) -> tempfile::TempDir {
    let own = members::key(1);
    let directory = group_of(history);
    let path = directory.path();
    let mut store = MembershipStore::open(path, own).unwrap();
    let base = history.last().unwrap();
    let ways = [(2, 10), (spare, 11)].map(|(by, new)| members::join(base, by, new, false));
    store.append(&ways).unwrap();
    drop(store);
    let done = remove(path, &device(1), removed, |_, _| true).unwrap();
    assert!(done.contains(STOPPED));
    let mut store = MembershipStore::open(path, own).unwrap();
    let tip = store.own_tip(&own).unwrap();
    let ours = store.revisions().unwrap().iter();
    let ours = ours.into_iter().find(|r| r.body().id() == Ok(tip)).unwrap();
    let mut more = vec![members::join(ours, 2, 12, true)];
    if let Some(label) = label {
        let mut body = members::join(&more[0], 12, 13, false).body().clone();
        let new = body.members.iter_mut().find(|m| m.key == members::key(13));
        new.unwrap().label = label.into();
        more.push(members::sign(body));
    }
    for victim in victims {
        more.push(members::remove(more.last().unwrap(), 12, *victim));
    }
    store.append(&more).unwrap();
    let tip = store.own_tip(&own).unwrap();
    assert_eq!(tip, more.last().unwrap().body().id().unwrap());
    assert!(store.trusted_members().unwrap().contains(&members::key(2)));
    directory
}

/// The new key gives a device of its own the label of device 2, which it takes out. A removal by that label would
/// take the wrong one, and the user would think that device 2 is out.
#[test]
fn a_label_which_another_version_gives_to_another_device_is_refused() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let base = members::join(&second, 1, 4, false);
    let history = [first, second, base];
    let own = members::key(1);
    let of = |seed| DeviceId::from_public_key(&members::key(seed)).fingerprint();
    for victims in [&[1][..], &[2], &[1, 2]] {
        let directory =
            taken_out_of_the_own_list(&history, 2, "device 4", victims, Some("device 2"));
        let path = directory.path();
        let refused = remove(path, &device(1), "device 2", |text, _| {
            // This device is not in the list with the wrong one, so nothing is removed from there.
            assert!(victims.contains(&1) && !text.contains(&of(13)), "{text}");
            false
        });
        let refused = refused.unwrap_err();
        let several = refused.contains("Several members have this label");
        assert_eq!(several, !victims.contains(&1), "{refused}");
        // Neither is that one offered here, where this device is no member.
        if victims.contains(&1) {
            let refused = remove(path, &device(1), &of(13), |_, _| panic!("asked"));
            assert!(
                refused
                    .unwrap_err()
                    .contains("No member has this fingerprint")
            );
        }
        remove(path, &device(1), &of(2), |_, _| true).unwrap();
        let store = MembershipStore::open(path, own).unwrap();
        assert_eq!(store.trusted_members().unwrap(), [own].into());
    }
}

/// The new key takes device 2 out of the own version and lets it in again with another label. `group show` still
/// prints the first one, so that one has to work, also if the new key gives it to a device of its own.
#[test]
fn a_device_with_another_label_in_the_own_version_is_found_by_that_of_the_list() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let base = members::join(&second, 1, 4, false);
    let history = [first, second, base];
    let own = members::key(1);
    let of = |seed| DeviceId::from_public_key(&members::key(seed)).fingerprint();
    // The third time it comes back with the same label, but may not manage members any more. That is one device.
    for (own_label, has_decoy) in [("printer", false), ("printer", true), ("device 2", false)] {
        for name in ["device 2".to_owned(), of(2)] {
            let directory = taken_out_of_the_own_list(&history, 2, "device 4", &[2], None);
            let path = directory.path();
            let mut store = MembershipStore::open(path, own).unwrap();
            let last = store.own_tip(&own).unwrap();
            let known = store.revisions().unwrap();
            let mut last = known
                .iter()
                .find(|r| r.body().id() == Ok(last))
                .unwrap()
                .clone();
            for (new, label) in [(2, own_label), (13, "device 2")] {
                if new == 2 || has_decoy {
                    let mut body = members::join(&last, 12, new, false).body().clone();
                    let new = body.members.iter_mut().find(|m| m.key == members::key(new));
                    new.unwrap().label = label.into();
                    last = members::sign(body);
                    store.append(from_ref(&last)).unwrap();
                }
            }
            assert!(store.trusted_members().unwrap().contains(&members::key(2)));
            drop(store);
            let shown = describe(&open_group(path, own).unwrap(), &own).unwrap();
            assert!(shown.contains(&format!("{} \"device 2\"", of(2))));
            let done = remove(path, &device(1), &name, |text, _| {
                assert!(text.contains(&format!("Remove {} \"", of(2))), "{text}");
                true
            });
            let is_label = name != of(2);
            if is_label && has_decoy {
                let refused = done.unwrap_err();
                assert!(
                    refused.contains("Several members have this label"),
                    "{refused}"
                );
                continue;
            }
            done.unwrap();
            let store = MembershipStore::open(path, own).unwrap();
            let trusted = store.trusted_members().unwrap();
            assert!(!trusted.contains(&members::key(2)) && trusted.contains(&own));
        }
    }
}

/// The question names a device under both labels, and whoever comes in with the list on which the removal builds.
#[test]
fn the_question_names_the_label_of_the_list_and_who_is_new() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let third = members::join(&second, 2, 3, true);
    let base = members::join(&third, 1, 4, false);
    let own = members::key(1);
    let of = |seed| DeviceId::from_public_key(&members::key(seed)).fingerprint();
    let directory = group_of(&[first, second, third, base.clone()]);
    let path = directory.path();
    let mut store = MembershipStore::open(path, own).unwrap();
    let ways = [(2, 10), (3, 11)].map(|(by, new)| members::join(&base, by, new, false));
    store.append(&ways).unwrap();
    drop(store);
    remove(path, &device(1), "device 4", |text, _| {
        assert!(
            !text.contains("NEW") && !text.contains("ALSO OUT"),
            "{text}"
        );
        true
    })
    .unwrap();
    let mut store = MembershipStore::open(path, own).unwrap();
    let tip = store.own_tip(&own).unwrap();
    let known = store.revisions().unwrap();
    let last = known
        .iter()
        .find(|r| r.body().id() == Ok(tip))
        .unwrap()
        .clone();
    // Device 3 is the one with two labels, and device 12 is new.
    let joined = members::join(&last, 2, 12, true);
    let gone = members::remove(&joined, 12, 3);
    let mut body = members::join(&gone, 12, 3, true).body().clone();
    let back = body.members.iter_mut().find(|m| m.key == members::key(3));
    back.unwrap().label = "printer".into();
    store.append(&[joined, gone, members::sign(body)]).unwrap();
    drop(store);
    let refused = remove(path, &device(1), "device 3", |text, _| {
        let named = format!(
            "Remove {} \"printer\", \"device 3\" in 'group show'\n",
            of(3)
        );
        assert!(text.contains(&named), "{text}");
        let (_, new) = text.split_once("\nNEW").unwrap();
        assert!(new.contains(&of(12)) && !new.contains(&of(2)), "{text}");
        false
    });
    assert_eq!(refused, Err("Nothing was changed."));
}

/// Device 20 is only in the own version of the list, where device 2 has let it in, and it has let in 21, and that one
/// 22. They stay there when 20 goes, so the question marks them, and nobody else.
#[test]
fn whom_a_device_which_is_not_trusted_yet_has_let_in_is_marked() {
    let _serial = members::serial();
    let mut history = vec![members::genesis()];
    for (new, manages) in [(2, true), (3, true), (6, false)] {
        history.push(members::join(history.last().unwrap(), 1, new, manages));
    }
    let base = history.last().unwrap();
    let directory = group_of(&history);
    let (path, own) = (directory.path(), members::key(1));
    let of = |seed| DeviceId::from_public_key(&members::key(seed)).fingerprint();
    let open = || MembershipStore::open(path, own).unwrap();
    let trusts = |seeds: &[u8]| {
        let expected = seeds.iter().map(|seed| members::key(*seed)).collect();
        open().trusted_members().unwrap() == expected
    };
    // The lines about who is new, for each device whether it is marked.
    let marked = |text: &str| {
        let (_, new) = text.split_once(NEW_HERE).unwrap_or_default();
        let is_marked = |seed| {
            let line = new.lines().find(|line| line.contains(&of(seed)))?;
            Some(line.ends_with(BY_THE_REMOVED))
        };
        [20, 21, 22, 23].map(is_marked)
    };
    let ways = [70, 71].map(|new| members::join(base, 3, new, false));
    open().append(&ways).unwrap();
    // The list above names device 6, and later it does not name device 20.
    let done = remove(path, &device(1), &of(6), |_, _| true).unwrap();
    assert!(
        done.contains(STOPPED) && !done.contains(STOPPED_BEFORE_IT),
        "{done}"
    );
    let mut more = vec![members::remove(base, 1, 6)];
    for (by, new) in [(2, 20), (20, 21), (21, 22), (2, 23)] {
        more.push(members::join(more.last().unwrap(), by, new, true));
    }
    open().append(&more).unwrap();
    assert!(trusts(&[1, 2, 3]));

    // Without device 3 this device would go on to its own version, but that one has let in nobody there.
    let refused = remove(path, &device(1), &of(3), |text, _| {
        assert_eq!(marked(text), [Some(false); 4], "{text}");
        false
    });
    assert_eq!(refused, Err("Nothing was changed."));
    // Whom a trusted one has let in does not come in, so there is nothing to mark.
    let refused = remove(path, &device(1), &of(2), |text, _| {
        assert_eq!(marked(text), [None; 4], "{text}");
        false
    });
    assert_eq!(refused, Err("Nothing was changed."));

    let done = remove(path, &device(1), &of(20), |text, _| {
        let expected = [None, Some(true), Some(true), Some(false)];
        assert_eq!(marked(text), expected, "{text}");
        true
    })
    .unwrap();
    assert!(
        done.contains(STOPPED_BEFORE_IT) && !done.contains(STOPPED),
        "{done}"
    );
    // The advice works.
    for seed in [21, 22] {
        remove(path, &device(1), &of(seed), |_, _| true).unwrap();
    }
    remove(path, &device(1), &of(3), |_, _| true).unwrap();
    assert!(trusts(&[1, 2, 23]));
}

/// Device 2 has shown many changes, and the new key of device 3 has taken out this device or an honest one on the own
/// version. Whichever of the two is removed first, nobody else is lost, and the others learn of both removals.
#[test]
fn a_removal_beside_many_versions_loses_nobody() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let third = members::join(&second, 2, 3, true);
    let fourth = members::join(&third, 1, 4, false);
    let base = members::join(&fourth, 1, 5, false);
    let history = [first, second, third, fourth, base.clone()];
    let own = members::key(1);
    for victim in [1, 5] {
        for targets in [[2, 3], [3, 2]] {
            let directory = group_of(&history);
            let path = directory.path();
            let trusted = || {
                let store = MembershipStore::open(path, own).unwrap();
                store.trusted_members().unwrap()
            };
            let mut store = MembershipStore::open(path, own).unwrap();
            let ways: Vec<_> = (20..100)
                .map(|new| members::join(&base, 2, new, false))
                .collect();
            store.append(&ways).unwrap();
            drop(store);
            remove(path, &device(1), "device 4", |_, _| true).unwrap();
            let mut store = MembershipStore::open(path, own).unwrap();
            let tip = store.own_tip(&own).unwrap();
            let known = store.revisions().unwrap();
            let last = known.iter().find(|r| r.body().id() == Ok(tip));
            let joined = members::join(last.unwrap(), 3, 12, true);
            let gone = members::remove(&joined, 12, victim);
            store.append(&[joined, gone]).unwrap();
            drop(store);
            assert_eq!(trusted(), [1, 2, 3, 5].map(members::key).into());

            for (target, left) in targets.into_iter().zip([&[1, 5, targets[1]][..], &[1, 5]]) {
                let name = format!("device {target}");
                let done = remove(path, &device(1), &name, |text, _| {
                    assert!(!text.contains("NEW"), "{text}");
                    true
                })
                .unwrap();
                let left: BTreeSet<_> = left.iter().map(|seed| members::key(*seed)).collect();
                assert_eq!(trusted(), left);
                let is_last = target == targets[1];
                assert_eq!(done.contains(STOPPED), !is_last, "{done}");
                let store = MembershipStore::open(path, own).unwrap();
                let shown = [store.history().unwrap(), store.beside().unwrap()].concat();
                let is_removal = |shown: &&&Revision| {
                    let body = shown.body();
                    body.kind == RevisionKind::Remove
                        && body.members.iter().all(|m| m.key != members::key(target))
                };
                assert!(shown.iter().any(|shown| is_removal(&shown)));
            }
        }
    }
}

/// The same for a device which has also said that it left. What its key had signed can still count, so `group show`
/// asks to remove it.
#[test]
fn a_device_which_has_left_is_removed_although_the_own_version_has_lost_it() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let base = members::join(&second, 1, 4, false);
    let history = [first, second.clone(), base];
    let own = members::key(1);
    let of = |seed| DeviceId::from_public_key(&members::key(seed)).fingerprint();
    for victims in [&[1][..], &[2], &[1, 2]] {
        for name in ["device 2".to_owned(), of(2)] {
            let directory = taken_out_of_the_own_list(&history, 2, "device 4", victims, None);
            let path = directory.path();
            let mut store = MembershipStore::open(path, own).unwrap();
            let unknown = members::join(&history[2], 2, 30, false);
            store
                .depart(&[members::leaves(2, &second, &unknown)])
                .unwrap();
            assert_eq!(store.trusted_members().unwrap(), [own].into());
            drop(store);
            let shown = describe(&open_group(path, own).unwrap(), &own).unwrap();
            assert!(
                shown.contains("take it out now with 'group remove'"),
                "{shown}"
            );
            let done = remove(path, &device(1), &name, |text, _| {
                assert!(
                    text.contains(&format!("Remove {} \"device 2\"\n", of(2))),
                    "{text}"
                );
                true
            })
            .unwrap();
            assert!(
                !done.contains(STOPPED) && done.contains("only member now"),
                "{done}"
            );
            assert!(!done.contains(&of(2)), "{done}");
        }
    }
}

/// The removal goes back to a version which still has device 5, which this device had removed later. That one is
/// taken out again, and has not left.
#[test]
fn whoever_was_removed_later_is_not_said_to_have_left() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let third = members::join(&second, 1, 5, false);
    let base = members::join(&third, 1, 4, false);
    let own = members::key(1);
    let history = [first, second, third, base];
    let directory = taken_out_of_the_own_list(&history, 2, "device 4", &[], None);
    let path = directory.path();
    remove(path, &device(1), "device 5", |_, _| true).unwrap();
    let mut store = MembershipStore::open(path, own).unwrap();
    let tip = store.own_tip(&own).unwrap();
    let known = store.revisions().unwrap();
    let last = known.iter().find(|r| r.body().id() == Ok(tip)).unwrap();
    let gone = members::remove(last, 12, 1);
    store.append(&[gone]).unwrap();
    drop(store);
    remove(path, &device(1), "device 2", |text, _| {
        assert!(text.contains("it had 3 members before"), "{text}");
        assert!(
            text.contains("Members: 1") && !text.contains("LEFT"),
            "{text}"
        );
        true
    })
    .unwrap();
    let store = MembershipStore::open(path, own).unwrap();
    assert_eq!(store.trusted_members().unwrap(), [own].into());
}

/// Two keys of one owner have shown as many changes as they like.
#[test]
fn two_keys_can_be_removed_one_after_the_other_beside_many_versions() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let base = members::join(&second, 2, 3, true);
    let directory = group_of(&[first, second, base.clone()]);
    let (path, own) = (directory.path(), members::key(1));
    let mut store = MembershipStore::open(path, own).unwrap();
    let ways: Vec<_> = (10..210)
        .map(|new| members::join(&base, 2 + new % 2, new, false))
        .collect();
    store.append(&ways).unwrap();
    drop(store);
    let [target, spare] = [2, 3].map(|s| DeviceId::from_public_key(&members::key(s)).fingerprint());
    let run = |device_: &str| remove(path, &device(1), device_, |_, _| true);
    assert!(run(&target).unwrap().contains(STOPPED));
    let again = remove(path, &device(1), &target, |_, _| panic!("asked"));
    assert_eq!(again, Err(REMOVED_ALREADY));
    let store = MembershipStore::open(path, own).unwrap();
    assert_eq!(
        store.trusted_members().unwrap(),
        [1, 3].map(members::key).into()
    );
    drop(store);
    let done = run(&spare).unwrap();
    assert!(done.contains("Members: 1") && !done.contains("REMOVED"));
    assert!(done.contains("only member now") && !done.contains(STOPPED));
}

/// This is how two devices which trust different members agree again.
#[test]
fn a_device_which_is_out_on_another_branch_can_be_removed_here() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let base = members::join(&second, 1, 3, false);
    let directory = group_of(&[first, second, base.clone()]);
    let path = directory.path();
    let mut store = MembershipStore::open(path, members::key(1)).unwrap();
    store.append(&[members::join(&base, 1, 4, false)]).unwrap();
    store.append(&[members::remove(&base, 2, 3)]).unwrap();
    drop(store);
    let [second, third] = [2, 3].map(|s| DeviceId::from_public_key(&members::key(s)).fingerprint());
    // Whoever removes another device sees that this one is out as well, although it stays listed.
    let refused = remove(path, &device(1), &second, |text, _| {
        let (_, listed) = text.split_once("\nREMOVED in another version").unwrap();
        assert!(listed.contains(&third));
        false
    });
    assert!(refused.is_err());
    let done = remove(path, &device(1), &third, |text, _| {
        assert!(!text.contains("REMOVED"));
        true
    })
    .unwrap();
    assert!(!done.contains(&third), "{done}");
}

#[test]
fn a_label_names_a_device_only_if_it_is_the_only_one() {
    let member = |seed, label: &str| Member {
        key: members::key(seed),
        rights: change::NO_RIGHTS,
        label: label.into(),
    };
    let fingerprint = DeviceId::from_public_key(&members::key(1)).fingerprint();
    // The label is longer than a real one may be.
    let list = [
        member(1, "desk"),
        member(2, "laptop"),
        member(3, "laptop"),
        member(4, &fingerprint),
    ];
    assert_eq!(find_member(&list, "desk"), Ok(members::key(1)));
    assert_eq!(find_member(&list, &fingerprint), Ok(members::key(1)));
    for unclear in ["laptop", "Desk", "des", ""] {
        assert!(find_member(&list, unclear).is_err(), "{unclear}");
    }
}
#[test]
fn a_removed_device_is_told_that_it_is_no_member() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let gone = members::remove(&second, 2, 1);
    let directory = group_of(&[first, second]);
    let own = members::key(1);
    let mut store = MembershipStore::open(directory.path(), own).unwrap();
    let show = |store| describe(&LocalGroup::Member(store), &own).unwrap();
    store.append(&[gone]).unwrap();
    assert!(show(store).contains("State: NOT A MEMBER any more"));
}

/// The group takes no more devices then.
#[test]
fn a_device_can_be_removed_after_very_many_changes() {
    let _serial = members::serial();
    let mut history = vec![members::genesis()];
    let next = |history: &[Revision]| {
        let tip = history.last().unwrap();
        match history.len() % 2 {
            1 => members::join(tip, 1, 3, false),
            _ => members::remove(tip, 1, 3),
        }
    };
    while history.len() < chain::MAX_JOIN_HEIGHT as usize {
        history.push(next(&history));
    }
    let directory = group_of(&history);
    let own = members::key(1);
    let mut store = MembershipStore::open(directory.path(), own).unwrap();
    let tip = history.last().unwrap().clone();
    store.append(&[members::join(&tip, 1, 4, true)]).unwrap();
    let offer = change::JoinOffer::new(&store, own, NO_RIGHTS);
    assert!(offer.unwrap().is_full());
    drop(store);
    let fingerprint = DeviceId::from_public_key(&members::key(4)).fingerprint();
    remove(directory.path(), &device(1), &fingerprint, |_, _| true).unwrap();
}

/// Then nobody can tell what its key has signed later, so the user hears of it. One such device among several is enough.
#[test]
fn a_change_by_a_device_which_has_left_can_count_only_if_its_last_one_is_unknown() {
    let _serial = members::serial();
    let mut history = vec![members::genesis()];
    for new in 2..=4 {
        history.push(members::join(history.last().unwrap(), 1, new, true));
    }
    let base = &history[3];
    // Both have signed one more change, which is not known here. Only device 3 has named it.
    let [by_second, by_third] = [2, 3].map(|by| members::join(base, by, 30, false));
    let clear = members::leaves(2, &history[1], base);
    let not_clear = members::leaves(3, &history[2], &by_third);
    let own = members::key(1);
    for (notices, change, can_count) in [
        (vec![clear.clone()], by_second, false),
        (vec![not_clear.clone()], by_third.clone(), true),
        (vec![clear, not_clear], by_third, true),
    ] {
        let directory = group_of(&history);
        let show = || {
            let store = MembershipStore::open(directory.path(), own).unwrap();
            describe(&LocalGroup::Member(store), &own).unwrap()
        };
        let mut store = MembershipStore::open(directory.path(), own).unwrap();
        store.depart(&notices).unwrap();
        drop(store);
        let shown = show();
        assert!(shown.contains("LEFT the group"));
        assert_eq!(shown.contains(STILL_COUNTS), can_count);

        let mut store = MembershipStore::open(directory.path(), own).unwrap();
        let head = store.head();
        store.append(&[change]).unwrap();
        assert_eq!(store.head() != head, can_count);
        drop(store);
        // From then on it is known what came later.
        assert!(!show().contains(STILL_COUNTS));
    }
}

/// Nobody changes the list only because a device has left. The next change says it, with the notice.
#[test]
fn the_next_removal_also_takes_out_who_has_left() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let third = members::join(&second, 1, 3, false);
    let fourth = members::join(&third, 1, 4, false);
    let notice = members::leaves(3, &third, &fourth);
    let own = members::key(1);
    let fingerprint = |seed| DeviceId::from_public_key(&members::key(seed)).fingerprint();
    // The one to be removed is another device, or the same one.
    for (target, kinds) in [(4, vec![3, 4]), (3, vec![3])] {
        let history = [&first, &second, &third, &fourth].map(Clone::clone);
        let directory = group_of(&history);
        let mut store = MembershipStore::open(directory.path(), own).unwrap();
        store.depart(std::slice::from_ref(&notice)).unwrap();
        let shown = describe(&LocalGroup::Member(store), &own).unwrap();
        let (_, left) = shown.split_once("\nLEFT the group").unwrap();
        assert!(left.contains(&fingerprint(3)) && !shown.contains("REMOVED"));
        assert!(!left.contains(STILL_COUNTS));

        let mut question = String::new();
        let refused = remove(
            directory.path(),
            &device(1),
            &fingerprint(target),
            |text, _| {
                question = text.to_owned();
                false
            },
        );
        assert!(refused.is_err());
        assert_eq!(question.contains("LEFT the group"), target != 3);
        let store = MembershipStore::open(directory.path(), own).unwrap();
        assert_eq!(store.revisions().unwrap().len(), 4);
        drop(store);

        remove(
            directory.path(),
            &device(1),
            &fingerprint(target),
            |_, _| true,
        )
        .unwrap();
        let store = MembershipStore::open(directory.path(), own).unwrap();
        let added = &store.history().unwrap()[4..];
        assert_eq!(added.len(), kinds.len());
        for (revision, gone) in added.iter().zip(&kinds) {
            let body = revision.body();
            assert_eq!(body.kind, RevisionKind::Remove);
            assert!(body.members.iter().all(|m| m.key != members::key(*gone)));
            let evidence: &[_] = if *gone == 3 { from_ref(&notice) } else { &[] };
            assert_eq!(body.leave_notices, evidence);
        }
        let list = store.trusted_members().unwrap();
        assert_eq!(list.len(), 4 - kinds.len());
        assert!(store.departed().unwrap().is_empty());
        // It left by itself, so nobody looks for it to tell it that. Nor of an earlier removal, after which it
        // had come back.
        let told: Vec<_> = store.dismissed().unwrap();
        assert!(told.iter().all(|(key, _)| *key != members::key(3)));
    }
}

#[test]
fn a_device_leaves_only_after_it_was_told_what_that_means() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, false);
    let third = members::join(&second, 1, 3, true);
    let history = [first, second, third];
    let own = members::key(1);
    // Device 2 manages nobody, so with it alone the group cannot change any more.
    for (known, last_manager) in [(2, true), (3, false)] {
        let directory = group_of(&history[..known]);
        let path = directory.path();
        let mut shown = String::new();
        let refused = leave(path, &device(1), |text, _| {
            shown = text.to_owned();
            false
        });
        assert_eq!(refused, Err("Nothing was changed."));
        assert_eq!(shown.contains("WARNING"), last_manager, "{shown}");
        assert!(shown.contains(&format!("Members: {}\n", known - 1)));
        assert!(!shown.contains(&DeviceId::from_public_key(&own).fingerprint()));
        let store = MembershipStore::open(path, own).unwrap();
        assert_eq!(leave(path, &device(1), |_, _| panic!("asked")), Err(IN_USE));
        drop(store);

        let goodbye = leave(path, &device(1), |_, _| true).unwrap().unwrap();
        assert_eq!(goodbye.peers.len(), known - 1);
        assert_eq!(
            leave(path, &device(1), |_, _| panic!("asked")),
            Err("This profile has no group.")
        );
        create(path, &device(1), "Mine", "").unwrap();

        // Only a member which knows it is a reason to forget that it has to be told.
        let notice = &goodbye.notice;
        let waits = || {
            let goodbye = still_to_tell(path, own).unwrap();
            goodbye.map_or(vec![], |goodbye| goodbye.peers)
        };
        let fingerprint = |key: &[u8; 32]| DeviceId::from_public_key(key).fingerprint();
        let nobody = Met::default();
        let older = Met {
            older: vec![members::key(2)],
            ..Met::default()
        };
        let later = Met {
            later: vec![members::key(2)],
            ..Met::default()
        };
        for met in [nobody, older, later] {
            let (shown, left) = told(path, own, notice, &met).unwrap();
            assert_eq!(left, Some(NOTIFY_LATER));
            assert_eq!(shown.contains("earlier version"), !met.older.is_empty());
            assert_eq!(shown.contains("paired again"), !met.later.is_empty());
            assert!(shown.contains(&fingerprint(&members::key(2))));
            assert_eq!(waits(), goodbye.peers);
        }
        // The relay is what the user has to look at, and nothing is forgotten.
        let refused = Met {
            trouble: Some(outbound::RelayError::Authentication),
            ..Met::default()
        };
        let (shown, left) = told(path, own, notice, &refused).unwrap();
        assert_eq!(left, Some(outbound::RelayError::Authentication.message()));
        assert!(shown.contains(RELAY_TROUBLE) && !shown.contains("Told:\n"));
        assert_eq!(waits(), goodbye.peers);
        // Each of them has to say so, and the command names them.
        for (count, peer) in goodbye.peers.iter().enumerate() {
            let met = Met {
                told: vec![*peer],
                ..Met::default()
            };
            let (shown, left) = told(path, own, notice, &met).unwrap();
            let rest = &goodbye.peers[count + 1..];
            assert_eq!(waits(), rest);
            assert_eq!(left.is_none(), rest.is_empty());
            assert!(shown.starts_with(&format!("Told:\n  {}\n", fingerprint(peer))));
            let (_, not_told) = shown.split_once("Not told:").unwrap_or_default();
            for other in &goodbye.peers {
                let named = not_told.contains(&fingerprint(other));
                assert_eq!(named, rest.contains(other));
            }
        }
        // So the next `notify` has nothing to do and does not fail.
        assert!(still_to_tell(path, own).unwrap().is_none());
    }
}

/// It does not list this device any more, but another member may not know that.
#[test]
fn a_member_which_has_removed_the_device_need_not_be_told() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, false);
    let third = members::join(&second, 1, 3, true);
    let own = members::key(1);
    let directory = group_of(&[first, second, third]);
    let path = directory.path();
    let goodbye = leave(path, &device(1), |_, _| true).unwrap().unwrap();
    let fingerprint = |key: &[u8; 32]| DeviceId::from_public_key(key).fingerprint();
    let [one, other] = goodbye.peers[..] else {
        panic!("{} peers", goodbye.peers.len());
    };
    for (peer, rest) in [(one, vec![other]), (other, vec![])] {
        let met = Met {
            removed: vec![peer],
            ..Met::default()
        };
        let (shown, left) = told(path, own, &goodbye.notice, &met).unwrap();
        let line = format!("{}  (has removed this device already)", fingerprint(&peer));
        assert!(shown.contains(&line) && !shown.contains("Told:\n"));
        assert_eq!(shown.contains("Not told:"), !rest.is_empty());
        assert_eq!(shown.contains(NOBODY_LEFT), rest.is_empty());
        assert_eq!(left, (!rest.is_empty()).then_some(NOTIFY_LATER));
        let waits = still_to_tell(path, own).unwrap();
        assert_eq!(waits.map_or(vec![], |goodbye| goodbye.peers), rest);
    }
}

/// Only the last notice is kept, so the question says whom that leaves without one.
#[test]
fn leaving_another_group_warns_of_a_notice_which_nobody_has_heard() {
    let _serial = members::serial();
    let first = members::genesis();
    let directory = group_of(&[first.clone(), members::join(&first, 1, 2, false)]);
    let (path, own) = (directory.path(), members::key(1));
    let peer = DeviceId::from_public_key(&members::key(2)).fingerprint();
    let warned = |leaves: bool| {
        let mut shown = String::new();
        let left = leave(path, &device(1), |text, _| {
            shown = text.to_owned();
            leaves
        });
        assert_eq!(left.is_ok(), leaves);
        let warned = shown.contains(DROPS_NOTICE);
        assert_eq!(warned, shown.contains(&format!("know:\n  {peer}")));
        warned
    };
    assert!(!warned(true));
    create(path, &device(1), "Mine", "").unwrap();
    assert!(warned(false));
    // The notice can still be told from within the next group, as the question says.
    let goodbye = still_to_tell(path, own).unwrap().unwrap();
    let met = Met {
        told: goodbye.peers.clone(),
        ..Met::default()
    };
    told(path, own, &goodbye.notice, &met).unwrap();
    assert!(!warned(true));
}

/// Another member managed the group before. That is no news which this device could tell.
#[test]
fn only_the_last_device_which_manages_members_is_warned_when_it_leaves() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, false);
    let third = members::join(&second, 1, 3, false);
    let history = [first.clone(), second, third.clone()];
    let warned = |own: u8, gone: Option<LeaveNotice>| {
        let directory = members::profile();
        let (path, key, group) = (directory.path(), members::key(own), members::group());
        let mut store = MembershipStore::initialize(path, key, group, &history).unwrap();
        store.depart(gone.as_slice()).unwrap();
        drop(store);
        let mut shown = String::new();
        let refused = leave(path, &device(own), |text, _| {
            shown = text.to_owned();
            false
        });
        assert!(refused.is_err());
        shown.contains("WARNING")
    };
    assert!(warned(1, None));
    assert!(!warned(2, None));
    assert!(!warned(2, Some(members::leaves(1, &first, &third))));
}

/// Device 3 has left, and device 1 stands before two changes by device 5. The list there names device 3 for
/// good, but the second removal follows the first one, which has taken it out.
#[test]
fn who_has_left_is_taken_out_only_once_where_the_history_splits() {
    let _serial = members::serial();
    let mut history = vec![members::genesis()];
    for new in 2..=5 {
        history.push(members::join(history.last().unwrap(), 1, new, true));
    }
    let base = history.last().unwrap();
    let directory = group_of(&history);
    let (path, own) = (directory.path(), members::key(1));
    let mut store = MembershipStore::open(path, own).unwrap();
    let ways = [10, 11].map(|new| members::join(base, 5, new, false));
    store.append(&ways).unwrap();
    store
        .depart(&[members::leaves(3, &history[2], base)])
        .unwrap();
    drop(store);
    for (target, left) in [(2, true), (4, false)] {
        let fingerprint = DeviceId::from_public_key(&members::key(target)).fingerprint();
        let done = remove(path, &device(1), &fingerprint, |question, _| {
            assert_eq!(question.contains("LEFT the group"), left);
            true
        });
        assert!(done.unwrap().contains(STOPPED));
    }
    let store = MembershipStore::open(path, own).unwrap();
    assert_eq!(store.head(), Ok(base.body().id().unwrap()));
    let trusted = store.trusted_members().unwrap();
    assert_eq!(trusted, [1, 5].map(members::key).into());
    // The two ways of device 5, and three removals in a line.
    assert_eq!(store.revisions().unwrap().len(), history.len() + 5);
}

/// Device 3 was paired again after the own change which has taken it out, by this device or by device 4. Only the list
/// there says so, since the head stays before two changes by device 5. If device 4 has paired it and is the one to go,
/// that pairing is left behind with it. Its old notice ends nothing any more, but a new one does.
#[test]
fn who_was_paired_again_where_the_history_splits_has_not_left() {
    let _serial = members::serial();
    let mut history = vec![members::genesis()];
    for new in 2..=5 {
        history.push(members::join(history.last().unwrap(), 1, new, true));
    }
    let base = history.last().unwrap();
    let own = members::key(1);
    // Whom to remove then, and whether device 3 has left again before that.
    let cases = [(4, false), (4, true), (3, false), (3, true)];
    for (by, (target, left_again)) in [1, 4]
        .into_iter()
        .flat_map(|by| cases.map(|case| (by, case)))
    {
        let directory = group_of(&history);
        let path = directory.path();
        let open = || MembershipStore::open(path, own).unwrap();
        let tip = |store: &MembershipStore| {
            let tip = store.own_tip(&own).unwrap();
            let mut all = store.revisions().unwrap().iter();
            all.find(|r| r.body().id() == Ok(tip)).unwrap().clone()
        };
        let run = |target: u8| {
            let fingerprint = DeviceId::from_public_key(&members::key(target)).fingerprint();
            let done = remove(path, &device(1), &fingerprint, |_, _| true).unwrap();
            assert!(done.contains(STOPPED));
        };
        let mut store = open();
        let ways = [10, 11].map(|new| members::join(base, 5, new, false));
        store.append(&ways).unwrap();
        let old = members::leaves(3, &history[2], base);
        store.depart(from_ref(&old)).unwrap();
        drop(store);
        run(2);
        let mut store = open();
        let without = tip(&store);
        assert!(
            without
                .body()
                .members
                .iter()
                .all(|m| m.key != members::key(3))
        );
        let again = members::join(&without, by, 3, false);
        store.append(from_ref(&again)).unwrap();
        assert_eq!(tip(&store), again);
        let new = members::leaves(3, &again, &again);
        if left_again {
            store.depart(from_ref(&new)).unwrap();
        }
        let known = store.revisions().unwrap().len();
        drop(store);

        run(target);
        let store = open();
        let last = tip(&store);
        let is_listed = last.body().members.iter().any(|m| m.key == members::key(3));
        let left_behind = target == by && !left_again;
        assert_eq!(is_listed, target == 4 && !left_again && !left_behind);
        let changes = 1 + usize::from(target == 4 && left_again && !left_behind);
        assert_eq!(store.revisions().unwrap().len(), known + changes);
        let notices: Vec<_> = (store.revisions().unwrap().iter())
            .flat_map(|revision| &revision.body().leave_notices)
            .filter(|notice| **notice == new)
            .collect();
        assert_eq!(notices.len(), usize::from(left_again && !left_behind));
        assert!(target == 4 || last.body().leave_notices.len() == notices.len());
    }
}

/// The removed device has signed another change after its removal elsewhere. That is nothing to decide.
#[test]
fn a_change_by_a_removed_device_does_not_stop_its_removal() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let third = members::join(&second, 1, 3, true);
    let ours = members::join(&third, 1, 4, false);
    let directory = group_of(&[first, second, third.clone(), ours.clone()]);
    let own = members::key(1);
    let mut store = MembershipStore::open(directory.path(), own).unwrap();
    let branches = [
        members::remove(&third, 2, 3),
        members::remove(&ours, 3, 2),
        members::join(&ours, 3, 5, true),
    ];
    for branch in &branches {
        store.append(from_ref(branch)).unwrap();
    }
    let shown = describe(&LocalGroup::Member(store), &own).unwrap();
    assert!(shown.contains("CONFLICT between 3 versions"));
    let lost = DeviceId::from_public_key(&members::key(3)).fingerprint();
    remove(directory.path(), &device(1), &lost, |_, _| true).unwrap();
    let store = MembershipStore::open(directory.path(), own).unwrap();
    let left = [1, 2, 4].map(members::key);
    assert_eq!(store.trusted_members().unwrap(), left.into());
    assert_eq!(store.history().unwrap().len(), 5);
}

/// The same if another key of that owner has signed the second change. Then both have to be removed.
#[test]
fn both_keys_can_be_removed_although_the_own_list_has_lost_one() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let third = members::join(&second, 2, 3, true);
    let base = members::join(&third, 1, 4, false);
    let history = [first, second, third, base];
    let own = members::key(1);
    for victims in [&[1][..], &[2], &[2, 3], &[1, 2]] {
        let directory = taken_out_of_the_own_list(&history, 3, "device 4", victims, None);
        let path = directory.path();
        let run = |device_: &str| remove(path, &device(1), device_, |_, _| true).unwrap();
        let trusted = || {
            let store = MembershipStore::open(path, own).unwrap();
            store.trusted_members().unwrap()
        };
        let done = run("device 2");
        assert!(done.contains(STOPPED) && !done.contains("only member now"));
        assert_eq!(trusted(), [1, 3].map(members::key).into());
        let done = run("device 3");
        assert!(!done.contains(STOPPED) && done.contains("only member now"));
        assert_eq!(trusted(), [own].into());
    }
}

/// The new key has taken out device 2, which had let it in. Its own removal there would make that count, and it is
/// not trusted here anyway. The command names device 2 instead.
#[test]
fn a_new_key_which_has_taken_somebody_out_is_left_behind_with_whoever_let_it_in() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let base = members::join(&second, 1, 4, false);
    let directory = taken_out_of_the_own_list(&[first, second, base], 2, "device 4", &[2], None);
    let path = directory.path();
    let trusted = || {
        let store = MembershipStore::open(path, members::key(1)).unwrap();
        store.trusted_members().unwrap()
    };
    let second = DeviceId::from_public_key(&members::key(2)).fingerprint();
    let refused = remove(path, &device(1), "device 12", |_, _| panic!("asked")).unwrap_err();
    assert!(
        refused.contains(&format!("If you do not trust {second} either")),
        "{refused}"
    );
    assert_eq!(trusted(), [1, 2].map(members::key).into());
    let done = remove(path, &device(1), &second, |_, _| true).unwrap();
    assert!(done.contains("only member now"));
    assert_eq!(trusted(), [members::key(1)].into());
}

/// The command removes device 2 from the list where it still is, whether the user names it by label or fingerprint.
#[test]
fn a_device_which_is_out_of_the_own_list_only_can_be_removed() {
    let _serial = members::serial();
    let first = members::genesis();
    let second = members::join(&first, 1, 2, true);
    let base = members::join(&second, 1, 4, false);
    let history = [first, second, base];
    let of = |seed| DeviceId::from_public_key(&members::key(seed)).fingerprint();
    for victims in [&[1][..], &[2], &[1, 2]] {
        for name in ["device 2".to_owned(), of(2)] {
            let directory = taken_out_of_the_own_list(&history, 2, "device 4", victims, None);
            let path = directory.path();
            let done = remove(path, &device(1), &name, |text, _| {
                assert!(text.contains("it had 2 members before"), "{text}");
                assert!(
                    text.contains("Members: 1") && text.contains(&of(1)),
                    "{text}"
                );
                assert!(
                    !text.contains(&of(12)) && !text.contains("REMOVED"),
                    "{text}"
                );
                true
            })
            .unwrap();
            assert!(
                !done.contains(STOPPED) && done.contains("only member now"),
                "{done}"
            );
            let store = MembershipStore::open(path, members::key(1)).unwrap();
            assert_eq!(store.trusted_members().unwrap(), [members::key(1)].into());
        }
    }
}
