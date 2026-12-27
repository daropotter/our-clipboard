//! Removals from other branches, which two devices at the same head can lack.
use super::*;
use crate::membership::{
    change,
    store::tests::{device, leaves, removals::Random},
};

/// The members of [`Fork::history`] beside the two devices which meet. `LOST` is removed by `FRIEND`.
const LOST: u8 = 3;
const FRIEND: u8 = 4;

/// The members' common history, the next change on it, and a removal which does not know of that.
struct Fork {
    history: Vec<Revision>,
    ours: Revision,
    removal: Revision,
    /// It follows `ours`.
    without_friend: Revision,
}
fn fork() -> Fork {
    let history = with(pair(), |head| join(head, OWNER, LOST, false));
    let history = with(history, |head| join(head, OWNER, FRIEND, true));
    let base = history.last().unwrap();
    let ours = join(base, OWNER, 5, false);
    Fork {
        removal: remove(base, FRIEND, LOST),
        without_friend: remove(&ours, OWNER, FRIEND),
        ours,
        history,
    }
}
impl Device {
    /// Takes these one after the other.
    fn learns(&mut self, revisions: &[&Revision]) {
        for revision in revisions {
            self.store()
                .append(std::slice::from_ref(*revision))
                .unwrap();
        }
    }
}
/// Whether both agree. They do not if they trust different devices in the end.
fn meet_all(a: &mut Device, b: &mut Device) -> bool {
    let (at_a, at_b) = run_with(Contents::WithRemovals, a, b);
    if a.store().trusted_members() != b.store().trusted_members() {
        let differs = Some(ExchangeError::TrustDiffers);
        assert_eq!((at_a.err(), at_b.err()), (differs, differs));
        return false;
    }
    let (at_a, at_b) = (at_a.unwrap(), at_b.unwrap());
    assert_eq!(at_a.head, at_b.head);
    for (met, device) in [(at_a, a), (at_b, b)] {
        assert_eq!(met.revoked, device.store().revoked().unwrap().len());
    }
    true
}

#[test]
fn members_at_the_same_head_tell_each_other_of_their_removals() {
    let _serial = serial();
    let fork = fork();
    // Either end can be the one which knows it.
    for knows_first in [true, false] {
        let mut devices = [OWNER, PEER].map(|seed| Device::new(seed, &fork.history));
        for device in &mut devices {
            device.learns(&[&fork.ours]);
        }
        devices[usize::from(!knows_first)].learns(&[&fork.removal]);
        let [a, b] = &mut devices;
        // A member of an earlier version cannot be told, and would go on passing text to that device.
        // So it gets none from the one which knows.
        let (at_a, at_b) = run(a, b);
        let (knows, other) = if knows_first {
            (at_a, at_b)
        } else {
            (at_b, at_a)
        };
        assert_eq!(knows, Err(ExchangeError::TrustDiffers));
        assert_eq!(other, Ok(id(&fork.ours)));
        assert!(a.trusts(LOST) != b.trusts(LOST));

        assert!(meet_all(a, b));
        for device in [a, b] {
            assert_eq!(device.stored_head(), id(&fork.ours));
            assert!(!device.trusts(LOST) && device.trusts(FRIEND));
        }
    }
}

/// It is in force there although its signer is not trusted any more. A device which hears of both now
/// decides like the one which had them one after the other.
#[test]
fn a_member_which_is_behind_learns_the_removals_with_the_history() {
    let _serial = serial();
    let fork = fork();
    for behind in [OWNER, PEER] {
        let mut a = Device::new(OWNER + PEER - behind, &fork.history);
        a.learns(&[&fork.ours, &fork.removal, &fork.without_friend]);
        let mut b = Device::new(behind, &fork.history);
        assert!(meet_all(&mut a, &mut b));
        assert_eq!(b.stored_head(), id(&fork.without_friend));
        assert!(!b.trusts(LOST) && !b.trusts(FRIEND));
    }
    // One which knew that the signer was removed cannot tell this from its revenge. The two share
    // nothing, or the one would hand on the text of the other to the lost device.
    let [mut a, mut b] = [OWNER, PEER].map(|seed| Device::new(seed, &fork.history));
    a.learns(&[&fork.ours, &fork.removal, &fork.without_friend]);
    b.learns(&[&fork.ours, &fork.without_friend]);
    for _ in 0..2 {
        assert!(!meet_all(&mut a, &mut b));
        assert!(!a.trusts(LOST) && b.trusts(LOST));
    }
    // An ordinary removal on the common branch settles it, whichever of them makes it.
    b.learns(&[&remove(&fork.without_friend, PEER, LOST)]);
    assert!(meet_all(&mut a, &mut b));
    assert!(!a.trusts(LOST) && !b.trusts(LOST));
}

/// A removal which has no effect at the sender is not passed on.
#[test]
fn the_revenge_of_a_removed_device_is_not_spread() {
    let _serial = serial();
    let fork = fork();
    let [mut a, mut b] = [OWNER, PEER].map(|seed| Device::new(seed, &fork.history));
    a.learns(&[&fork.ours, &fork.without_friend, &fork.removal]);
    assert!(a.trusts(LOST));
    assert!(meet_all(&mut a, &mut b));
    assert!(b.trusts(LOST) && !b.trusts(FRIEND));
    assert_eq!(b.store().revisions().unwrap().len(), 6);
}

/// Where two changes arrived together, the device stays before them. Whoever learns of them from it
/// has to stay there as well, or the two could not go on with each other.
#[test]
fn a_device_where_the_history_splits_keeps_its_peer_there() {
    let _serial = serial();
    let fork = fork();
    let [mut a, mut b] = [OWNER, PEER].map(|seed| Device::new(seed, &fork.history));
    a.store()
        .append(&[fork.ours.clone(), fork.removal.clone()])
        .unwrap();
    let head = id(fork.history.last().unwrap());
    assert_eq!(a.head(), head);
    assert!(meet_all(&mut a, &mut b));
    assert_eq!(b.stored_head(), head);
    assert!(!a.trusts(LOST) && !b.trusts(LOST));
}

/// Below the split there is another one, and only one of the two devices knows both. The other one has a
/// removal which leaves a single way on from the first split. Both then have to stop at the second one,
/// whichever of them speaks first.
#[test]
fn a_device_before_two_splits_tells_of_both() {
    let _serial = serial();
    let history = with(pair(), |head| join(head, OWNER, LOST, true));
    let history = with(history, |head| join(head, OWNER, FRIEND, true));
    let elsewhere = remove(history.last().unwrap(), FRIEND, LOST);
    let history = with(history, |head| join(head, OWNER, 5, true));
    let base = history.last().unwrap();
    let by_lost = join(base, LOST, 6, false);
    let way_on = join(base, 5, 7, false);
    let further = join(&way_on, 5, 8, false);
    // A removal is told in any case, its sibling only as a way on.
    let below = [
        remove(&further, FRIEND, 7),
        join(&further, 5, 9, false),
        join(&further, FRIEND, 10, false),
    ];
    for split in [&below[..], &below[..2], &[]] {
        for knows_more in [0, 1] {
            let mut devices = [OWNER, PEER].map(|seed| Device::new(seed, &history));
            let ways = [&[by_lost.clone(), way_on.clone(), further.clone()], split].concat();
            devices[knows_more].store().append(&ways).unwrap();
            assert_eq!(devices[knows_more].stored_head(), id(base));
            devices[1 - knows_more].learns(&[&elsewhere]);
            let [a, b] = &mut devices;
            for _ in 0..2 {
                assert!(meet_all(a, b));
                for device in [&mut *a, &mut *b] {
                    assert_eq!(device.stored_head(), id(&further));
                    assert!(!device.trusts(LOST) && device.trusts(FRIEND));
                }
            }
        }
    }
}

#[test]
fn a_full_store_takes_the_history_and_the_effect_of_the_removals() {
    let _serial = serial();
    let fork = fork();
    let [mut a, mut b] = [OWNER, PEER].map(|seed| Device::new(seed, &fork.history));
    a.learns(&[&fork.ours, &fork.removal]);
    let others: Vec<_> = (10..17)
        .map(|new| join(&fork.history[0], OWNER, new, false))
        .collect();
    b.store().append(&others).unwrap();
    let kept = b.store().revisions().unwrap().len();
    assert!(meet_all(&mut a, &mut b));
    assert_eq!(b.stored_head(), id(&fork.ours));
    assert_eq!(b.store().revisions().unwrap().len(), kept + 1);
    assert!(!b.trusts(LOST));
    // It has nothing to show for it, and nobody is told what cannot be checked.
    assert!(b.store().beside().unwrap().is_empty());
}

#[test]
fn a_peer_cannot_remove_anybody_without_the_right() {
    let _serial = serial();
    let fork = fork();
    let base = fork.history.last().unwrap();
    let mut a = Device::new(
        OWNER,
        &[&fork.history[..], std::slice::from_ref(&fork.ours)].concat(),
    );
    let head = id(&fork.ours);
    let mut script = |beside: &[Revision], trusted: &[u8]| {
        let mut trusted: Vec<_> = trusted.iter().map(|seed| key(*seed)).collect();
        trusted.sort();
        let script = [
            hello(PEER, &fork.ours).to_wire(),
            batch(&[]),
            batch(beside),
            notices_message(&[]),
            at(head),
            hash(TRUSTED_DOMAIN, &trusted.concat()).to_vec(),
        ]
        .concat();
        let from = introduction(OWNER);
        let mut sent = Vec::new();
        let store = a.shared();
        let all = Contents::WithRemovals;
        let met = meet_with(store, &key(PEER), from, all, &mut &script[..], &mut sent);
        (met.map(|met| met.revoked), a.trusts(FRIEND))
    };
    let mut forged = remove(base, PEER, FRIEND).to_wire();
    *forged.last_mut().unwrap() ^= 1;
    let forged = Revision::from_wire(&forged).unwrap();
    let refused = (Err(ExchangeError::InvalidHistory), true);
    let everybody = [OWNER, PEER, LOST, FRIEND, 5];
    assert_eq!(script(&[forged], &everybody), refused);
    assert_eq!(script(&[remove(base, LOST, FRIEND)], &everybody), refused);
    // The same limits hold as for a history.
    let many = vec![fork.removal.clone(); MAX_CHAIN_REVISIONS + 1];
    assert_eq!(
        script(&many, &everybody),
        (Err(ExchangeError::InvalidMessage), true)
    );
    let removal = [remove(base, PEER, FRIEND)];
    // It has the right, but has to follow its own removal as well.
    let differs = (Err(ExchangeError::TrustDiffers), false);
    assert_eq!(script(&removal, &everybody), differs);
    assert_eq!(script(&removal, &[OWNER, PEER, LOST, 5]), (Ok(1), false));
}

/// The peer was not told of a removal which another connection stores while this one waits.
#[test]
fn a_removal_stored_meanwhile_ends_the_exchange() {
    let _serial = serial();
    let fork = fork();
    let own = [&fork.history[..], std::slice::from_ref(&fork.ours)].concat();
    let script = [
        hello(PEER, &fork.ours).to_wire(),
        batch(&[]),
        batch(&[]),
        notices_message(&[]),
        at(id(&fork.ours)),
        vec![0; 32],
    ]
    .concat();
    for after in [HELLO_BYTES, HELLO_BYTES + 3 * batch(&[]).len()] {
        let a = Device::new(OWNER, &own);
        let removal = std::slice::from_ref(&fork.removal);
        let mut input = Interrupted {
            script: &script,
            after,
            read: 0,
            during: || a.shared().lock().unwrap().append(removal).unwrap(),
        };
        let from = introduction(OWNER);
        let (all, mut sent) = (Contents::WithRemovals, Vec::new());
        let met = meet_with(a.shared(), &key(PEER), from, all, &mut input, &mut sent);
        assert_eq!(met.unwrap_err(), ExchangeError::Superseded, "{after}");
    }
}

/// Three devices, which hear of the two branches in different orders and then meet at random.
#[test]
fn everybody_ends_at_the_same_place_once_all_have_met() {
    let _serial = serial();
    let fork = fork();
    let history = with(fork.history.clone(), |head| join(head, OWNER, 6, true));
    let base = history.last().unwrap();
    let ours = join(base, OWNER, 5, false);
    let removals = [remove(base, FRIEND, LOST), remove(base, 6, LOST)];
    // The friend is removed on the common branch, and device 6 stays.
    let gone = remove(&ours, OWNER, FRIEND);
    for (removal, agree) in removals.iter().zip([false, true]) {
        let mut devices = [OWNER, PEER, 6].map(|seed| Device::new(seed, &history));
        devices[0].learns(&[&ours, removal, &gone]);
        devices[1].learns(&[&ours, &gone]);
        devices[2].learns(&[&ours]);
        for _ in 0..2 {
            for (one, other) in [(0, 1), (1, 2), (0, 2)] {
                let [a, b] = devices.get_disjoint_mut([one, other]).unwrap();
                meet_all(a, b);
            }
        }
        let trusts: Vec<bool> = devices.iter_mut().map(|d| d.trusts(LOST)).collect();
        assert_eq!(
            trusts,
            if agree {
                [false; 3]
            } else {
                [false, true, true]
            }
        );
        assert!(devices.iter_mut().all(|d| d.head() == id(&gone)));
        if !agree {
            // The first one is on its own until somebody removes the device once more.
            devices[2].learns(&[&remove(&gone, 6, LOST)]);
            for (one, other) in [(1, 2), (0, 1), (0, 2)] {
                let [a, b] = devices.get_disjoint_mut([one, other]).unwrap();
                assert!(meet_all(a, b));
                assert!(!a.trusts(LOST) && !b.trusts(LOST));
            }
        }
    }
}

/// Whatever the member which is behind still lacks, and whether it can keep the branch or not. Then the signer
/// is out when the removal arrives, but not before.
#[test]
fn a_full_store_applies_a_removal_which_arrives_with_that_of_its_signer() {
    let _serial = serial();
    let fork = fork();
    let base = fork.history.last().unwrap();
    // The signer is removed on the common history, or on another branch as well.
    let elsewhere = remove(base, OWNER, FRIEND);
    for (end, beside) in [(&fork.without_friend, None), (&fork.ours, Some(&elsewhere))] {
        for known in 2..=fork.history.len() {
            for full in [false, true] {
                for behind in [OWNER, PEER] {
                    let mut a = Device::new(OWNER + PEER - behind, &fork.history);
                    a.learns(&[&fork.ours, &fork.removal]);
                    a.learns(&[beside.unwrap_or(end)]);
                    let mut b = Device::new(behind, &fork.history[..known]);
                    let branches = if full { 7 } else { 0 };
                    let others: Vec<_> = (10..10 + branches)
                        .map(|new| join(&fork.history[0], OWNER, new, false))
                        .collect();
                    b.store().append(&others).unwrap();
                    assert!(meet_all(&mut a, &mut b), "{known} {full}");
                    assert_eq!(b.stored_head(), id(end));
                    assert!(!b.trusts(LOST) && !b.trusts(FRIEND), "{known} {full}");
                    let kept = b.store().revisions().unwrap().len();
                    let whole = a.store().revisions().unwrap().len();
                    let aside = 1 + usize::from(beside.is_some());
                    assert_eq!(
                        kept,
                        whole + usize::from(branches) - if full { aside } else { 0 }
                    );
                }
            }
        }
    }
}

/// The lost device manages members, and signs changes on the common history after its removal elsewhere.
#[test]
fn what_a_removed_device_signs_moves_nobody_who_knows_of_the_removal() {
    let _serial = serial();
    let history = with(pair(), |head| join(head, OWNER, LOST, true));
    let history = with(history, |head| join(head, OWNER, FRIEND, true));
    let base = history.last().unwrap();
    let ours = join(base, OWNER, 5, false);
    let removal = remove(base, FRIEND, LOST);
    let mut theirs = vec![remove(&ours, LOST, 5)];
    theirs.push(join(&theirs[0], LOST, 9, true));
    theirs.push(remove(&theirs[1], 9, LOST));
    theirs.push(join(&theirs[2], 9, LOST, true));
    theirs.push(remove(&theirs[3], LOST, 9));

    // The peer has followed them, since it had not heard of the removal.
    let [mut a, mut b] = [OWNER, PEER].map(|seed| Device::new(seed, &history));
    a.learns(&[&ours, &removal]);
    b.learns(&[&ours]);
    b.store().append(&theirs).unwrap();
    assert!(b.trusts(LOST));
    let (at_a, at_b) = run_with(Contents::WithRemovals, &mut a, &mut b);
    assert_eq!(at_a.err(), Some(ExchangeError::Conflict));
    assert_eq!(at_b.err(), Some(ExchangeError::Conflict));
    assert_eq!(a.stored_head(), id(&ours));
    assert!(!a.trusts(LOST) && a.trusts(5));
    // It learns whom not to trust, though not from which history.
    assert_eq!(b.stored_head(), id(theirs.last().unwrap()));
    assert!(!b.trusts(LOST));

    // One which stands where the first one does is not led away by it, and hears of the removal.
    let mut c = Device::new(PEER, &history);
    c.learns(&[&ours]);
    assert!(meet_all(&mut a, &mut c));
    assert_eq!(c.stored_head(), id(&ours));
    assert!(!c.trusts(LOST));
    assert_eq!(c.store().revisions().unwrap().len(), history.len() + 2);
}

/// The removal leaves only one way on from the split, and one of the devices did not know that way. It is told
/// all of it at once, so that both stand at the same change afterwards.
#[test]
fn a_split_which_a_removal_settles_is_over_after_one_meeting() {
    let _serial = serial();
    let history = with(pair(), |head| join(head, OWNER, LOST, true));
    let history = with(history, |head| join(head, OWNER, FRIEND, true));
    let removal = remove(history.last().unwrap(), FRIEND, LOST);
    let history = with(history, |head| join(head, OWNER, 5, false));
    let base = history.last().unwrap();
    let by_lost = join(base, LOST, 6, false);
    let way_on = join(base, OWNER, 7, false);
    let further = join(&way_on, OWNER, 8, false);
    for knows_more in [0, 1] {
        let mut devices = [OWNER, PEER].map(|seed| Device::new(seed, &history));
        let both = [by_lost.clone(), way_on.clone(), further.clone()];
        devices[knows_more].store().append(&both).unwrap();
        devices[1 - knows_more].learns(&[&removal]);
        let [a, b] = &mut devices;
        let (at_a, at_b) = run_with(Contents::WithRemovals, a, b);
        assert!(at_a.is_ok() && at_b.is_ok());
        assert_eq!(a.stored_head(), id(&further));
        assert_eq!(b.stored_head(), id(&further));
        assert!(!a.trusts(LOST) && !b.trusts(LOST));
    }
}

/// Removes a device as `group remove` does. Whether this device follows its change then.
fn removes(by: &mut Device, target: u8) -> bool {
    let (own, identity) = (key(by.seed), device(by.seed));
    let store = by.store();
    let mut bodies = change::removal(store, own, key(target)).unwrap();
    let removal = change::sign_alone(bodies.pop().unwrap(), &identity).unwrap();
    assert!(bodies.is_empty());
    store.append(std::slice::from_ref(&removal)).unwrap();
    store.head().unwrap() == id(&removal)
}

/// A device shows several changes at once, so that nobody chooses between them. That must not keep it in the
/// group, whether it has signed them all, or some with another key, or has only found two honest ones.
#[test]
fn a_device_is_removed_although_the_history_splits_after_the_common_list() {
    const SPARE: u8 = 9;
    let _serial = serial();
    let history = with(pair(), |head| join(head, OWNER, LOST, true));
    let history = with(history, |head| join(head, LOST, SPARE, true));
    let history = with(history, |head| join(head, OWNER, FRIEND, true));
    let base = history.last().unwrap();
    // Who has signed the changes, whom to remove for that, and whether the members go on after each removal.
    for (signers, removed) in [
        (&[LOST, LOST][..], &[(LOST, true)][..]),
        (&[LOST; 7], &[(LOST, true)]),
        (&[LOST, SPARE], &[(LOST, false), (SPARE, true)]),
        (
            &[SPARE, LOST, SPARE, LOST, SPARE],
            &[(LOST, false), (SPARE, true)],
        ),
        (&[FRIEND, PEER], &[(LOST, false), (SPARE, false)]),
    ] {
        let ways: Vec<_> = (20..)
            .zip(signers)
            .map(|(new, by)| join(base, *by, new, false))
            .collect();
        let [mut a, mut b] = [OWNER, PEER].map(|seed| Device::new(seed, &history));
        for device in [&mut a, &mut b] {
            device.store().append(&ways).unwrap();
            assert_eq!(device.stored_head(), id(base));
        }
        assert!(meet_all(&mut a, &mut b));
        for (target, follows) in removed {
            assert_eq!(removes(&mut a, *target), *follows, "{signers:?}");
            assert!(!a.trusts(*target) && b.trusts(*target));
            assert!(meet_all(&mut a, &mut b), "{signers:?}");
            assert!(!b.trusts(*target));
            assert_eq!(a.stored_head() != id(base), *follows);
        }
        assert!(a.trusts(FRIEND) && b.trusts(FRIEND));
    }
}

/// A device with two keys shows any changes at once, again and again, while the members meet each other and add
/// devices. Whatever comes of that: a member which removes both keys is rid of them, everybody whom it
/// meets then as well, and they do not come back.
#[test]
fn whatever_a_device_shows_every_member_can_get_rid_of_it() {
    const SPARE: u8 = 9;
    let _serial = serial();
    let history = with(pair(), |head| join(head, OWNER, FRIEND, true));
    let history = with(history, |head| join(head, OWNER, LOST, true));
    let history = with(history, |head| join(head, LOST, SPARE, true));
    let is_free = |device: &mut Device| !device.trusts(LOST) && !device.trusts(SPARE);
    // Removals before several ways on, those for which there was no room at first, and those of a key which the own
    // version of the list has lost, or in which this device is no member any more.
    let (mut before_a_split, mut without_room, mut out_of_the_own) = (0, 0, 0);
    for case in 1..=10 {
        let mut random = Random::new(case);
        let mut devices = [OWNER, PEER, FRIEND].map(|seed| Device::new(seed, &history));
        let mut free = [false; 3];
        for step in 0..12u8 {
            let at = random.below(3);
            match random.below(4) {
                0 | 1 => {
                    let known: Vec<_> = devices[at].store().history().unwrap();
                    let known: Vec<Revision> = known.into_iter().cloned().collect();
                    let parents = &known[..known.len() - random.below(2)];
                    let parent = parents.last().unwrap();
                    let is_listed = |seed| {
                        let mut members = parent.body().members.iter();
                        members.any(|member| member.key == key(seed))
                    };
                    let signers: Vec<u8> = [LOST, SPARE]
                        .into_iter()
                        .filter(|s| is_listed(*s))
                        .collect();
                    if signers.is_empty() {
                        continue;
                    }
                    let shown: Vec<Revision> = (0..1 + random.below(9) as u8)
                        .map(|new| {
                            let by = signers[random.below(signers.len())];
                            match [OWNER, PEER, FRIEND][random.below(3)] {
                                target if new == 0 && is_listed(target) => {
                                    remove(parent, by, target)
                                }
                                _ => join(parent, by, 20 + new + 4 * (step % 4), true),
                            }
                        })
                        .collect();
                    let told = [parents, &shown[..]].concat();
                    for device in &mut devices {
                        if random.below(3) > 0 {
                            // It takes them, or has no room for so many.
                            let taken = device.store().append(&told);
                            assert!(matches!(taken, Ok(()) | Err(StoreError::TooManyBranches)));
                        }
                    }
                }
                2 => {
                    let other = &mut devices[(at + 1) % 3];
                    let own = other.seed;
                    let store = other.store();
                    let offer = change::JoinOffer::new(store, key(own), change::NO_RIGHTS);
                    if offer.is_ok_and(|offer| !offer.is_full()) {
                        let head = store.history().unwrap().last().map(|last| (*last).clone());
                        let new = join(&head.unwrap(), own, 60 + step, false);
                        store.append(&[new]).unwrap();
                    }
                }
                _ => {
                    let [a, b] = devices.get_disjoint_mut([at, (at + 1) % 3]).unwrap();
                    if a.trusts(b.seed) && b.trusts(a.seed) {
                        // Whether they agree depends on what each of them had followed before.
                        let _ = run_with(Contents::WithRemovals, a, b);
                    }
                }
            }
            for (device, free) in devices.iter_mut().zip(&mut free) {
                assert!(!*free || is_free(device), "case {case}: it is back");
                *free = is_free(device);
            }
        }

        // Each of them in turn, as if nobody else did it. One which was removed itself cannot.
        for at in 0..3 {
            let own = devices[at].seed;
            if !devices[at].trusts(own) {
                continue;
            }
            for repeated in [false, true] {
                for target in [LOST, SPARE] {
                    let store = devices[at].store();
                    before_a_split += usize::from(!store.undecided_by().unwrap().is_empty());
                    let place = store.tip_to_remove(&key(own), &key(target));
                    out_of_the_own += usize::from(place != store.own_tip(&key(own)));
                    let Ok(bodies) = change::removal(store, key(own), key(target)) else {
                        // It is not in the list any more, or was put out by a change which that does not show.
                        continue;
                    };
                    let signed = bodies
                        .into_iter()
                        .map(|body| change::sign_alone(body, &device(own)));
                    let signed: Vec<_> = signed.map(|removal| removal.unwrap()).collect();
                    // The second time there is room. Both keys are out then, so this device goes on, and one place
                    // is kept for the change which it follows.
                    let taken = store.append(&signed);
                    let is_kept = taken.is_ok();
                    match taken {
                        Err(StoreError::TooManyBranches) if !repeated => without_room += 1,
                        taken => taken.unwrap(),
                    }
                    assert!(
                        !devices[at].trusts(target),
                        "case {case}: {own} trusts {target}"
                    );
                    // The other key lets in one more on top of that, which takes out that key or this device there.
                    let (last, by) = (signed.last().unwrap(), LOST + SPARE - target);
                    let is_listed = last.body().members.iter().any(|m| m.key == key(by));
                    if is_kept && is_listed {
                        let helper = 90 + random.below(2) as u8;
                        let joined = join(last, by, helper, true);
                        let gone = remove(&joined, helper, [by, own][random.below(2)]);
                        // Without room for it, everything is as before.
                        let taken = devices[at].store().append(&[joined, gone]);
                        assert!(matches!(taken, Ok(()) | Err(StoreError::TooManyBranches)));
                    }
                }
            }
            assert!(is_free(&mut devices[at]), "case {case}");
            for other in (0..3).filter(|other| *other != at) {
                let [a, b] = devices.get_disjoint_mut([at, other]).unwrap();
                if a.trusts(b.seed) && b.trusts(a.seed) {
                    let (at_a, _) = run_with(Contents::WithRemovals, a, b);
                    assert!(
                        at_a.is_err() || is_free(b),
                        "case {case}: {} trusts it",
                        b.seed
                    );
                }
            }
            for (device, free) in devices.iter_mut().zip(&mut free) {
                assert!(!*free || is_free(device), "case {case}: it is back");
                *free = is_free(device);
            }
        }
    }
    // Both have to happen for this to say anything.
    assert!(
        before_a_split > 3 && without_room > 0 && out_of_the_own > 1,
        "{before_a_split} {without_room} {out_of_the_own}"
    );
}

/// Two keys of one owner have each shown a change with one more device. Where the second one is removed decides
/// whether the list goes on. The devices of that owner are out in any case, and those new ones never get in.
#[test]
fn the_second_key_has_to_be_removed_on_the_same_device() {
    const SPARE: u8 = 9;
    let _serial = serial();
    let history = with(pair(), |head| join(head, OWNER, LOST, true));
    let history = with(history, |head| join(head, LOST, SPARE, true));
    let history = with(history, |head| join(head, OWNER, FRIEND, true));
    let base = history.last().unwrap();
    let ways = [(LOST, 20), (SPARE, 21)].map(|(by, new)| join(base, by, new, false));
    let nobody_new = |devices: &mut [Device; 3]| {
        for device in devices {
            assert!(!device.trusts(20) && !device.trusts(21));
        }
    };
    let all_meet = |devices: &mut [Device; 3]| {
        for (one, other) in [(0, 1), (1, 2), (0, 2)] {
            let [a, b] = devices.get_disjoint_mut([one, other]).unwrap();
            assert!(meet_all(a, b));
        }
        nobody_new(devices);
        let [a, b, c] = devices;
        assert!(a.stored_head() == b.stored_head() && b.stored_head() == c.stored_head());
        a.head()
    };
    // Whether the same device removes both, and whether the others hear of the first removal before the second one.
    for (same, heard) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut devices = [OWNER, PEER, FRIEND].map(|seed| Device::new(seed, &history));
        for device in &mut devices {
            device.store().append(&ways).unwrap();
        }
        assert_eq!(all_meet(&mut devices), id(base));
        assert!(!removes(&mut devices[0], LOST));
        nobody_new(&mut devices);
        if heard {
            assert_eq!(all_meet(&mut devices), id(base));
        }
        let second = usize::from(!same);
        assert_eq!(removes(&mut devices[second], SPARE), same);
        nobody_new(&mut devices);
        let head = all_meet(&mut devices);
        assert_eq!(head != id(base), same, "{same} {heard}");
        for device in &mut devices {
            assert!(!device.trusts(LOST) && !device.trusts(SPARE));
            assert!(
                [OWNER, PEER, FRIEND]
                    .iter()
                    .all(|seed| device.trusts(*seed))
            );
        }
        // The other versions are still known, so nobody can be added, in any of these cases. The way out is a new
        // group, as docs/PAIRING.md says.
        for (seed, device) in [OWNER, PEER, FRIEND].into_iter().zip(&mut devices) {
            let rights = history[1].body().members[0].rights;
            let offer = change::JoinOffer::new(device.store(), key(seed), rights);
            assert_eq!(offer.err(), Some(change::ChangeError::Conflict));
        }
    }
}

/// Another key of the same owner joins on the own change of the remover, and takes the target or the remover out
/// there. The target is still a member of the common list, so it has to be removed all the same.
#[test]
fn a_device_which_is_out_of_the_own_list_only_can_be_removed() {
    const SPARE: u8 = 9;
    const HELPER: u8 = 12;
    let _serial = serial();
    let history = with(pair(), |head| join(head, OWNER, LOST, true));
    let history = with(history, |head| join(head, LOST, SPARE, true));
    let history = with(history, |head| join(head, OWNER, FRIEND, true));
    let history = with(history, |head| join(head, OWNER, 5, false));
    let base = history.last().unwrap();
    for signers in [[LOST, LOST], [LOST, SPARE]] {
        for victims in [&[LOST][..], &[OWNER], &[LOST, SPARE], &[OWNER, LOST]] {
            let case = format!("{signers:?} {victims:?}");
            let ways = [(signers[0], 20), (signers[1], 21)];
            let mut hostile = Device::new(LOST, &history);
            let ways = ways.map(|(by, new)| join(base, by, new, false));
            hostile.store().append(&ways).unwrap();
            let mut devices = [OWNER, PEER, FRIEND].map(|seed| Device::new(seed, &history));
            assert!(meet_all(&mut devices[0], &mut hostile));
            // Any removal will do, before the hostile device is suspected.
            assert!(!removes(&mut devices[0], 5));
            assert!(meet_all(&mut devices[0], &mut hostile));
            let own = devices[0].store().own_tip(&key(OWNER)).unwrap();
            let known = hostile.store().revisions().unwrap();
            let own = known.iter().find(|r| id(r) == own).unwrap();
            let mut more = vec![join(own, LOST, HELPER, true)];
            for victim in victims {
                more.push(remove(more.last().unwrap(), HELPER, *victim));
            }
            hostile.store().append(&more).unwrap();
            assert!(meet_all(&mut devices[0], &mut hostile));
            let tip = devices[0].store().own_tip(&key(OWNER)).unwrap();
            assert_eq!(tip, id(more.last().unwrap()), "{case}");
            assert!(devices[0].trusts(LOST) && devices[0].trusts(SPARE));

            for target in [LOST, SPARE] {
                removes(&mut devices[0], target);
                assert!(!devices[0].trusts(target), "{case}");
            }
            for (one, other) in [(0, 1), (1, 2), (0, 2)] {
                let [a, b] = devices.get_disjoint_mut([one, other]).unwrap();
                assert!(meet_all(a, b), "{case}");
            }
            let head = devices[0].stored_head();
            assert_ne!(head, id(base), "{case}");
            for device in &mut devices {
                assert_eq!(device.stored_head(), head, "{case}");
                let trusted = device.store().trusted_members().unwrap();
                assert_eq!(trusted, [OWNER, PEER, FRIEND].map(key).into(), "{case}");
            }
        }
    }
}

/// A device has left after the first removal, so both this one and the hostile one can take it off the list. The
/// removal of the hostile one goes back to where all of them are, and takes that device off there.
#[test]
fn a_removal_which_goes_back_takes_off_who_has_left_by_then() {
    const HELPER: u8 = 12;
    const LEAVER: u8 = 5;
    let _serial = serial();
    let history = with(pair(), |head| join(head, OWNER, LOST, true));
    let history = with(history, |head| join(head, OWNER, FRIEND, true));
    let history = with(history, |head| join(head, OWNER, LEAVER, false));
    let history = with(history, |head| join(head, OWNER, 6, false));
    let base = history.last().unwrap();
    let ways = [20, 21].map(|new| join(base, LOST, new, false));
    for victims in [&[LOST][..], &[OWNER], &[LEAVER, LOST], &[LEAVER, OWNER]] {
        let mut devices = [OWNER, PEER, FRIEND].map(|seed| Device::new(seed, &history));
        let store = devices[0].store();
        store.append(&ways).unwrap();
        assert!(!removes(&mut devices[0], 6));
        let store = devices[0].store();
        let place = store.own_tip(&key(OWNER)).unwrap();
        let notice = leaves(LEAVER, &history[4], base);
        store.depart(std::slice::from_ref(&notice)).unwrap();
        let own = store.revisions().unwrap().iter();
        let own = own.into_iter().find(|r| id(r) == place).unwrap();
        let mut more = vec![join(own, LOST, HELPER, true)];
        for victim in victims {
            more.push(remove(more.last().unwrap(), HELPER, *victim));
        }
        store.append(&more).unwrap();
        assert_eq!(store.own_tip(&key(OWNER)), Ok(id(more.last().unwrap())));

        let bodies = change::removal(store, key(OWNER), key(LOST)).unwrap();
        let [first, last] = &bodies[..] else {
            panic!("{victims:?}: {} changes", bodies.len());
        };
        assert_eq!(
            (&first.parents[..], &first.leave_notices[..]),
            (&[place][..], &[notice][..])
        );
        assert!(last.leave_notices.is_empty());
        let members: Vec<_> = last.members.iter().map(|member| member.key).collect();
        let mut stay = [OWNER, PEER, FRIEND].map(key);
        stay.sort();
        assert_eq!(members, stay);
        let sign = |body| change::sign_alone(body, &device(OWNER)).unwrap();
        let signed: Vec<_> = bodies.into_iter().map(sign).collect();
        store.append(&signed).unwrap();
        for (one, other) in [(0, 1), (1, 2), (0, 2)] {
            let [a, b] = devices.get_disjoint_mut([one, other]).unwrap();
            assert!(meet_all(a, b), "{victims:?}");
        }
        for device in &mut devices {
            assert_eq!(device.stored_head(), id(&signed[1]), "{victims:?}");
            let trusted = device.store().trusted_members().unwrap();
            assert_eq!(trusted, stay.into());
        }
    }
}

/// Only what takes the target or this device out is left behind. A change by an honest member is built on, or the
/// two would never agree again.
#[test]
fn a_second_removal_follows_what_an_honest_member_has_added_to_the_first_one() {
    const SPARE: u8 = 9;
    let _serial = serial();
    let history = with(pair(), |head| join(head, OWNER, LOST, true));
    let history = with(history, |head| join(head, LOST, SPARE, true));
    let history = with(history, |head| join(head, OWNER, FRIEND, true));
    let base = history.last().unwrap();
    let ways = [(LOST, 20), (SPARE, 21)].map(|(by, new)| join(base, by, new, false));
    let [mut owner, mut friend] = [OWNER, FRIEND].map(|seed| Device::new(seed, &history));
    owner.store().append(&ways).unwrap();
    assert!(!removes(&mut owner, LOST));
    // The friend hears of the removal only, and adds a device.
    let own = owner.store().own_tip(&key(OWNER)).unwrap();
    let known = owner.store().revisions().unwrap();
    let removal = known.iter().find(|r| id(r) == own).unwrap().clone();
    let added = join(&removal, FRIEND, 30, false);
    friend.learns(&[&removal, &added]);
    // They stand at different heads until the second key is out.
    let _ = run_with(Contents::WithRemovals, &mut owner, &mut friend);
    assert_eq!(owner.store().own_tip(&key(OWNER)), Ok(id(&added)));
    assert!(removes(&mut owner, SPARE));
    assert!(meet_all(&mut owner, &mut friend));
    assert_eq!(owner.stored_head(), friend.stored_head());
    for device in [&mut owner, &mut friend] {
        let trusted = device.store().trusted_members().unwrap();
        assert_eq!(trusted, [OWNER, PEER, FRIEND, 30].map(key).into());
    }
}
