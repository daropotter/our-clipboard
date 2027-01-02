//! Removals from other branches, which two devices at the same head can lack.
use super::*;
use crate::membership::{
    chain::Rejection,
    change,
    room::{Rule, tests::without_rules},
    store::tests::{
        device, leaves,
        removals::Random,
        rooms::{Drawn, detour, is_refused_without},
    },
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
fn a_member_which_knows_many_versions_takes_the_removals_and_passes_them_on() {
    let _serial = serial();
    let fork = fork();
    let [mut a, mut b] = [OWNER, PEER].map(|seed| Device::new(seed, &fork.history));
    a.learns(&[&fork.ours, &fork.removal]);
    let others: Vec<_> = (10..74)
        .map(|new| join(&fork.history[0], OWNER, new, false))
        .collect();
    b.store().append(&others).unwrap();
    let kept = b.store().revisions().unwrap().len();
    assert!(meet_all(&mut a, &mut b));
    assert_eq!(b.stored_head(), id(&fork.ours));
    assert_eq!(b.store().revisions().unwrap().len(), kept + 2);
    assert!(!b.trusts(LOST));
    assert_eq!(b.store().beside().unwrap(), [&fork.removal]);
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
            in_force_message(&[]),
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
    let many = vec![fork.removal.clone(); MAX_BESIDE_HISTORIES * MAX_CHAIN_REVISIONS + 1];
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
        in_force_message(&[]),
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

/// Whatever the member which is behind still lacks, and whatever else it knows. Then the signer
/// is out when the removal arrives, but not before.
#[test]
fn a_member_applies_a_removal_which_arrives_with_that_of_its_signer() {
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
                    let branches = if full { 64 } else { 0 };
                    let others: Vec<_> = (10..10 + branches)
                        .map(|new| join(&fork.history[0], OWNER, new, false))
                        .collect();
                    b.store().append(&others).unwrap();
                    assert!(meet_all(&mut a, &mut b), "{known} {full}");
                    assert_eq!(b.stored_head(), id(end));
                    assert!(!b.trusts(LOST) && !b.trusts(FRIEND), "{known} {full}");
                    let kept = b.store().revisions().unwrap().len();
                    let whole = a.store().revisions().unwrap().len();
                    assert_eq!(kept, whole + usize::from(branches));
                }
            }
        }
    }
}

/// **A known limit, not a wish: a later change is meant to break this test.** `docs/PAIRING.md` describes it under "A
/// removal which does not count yet".
///
/// The owner knows two ways on, so it stays before them. It hears that the peer has removed a device which only a later list
/// names. That is stored, but it does not count yet. The device has removed the peer in turn, where nobody had heard of
/// its own removal. The owner meets that member next, and its history counts first. Then the signer is out.
#[test]
fn a_removal_which_does_not_count_yet_can_lose_its_effect() {
    const HOSTILE: u8 = 6;
    let _serial = serial();
    let mut history = pair();
    for new in [LOST, FRIEND, 5] {
        history = with(history, |head| join(head, OWNER, new, true));
    }
    let base = history.last().unwrap();
    // Two members have removed the same device, and that one has shown both changes to the owner.
    let ways = [PEER, LOST].map(|by| remove(base, by, 5));
    let paired = join(&ways[0], PEER, HOSTILE, true);
    let removal = remove(&paired, PEER, HOSTILE);
    let in_turn = remove(&paired, HOSTILE, PEER);
    // That settles which way the owner goes.
    let settled = remove(&in_turn, FRIEND, LOST);
    for is_removed_in_turn in [false, true] {
        let [mut owner, mut peer, mut friend] =
            [OWNER, PEER, FRIEND].map(|seed| Device::new(seed, &history));
        owner.store().append(&ways).unwrap();
        peer.learns(&[&ways[0], &paired, &removal]);
        assert_eq!(owner.head(), id(base));
        let _ = run_with(Contents::WithRemovals, &mut owner, &mut peer);
        let has_removal = |device: &mut Device| {
            let stored = device.store().revisions().unwrap();
            stored.iter().any(|change| id(change) == id(&removal))
        };
        assert!(has_removal(&mut owner) && owner.trusts(PEER) && !owner.trusts(HOSTILE));

        friend.learns(&[&ways[0], &paired]);
        if is_removed_in_turn {
            friend.learns(&[&in_turn, &settled]);
        } else {
            friend.learns(&[&remove(&paired, FRIEND, LOST)]);
        }
        let _ = run_with(Contents::WithRemovals, &mut owner, &mut friend);
        assert!(has_removal(&mut owner));
        // It should be out in both cases.
        assert_eq!(owner.trusts(HOSTILE), is_removed_in_turn);
        assert_eq!(owner.trusts(PEER), !is_removed_in_turn);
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

/// Removes a device as `group remove` does. Whether this device follows its change then.
fn removes(by: &mut Device, target: u8) -> bool {
    let identity = device(by.seed);
    let store = by.store();
    let removal = change::removal(store, &identity, key(target)).unwrap();
    store.append(&removal.revisions).unwrap();
    store.head().unwrap() == id(removal.revisions.last().unwrap())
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

/// What came of one `group remove`.
#[derive(Debug, PartialEq)]
enum Taken {
    Out { further_back: bool },
    OutAlready,
}
/// Whatever stands on the own version of the list: the target is out after it, and this device and everybody else is
/// still in. Whoever comes in is named.
fn take_out(at: &mut Device, target: u8, case: &str) -> Taken {
    let own = at.seed;
    let store = at.store();
    let before = store.trusted_members().unwrap();
    let removal = match change::removal(store, &device(own), key(target)) {
        Ok(removal) => removal,
        Err(error) => {
            // It is not in the list any more, or was put out by a change which that does not show.
            let is_out = !before.contains(&key(target));
            assert!(is_out, "{case}: {own} removes {target}: {error:?}");
            return Taken::OutAlready;
        }
    };
    let further_back = Ok(removal.parent) != store.own_tip(&key(own));
    store.append(&removal.revisions).unwrap();
    let last = removal.revisions.last().unwrap();
    assert!(store.revisions().unwrap().contains(last), "{case}");
    let mut expected = before;
    expected.remove(&key(target));
    let after = store.trusted_members().unwrap();
    assert!(expected.is_subset(&after), "{case}: {own} removes {target}");
    expected.extend(removal.new);
    assert!(after.is_subset(&expected), "{case}: {own} removes {target}");
    Taken::Out { further_back }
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
    let mut before_a_split = 0;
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
                            device.store().append(&told).unwrap();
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
            for target in [LOST, SPARE] {
                let undecided = devices[at].store().undecided_by().unwrap();
                before_a_split += usize::from(!undecided.is_empty());
                take_out(&mut devices[at], target, &format!("case {case}"));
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
    // It has to happen for this to say anything.
    assert!(before_a_split > 3, "{before_a_split}");
}

/// The same device works on the own version of the list, which only the remover has: its keys let in new ones, and
/// those take out and let in anybody. The remover goes on removing. It is rid of all of them in the end, and has
/// lost nobody else, and the others agree with it.
#[test]
fn whatever_is_prepared_on_the_own_version_no_removal_loses_anybody() {
    const SPARE: u8 = 9;
    let _serial = serial();
    let history = with(pair(), |head| join(head, OWNER, FRIEND, true));
    let history = with(history, |head| join(head, OWNER, 5, false));
    let history = with(history, |head| join(head, OWNER, 6, false));
    let history = with(history, |head| join(head, OWNER, LOST, true));
    let history = with(history, |head| join(head, LOST, SPARE, true));
    let honest = [OWNER, PEER, FRIEND];
    let is_listed = |on: &Revision, seed| on.body().members.iter().any(|m| m.key == key(seed));
    let mut further_back = 0;
    for case in 120..=131 {
        let mut random = Random::new(case);
        let [mut owner, mut peer, mut friend] = honest.map(|seed| Device::new(seed, &history));
        // Often all by one key, and often as many as there is room for.
        let signers = [LOST, [LOST, SPARE][random.below(2)]];
        let ways: Vec<_> = (20..20 + [2, 3, 6][random.below(3)])
            .map(|new| join(history.last().unwrap(), signers[random.below(2)], new, true))
            .collect();
        owner.store().append(&ways).unwrap();
        let mut targets = vec![5, 6, LOST, SPARE];
        let mut turns = 0;
        while let Some(target) = targets.first().copied() {
            turns += 1;
            assert!(turns < 60, "case {case}: {targets:?} are left");
            let taken = take_out(&mut owner, target, &format!("case {case}, turn {turns}"));
            further_back += usize::from(taken == Taken::Out { further_back: true });
            // Whoever has come in with an own change goes out as well, and whoever is only listed.
            let last = latest_own(&mut owner);
            let hostile = [LOST, SPARE].into_iter().chain(20..30).chain(90..93);
            targets.retain(|other| *other != target && [5, 6].contains(other));
            targets.extend(hostile.filter(|seed| owner.trusts(*seed)));
            targets.sort_by_key(|seed| (![5, 6].contains(seed), random.below(100)));

            let keys: Vec<u8> = [LOST, SPARE, 90, 91, 92]
                .into_iter()
                .filter(|seed| is_listed(&last, *seed))
                .collect();
            // It builds on that version only as long as it has a key there.
            if turns > 8 || keys.is_empty() || owner.head() == id(&last) {
                continue;
            }
            let mut last = last;
            for _ in 0..random.below(5) {
                let keys = [LOST, SPARE, 90, 91, 92];
                let mut keys: Vec<u8> = keys.into_iter().filter(|k| is_listed(&last, *k)).collect();
                if keys.is_empty() {
                    break;
                }
                let by = keys.swap_remove(random.below(keys.len()));
                let who = [LOST, SPARE, 90, 91, 92, OWNER, PEER, FRIEND][random.below(8)];
                // One which the common list has as well could take out anybody at once. That is no trap.
                if is_listed(&last, who) && owner.trusts(who) && owner.trusts(by) {
                    continue;
                }
                let next = match is_listed(&last, who) {
                    true if who != by => remove(&last, by, who),
                    // It has no key of an honest device, so it cannot let one in.
                    false if !honest.contains(&who) => join(&last, by, who, true),
                    _ => continue,
                };
                if owner.store().append(std::slice::from_ref(&next)).is_err() {
                    break;
                }
                last = next;
            }
        }
        for seed in honest {
            assert!(owner.trusts(seed), "case {case}: {seed} is lost");
        }
        assert_eq!(
            owner.store().trusted_members().unwrap().len(),
            3,
            "case {case}"
        );
        assert!(meet_all(&mut owner, &mut peer), "case {case}");
        assert!(meet_all(&mut peer, &mut friend), "case {case}");
        assert_eq!(friend.stored_head(), owner.stored_head(), "case {case}");
    }
    assert!(further_back > 0);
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

        let signed = change::removal(store, &device(OWNER), key(LOST)).unwrap();
        let signed = signed.revisions;
        let [first, last] = [0, 1].map(|index| signed[index].body());
        assert_eq!(signed.len(), 2, "{victims:?}");
        assert_eq!(
            (&first.parents[..], &first.leave_notices[..]),
            (&[place][..], &[notice][..])
        );
        assert!(last.leave_notices.is_empty());
        let members: Vec<_> = last.members.iter().map(|member| member.key).collect();
        let mut stay = [OWNER, PEER, FRIEND].map(key);
        stay.sort();
        assert_eq!(members, stay);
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

/// Whom it trusts, by number.
fn trusted_by(device: &mut Device) -> Vec<u8> {
    let trusted = device.store().trusted_members().unwrap();
    let seeds = (1..=60).filter(|seed| trusted.contains(&key(*seed)));
    seeds.collect()
}
/// The latest own version of the list on this device.
fn latest_own(device: &mut Device) -> Revision {
    let own = key(device.seed);
    let tip = device.store().own_tip(&own).unwrap();
    let known = device.store().revisions().unwrap();
    known.iter().find(|r| id(r) == tip).unwrap().clone()
}

/// The new key was let in on top of the first own change, and the own second change builds on that. What the new
/// key signs after that has no effect until the removal of the first key takes this device there: then it would
/// put out this device, or another honest one.
#[test]
fn a_removal_does_not_bring_what_a_new_key_has_prepared() {
    const HELPER: u8 = 12;
    const BACK: u8 = 0;
    let _serial = serial();
    let history = with(pair(), |head| join(head, OWNER, LOST, true));
    let history = with(history, |head| join(head, OWNER, FRIEND, true));
    let history = with(history, |head| join(head, OWNER, 5, false));
    let history = with(history, |head| join(head, OWNER, 6, false));
    let base = history.last().unwrap();
    let honest = [OWNER, PEER, FRIEND];
    // Whom the new key takes out. The own second change is never good enough to go on from.
    for victims in [
        &[][..],
        &[LOST],
        &[OWNER],
        &[PEER],
        &[LOST, OWNER],
        &[PEER, LOST],
        &[LOST, PEER],
        &[LOST, OWNER, BACK],
    ] {
        for followed in [false, true] {
            let case = format!("{victims:?} {followed}");
            let mut hostile = Device::new(LOST, &history);
            let ways = [20, 21].map(|new| join(base, LOST, new, false));
            hostile.store().append(&ways).unwrap();
            let mut devices = honest.map(|seed| Device::new(seed, &history));
            assert!(meet_all(&mut devices[0], &mut hostile));
            assert!(!removes(&mut devices[0], 5));
            let first = latest_own(&mut devices[0]);
            let joined = join(&first, LOST, HELPER, true);
            hostile
                .store()
                .append(&[first.clone(), joined.clone()])
                .unwrap();
            assert!(meet_all(&mut devices[0], &mut hostile));
            assert!(!removes(&mut devices[0], 6));
            let second = latest_own(&mut devices[0]);
            assert_eq!(second.body().parents, [id(&joined)]);
            if followed {
                devices[2]
                    .store()
                    .append(&[first, joined, second.clone()])
                    .unwrap();
            }
            let mut more = vec![second];
            for victim in victims {
                let last = more.last().unwrap();
                more.push(match *victim {
                    BACK => join(last, HELPER, LOST, true),
                    victim => remove(last, HELPER, victim),
                });
            }
            hostile.store().append(&more).unwrap();
            assert!(meet_all(&mut devices[0], &mut hostile));
            assert_eq!(id(&latest_own(&mut devices[0])), id(more.last().unwrap()));
            assert_eq!(trusted_by(&mut devices[0]), [OWNER, PEER, LOST, FRIEND]);

            assert!(removes(&mut devices[0], LOST), "{case}");
            assert_eq!(trusted_by(&mut devices[0]), honest, "{case}");
            let [owner, peer, friend] = &mut devices;
            assert!(meet_all(owner, peer), "{case}");
            assert_eq!(trusted_by(peer), honest, "{case}");
            // Whoever had followed the second own change stays there, since the removal has to go back further.
            let met = run_with(Contents::WithRemovals, owner, friend);
            let conflict = Some(ExchangeError::Conflict);
            let expected_error = conflict.filter(|_| followed);
            assert_eq!(
                (met.0.err(), met.1.err()),
                (expected_error, expected_error),
                "{case}"
            );
            assert_eq!(
                owner.stored_head() == friend.stored_head(),
                !followed,
                "{case}"
            );
            assert_eq!(trusted_by(owner), honest, "{case}");
            assert!(friend.trusts(OWNER) && !friend.trusts(LOST), "{case}");
        }
    }
}

/// An honest member has taken a device out already, on top of the first own change. It is out here, although the
/// common list still names it. A second removal beside that one would split the two for good.
#[test]
fn a_device_which_a_friend_has_removed_is_not_removed_again() {
    const SPARE: u8 = 9;
    let _serial = serial();
    let history = with(pair(), |head| join(head, OWNER, LOST, true));
    let history = with(history, |head| join(head, LOST, SPARE, true));
    let history = with(history, |head| join(head, OWNER, FRIEND, true));
    let history = with(history, |head| join(head, OWNER, 5, true));
    let base = history.last().unwrap();
    let ways = [(LOST, 20), (SPARE, 21)].map(|(by, new)| join(base, by, new, false));
    let [mut owner, mut friend] = [OWNER, FRIEND].map(|seed| Device::new(seed, &history));
    owner.store().append(&ways).unwrap();
    assert!(!removes(&mut owner, LOST));
    let first = latest_own(&mut owner);
    let second = remove(&first, FRIEND, 5);
    friend.learns(&[&first, &second]);
    let _ = run_with(Contents::WithRemovals, &mut owner, &mut friend);
    assert_eq!(id(&latest_own(&mut owner)), id(&second));
    assert!(!owner.trusts(5));
    let again = change::removal(owner.store(), &device(OWNER), key(5));
    let refused = change::ChangeError::Refused(Rejection::WrongMemberChange);
    assert_eq!(again.err(), Some(refused));
    assert!(removes(&mut owner, SPARE));
    assert!(meet_all(&mut owner, &mut friend));
    assert_eq!(owner.stored_head(), friend.stored_head());
    assert_eq!(trusted_by(&mut owner), [OWNER, PEER, FRIEND]);
}

/// Both keys of one owner have left, and a new one has taken this device out of the own version of the list. What
/// they had signed before still counts, so they have to be taken off the list here, as `group show` says. If the
/// notice of one names a change which nobody here knows, that key could otherwise go on to put others out.
#[test]
fn a_device_which_has_left_can_be_taken_off_in_any_version() {
    const SPARE: u8 = 9;
    const HELPER: u8 = 12;
    let _serial = serial();
    let history = with(pair(), |head| join(head, OWNER, LOST, true));
    let history = with(history, |head| join(head, LOST, SPARE, true));
    let history = with(history, |head| join(head, OWNER, FRIEND, true));
    let history = with(history, |head| join(head, OWNER, 5, false));
    let base = history.last().unwrap();
    let honest = [OWNER, PEER, FRIEND];
    for victim in [OWNER, LOST, SPARE] {
        for is_known in [true, false] {
            for target in [LOST, SPARE] {
                let case = format!("{victim} {is_known} {target}");
                let mut devices = honest.map(|seed| Device::new(seed, &history));
                let ways = [(LOST, 20), (SPARE, 21)].map(|(by, new)| join(base, by, new, false));
                devices[0].store().append(&ways).unwrap();
                assert!(!removes(&mut devices[0], 5));
                let own = latest_own(&mut devices[0]);
                let joined = join(&own, LOST, HELPER, true);
                let gone = remove(&joined, HELPER, victim);
                let [owner, peer, friend] = &mut devices;
                owner
                    .store()
                    .append(&[joined.clone(), gone.clone()])
                    .unwrap();
                let unknown = join(&ways[1], SPARE, 22, false);
                let last = if is_known { &ways[1] } else { &unknown };
                let notices = [
                    leaves(LOST, &history[2], &joined),
                    leaves(SPARE, &history[3], last),
                ];
                owner.store().depart(&notices).unwrap();
                assert_eq!(id(&latest_own(owner)), id(&gone));
                assert_eq!(trusted_by(owner), honest);
                assert!(!owner.store().undecided_by().unwrap().is_empty());

                let mut taken_off = 0;
                for target in [target, LOST + SPARE - target] {
                    // One of them can have been taken off together with the other one.
                    if let Ok(removal) = change::removal(owner.store(), &device(OWNER), key(target))
                    {
                        owner.store().append(&removal.revisions).unwrap();
                        taken_off += 1;
                    }
                    // The new key can be a member of that version, as the question says.
                    let trusted = trusted_by(owner);
                    assert!(trusted.starts_with(&honest), "{case}");
                    assert!([&[][..], &[HELPER]].contains(&&trusted[3..]), "{case}");
                    let listed = &latest_own(owner).body().members.clone();
                    assert!(
                        listed.iter().all(|member| member.key != key(target)),
                        "{case}"
                    );
                    // It is refused then, or changes nothing.
                    let stored = owner.store().entries().unwrap();
                    let again = change::removal(owner.store(), &device(OWNER), key(target));
                    if let Ok(again) = again {
                        owner.store().append(&again.revisions).unwrap();
                    }
                    assert_eq!(owner.store().entries().unwrap(), stored, "{case}");
                }
                assert!(taken_off > 0, "{case}");
                if owner.trusts(HELPER) {
                    removes(owner, HELPER);
                }
                for late in [PEER, OWNER] {
                    owner.store().append(&[remove(base, SPARE, late)]).unwrap();
                    assert_eq!(trusted_by(owner), honest, "{case}");
                }
                assert!(owner.store().undecided_by().unwrap().is_empty(), "{case}");
                assert_ne!(owner.stored_head(), id(base), "{case}");
                assert!(meet_all(owner, peer) && meet_all(peer, friend), "{case}");
                assert_eq!(friend.stored_head(), owner.stored_head(), "{case}");
            }
        }
    }
}

/// The hostile device has shown as many changes as it can. The removal of its other key is kept all the same, and the
/// list which it signs does not have the new key: a removal of an honest device by that one is waiting, and
/// would count as soon as this device goes on to that list.
#[test]
fn a_removal_beside_many_others_is_not_signed_with_a_new_key() {
    const HELPER: u8 = 9;
    let _serial = serial();
    let history = with(pair(), |head| join(head, OWNER, LOST, true));
    let history = with(history, |head| join(head, LOST, HELPER, true));
    let history = with(history, |head| join(head, OWNER, 5, false));
    let history = with(history, |head| join(head, OWNER, 6, false));
    let base = history.last().unwrap();
    let mut owner = Device::new(OWNER, &history);
    let ways: Vec<_> = (20..26).map(|new| join(base, LOST, new, true)).collect();
    owner.store().append(&ways).unwrap();
    removes(&mut owner, 5);
    let joined = join(&latest_own(&mut owner), HELPER, 12, true);
    owner.store().append(&[joined]).unwrap();
    removes(&mut owner, 6);
    let gone = remove(&latest_own(&mut owner), 12, PEER);
    owner.store().append(&[gone]).unwrap();

    let store = owner.store();
    let removal = change::removal(store, &device(OWNER), key(HELPER)).unwrap();
    let last = removal.revisions.last().unwrap().body();
    assert!(last.members.iter().all(|member| member.key != key(12)));
    assert_eq!(removal.trusted, [OWNER, PEER, LOST].map(key).into());
    store.append(&removal.revisions).unwrap();
    assert!((store.revisions().unwrap()).contains(removal.revisions.last().unwrap()));
    assert!(!owner.trusts(HELPER) && owner.trusts(PEER));
}

/// The second key is out already, but the own removal of it stands after a new key which the first one had let in, and
/// that key has taken out this device there. So the removal of the first one goes back further, where the second one
/// is still in the list. It does not come in again, because it is taken out there as well.
#[test]
fn a_removal_which_goes_back_takes_out_again_who_was_removed_later() {
    const SPARE: u8 = 9;
    const HELPER: u8 = 12;
    let _serial = serial();
    let history = with(pair(), |head| join(head, OWNER, LOST, true));
    let history = with(history, |head| join(head, LOST, SPARE, true));
    let history = with(history, |head| join(head, OWNER, FRIEND, true));
    let history = with(history, |head| join(head, OWNER, 5, false));
    let base = history.last().unwrap();
    for ways in [2, 6] {
        let [mut owner, mut friend] = [OWNER, FRIEND].map(|seed| Device::new(seed, &history));
        let shown: Vec<_> = (20..20 + ways)
            .map(|new| join(base, LOST, new, false))
            .collect();
        owner.store().append(&shown).unwrap();
        assert!(!removes(&mut owner, 5));
        let joined = join(&latest_own(&mut owner), LOST, HELPER, true);
        owner.store().append(&[joined]).unwrap();
        assert!(!removes(&mut owner, SPARE));
        let first = remove(&latest_own(&mut owner), HELPER, LOST);
        let second = remove(&first, HELPER, OWNER);
        owner.store().append(&[first, second]).unwrap();
        assert_eq!(trusted_by(&mut owner), [OWNER, PEER, LOST, FRIEND]);

        let removal = change::removal(owner.store(), &device(OWNER), key(LOST)).unwrap();
        owner.store().append(&removal.revisions).unwrap();
        let honest = [OWNER, PEER, FRIEND];
        assert_eq!(trusted_by(&mut owner), honest);
        assert_eq!(removal.revisions.len(), 2);
        assert!(meet_all(&mut owner, &mut friend));
        assert_eq!(owner.stored_head(), friend.stored_head());
        assert_eq!(trusted_by(&mut friend), honest);
    }
}

/// The usual way back: everybody follows the removal, and then any trusted member with the right pairs the device
/// again. That can also be one which the removed device had let in.
#[test]
fn any_trusted_member_can_pair_a_removed_device_again() {
    let _serial = serial();
    let history = with(pair(), |head| join(head, OWNER, LOST, true));
    let history = with(history, |head| join(head, LOST, FRIEND, true));
    let removal = remove(history.last().unwrap(), OWNER, LOST);
    for approver in [OWNER, PEER, FRIEND] {
        let mut devices = [OWNER, PEER, FRIEND].map(|seed| Device::new(seed, &history));
        let all_meet = |devices: &mut [Device; 3]| {
            for (one, other) in [(0, 1), (0, 2), (1, 2), (0, 1), (0, 2)] {
                let [a, b] = devices.get_disjoint_mut([one, other]).unwrap();
                assert!(meet_all(a, b));
            }
        };
        devices[0].learns(&[&removal]);
        all_meet(&mut devices);
        assert!(devices.iter_mut().all(|device| !device.trusts(LOST)));
        let back = join(&removal, approver, LOST, false);
        for device in &mut devices {
            if device.seed == approver {
                device.learns(&[&back]);
            }
        }
        all_meet(&mut devices);
        for device in &mut devices {
            assert_eq!(device.stored_head(), id(&back));
            assert!(
                [OWNER, PEER, FRIEND, LOST]
                    .iter()
                    .all(|seed| device.trusts(*seed))
            );
        }
        let mut lost = Device::new(
            LOST,
            &with(with(history.clone(), |_| removal.clone()), |_| back.clone()),
        );
        assert!(meet_all(&mut devices[0], &mut lost));
    }
}

/// The removal has counted beside the list first, and by now it is in the own history. Whoever was paired again after
/// that is a member like any other, and the next `group remove` takes out nobody else.
#[test]
fn a_removal_which_is_over_is_not_repeated() {
    let _serial = serial();
    let history = with(pair(), |head| join(head, OWNER, LOST, true));
    let history = with(history, |head| join(head, LOST, FRIEND, true));
    let history = with(history, |head| join(head, OWNER, 5, true));
    let history = with(history, |head| join(head, OWNER, 6, false));
    let base = history.last().unwrap();
    let mut owner = Device::new(OWNER, &history);
    let removal = remove(base, OWNER, LOST);
    let both = [join(base, 5, 30, false), removal.clone()];
    owner.store().append(&both).unwrap();
    assert!(!owner.trusts(LOST) && owner.head() == id(base));
    let without = remove(&removal, PEER, 5);
    let back = join(&without, FRIEND, LOST, false);
    owner.store().append(&[without, back.clone()]).unwrap();
    assert_eq!(owner.head(), id(&back));
    assert!(owner.trusts(LOST));
    let next = change::removal(owner.store(), &device(OWNER), key(6)).unwrap();
    assert_eq!(next.revisions.len(), 1);
    owner.store().append(&next.revisions).unwrap();
    assert!(!owner.trusts(6) && owner.trusts(LOST) && owner.trusts(FRIEND));
}

/// A message must not make a device forget a removal which it has accepted, by one on which that builds and for which there is no
/// room. After a restart it still shares nothing with the removed device.
#[test]
fn a_device_stays_out_when_a_removal_before_its_own_has_no_room() {
    let _serial = serial();
    let drawn = Drawn::new();
    let at = drawn.on.last().unwrap();
    for in_force in [
        vec![drawn.without_effect],
        vec![drawn.without_effect, drawn.of_thief],
    ] {
        let mut device = Device::new(Drawn::DEVICE, &drawn.history);
        for part in drawn.accepted.chunks(MAX_CHAIN_REVISIONS) {
            device.store().append_with(&[], part, &[]).unwrap();
        }
        let before = device.head();
        assert!(!device.trusts(LOST));
        let script = [
            hello(Drawn::HOSTILE, at).to_wire(),
            batch(&drawn.on),
            batch(&drawn.ways.concat()),
            in_force_message(&in_force),
            notices_message(&[]),
        ]
        .concat();
        let meet = |device: &Device| {
            let (own, all) = (introduction(Drawn::DEVICE), Contents::WithRemovals);
            let (peer, input) = (key(Drawn::HOSTILE), &mut &script[..]);
            let mut sent = Vec::new();
            let said = meet_with(device.shared(), &peer, own, all, input, &mut sent);
            (said, sent)
        };
        let (said, sent) = without_rules(&[Rule::BeforeAccepted], || meet(&device));
        assert_eq!(said, Err(ExchangeError::LetsBackIn));
        // The user has to act on the other device, so that one must not take it for a broken connection.
        assert!(sent.ends_with(&message(REFUSED)));
        assert_eq!(device.stored_head(), before);
        let _ = meet(&device);
        assert_ne!(device.stored_head(), before, "it has not taken the message");
        // The removed device stands where both ways begin.
        let history = [&drawn.history[..], &drawn.on].concat();
        let mut lost = Device::new(LOST, &history);
        let (here, there) = run_with(Contents::WithRemovals, &mut device, &mut lost);
        assert!(here.is_err() && there.is_err());
        assert!(!device.trusts(LOST));
    }
}

/// The lost device has made 110 changes before an honest member, who has left since, removed it. A new member has not heard
/// of that. It has followed one more change by the lost device, and then removed it as well. Each of the two removals builds on
/// such a change, so only both together say that none of them has an effect. The former members have more to say than there
/// is room for.
#[test]
fn a_device_stays_out_if_every_removal_of_it_builds_on_a_change_by_it() {
    let (former, spare, second, helper) = (PEER, 6, 7, 8);
    let _serial = serial();
    let mut base = pair();
    for new in [LOST, spare, second] {
        base = with(base, |at| join(at, OWNER, new, true));
    }
    let at = base.last().unwrap();
    let mut far = detour(at, LOST, 20, 110);
    far.push(remove(far.last().unwrap(), former, LOST));
    let mut full = detour(at, spare, 21, 919);
    full.push(remove(full.last().unwrap(), spare, second));
    let mut history = [&base[..], &detour(at, OWNER, 30, 2)].concat();
    let mut owner = Device::new(OWNER, &history);
    for beside in [&far, &full] {
        owner.store().append_with(&[], beside, &[]).unwrap();
    }
    for gone in [spare, former] {
        history = with(history, |at| remove(at, OWNER, gone));
    }
    history = with(history, |at| join(at, OWNER, FRIEND, true));
    owner.store().append(&history).unwrap();
    let head = owner.stored_head();
    assert_eq!(trusted_by(&mut owner), [OWNER, FRIEND]);

    let let_in = join(history.last().unwrap(), LOST, helper, true);
    let removal = remove(&let_in, FRIEND, LOST);
    let back = join(&removal, helper, LOST, true);
    let mut friend = Device::new(FRIEND, &history);
    friend.learns(&[&let_in, &removal]);
    let shown = [let_in.clone(), removal.clone()];
    is_refused_without(&[Rule::OneMore], owner.store(), |store| {
        store.append(&shown)
    });
    owner.store().append(&shown).unwrap();
    let whole = [&history[..], &[let_in, removal, back]].concat();
    let [mut new_key, mut lost] = [helper, LOST].map(|seed| Device::new(seed, &whole));
    for other in [&mut friend, &mut new_key, &mut lost] {
        let (here, _) = run_with(Contents::WithRemovals, &mut owner, other);
        assert!(here.is_err());
        assert_eq!(owner.stored_head(), head);
        assert_eq!(trusted_by(&mut owner), [OWNER, FRIEND]);
        let in_force = &owner.store().revoked().unwrap().removals;
        assert!(in_force.contains(&id(far.last().unwrap())));
    }
}
