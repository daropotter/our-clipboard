//! Removals from other branches, which two devices at the same head can lack.
use super::*;
use crate::membership::store::tests::rooms::Drawn;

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
    fn trusts(&mut self, seed: u8) -> bool {
        self.store().trusted_members().unwrap().contains(&key(seed))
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
        at(id(&fork.ours)),
        vec![0; 32],
    ]
    .concat();
    for after in [HELLO_BYTES, HELLO_BYTES + 2 * batch(&[]).len()] {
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
            device.store().append_with(&[], part).unwrap();
        }
        let before = device.head();
        assert!(!device.trusts(LOST));
        let script = [
            hello(Drawn::HOSTILE, at).to_wire(),
            batch(&drawn.on),
            batch(&drawn.ways.concat()),
            in_force_message(&in_force),
        ]
        .concat();
        let own = introduction(Drawn::DEVICE);
        let _ = meet_with(
            device.shared(),
            &key(Drawn::HOSTILE),
            own,
            Contents::WithRemovals,
            &mut &script[..],
            &mut Vec::new(),
        );
        assert_ne!(device.stored_head(), before, "it has not taken the message");
        // The removed device stands where both ways begin.
        let history = [&drawn.history[..], &drawn.on].concat();
        let mut lost = Device::new(LOST, &history);
        let (here, there) = run_with(Contents::WithRemovals, &mut device, &mut lost);
        assert!(here.is_err() && there.is_err());
        assert!(!device.trusts(LOST));
    }
}
