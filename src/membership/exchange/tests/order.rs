//! What a device shows counts for the other one in the order in which it counts for the first. So it can pass on
//! nothing which it has ruled out itself.
use super::*;
use crate::membership::{
    change,
    store::tests::{device, leaves},
};

const FRIEND: u8 = 4;
const PLAIN: u8 = 5;
/// Two keys of somebody who should not be there.
const THIEF: u8 = 10;
const HELPER: u8 = 12;

fn members() -> Vec<Revision> {
    let history = with(pair(), |head| join(head, OWNER, FRIEND, true));
    let history = with(history, |head| join(head, OWNER, PLAIN, false));
    let history = with(history, |head| join(head, OWNER, THIEF, true));
    with(history, |head| join(head, OWNER, HELPER, true))
}
/// As `group remove` does it.
fn takes_out(who: &mut Device, target: u8) {
    let seed = who.seed;
    let removal = change::removal(who.store(), &device(seed), key(target)).unwrap();
    who.store().append(&removal.revisions).unwrap();
    assert!(!who.trusts(target));
}
fn trusted(of: &mut Device) -> Vec<u8> {
    let trusted = of.store().trusted_members().unwrap();
    (1..100)
        .filter(|seed| trusted.contains(&key(*seed)))
        .collect()
}
fn agree(a: &mut Device, b: &mut Device) {
    let (at_a, at_b) = run_with(Contents::WithRemovals, a, b);
    assert_eq!(at_a.unwrap().head, at_b.unwrap().head);
    assert_eq!(a.stored_head(), b.stored_head());
}

/// The owner has removed the thief before it hears that the thief has removed it. That has no effect, but
/// a removal which has one builds on it. So the owner has to show both.
#[test]
fn a_member_does_not_bring_the_removal_of_itself_which_it_has_ruled_out() {
    let _serial = serial();
    let history = members();
    let base = history.last().unwrap();
    for (is_stopped, has_left) in [(true, false), (false, false), (true, true)] {
        let [mut owner, mut peer] = [OWNER, PEER].map(|seed| Device::new(seed, &history));
        if is_stopped {
            // Other changes of the list, so that it goes on nowhere.
            let ways = [70, 71].map(|new| join(base, HELPER, new, false));
            owner.store().append(&ways).unwrap();
            let own = join(base, FRIEND, 72, false);
            owner.store().append(&[own]).unwrap();
        }
        if has_left {
            let last = join(base, THIEF, 73, false);
            let notice = leaves(THIEF, &history[4], &last);
            owner.store().append(&[last]).unwrap();
            for device in [&mut owner, &mut peer] {
                let notice = std::slice::from_ref(&notice);
                device.store().depart(notice).unwrap();
            }
        }
        takes_out(&mut owner, THIEF);
        let ruled_out = remove(base, THIEF, OWNER);
        let builds_on_it = remove(&ruled_out, HELPER, PLAIN);
        let both = [ruled_out, builds_on_it];
        owner.store().append_with(&[], &both, &[]).unwrap();
        assert_eq!(trusted(&mut owner), [OWNER, PEER, FRIEND, HELPER]);
        takes_out(&mut owner, HELPER);
        agree(&mut owner, &mut peer);
        for device in [&mut owner, &mut peer] {
            let trusted = trusted(device);
            assert!(trusted.starts_with(&[OWNER, PEER, FRIEND]), "{trusted:?}");
            assert!(!trusted.contains(&THIEF) && !trusted.contains(&HELPER));
        }
    }
}

/// A notice says that some ways are none. The friend must not go on by that before it has looked at the other changes
/// and removals in the same message.
#[test]
fn a_notice_does_not_come_before_the_changes_which_are_told_with_it() {
    let _serial = serial();
    let history = members();
    let base = history.last().unwrap();
    let [mut owner, mut peer, mut friend] =
        [OWNER, PEER, FRIEND].map(|seed| Device::new(seed, &history));
    let ways = [70, 71].map(|new| join(base, THIEF, new, false));
    for device in [&mut owner, &mut peer, &mut friend] {
        device.store().append(&ways).unwrap();
    }
    takes_out(&mut friend, HELPER);
    let own = friend.store().own_tip(&key(FRIEND)).unwrap();
    let known = friend.store().revisions().unwrap();
    let own = known.iter().find(|known| id(known) == own).unwrap();
    // On the version of the friend there is a trap for the owner.
    let new_key = join(own, THIEF, 22, true);
    let trap = remove(&new_key, 22, OWNER);
    friend.store().append(&[new_key.clone(), trap]).unwrap();
    takes_out(&mut owner, PLAIN);
    agree(&mut owner, &mut peer);
    takes_out(&mut peer, THIEF);
    let notice = leaves(THIEF, &history[4], &new_key);
    owner.store().depart(&[notice]).unwrap();
    agree(&mut owner, &mut peer);
    agree(&mut peer, &mut friend);
    for device in [&mut peer, &mut friend] {
        assert_eq!(trusted(device), [OWNER, PEER, FRIEND]);
    }
}

#[test]
fn too_many_removals_in_force_are_refused_before_they_are_read() {
    let _serial = serial();
    let history = pair();
    let mut a = Device::new(OWNER, &history);
    let mut many = message(IN_FORCE);
    many.extend((MAX_TOLD_REMOVALS as u32 + 1).to_be_bytes());
    let script = [
        hello(PEER, &history[1]).to_wire(),
        batch(&[]),
        batch(&[]),
        many,
    ]
    .concat();
    let (from, all) = (introduction(OWNER), Contents::WithRemovals);
    let (input, mut sent) = (&mut &script[..], Vec::new());
    let met = meet_with(a.shared(), &key(PEER), from, all, input, &mut sent);
    assert_eq!(met, Err(ExchangeError::InvalidMessage));
    assert_eq!(a.stored_head(), id(&history[1]));
}
