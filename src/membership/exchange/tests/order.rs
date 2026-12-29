//! What a device shows counts for the other one in the order in which it counts for the first. So it can pass on
//! nothing which it has ruled out itself.
use super::*;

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
    for is_stopped in [true, false] {
        let [mut owner, mut peer] = [OWNER, PEER].map(|seed| Device::new(seed, &history));
        if is_stopped {
            // Other changes of the list, so that it goes on nowhere.
            let ways = [70, 71].map(|new| join(base, HELPER, new, false));
            owner.store().append(&ways).unwrap();
            let own = join(base, FRIEND, 72, false);
            owner.store().append(&[own]).unwrap();
        }
        let first = remove(base, OWNER, THIEF);
        owner.store().append(std::slice::from_ref(&first)).unwrap();
        let ruled_out = remove(base, THIEF, OWNER);
        let builds_on_it = remove(&ruled_out, HELPER, PLAIN);
        let both = [ruled_out, builds_on_it];
        owner.store().append_with(&[], &both).unwrap();
        assert_eq!(trusted(&mut owner), [OWNER, PEER, FRIEND, HELPER]);
        let second = remove(&first, OWNER, HELPER);
        owner.store().append(&[second]).unwrap();
        agree(&mut owner, &mut peer);
        for device in [&mut owner, &mut peer] {
            let trusted = trusted(device);
            assert!(trusted.starts_with(&[OWNER, PEER, FRIEND]), "{trusted:?}");
            assert!(!trusted.contains(&THIEF) && !trusted.contains(&HELPER));
        }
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
