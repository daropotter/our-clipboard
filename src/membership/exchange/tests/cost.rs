//! How much work one message can cause.
use super::*;
use crate::membership::{
    chain::steps,
    store::tests::rooms::{Cascade, FEW_STEPS, Signers, detour, numbered, stops},
};

/// A member which is removed on another branch.
const GONE: u8 = 4;

/// `size` changes by [`PEER`]: a line from `base` on which a device stops very often, and for the rest removals of
/// `gone` which are at `far`. As much of it as the first part of a message takes, and the rest.
pub(super) fn stops_and_removals(
    base: &Revision,
    (far, gone): (&Revision, u8),
    size: usize,
) -> [Vec<Revision>; 2] {
    let mut beside = stops(base, PEER, 0..340);
    let mut removals: Vec<Revision> = (0..size - beside.len())
        .map(|number| numbered(far, PEER, gone, number))
        .collect();
    let rest = removals.split_off(MAX_CHAIN_REVISIONS);
    beside.extend(rest);
    [removals, beside]
}
/// As much as one message can have. The removals are far away from the common history.
#[test]
fn the_largest_message_is_judged_in_few_steps() {
    let _serial = serial();
    let history = with(pair(), |head| join(head, OWNER, GONE, true));
    let early = history.last().unwrap().clone();
    let history = with(history, |head| join(head, OWNER, 5, false));
    let history = with(history, |head| remove(head, OWNER, 5));
    let base = history.last().unwrap();
    let mut device = Device::new(OWNER, &history);
    let line = detour(&early, PEER, 6, 600);
    device.store().append(&line).unwrap();
    let far = (line.last().unwrap(), GONE);
    let [first, beside] = stops_and_removals(base, far, 3 * MAX_CHAIN_REVISIONS);
    let script = [
        hello(PEER, base).to_wire(),
        batch(&first),
        batch(&beside),
        in_force_message(&[]),
        notices_message(&[]),
    ]
    .concat();
    let (own, all) = (introduction(OWNER), Contents::WithRemovals);
    let (done, _) = steps::at_most(2 * FEW_STEPS, || {
        let input = &mut &script[..];
        meet_with(
            device.shared(),
            &key(PEER),
            own,
            all,
            input,
            &mut Vec::new(),
        )
    });
    // It has taken the message, and the peer says nothing more.
    assert_eq!(done.err(), Some(ExchangeError::Transport));
    assert_eq!(device.head(), id(&beside[3 * 340 - 1]));
    assert!(
        !device
            .store()
            .trusted_members()
            .unwrap()
            .contains(&key(GONE))
    );
}

/// Nothing of what a removed device shows is stored, so it could do this again on every connection.
#[test]
fn a_removed_device_causes_little_work_each_time() {
    const LOST: u8 = 3;
    let _serial = serial();
    let known = with(pair(), |head| join(head, OWNER, LOST, true));
    let known = with(known, |head| join(head, OWNER, GONE, true));
    let early = known.last().unwrap();
    let removal = remove(early, OWNER, LOST);
    let history = [&known[..], std::slice::from_ref(&removal)].concat();
    let mut device = Device::new(OWNER, &history);
    let line = detour(early, PEER, 6, 600);
    device.store().append(&line).unwrap();
    let far = (line.last().unwrap(), GONE);
    let [first, beside] = stops_and_removals(&removal, far, 3 * MAX_CHAIN_REVISIONS);
    let script = [
        hello(LOST, early).to_wire(),
        batch(&first),
        batch(&beside),
        in_force_message(&[]),
        notices_message(&[]),
        message(TOLD),
    ]
    .concat();
    let before = device.store().revisions().unwrap().len();
    let (keys, all) = ((&key(OWNER), &key(LOST)), Contents::WithRemovals);
    for _ in 0..2 {
        let (said, _) = steps::at_most(2 * FEW_STEPS, || {
            let input = &mut &script[..];
            dismiss(device.shared(), keys, &removal, all, input, &mut Vec::new())
        });
        assert_eq!(said, Ok(Answer::Nothing));
        assert_eq!(device.store().revisions().unwrap().len(), before);
    }
}

/// A message must not make a device judge it again for each of its places, and not when it comes once more either.
#[test]
fn removals_without_room_are_refused_in_few_steps() {
    let _serial = serial();
    let cases = [
        // All of one member are refused at once.
        (100, Signers::Members(1), 0),
        // At each place one of another member is refused, until that has happened too often.
        (60, Signers::Members(20), 0),
        (60, Signers::Members(5), 18),
        (60, Signers::Leaving(20), 0),
    ];
    for (places, signers, idle) in cases {
        let Cascade {
            history,
            far,
            beside,
        } = Cascade::new(places, signers, idle, 2 * MAX_CHAIN_REVISIONS);
        let mut device = Device::new(Cascade::DEVICE, &history);
        // The peer says that it stands where this device does.
        let claimed = (id(history.last().unwrap()), &[][..]);
        for _ in 0..2 {
            let work = || device.store().append_claimed((&far, &beside, &[]), claimed);
            steps::at_most(FEW_STEPS, work).0.unwrap();
        }
        // It follows the history all the same, and has taken the removals for which there is room.
        let height = device.store().history().unwrap().len();
        assert!(height > history.len(), "{signers:?}");
        let trusted = device.store().trusted_members().unwrap();
        assert!(!trusted.contains(&key(PEER)), "{signers:?}");
    }
}
