//! What a device shows counts for the other one in the order in which it counts for the first. So it can pass on
//! nothing which it has ruled out itself.
use super::*;
use crate::membership::{
    change,
    store::tests::{device, leaves, removals::Random},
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

/// A limit. The friend has followed a new key and trusts it. The owner has never had that one in its list, so it has
/// nothing against it, and shows its removal as a way on which others could follow. It counts for the friend, as if the
/// new key had shown it itself. So a managing key has to go wherever it is trusted.
#[test]
fn a_key_takes_out_whom_it_likes_where_it_is_still_trusted() {
    const NEW: u8 = 22;
    let _serial = serial();
    let history = members();
    let base = history.last().unwrap();
    let new_key = join(base, THIEF, NEW, true);
    let trap = remove(&new_key, NEW, OWNER);
    for shown_by_owner in [true, false] {
        let [mut owner, mut friend] = [OWNER, FRIEND].map(|seed| Device::new(seed, &history));
        friend
            .store()
            .append(std::slice::from_ref(&new_key))
            .unwrap();
        takes_out(&mut friend, THIEF);
        assert_eq!(
            trusted(&mut friend),
            [OWNER, PEER, FRIEND, PLAIN, HELPER, NEW]
        );
        let without_thief = friend.store().revisions().unwrap().last().unwrap().clone();
        if shown_by_owner {
            let own = join(base, OWNER, 71, false);
            let all = [own, new_key.clone(), trap.clone(), without_thief];
            owner.store().append(&all).unwrap();
            assert_eq!(trusted(&mut owner), [OWNER, PEER, FRIEND, PLAIN, HELPER]);
            let met = run_with(Contents::WithRemovals, &mut owner, &mut friend);
            assert!(met.0.is_err() && met.1.is_err());
            assert!(owner.trusts(OWNER));
        } else {
            friend.store().append(std::slice::from_ref(&trap)).unwrap();
        }
        assert!(!friend.trusts(OWNER), "{shown_by_owner}");
        // Without that key nothing is lost.
        let mut friend = Device::new(FRIEND, &history);
        friend
            .store()
            .append(std::slice::from_ref(&new_key))
            .unwrap();
        takes_out(&mut friend, THIEF);
        takes_out(&mut friend, NEW);
        friend.store().append(std::slice::from_ref(&trap)).unwrap();
        assert!(friend.trusts(OWNER) && !friend.trusts(NEW));
    }
}

const HONEST: [u8; 3] = [OWNER, PEER, FRIEND];

/// Everything which anybody has ever signed, and what the three honest members know of it.
struct World {
    random: Random,
    signed: Vec<Revision>,
    devices: [Device; 3],
    /// Whom each of them has taken out.
    ruled_out: [BTreeSet<u8>; 3],
}
impl World {
    /// The hostile keys sign a few changes, one on the other or beside, of any list which exists. Some members see them.
    /// Nobody whom they are shown to trusts a key which takes out an honest member by them. That would be no trap.
    fn hostile_changes(&mut self, keys: &[u8]) {
        let random = &mut self.random;
        let sees = [0; 3].map(|_| random.below(2) == 0);
        let top = self.signed.len();
        let mut parent = self.signed[top - 1 - random.below(top.min(8))].clone();
        if random.below(2) == 0 {
            // On the own version of one of the members.
            let device = &mut self.devices[random.below(3)];
            let own = key(device.seed);
            let tip = device.store().own_tip(&own).unwrap();
            let known = device.store().revisions().unwrap();
            parent = known.iter().find(|known| id(known) == tip).unwrap().clone();
        }
        let mut shown = Vec::new();
        for _ in 0..1 + random.below(6) {
            let lists = |seed: &u8| parent.body().members.iter().any(|m| m.key == key(*seed));
            let signers: Vec<u8> = keys.iter().copied().chain(20..36).filter(lists).collect();
            if signers.is_empty() {
                break;
            }
            let by = signers[random.below(signers.len())];
            let mut seen_by = self.devices.iter_mut().zip(sees).filter(|(_, sees)| *sees);
            let is_trusted = seen_by.any(|(device, _)| device.trusts(by));
            let who = match random.below(5) {
                0 | 1 => [OWNER, PEER, FRIEND, PLAIN, keys[0]][random.below(5)],
                2 => keys[random.below(keys.len())],
                _ => 20 + random.below(16) as u8,
            };
            let next = match lists(&who) {
                true if who == by || (is_trusted && who <= PLAIN) => continue,
                true => remove(&parent, by, who),
                false if who <= PLAIN => continue,
                false => join(&parent, by, who, true),
            };
            shown.push(next.clone());
            if random.below(4) > 0 {
                parent = next;
            }
        }
        self.signed.extend(shown.iter().cloned());
        for (device, sees) in self.devices.iter_mut().zip(sees) {
            if sees {
                // With all on which they build.
                let mut wanted: Vec<RevisionId> = shown.iter().map(id).collect();
                let mut needed = Vec::new();
                while let Some(next) = wanted.pop() {
                    let change = self.signed.iter().find(|signed| id(signed) == next);
                    let change = change.unwrap();
                    if !needed.contains(change) {
                        wanted.extend(&change.body().parents);
                        needed.push(change.clone());
                    }
                }
                device.store().append(&needed).unwrap();
            }
        }
    }
    /// A key which one member has taken out takes out an honest one, which has no effect for that member. Another
    /// key, which it still trusts, goes on from there and takes out somebody else.
    fn hostile_changes_on_ruled_out_ones(&mut self, at: usize, keys: &[u8]) {
        let random = &mut self.random;
        let device = &mut self.devices[at];
        let trusted = trusted(device);
        let out = |key: &&u8| self.ruled_out[at].contains(*key) && !trusted.contains(*key);
        let ruled_out: Vec<u8> = keys.iter().filter(out).copied().collect();
        let mut helpers = keys.to_vec();
        helpers.retain(|key| trusted.contains(key));
        if ruled_out.is_empty() || helpers.is_empty() {
            return;
        }
        let by = ruled_out[random.below(ruled_out.len())];
        let helper = helpers[random.below(helpers.len())];
        let base = self.signed[HONEST.len() + keys.len()].clone();
        let first = remove(&base, by, HONEST[random.below(3)]);
        // It counts only if this member still trusts that one.
        let mut others = [&[PLAIN], keys].concat();
        others.retain(|other| trusted.contains(other) && *other != helper);
        let Some(other) = others.first() else {
            return;
        };
        let second = remove(&first, helper, *other);
        let shown = [first, second];
        device.store().append(&shown).unwrap();
        self.signed.extend(shown);
    }
    /// `group remove`, which takes out nobody else.
    fn removal(&mut self, at: usize, target: u8, case: &str) {
        let device_ = &mut self.devices[at];
        let before = trusted(device_);
        let own = device(device_.seed);
        let removal = change::removal(device_.store(), &own, key(target));
        let removal = removal.unwrap_or_else(|error| panic!("{case}: {error:?}"));
        device_.store().append(&removal.revisions).unwrap();
        let after = trusted(device_);
        for seed in before.iter().filter(|seed| **seed != target) {
            assert!(after.contains(seed), "{case}: {seed} is lost");
        }
        for new in after.iter().filter(|seed| !before.contains(seed)) {
            assert!(
                removal.new.contains(&key(*new)),
                "{case}: {new} is not named"
            );
        }
        assert!(!after.contains(&target), "{case}");
        self.signed.extend(removal.revisions);
        self.ruled_out[at].insert(target);
    }
    fn hostile_at(&mut self, at: usize) -> Vec<u8> {
        let trusted = trusted(&mut self.devices[at]);
        trusted.into_iter().filter(|seed| *seed > PLAIN).collect()
    }
    fn pair_of(&mut self, one: usize, other: usize) -> Option<[&mut Device; 2]> {
        let [a, b] = self.devices.get_disjoint_mut([one, other]).unwrap();
        (a.trusts(b.seed) && b.trusts(a.seed)).then_some([a, b])
    }
}

/// Who has signed the removals which keep this member out.
fn who_took_out(of: &mut Device, seed: u8) -> Vec<u8> {
    let store = of.store();
    let chain = store.chain().unwrap();
    let removals = store.revoked().unwrap().removals.iter();
    let removals = removals.filter(|removal| chain.removed(**removal) == Some(key(seed)));
    let signers: Vec<_> = removals.map(|id| chain.approver(*id).unwrap().0).collect();
    (1..100)
        .filter(|seed| signers.contains(&key(*seed)))
        .collect()
}

/// The hostile keys sign whatever they like, and the members remove whom they notice, pair nobody and meet each other.
/// At last one of them removes every hostile key which it trusts, and then meets the others. None of the keys
/// which it has removed takes an honest member from anybody by that, whatever it has to pass on.
#[test]
fn whoever_has_removed_all_hostile_keys_costs_nobody_an_honest_member() {
    let _serial = serial();
    let (mut met, mut removals) = (0, 0);
    for case in 1..=32 {
        let mut random = Random::new(case);
        let keys = &[THIEF, HELPER, 13][..1 + random.below(3)];
        let mut history = with(pair(), |head| join(head, OWNER, FRIEND, true));
        history = with(history, |head| join(head, OWNER, PLAIN, false));
        for new in keys {
            history = with(history, |head| join(head, OWNER, *new, true));
        }
        let mut world = World {
            random,
            signed: history.clone(),
            devices: HONEST.map(|seed| Device::new(seed, &history)),
            ruled_out: Default::default(),
        };
        // Often this one hears of a hostile key before the others do.
        let first = world.random.below(3);
        if world.random.below(2) == 0 {
            world.removal(first, keys[0], &format!("case {case} at first"));
        }
        for step in 0..14 + world.random.below(14) {
            let at = [first, world.random.below(3)][world.random.below(2)];
            match world.random.below(8) {
                0..=2 => world.hostile_changes(keys),
                3 => world.hostile_changes_on_ruled_out_ones(first, keys),
                4 | 5 => {
                    let mut targets = world.hostile_at(at);
                    let own = world.devices[at].seed;
                    if !targets.is_empty() && world.devices[at].trusts(own) {
                        let target = targets.swap_remove(world.random.below(targets.len()));
                        world.removal(at, target, &format!("case {case} step {step}"));
                        removals += 1;
                    }
                }
                _ => {
                    let other = (at + 1 + world.random.below(2)) % 3;
                    if let Some([a, b]) = world.pair_of(at, other) {
                        // Whether they agree depends on what each of them had followed before.
                        let _ = run_with(Contents::WithRemovals, a, b);
                    }
                }
            }
        }
        let own = world.devices[first].seed;
        if !world.devices[first].trusts(own) {
            continue;
        }
        world.hostile_changes_on_ruled_out_ones(first, keys);
        let mut turns = 0;
        while let Some(target) = world.hostile_at(first).first().copied() {
            turns += 1;
            assert!(turns < 60, "case {case}: {target} is left");
            world.removal(first, target, &format!("case {case} at last"));
        }
        let ruled_out = world.ruled_out[first].clone();
        for other in (0..3).filter(|other| *other != first) {
            let Some([a, b]) = world.pair_of(first, other) else {
                continue;
            };
            let before = trusted(b);
            let (at_a, _) = run_with(Contents::WithRemovals, a, b);
            met += 1;
            let (at_first, after) = (trusted(a), trusted(b));
            assert!(at_a.is_err() || at_first == after, "case {case}");
            for seed in HONEST {
                let is_lost = before.contains(&seed) && !after.contains(&seed);
                if is_lost && at_first.contains(&seed) {
                    // A key which this one has never had in its list can do that: see above.
                    let by = who_took_out(b, seed);
                    let is_known = by.iter().any(|by| ruled_out.contains(by));
                    assert!(!is_known, "case {case}: {} loses {seed}", b.seed);
                }
            }
        }
    }
    // It has to happen for this to say anything.
    assert!(met > 40 && removals > 50, "{met} {removals}");
}
