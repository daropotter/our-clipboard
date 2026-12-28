//! A new computer replaces the one which has let it in, before the others know it.
use super::*;
use crate::membership::{
    exchange::{self, Contents, Introduction},
    store::DIRECTORY,
};
use std::{collections::BTreeMap, io, sync::Mutex, thread};

/// Device 1 is the old computer, 6 the new one, and 2 and 4 are the others.
const OLD: u8 = 1;
const NEW: u8 = 6;
const OTHERS: [u8; 2] = [2, 4];

struct Computers(BTreeMap<u8, tempfile::TempDir>);
impl Computers {
    /// The new one was let in, and only `knows` tells whether the others have heard of that.
    fn new(knows: bool) -> Self {
        let mut history = vec![members::genesis()];
        for new in OTHERS {
            history.push(members::join(history.last().unwrap(), OLD, new, true));
        }
        let joined = members::join(history.last().unwrap(), OLD, NEW, true);
        let all = [&history[..], from_ref(&joined)].concat();
        let profile_of = |seed| {
            let is_told = knows || !OTHERS.contains(&seed);
            let directory = profile();
            let known = if is_told { &all } else { &history };
            let (own, group) = (members::key(seed), members::group());
            MembershipStore::initialize(directory.path(), own, group, known).unwrap();
            (seed, directory)
        };
        Self([OLD, 2, 4, NEW].map(profile_of).into())
    }
    fn store(&self, seed: u8) -> MembershipStore {
        MembershipStore::open(self.0[&seed].path(), members::key(seed)).unwrap()
    }
    fn trusts(&self, seed: u8, trusted: &[u8]) -> bool {
        let trusted = trusted.iter().map(|seed| members::key(*seed));
        self.store(seed).trusted_members().unwrap() == trusted.collect()
    }
    /// Removes the old one, and returns the question.
    fn remove_old(&self, seed: u8, answer: bool) -> String {
        let old = DeviceId::from_public_key(&members::key(OLD)).fingerprint();
        let mut asked = String::new();
        let done = remove(self.0[&seed].path(), &device(seed), &old, |text, _| {
            asked = text.into();
            answer
        });
        assert_eq!(done.is_ok(), answer);
        asked
    }
    /// Whether the two agree. A client connects only to those whom it trusts.
    fn meet(&self, a: u8, b: u8) -> bool {
        let stores = [a, b].map(|seed| self.store(seed));
        let trusts = |store: &MembershipStore, seed| {
            let trusted = store.trusted_members().unwrap();
            trusted.contains(&members::key(seed))
        };
        if !trusts(&stores[0], b) || !trusts(&stores[1], a) {
            return false;
        }
        let [store_a, store_b] = stores.map(Mutex::new);
        let from = |seed| Introduction {
            key: members::key(seed),
            session: crate::events::SessionId([seed; 16]),
            ttl_ms: 2_000,
            watermark: 7,
        };
        let (mut from_b, mut to_a) = io::pipe().unwrap();
        let (mut from_a, mut to_b) = io::pipe().unwrap();
        let contents = Contents::WithRemovals;
        thread::scope(|scope| {
            let at_b = scope.spawn(|| {
                let (input, output) = (&mut from_a, &mut to_a);
                let peer = members::key(a);
                exchange::meet_with(&store_b, &peer, from(b), contents, input, output).is_ok()
            });
            let (input, output) = (&mut from_b, &mut to_b);
            let peer = members::key(b);
            let at_a = exchange::meet_with(&store_a, &peer, from(a), contents, input, output);
            // Both hear all, whether they agree or not.
            at_b.join().unwrap() && at_a.is_ok()
        })
    }
    /// The old one is gone. All others meet twice.
    fn all_meet(&self) -> [bool; 3] {
        let once = || [(2, 4), (2, NEW), (4, NEW)].map(|(a, b)| self.meet(a, b));
        once();
        once()
    }
    fn can_add(&self, seed: u8) -> bool {
        change::JoinOffer::new(&self.store(seed), members::key(seed), NO_RIGHTS).is_ok()
    }
}
/// The new one forgets the group.
fn start_again(profile: &Path) {
    std::fs::remove_dir_all(profile.join(DIRECTORY)).unwrap();
    std::fs::remove_file(profile.join("membership.state")).unwrap();
}

/// What the question says to do if the old one cannot meet the others any more. The user cannot see on the new one
/// whether they know it.
#[test]
fn the_advice_for_a_replaced_computer_ends_with_all_members_agreeing() {
    let _serial = members::serial();
    for knows in [false, true] {
        let mut all = Computers::new(knows);
        let asked = all.remove_old(NEW, false);
        for part in [
            "answer no",
            "INSTEAD of here",
            "pair it again with that member",
        ] {
            assert!(asked.contains(part), "{asked}");
        }
        // It was let in by the old one as well, but it has met the others.
        let asked = all.remove_old(2, true);
        assert!(asked.contains("If this device has met the other members since then"));
        let shown = describe(&LocalGroup::Member(all.store(2)), &members::key(2)).unwrap();
        let new = DeviceId::from_public_key(&members::key(NEW)).fingerprint();
        assert_eq!(shown.contains(&new), knows);
        if !knows {
            assert_eq!(all.all_meet(), [true, false, false]);
            assert!(all.trusts(NEW, &[OLD, 2, 4, NEW]));

            start_again(all.0[&NEW].path());
            assert!(all.can_add(2));
            let store = all.store(2);
            let mut known: Vec<Revision> = store.history().unwrap().into_iter().cloned().collect();
            drop(store);
            let joined = members::join(known.last().unwrap(), 2, NEW, true);
            all.store(2).append(from_ref(&joined)).unwrap();
            let (own, group) = (members::key(NEW), members::group());
            known.push(joined);
            let directory = all.0.get_mut(&NEW).unwrap();
            MembershipStore::initialize(directory.path(), own, group, &known).unwrap();
        }
        assert_eq!(all.all_meet(), [true; 3]);
        for seed in [2, 4, NEW] {
            assert!(all.trusts(seed, &[2, 4, NEW]));
        }
    }
}

/// Why it says "instead": with a second removal of the same device the group splits.
#[test]
fn a_replaced_computer_must_not_be_removed_on_two_members() {
    let _serial = members::serial();
    let all = Computers::new(true);
    all.remove_old(2, true);
    all.remove_old(NEW, true);
    assert_eq!(all.all_meet(), [true, false, false]);
    assert!(!all.can_add(2));
}
