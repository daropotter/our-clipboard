//! What is kept beside the followed list, if somebody has shown more than anybody keeps.
use super::removals::{InMemory, Random, trusts};
use super::*;
use crate::membership::{
    chain::MAX_JOIN_HEIGHT,
    room::{Rule, tests::without_rules},
};

pub(super) const OTHER: u8 = 2;
pub(super) const THIEF: u8 = 3;
pub(super) const FRIEND: u8 = 4;
pub(super) const SPARE: u8 = 7;
const NEW: u8 = 9;

/// If a rule of [`room::keep`] is missing, somebody would come back who is out. Then the whole message is refused, and
/// nothing is stored.
pub(in crate::membership) fn is_refused_without(
    rules: &[Rule],
    store: &mut MembershipStore,
    message: impl FnOnce(&mut MembershipStore) -> Result<(), StoreError>,
) {
    let state = |store: &MembershipStore| (store.head, store.ids.clone(), store.revoked.clone());
    let before = state(store);
    let said = without_rules(rules, || message(store));
    assert_eq!(said, Err(StoreError::LetsBackIn));
    assert!(state(store) == before);
}

/// Four devices which all manage members.
fn start() -> Vec<Revision> {
    let mut history = vec![genesis()];
    for new in [OTHER, THIEF, FRIEND] {
        history.push(join(history.last().unwrap(), OWNER, new, true));
    }
    history
}
/// `count` changes in a line. They let in a device and take it out again.
pub(crate) fn detour(from: &Revision, by: u8, new: u8, count: usize) -> Vec<Revision> {
    let mut line: Vec<Revision> = Vec::new();
    for at in 0..count {
        let tip = line.last().unwrap_or(from);
        line.push(match at % 2 {
            0 => join(tip, by, new, false),
            _ => remove(tip, by, new),
        });
    }
    line
}

/// The thief and a key which it has let in sign very many changes. Each device hears of some of them, and then they
/// meet. They keep the same, and all that the others have signed.
#[test]
fn devices_which_have_met_keep_the_same_of_too_many_changes() {
    let history = start();
    let base = history.last().unwrap();
    let mut flood: Vec<Vec<Revision>> = (20..160)
        .map(|new| vec![join(base, THIEF, new, false)])
        .collect();
    let spare = join(base, THIEF, SPARE, true);
    flood.extend((20..160).map(|new| vec![spare.clone(), join(&spare, SPARE, new, false)]));
    let removals = 10 * 12;
    flood.extend((20..30).map(|new| detour(base, THIEF, new, 12)));
    let honest = [
        remove(base, OTHER, THIEF),
        join(base, FRIEND, NEW, false),
        join(&history[1], OWNER, NEW, false),
    ];
    for known in 0..=honest.len() {
        let honest = &honest[..known];
        let mut random = Random::new(known as u64 + 1);
        let mut devices: Vec<InMemory> = (0..3).map(|_| InMemory::new(&history)).collect();
        for device in &mut devices {
            // Nobody follows a single change before it hears of the others.
            device.hear(&flood[..2].concat());
            for _ in 0..150 {
                device.hear(&flood[random.below(flood.len())]);
            }
            // All at once, since two devices which hear of them in turns can go different ways.
            device.hear(honest);
        }
        for _ in 0..2 {
            for (a, b) in [(0, 1), (1, 2), (0, 2)] {
                let [of_a, of_b] = [a, b].map(|at: usize| devices[at].revisions.clone());
                devices[a].hear(&of_b);
                devices[b].hear(&of_a);
            }
        }
        let state = |device: &InMemory| {
            let known: BTreeSet<_> = device.revisions.iter().map(id_of).collect();
            (device.head, known)
        };
        let first = state(&devices[0]);
        assert!(devices.iter().all(|device| state(device) == first));
        assert!(honest.iter().all(|change| first.1.contains(&id_of(change))));
        // One room for the thief, where its removals have their own part, and none of its changes is followed.
        let most = history.len() + honest.len() + room::MAX_BRANCH_REVISIONS + removals;
        assert!(first.1.len() <= most, "{}", first.1.len());
        assert!(first.1.len() > most - removals - 12);
    }
}

/// Only a modified program makes such a long list, and only there is a room smaller than a history.
#[test]
fn a_full_room_brings_nobody_back() {
    let _serial = serial();
    let mut history = start();
    for new in 10..36 {
        history.push(join(history.last().unwrap(), OWNER, new, false));
    }
    let base = history.last().unwrap();
    // 5120 changes for 30 members are 170 for each.
    let far = |new, gone, count| {
        let mut line = detour(base, OTHER, new, count);
        line.push(remove(line.last().unwrap(), OTHER, gone));
        line
    };
    // They keep the device where it is.
    let ways = [50, 51].map(|new| join(base, OWNER, new, false));
    let (first, second) = (far(40, THIEF, 100), far(41, FRIEND, 90));
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    store.append(&ways).unwrap();
    store.append(&first).unwrap();
    assert!(!trusts(&store, THIEF));
    store.append(&second).unwrap();
    for _ in 0..2 {
        assert!(!trusts(&store, THIEF) && !trusts(&store, FRIEND));
        assert!(store.revisions().unwrap().contains(first.last().unwrap()));
        assert!(store.revisions().unwrap().contains(second.last().unwrap()));
        drop(store);
        store = open(directory.path()).unwrap();
    }

    // One which lies too far away is not accepted.
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    store.append(&ways).unwrap();
    store.append(&far(40, THIEF, 180)).unwrap();
    assert!(trusts(&store, THIEF));
    // It takes nothing from the others, and the same removal on the followed list counts.
    let near = remove(base, OWNER, THIEF);
    store.append(std::slice::from_ref(&near)).unwrap();
    assert!(!trusts(&store, THIEF));
    drop(store);
    assert!(!trusts(&open(directory.path()).unwrap(), THIEF));
}

/// A member has removed the thief twice, once on top of a change by the thief. That change has no effect because of the
/// other removal, although that one is further away. So the other one stays, whatever a device has heard first.
#[test]
fn the_same_one_of_two_removals_is_kept_in_every_order() {
    let _serial = serial();
    let mut history = start();
    for new in 10..36 {
        history.push(join(history.last().unwrap(), OWNER, new, false));
    }
    let base = history.last().unwrap();
    let out = |mut line: Vec<Revision>| {
        line.push(remove(line.last().unwrap(), OTHER, THIEF));
        line
    };
    let by_the_thief = join(base, THIEF, 41, false);
    let on_top = detour(&by_the_thief, OTHER, 42, 78);
    let near = out([vec![by_the_thief], on_top].concat());
    let far = out(detour(base, OTHER, 40, 160));
    let ways = [50, 51].map(|new| join(base, OWNER, new, false));
    let both = [near.clone(), far.clone()].concat();
    let orders = [vec![&far, &near], vec![&near, &far], vec![&both]];
    let mut kept = Vec::new();
    for order in orders {
        let directory = profile();
        let mut store = create(directory.path(), &history).unwrap();
        store.append(&ways).unwrap();
        for told in order {
            store.append_with(&[], told, &[]).unwrap();
        }
        // Everybody shows everything again.
        store.append_with(&[], &both, &[]).unwrap();
        assert!(!trusts(&store, THIEF));
        assert!(store.revisions().unwrap().contains(far.last().unwrap()));
        kept.push(state(&store));
    }
    assert!(kept.iter().all(|state| *state == kept[0]));
}

/// Another member has built its removal of the thief on one for which its signer has no room any more. That one stays with
/// it, since it is needed there. Otherwise a member could undo the removal by another one by filling its own room.
#[test]
fn a_removal_without_room_takes_none_with_it_which_builds_on_it() {
    let _serial = serial();
    let mut history = start();
    for new in 10..34 {
        history.push(join(history.last().unwrap(), OWNER, new, false));
    }
    let base = history.last().unwrap();
    let after = |mut line: Vec<Revision>, by, gone| {
        line.push(remove(line.last().unwrap(), by, gone));
        line
    };
    // Both are new, and arrive in one step.
    let near = after(detour(base, FRIEND, 40, 90), FRIEND, 10);
    let far = after(detour(base, FRIEND, 41, 100), FRIEND, 11);
    let far = after(far, OTHER, THIEF);
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    let ways = [50, 51].map(|new| join(base, OWNER, new, false));
    store.append(&ways).unwrap();
    store.append_with(&[], &[near, far].concat(), &[]).unwrap();
    assert_eq!(store.head(), Ok(id_of(base)));
    for _ in 0..2 {
        assert!(!trusts(&store, THIEF));
        assert!(!trusts(&store, 10) && !trusts(&store, 11));
        drop(store);
        store = open(directory.path()).unwrap();
    }

    // The one of the thief is in force already. The other one gets its effect only when this device goes on to the change
    // which has added its signer.
    let signer = join(base, OTHER, SPARE, true);
    let near = after(detour(&signer, SPARE, 40, 90), SPARE, 10);
    let far = after(detour(&signer, SPARE, 41, 100), SPARE, 11);
    let far = after(far, OTHER, THIEF);
    let other_way = join(base, FRIEND, 50, false);
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    store.append(&[signer.clone(), other_way]).unwrap();
    store.append(&far).unwrap();
    assert_eq!(store.head(), Ok(id_of(base)));
    assert!(!trusts(&store, THIEF) && trusts(&store, 11));
    let only_way = remove(&signer, OTHER, FRIEND);
    let last = [near, vec![only_way]].concat();
    let rules = [Rule::BeforePlaced, Rule::BeforeAccepted];
    is_refused_without(&rules, &mut store, |store| {
        store.append_with(&[], &last, &[])
    });
    store.append_with(&[], &last, &[]).unwrap();
    assert_eq!(store.head(), Ok(id_of(&signer)));
    for _ in 0..2 {
        assert!(!trusts(&store, THIEF));
        assert!(!trusts(&store, 10) && !trusts(&store, 11));
        drop(store);
        store = open(directory.path()).unwrap();
    }
}

/// The founder let in a friend, a thief, a hostile member and another one. Then two versions of the list part. On the one the
/// hostile member takes out the founder, far away, and only then the friend takes out the thief. The device
/// follows the other one, and has accepted the removal of the thief. A nearer removal by the hostile member has filled
/// its room.
pub(crate) struct Drawn {
    pub history: Vec<Revision>,
    pub accepted: Vec<Revision>,
    /// Of the founder, who is not in the list of the device.
    pub without_effect: RevisionId,
    pub of_thief: RevisionId,
    /// The founder comes back.
    pub on: Vec<Revision>,
    /// The two ways on from there. The founder has signed the first one. Only at the end of the second one is the thief
    /// not listed.
    pub ways: [Vec<Revision>; 2],
}
impl Drawn {
    pub const HOSTILE: u8 = 4;
    pub const DEVICE: u8 = 6;
    pub fn new() -> Self {
        Self::with_lines(600, 590)
    }
    /// So many changes before the first removal in the far line, and in the near one.
    pub fn with_lines(far: usize, near: usize) -> Self {
        let (hostile, third) = (Self::HOSTILE, 5);
        let mut history = vec![genesis()];
        for (by, new) in [
            (OWNER, OTHER),
            (OWNER, THIEF),
            (OWNER, hostile),
            (OTHER, third),
        ] {
            history.push(join(history.last().unwrap(), by, new, true));
        }
        let parting = history.last().unwrap().clone();
        let mut accepted = detour(&parting, hostile, 10, far);
        accepted.push(remove(accepted.last().unwrap(), hostile, OWNER));
        let without_effect = id_of(accepted.last().unwrap());
        accepted.push(remove(accepted.last().unwrap(), OTHER, THIEF));
        let of_thief = id_of(accepted.last().unwrap());
        let mut near = detour(&parting, hostile, 11, near);
        near.push(remove(near.last().unwrap(), hostile, OTHER));
        accepted.extend(near);
        history.push(remove(&parting, third, OWNER));
        history.push(join(history.last().unwrap(), third, Self::DEVICE, true));
        let without_hostile = remove(history.last().unwrap(), third, hostile);
        let back = join(&without_hostile, third, OWNER, true);
        let first = vec![remove(&back, OWNER, OTHER)];
        let mut second = vec![remove(&back, third, OTHER)];
        second.push(join(&second[0], third, SPARE, true));
        second.push(remove(&second[1], SPARE, THIEF));
        second.push(join(&second[2], third, OTHER, true));
        Self {
            history,
            accepted,
            without_effect,
            of_thief,
            on: vec![without_hostile, back],
            ways: [first, second],
        }
    }
}
/// The same if the device of the accepted removal is not listed at the place which this one reaches first.
#[test]
fn a_removal_without_room_takes_none_with_it_whose_device_is_not_listed_there() {
    let _serial = serial();
    let drawn = Drawn::new();
    let (named, of_thief) = (drawn.without_effect, drawn.of_thief);
    for in_force in [vec![named], vec![named, of_thief]] {
        let directory = profile();
        let own = key(Drawn::DEVICE);
        let mut store =
            MembershipStore::initialize(directory.path(), own, group(), &drawn.history).unwrap();
        for part in drawn.accepted.chunks(MAX_CHAIN_REVISIONS) {
            store.append_with(&[], part, &[]).unwrap();
        }
        assert!(!trusts(&store, THIEF));
        assert!(store.revoked().unwrap().removals.contains(&of_thief));
        let claimed = (id_of(&drawn.on[1]), &in_force[..]);
        let offered = (&drawn.on[..], &drawn.ways.concat()[..], &[][..]);
        is_refused_without(&[Rule::BeforeAccepted], &mut store, |store| {
            store.append_claimed(offered, claimed).map(|_| ())
        });
        store.append_claimed(offered, claimed).unwrap();
        for _ in 0..2 {
            assert!(!trusts(&store, THIEF));
            drop(store);
            store = MembershipStore::open(directory.path(), own).unwrap();
        }
    }
}

/// The friend has taken out the thief. A helper of the thief had done the same, but after a change by which the thief
/// takes out somebody else. That one has no effect only because of the removal by the friend. Now both signers are out as
/// well, and what the helper has signed fills the room for former members.
#[test]
fn what_is_dropped_brings_no_removal_into_force() {
    const HELPER: u8 = 5;
    let _serial = serial();
    let mut history = start();
    history.push(join(history.last().unwrap(), OWNER, HELPER, true));
    let base = history.last().unwrap();
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    let on_own = [
        join(base, OWNER, SPARE, false),
        join(base, HELPER, NEW, false),
    ];
    store.append(&on_own).unwrap();
    let mut far = detour(base, FRIEND, 40, 6);
    far.push(remove(far.last().unwrap(), FRIEND, THIEF));
    store.append(&far).unwrap();
    let against = remove(base, THIEF, OTHER);
    let after_it = remove(&against, HELPER, THIEF);
    store.append(&[against, after_it]).unwrap();
    let without_helper = remove(&on_own[0], OWNER, HELPER);
    let without_friend = remove(&without_helper, OWNER, FRIEND);
    store.append(&[without_helper, without_friend]).unwrap();
    assert!(trusts(&store, OTHER) && trusts(&store, SPARE) && !trusts(&store, THIEF));
    let flood: Vec<_> = (50..250)
        .flat_map(|new| detour(base, HELPER, new, 6))
        .collect();
    for part in flood.chunks(600) {
        store.append(part).unwrap();
        assert!(trusts(&store, OTHER) && !trusts(&store, THIEF));
    }
    assert!(store.revisions().unwrap().len() < 1_200);
    drop(store);
    let store = open(directory.path()).unwrap();
    assert!(trusts(&store, OTHER) && !trusts(&store, THIEF));
}

/// The key is only in the own version, many changes after the followed list. Its removal has to stay, or the key
/// comes in as soon as this device goes on to that version.
#[test]
fn an_own_removal_far_from_the_followed_list_is_kept() {
    let _serial = serial();
    let history = start();
    let base = history.last().unwrap();
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    let ways = [50, 51].map(|new| join(base, OTHER, new, false));
    store.append(&ways).unwrap();
    let own = join(base, OWNER, SPARE, false);
    let new = join(&own, FRIEND, NEW, true);
    let mut line = detour(&new, NEW, 40, 100);
    // So all that is kept as what a removal in force builds on.
    line.push(remove(line.last().unwrap(), FRIEND, THIEF));
    let tip = line.last().unwrap().clone();
    store.append(&[vec![own, new], line].concat()).unwrap();
    assert!(!trusts(&store, THIEF));
    let removal = change::removal(&store, &device(OWNER), key(NEW)).unwrap();
    assert_eq!(removal.parent, id_of(&tip));
    store.append(&removal.revisions).unwrap();
    let last = removal.revisions.last().unwrap();
    assert!(store.revisions().unwrap().contains(last));
    let removal = change::removal(&store, &device(OWNER), key(OTHER)).unwrap();
    store.append(&removal.revisions).unwrap();
    assert!(!trusts(&store, OTHER) && !trusts(&store, NEW));
}

/// Two members have signed removals far away from the followed list. Together with those, the own one does not fit into
/// a message, although it needs the most changes. Nobody else could tell of it, so it goes first.
#[test]
fn the_own_removal_is_told_before_those_of_others() {
    let _serial = serial();
    let mut history = start();
    for (new, manages) in [(SPARE, false), (8, false)] {
        history.push(join(history.last().unwrap(), OWNER, new, manages));
    }
    let base = history.last().unwrap();
    let far = |by, new, gone, count| {
        let mut line = detour(base, by, new, count);
        line.push(remove(line.last().unwrap(), by, gone));
        line
    };
    let theirs = [far(THIEF, 40, SPARE, 700), far(FRIEND, 41, 8, 700)];
    let own = far(OWNER, 42, THIEF, 710);
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    store.append_with(&[], &theirs.concat(), &[]).unwrap();
    store.append(&own).unwrap();
    assert_eq!(store.head(), Ok(id_of(base)));
    for gone in [SPARE, 8, THIEF] {
        assert!(!trusts(&store, gone));
    }
    let told = store.beside().unwrap();
    let is_told = |line: &[Revision]| line.iter().filter(|change| told.contains(change)).count();
    assert_eq!(is_told(&own), own.len());
    // One of the others is left out, and that one completely.
    let mut of_others = theirs.map(|line| is_told(&line));
    of_others.sort();
    assert_eq!(of_others, [0, 701]);
    assert_eq!(told.len(), own.len() + 701);
    let in_force = store.in_force().unwrap();
    assert_eq!(in_force.len(), 3);
    assert_eq!(in_force[0], id_of(own.last().unwrap()));
}

/// The thief has left, and its notice names an own change which is further away than many others. That one stays
/// although there is no room for so many. Without it nobody could tell that what the thief signs now is later.
#[test]
fn the_last_change_which_a_notice_names_is_kept() {
    let _serial = serial();
    let history = start();
    let base = history.last().unwrap();
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    // It goes on nowhere.
    let ways = [50, 51].map(|new| join(base, OWNER, new, false));
    store.append(&ways).unwrap();
    let first = join(base, THIEF, NEW, false);
    let mut changes = vec![first.clone(), join(&first, THIEF, SPARE, false)];
    let nearer = 60..61 + room::MAX_BRANCH_REVISIONS as u8;
    changes.extend(nearer.map(|new| join(base, THIEF, new, false)));
    let last = &changes[1];
    let notice = leaves(THIEF, &history[2], last);
    let notice = std::slice::from_ref(&notice);
    store.append_with(&[], &changes, notice).unwrap();
    assert_eq!(store.head(), Ok(id_of(base)));
    for _ in 0..2 {
        assert!(store.revisions().unwrap().contains(last));
        drop(store);
        store = open(directory.path()).unwrap();
    }
    store.append(&[remove(base, THIEF, OTHER)]).unwrap();
    assert!(trusts(&store, OTHER) && !trusts(&store, THIEF));
}

/// There are more removals than a message can name. All which it shows are named, though they are neither those with the
/// lowest numbers nor just the nearest ones.
#[test]
fn every_removal_which_is_shown_is_named() {
    let _serial = serial();
    let mut history = start();
    history.push(join(history.last().unwrap(), OWNER, SPARE, false));
    let base = history.last().unwrap();
    let after = |mut line: Vec<Revision>, gone| {
        line.push(remove(line.last().unwrap(), FRIEND, gone));
        line
    };
    // Its second removal is the farthest, but needs only two more changes once the first one is shown.
    let mut long = after(detour(base, FRIEND, 50, 5), SPARE);
    long.push(join(long.last().unwrap(), FRIEND, 51, false));
    let long = after(long, THIEF);
    let others: Vec<_> = (40..49)
        .map(|new| after(detour(base, FRIEND, new, 6), SPARE))
        .collect();
    let ways = [60, 61].map(|new| join(base, OWNER, new, false));
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    store.append(&ways).unwrap();
    store.append_with(&[], &others.concat(), &[]).unwrap();
    store.append_with(&[], &long, &[]).unwrap();
    assert_eq!(store.head(), Ok(id_of(base)));
    let chain = store.chain().unwrap();
    let all = &store.revoked().unwrap().removals;
    assert_eq!(all.len(), 11);
    for most in 1..20 {
        let (shown, named) = store.told(&chain, most);
        assert!(shown.len() <= most && named.len() <= most);
        for removal in all.intersection(&shown) {
            assert!(named.contains(removal), "with at most {most}");
        }
        assert_eq!(named.len(), all.len().min(most));
    }
}

/// A removal stays without a room only as long as its device is listed. The own history takes out both devices, so
/// their removals share the room of the member which has signed them, and only one of them fits.
#[test]
fn removals_of_devices_which_are_not_listed_any_more_need_a_room() {
    let _serial = serial();
    let room = MAX_CHAIN_REVISIONS + room::MAX_BRANCH_REVISIONS;
    // The device is gone before the other removal arrives, or it is taken out only after that.
    for is_listed in [false, true] {
        let mut history = vec![genesis()];
        let directory = profile();
        let mut store = create(directory.path(), &history).unwrap();
        let mut lines = Vec::new();
        for gone in [10, 11] {
            let mut own = vec![join(history.last().unwrap(), OWNER, gone, false)];
            let mut line = detour(&own[0], OWNER, 20, room / 2);
            line.push(remove(line.last().unwrap(), OWNER, gone));
            if is_listed {
                // With more changes on the way, or it would follow the line.
                own.extend(detour(&own[0], OWNER, NEW, 2));
                store.append(&own).unwrap();
                store.append(&line).unwrap();
                assert!(!trusts(&store, gone));
            } else {
                lines.push(line);
            }
            let last = remove(own.last().unwrap(), OWNER, gone);
            history.extend(own);
            history.push(last);
            store.append(&history).unwrap();
        }
        for line in &lines {
            store.append(line).unwrap();
        }
        assert_eq!(store.head(), Ok(id_of(history.last().unwrap())));
        let beside = store.revisions().unwrap().len() - history.len();
        assert!(beside > room / 2 && beside <= room, "{beside}");
        drop(store);
        open(directory.path()).unwrap();
    }
}

/// A store which would not open again is not written, however that could come about.
#[test]
fn nothing_is_written_which_the_next_start_would_refuse() {
    let _serial = serial();
    let history = start();
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    let line = detour(history.last().unwrap(), OTHER, NEW, 3);
    STORED_HISTORIES.set(0);
    let refused = store.append(&line);
    STORED_HISTORIES.set(MAX_STORED_HISTORIES);
    assert_eq!(refused, Err(StoreError::Full));
    let is_as_before = |store: &MembershipStore| {
        assert_eq!(store.head(), Ok(id_of(history.last().unwrap())));
        assert_eq!(store.revisions().unwrap().len(), history.len());
    };
    is_as_before(&store);
    drop(store);
    let mut store = open(directory.path()).unwrap();
    is_as_before(&store);
    store.append(&line).unwrap();
    assert_eq!(store.head(), Ok(id_of(line.last().unwrap())));
}

/// How the removals of [`full_room`] differ from each other.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Differ {
    /// In a notice which nobody has signed.
    InNotice,
    /// Each follows another change.
    InParent,
    /// In a notice, and the device has come back on another branch, so that none of them ends that membership.
    BesideReturn,
}
/// The same removal with another notice each time, which nobody has signed.
pub(crate) fn numbered(parent: &Revision, by: u8, gone: u8, number: usize) -> Revision {
    let mut named = [0; 32];
    named[..8].copy_from_slice(&(number as u64).to_be_bytes());
    let mut removal = remove(parent, by, gone).body().clone();
    removal.leave_notices = vec![LeaveNotice {
        group: group(),
        device: key(gone),
        admitted_at: RevisionId(named),
        last_head: RevisionId(named),
        signature: [0; 64],
    }];
    sign(removal)
}
/// A line by `by` on which each device stops at each of these. A new key is let in which shows another way on, so
/// nobody can go on before it is taken out again, and that counts only from there. Three changes for each stop.
pub(crate) fn stops(from: &Revision, by: u8, numbers: std::ops::Range<u32>) -> Vec<Revision> {
    let by = device(by);
    let mut all: Vec<Revision> = Vec::new();
    for number in numbers {
        let new = DeviceIdentity::from_test_number(number);
        let came = joined(all.last().unwrap_or(from), &by, &new);
        let other_way = joined(&came, &new, &device(SPARE));
        let gone = without(&came, &by, &new);
        all.extend([other_way, came, gone]);
    }
    all
}
fn signed(mut body: RevisionBody, signers: &[&DeviceIdentity]) -> Revision {
    let mut signers = signers.to_vec();
    signers.sort_by_key(|signer| signer.public_key());
    body.signers = signers.iter().map(|signer| signer.public_key()).collect();
    let signatures = signers.iter().map(|signer| body.sign(signer).unwrap());
    let signatures = signatures.collect();
    Revision::assemble(body, signatures).unwrap()
}
/// `new` comes in with all rights.
fn joined(parent: &Revision, by: &DeviceIdentity, new: &DeviceIdentity) -> Revision {
    let mut body = child(parent, RevisionKind::Join);
    body.members.push(Member {
        key: new.public_key(),
        ..member(1, true)
    });
    body.members.sort_by_key(|member| member.key);
    signed(body, &[by, new])
}
fn without(parent: &Revision, by: &DeviceIdentity, gone: &DeviceIdentity) -> Revision {
    let mut body = child(parent, RevisionKind::Remove);
    body.members
        .retain(|member| member.key != gone.public_key());
    signed(body, &[by])
}
/// A message which lets a device go on over many places. At each one there is a second way on, by a key which was taken out
/// far away, by a removal for which there is no room. Without that one the device has to stop there. But only the last one of
/// these keys is still listed where the device gets to with all of them.
pub(crate) struct Cascade {
    pub history: Vec<Revision>,
    /// The line with the removals without room.
    pub far: Vec<Revision>,
    /// The places with their other ways, and what fills the rooms.
    pub beside: Vec<Revision>,
}
impl Cascade {
    pub const DEVICE: u8 = 3;
    /// So many `signers` sign the removals without room in turn. The message has `size` changes beside the far line.
    pub fn new(places: usize, signers: usize, size: usize) -> Self {
        let test_keys = |from: usize, count: usize| -> Vec<DeviceIdentity> {
            let numbers = (from..from + count).map(|number| number as u32);
            numbers.map(DeviceIdentity::from_test_number).collect()
        };
        fn push(line: &mut Vec<Revision>, next: impl FnOnce(&Revision) -> Revision) {
            let new = next(line.last().unwrap());
            line.push(new);
        }
        let first = device(OWNER);
        let (victim, spare) = (device(OTHER), device(SPARE));
        let signing = test_keys(2_000, signers);
        // The keys which are taken out, and those which carry the list on.
        let (keys, carriers) = (test_keys(0, places), test_keys(1_000, places + 1));
        let mut history = vec![genesis()];
        push(&mut history, |at| joined(at, &first, &victim));
        for new in &signing {
            push(&mut history, |at| joined(at, &first, new));
        }
        // Each one was let in by the one before it, so none of them belongs to a member.
        let mut by = &first;
        for new in &keys {
            push(&mut history, |at| joined(at, by, new));
            if by.public_key() != first.public_key() {
                push(&mut history, |at| without(at, &first, by));
            }
            by = new;
        }
        push(&mut history, |at| joined(at, by, &carriers[0]));
        push(&mut history, |at| without(at, &first, by));
        let parting = history.last().unwrap().clone();
        push(&mut history, |at| joined(at, &first, &device(Self::DEVICE)));
        let mut on = vec![history.last().unwrap().clone()];
        let mut beside = Vec::new();
        for (place, key) in keys.iter().enumerate() {
            let (carrier, next) = (&carriers[place], &carriers[place + 1]);
            push(&mut on, |at| joined(at, carrier, key));
            beside.push(joined(on.last().unwrap(), key, &spare));
            push(&mut on, |at| joined(at, carrier, next));
            if place > 0 {
                push(&mut on, |at| without(at, next, &keys[place - 1]));
            }
            push(&mut on, |at| without(at, next, carrier));
        }
        on.remove(0);
        // Each signer has a removal in the near line, which leaves too little of its room for any in the far one.
        let members = on.last().unwrap().body().members.len();
        let half = MAX_GROUP_DEVICES * MAX_CHAIN_REVISIONS / members.max(MAX_GROUP_DEVICES) / 2;
        let mut near = detour(&parting, OWNER, 40, half);
        near.insert(0, parting.clone());
        let tip = near.last().unwrap().clone();
        near.extend(signing.iter().map(|by| without(&tip, by, &victim)));
        let mut far = vec![parting];
        far.extend(detour(&far[0], OWNER, 41, half));
        for (place, key) in keys.iter().enumerate() {
            push(&mut far, |at| joined(at, &first, key));
            push(&mut far, |at| without(at, &signing[place % signers], key));
        }
        beside.extend(near.drain(1..));
        beside.extend(on);
        far.remove(0);
        let rest = size.checked_sub(beside.len()).unwrap();
        beside.extend((0..rest).map(|number| numbered(&tip, OWNER, OTHER, number)));
        Self {
            history,
            far,
            beside,
        }
    }
}
/// As many removals of `gone` by `by` as fit into one message with many changes which `gone` has signed.
pub(crate) fn full_room(base: &Revision, by: u8, gone: u8, differ: Differ) -> Vec<Revision> {
    let parts = if differ == Differ::InParent { 3 } else { 2 };
    let count = MAX_CHAIN_REVISIONS / parts - 2;
    let mut all = Vec::new();
    if differ == Differ::BesideReturn {
        all.push(remove(base, by, gone));
        all.push(join(&all[0], by, gone, true));
    }
    all.extend(detour(all.last().unwrap_or(base), gone, 40, count));
    let mut tip = match differ {
        Differ::BesideReturn => base,
        _ => all.last().unwrap(),
    }
    .clone();
    for number in 0..count {
        all.push(match differ {
            Differ::InParent => remove(&tip, by, gone),
            _ => numbered(&tip, by, gone, number),
        });
        if differ == Differ::InParent {
            tip = match number % 2 {
                0 => join(&tip, by, 41, false),
                _ => remove(&tip, by, 41),
            };
            all.push(tip.clone());
        }
    }
    all
}
/// More than anything here needs, and far less than if each removal were compared with each change by a walk, or judged
/// from the start wherever a device stops.
pub(crate) const FEW_STEPS: u64 = 30_000_000;
/// Two keys of one owner fill a room with removals of one by the other. That must not keep a device busy.
#[test]
fn a_room_full_of_removals_is_judged_in_few_steps() {
    let _serial = serial();
    for differ in [Differ::InNotice, Differ::InParent, Differ::BesideReturn] {
        let history = start();
        let base = history.last().unwrap();
        let directory = profile();
        let mut store = create(directory.path(), &history).unwrap();
        // They keep the device where it is.
        let ways = [50, 51].map(|new| join(base, THIEF, new, false));
        store.append(&ways).unwrap();
        let many = full_room(base, THIEF, FRIEND, differ);
        let own = remove(base, OWNER, THIEF);
        for changes in [&many[..], &[own], &[join(base, OTHER, 60, false)]] {
            let (done, _) = chain::steps::at_most(FEW_STEPS, || store.append(changes));
            done.unwrap();
            // The command tries what the removal would come to.
            let (removal, _) = chain::steps::at_most(FEW_STEPS, || {
                change::removal(&store, &device(OWNER), key(OTHER))
            });
            assert!(!removal.unwrap().trusted.contains(&key(OTHER)));
        }
        assert!(store.revoked().unwrap().removals.len() > 300);
        assert!(!trusts(&store, FRIEND) && !trusts(&store, THIEF));
        drop(store);
        let (opened, _) = chain::steps::at_most(FEW_STEPS, || open(directory.path()));
        opened.unwrap();
    }
}

/// A device stops very many times on its way, and judges very many removals each time, which are far away from it.
#[test]
fn many_removals_are_judged_at_many_stops_in_few_steps() {
    let _serial = serial();
    let mut history = start();
    let early = history.last().unwrap().clone();
    // The removals are on another branch.
    history.extend(detour(&early, OWNER, NEW, 2));
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    let line = detour(&early, THIEF, 40, 900);
    store.append(&line).unwrap();
    let mut head = history.last().unwrap().clone();
    for turn in 0..2 {
        let first = 220 * turn as u32;
        let mut changes = stops(&head, THIEF, first..first + 220);
        head = changes.last().unwrap().clone();
        let more = MAX_CHAIN_REVISIONS - changes.len();
        let removals =
            (0..more).map(|n| numbered(line.last().unwrap(), THIEF, FRIEND, turn * more + n));
        changes.extend(removals);
        let (done, _) = chain::steps::at_most(FEW_STEPS, || store.append(&changes));
        done.unwrap();
        assert_eq!(store.head(), Ok(id_of(&head)));
        assert!(!trusts(&store, FRIEND));
    }
}

/// Two keys let each other in and take each other out, and say each time that they have known the end of that line. All these
/// notices keep the same line, which must not be walked again for each of them.
#[test]
fn many_notices_which_name_one_change_are_judged_in_few_steps() {
    let _serial = serial();
    let history = start();
    let base = history.last().unwrap();
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    // They keep the device where it is.
    let ways = [50, 51].map(|new| join(base, OWNER, new, false));
    store.append(&ways).unwrap();
    let (mut here, mut next) = (40, 41);
    let mut line = vec![join(base, THIEF, here, true)];
    let mut came = vec![(here, line[0].clone())];
    while line.len() < 150 {
        line.push(join(line.last().unwrap(), here, next, true));
        came.push((next, line.last().unwrap().clone()));
        line.push(remove(line.last().unwrap(), next, here));
        (here, next) = (next, here);
    }
    let last = line.last().unwrap();
    let notices: Vec<LeaveNotice> = (came.iter())
        .map(|(gone, admitted)| leaves(*gone, admitted, last))
        .collect();
    store.append_with(&[], &line, &notices[..1]).unwrap();
    // A walk for each of them would take more than 25,000.
    let (done, _) = chain::steps::at_most(12_000, || store.depart(&notices[1..]));
    done.unwrap();
    let left = &store.revoked().unwrap().left;
    assert_eq!(left.len(), notices.len());
    assert!(left.values().all(|known| *known == Some(id_of(last))));
}

/// Signs the removal of `gone` as the program does, and stores it. Returns the place which it was signed for.
pub(super) fn takes_out(store: &mut MembershipStore, gone: u8) -> RevisionId {
    let removal = change::removal(store, &device(OWNER), key(gone)).unwrap();
    store.append(&removal.revisions).unwrap();
    assert!(!trusts(store, gone));
    removal.parent
}

/// Another key of the thief has shown a change by the thief, which only a removal by a former member rules out. When
/// the next one is a former member as well, there is no room for that removal. A message which brings this about is
/// refused, but the user must be able to remove a hostile member all the same.
#[test]
fn what_others_could_follow_next_does_not_stop_an_own_removal() {
    let _serial = serial();
    let key_of_thief = 5;
    let mut history = vec![genesis()];
    for new in [OTHER, THIEF, SPARE] {
        history.push(join(history.last().unwrap(), OWNER, new, true));
    }
    let base = history.last().unwrap().clone();
    history.push(join(&base, THIEF, key_of_thief, true));
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    let mut by_other = detour(&base, OTHER, 30, 2);
    by_other.push(remove(&by_other[1], OTHER, THIEF));
    store.append_with(&[], &by_other, &[]).unwrap();
    // As much as there is room for.
    let first = join(&base, SPARE, 24, false);
    let mut full: Vec<_> = (1..MAX_CHAIN_REVISIONS)
        .map(|number| numbered(&first, SPARE, 24, number))
        .collect();
    full.extend((100..170).map(|new| join(&base, SPARE, new, false)));
    full.push(first);
    store.append_with(&[], &full, &[]).unwrap();
    for gone in [THIEF, SPARE] {
        history.push(remove(history.last().unwrap(), OWNER, gone));
    }
    let tip = join(history.last().unwrap(), key_of_thief, FRIEND, true);
    history.push(tip.clone());
    store.append(&history).unwrap();
    let ways = [25, 26].map(|new| join(&tip, FRIEND, new, false));
    store.append_with(&[], &ways, &[]).unwrap();

    takes_out(&mut store, OTHER);
    assert_eq!(store.head(), Ok(id_of(&tip)));
    let own = remove(&tip, OWNER, OTHER);
    let back = join(&own, key_of_thief, THIEF, true);
    let by_thief = join(&back, THIEF, 40, true);
    let shown = [back, by_thief, join(&own, key_of_thief, 41, true)];
    store.append_with(&[], &shown, &[]).unwrap();
    assert!(!trusts(&store, THIEF) && trusts(&store, FRIEND));
    // The same if it says that it leaves.
    let said = store.append_with(&[], &[], &[leaves(FRIEND, &tip, &tip)]);
    assert_eq!(said, Err(StoreError::LetsBackIn));
    let by_another = remove(&own, key_of_thief, FRIEND);
    let said = store.append_with(&[], &[by_another], &[]);
    assert_eq!(said, Err(StoreError::LetsBackIn));
    assert_eq!(takes_out(&mut store, FRIEND), id_of(&own));
    assert!(!store.ids.contains(&id_of(&by_other[2])));
    for _ in 0..2 {
        assert!(!trusts(&store, THIEF) && trusts(&store, key_of_thief));
        drop(store);
        store = open(directory.path()).unwrap();
    }
    takes_out(&mut store, key_of_thief);
    assert_eq!(store.trusted_members(), Ok(BTreeSet::from([key(OWNER)])));
}

/// The largest name and labels, and as many notices as the rules let through, although they mean nothing.
fn largest(mut body: RevisionBody) -> RevisionBody {
    body.name = "n".repeat(MAX_GROUP_NAME_BYTES);
    for member in &mut body.members {
        member.label = "l".repeat(MAX_LABEL_BYTES);
    }
    if body.kind == RevisionKind::Remove {
        body.leave_notices = vec![LeaveNotice {
            group: GroupId([1; 32]),
            device: [2; 32],
            admitted_at: RevisionId([3; 32]),
            last_head: RevisionId([4; 32]),
            signature: [5; 64],
        }];
    }
    body
}
fn largest_genesis() -> Revision {
    sign(largest(genesis().body().clone()))
}
fn largest_join(parent: &Revision, by: u8, new: u8) -> Revision {
    let group = parent.body().group_id().unwrap();
    let mut body = join(parent, by, new, true).body().clone();
    body.group = Some(group);
    sign(largest(body))
}
fn largest_removal(parent: &Revision, by: u8, gone: u8) -> Revision {
    let group = parent.body().group_id().unwrap();
    let mut body = remove(parent, by, gone).body().clone();
    body.group = Some(group);
    sign(largest(body))
}

/// A member which manages the others adds and removes a key of its own in turn, to leave no room for its
/// removal. Every change is as large as it can be.
#[test]
fn no_member_can_fill_the_history_to_stay_in_it() {
    let _serial = serial();
    let first = largest_genesis();
    let mut history = vec![first.clone()];
    let next = |history: &[Revision]| {
        let tip = history.last().unwrap();
        match history.len() {
            size @ ..32 => largest_join(tip, 1, size as u8 + 1),
            size if size % 2 == 0 => largest_removal(tip, 2, 32),
            _ => largest_join(tip, 2, 32),
        }
    };
    while history.len() <= MAX_JOIN_HEIGHT as usize {
        history.push(next(&history));
    }
    // At this height there can be no more members, since every change adds or removes one.
    let last = history.last().unwrap();
    assert_eq!(last.body().height, MAX_JOIN_HEIGHT);
    assert_eq!(last.body().members.len(), MAX_MEMBERS - 1);
    let too_late = next(&history);
    assert_eq!(too_late.body().kind, RevisionKind::Join);

    let group = first.body().group_id().unwrap();
    let directory = profile();
    let own = key(1);
    let mut store =
        MembershipStore::initialize(directory.path(), own, group, &history[..32]).unwrap();
    let whole = [&history[..], &[too_late]].concat();
    assert_eq!(
        store.append(&whole),
        Err(StoreError::Rejected(Rejection::TooLateToJoin))
    );
    let full = |store: &_| {
        let offer = change::JoinOffer::new(store, own, change::NO_RIGHTS);
        offer.unwrap().is_full()
    };
    store.append(&history).unwrap();
    assert_eq!(store.history().unwrap().len(), history.len());
    assert!(full(&store));
    // Nor do other versions of the list help.
    let mut beside = vec![largest_join(&history[30], 2, 40)];
    while beside.len() < room::MAX_BRANCH_REVISIONS {
        let tip = beside.last().unwrap();
        beside.push(match beside.len() % 2 {
            0 => largest_join(tip, 2, 40),
            _ => largest_removal(tip, 2, 40),
        });
    }
    store.append(&beside).unwrap();
    // Everybody else can still be removed, one after the other.
    let mut left: Vec<u8> = (2..=31).collect();
    let mut last = history.last().unwrap().clone();
    let mut removals = Vec::new();
    while let Some(target) = left.pop() {
        last = largest_removal(&last, 1, target);
        removals.push(last.clone());
    }
    store.append(&removals).unwrap();
    assert_eq!(store.trusted_members().unwrap(), [own].into());
    let kept = store.revisions().unwrap();
    assert_eq!(kept.len(), MAX_CHAIN_REVISIONS - 1);
    // The number is what ends it, not the size.
    let largest = kept.iter().map(|revision| revision.to_wire().len()).max();
    assert!(largest.unwrap() * MAX_CHAIN_REVISIONS <= MAX_CHAIN_BYTES);
}

/// The own offer ends where the rule does.
#[test]
fn a_device_is_offered_as_long_as_a_join_would_be_accepted() {
    let _serial = serial();
    let first = genesis();
    let line = detour(&first, OWNER, 3, MAX_JOIN_HEIGHT as usize - 1);
    let directory = profile();
    let mut store = create(directory.path(), &[&[first][..], &line].concat()).unwrap();
    let full = |store: &_| {
        let offer = change::JoinOffer::new(store, key(OWNER), change::NO_RIGHTS);
        offer.unwrap().is_full()
    };
    let last = line.last().unwrap();
    assert_eq!(last.body().height, MAX_JOIN_HEIGHT - 1);
    let last = match last.body().kind {
        RevisionKind::Join => remove(last, OWNER, 3),
        _ => join(last, OWNER, 3, false),
    };
    assert!(!full(&store));
    store.append(std::slice::from_ref(&last)).unwrap();
    assert!(full(&store));
}

/// The numbers of the tree against walks over it, on random trees, also after some of the changes were left out.
#[test]
fn numbers_say_the_same_as_walks() {
    let mut ended = [0; 2];
    for case in 1..=60 {
        let mut random = Random::new(case);
        let mut all = start();
        while all.len() < 45 {
            let parent = &all[all.len() - 1 - random.below(all.len().min(6))];
            let listed = |seed: u8| parent.body().members.iter().any(|m| m.key == key(seed));
            let signers: Vec<u8> = (1..=8).filter(|seed| listed(*seed)).collect();
            let by = signers[random.below(signers.len())];
            let who = 1 + random.below(8) as u8;
            if who == by {
                continue;
            }
            let next = match listed(who) {
                true => remove(parent, by, who),
                false => join(parent, by, who, true),
            };
            if !all.contains(&next) {
                all.push(next);
            }
        }
        let whole = judge(group(), &all).unwrap();
        let left_out = id_of(&all[all.len() / 2]);
        let part = (whole.clone()).only(|id| whole.lineage(id).all(|id| id != left_out));
        for chain in [&whole, &part] {
            let ids: Vec<RevisionId> = chain.ids().collect();
            for (one, other) in ids
                .iter()
                .flat_map(|one| ids.iter().map(move |other| (*one, *other)))
            {
                let is_before = chain.lineage(other).any(|id| id == one);
                assert_eq!(chain.is_ancestor(one, other), is_before);
                // Whether the removal ends a membership on which the one at `other` depends.
                let Some(gone) = chain.removed(one) else {
                    assert!(!chain.ends_at(other, one));
                    continue;
                };
                let known: BTreeSet<RevisionId> = chain.lineage(one).collect();
                let (mut by, mut at, mut ends) = (gone, other, false);
                while let Some(admission) = chain.admission(at, &by) {
                    ends |= by == gone && known.contains(&admission);
                    let Some(approved) = chain.approver(admission) else {
                        break;
                    };
                    (by, at) = approved;
                }
                assert_eq!(chain.ends_at(other, one), ends && !is_before);
                ended[usize::from(ends)] += 1;
            }
        }
    }
    assert!(ended.iter().all(|count| *count > 1_000), "{ended:?}");
}
