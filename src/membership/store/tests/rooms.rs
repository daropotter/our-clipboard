//! What is kept beside the followed list, if somebody has shown more than anybody keeps.
use super::removals::{InMemory, Random, trusts};
use super::*;

const OTHER: u8 = 2;
const THIEF: u8 = 3;
const FRIEND: u8 = 4;
const SPARE: u8 = 7;
const NEW: u8 = 9;

/// Four devices which all manage members.
fn start() -> Vec<Revision> {
    let mut history = vec![genesis()];
    for new in [OTHER, THIEF, FRIEND] {
        history.push(join(history.last().unwrap(), OWNER, new, true));
    }
    history
}
/// `count` changes in a line. They let in a device and take it out again.
fn detour(from: &Revision, by: u8, new: u8, count: usize) -> Vec<Revision> {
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
