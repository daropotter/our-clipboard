//! What is kept beside the followed list, if somebody has shown more than anybody keeps.
use super::removals::{InMemory, Random, trusts};
use super::*;
use crate::membership::chain::MAX_JOIN_HEIGHT;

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
