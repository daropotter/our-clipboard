//! What a device which was removed goes on signing: it neither comes back by that nor moves anybody else.
use super::removals::{InMemory, Random, permutations, trusts};
use super::*;

const OTHER: u8 = 2;
/// The device to be removed. It manages members, and has more keys of its own.
const THIEF: u8 = 3;
const FRIEND: u8 = 4;
const SPARE: u8 = 7;
const NEW: u8 = 5;

/// Four devices which all manage members.
fn start() -> Vec<Revision> {
    let mut history = vec![genesis()];
    for new in [OTHER, THIEF, FRIEND] {
        history.push(join(history.last().unwrap(), OWNER, new, true));
    }
    history
}
/// Each change follows the one before.
fn line(from: &Revision, changes: &[&dyn Fn(&Revision) -> Revision]) -> Vec<Revision> {
    let mut line: Vec<Revision> = Vec::new();
    for change in changes {
        line.push(change(line.last().unwrap_or(from)));
    }
    line
}
/// The thief lets itself in again with its other key. The list is the same afterwards.
fn own_way_back(from: &Revision) -> Vec<Revision> {
    line(
        from,
        &[
            &|tip| join(tip, THIEF, SPARE, true),
            &|tip| remove(tip, SPARE, THIEF),
            &|tip| join(tip, SPARE, THIEF, true),
            &|tip| remove(tip, THIEF, SPARE),
        ],
    )
}
/// A store at `ours`, which another member has removed the thief from without knowing of that change.
struct Fork {
    directory: tempfile::TempDir,
    store: MembershipStore,
    ours: Revision,
    removal: Revision,
}
fn fork() -> Fork {
    let history = start();
    let base = history.last().unwrap();
    let ours = remove(base, OWNER, FRIEND);
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    store.append(std::slice::from_ref(&ours)).unwrap();
    Fork {
        removal: remove(base, OTHER, THIEF),
        directory,
        store,
        ours,
    }
}

#[test]
fn a_removed_device_cannot_move_the_head() {
    let _serial = serial();
    type Changes<'a> = &'a dyn Fn(&Revision) -> Vec<Revision>;
    let changes: [Changes; 5] = [
        &own_way_back,
        &|tip| vec![remove(tip, THIEF, OTHER)],
        &|tip| vec![join(tip, THIEF, SPARE, true)],
        // Two at once do not stop the device either.
        &|tip| vec![remove(tip, THIEF, OTHER), join(tip, THIEF, SPARE, true)],
        // It knows nothing of the removal, and adds somebody after that change.
        &|tip| {
            line(
                tip,
                &[&|tip| join(tip, THIEF, SPARE, true), &|tip| {
                    join(tip, OTHER, NEW, false)
                }],
            )
        },
    ];
    for theirs in changes {
        let Fork {
            directory,
            mut store,
            ours,
            removal,
        } = fork();
        store.append(&[removal]).unwrap();
        let theirs = theirs(&ours);
        store.append(&theirs).unwrap();
        for _ in 0..2 {
            assert_eq!(store.head(), Ok(id_of(&ours)));
            let expected = BTreeSet::from([key(OWNER), key(OTHER)]);
            assert_eq!(store.trusted_members(), Ok(expected));
            // It is kept and reported.
            assert!(store.revisions().unwrap().contains(&theirs[0]));
            assert!(matches!(
                store.chain().unwrap().status(),
                Status::Conflict { .. }
            ));
            drop(store);
            store = open(directory.path()).unwrap();
        }
        // The others go on, although there are more versions now.
        let next = remove(&ours, OTHER, THIEF);
        store.append(std::slice::from_ref(&next)).unwrap();
        assert_eq!(store.head(), Ok(id_of(&next)));
        drop(store);
        open(directory.path()).unwrap();
    }
}

/// The change came first, or at the same time. Then it counts, but not for the thief itself.
#[test]
fn a_device_which_has_let_itself_in_again_is_out_when_the_removal_arrives() {
    let _serial = serial();
    for together in [false, true] {
        let Fork {
            directory,
            mut store,
            ours,
            removal,
        } = fork();
        let back = own_way_back(&ours);
        if together {
            store
                .append(&[&back[..], std::slice::from_ref(&removal)].concat())
                .unwrap();
        } else {
            store.append(&back).unwrap();
            assert!(trusts(&store, THIEF));
            store.append(std::slice::from_ref(&removal)).unwrap();
        }
        let tip = back.last().unwrap();
        assert_eq!(store.head(), Ok(id_of(tip)));
        assert!(!trusts(&store, THIEF) && trusts(&store, OTHER));
        // Only a member which does not owe its own place to the thief can let it in.
        let pairing = [remove(tip, OTHER, THIEF)];
        let pairing = [&pairing[..], &[join(&pairing[0], OTHER, THIEF, true)]].concat();
        store.append(&pairing).unwrap();
        assert!(trusts(&store, THIEF));
        // From then on it is a member like any other, and may change the list.
        let later = join(&pairing[1], THIEF, NEW, false);
        store.append(std::slice::from_ref(&later)).unwrap();
        assert_eq!(store.head(), Ok(id_of(&later)));
        drop(store);
        assert!(trusts(&open(directory.path()).unwrap(), THIEF));
    }
}

/// A key which it had added in time stays a member. It cannot bring the thief back, whoever adds that.
#[test]
fn a_device_which_the_removed_one_has_added_cannot_bring_it_back() {
    let _serial = serial();
    let Fork {
        directory,
        mut store,
        ours,
        removal,
    } = fork();
    let added = line(
        &ours,
        &[&|tip| join(tip, THIEF, SPARE, true), &|tip| {
            join(tip, SPARE, NEW, true)
        }],
    );
    store.append(&added).unwrap();
    store.append(&[removal]).unwrap();
    assert!(!trusts(&store, THIEF) && trusts(&store, SPARE) && trusts(&store, NEW));
    let back = line(
        &added[1],
        &[&|tip| remove(tip, OWNER, THIEF), &|tip| {
            join(tip, NEW, THIEF, true)
        }],
    );
    store.append(&back).unwrap();
    assert_eq!(store.head(), Ok(id_of(&back[1])));
    assert!(!trusts(&store, THIEF));
    // Once an independent member has paired that key itself, it counts like any other.
    let again = line(
        &back[1],
        &[
            &|tip| remove(tip, OTHER, NEW),
            &|tip| remove(tip, OTHER, THIEF),
            &|tip| join(tip, OTHER, NEW, true),
            &|tip| join(tip, NEW, THIEF, true),
        ],
    );
    store.append(&again).unwrap();
    assert!(trusts(&store, THIEF));
    drop(store);
    assert!(trusts(&open(directory.path()).unwrap(), THIEF));
}

/// A removal which could not be kept judges the same.
#[test]
fn a_removed_device_does_not_come_back_without_room_for_its_removal() {
    let _serial = serial();
    let Fork {
        directory,
        mut store,
        ours,
        removal,
    } = fork();
    let spare = join(&ours, THIEF, SPARE, true);
    store.append(std::slice::from_ref(&spare)).unwrap();
    let others: Vec<_> = (10..16)
        .map(|new| join(&genesis(), OWNER, new, false))
        .collect();
    store.append(&others).unwrap();
    // There is room for one more branch, but not for two.
    let kept = store.append(&[removal.clone(), join(&genesis(), OWNER, 16, false)]);
    assert_eq!(kept, Err(E::TooManyBranches));
    assert!(!store.revisions().unwrap().contains(&removal));
    // There is room for this one, but it is not followed.
    let saved = fs::read(database(directory.path())).unwrap();
    let theirs = remove(&spare, THIEF, OTHER);
    store.append(&[theirs]).unwrap();
    assert_eq!(store.head(), Ok(id_of(&spare)));
    assert!(!trusts(&store, THIEF) && trusts(&store, OTHER));
    drop(store);
    fs::write(database(directory.path()), saved).unwrap();
    let mut store = open(directory.path()).unwrap();
    assert_eq!(store.head(), Ok(id_of(&spare)));
    assert!(!trusts(&store, THIEF) && trusts(&store, OTHER));
    let back = line(
        &spare,
        &[&|tip| remove(tip, SPARE, THIEF), &|tip| {
            join(tip, SPARE, THIEF, true)
        }],
    );
    store.append(&back).unwrap();
    assert_eq!(store.head(), Ok(id_of(&back[1])));
    assert!(!trusts(&store, THIEF));
    drop(store);
    let mut store = open(directory.path()).unwrap();
    assert!(!trusts(&store, THIEF));
    let paired = line(
        &back[1],
        &[&|tip| remove(tip, OTHER, THIEF), &|tip| {
            join(tip, OTHER, THIEF, true)
        }],
    );
    store.append(&paired).unwrap();
    assert!(trusts(&store, THIEF));
}

/// The thief shows as many changes after the common head as it can. The members which have not seen them go
/// on, and this device has to follow them.
#[test]
fn changes_which_nobody_follows_leave_room_for_the_next_one_of_the_members() {
    let _serial = serial();
    let history = start();
    let base = history.last().unwrap();
    let removal = remove(base, OTHER, THIEF);
    let next = join(&removal, FRIEND, NEW, false);
    let siblings: Vec<_> = (10..18).map(|new| join(base, THIEF, new, false)).collect();
    // Also other versions from before, of which some of the room is taken.
    let elsewhere = |new| join(&genesis(), OWNER, new, false);
    let mixed: Vec<_> = (20..25)
        .map(elsewhere)
        .chain(siblings[..2].to_vec())
        .collect();
    for theirs in [&siblings[..7], &mixed] {
        let directory = profile();
        let mut store = create(directory.path(), &history).unwrap();
        store.append(theirs).unwrap();
        let entries = store.entries();
        assert_eq!(store.append(&[elsewhere(30)]), Err(E::TooManyBranches));
        assert_eq!(store.entries(), entries);
        for change in [&removal, &next] {
            store.append(std::slice::from_ref(change)).unwrap();
            assert_eq!(store.head(), Ok(id_of(change)));
            assert!(!trusts(&store, THIEF));
            drop(store);
            store = open(directory.path()).unwrap();
        }
    }
    // The last one finds no room.
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    assert_eq!(store.append(&siblings), Err(E::TooManyBranches));
    store.append(&siblings[..7]).unwrap();
    let entries = store.entries();
    assert_eq!(store.append(&siblings[7..]), Err(E::TooManyBranches));
    assert_eq!(store.entries(), entries);

    // An earlier version has kept it.
    let head = store.head;
    store
        .commit(&siblings[7..], head, Revoked::default())
        .unwrap();
    drop(store);
    let mut store = open(directory.path()).unwrap();
    assert_eq!(
        store.append(&[elsewhere(30)]),
        Err(E::TooManyBranches),
        "not even more"
    );
    for change in [removal, next] {
        store.append(std::slice::from_ref(&change)).unwrap();
        assert_eq!(store.head(), Ok(id_of(&change)));
        assert!(!trusts(&store, THIEF));
        drop(store);
        store = open(directory.path()).unwrap();
    }
}

/// The device stands before two changes. The removal says which of them is by a removed device, and is not
/// kept. The store has to agree with that when it is opened.
#[test]
fn a_removal_without_room_can_leave_only_one_way_on() {
    let _serial = serial();
    let Fork {
        directory,
        mut store,
        ours,
        removal,
    } = fork();
    let good = join(&ours, OTHER, NEW, false);
    store
        .append(&[join(&ours, THIEF, SPARE, true), good.clone()])
        .unwrap();
    let others: Vec<_> = (10..15)
        .map(|new| join(&genesis(), OWNER, new, false))
        .collect();
    store.append(&others).unwrap();
    assert_eq!(store.head(), Ok(id_of(&ours)));
    // Once the good one is followed there is room for one more branch, but not for two.
    let two = [removal.clone(), join(&genesis(), OWNER, 15, false)];
    assert_eq!(store.append(&two), Err(E::TooManyBranches));
    assert!(!store.revisions().unwrap().contains(&removal));
    for _ in 0..2 {
        assert_eq!(store.head(), Ok(id_of(&good)));
        assert!(!trusts(&store, THIEF) && trusts(&store, NEW));
        drop(store);
        store = open(directory.path()).unwrap();
    }
}

/// The way which is left ends that membership in the list itself. So nothing remains to be written down but the
/// new head, and without that the device would be trusted as before.
#[test]
fn a_removal_without_room_can_only_move_the_head() {
    let _serial = serial();
    let history = start();
    let base = history.last().unwrap();
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    let siblings: Vec<_> = (10..16).map(|new| join(base, THIEF, new, false)).collect();
    store.append(&siblings).unwrap();
    // A removal by a device which is no member here yet, so it has no effect before this way is followed.
    let good = join(base, FRIEND, NEW, true);
    let without = remove(&good, NEW, THIEF);
    store.append(&[good, without.clone()]).unwrap();
    assert_eq!(store.head(), Ok(id_of(base)));
    assert!(trusts(&store, THIEF));
    let removal = remove(base, OTHER, THIEF);
    assert_eq!(store.append(&[removal]), Err(E::TooManyBranches));
    for _ in 0..2 {
        assert_eq!(store.head(), Ok(id_of(&without)));
        assert!(!trusts(&store, THIEF) && trusts(&store, NEW));
        drop(store);
        store = open(directory.path()).unwrap();
    }
}

/// The removal follows this change, so whoever has signed it has accepted the change.
#[test]
fn a_change_on_which_the_removal_builds_is_no_reason_to_stay_behind() {
    let _serial = serial();
    let Fork {
        directory: _directory,
        mut store,
        ours,
        ..
    } = fork();
    let theirs = line(
        &ours,
        &[&|tip| join(tip, THIEF, NEW, false), &|tip| {
            remove(tip, OTHER, THIEF)
        }],
    );
    let beside = remove(&ours, OWNER, OTHER);
    store
        .append(&[&theirs[..], std::slice::from_ref(&beside)].concat())
        .unwrap();
    // Two ways on, and none of them is by a device which was out. Nobody chooses.
    assert_eq!(store.head(), Ok(id_of(&ours)));
    assert!(!trusts(&store, THIEF));
}

/// The removed device has added another one, and all know that. On its own branch that one cannot pair it again
/// against a removal on another branch, whether the remover had it in the list or not. Once the removal is in the
/// own history, the member list alone decides, and nobody is removed a second time.
#[test]
fn who_can_pair_a_removed_device_again_depends_on_where_the_removal_is() {
    let _serial = serial();
    let start = start();
    let known = join(start.last().unwrap(), THIEF, SPARE, true);
    for remover_knew in [true, false] {
        for approver in [SPARE, OWNER] {
            let base = if remover_knew {
                &known
            } else {
                start.last().unwrap()
            };
            let removal = remove(base, OTHER, THIEF);
            let ours = line(
                &known,
                &[&|tip| remove(tip, OWNER, THIEF), &|tip| {
                    join(tip, approver, THIEF, false)
                }],
            );
            let directory = profile();
            let mut store = create(directory.path(), &start).unwrap();
            store.append(std::slice::from_ref(&known)).unwrap();
            store.append(&ours).unwrap();
            store.append(&[removal]).unwrap();
            assert_eq!(store.head(), Ok(id_of(&ours[1])));
            assert_eq!(trusts(&store, THIEF), approver == OWNER);
            assert!(trusts(&store, SPARE));
        }
    }

    // The removal is applied before the head can go on to it.
    let directory = profile();
    let mut store = create(directory.path(), &start).unwrap();
    store.append(std::slice::from_ref(&known)).unwrap();
    let removal = remove(&known, OWNER, THIEF);
    let beside = join(&known, FRIEND, NEW, false);
    store.append(&[beside, removal.clone()]).unwrap();
    assert_eq!(store.head(), Ok(id_of(&known)));
    assert!(!trusts(&store, THIEF));
    let without_friend = remove(&removal, OTHER, FRIEND);
    let back = join(&without_friend, SPARE, THIEF, false);
    store.append(&[without_friend, back.clone()]).unwrap();
    assert_eq!(store.head(), Ok(id_of(&back)));
    assert!(trusts(&store, THIEF) && !trusts(&store, FRIEND));
    let in_force = &store.revoked().unwrap().removals;
    assert!(in_force.contains(&id_of(&removal)));
    drop(store);
    assert!(trusts(&open(directory.path()).unwrap(), THIEF));
}

/// The thief has let another device in, and the removal builds on that. First there is no room for them. Once
/// they are kept, the removal is judged by what it says, and not any more by what was written down for it.
#[test]
fn a_removal_which_is_kept_later_does_not_speak_against_what_it_builds_on() {
    let _serial = serial();
    let history = start();
    let base = history.last().unwrap();
    let theirs = join(base, THIEF, SPARE, true);
    let removal = remove(&theirs, OTHER, THIEF);
    let siblings: Vec<_> = (10..17).map(|new| join(base, OWNER, new, false)).collect();
    let change = [theirs.clone(), removal.clone()];
    // All at once, or each time as much as there is of it.
    for steps in [vec![&change[..]], vec![&change[..1], &change[1..]]] {
        let directory = profile();
        let mut store = create(directory.path(), &history).unwrap();
        let all = [&change[..], &siblings[..]].concat();
        assert_eq!(store.append(&all), Err(E::TooManyBranches));
        assert_eq!(store.head(), Ok(id_of(base)));
        assert!(!trusts(&store, THIEF));
        let mut entries = store.entries().unwrap();
        for step in steps {
            store.append(step).unwrap();
            assert!(!trusts(&store, THIEF));
            assert!(
                store.entries().unwrap() > entries,
                "a session has to notice it"
            );
            entries = store.entries().unwrap();
        }
        assert_eq!(store.head(), Ok(id_of(&removal)));
        assert!(store.revoked().unwrap().unkept.is_empty());
        // The removal is in the own history now, so it already acts through the member list.
        let back = join(&removal, SPARE, THIEF, false);
        store.append(std::slice::from_ref(&back)).unwrap();
        drop(store);
        let store = open(directory.path()).unwrap();
        assert_eq!(store.head(), Ok(id_of(&back)));
        assert!(trusts(&store, THIEF));
    }
    // With another way on beside it nobody chooses, as if this device had never heard of the removal before.
    let three = [&change[..], &siblings[..1]].concat();
    for heard in [false, true] {
        let directory = profile();
        let mut store = create(directory.path(), &history).unwrap();
        if heard {
            let all = [&change[..], &siblings[..]].concat();
            assert_eq!(store.append(&all), Err(E::TooManyBranches));
        }
        store.append(&three).unwrap();
        assert_eq!(store.head(), Ok(id_of(base)), "{heard}");
        assert!(!trusts(&store, THIEF));
    }
}

/// There is still no room for the removal itself, but by now for the change on which it builds. It does not
/// matter whether its signer has been removed since then.
#[test]
fn a_removal_without_room_is_judged_by_all_that_is_kept_of_its_history() {
    let _serial = serial();
    let history = start();
    let base = history.last().unwrap();
    let theirs = join(base, THIEF, SPARE, true);
    let removal = remove(&theirs, OTHER, THIEF);
    let without_signer = remove(&history[history.len() - 2], OWNER, OTHER);
    let elsewhere: Vec<_> = (10..18)
        .map(|new| join(&genesis(), OWNER, new, false))
        .collect();
    for signer_out in [false, true] {
        let directory = profile();
        let mut store = create(directory.path(), &history).unwrap();
        let all = [&[theirs.clone(), removal.clone()], &elsewhere[..]].concat();
        assert_eq!(store.append(&all), Err(E::TooManyBranches));
        store.append(std::slice::from_ref(&theirs)).unwrap();
        assert_eq!(
            store.head(),
            Ok(id_of(base)),
            "nobody knows yet what it builds on"
        );
        let mut others = elsewhere[..6].to_vec();
        if signer_out {
            others[0] = without_signer.clone();
        }
        store.append(&others).unwrap();
        assert_eq!(trusts(&store, OTHER), !signer_out);
        assert_eq!(store.head(), Ok(id_of(base)));
        let too_many = [std::slice::from_ref(&removal), &elsewhere[6..]].concat();
        assert_eq!(store.append(&too_many), Err(E::TooManyBranches));
        for _ in 0..2 {
            assert_eq!(store.head(), Ok(id_of(&theirs)));
            assert!(!trusts(&store, THIEF) && trusts(&store, SPARE));
            assert_eq!(trusts(&store, OTHER), !signer_out);
            assert_eq!(store.revoked().unwrap().unkept.len(), 1);
            drop(store);
            store = open(directory.path()).unwrap();
        }
    }
}

/// The history of a peer finds room, but not the removal beside it, which is offered again. This device could go
/// two ways then, and nobody chooses.
#[test]
fn a_removal_offered_again_beside_a_history_leaves_both_ways_open() {
    let _serial = serial();
    let history = start();
    let base = history.last().unwrap();
    let theirs = join(base, THIEF, SPARE, true);
    let removal = remove(&theirs, OTHER, THIEF);
    let way = join(base, OWNER, NEW, false);
    let elsewhere: Vec<_> = (10..18)
        .map(|new| join(&genesis(), OWNER, new, false))
        .collect();
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    let all = [&[theirs.clone(), removal.clone()], &elsewhere[..]].concat();
    assert_eq!(store.append(&all), Err(E::TooManyBranches));
    store.append(&[theirs]).unwrap();
    store.append(&elsewhere[..5]).unwrap();
    let beside = [std::slice::from_ref(&removal), &elsewhere[5..]].concat();
    store
        .append_with(std::slice::from_ref(&way), &beside)
        .unwrap();
    assert!(store.revisions().unwrap().contains(&way));
    assert!(!store.revisions().unwrap().contains(&removal));
    for _ in 0..2 {
        assert_eq!(store.head(), Ok(id_of(base)));
        assert!(!trusts(&store, THIEF));
        drop(store);
        store = open(directory.path()).unwrap();
    }
}

/// The history has to be complete without what comes beside it, because it can be kept alone.
#[test]
fn a_history_with_a_gap_is_refused_whatever_comes_beside_it() {
    let _serial = serial();
    let history = start();
    let base = history.last().unwrap();
    let before = join(base, OWNER, NEW, false);
    let after = join(&before, OWNER, 20, false);
    let others: Vec<_> = (10..18)
        .map(|new| join(&genesis(), OWNER, new, false))
        .collect();
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    let entries = store.entries();
    // With room for all of them, and for the history only.
    for more in [&others[..0], &others[..]] {
        let beside = [std::slice::from_ref(&before), more].concat();
        let refused = store.append_with(std::slice::from_ref(&after), &beside);
        assert_eq!(refused, Err(E::MissingParents));
        assert_eq!(store.entries(), entries);
        // Without a gap it is kept in both cases.
        let directory = profile();
        let mut store = create(directory.path(), &history).unwrap();
        let whole = [before.clone(), after.clone()];
        store.append_with(&whole, more).unwrap();
        assert_eq!(store.head(), Ok(id_of(&after)));
    }
}

/// Another removal says nothing about the one for which there was no room. Here the thief has let in the
/// device which signs it.
#[test]
fn a_removal_without_room_is_not_replaced_by_another_one() {
    let _serial = serial();
    let history = start();
    let base = history.last().unwrap();
    let siblings: Vec<_> = (10..18).map(|new| join(base, OWNER, new, false)).collect();
    let removal = remove(base, OTHER, THIEF);
    let theirs = join(base, THIEF, SPARE, true);
    let own = remove(&theirs, SPARE, THIEF);
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    let all = [std::slice::from_ref(&removal), &siblings[..]].concat();
    assert_eq!(store.append(&all), Err(E::TooManyBranches));
    store.append(&[theirs, own]).unwrap();
    for _ in 0..2 {
        assert_eq!(store.head(), Ok(id_of(base)));
        assert!(!trusts(&store, THIEF) && !trusts(&store, SPARE));
        drop(store);
        store = open(directory.path()).unwrap();
    }
}

/// It was accepted. So it stays in force, although its signer is removed before there is room for it.
#[test]
fn a_removal_which_is_kept_later_outlasts_its_signer() {
    let _serial = serial();
    let history = start();
    let base = history.last().unwrap();
    let siblings: Vec<_> = (10..18).map(|new| join(base, OWNER, new, false)).collect();
    let removal = remove(base, OTHER, THIEF);
    let next = remove(base, OWNER, OTHER);
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    let all = [std::slice::from_ref(&removal), &siblings[..]].concat();
    assert_eq!(store.append(&all), Err(E::TooManyBranches));
    store.append(std::slice::from_ref(&next)).unwrap();
    assert_eq!(store.head(), Ok(id_of(&next)));
    // Together with something else by the thief, which would be the only way on.
    let theirs = join(&next, THIEF, SPARE, true);
    store.append(&[theirs, removal.clone()]).unwrap();
    for _ in 0..2 {
        assert_eq!(store.head(), Ok(id_of(&next)));
        assert!(!trusts(&store, THIEF) && !trusts(&store, SPARE));
        assert!(store.revoked().unwrap().removals.contains(&id_of(&removal)));
        drop(store);
        store = open(directory.path()).unwrap();
    }
}

/// Ten removals of one device, each after another pairing, and all of them after a change by that device. Once
/// there is room for them, none of them speaks against that change.
#[test]
fn each_of_many_removals_of_one_device_can_be_kept_later() {
    let _serial = serial();
    let history = start();
    let base = history.last().unwrap();
    let mut theirs = vec![join(base, THIEF, SPARE, true)];
    for _ in 0..10 {
        theirs.push(remove(theirs.last().unwrap(), OTHER, THIEF));
        theirs.push(join(theirs.last().unwrap(), OTHER, THIEF, true));
    }
    theirs.pop();
    let siblings: Vec<_> = (10..18).map(|new| join(base, OWNER, new, false)).collect();
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    let all = [&theirs[..], &siblings[..]].concat();
    assert_eq!(store.append(&all), Err(E::TooManyBranches));
    assert_eq!(store.revoked().unwrap().unkept.len(), 10);
    let entries = store.entries();
    drop(store);
    let mut store = open(directory.path()).unwrap();
    assert_eq!(store.append(&all), Err(E::TooManyBranches));
    assert_eq!(store.entries(), entries);
    store.append(&theirs).unwrap();
    assert_eq!(store.head(), Ok(id_of(theirs.last().unwrap())));
    assert!(store.revoked().unwrap().unkept.is_empty());
    assert!(!trusts(&store, THIEF));
}

/// Whoever may remove can sign as many removals as it likes. More than a store can hold are not named.
#[test]
fn the_number_of_named_removals_is_limited() {
    let history = start();
    let base = history.last().unwrap();
    let removal = remove(base, OTHER, THIEF);
    let kept: BTreeSet<_> = history.iter().map(id_of).collect();
    let all = [&history[..], std::slice::from_ref(&removal)].concat();
    let chain = judge(group(), &all).unwrap();
    for (before, named) in [(MAX_REVISIONS - 1, true), (MAX_REVISIONS, false)] {
        let other = |number: usize| {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&number.to_be_bytes());
            RevisionId(id)
        };
        let revoked = Revoked {
            removals: [id_of(&removal)].into(),
            unkept: (0..before)
                .map(|number| Unkept {
                    gone: key(FRIEND),
                    known: id_of(base),
                    removal: other(number),
                })
                .collect(),
        };
        let mut after = chain.as_kept(&revoked, &kept);
        assert_eq!(after.unkept.len(), before + 1);
        let new = after.unkept.iter().find(|unkept| unkept.gone == key(THIEF));
        let expected = if named { &removal } else { base };
        assert_eq!(new.unwrap().removal, id_of(expected));
        // It counts in both cases, and once.
        assert!(
            !chain
                .trusted_members(id_of(base), &after)
                .contains(&key(THIEF))
        );
        after.removals.insert(id_of(&removal));
        assert_eq!(chain.as_kept(&after, &kept).unkept, after.unkept);
    }
}

/// The same if there is no room for the removal. It is not known any more then, but on what it was built is.
#[test]
fn a_change_on_which_a_removal_without_room_builds_is_no_reason_either() {
    let _serial = serial();
    let Fork {
        directory,
        mut store,
        ours,
        ..
    } = fork();
    let theirs = join(&ours, THIEF, NEW, false);
    let beside = join(&ours, OTHER, SPARE, false);
    store.append(&[theirs.clone(), beside]).unwrap();
    let others: Vec<_> = (10..15)
        .map(|new| join(&genesis(), OWNER, new, false))
        .collect();
    store.append(&others).unwrap();
    // It follows a head, so there is room for one more, but not for two.
    let known = join(&theirs, OTHER, 20, false);
    let removal = remove(&known, OTHER, THIEF);
    let sibling = join(&theirs, OTHER, 21, false);
    assert_eq!(
        store.append(&[known, removal, sibling]),
        Err(E::TooManyBranches)
    );
    for _ in 0..2 {
        assert_eq!(store.head(), Ok(id_of(&ours)));
        assert!(!trusts(&store, THIEF));
        drop(store);
        store = open(directory.path()).unwrap();
    }
}

/// It was removed, paired again, and removed once more. If only that last removal is not kept, there is
/// nothing which could be shown to the device: the first one is about its earlier membership.
#[test]
fn a_removal_which_was_not_kept_is_not_replaced_by_an_earlier_one() {
    let _serial = serial();
    let Fork {
        directory: _directory,
        mut store,
        ours,
        ..
    } = fork();
    let back = line(
        &ours,
        &[&|tip| remove(tip, OWNER, THIEF), &|tip| {
            join(tip, OWNER, THIEF, true)
        }],
    );
    let shown = |store: &MembershipStore| {
        let mut dismissed = store.dismissed().unwrap().into_iter();
        dismissed.find_map(|(gone, removal)| (gone == key(THIEF)).then_some(removal))
    };
    store.append(&back[..1]).unwrap();
    assert_eq!(shown(&store).as_ref(), Some(&back[0]));
    store.append(&back[1..]).unwrap();
    assert_eq!(shown(&store), None);
    store.append(&[join(&back[1], OWNER, NEW, false)]).unwrap();
    let others: Vec<_> = (10..17)
        .map(|new| join(&genesis(), OWNER, new, false))
        .collect();
    store.append(&others).unwrap();
    let last = remove(&back[1], OTHER, THIEF);
    assert_eq!(store.append(&[last]), Err(E::TooManyBranches));
    assert!(!trusts(&store, THIEF));
    assert_eq!(shown(&store), None);
}

/// It was paired again elsewhere and removed once more. All which is kept of that is its first removal.
#[test]
fn a_second_removal_without_room_leaves_a_store_which_opens_again() {
    let _serial = serial();
    let Fork {
        directory,
        mut store,
        ours,
        removal,
    } = fork();
    store.append(std::slice::from_ref(&removal)).unwrap();
    let others: Vec<_> = (10..16)
        .map(|new| join(&genesis(), OWNER, new, false))
        .collect();
    store.append(&others).unwrap();
    let back = join(&removal, OTHER, THIEF, true);
    let again = remove(&back, OTHER, THIEF);
    let beside = join(&removal, OTHER, NEW, false);
    assert_eq!(
        store.append(&[back, again, beside]),
        Err(E::TooManyBranches)
    );
    assert_eq!(store.revoked().unwrap().unkept.len(), 1);
    drop(store);
    let store = open(directory.path()).unwrap();
    assert_eq!(store.head(), Ok(id_of(&ours)));
    assert!(!trusts(&store, THIEF));
}

/// Two ways on are known, and then one of them turns out to be by a removed device.
#[test]
fn a_removal_can_leave_only_one_way_on() {
    let _serial = serial();
    let Fork {
        directory,
        mut store,
        ours,
        removal,
    } = fork();
    let theirs = join(&ours, THIEF, SPARE, true);
    let good = line(
        &ours,
        &[&|tip| join(tip, OTHER, NEW, false), &|tip| {
            remove(tip, OTHER, NEW)
        }],
    );
    for order in permutations(&[theirs, good[0].clone(), good[1].clone(), removal.clone()]) {
        let portion = [&order[..3], &order[3..]];
        // Only orders in which the removal comes last and by itself start with an undecided device.
        if portion[1][0] != removal {
            continue;
        }
        let undecided = profile();
        let mut other = create(undecided.path(), &start()).unwrap();
        other.append(std::slice::from_ref(&ours)).unwrap();
        other.append(portion[0]).unwrap();
        assert_eq!(other.head(), Ok(id_of(&ours)));
        other.append(portion[1]).unwrap();
        assert_eq!(other.head(), Ok(id_of(&good[1])));
        drop(other);
        open(undecided.path()).unwrap();
        store.append(&order).unwrap();
        assert!(!trusts(&store, THIEF));
    }
    drop(store);
    open(directory.path()).unwrap();
}

/// The first version stayed where two changes followed. One of them can be by a device which is out now.
#[test]
fn a_store_of_the_first_version_goes_on_where_only_one_way_is_left() {
    let _serial = serial();
    let Fork {
        directory,
        mut store,
        ours,
        removal,
    } = fork();
    let next = join(&ours, OTHER, NEW, false);
    let revisions = [join(&ours, THIEF, SPARE, true), next.clone()];
    store.append(&revisions).unwrap();
    assert_eq!(store.head(), Ok(id_of(&ours)));
    drop(store);
    // As that version has kept the removal: without any effect on the head.
    let connection = Connection::open(database(directory.path())).unwrap();
    connection
        .execute(
            "INSERT INTO revisions VALUES (?1,?2)",
            params![id_of(&removal).0, removal.to_wire()],
        )
        .unwrap();
    drop(connection);
    super::removals::first_version(directory.path());
    for _ in 0..2 {
        assert_eq!(open(directory.path()).unwrap().head(), Ok(id_of(&next)));
    }
}

/// The thief has removed the owner while it was a member. It was removed itself, and then paired again.
#[test]
fn what_a_device_has_signed_in_an_ended_membership_gets_no_effect_by_a_new_one() {
    let _serial = serial();
    let history = start();
    let base = history.last().unwrap();
    let revenge = remove(base, THIEF, OWNER);
    let gone = remove(base, OWNER, THIEF);
    let back = join(&gone, OWNER, THIEF, true);
    for parts in [[&gone, &back, &revenge], [&gone, &revenge, &back]] {
        let directory = profile();
        let mut store = create(directory.path(), &history).unwrap();
        for part in parts {
            store.append(std::slice::from_ref(part)).unwrap();
        }
        assert!(trusts(&store, OWNER) && trusts(&store, THIEF));
        assert!(store.revoked().unwrap().is_empty());
        // What it signs now counts.
        let ahead = join(&back, OWNER, NEW, false);
        store.append(&[ahead, remove(&back, THIEF, OTHER)]).unwrap();
        assert!(!trusts(&store, OTHER));
        drop(store);
        assert!(trusts(&open(directory.path()).unwrap(), OWNER));
    }
    // Also together, at a device which knows that the signer was removed.
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    store.append(&[gone]).unwrap();
    store.append(&[revenge, back]).unwrap();
    assert!(trusts(&store, OWNER));
}

/// The members at `id`.
fn listed(chain: &Chain<'_>, id: RevisionId) -> BTreeSet<[u8; 32]> {
    let body = chain.revision(id).unwrap();
    body.members.iter().map(|member| member.key).collect()
}
fn parent(chain: &Chain<'_>, id: RevisionId) -> RevisionId {
    chain.revision(id).unwrap().parents[0]
}
/// Whom this revision takes out.
fn gone(chain: &Chain<'_>, removal: RevisionId) -> [u8; 32] {
    let before = listed(chain, parent(chain, removal));
    let after = listed(chain, removal);
    let mut gone = before.difference(&after).copied();
    gone.next().unwrap()
}
/// Whether whoever is removed there owes its place at `at` to its ended membership. This walks forward
/// from the start and notes which pairings depend on that membership.
fn is_on_its_own(chain: &Chain<'_>, removal: RevisionId, at: RevisionId) -> bool {
    let theirs: BTreeSet<RevisionId> = chain.lineage(removal).collect();
    let own: Vec<RevisionId> = chain.lineage(at).collect();
    if own.contains(&removal) {
        return false;
    }
    let gone = gone(chain, removal);
    let mut owing = BTreeSet::new();
    for change in own.into_iter().rev() {
        let body = chain.revision(change).unwrap();
        let before = body
            .parents
            .first()
            .map_or_else(BTreeSet::new, |parent| listed(chain, *parent));
        for new in listed(chain, change).difference(&before) {
            if (*new == gone && theirs.contains(&change))
                || body
                    .signers
                    .iter()
                    .any(|by| by != new && owing.contains(by))
            {
                owing.insert(*new);
            } else {
                owing.remove(new);
            }
        }
    }
    listed(chain, at).contains(&gone) && owing.contains(&gone)
}

/// Three honest devices act on what they know and trust. The thief knows everything, and signs with two keys
/// wherever one of them is listed. Everything reaches the honest ones in random orders and portions.
#[test]
fn whatever_a_removed_device_signs_it_stays_out_until_an_independent_member_adds_it() {
    let (mut kept_out, mut refused, mut returned) = (0, 0, 0);
    for case in 1..=30u64 {
        let mut random = Random::new(case);
        let mut all = start();
        let honest = [OWNER, OTHER, FRIEND];
        let mut devices = honest.map(|seed| (seed, InMemory::new(&all), BTreeSet::new()));
        for _ in 0..24 {
            let signed = if random.below(2) == 0 {
                let (seed, device, _) = &devices[random.below(3)];
                let head = (all.iter()).find(|known| id_of(known) == device.head);
                let target =
                    [THIEF, THIEF, THIEF, SPARE, OWNER, OTHER, FRIEND, NEW][random.below(8)];
                sign_as(head.unwrap(), *seed, target)
                    .filter(|_| device.trusted.contains(&key(*seed)))
            } else {
                let parent = &all[all.len() - 1 - random.below(all.len().min(6))];
                let by = [THIEF, SPARE][random.below(2)];
                let target = [THIEF, SPARE, OWNER, OTHER, FRIEND][random.below(5)];
                sign_as(parent, by, target)
            };
            all.extend(signed.filter(|new| !all.contains(new)));
            let (_, device, applied) = &mut devices[random.below(3)];
            let missing: Vec<Revision> = (all.iter())
                .filter(|known| !device.revisions.contains(known) && random.below(3) > 0)
                .cloned()
                .collect();
            let mut portion: Vec<Revision> = Vec::new();
            for new in missing {
                // Parents come before in `all`.
                let mut known = device.revisions.iter().chain(&portion).map(id_of);
                let parent = new.body().parents[0];
                if known.any(|id| id == parent) {
                    portion.push(new);
                }
            }
            let before = device.head;
            device.take(&portion);
            let chain = judge(group(), &device.revisions).unwrap();

            // Nobody who was out has moved the head, unless its removal builds on that change.
            for change in chain.lineage(device.head).take_while(|id| *id != before) {
                let from = parent(&chain, change);
                let signers = &chain.revision(change).unwrap().signers;
                for removal in applied.iter() {
                    let by_it = signers.contains(&gone(&chain, *removal))
                        && is_on_its_own(&chain, *removal, from);
                    assert!(!by_it || chain.is_ancestor(change, *removal), "case {case}");
                }
            }
            refused += usize::from(chain.status() != Status::Head(device.head));

            applied.extend(device.revoked.removals.iter().copied());
            for removal in applied.iter() {
                let gone = gone(&chain, *removal);
                if is_on_its_own(&chain, *removal, device.head) {
                    kept_out += 1;
                    assert!(!device.trusted.contains(&gone), "case {case}");
                }
                returned += usize::from(device.trusted.contains(&gone));
                // Its signer belonged to the own history with that very membership.
                let signer = chain.revision(*removal).unwrap().signers[0];
                let signed_as = chain.admission(parent(&chain, *removal), &signer);
                let own = chain.is_ancestor(signed_as.unwrap(), device.head);
                assert!(own, "case {case}");
            }
        }
    }
    assert!(
        kept_out > 100 && refused > 100 && returned > 0,
        "{kept_out} {refused} {returned}"
    );
}
/// Adds or removes `target` after `parent`, if `by` may do that there.
/// The store has no room, or for one branch only, and gets whatever anybody could sign. Each commit is read
/// again as at a start: see [`MembershipStore::assert_it_opens_again`].
#[test]
fn a_store_without_room_opens_again_whatever_it_was_offered() {
    let _serial = serial();
    let (mut refused, mut unkept) = (0, 0);
    for case in 1..=12u64 {
        let mut random = Random::new(1000 + case);
        let mut all = start();
        let directory = profile();
        let mut store = create(directory.path(), &all).unwrap();
        let others: Vec<_> = (10..16)
            .map(|new| join(&genesis(), OWNER, new, false))
            .collect();
        store.append(&others).unwrap();
        for _ in 0..40 {
            let parent = &all[all.len() - 1 - random.below(all.len().min(8))];
            let by = [THIEF, OWNER, OTHER, FRIEND][random.below(4)];
            let target = [THIEF, THIEF, SPARE, OTHER, FRIEND][random.below(5)];
            let signed = sign_as(parent, by, target);
            all.extend(signed.filter(|new| !all.contains(new)));
            if random.below(3) > 0 {
                continue;
            }
            // Something with all that lies before it.
            let mut portion = vec![all[random.below(all.len())].clone()];
            while let Some(parent) = portion[0].body().parents.first().copied() {
                let before = all.iter().find(|known| id_of(known) == parent);
                portion.insert(0, before.unwrap().clone());
            }
            refused += usize::from(store.append(&portion) == Err(E::TooManyBranches));
        }
        unkept += store.revoked().unwrap().unkept.len();
        drop(store);
        open(directory.path()).unwrap();
    }
    assert!(refused > 20 && unkept > 5, "{refused} {unkept}");
}
fn sign_as(parent: &Revision, by: u8, target: u8) -> Option<Revision> {
    let members = &parent.body().members;
    let listed = |seed| members.iter().any(|member| member.key == key(seed));
    if !listed(by) || by == target {
        return None;
    }
    if listed(target) {
        Some(remove(parent, by, target))
    } else {
        (members.len() < MAX_MEMBERS).then(|| join(parent, by, target, true))
    }
}
