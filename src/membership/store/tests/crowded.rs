//! Random messages to a device whose rooms are nearly full, with rooms which are small enough for that.
use super::{
    removals::{Random, trusts},
    rooms::{Drawn, FRIEND, OTHER, SPARE, THIEF, detour, numbered, takes_out},
    *,
};
use crate::membership::room::{
    Rule,
    tests::{SMALL, without_rules},
};

/// Changes of one group. The device has the first `start` of them, a line, and hears of the others.
struct World {
    all: Vec<Revision>,
    start: usize,
    /// How large its room for removals is.
    room: usize,
}
/// A hostile member takes out two devices, and there is room for one of these removals. An honest member has taken out
/// the thief after the other one.
fn beside_one_which_is_listed() -> World {
    let mut all = vec![genesis()];
    for new in 2..=6 {
        all.push(join(all.last().unwrap(), OWNER, new, true));
    }
    let start = all.len();
    let base = all.last().unwrap().clone();
    let signer = join(&base, OTHER, SPARE, true);
    let mut near = detour(&signer, SPARE, 10, 2);
    near.push(remove(near.last().unwrap(), SPARE, 5));
    let mut far = detour(&signer, SPARE, 11, 3);
    far.push(remove(far.last().unwrap(), SPARE, 6));
    far.push(remove(far.last().unwrap(), OTHER, THIEF));
    let only_way = remove(&signer, OTHER, FRIEND);
    all.extend([only_way, join(&base, FRIEND, 12, false), signer]);
    all.extend([near, far].concat());
    let room = 7;
    World { all, start, room }
}
/// See [`Drawn`].
fn beside_one_which_is_not_listed() -> World {
    let drawn = Drawn::with_lines(5, 4);
    let start = drawn.history.len();
    let parts = [drawn.history, drawn.accepted, drawn.on, drawn.ways.concat()];
    World {
        all: parts.concat(),
        start,
        room: 8,
    }
}
/// Device 5 stands where 6 was removed, and 4 can change the list, whom 6 has let in. These two and the thief have shown
/// so much that no room is left for a removal of 6 where 2, 3 and 4 are former members. An honest one, which 2 has
/// signed, comes at the same time. It has no room there either, but there is one where 2 is still a member.
fn beside_former_members(fill: usize) -> World {
    let mut common = vec![genesis()];
    for (by, new) in [(OWNER, OTHER), (OWNER, THIEF), (OWNER, 6), (6, FRIEND)] {
        common.push(join(common.last().unwrap(), by, new, true));
    }
    let base = common.last().unwrap().clone();
    let mut all = common;
    all.push(remove(&base, OWNER, 6));
    all.push(join(all.last().unwrap(), OWNER, 5, true));
    let (start, at) = (all.len(), all.last().unwrap().clone());
    let line = |by, new, count, gone| {
        let mut line = detour(&base, by, new, count);
        line.push(remove(line.last().unwrap(), by, gone));
        line
    };
    let first = join(&base, THIEF, 24, false);
    let many = (1..fill).map(|number| numbered(&first, THIEF, 24, number));
    all.extend(many);
    let back = join(&at, FRIEND, 6, true);
    let mut last = vec![join(&back, FRIEND, 8, true)];
    for gone in [THIEF, OTHER, FRIEND] {
        last.push(remove(last.last().unwrap(), 8, gone));
    }
    all.extend([
        first,
        join(&at, THIEF, 21, false),
        join(&back, 6, 23, false),
        back,
    ]);
    all.extend(
        [
            last,
            line(THIEF, 20, 3, OWNER),
            line(FRIEND, 22, 6, 6),
            line(OTHER, 30, 2, THIEF),
        ]
        .concat(),
    );
    let room = 10;
    World { all, start, room }
}
impl World {
    /// With some more changes by anybody.
    fn with_more(mut self, random: &mut Random) -> Self {
        for _ in 0..random.below(7) {
            let parent = &self.all[1 + random.below(self.all.len() - 1)];
            let [by, who] = [(); 2].map(|_| 1 + random.below(8) as u8);
            let is_listed = |seed| (parent.body().members.iter()).any(|m| m.key == key(seed));
            if by == who || !is_listed(by) {
                continue;
            }
            let new = match is_listed(who) {
                true => remove(parent, by, who),
                false => join(parent, by, who, true),
            };
            if !self.all.contains(&new) {
                self.all.push(new);
            }
        }
        self
    }
}
/// Whether all that this device has signed is in one line, as the program does it.
fn is_honest(chain: &Chain<'_>, device: [u8; 32]) -> bool {
    let is_by_it = |id: &RevisionId| chain.approver(*id).is_some_and(|(by, _)| by == device);
    let own: Vec<RevisionId> = chain.ids().filter(is_by_it).collect();
    let in_line = |a, b| chain.is_ancestor(a, b) || chain.is_ancestor(b, a);
    own.iter().all(|a| own.iter().all(|b| in_line(*a, *b)))
}

/// Whoever says too much, no removal by an honest member which was in force loses its effect while its device is listed,
/// and a new one counts if there is room for it. What is kept is always what the next start accepts.
#[test]
fn no_message_takes_back_the_removal_of_an_honest_member() {
    let mut found = Found::default();
    for case in 1..=100 {
        let mut random = Random::new(case);
        let world = match random.below(3) {
            0 => beside_one_which_is_listed(),
            1 => beside_one_which_is_not_listed(),
            _ => beside_former_members(3 + random.below(4)),
        };
        let world = world.with_more(&mut random);
        SMALL.set(Some((world.room, random.below(3))));
        world.tell(&mut random, case, &mut found);
    }
    SMALL.set(None);
    assert!(found.accepted > 2_000 && found.new > 200, "{found:?}");
}
/// How many removals were looked at.
#[derive(Debug, Default)]
struct Found {
    /// They were in force before the message.
    accepted: usize,
    /// They came with it.
    new: usize,
}
impl World {
    /// Many devices hear of these changes, each in some random messages.
    fn tell(&self, random: &mut Random, case: u64, found: &mut Found) {
        let whole = judge(group(), &self.all).unwrap();
        let ids: Vec<RevisionId> = self.all.iter().map(id_of).collect();
        let honest: BTreeSet<RevisionId> = (ids.iter().copied())
            .filter(|id| whole.removed(*id).is_some())
            .filter(|id| is_honest(&whole, whole.approver(*id).unwrap().0))
            .collect();
        let others = &ids[self.start - 1..];
        let is_last = |id: &&RevisionId| !ids.iter().any(|next| whole.parent(*next) == Some(**id));
        let last: Vec<RevisionId> = others.iter().filter(is_last).copied().collect();
        for device in 0..40 {
            let mut place = Place {
                head: ids[self.start - 1],
                revoked: Revoked::default(),
                kept: whole.lineage(ids[self.start - 1]).collect(),
            };
            for _ in 0..3 + random.below(6) {
                let mut some = |most: usize| -> Vec<RevisionId> {
                    let mut any = || match random.below(2) {
                        0 => last[random.below(last.len())],
                        _ => others[random.below(others.len())],
                    };
                    (0..most).map(|_| any()).collect()
                };
                let (way, beside, claimed, named) = (some(1), some(4), some(1), some(4));
                let (way, beside) = (&way[..random.below(2)], &beside[..random.below(5)]);
                let named = named[..random.below(5)].iter().copied();
                let told: BTreeSet<RevisionId> = (whole.lineage(claimed[0]))
                    .chain(named.filter(|id| whole.removed(*id).is_some()))
                    .collect();
                let none = Notices::new();
                let told = Order {
                    in_force: told,
                    known: &none,
                };
                let told = (random.below(2) == 0).then_some(&told);
                let with =
                    |all: &BTreeSet<RevisionId>, new: &[RevisionId]| -> BTreeSet<RevisionId> {
                        let new = new.iter().flat_map(|id| whole.lineage(*id));
                        all.iter().copied().chain(new).collect()
                    };
                let history = with(&place.kept, way);
                let shown = with(&history, beside);
                let chain = whole.clone().only(|id| shown.contains(&id));
                let before = &place.revoked.removals;
                let rounds = 1 + random.below(MAX_ROUNDS);
                let next = settle_down(chain, &history, place.head, before, &none, told, rounds);
                let text = format!("case {case}, device {device}");
                self.check(&whole, (&place, &shown, &next), &honest, &text, found);
                place = next;
            }
        }
    }
    /// A device was at `old`, was shown some changes, and is at `new` then.
    fn check(
        &self,
        whole: &Chain<'_>,
        (old, shown, new): (&Place, &BTreeSet<RevisionId>, &Place),
        honest: &BTreeSet<RevisionId>,
        text: &str,
        found: &mut Found,
    ) {
        let stored = whole.clone().only(|id| new.kept.contains(&id));
        let is_complete = |id: &RevisionId| whole.lineage(*id).all(|id| new.kept.contains(&id));
        assert!(new.kept.iter().all(is_complete), "{text}");
        assert!(new.revoked.removals.is_subset(&new.kept), "{text}");
        assert!(is_consistent(&stored, new.head, &new.revoked), "{text}");
        assert!(
            !lets_back_in(whole, old.head, &old.revoked, new, false),
            "{text}"
        );
        let all = successors(&stored, stored.ids());
        let next = advance(&stored, &all, new.head, &new.revoked);
        assert!(
            next == new.head && whole.is_ancestor(old.head, new.head),
            "{text}"
        );
        let trusted = [old, new].map(|at| whole.trusted_members(at.head, &at.revoked));
        for removal in honest {
            let gone = whole.removed(*removal).unwrap();
            if !whole.ends_at(new.head, *removal) {
                continue;
            }
            if old.revoked.removals.contains(removal) && whole.ends_at(old.head, *removal) {
                found.accepted += 1;
                assert!(
                    !trusted[1].contains(&gone),
                    "{text}: an accepted one is lost"
                );
            } else if shown.contains(removal) && !old.kept.contains(removal) {
                let (by, at) = whole.approver(*removal).unwrap();
                // It counts for the memberships of that time. Whoever was paired again since then is not out.
                let is_same = |place: &Place, device| {
                    whole.admission(place.head, device) == whole.admission(at, device)
                };
                // It needs the most room if the device stops where it was.
                let history: BTreeSet<RevisionId> = whole.lineage(old.head).collect();
                let way = whole
                    .lineage(*removal)
                    .take_while(|id| !history.contains(id));
                if is_same(old, &by)
                    && is_same(new, &by)
                    && is_same(new, &gone)
                    && trusted.iter().all(|all| all.contains(&by))
                    && way.count() <= self.room
                {
                    found.new += 1;
                    assert!(
                        !trusted[1].contains(&gone),
                        "{text}: a new one does not count"
                    );
                }
            }
        }
    }
}

/// The first removal by a member takes all of its room. The next one is near enough to be kept as another change, but it
/// is refused, also if nothing is judged again for that.
#[test]
fn a_refused_removal_is_not_kept_as_another_change() {
    let mut history = vec![genesis()];
    for new in [OTHER, THIEF, FRIEND] {
        history.push(join(history.last().unwrap(), OWNER, new, true));
    }
    let base = history.last().unwrap();
    let mut line = detour(base, FRIEND, 10, 3);
    line.push(remove(line.last().unwrap(), FRIEND, THIEF));
    line.push(remove(line.last().unwrap(), FRIEND, OTHER));
    let [first, next] = [3, 4].map(|at| id_of(&line[at]));
    let ways = [50, 51].map(|new| join(base, OWNER, new, false));
    let all = [&history[..], &line, &ways].concat();
    let chain = judge(group(), &all).unwrap();
    let known: BTreeSet<RevisionId> = chain.ids().collect();
    let (head, before) = (id_of(base), BTreeSet::new());
    SMALL.set(Some((4, 1)));
    for rounds in [0, MAX_ROUNDS] {
        let place = settle_down(
            chain.clone(),
            &known,
            head,
            &before,
            &Notices::new(),
            None,
            rounds,
        );
        assert_eq!(place.head, head);
        assert_eq!(place.revoked.removals, BTreeSet::from([first]));
        assert!(place.kept.contains(&first) && !place.kept.contains(&next));
    }
    SMALL.set(None);
}

/// This device stands before a change by the thief, on which one of two removals of the thief builds. Without the other
/// one that change is a way on. It matters only if it does not have its effect already.
#[test]
fn a_way_on_which_was_none_is_noticed_before_anybody_follows_it() {
    let mut all = vec![genesis()];
    for new in [OTHER, THIEF, FRIEND, SPARE] {
        all.push(join(all.last().unwrap(), OWNER, new, true));
    }
    let base = all.last().unwrap().clone();
    let first = remove(&base, FRIEND, THIEF);
    for (by_thief, is_in_force) in [
        (join(&base, THIEF, 9, true), false),
        (remove(&base, THIEF, SPARE), true),
    ] {
        let second = remove(&by_thief, OTHER, THIEF);
        let all = [&all[..], &[first.clone(), by_thief.clone(), second.clone()]].concat();
        let chain = judge(group(), &all).unwrap();
        let in_force = |removals: &[&Revision]| Revoked {
            removals: (removals.iter().map(|removal| id_of(removal)))
                .chain(is_in_force.then(|| id_of(&by_thief)))
                .collect(),
            ..Revoked::default()
        };
        let place = Place {
            head: id_of(&base),
            revoked: in_force(&[&second]),
            kept: chain.ids().filter(|id| *id != id_of(&first)).collect(),
        };
        assert!(
            !chain
                .trusted_members(place.head, &place.revoked)
                .contains(&key(THIEF))
        );
        let is_noticed = lets_back_in(
            &chain,
            place.head,
            &in_force(&[&first, &second]),
            &place,
            false,
        );
        assert_eq!(is_noticed, !is_in_force);
    }
}

/// Found with random messages, and then made as small as it can be. When this device removes the key which the thief has
/// let in, a removal of the thief by a former member loses its last place. Then a change by the thief, whom two
/// others have let in again, would be a way on.
#[test]
fn a_key_of_the_thief_can_be_removed_in_a_crowded_store() {
    let _serial = serial();
    let (key_of_thief, sixth) = (5, 6);
    let mut history = vec![genesis()];
    for new in [OTHER, THIEF, SPARE] {
        history.push(join(history.last().unwrap(), OWNER, new, true));
    }
    let base = history.last().unwrap().clone();
    history.push(join(&base, THIEF, key_of_thief, true));
    let start = history.len();
    for gone in [THIEF, SPARE] {
        history.push(remove(history.last().unwrap(), OWNER, gone));
    }
    history.push(join(history.last().unwrap(), key_of_thief, FRIEND, true));
    history.push(join(history.last().unwrap(), OWNER, sixth, true));
    let tip = history.last().unwrap();
    let mut by_other = detour(&base, OTHER, 30, 2);
    by_other.push(remove(&by_other[1], OTHER, THIEF));
    let mut full = vec![join(&base, SPARE, 24, false)];
    for number in 0..4 {
        full.push(numbered(&full[0], SPARE, 24, number));
    }
    let without = remove(tip, FRIEND, OTHER);
    let back = [key_of_thief, FRIEND].map(|by| join(&without, by, THIEF, true));
    let first = [without, back[0].clone(), remove(tip, key_of_thief, OTHER)];
    let own = remove(&back[0], OWNER, sixth);
    let next = [
        back[1].clone(),
        remove(&back[1], THIEF, FRIEND),
        own.clone(),
    ];
    let directory = profile();
    let mut store = create(directory.path(), &history[..start]).unwrap();
    SMALL.set(Some((6, 2)));
    for beside in [&by_other, &full] {
        store.append_with(&[], beside, &[]).unwrap();
    }
    store.append(&history).unwrap();
    for beside in [first, next] {
        store.append_with(&[], &beside, &[]).unwrap();
    }
    // Not at an earlier place.
    assert_eq!(takes_out(&mut store, key_of_thief), id_of(&own));
    SMALL.set(None);
    let trusted = BTreeSet::from([key(OWNER), key(FRIEND)]);
    assert_eq!(store.trusted_members(), Ok(trusted));
}

/// The rules of [`room::keep`] prevent this, so one of them is switched off. In the latest own version there is no room
/// for a removal by a former member, and the thief would come back. That is not so one change earlier, where the
/// former member is still listed, so the own removal goes there. If there is no such place at all, the user is told why.
#[test]
fn an_own_removal_goes_where_it_brings_nobody_back() {
    let _serial = serial();
    let (helper, sixth) = (5, 6);
    let mut history = vec![genesis()];
    for new in [OTHER, THIEF, FRIEND, helper, sixth, SPARE] {
        history.push(join(history.last().unwrap(), OWNER, new, true));
    }
    let base = history.last().unwrap();
    let line = |by, new, count, gone| {
        let mut line = detour(base, by, new, count);
        line.push(remove(line.last().unwrap(), by, gone));
        line
    };
    let ways = [25, 26].map(|new| join(base, FRIEND, new, false));
    let own = remove(base, OWNER, SPARE);
    SMALL.set(Some((10, 4)));
    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    let removals = [line(OTHER, 30, 6, THIEF), line(SPARE, 31, 4, sixth)];
    for part in [&ways[..], &removals.concat()] {
        store.append_with(&[], part, &[]).unwrap();
    }
    let last = remove(&own, helper, OTHER);
    store.append(&[own.clone(), last]).unwrap();
    assert_eq!(store.head(), Ok(id_of(base)));
    let trusts_only = |store: &MembershipStore, seeds: &[u8]| {
        let expected: BTreeSet<_> = seeds.iter().map(|seed| key(*seed)).collect();
        assert_eq!(store.trusted_members(), Ok(expected));
    };
    trusts_only(&store, &[OWNER, FRIEND, helper]);
    without_rules(&[Rule::OneForEach], || {
        // Then the one by the former member has no room anywhere.
        SMALL.set(Some((4, 2)));
        let removal = change::removal(&store, &device(OWNER), key(FRIEND));
        let expected = change::ChangeError::Store(StoreError::LetsBackIn);
        assert_eq!(removal.map(|_| ()), Err(expected));
        SMALL.set(Some((10, 4)));
        assert_eq!(takes_out(&mut store, FRIEND), id_of(&own));
    });
    trusts_only(&store, &[OWNER, helper]);
    SMALL.set(None);
}

/// A known limit: see `lets_back_in` and `docs/PAIRING.md`. The thief was removed, paired again before it was lost, and
/// removed again. This device has accepted both removals, but still stands before the first one. That one says that
/// the thief is out, so nobody notices when there is no room for the second one any more.
#[test]
fn a_removal_of_a_later_membership_can_be_lost() {
    let _serial = serial();
    let (key_of_thief, sixth) = (SPARE, 6);
    let mut history = vec![genesis()];
    for new in [OTHER, THIEF, FRIEND, sixth, key_of_thief] {
        history.push(join(history.last().unwrap(), OWNER, new, true));
    }
    let base = history.last().unwrap();
    let first = remove(base, OTHER, THIEF);
    // Another line on which the same member has removed the thief once more.
    let mut nearer = vec![join(&first, key_of_thief, THIEF, true)];
    nearer.extend(detour(&nearer[0], key_of_thief, 24, 2));
    nearer.push(remove(&nearer[2], OTHER, THIEF));
    let mut later = vec![remove(&first, FRIEND, key_of_thief)];
    later.push(join(&later[0], FRIEND, THIEF, true));
    let paired = later[1].clone();
    later.extend(detour(&paired, THIEF, 25, 4));
    later.push(remove(&later[5], OTHER, THIEF));
    let second = id_of(&later[6]);

    let directory = profile();
    let mut store = create(directory.path(), &history).unwrap();
    SMALL.set(Some((10, 3)));
    let ways = [first, join(base, sixth, 21, false)];
    for beside in [&ways[..], &later] {
        store.append_with(&[], beside, &[]).unwrap();
    }
    assert!(store.revoked.removals.contains(&second));
    store.append_with(&[], &nearer, &[]).unwrap();
    assert!(!store.ids.contains(&second));
    assert!(store.head == id_of(base) && !trusts(&store, THIEF));
    let only_way = remove(&paired, FRIEND, sixth);
    store.append_with(&[], &[only_way], &[]).unwrap();
    assert!(store.head == id_of(&paired) && trusts(&store, THIEF));
    // The next member which knows it puts that right.
    store.append_with(&[], &later, &[]).unwrap();
    assert!(!trusts(&store, THIEF));
    SMALL.set(None);
}
