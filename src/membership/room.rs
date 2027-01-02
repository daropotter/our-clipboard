//! What a device keeps beside the history of its head, so that there is always room for the next removal.
//!
//! Whoever may change the list can sign as many changes of one list as it likes, and a device keeps only so
//! many. So **every member has a room of its own**, and nobody can use up that of another one. A change belongs
//! to the member of the followed list which has signed it. One which was signed by a device that is no member there
//! belongs to the member which has let that one in, directly or through others.
//!
//! In the room of a member are, in this order:
//!
//! 1. for each listed device which it has taken out, the removal which needs the fewest other changes, but one which builds
//!    on a change by that device without effect only after all others, and then its other removals, each with all
//!    changes on which it builds: [`most_for_removals`],
//!    If a device has left and its notice names a last change, that one is there as well, or nobody could tell what the
//!    device has signed later. It comes first if this member itself has left. For a device which was let in on another branch,
//!    it takes what all removals have left, and only if that membership is kept,
//! 2. its other changes, the nearest first, and then those of the devices which it has let in, up to
//!    [`MAX_BRANCH_REVISIONS`].
//!
//! Beside that, for each listed device which is out, one accepted removal which says so stays in any case. If that one
//! builds on a change by the device, it cannot say that this change is without effect. Then one more stays, which does
//! not build on it. If somebody would come back all the same, the message which causes that is refused as a whole: see
//! `lets_back_in` in the store, also for the one case which it does not notice. There an accepted removal ends only a
//! later membership of the device, one which the followed list has not reached. Another one says already that the device
//! is out, so that one stays, and this one needs a room.
//!
//! **That is not so for a device which is only in another version of the list.** Its removal has only a place in the room of
//! a member, and if somebody has signed it who was let in there as well, it is one of the other changes. If this device goes on to that version later, it can trust the device again:
//! see `docs/PAIRING.md` for what users can do.
//!
//! **What is dropped was only the word of a member which has said too much**, or of a device which it has let in. That is
//! as if it had never been shown, which nobody can prevent. The order depends on nothing but the changes and the followed list, and leaving
//! out what is dropped changes nothing about the rest. So two devices which have shown each other what they
//! keep, keep the same.
//!
//! **There is always room for the own removal**, since it can follow the followed list directly. With as many members
//! as this version lets in, [`MAX_GROUP_DEVICES`], there is also room for a removal by another member, wherever
//! that one stands: a whole history fits in. Only a modified program can make a longer list. Then the rooms are
//! smaller, and a removal which lies further away from the followed list than that is not accepted.
//!
//! **One member can still sign removals of several devices which do not fit into its room together**, with a modified
//! program. Those which were accepted stay, with all on which they build. One which arrives too late is refused, together
//! with all other new removals with the same signature which have no place. So two devices which have heard of them in another
//! order trust different devices, and share nothing.
use super::{
    chain::{Chain, MAX_CHAIN_REVISIONS, Revoked},
    *,
};
use std::collections::{BTreeMap, BTreeSet};

/// Most other changes which are kept for one member.
pub const MAX_BRANCH_REVISIONS: usize = 64;
/// How many histories the rooms for removals have altogether, one for each member of a usual group.
const HISTORIES: usize = MAX_GROUP_DEVICES;
/// More than a store can ever hold, in histories: `there_is_more_space_than_a_store_can_need` adds it up.
///
/// - The own history needs one.
/// - `n` members and all former ones together have `n + 1` rooms. Each of them has [`most_for_removals`] and
///   [`MAX_BRANCH_REVISIONS`] changes.
/// - There are at most two removals for each listed device which stay in any case.
/// - Each of them was in one of these rooms before, together with all changes on which it builds.
///   It needs a history at most. **It stays without a room only as long as its device is listed.** Once that one is not,
///   for example because the own history has removed it as well, the removal needs a room again or is dropped. So take the
///   last time when it was in a room. All those for which that was earlier are about devices which are listed ever since,
///   so there were at least half as many members as such removals, and the rooms were as much smaller. Several which had
///   their last room at the same time were no more than all rooms could hold then.
///
/// A new removal on which an accepted one builds is not refused, but nothing more is kept for that: it needs a room as
/// well, or it is dropped.
///
/// Nothing beyond that is written, or the next start would refuse all.
pub(super) const MAX_STORED_HISTORIES: usize = 44;

/// Most changes which a member can have kept for the devices which it has removed, if the followed list has so
/// many members.
fn most_for_removals(members: usize) -> usize {
    #[cfg(test)]
    if let Some((for_removals, _)) = tests::SMALL.get() {
        return for_removals;
    }
    HISTORIES * MAX_CHAIN_REVISIONS / members.max(MAX_GROUP_DEVICES)
}

/// Most other changes which are kept for one member.
fn most_others() -> usize {
    #[cfg(test)]
    if let Some((_, others)) = tests::SMALL.get() {
        return others;
    }
    MAX_BRANCH_REVISIONS
}

/// The member to which a change belongs. None stands for all those together who were members once.
type Owner = Option<[u8; 32]>;

struct Beside {
    owner: Owner,
    /// It has signed this itself.
    is_own_word: bool,
    /// How many changes are needed to reach it from the own history, itself included.
    steps: usize,
}

/// Some changes with all those on which they build.
#[derive(Default)]
struct Room(BTreeSet<RevisionId>);
impl Room {
    /// Adds `change` if at most `most` new ones are needed for that. Returns how many were.
    fn add(
        &mut self,
        chain: &Chain<'_>,
        history: &BTreeSet<RevisionId>,
        change: RevisionId,
        most: usize,
    ) -> Option<usize> {
        let path = chain.ancestors(change, |id| history.contains(id) || self.0.contains(id));
        let path: Vec<RevisionId> = path.take(most.saturating_add(1)).collect();
        if path.len() > most {
            return None;
        }
        self.0.extend(&path);
        Some(path.len())
    }
}

/// Everything beside the history of `head`, by height.
fn beside(
    chain: &Chain<'_>,
    head: RevisionId,
    history: &BTreeSet<RevisionId>,
) -> BTreeMap<RevisionId, Beside> {
    let mut others: Vec<(u64, RevisionId)> = (chain.ids())
        .filter(|id| !history.contains(id))
        .filter_map(|id| Some((chain.revision(id)?.height, id)))
        .collect();
    others.sort();
    let mut all: BTreeMap<RevisionId, Beside> = BTreeMap::new();
    for (_, id) in others {
        let Some((by, parent)) = chain.approver(id) else {
            continue;
        };
        let steps = 1 + all.get(&parent).map_or(0, |before| before.steps);
        let admission = chain.admission(parent, &by);
        let sponsor = admission.and_then(|admission| all.get(&admission));
        let (owner, is_own_word) = match sponsor {
            Some(sponsor) => (sponsor.owner, false),
            // Its membership is in the own history. It can have ended there.
            None => (
                Some(by).filter(|by| chain.admission(head, by) == admission),
                true,
            ),
        };
        let change = Beside {
            owner,
            is_own_word,
            steps,
        };
        all.insert(id, change);
    }
    all
}

/// The last change which a device has known that has left.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct LastHead {
    steps: usize,
    id: RevisionId,
    /// The membership which has ended, if it is not the one of the listed member to which the room belongs.
    of_let_in: Option<RevisionId>,
}
/// Those beside the own history, by the room to which they belong, the nearest first. Without them all that these devices have
/// signed later would count.
///
/// That matters only where the membership which has ended is listed. So for one in the own history which is not listed at
/// `head` there is none.
fn last_heads(
    chain: &Chain<'_>,
    head: RevisionId,
    revoked: &Revoked,
    all: &BTreeMap<RevisionId, Beside>,
) -> BTreeMap<Owner, Vec<LastHead>> {
    let mut heads: BTreeMap<Owner, Vec<LastHead>> = BTreeMap::new();
    if revoked.left.is_empty() {
        return heads;
    }
    let listed = chain
        .revision(head)
        .into_iter()
        .flat_map(|body| &body.members);
    let listed: BTreeMap<_, _> = listed
        .filter_map(|member| Some((chain.admission(head, &member.key)?, member.key)))
        .collect();
    for (admission, last) in &revoked.left {
        let Some((id, change)) = last.and_then(|id| Some((id, all.get(&id)?))) else {
            continue;
        };
        let own = listed.get(admission).map(|key| Some(*key));
        let let_in_by = all.get(admission).map(|admission| admission.owner);
        if let Some(owner) = own.or(let_in_by) {
            heads.entry(owner).or_default().push(LastHead {
                steps: change.steps,
                id,
                of_let_in: own.is_none().then_some(*admission),
            });
        }
    }
    heads.values_mut().for_each(|heads| heads.sort());
    heads
}

/// Whether [`keep`] follows this rule, which it always does outside of tests.
fn is_on(_rule: Rule) -> bool {
    #[cfg(test)]
    return tests::is_on(_rule);
    #[cfg(not(test))]
    true
}
/// The rules without which an accepted removal can be lost. A test can switch them off, to see that the store notices.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Rule {
    /// One accepted removal stays for each listed device which is out.
    OneForEach,
    /// One more removal stays if the first one builds on a change by the device.
    OneMore,
    /// Nothing is refused on which an accepted removal builds.
    BeforeAccepted,
    /// Nothing is refused on which one builds that has a place.
    BeforePlaced,
}
/// What a device at some place keeps, and what is not accepted there.
pub(super) struct Keeps {
    pub kept: BTreeSet<RevisionId>,
    /// New removals in force for which there is no room, and what else their signers have said too much: all their new
    /// removals without a place, also those of devices which are not listed here. Otherwise each of these could be
    /// refused at another place on the way, one after another, and everything would be judged again each time. Not those
    /// by others which share the room: all former members have the same one.
    ///
    /// No accepted removal builds on any of them.
    pub refused: BTreeSet<RevisionId>,
}
/// What a device at `head` keeps of `chain`. `revoked` are the removals in force, and `before` those of them which
/// were accepted earlier.
pub(super) fn keep(
    chain: &Chain<'_>,
    head: RevisionId,
    revoked: &Revoked,
    before: &BTreeSet<RevisionId>,
) -> Keeps {
    let history: BTreeSet<RevisionId> = chain.lineage(head).collect();
    let all = beside(chain, head, &history);
    let mut kept = history.clone();
    if all.is_empty() {
        let refused = BTreeSet::new();
        return Keeps { kept, refused };
    }
    let listed = chain.revision(head).map_or(&[][..], |body| &body.members);
    let members = listed.len();
    // A change by the device which is out, on which its removal builds, counts as older than that one. It can be
    // without effect here because of another removal, so that one has to stay.
    let without_effect: BTreeMap<RevisionId, [u8; 32]> = (all.keys())
        .filter(|id| !revoked.removals.contains(id) && chain.is_by_revoked(**id, revoked))
        .filter_map(|id| Some((*id, chain.approver(*id)?.0)))
        .collect();
    let speaks_for_it = |removal: RevisionId, gone: &[u8; 32]| {
        let mut path = chain.ancestors(removal, |id| !all.contains_key(id));
        path.any(|id| without_effect.get(&id) == Some(gone))
    };
    // Those which still matter here, with whom they take out. This order is used for all places, so that they keep the same
    // whatever was heard first: at last those which speak for such a change, and otherwise the nearest first.
    let mut removals: Vec<(bool, usize, RevisionId, [u8; 32])> = (revoked.removals.iter())
        .filter(|id| chain.ends_at(head, **id))
        .filter_map(|id| Some((all.get(id)?.steps, *id, chain.removed(*id)?)))
        .map(|(steps, id, gone)| (speaks_for_it(id, &gone), steps, id, gone))
        .collect();
    removals.sort();
    let mut settled = BTreeSet::new();
    // The removals which have a place, with all on which they build.
    let mut placed = BTreeSet::new();
    let path = |to: RevisionId| chain.ancestors(to, |id| !all.contains_key(id));
    for (_, _, removal, gone) in &removals {
        let is_first = before.contains(removal) && settled.insert(*gone);
        if !is_first || !is_on(Rule::OneForEach) {
            continue;
        }
        placed.extend(path(*removal));
        // The first change by the device on which it builds, and one which says that this has no effect. That one also
        // speaks for whatever follows it. If it builds on such a change itself, the first removal speaks for that.
        let first = path(*removal).filter(|id| without_effect.get(id) == Some(gone));
        if let Some(first) = first.last().filter(|_| is_on(Rule::OneMore)) {
            let mut others = removals.iter().filter(|(_, _, other, who)| {
                who == gone && before.contains(other) && !chain.is_ancestor(first, *other)
            });
            placed.extend(others.next().into_iter().flat_map(|other| path(other.2)));
        }
    }
    // Those which have a place in a room for removals, whether or not they matter here.
    let mut in_rooms: BTreeSet<RevisionId> = BTreeSet::new();
    let mut owners: BTreeMap<Owner, Vec<RevisionId>> = BTreeMap::new();
    for (id, change) in &all {
        owners.entry(change.owner).or_default().push(*id);
    }
    let last_heads = last_heads(chain, head, revoked, &all);
    let mut rest: BTreeMap<Owner, (Room, usize)> = BTreeMap::new();
    // Such a device may have signed nothing of this itself. Only a listed one gets a room by that.
    for owner in last_heads.keys() {
        owners.entry(*owner).or_default();
    }
    for (owner, mut changes) in owners {
        let mut room = Room::default();
        let mut most = most_for_removals(members);
        let named = last_heads.get(&owner).into_iter().flatten();
        for last in named.filter(|last| last.of_let_in.is_none()) {
            most -= room.add(chain, &history, last.id, most).unwrap_or(0);
        }
        let mut gone_by_it = BTreeSet::new();
        for (_, _, removal, gone) in &removals {
            if all[removal].owner == owner
                && !gone_by_it.contains(gone)
                && let Some(needed) = room.add(chain, &history, *removal, most)
            {
                most -= needed;
                gone_by_it.insert(*gone);
            }
        }
        settled.extend(gone_by_it);
        placed.extend(&room.0);
        // Those of devices which are only in another version of the list. The own one has to stay, or the device would
        // come in when this one goes on to that version.
        let mut others: Vec<(usize, RevisionId)> = (changes.iter())
            .filter(|id| all[id].is_own_word && chain.removed(**id).is_some())
            .map(|id| (all[id].steps, *id))
            .collect();
        others.sort();
        for (_, removal) in others {
            most -= room.add(chain, &history, removal, most).unwrap_or(0);
        }
        in_rooms.extend(&room.0);
        changes.sort_by_key(|id| {
            let follows_head = chain.parents(*id).contains(&head);
            let change = &all[id];
            (!change.is_own_word, !follows_head, change.steps, *id)
        });
        let mut most_others = most_others();
        for change in changes {
            most_others -= (room.add(chain, &history, change, most_others)).unwrap_or(0);
        }
        kept.extend(&room.0);
        if last_heads.contains_key(&owner) {
            rest.insert(owner, (room, most));
        }
    }
    kept.extend(&placed);
    // Whoever was let in on another branch can use only the space left by removals, and only if
    // its admission is kept. Keeping a last head can also keep another device's admission.
    let mut ready = BTreeSet::new();
    let mut waiting: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for (&owner, heads) in &last_heads {
        for last in heads {
            let Some(admission) = last.of_let_in else {
                continue;
            };
            if kept.contains(&admission) {
                ready.insert((owner, last));
            } else {
                waiting.entry(admission).or_default().push((owner, last));
            }
        }
    }
    while let Some((owner, last)) = ready.pop_first() {
        let (room, most) = rest.get_mut(&owner).expect("a room for every notice");
        let Some(needed) = room.add(chain, &history, last.id, *most) else {
            continue;
        };
        *most -= needed;
        // Very many can name the same line, so none goes behind what has a place. All before that has one as well.
        let new = chain.ancestors(last.id, |id| !all.contains_key(id) || placed.contains(id));
        let new: Vec<RevisionId> = new.collect();
        for id in new {
            placed.insert(id);
            if let Some(heads) = waiting.remove(&id) {
                ready.extend(heads);
            }
        }
    }
    kept.extend(&placed);
    // An accepted removal builds on these. One of them can have got its effect only now, while the accepted one has
    // none at this place. If it were refused, that one would be lost with it, also for the place where this device
    // stands then.
    let mut needed: BTreeSet<RevisionId> = BTreeSet::new();
    for removal in before.iter().filter(|_| is_on(Rule::BeforeAccepted)) {
        let path = chain.ancestors(*removal, |id| !all.contains_key(id) || needed.contains(id));
        let path: Vec<RevisionId> = path.collect();
        needed.extend(path);
    }
    // One on which another one builds needs no room of its own. Without it that one would be lost as well, and somebody
    // could come back who is out.
    let without_room = |(_, _, removal, gone): &(bool, usize, RevisionId, [u8; 32])| {
        let is_below = is_on(Rule::BeforePlaced) && placed.contains(removal);
        let has_place = settled.contains(gone) || is_below;
        (!has_place && !needed.contains(removal)).then_some(*removal)
    };
    let mut refused: BTreeSet<RevisionId> = removals.iter().filter_map(without_room).collect();
    let signed_by = |id: &RevisionId| Some((all[id].owner, chain.approver(*id)?.0));
    let too_much: BTreeSet<_> = refused.iter().map(signed_by).collect();
    let others = all.keys().filter(|id| {
        too_much.contains(&signed_by(id))
            && chain.removed(**id).is_some()
            && !(in_rooms.contains(id) || placed.contains(id) || needed.contains(id))
    });
    refused.extend(others);
    Keeps { kept, refused }
}

#[cfg(test)]
pub(super) mod tests {
    use super::{super::chain::MAX_JOIN_HEIGHT, *};
    use std::cell::{Cell, RefCell};

    thread_local! {
        /// Smaller rooms for this thread: for removals, and for other changes. Random changes never fill real ones.
        pub static SMALL: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
        /// The rules which are switched off for this thread.
        static OFF: RefCell<Vec<Rule>> = const { RefCell::new(Vec::new()) };
    }
    pub fn is_on(rule: Rule) -> bool {
        OFF.with_borrow(|off| !off.contains(&rule))
    }
    /// Does this on this thread without some rules.
    pub fn without_rules<T>(rules: &[Rule], work: impl FnOnce() -> T) -> T {
        OFF.set(rules.to_vec());
        let done = work();
        OFF.set(Vec::new());
        done
    }

    /// All that a member of a list of `members` can have kept, or all former members together.
    fn room(members: usize) -> usize {
        most_for_removals(members) + MAX_BRANCH_REVISIONS
    }
    /// The sum in the text at [`MAX_STORED_HISTORIES`], for the worst order in which anybody can fill the rooms.
    #[test]
    fn there_is_more_space_than_a_store_can_need() {
        // After the last join each change takes out a member.
        let history = MAX_JOIN_HEIGHT as usize + MAX_MEMBERS;
        // The most which so many removals need that stay in any case.
        let mut most = vec![0];
        for count in 1..=2 * MAX_MEMBERS {
            // The last ones had their room at the same time, when the `earlier` ones were about listed devices.
            let options = (0..count).flat_map(|earlier| {
                let before = most[earlier];
                (earlier.div_ceil(2).max(1)..=MAX_MEMBERS).map(move |members| {
                    let each = (count - earlier) * room(members).min(history);
                    before + each.min((members + 1) * room(members))
                })
            });
            most.push(options.max().unwrap());
        }
        let all = (1..=MAX_MEMBERS).flat_map(|members| {
            let rooms = (members + 1) * room(members);
            (0..=2 * members).map(move |removals| (removals, rooms))
        });
        let needed = all.map(|(removals, rooms)| history + most[removals] + rooms);
        let histories = needed.max().unwrap().div_ceil(MAX_CHAIN_REVISIONS);
        assert_eq!(histories, MAX_STORED_HISTORIES);
    }
}
