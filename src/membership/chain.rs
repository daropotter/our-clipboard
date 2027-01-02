//! Which revisions of one group are allowed, where its history ends and where it has forked.
//!
//! [`Chain::evaluate`] is a pure function of the **set** of revisions: arrival order and repeated
//! copies never change the result. It stores nothing and is re-run when the set changes.
//!
//! A revision is accepted only if every named signature verifies, its parent is accepted, and it
//! applies exactly one change that its signers were allowed to make **in the parent**:
//!
//! | Kind | Change to the member list | Signers |
//! | --- | --- | --- |
//! | Genesis | Founds the group with its only member | The founder |
//! | Join | Adds one device | That device, and a parent member that may add |
//! | Remove | Removes one device | One parent member that may remove, other than the removed one |
//!
//! Change-rights, merge and resolve revisions have no rules yet and are refused.
//!
//! Two accepted revisions without an ancestor relation are a fork. Neither height, time, length
//! nor identifier picks a side, and the member lists are never combined.
//!
//! A member can only follow one of the branches, but **a removal on another one takes effect here as
//! well**, see [`Chain::revoke`]. The set of revisions alone does not tell which of them do: that
//! depends on whether the remover was still trusted here when the removal arrived. So this is the
//! one thing which a device has to remember beside the revisions, as [`Revoked`].
//!
//! **Leave notices are carried, not verified.** Their signature input is not defined yet, so they
//! authorise nothing: a member disappears only through a removal signed as above.
use super::*;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, BinaryHeap},
};

#[cfg(test)]
pub(super) mod steps;
#[cfg(test)]
mod tests;

/// Most revisions one evaluation takes, repeated and refused copies included.
pub const MAX_CHAIN_REVISIONS: usize = 1024;
/// Most bytes of revisions, signatures included, one evaluation takes.
pub const MAX_CHAIN_BYTES: usize = 4 * 1024 * 1024;

/// The last change which may add a device. After it only the members can be removed, one by one, which no history
/// is too long for. So no member can fill the history to stay in it.
///
/// It is a rule for all members, not only for the own offer: whoever does not know it could follow a
/// join which the others refuse.
pub const MAX_JOIN_HEIGHT: u64 = (MAX_CHAIN_REVISIONS - 3 * MAX_MEMBERS) as u64;

/// Which rights the approver of a join may give to the new device. This is not settled, so every
/// caller has to choose. Members with different choices can disagree about the same revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinGrants {
    /// Any combination, including a right the approver does not hold.
    Any,
    /// Only rights the approver holds in the parent.
    HeldByApprover,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainPolicy {
    pub join_grants: JoinGrants,
}

/// The input as a whole is refused; nothing was evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainError {
    TooManyRevisions,
    TooLarge,
}
impl ChainError {
    pub fn message(self) -> &'static str {
        match self {
            Self::TooManyRevisions => "Membership history has too many revisions.",
            Self::TooLarge => "Membership history exceeds its size limit.",
        }
    }
}

/// Why one revision is not part of the history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    /// No copy of the revision has valid signatures of all its named signers.
    InvalidSignature,
    /// It belongs to another group than the trusted one.
    ForeignGroup,
    /// There are no rules for this kind of change yet.
    UnsupportedKind,
    RejectedParent,
    /// The height is not one more than the parent's.
    WrongHeight,
    /// The group name or the alias list differs from the parent.
    GroupDetailsChanged,
    /// Only a join can come from a pairing.
    UnexpectedPairing,
    /// A member who stays has other rights or another label than before.
    MemberAltered,
    /// The member list does not differ by exactly the one device this kind adds or removes.
    WrongMemberChange,
    /// The number or the roles of the signers do not fit this kind of change.
    WrongSigners,
    /// The approving signer is not a member in the parent.
    SignerNotAMember,
    /// The approving signer does not hold the needed right in the parent.
    SignerLacksRight,
    /// The new device gets a right the policy does not let this approver give.
    RightsNotGrantable,
    /// A join after [`MAX_JOIN_HEIGHT`].
    TooLateToJoin,
    /// A leave notice in a join, or more than one in a removal. Nothing needs them there, and they could fill
    /// the history long before the number of changes does.
    UnexpectedNotice,
}
impl Rejection {
    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidSignature => "Membership revision is not validly signed.",
            Self::ForeignGroup => "Membership revision belongs to another group.",
            Self::UnsupportedKind => "This kind of membership change is not supported.",
            Self::RejectedParent => "Membership revision follows a refused revision.",
            Self::WrongHeight => "Membership revision has the wrong height.",
            Self::GroupDetailsChanged => "Membership revision changes the group details.",
            Self::UnexpectedPairing => "Membership revision names a pairing without a join.",
            Self::MemberAltered => "Membership revision alters an unaffected member.",
            Self::WrongMemberChange => "Membership revision makes the wrong member change.",
            Self::WrongSigners => "Membership revision has the wrong signers.",
            Self::SignerNotAMember => "Membership revision is approved by a non-member.",
            Self::SignerLacksRight => "Membership revision is approved without the needed right.",
            Self::RightsNotGrantable => "Membership revision grants rights it may not grant.",
            Self::TooLateToJoin => {
                "The group has had too many changes to take another device; members can still be removed."
            }
            Self::UnexpectedNotice => "Membership revision carries leave notices without need.",
        }
    }
}

/// Which removals outside its own history a device has applied. Whoever was put out stays out, also when the device
/// which has signed that is removed later, or is paired again after that. A removal is only dropped from here if
/// another one says the same: see [`super::room`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Revoked {
    /// Applied removals. All of them are among the revisions.
    pub removals: BTreeSet<RevisionId>,
    /// The memberships which their own devices have ended by leaving, by the revision which has added the
    /// device, each with the last head which the device says it has known. None if that head is not known
    /// here: then nobody can tell which of its changes are later than that.
    pub left: BTreeMap<RevisionId, Option<RevisionId>>,
}
impl Revoked {
    pub fn len(&self) -> usize {
        self.removals.len() + self.left.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Where the accepted history ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status<'a> {
    /// The trusted group's genesis is not among the accepted revisions.
    Empty,
    /// One head, which every accepted revision leads to.
    Head(RevisionId),
    /// A fork. A person has to decide; nothing here chooses a side.
    Conflict {
        /// The competing heads, ascending.
        heads: &'a [RevisionId],
        /// The latest revision all of them share.
        common_ancestor: RevisionId,
    },
}

/// How a peer's head stands to this device's head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadRelation {
    Same,
    /// The peer's head is an ancestor of this device's: the peer needs revisions.
    PeerBehind,
    /// The peer's head descends from this device's: this device needs to move to it.
    PeerAhead,
    /// The two are on different branches.
    Diverged,
    /// One of the two is not an accepted revision here.
    Unknown,
}

/// The first and the last number of a revision in a walk over the tree.
type Span = (u32, u32);

#[derive(Clone)]
struct Node<'a> {
    body: &'a RevisionBody,
    /// The device a removal takes out.
    removed: Option<[u8; 32]>,
    /// When a walk over the tree comes to this revision, and when it has seen all which build on it.
    span: Span,
    /// For each member, in the order of the list, the revision which has let it in, as its place in
    /// [`Chain::numbered`]. An ID for each would take far more memory in a full store.
    admissions: Vec<u32>,
}
impl<'a> Node<'a> {
    fn new(body: &'a RevisionBody, removed: Option<[u8; 32]>) -> Self {
        Self {
            body,
            removed,
            span: (0, 0),
            admissions: Vec::new(),
        }
    }
    /// The number of the revision which has let `key` in.
    fn admission(&self, key: &[u8; 32]) -> Option<u32> {
        position(self.body, key).map(|index| self.admissions[index])
    }
}

/// One revision is looked at.
fn count_step() {
    #[cfg(test)]
    steps::count();
}

/// The verdict on one set of revisions of one group.
#[derive(Clone)]
pub struct Chain<'a> {
    accepted: BTreeMap<RevisionId, Node<'a>>,
    /// The revisions in the order in which they were accepted. It can name some which are not here any more, see
    /// [`Self::only`], so this only says what a number means.
    numbered: Vec<RevisionId>,
    rejected: BTreeMap<RevisionId, Rejection>,
    pending: BTreeSet<RevisionId>,
    missing: BTreeSet<RevisionId>,
    heads: Vec<RevisionId>,
    common_ancestor: Option<RevisionId>,
    /// The answers of [`Self::signed_as`].
    signed_as: RefCell<BTreeMap<RevisionId, Option<RevisionId>>>,
    /// The answers of [`Self::first_owed`], by the revision which has let the device in.
    owed: RefCell<BTreeMap<RevisionId, RevisionId>>,
}

/// Where `key` is in the list.
fn position(body: &RevisionBody, key: &[u8; 32]) -> Option<usize> {
    let members = &body.members;
    members.binary_search_by_key(key, |member| member.key).ok()
}
fn find<'a>(body: &'a RevisionBody, key: &[u8; 32]) -> Option<&'a Member> {
    position(body, key).map(|index| &body.members[index])
}

/// Members of `of` which `other` does not have.
fn only_in<'a>(of: &'a RevisionBody, other: &RevisionBody) -> Vec<&'a Member> {
    of.members
        .iter()
        .filter(|member| find(other, &member.key).is_none())
        .collect()
}

/// Judges a join or a removal against its accepted parent, and names the removed device.
pub(super) fn judge(
    child: &RevisionBody,
    parent: &RevisionBody,
    policy: ChainPolicy,
) -> Result<Option<[u8; 32]>, Rejection> {
    if parent.height.checked_add(1) != Some(child.height) {
        return Err(Rejection::WrongHeight);
    }
    if child.name != parent.name || child.aliases != parent.aliases {
        return Err(Rejection::GroupDetailsChanged);
    }
    let altered = child
        .members
        .iter()
        .any(|member| find(parent, &member.key).is_some_and(|before| before != member));
    if altered {
        return Err(Rejection::MemberAltered);
    }
    let added = only_in(child, parent);
    let removed = only_in(parent, child);
    match child.kind {
        RevisionKind::Join => {
            let ([joiner], []) = (added.as_slice(), removed.as_slice()) else {
                return Err(Rejection::WrongMemberChange);
            };
            if child.signers.len() != 2 || !child.signers.contains(&joiner.key) {
                return Err(Rejection::WrongSigners);
            }
            let approver = child
                .signers
                .iter()
                .find(|key| **key != joiner.key)
                .and_then(|key| find(parent, key))
                .ok_or(Rejection::SignerNotAMember)?;
            if !approver.rights.may_add {
                return Err(Rejection::SignerLacksRight);
            }
            let held = approver.rights;
            if policy.join_grants == JoinGrants::HeldByApprover
                && ((joiner.rights.may_add && !held.may_add)
                    || (joiner.rights.may_remove && !held.may_remove))
            {
                return Err(Rejection::RightsNotGrantable);
            }
            if !child.leave_notices.is_empty() {
                return Err(Rejection::UnexpectedNotice);
            }
            if child.height > MAX_JOIN_HEIGHT {
                return Err(Rejection::TooLateToJoin);
            }
            Ok(None)
        }
        RevisionKind::Remove => {
            if child.pairing_request != [0; 16] || child.pairing_binding != [0; 32] {
                return Err(Rejection::UnexpectedPairing);
            }
            let ([], [gone]) = (added.as_slice(), removed.as_slice()) else {
                return Err(Rejection::WrongMemberChange);
            };
            let [signer] = child.signers.as_slice() else {
                return Err(Rejection::WrongSigners);
            };
            if *signer == gone.key {
                return Err(Rejection::WrongSigners);
            }
            let approver = find(parent, signer).ok_or(Rejection::SignerNotAMember)?;
            if !approver.rights.may_remove {
                return Err(Rejection::SignerLacksRight);
            }
            if child.leave_notices.len() > 1 {
                return Err(Rejection::UnexpectedNotice);
            }
            Ok(Some(gone.key))
        }
        // Genesis has no parent and the other kinds are refused before this point.
        _ => Err(Rejection::UnsupportedKind),
    }
}

impl<'a> Chain<'a> {
    /// Judges `revisions` as the history of `group`, the group this device already trusts.
    /// Signatures are verified here, so merely decoded revisions may be passed.
    pub fn evaluate(
        group: GroupId,
        revisions: &'a [Revision],
        policy: ChainPolicy,
    ) -> Result<Self, ChainError> {
        Self::evaluate_histories(1, group, revisions, policy)
    }

    /// The same for revisions which are not to be kept together: `histories` times as many may be
    /// judged as one history may have.
    pub(super) fn evaluate_histories(
        histories: usize,
        group: GroupId,
        revisions: &'a [Revision],
        policy: ChainPolicy,
    ) -> Result<Self, ChainError> {
        if revisions.len() > histories * MAX_CHAIN_REVISIONS {
            return Err(ChainError::TooManyRevisions);
        }
        let mut size = 0;
        for revision in revisions {
            size += revision.to_wire().len();
            if size > histories * MAX_CHAIN_BYTES {
                return Err(ChainError::TooLarge);
            }
        }

        // One verdict per revision ID. A badly signed copy must not hide a good one.
        let mut bodies: BTreeMap<RevisionId, (&'a RevisionBody, bool)> = BTreeMap::new();
        for revision in revisions {
            let id = revision
                .body()
                .id()
                .expect("a Revision holds a validated body");
            let (_, signed) = bodies.entry(id).or_insert((revision.body(), false));
            *signed = *signed || revision.verify_signatures().is_ok();
        }

        let mut chain = Self {
            accepted: BTreeMap::new(),
            numbered: Vec::new(),
            rejected: BTreeMap::new(),
            pending: BTreeSet::new(),
            missing: BTreeSet::new(),
            heads: Vec::new(),
            common_ancestor: None,
            signed_as: RefCell::default(),
            owed: RefCell::default(),
        };
        let mut children: BTreeMap<RevisionId, Vec<RevisionId>> = BTreeMap::new();
        // Revisions with a verdict whose children still need one.
        let mut ready = Vec::new();
        for (&id, &(body, signed)) in &bodies {
            let own_group = body.group_id().expect("a Revision holds a validated body");
            let refusal = if !signed {
                Some(Rejection::InvalidSignature)
            } else if own_group != group {
                Some(Rejection::ForeignGroup)
            } else if !matches!(
                body.kind,
                RevisionKind::Genesis | RevisionKind::Join | RevisionKind::Remove
            ) {
                Some(Rejection::UnsupportedKind)
            } else {
                None
            };
            if let Some(refusal) = refusal {
                chain.rejected.insert(id, refusal);
                ready.push(id);
            } else if body.kind == RevisionKind::Genesis {
                if body.pairing_request != [0; 16] || body.pairing_binding != [0; 32] {
                    chain.rejected.insert(id, Rejection::UnexpectedPairing);
                } else {
                    chain.accept(id, Node::new(body, None));
                }
                ready.push(id);
            } else {
                children.entry(body.parents[0]).or_default().push(id);
            }
        }

        while let Some(parent_id) = ready.pop() {
            for id in children.remove(&parent_id).unwrap_or_default() {
                let body = bodies[&id].0;
                let verdict = chain
                    .accepted
                    .get(&parent_id)
                    .ok_or(Rejection::RejectedParent)
                    .and_then(|parent| judge(body, parent.body, policy));
                match verdict {
                    Ok(removed) => {
                        chain.accept(id, Node::new(body, removed));
                    }
                    Err(refusal) => {
                        chain.rejected.insert(id, refusal);
                    }
                }
                ready.push(id);
            }
        }

        // What is left hangs, directly or not, on a revision which is not in the input.
        for (parent, waiting) in children {
            if !bodies.contains_key(&parent) {
                chain.missing.insert(parent);
            }
            chain.pending.extend(waiting);
        }

        chain.find_heads();
        chain.number();
        Ok(chain)
    }

    /// Adds a revision which was judged. All on which it builds have to be here already. A member which was there before
    /// keeps its membership, and any other one has it from this revision.
    ///
    /// This holds only as long as the parents agree about each membership. Otherwise it would take the one of the first
    /// parent, which can have ended, so a change for which they do not agree has to bring its own.
    fn accept(&mut self, id: RevisionId, mut node: Node<'a>) {
        let number = self.numbered.len() as u32;
        let admission = |member: &Member| {
            let mut parents = node.body.parents.iter();
            let earlier = parents.find_map(|parent| self.accepted[parent].admission(&member.key));
            earlier.unwrap_or(number)
        };
        node.admissions = node.body.members.iter().map(admission).collect();
        self.numbered.push(id);
        self.accepted.insert(id, node);
    }

    /// Numbers the tree, so that [`Self::is_ancestor`] does not have to walk it. A peer chooses how far apart the
    /// revisions are, and there are many questions of that kind for each of them.
    fn number(&mut self) {
        let mut children: BTreeMap<Option<RevisionId>, Vec<RevisionId>> = BTreeMap::new();
        for (id, node) in &self.accepted {
            let parent = node.body.parents.first().copied();
            children.entry(parent).or_default().push(*id);
        }
        // Whether all which build on it were seen.
        let mut open = vec![(None, false)];
        let mut count = 0;
        while let Some((at, is_seen)) = open.pop() {
            count += 1;
            let node = at.and_then(|id| self.accepted.get_mut(&id));
            if let Some(node) = node {
                match is_seen {
                    true => node.span.1 = count,
                    false => node.span.0 = count,
                }
            }
            if !is_seen {
                open.push((at, true));
                let next = children.remove(&at).unwrap_or_default();
                open.extend(next.into_iter().map(|id| (Some(id), false)));
            }
        }
    }

    fn find_heads(&mut self) {
        let accepted = self.accepted.values();
        let parents: BTreeSet<RevisionId> = accepted
            .flat_map(|node| node.body.parents.iter().copied())
            .collect();
        let ids = self.accepted.keys().copied();
        self.heads = ids.filter(|id| !parents.contains(id)).collect();
        self.common_ancestor = self.shared_by_heads();
    }

    /// The same history with only these of its accepted revisions, which have to include all on which they build.
    /// Nothing has to be verified again for that. The numbers of the rest stay in order.
    pub(super) fn only(mut self, kept: impl Fn(RevisionId) -> bool) -> Self {
        self.accepted.retain(|id, _| kept(*id));
        self.find_heads();
        self
    }
    /// The accepted revisions.
    pub(super) fn ids(&self) -> impl Iterator<Item = RevisionId> + '_ {
        self.accepted.keys().copied()
    }
    pub(super) fn parents(&self, id: RevisionId) -> &'a [RevisionId] {
        self.revision(id).map_or(&[], |body| &body.parents)
    }
    /// The device which a removal takes out.
    pub(super) fn removed(&self, id: RevisionId) -> Option<[u8; 32]> {
        self.accepted.get(&id)?.removed
    }

    /// `from` and its ancestors, the highest first; nothing if `from` is not accepted.
    pub(super) fn lineage(&self, from: RevisionId) -> impl Iterator<Item = RevisionId> + '_ {
        self.ancestors(from, |_| false)
    }
    /// The same without those which are known. Whatever lies before a known one has to be known as well, since this
    /// does not look behind it. Do not end [`Self::lineage`] at the first known one instead: what comes after
    /// that can still be new, on the way over another parent.
    pub(super) fn ancestors<'c>(
        &'c self,
        from: RevisionId,
        is_known: impl Fn(&RevisionId) -> bool + 'c,
    ) -> impl Iterator<Item = RevisionId> + 'c {
        // The parents are only there so that no revision has to be looked up twice.
        let entry = |id: &RevisionId| {
            let body = self.revision(*id)?;
            Some((body.height, *id, &body.parents[..]))
        };
        let mut open: BinaryHeap<_> = entry(&from).into_iter().collect();
        std::iter::from_fn(move || {
            while let Some(next) = open.pop() {
                count_step();
                // Several which build on it have named it. All of them are higher, so they were here before.
                while open.peek() == Some(&next) {
                    open.pop();
                }
                let (_, id, parents) = next;
                if !is_known(&id) {
                    open.extend(parents.iter().filter_map(entry));
                    return Some(id);
                }
            }
            None
        })
    }

    /// The latest revision in every head's history. Accepted revisions form a tree, so it is the
    /// lowest of the points where the other heads leave the first head's history.
    fn shared_by_heads(&self) -> Option<RevisionId> {
        let (first, others) = self.heads.split_first()?;
        let history: BTreeSet<RevisionId> = self.lineage(*first).collect();
        others
            .iter()
            .filter_map(|head| self.lineage(*head).find(|id| history.contains(id)))
            .chain([*first])
            .min_by_key(|id| self.accepted[id].body.height)
    }

    pub fn status(&self) -> Status<'_> {
        match (self.heads.as_slice(), self.common_ancestor) {
            ([head], _) => Status::Head(*head),
            ([_, _, ..], Some(common_ancestor)) => Status::Conflict {
                heads: &self.heads,
                common_ancestor,
            },
            _ => Status::Empty,
        }
    }

    /// The body of an accepted revision.
    pub fn revision(&self, id: RevisionId) -> Option<&'a RevisionBody> {
        self.accepted.get(&id).map(|node| node.body)
    }

    pub fn rejection(&self, id: RevisionId) -> Option<Rejection> {
        self.rejected.get(&id).copied()
    }

    /// Revisions with no verdict yet, because an ancestor is not in the input.
    pub fn pending(&self) -> &BTreeSet<RevisionId> {
        &self.pending
    }

    /// The absent parents to ask peers for.
    pub fn missing(&self) -> &BTreeSet<RevisionId> {
        &self.missing
    }

    /// Whether `ancestor` is `of` itself or lies before it. Both have to be accepted.
    pub fn is_ancestor(&self, ancestor: RevisionId, of: RevisionId) -> bool {
        count_step();
        let nodes = self.accepted.get(&ancestor).zip(self.accepted.get(&of));
        nodes
            .is_some_and(|(first, last)| first.span.0 <= last.span.0 && last.span.1 <= first.span.1)
    }

    pub fn relation(&self, own_head: RevisionId, peer_head: RevisionId) -> HeadRelation {
        if !self.accepted.contains_key(&own_head) || !self.accepted.contains_key(&peer_head) {
            HeadRelation::Unknown
        } else if own_head == peer_head {
            HeadRelation::Same
        } else if self.is_ancestor(peer_head, own_head) {
            HeadRelation::PeerBehind
        } else if self.is_ancestor(own_head, peer_head) {
            HeadRelation::PeerAhead
        } else {
            HeadRelation::Diverged
        }
    }

    /// The revision which made `key` a member at `at`: the latest one before it which has added the
    /// device, or the genesis for the founder. None if it is not a member there.
    pub fn admission(&self, at: RevisionId, key: &[u8; 32]) -> Option<RevisionId> {
        count_step();
        let number = self.accepted.get(&at)?.admission(key)?;
        Some(self.numbered[number as usize])
    }

    /// The member which has approved this join or removal, and the parent in which it was one. The new device signs a
    /// join as well, but is no member before it.
    pub(super) fn approver(&self, change: RevisionId) -> Option<([u8; 32], RevisionId)> {
        self.approvers(change).first().copied()
    }
    /// The same for each parent of a change.
    fn approvers(&self, change: RevisionId) -> Vec<([u8; 32], RevisionId)> {
        let signers = self.revision(change).map_or(&[][..], |body| &body.signers);
        let approver = |parent: &RevisionId| {
            let before = self.revision(*parent)?;
            let approver = signers.iter().find(|key| find(before, key).is_some())?;
            Some((*approver, *parent))
        };
        self.parents(change).iter().filter_map(approver).collect()
    }

    /// The first membership of `key` on which the one at `at` depends, directly or through others. Follow the
    /// approvals back even through admissions which a removal has known: the removed device may already have approved
    /// one of them. All these admissions are in one history, so whoever knows any of the device knows this one.
    ///
    /// It depends only on the revision which has let the device in, and is remembered for that. A line of approvals can be
    /// as long as the history, and the question comes up for every change and every removal.
    fn first_owed(&self, at: RevisionId, key: &[u8; 32]) -> Option<RevisionId> {
        let own = self.admission(at, key)?;
        if let Some(known) = self.owed.borrow().get(&own) {
            return Some(*known);
        }
        let (mut first, mut admission) = (own, own);
        while let Some((by, parent)) = self.approver(admission)
            && let Some(earlier) = self.admission(parent, &by)
        {
            admission = earlier;
            if by == *key {
                first = admission;
            }
        }
        self.owed.borrow_mut().insert(own, first);
        Some(first)
    }
    /// Whether this removal ends a membership at `at` which depends on `first`: see [`Self::first_owed`]. It ends the
    /// membership which its signer knew, and a later pairing counts only if it does not depend on that
    /// one. A removal in the history of `at` already acts through the member list there.
    fn ends(&self, at: RevisionId, first: Option<RevisionId>, removal: RevisionId) -> bool {
        !self.is_ancestor(removal, at)
            && first.is_some_and(|first| self.is_ancestor(first, removal))
    }

    /// Whether the membership which `key` has at `at` has ended, by an applied removal or because the device has
    /// left. If the question is whether the device could still sign `signed`, an end does not count which
    /// came after that for certain: a removal which follows it, or a notice which names it as known.
    fn is_out(
        &self,
        at: RevisionId,
        key: &[u8; 32],
        revoked: &Revoked,
        signed: Option<RevisionId>,
    ) -> bool {
        let counts = |end| signed.is_none_or(|change| !self.is_ancestor(change, end));
        if !revoked.left.is_empty()
            && let Some(admission) = self.admission(at, key)
            && let Some(last) = revoked.left.get(&admission)
            && (signed.is_none() || last.is_some_and(counts))
        {
            return true;
        }
        let mut removals = (revoked.removals.iter().copied())
            .inspect(|_| count_step())
            .filter(|removal| self.removed(*removal) == Some(*key))
            .filter(|removal| counts(*removal))
            .peekable();
        if removals.peek().is_none() {
            return false;
        }
        let first = self.first_owed(at, key);
        removals.any(|removal| self.ends(at, first, removal))
    }
    /// From the first to the last number of all which has ended the membership of `key` at `at`: see [`Self::is_out`].
    /// All of these follow a change exactly if its own span is around that.
    fn ended(&self, at: RevisionId, key: &[u8; 32], revoked: &Revoked) -> Option<Span> {
        let first = self.first_owed(at, key);
        let removals = (revoked.removals.iter())
            .inspect(|_| count_step())
            .filter(|removal| self.removed(**removal) == Some(*key))
            .filter(|removal| self.ends(at, first, **removal));
        let admission = self.admission(at, key);
        let last = admission.and_then(|admission| revoked.left.get(&admission)?.as_ref());
        // Nothing is around a head which is not here.
        let spans =
            (removals.chain(last)).map(|id| self.accepted.get(id).map_or((0, 0), |n| n.span));
        spans.reduce(|all, span| (all.0.min(span.0), all.1.max(span.1)))
    }
    fn is_revoked(&self, at: RevisionId, key: &[u8; 32], revoked: &Revoked) -> bool {
        self.is_out(at, key, revoked, None)
    }
    /// Whether a device which is out here has approved this change, as the remover or for the new device. The
    /// own head must not follow it. A change on which the removal itself builds is older than that, and
    /// whoever has signed the removal has accepted it. The same holds for one which a device had known when
    /// it left.
    pub(super) fn is_by_revoked(&self, change: RevisionId, revoked: &Revoked) -> bool {
        let mut approvers = self.approvers(change).into_iter();
        approvers.any(|(by, parent)| self.is_out(parent, &by, revoked, Some(change)))
    }
    /// Whether this removal ends the membership which its device has at `at`: see [`Self::ends`].
    pub(super) fn ends_at(&self, at: RevisionId, removal: RevisionId) -> bool {
        self.removed(removal)
            .is_some_and(|gone| self.ends(at, self.first_owed(at, &gone), removal))
    }

    /// The membership with which this removal was signed. It is remembered, since a device can stop very many times on
    /// its way, and has to judge all removals each time.
    fn signed_as(&self, removal: RevisionId) -> Option<RevisionId> {
        let known = self.signed_as.borrow().get(&removal).copied();
        known.unwrap_or_else(|| {
            let approver = self.approver(removal);
            let admission = approver.and_then(|(signer, parent)| self.admission(parent, &signer));
            self.signed_as.borrow_mut().insert(removal, admission);
            admission
        })
    }

    /// What is revoked after this device has moved from `from` to `to`, a descendant or the same
    /// revision, while it already had `before`.
    ///
    /// A removal outside the history of `to` is applied if its signer had, at any revision on that way,
    /// the same membership with which it has signed, and was not put out itself `before`. So one which
    /// arrives **together** with the removal of its signer counts, as if it had come first: it only
    /// narrows access, and whoever delivers the two could have delivered them one after the other. A
    /// removal by a device which was out before it arrived has no effect, and gets none by a later
    /// pairing of that device. Except if that one has left itself, and says that it knew the removal. Nor
    /// has one which ends no membership at `to`: see [`Self::ends`].
    ///
    /// **What was in force `before` stays, and its signer is not looked at again.** This is a product decision
    /// of 2026-12-26: an accepted removal holds also when its signer is removed later, and the removed device
    /// returns only through a new pairing of its own. A new pairing of the signer changes nothing about it
    /// either. The membership of the signer matters only for a removal which had no effect until then.
    ///
    /// Removals which were known but had no effect are judged again each time, because their signer
    /// may have become a member here meanwhile. This makes the result the same as if they came now.
    pub fn revoke(&self, from: RevisionId, to: RevisionId, before: &Revoked) -> Revoked {
        self.revoke_of(from, to, before, |_| true)
    }
    /// The same, but without a new removal which is not one of `these`.
    pub(super) fn revoke_of(
        &self,
        from: RevisionId,
        to: RevisionId,
        before: &Revoked,
        these: impl Fn(&RevisionId) -> bool,
    ) -> Revoked {
        let history: BTreeSet<RevisionId> = self.lineage(to).collect();
        // There can be very many removals, but they are about few devices and signed by few.
        let mut stands: BTreeMap<_, (Option<RevisionId>, Option<Span>)> = BTreeMap::new();
        let mut could_remove = |removal: RevisionId| {
            let signer = self.approver(removal).map(|(signer, _)| signer);
            let Some((signer, admission)) = signer.zip(self.signed_as(removal)) else {
                return false;
            };
            if !history.contains(&admission) {
                return false;
            }
            // Where this membership is on that way for the first time, if it is.
            let at = match self.is_ancestor(admission, from) {
                true => from,
                false => admission,
            };
            let (stands, ended) = *stands
                .entry((at, signer))
                .or_insert_with(|| (self.admission(at, &signer), self.ended(at, &signer, before)));
            // An end which follows this removal came after it for certain.
            let own = self.accepted[&removal].span;
            let is_later = |ended: Span| own.0 <= ended.0 && ended.1 <= own.1;
            stands == Some(admission) && ended.is_none_or(is_later)
        };
        let mut owed: BTreeMap<[u8; 32], Option<RevisionId>> = BTreeMap::new();
        let mut ends = |removal: RevisionId, gone: [u8; 32]| {
            let first = owed.entry(gone);
            let first = first.or_insert_with(|| self.first_owed(to, &gone));
            self.ends(to, *first, removal)
        };
        let mut revoked = before.clone();
        for (id, node) in &self.accepted {
            count_step();
            if let Some(gone) = node.removed
                && !history.contains(id)
                && !before.removals.contains(id)
                && these(id)
                && ends(*id, gone)
                && could_remove(*id)
            {
                revoked.removals.insert(*id);
            }
        }
        revoked
    }

    /// The devices which were removed and are not trusted at `at`, the latest first, each with the
    /// removal which has ended its last membership. One which has ended that membership by itself is left
    /// out: it knows that.
    pub(super) fn dismissed(
        &self,
        at: RevisionId,
        revoked: &Revoked,
    ) -> Vec<([u8; 32], RevisionId)> {
        let height = |removal: &RevisionId| self.accepted[removal].body.height;
        let listed = |key: &[u8; 32]| {
            let own = self.revision(at);
            own.is_some_and(|own| find(own, key).is_some())
        };
        let elsewhere = revoked.removals.iter().copied();
        let elsewhere = elsewhere.filter(|removal| self.ends_at(at, *removal));
        // After a removal in its own history, a device which is listed has come back.
        let own = (self.lineage(at)).filter(|removal| {
            let removed = self.accepted[removal].removed;
            removed.is_some_and(|key| !listed(&key))
        });
        let mut removals: Vec<RevisionId> = elsewhere.chain(own).collect();
        removals.sort_by_key(|removal| std::cmp::Reverse(height(removal)));
        let (mut seen, mut out) = (self.trusted_members(at, revoked), Vec::new());
        for removal in removals {
            let Node { body, removed, .. } = &self.accepted[&removal];
            if let Some(key) = *removed
                && seen.insert(key)
            {
                let member_at = match listed(&key) {
                    true => Some(at),
                    false => body.parents.first().copied(),
                };
                let admission = member_at.and_then(|at| self.admission(at, &key));
                if admission.is_none_or(|admission| !revoked.left.contains_key(&admission)) {
                    out.push((key, removal));
                }
            }
        }
        out
    }

    /// Whether `at` has made `key` a member: the only kind of revision which a notice can end.
    pub(super) fn admits(&self, at: RevisionId, key: &[u8; 32]) -> bool {
        self.revision(at).is_some_and(|body| {
            let mut earlier = body.parents.iter().filter_map(|id| self.revision(*id));
            find(body, key).is_some() && earlier.all(|before| find(before, key).is_none())
        })
    }

    /// Whether the membership which this notice ends is the last one of its device as far as `at` tells.
    pub(super) fn is_about_the_last(&self, at: RevisionId, notice: &LeaveNotice) -> bool {
        (self.lineage(at).find(|id| self.admits(*id, &notice.device))).is_none_or(|last| {
            last == notice.admitted_at || !self.is_ancestor(notice.admitted_at, last)
        })
    }

    /// The notices inside these accepted revisions which end a membership. Only a removal of the device itself
    /// can carry one. If any other could, a device would still be in the list after it, and could go on to
    /// change that list for those who come later, while all others count it as gone.
    ///
    /// One about an earlier membership counts as well: it is kept with its revision anyway, and on another
    /// branch that membership can be the last one.
    pub(super) fn embedded_notices(
        &self,
        group: GroupId,
        within: impl Iterator<Item = RevisionId>,
    ) -> Vec<&'a LeaveNotice> {
        within
            .filter_map(|id| self.accepted.get(&id))
            .flat_map(|Node { body, removed, .. }| {
                let own = move |notice: &&LeaveNotice| *removed == Some(notice.device);
                body.leave_notices.iter().filter(own)
            })
            .filter(|notice| self.admits(notice.admitted_at, &notice.device))
            .filter(|notice| notice.verify(group).is_ok())
            .collect()
    }

    /// The devices a member standing at `own_head` may trust: its member list, less every device
    /// which an applied removal has taken out. A removal elsewhere can therefore only narrow access;
    /// nothing on another branch widens it.
    pub fn trusted_members(&self, own_head: RevisionId, revoked: &Revoked) -> BTreeSet<[u8; 32]> {
        let members = self.revision(own_head).map_or(&[][..], |own| &own.members);
        members
            .iter()
            .map(|member| member.key)
            .filter(|key| !self.is_revoked(own_head, key, revoked))
            .collect()
    }

    /// Whether clipboard text may pass between this device and a peer. Both heads have to be the
    /// same, so nothing crosses a fork or reaches a device which still has to catch up, and both
    /// devices have to be trusted at that head. `own` and `peer` are a head and a key each.
    pub fn may_exchange(
        &self,
        own: (RevisionId, &[u8; 32]),
        peer: (RevisionId, &[u8; 32]),
        revoked: &Revoked,
    ) -> bool {
        let trusted = self.trusted_members(own.0, revoked);
        self.relation(own.0, peer.0) == HeadRelation::Same
            && trusted.contains(own.1)
            && trusted.contains(peer.1)
    }
}
