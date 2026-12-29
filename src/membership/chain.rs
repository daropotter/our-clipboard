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
    collections::{BTreeMap, BTreeSet},
};

#[cfg(test)]
mod tests;

/// Most revisions one evaluation takes, repeated and refused copies included.
pub const MAX_CHAIN_REVISIONS: usize = 1024;
/// Most bytes of revisions, signatures included, one evaluation takes.
pub const MAX_CHAIN_BYTES: usize = 4 * 1024 * 1024;

/// The last change which may add a device. After it there is still room to remove every other member, and for
/// as many revisions of other versions as a store keeps. So no member can fill the history to stay in it.
///
/// It is a rule for all members, not only for the own offer: whoever does not know it could follow a
/// join which the others refuse.
pub const MAX_JOIN_HEIGHT: u64 =
    (MAX_CHAIN_REVISIONS - super::store::MAX_BRANCH_REVISIONS - MAX_MEMBERS) as u64;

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

/// A removal which is in force, although there was no room for its branch. This is all that is needed to judge
/// whom it takes out here, and on which changes it builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unkept {
    pub gone: [u8; 32],
    /// The last kept revision which the remover knew.
    pub known: RevisionId,
    /// To find it again once it is kept. The same as `known` stands for any further ones: see
    /// [`MAX_UNKEPT`].
    pub removal: RevisionId,
}
/// For how many of them it is written down which they are. Anybody who may remove can sign as many as it likes, but
/// a store can never keep more than these.
pub(super) const MAX_UNKEPT: usize = MAX_CHAIN_REVISIONS;

/// Which removals outside its own history a device has applied. It only grows, so whoever was put out
/// stays out, also when the device which has signed that is removed later, or is paired again after that.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Revoked {
    /// Applied removals which are among the revisions.
    pub removals: BTreeSet<RevisionId>,
    /// Those which could not be kept. One which is kept later becomes one of the others.
    pub unkept: BTreeSet<Unkept>,
}
impl Revoked {
    pub fn len(&self) -> usize {
        self.removals.len() + self.unkept.len()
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

#[derive(Clone, Copy)]
struct Node<'a> {
    body: &'a RevisionBody,
    /// The device a removal takes out.
    removed: Option<[u8; 32]>,
    /// When a walk over the tree comes to this revision, and when it has seen all which build on it.
    span: (u32, u32),
}
impl<'a> Node<'a> {
    fn new(body: &'a RevisionBody, removed: Option<[u8; 32]>) -> Self {
        let span = (0, 0);
        Self {
            body,
            removed,
            span,
        }
    }
}

/// The verdict on one set of revisions of one group.
#[derive(Clone)]
pub struct Chain<'a> {
    accepted: BTreeMap<RevisionId, Node<'a>>,
    rejected: BTreeMap<RevisionId, Rejection>,
    pending: BTreeSet<RevisionId>,
    missing: BTreeSet<RevisionId>,
    heads: Vec<RevisionId>,
    common_ancestor: Option<RevisionId>,
    /// The answers of [`Self::signed_as`].
    signed_as: RefCell<BTreeMap<RevisionId, Option<RevisionId>>>,
}

fn find<'a>(body: &'a RevisionBody, key: &[u8; 32]) -> Option<&'a Member> {
    body.members
        .binary_search_by_key(key, |member| member.key)
        .ok()
        .map(|index| &body.members[index])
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
            rejected: BTreeMap::new(),
            pending: BTreeSet::new(),
            missing: BTreeSet::new(),
            heads: Vec::new(),
            common_ancestor: None,
            signed_as: RefCell::default(),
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
                    chain.accepted.insert(id, Node::new(body, None));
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
                        chain.accepted.insert(id, Node::new(body, removed));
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
            .filter_map(|node| node.body.parents.first().copied())
            .collect();
        let ids = self.accepted.keys().copied();
        self.heads = ids.filter(|id| !parents.contains(id)).collect();
        self.common_ancestor = self.shared_by_heads();
    }

    /// The accepted revisions.
    #[cfg(test)]
    pub(super) fn ids(&self) -> impl Iterator<Item = RevisionId> + '_ {
        self.accepted.keys().copied()
    }
    /// The device which a removal takes out.
    pub(super) fn removed(&self, id: RevisionId) -> Option<[u8; 32]> {
        self.accepted.get(&id)?.removed
    }

    /// `from` and its ancestors, newest first; nothing if `from` is not accepted.
    pub(super) fn lineage(&self, from: RevisionId) -> impl Iterator<Item = RevisionId> + '_ {
        std::iter::successors(self.accepted.contains_key(&from).then_some(from), |id| {
            self.accepted[id].body.parents.first().copied()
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
        let is_member = |id| {
            self.revision(id)
                .is_some_and(|body| find(body, key).is_some())
        };
        self.lineage(at).take_while(|id| is_member(*id)).last()
    }

    /// The member which has approved this join or removal. The new device signs a join as well, but is no
    /// member before it.
    pub(super) fn approver(&self, change: RevisionId) -> Option<([u8; 32], RevisionId)> {
        let body = self.revision(change)?;
        let parent = *body.parents.first()?;
        let before = self.revision(parent)?;
        let mut signers = body.signers.iter();
        let approver = signers.find(|key| find(before, key).is_some())?;
        Some((*approver, parent))
    }

    /// The first membership of `key` on which the one at `at` depends, directly or through others. Follow the
    /// approvals back even through admissions which a removal has known: the removed device may already have approved
    /// one of them. All these admissions are in one history, so whoever knows any of the device knows this one.
    fn first_owed(&self, at: RevisionId, key: &[u8; 32]) -> Option<RevisionId> {
        let (mut by, mut at, mut first) = (*key, at, None);
        while let Some(admission) = self.admission(at, &by) {
            if by == *key {
                first = Some(admission);
            }
            let Some(approved) = self.approver(admission) else {
                break;
            };
            (by, at) = approved;
        }
        first
    }
    /// Whether this removal ends a membership at `at` which depends on `first`: see [`Self::first_owed`]. It ends the
    /// membership which its signer knew, and a later pairing counts only if it does not depend on that
    /// one. A removal in the history of `at` already acts through the member list there.
    fn ends(&self, at: RevisionId, first: Option<RevisionId>, removal: RevisionId) -> bool {
        !self.is_ancestor(removal, at)
            && first.is_some_and(|first| self.is_ancestor(first, removal))
    }

    /// Whether an applied removal has ended the membership which `key` has at `at`. One which follows
    /// `but_for` does not count.
    fn is_out(
        &self,
        at: RevisionId,
        key: &[u8; 32],
        revoked: &Revoked,
        but_for: Option<RevisionId>,
    ) -> bool {
        let counts = |removal| but_for.is_none_or(|change| !self.is_ancestor(change, removal));
        let mut removals = (revoked.removals.iter().copied())
            .filter(|removal| self.removed(*removal) == Some(*key))
            .filter(|removal| counts(*removal))
            .peekable();
        let unkept = revoked.unkept.iter().filter(|unkept| unkept.gone == *key);
        let mut unkept = unkept
            .map(|unkept| unkept.known)
            .filter(|known| counts(*known))
            .peekable();
        if removals.peek().is_none() && unkept.peek().is_none() {
            return false;
        }
        let first = self.first_owed(at, key);
        removals.any(|removal| self.ends(at, first, removal))
            || unkept.any(|known| first.is_some_and(|first| self.is_ancestor(first, known)))
    }
    fn is_revoked(&self, at: RevisionId, key: &[u8; 32], revoked: &Revoked) -> bool {
        self.is_out(at, key, revoked, None)
    }
    /// Whether a device which is out here has approved this change, as the remover or for the new device. The
    /// own head must not follow it. A change on which the removal itself builds is older than that, and
    /// whoever has signed the removal has accepted it.
    pub(super) fn is_by_revoked(&self, change: RevisionId, revoked: &Revoked) -> bool {
        self.approver(change)
            .is_some_and(|(by, parent)| self.is_out(parent, &by, revoked, Some(change)))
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
    /// pairing of that device. Nor has one which ends no membership at `to`: see [`Self::ends`].
    ///
    /// **What was in force `before` stays, and its signer is not looked at again.** This is a product decision
    /// of 2026-12-26: an accepted removal holds also when its signer is removed later, and the removed device
    /// returns only through a new pairing of its own. A new pairing of the signer changes nothing about it
    /// either. The membership of the signer matters only for a removal which had no effect until then.
    ///
    /// Removals which were known but had no effect are judged again each time, because their signer
    /// may have become a member here meanwhile. This makes the result the same as if they came now.
    pub fn revoke(&self, from: RevisionId, to: RevisionId, before: &Revoked) -> Revoked {
        let history: BTreeSet<RevisionId> = self.lineage(to).collect();
        let earlier = self.revision(from).map_or(0, |body| body.height);
        // There can be very many removals, but they are about few devices and signed by few.
        let mut stands: BTreeMap<_, (Option<RevisionId>, bool)> = BTreeMap::new();
        let mut could_remove = |removal: RevisionId| {
            let signer = self.approver(removal).map(|(signer, _)| signer);
            let Some((signer, admission)) = signer.zip(self.signed_as(removal)) else {
                return false;
            };
            if !history.contains(&admission) {
                return false;
            }
            // Where this membership is on that way for the first time, if it is.
            let at = match self.accepted[&admission].body.height > earlier {
                true => admission,
                false => from,
            };
            let stands = stands.entry((at, signer)).or_insert_with(|| {
                let is_revoked = self.is_revoked(at, &signer, before);
                (self.admission(at, &signer), is_revoked)
            });
            *stands == (Some(admission), false)
        };
        let mut owed: BTreeMap<[u8; 32], Option<RevisionId>> = BTreeMap::new();
        let mut ends = |removal: RevisionId, gone: [u8; 32]| {
            let first = owed.entry(gone);
            let first = first.or_insert_with(|| self.first_owed(to, &gone));
            self.ends(to, *first, removal)
        };
        let mut revoked = before.clone();
        for (id, node) in &self.accepted {
            if let Some(gone) = node.removed
                && !history.contains(id)
                && !before.removals.contains(id)
                && ends(*id, gone)
                && could_remove(*id)
            {
                revoked.removals.insert(*id);
            }
        }
        revoked
    }

    /// The devices which were removed and are not trusted at `at`, the latest first, each with the
    /// removal which has ended its last membership. One whose removal could not be kept is left out.
    pub(super) fn dismissed(
        &self,
        at: RevisionId,
        revoked: &Revoked,
    ) -> Vec<([u8; 32], RevisionId)> {
        let trusted = self.trusted_members(at, revoked);
        let elsewhere = revoked.removals.iter().copied();
        let elsewhere = elsewhere.filter(|removal| self.ends_at(at, *removal));
        // After a removal in its own history, a device which is listed has come back.
        let listed = |key: &[u8; 32]| {
            let own = self.revision(at);
            own.is_some_and(|own| find(own, key).is_some())
        };
        let own = (self.lineage(at)).filter(|removal| {
            let removed = self.accepted[removal].removed;
            removed.is_some_and(|key| !listed(&key))
        });
        let height = |removal: &RevisionId| self.accepted[removal].body.height;
        let mut removals: Vec<RevisionId> = elsewhere.chain(own).collect();
        removals.sort_by_key(|removal| std::cmp::Reverse(height(removal)));
        let mut out: Vec<([u8; 32], RevisionId)> = Vec::new();
        for removal in removals {
            if let Some(key) = self.accepted[&removal].removed
                && !trusted.contains(&key)
                && out.iter().all(|(known, _)| *known != key)
            {
                out.push((key, removal));
            }
        }
        out
    }

    /// The same for a device which keeps only `kept`, so that it can write it down.
    ///
    /// A removal which is kept by now becomes one of the others. It was accepted, so it stays in force, whoever
    /// its signer is by now, but it no longer speaks against a change on which it builds. The same holds for
    /// what is kept by now of the history of one which is offered again.
    pub(super) fn as_kept(&self, revoked: &Revoked, kept: &BTreeSet<RevisionId>) -> Revoked {
        let named = |unkept: &&Unkept| unkept.removal != unkept.known;
        let ever = revoked.unkept.iter().filter(named);
        let ever = ever.map(|unkept| unkept.removal);
        let (stored, missing): (BTreeSet<_>, BTreeSet<_>) =
            (revoked.removals.iter().copied().chain(ever)).partition(|id| kept.contains(id));
        let mut revoked = revoked.clone();
        (revoked.unkept).retain(|unkept| !named(&unkept) || !stored.contains(&unkept.removal));
        revoked.removals = stored;
        for removal in missing {
            let Some(gone) = self.accepted.get(&removal).and_then(|node| node.removed) else {
                continue;
            };
            let Some(known) = self.lineage(removal).find(|id| kept.contains(id)) else {
                continue;
            };
            revoked.unkept.retain(|unkept| unkept.removal != removal);
            let removal = if revoked.unkept.iter().filter(named).count() < MAX_UNKEPT {
                removal
            } else {
                known
            };
            revoked.unkept.insert(Unkept {
                gone,
                known,
                removal,
            });
        }
        revoked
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
