//! The changes a device can propose today: founding a group, adding one device to it and removing one.
//!
//! Both devices of a pairing build the body of a join **themselves**, with [`join_body`], from the
//! parent revision, the new device and the values of the pairing. The body received from the other
//! device only has to be equal, so there is no field which one side chose and the other missed.
//!
//! **Who has left is taken out by the next change, and never on its own account**, since each change can
//! split the history. A revision changes the list by exactly one device, and earlier versions of this
//! application insist on that. So the change is preceded by one removal for each device which has left,
//! with its notice as evidence. They are stored together with it or not at all.
use super::{
    chain::{MAX_JOIN_HEIGHT, Rejection, Status},
    store::{MembershipStore, StoreError, check_change},
    *,
};
use std::collections::BTreeSet;

const CHANGE_DOMAIN: &[u8] = b"our-clipboard/pairing-change/v1\0";

/// The product has one right, managing members: adding and removing together.
pub const MANAGES_MEMBERS: Rights = Rights {
    may_add: true,
    may_remove: true,
};
pub const NO_RIGHTS: Rights = Rights {
    may_add: false,
    may_remove: false,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeError {
    /// The name or label is too long or holds a control character.
    InvalidText,
    RandomUnavailable,
    /// The membership history has forked; a person has to resolve that first.
    Conflict,
    /// A device cannot remove itself.
    OwnDevice,
    /// The removal would let other changes take effect which take this device out. After that of this one it
    /// does not.
    After([u8; 32]),
    /// The same, and nobody is known whose removal helps.
    WouldEndOwnMembership,
    /// This device may not make the change at its own head.
    Refused(Rejection),
    Store(StoreError),
}
impl ChangeError {
    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidText => {
                "Names and labels have at most 64 bytes and no control characters; a group needs a name."
            }
            Self::RandomUnavailable => "Secure random numbers are unavailable.",
            Self::Conflict => "The group has conflicting membership changes; nobody can be added.",
            Self::OwnDevice => "This is this device itself, which only another member can remove.",
            Self::After(_) => {
                "This removal would take this device out of the group as well. Another one has to be removed first."
            }
            Self::WouldEndOwnMembership => {
                "This removal would take this device out of the group as well, because of other changes of the list. Another member which manages members can make it; otherwise only a new group is left."
            }
            Self::Refused(Rejection::SignerLacksRight) => {
                "This device may not manage members of its group."
            }
            Self::Refused(Rejection::SignerNotAMember) => {
                "This device is not a member of its group any more."
            }
            Self::Refused(rejection) => rejection.message(),
            Self::Store(error) => error.message(),
        }
    }
}
impl From<StoreError> for ChangeError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// Whether `label` may be a device label.
pub fn valid_label(label: &str) -> bool {
    valid_display_text(label, MAX_LABEL_BYTES)
}

/// The first revision of a new group, whose only member is this device.
pub fn found(identity: &DeviceIdentity, name: &str, label: &str) -> Result<Revision, ChangeError> {
    if name.trim().is_empty() || !valid_display_text(name, MAX_GROUP_NAME_BYTES) {
        return Err(ChangeError::InvalidText);
    }
    let mut entropy = [0; 32];
    getrandom::fill(&mut entropy).map_err(|_| ChangeError::RandomUnavailable)?;
    let key = identity.public_key();
    let body = RevisionBody {
        kind: RevisionKind::Genesis,
        group: None,
        height: 0,
        parents: vec![],
        entropy: Some(entropy),
        pairing_request: [0; 16],
        pairing_binding: [0; 32],
        name: name.into(),
        aliases: vec![],
        members: vec![Member {
            key,
            rights: MANAGES_MEMBERS,
            label: label.into(),
        }],
        leave_notices: vec![],
        signers: vec![key],
    };
    body.sign(identity)
        .and_then(|signature| Revision::assemble(body, vec![signature]))
        .map_err(|_| ChangeError::InvalidText)
}

/// The change this device offers to the next device it pairs with: to be added after `head`, with
/// `rights`. Fixed before the partner is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinOffer {
    pub(crate) group: GroupId,
    pub(crate) name: String,
    pub(crate) approver_label: String,
    /// Where the store has to stand for this offer.
    pub(crate) stored_head: RevisionId,
    /// The removals of those who have left, which come first. They are not stored yet.
    pub(crate) departures: Vec<RevisionBody>,
    /// The last one of these, or the stored head.
    pub(crate) head: RevisionId,
    pub(crate) rights: Rights,
    /// Everybody at `head`.
    pub(crate) members: BTreeSet<[u8; 32]>,
    /// No further device fits. An earlier, interrupted join can still be finished.
    pub(crate) full: bool,
}
impl JoinOffer {
    pub fn new(
        store: &MembershipStore,
        approver: [u8; 32],
        rights: Rights,
    ) -> Result<Self, ChangeError> {
        let head = store.head()?;
        let chain = store.chain()?;
        if chain.status() != Status::Head(head) {
            return Err(ChangeError::Conflict);
        }
        let (departures, body) =
            without_departed(store, store.own_tip(&approver)?, approver, None)?;
        // The new device would trust everybody in the list. It could not be told of a removal which had no
        // room here. An ordinary one in the list itself settles that.
        let trusted = store.trusted_members()?;
        if body.members.iter().any(|m| !trusted.contains(&m.key)) {
            return Err(ChangeError::Conflict);
        }
        let own = body
            .members
            .iter()
            .find(|member| member.key == approver)
            .ok_or(ChangeError::Refused(Rejection::SignerNotAMember))?;
        if !own.rights.may_add {
            return Err(ChangeError::Refused(Rejection::SignerLacksRight));
        }
        if rights.may_add && !own.rights.may_add || rights.may_remove && !own.rights.may_remove {
            return Err(ChangeError::Refused(Rejection::RightsNotGrantable));
        }
        Ok(Self {
            group: store.group(),
            name: body.name.clone(),
            approver_label: own.label.clone(),
            stored_head: head,
            head: body
                .id()
                .map_err(|_| ChangeError::Store(StoreError::InvalidState))?,
            rights,
            members: body.members.iter().map(|member| member.key).collect(),
            full: body.members.len() >= MAX_MEMBERS || body.height >= MAX_JOIN_HEIGHT,
            departures,
        })
    }
    /// Refuses new devices from `limit` members on. An interrupted join can still be finished.
    pub fn limit_members(&mut self, limit: usize) {
        self.full |= self.members.len() >= limit;
    }
    pub fn is_full(&self) -> bool {
        self.full
    }
    pub(crate) fn commitment(&self, nonce: &[u8]) -> [u8; 32] {
        commitment(nonce, self.group, self.head, self.rights)
    }
}

/// Fixes a join before its content may be shown. The parent revision names the exact member list,
/// and with the new device itself, whose key and label the pairing also binds, the whole result.
///
/// It reveals nothing: a revision ID covers the 32 random bytes of the genesis revision, directly
/// or through its parents, so nobody can find it by trying likely member lists.
pub(crate) fn commitment(
    nonce: &[u8],
    group: GroupId,
    head: RevisionId,
    rights: Rights,
) -> [u8; 32] {
    let content = [nonce, &group.0, &head.0, &[rights.to_wire()]].concat();
    hash(CHANGE_DOMAIN, &content)
}

/// The only allowed body for adding `joiner` after `parent` in one pairing.
pub(crate) fn join_body(
    group: GroupId,
    parent: &RevisionBody,
    joiner: Member,
    approver: [u8; 32],
    (request, binding): ([u8; 16], [u8; 32]),
) -> Result<RevisionBody, ChangeError> {
    let mut signers = vec![joiner.key, approver];
    signers.sort();
    let mut members = parent.members.clone();
    members.push(joiner);
    members.sort_by_key(|member| member.key);
    let body = RevisionBody {
        kind: RevisionKind::Join,
        group: Some(group),
        height: parent.height.saturating_add(1),
        parents: vec![
            parent
                .id()
                .map_err(|_| ChangeError::Store(StoreError::InvalidState))?,
        ],
        entropy: None,
        pairing_request: request,
        pairing_binding: binding,
        name: parent.name.clone(),
        aliases: parent.aliases.clone(),
        members,
        leave_notices: vec![],
        signers,
    };
    // Also refuses a device which is already in the list, and a list which is too long.
    body.validate()
        .map_err(|_| ChangeError::Refused(Rejection::WrongMemberChange))?;
    check_change(&body, parent).map_err(ChangeError::Refused)?;
    Ok(body)
}

/// The removals of all who have left, except `other`, from the list at `tip`, and the list which then results.
fn without_departed(
    store: &MembershipStore,
    tip: RevisionId,
    own: [u8; 32],
    other: Option<[u8; 32]>,
) -> Result<(Vec<RevisionBody>, RevisionBody), ChangeError> {
    let chain = store.chain()?;
    let mut body = chain
        .revision(tip)
        .cloned()
        .ok_or(StoreError::InvalidState)?;
    let mut departures = Vec::new();
    // Not at the head: an own change which this device could not follow may have taken one out already, and it
    // may have been paired again after that.
    for notice in store.departed_at(tip)? {
        if ![Some(own), other].contains(&Some(notice.device)) {
            body = without(store.group(), &body, own, notice.device, Some(notice))?;
            departures.push(body.clone());
        }
    }
    Ok((departures, body))
}

/// The body which takes `target` out after `parent`.
fn without(
    group: GroupId,
    parent: &RevisionBody,
    own: [u8; 32],
    target: [u8; 32],
    notice: Option<&LeaveNotice>,
) -> Result<RevisionBody, ChangeError> {
    let mut members = parent.members.clone();
    members.retain(|member| member.key != target);
    let parent_id = parent
        .id()
        .map_err(|_| ChangeError::Store(StoreError::InvalidState))?;
    let body = RevisionBody {
        kind: RevisionKind::Remove,
        group: Some(group),
        height: parent.height.saturating_add(1),
        parents: vec![parent_id],
        entropy: None,
        pairing_request: [0; 16],
        pairing_binding: [0; 32],
        name: parent.name.clone(),
        aliases: parent.aliases.clone(),
        members,
        leave_notices: notice.cloned().into_iter().collect(),
        signers: vec![own],
    };
    body.validate()
        .map_err(|_| ChangeError::Refused(Rejection::WrongMemberChange))?;
    check_change(&body, parent).map_err(ChangeError::Refused)?;
    Ok(body)
}

/// A removal which this device can store, and what it comes to.
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
#[derive(Debug)]
pub(crate) struct Removal {
    /// The version of the list from which the target is taken out.
    pub parent: RevisionId,
    /// The last one, after those for whoever has left or is out here already. Never empty.
    pub revisions: Vec<Revision>,
    /// Whom this device trusts once it follows the removal.
    pub trusted: BTreeSet<[u8; 32]>,
    /// Who else is not trusted any more then, or at once, because of changes by others.
    pub lost: BTreeSet<[u8; 32]>,
    /// If somebody is, whose removal before this one would prevent that.
    pub first: Option<[u8; 32]>,
}

/// Takes `target` out of the list. Other versions of the list are no reason to refuse it: it is the common way to
/// make all members agree on who is out. So `target` may also be one which another version has already put out
/// here.
///
/// Nor is it one that this device stands before several of them. Otherwise a member could show two changes at
/// once and nobody could remove it any more. The removal counts from the moment when it is stored, also if
/// the device still cannot follow any of them after that.
///
/// The place is the first of [`MembershipStore::places_to_remove`] where nobody else gets lost, or where the
/// fewest do. What others have changed on top of the own changes can wait for this removal: a key which the
/// target has let in there could then take out this device, or others. This is not guessed from the changes,
/// but tried, with what the store would do. An earlier version still lists whom this device has removed since, so
/// these are taken out there again. Otherwise what their keys have let in later would count.
///
/// Nothing is stored by that, although the removal is signed already.
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
pub(crate) fn removal(
    store: &MembershipStore,
    identity: &DeviceIdentity,
    target: [u8; 32],
) -> Result<Removal, ChangeError> {
    let own = identity.public_key();
    if target == own {
        return Err(ChangeError::OwnDevice);
    }
    if !store.trusted_members()?.contains(&own) {
        return Err(ChangeError::Refused(Rejection::SignerNotAMember));
    }
    let mut best = best_removal(store, identity, target)?;
    if let Some(removal) = best.take_if(|removal| removal.lost.is_empty()) {
        return Ok(removal);
    }
    let first = who_goes_first(store, identity, target)?;
    match (best, first) {
        (Some(removal), first) => Ok(Removal { first, ..removal }),
        (None, Some(first)) => Err(ChangeError::After(first)),
        (None, None) => Err(ChangeError::WouldEndOwnMembership),
    }
}

/// If there is no room to keep a removal, nothing stands beside what others have changed on top of the own
/// changes. It needs none if somebody else is out before who has signed some of that. Only one whose own removal
/// takes nobody else out.
fn who_goes_first(
    store: &MembershipStore,
    identity: &DeviceIdentity,
    target: [u8; 32],
) -> Result<Option<[u8; 32]>, ChangeError> {
    let removable = store.removable_members()?;
    for first in store.signers_after_head(&identity.public_key())? {
        if first != target && removable.contains(&first) {
            let removal = best_removal(store, identity, first)?;
            if removal.is_some_and(|removal| removal.lost.is_empty()) {
                return Ok(Some(first));
            }
        }
    }
    Ok(None)
}

/// The removal at the best place, if there is one which leaves this device in and takes `target` out.
fn best_removal(
    store: &MembershipStore,
    identity: &DeviceIdentity,
    target: [u8; 32],
) -> Result<Option<Removal>, ChangeError> {
    let own = identity.public_key();
    let before = store.trusted_members()?;
    let mut best: Option<Removal> = None;
    for parent in store.places_to_remove(&own, &target)? {
        let revisions = removal_at(store, parent, identity, target)?;
        let after = store.trusted_after(&revisions)?;
        if (after.iter()).any(|trusted| !trusted.contains(&own) || trusted.contains(&target)) {
            continue;
        }
        let stays = |key: &[u8; 32]| after.iter().all(|trusted| trusted.contains(key));
        let lost = before.iter().copied();
        let lost: BTreeSet<_> = lost.filter(|key| *key != target && !stays(key)).collect();
        if (best.as_ref()).is_none_or(|best| lost.len() < best.lost.len()) {
            let [_, trusted] = after;
            let is_clean = lost.is_empty();
            best = Some(Removal {
                parent,
                revisions,
                trusted,
                lost,
                first: None,
            });
            if is_clean {
                break;
            }
        }
    }
    Ok(best)
}

/// The signed changes which take `target` out of the list at `parent`: the last one, after those for whoever has left,
/// or is out here for another reason and still listed there.
fn removal_at(
    store: &MembershipStore,
    parent: RevisionId,
    identity: &DeviceIdentity,
    target: [u8; 32],
) -> Result<Vec<Revision>, ChangeError> {
    let own = identity.public_key();
    let (mut bodies, mut body) = without_departed(store, parent, own, Some(target))?;
    for gone in store.taken_out_since(parent, &own)? {
        if gone != target && body.members.iter().any(|member| member.key == gone) {
            body = without(store.group(), &body, own, gone, None)?;
            bodies.push(body.clone());
        }
    }
    let departed = store.departed_at(parent)?;
    let notice = departed.into_iter().find(|notice| notice.device == target);
    bodies.push(without(store.group(), &body, own, target, notice)?);
    (bodies.into_iter())
        .map(|body| sign_alone(body, identity))
        .collect()
}
/// Signs a change which needs no other device.
pub(crate) fn sign_alone(
    body: RevisionBody,
    identity: &DeviceIdentity,
) -> Result<Revision, ChangeError> {
    body.sign(identity)
        .and_then(|signature| Revision::assemble(body, vec![signature]))
        .map_err(|_| ChangeError::Refused(Rejection::WrongSigners))
}
