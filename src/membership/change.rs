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
    chain::{Rejection, Status},
    store::{MembershipStore, StoreError, check_change},
    *,
};
use std::collections::BTreeSet;

/// The last revisions of a history take no new device, so that each member can still be removed.
const KEPT_FOR_REMOVALS: usize = MAX_MEMBERS;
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
    /// There are several versions of what follows, and this device follows none of them.
    Undecided,
    /// A device cannot remove itself.
    OwnDevice,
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
            Self::Undecided => {
                "The group has conflicting membership changes, and this device stands before them; it cannot change the list."
            }
            Self::OwnDevice => "This is this device itself, which only another member can remove.",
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
        let (departures, body) = without_departed(store, approver, None)?;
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
            full: body.members.len() >= MAX_MEMBERS
                || store.revisions()?.len() + departures.len()
                    >= chain::MAX_CHAIN_REVISIONS - KEPT_FOR_REMOVALS,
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

/// The removals of all who have left, except `other`, and the list which then results.
fn without_departed(
    store: &MembershipStore,
    own: [u8; 32],
    other: Option<[u8; 32]>,
) -> Result<(Vec<RevisionBody>, RevisionBody), ChangeError> {
    let chain = store.chain()?;
    let mut body = (chain.revision(store.head()?).cloned()).ok_or(StoreError::InvalidState)?;
    let mut departures = Vec::new();
    for notice in store.departed()? {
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

/// The bodies which take `target` out of the list at the own head: the last one, after those for whoever
/// has left. Other versions of the list are no reason to refuse it, as long as this device follows one:
/// it is the common way to make all members agree on who is out. So `target` may also be one which
/// another version has already put out here.
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
pub(crate) fn removal(
    store: &MembershipStore,
    own: [u8; 32],
    target: [u8; 32],
) -> Result<Vec<RevisionBody>, ChangeError> {
    let head = store.head()?;
    let follows = |revision: &Revision| revision.body().parents.contains(&head);
    if store.revisions()?.iter().any(follows) {
        return Err(ChangeError::Undecided);
    }
    if target == own {
        return Err(ChangeError::OwnDevice);
    }
    if !store.trusted_members()?.contains(&own) {
        return Err(ChangeError::Refused(Rejection::SignerNotAMember));
    }
    let (mut bodies, parent) = without_departed(store, own, Some(target))?;
    let departed = store.departed()?;
    let notice = departed.into_iter().find(|notice| notice.device == target);
    bodies.push(without(store.group(), &parent, own, target, notice)?);
    Ok(bodies)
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
