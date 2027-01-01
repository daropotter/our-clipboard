//! Group membership revisions: the signed, hash-chained statement of who is in a group.
//!
//! Every revision carries the full resulting member list and names its parent revisions. This
//! module defines only the data, its single byte encoding, its identifiers and its signatures.
//! It does **not** decide whether a revision is allowed: the signers' rights in the parent, the
//! difference between parent and child, ancestry and forks need the history and are judged by
//! [`chain`]. A revision with valid signatures is therefore not yet a trusted one. [`store`]
//! keeps the accepted revisions of this device's group on disk. [`change`] builds the changes a
//! device can propose, [`pending`] remembers a join which was approved but not completed,
//! [`exchange`] brings two members to one head, and `upgrade` leads from an approved pair to a
//! group.
use crate::identity::{DeviceId, DeviceIdentity};
use ring::digest;
pub mod chain;
pub mod change;
#[cfg(feature = "os-keyring")]
pub mod cli;
mod codec;
pub mod exchange;
#[cfg(feature = "os-keyring")]
pub(crate) mod farewell;
pub mod pending;
mod room;
pub mod store;
#[cfg(test)]
mod tests;
#[cfg(feature = "os-keyring")]
pub mod upgrade;

const NOTICE_DOMAIN: &[u8] = b"our-clipboard/leave-notice/v1\0";
pub(crate) const NOTICE_BYTES: usize = 5 + 4 * 32 + 64;
const SIGNATURE_DOMAIN: &[u8] = b"our-clipboard/membership-revision/v1\0";
const REVISION_ID_DOMAIN: &[u8] = b"our-clipboard/membership-revision-id/v1\0";
const GROUP_ID_DOMAIN: &[u8] = b"our-clipboard/group-id/v1\0";

/// Largest accepted revision, signatures included. The largest legal one is about 10 KiB.
pub const MAX_REVISION_BYTES: usize = 16 * 1024;
pub const MAX_MEMBERS: usize = 32;
/// How many devices a group may have in practice, because each pair of them has a connection of
/// its own. An operating limit of this version and not part of the format.
pub const MAX_GROUP_DEVICES: usize = 5;
pub const MAX_PARENTS: usize = 2;
pub const MAX_SIGNERS: usize = 2;
pub const MAX_ALIASES: usize = 8;
pub const MAX_LEAVE_NOTICES: usize = 32;
/// Bytes (not characters) of UTF-8.
pub const MAX_GROUP_NAME_BYTES: usize = 64;
/// Bytes (not characters) of UTF-8.
pub const MAX_LABEL_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembershipError {
    InvalidEncoding,
    UnsupportedVersion,
    TooLarge,
    /// A field, a count or the order of a list breaks a rule of the format.
    InvalidRevision,
    /// The signing device is not one of the signers named in the revision.
    NotASigner,
    InvalidSignature,
}
impl MembershipError {
    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidEncoding => "Membership revision encoding is invalid.",
            Self::UnsupportedVersion => "Membership revision version is not supported.",
            Self::TooLarge => "Membership revision exceeds its size limit.",
            Self::InvalidRevision => "Membership revision breaks a rule of its format.",
            Self::NotASigner => "This device is not a named signer of the membership revision.",
            Self::InvalidSignature => "Membership revision signature does not match its signer.",
        }
    }
}

/// Permanent public identifier of a group, derived from its genesis revision. It is not a secret
/// and knowing it proves nothing.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct GroupId(pub [u8; 32]);
impl GroupId {
    /// The full form shown to people. Comparisons must use all of it.
    pub fn fingerprint(self) -> String {
        use std::fmt::Write;
        let mut text = String::from("ocgroup-sha256-v1:");
        for byte in self.0 {
            write!(text, "{byte:02x}").expect("String write cannot fail");
        }
        text
    }
}

/// Hash of a revision body. Signatures are excluded, so two valid signature sets over the same
/// content cannot look like a fork.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct RevisionId(pub [u8; 32]);

/// What a revision claims to do. The discriminants are the wire values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevisionKind {
    Genesis = 1,
    Join = 2,
    Remove = 3,
    ChangeRights = 4,
    Merge = 5,
    Resolve = 6,
}
impl RevisionKind {
    fn from_wire(byte: u8) -> Option<Self> {
        Some(match byte {
            1 => Self::Genesis,
            2 => Self::Join,
            3 => Self::Remove,
            4 => Self::ChangeRights,
            5 => Self::Merge,
            6 => Self::Resolve,
            _ => return None,
        })
    }
    fn parent_count(self) -> usize {
        match self {
            Self::Genesis => 0,
            Self::Join | Self::Remove | Self::ChangeRights => 1,
            Self::Merge | Self::Resolve => 2,
        }
    }
}

/// Two independent bits; which combinations the product offers is decided elsewhere.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rights {
    pub may_add: bool,
    pub may_remove: bool,
}
impl Rights {
    const ADD: u8 = 1;
    const REMOVE: u8 = 2;
    fn to_wire(self) -> u8 {
        (u8::from(self.may_add) * Self::ADD) | (u8::from(self.may_remove) * Self::REMOVE)
    }
    fn from_wire(byte: u8) -> Option<Self> {
        (byte & !(Self::ADD | Self::REMOVE) == 0).then_some(Self {
            may_add: byte & Self::ADD != 0,
            may_remove: byte & Self::REMOVE != 0,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Ed25519 public key; this, not the label, identifies the device.
    pub key: [u8; 32],
    pub rights: Rights,
    /// Display text only. May be empty and need not be unique.
    pub label: String,
}

/// A departing device's own statement that it has left. It is no revision, so it needs nobody's approval
/// and splits no history. A later revision, which takes the device out of the list, carries it as evidence.
///
/// **A revision with verified signatures says nothing about the notices inside it.** Whoever makes a
/// revision could put anything there. So a notice counts only if [`LeaveNotice::verify`] accepts it, and
/// one which it does not accept is ignored: it is no reason to refuse the revision.
///
/// It ends exactly the membership which began with `admitted_at`. A device which has joined again since
/// has another admission, and its old notice says nothing about that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaveNotice {
    pub group: GroupId,
    pub device: [u8; 32],
    /// The revision that last added the device.
    pub admitted_at: RevisionId,
    pub last_head: RevisionId,
    pub signature: [u8; 64],
}

impl LeaveNotice {
    pub fn sign(
        identity: &DeviceIdentity,
        group: GroupId,
        admitted_at: RevisionId,
        last_head: RevisionId,
    ) -> Self {
        let mut notice = Self {
            group,
            device: identity.public_key(),
            admitted_at,
            last_head,
            signature: [0; 64],
        };
        notice.signature = identity.sign(&notice.signature_input());
        notice
    }

    /// The domain, and then everything which is sent except the signature.
    fn signature_input(&self) -> Vec<u8> {
        let wire = self.to_wire();
        [NOTICE_DOMAIN, &wire[..wire.len() - self.signature.len()]].concat()
    }

    /// Whether the device itself has said that it leaves this group. That says nothing yet about
    /// `admitted_at`, which only a history can tell.
    pub fn verify(&self, group: GroupId) -> Result<(), MembershipError> {
        if self.group != group {
            return Err(MembershipError::InvalidRevision);
        }
        DeviceIdentity::verify(&self.device, &self.signature_input(), &self.signature)
            .map_err(|_| MembershipError::InvalidSignature)
    }

    pub fn to_wire(&self) -> Vec<u8> {
        codec::encode_notice(self)
    }
    pub fn from_wire(bytes: &[u8]) -> Result<Self, MembershipError> {
        codec::decode_notice(bytes)
    }
}

/// The signed content of a revision. Every list must already be in canonical order (strictly
/// ascending); encoding rejects anything else and never reorders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionBody {
    pub kind: RevisionKind,
    /// The group's canonical ID after this change. `None` only in genesis, which defines it.
    pub group: Option<GroupId>,
    /// 0 in genesis. A consistency check for the chain, never a tie-breaker between branches.
    pub height: u64,
    pub parents: Vec<RevisionId>,
    /// Random in genesis, so that two otherwise equal groups differ; `None` elsewhere.
    pub entropy: Option<[u8; 32]>,
    /// All zero when no pairing was involved.
    pub pairing_request: [u8; 16],
    /// All zero when no pairing was involved.
    pub pairing_binding: [u8; 32],
    pub name: String,
    /// Earlier IDs of this group. Ascending.
    pub aliases: Vec<GroupId>,
    /// The full resulting member list, ascending by key.
    pub members: Vec<Member>,
    /// Ascending by device key.
    pub leave_notices: Vec<LeaveNotice>,
    /// Public keys that must sign this body, ascending.
    pub signers: Vec<[u8; 32]>,
}

fn hash(domain: &[u8], body: &[u8]) -> [u8; 32] {
    let mut hash = digest::Context::new(&digest::SHA256);
    hash.update(domain);
    hash.update(body);
    hash.finish()
        .as_ref()
        .try_into()
        .expect("SHA256 has fixed size")
}
fn signature_input(body: &[u8]) -> Vec<u8> {
    [SIGNATURE_DOMAIN, body].concat()
}
fn strictly_ascending<T, K: Ord>(items: &[T], key: impl Fn(&T) -> K) -> bool {
    items.windows(2).all(|pair| key(&pair[0]) < key(&pair[1]))
}
fn valid_display_text(text: &str, limit: usize) -> bool {
    text.len() <= limit && !text.chars().any(char::is_control)
}

impl RevisionBody {
    /// Rules which need no other revision.
    fn validate(&self) -> Result<(), MembershipError> {
        let genesis = self.kind == RevisionKind::Genesis;
        let valid = self.parents.len() == self.kind.parent_count()
            && strictly_ascending(&self.parents, |id| *id)
            && self.group.is_none() == genesis
            && self.group != Some(GroupId([0; 32]))
            && (self.height == 0) == genesis
            && self.entropy.is_some() == genesis
            && self.entropy != Some([0; 32])
            && valid_display_text(&self.name, MAX_GROUP_NAME_BYTES)
            && self.aliases.len() <= MAX_ALIASES
            && strictly_ascending(&self.aliases, |id| *id)
            && self.aliases.iter().all(|alias| Some(*alias) != self.group)
            && (1..=MAX_MEMBERS).contains(&self.members.len())
            && strictly_ascending(&self.members, |member| member.key)
            && self
                .members
                .iter()
                .all(|member| valid_display_text(&member.label, MAX_LABEL_BYTES))
            && self.leave_notices.len() <= MAX_LEAVE_NOTICES
            && strictly_ascending(&self.leave_notices, |notice| notice.device)
            && (1..=MAX_SIGNERS).contains(&self.signers.len())
            && strictly_ascending(&self.signers, |key| *key)
            // A genesis has no history, and only its founder may be in it and sign it.
            && (!genesis
                || (self.aliases.is_empty()
                    && self.leave_notices.is_empty()
                    && self.members.len() == 1
                    && self.signers == [self.members[0].key]));
        if valid {
            Ok(())
        } else {
            Err(MembershipError::InvalidRevision)
        }
    }

    /// The single canonical encoding of a valid body.
    pub fn to_bytes(&self) -> Result<Vec<u8>, MembershipError> {
        self.validate()?;
        Ok(codec::encode(self))
    }

    /// Strict decoding of an unsigned body, for a device asked to sign a proposal.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MembershipError> {
        codec::decode_body(bytes)
    }

    pub fn id(&self) -> Result<RevisionId, MembershipError> {
        Ok(RevisionId(hash(REVISION_ID_DOMAIN, &self.to_bytes()?)))
    }

    /// The group this body belongs to; a genesis body derives it from itself.
    pub fn group_id(&self) -> Result<GroupId, MembershipError> {
        let bytes = self.to_bytes()?;
        Ok(self
            .group
            .unwrap_or_else(|| GroupId(hash(GROUP_ID_DOMAIN, &bytes))))
    }

    /// One named signer's signature, to be assembled with the others.
    pub fn sign(&self, identity: &DeviceIdentity) -> Result<[u8; 64], MembershipError> {
        let bytes = self.to_bytes()?;
        if !self.signers.contains(&identity.public_key()) {
            return Err(MembershipError::NotASigner);
        }
        Ok(identity.sign(&signature_input(&bytes)))
    }

    /// Who the named signers are, as device IDs.
    pub fn signer_ids(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.signers.iter().map(DeviceId::from_public_key)
    }
}

/// A canonical body with one signature per named signer. Decoding does not verify them;
/// call [`Revision::verify_signatures`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revision {
    body: RevisionBody,
    signatures: Vec<[u8; 64]>,
}
impl Revision {
    /// Combines a body with signatures in the order of `body.signers`, and verifies them.
    pub fn assemble(
        body: RevisionBody,
        signatures: Vec<[u8; 64]>,
    ) -> Result<Self, MembershipError> {
        body.validate()?;
        let revision = Self { body, signatures };
        revision.verify_signatures()?;
        Ok(revision)
    }

    pub fn body(&self) -> &RevisionBody {
        &self.body
    }

    pub fn signatures(&self) -> &[[u8; 64]] {
        &self.signatures
    }

    /// Checks that every named signer signed exactly this body. It does **not** show that the
    /// signers had the right to make the change.
    pub fn verify_signatures(&self) -> Result<(), MembershipError> {
        if self.signatures.len() != self.body.signers.len() {
            return Err(MembershipError::InvalidSignature);
        }
        let input = signature_input(&self.body.to_bytes()?);
        for (key, signature) in self.body.signers.iter().zip(&self.signatures) {
            DeviceIdentity::verify(key, &input, signature)
                .map_err(|_| MembershipError::InvalidSignature)?;
        }
        Ok(())
    }

    pub fn to_wire(&self) -> Vec<u8> {
        let mut bytes = codec::encode(&self.body);
        for signature in &self.signatures {
            bytes.extend(signature);
        }
        bytes
    }

    pub fn from_wire(bytes: &[u8]) -> Result<Self, MembershipError> {
        let (body, signatures) = codec::decode_signed(bytes)?;
        Ok(Self { body, signatures })
    }
}
