//! The first message of a pairing: who shows the code, and which group change the pairing is for.
//!
//! ```text
//! "OCEH" || version (2) || role (1) || operation (1) || nonce (32) || fields of the operation
//!   add       group ID (32) || change (32) || group name (1 + 0..64) || sender's label (1 + 0..64)
//!   join      sender's label (1 + 0..64)
//!   finish    group ID (32) || revision ID (32)
//! ```
//!
//! Only `add` answers `join`, or `finish` after an interruption. Both hellos enter the hash which
//! the pairing code confirms, so **a code belongs to one change**: this group, this parent
//! revision with its exact member list, these rights, this new device and its label. `change` is a
//! hash, because the partner is not verified yet and may not learn the list; see
//! [`crate::membership::change`]. The device which adds opens it after the code.
//!
//! Decoding accepts exactly this layout and nothing after it.
use super::session::{Failure, Role};
use crate::membership::{
    GroupId, MAX_GROUP_NAME_BYTES, MAX_LABEL_BYTES, RevisionId,
    change::{JoinOffer, valid_label},
};

pub(super) const PROTOCOL_VERSION: u16 = 2;
pub(super) const MAGIC: &[u8; 4] = b"OCEH";
pub(crate) const NONCE_BYTES: usize = 32;
/// Before the operation.
const PREFIX_BYTES: usize = 4 + 2 + 1;
/// Before the fields of the operation.
pub(super) const HEADER_BYTES: usize = PREFIX_BYTES + 1 + NONCE_BYTES;
const NONCE_START: usize = HEADER_BYTES - NONCE_BYTES;

/// What this device brings to the pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// Add the other device to this device's group.
    Add(JoinOffer),
    /// Join the other device's group.
    Join { label: String },
    /// Fetch a join which was approved here and interrupted. Needs no code: `approver` was
    /// verified with one, and nothing but `revision` is accepted.
    Finish {
        approver: [u8; 32],
        group: GroupId,
        revision: RevisionId,
    },
}

/// What the other device says about itself. **Not verified before the code is right.**
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Partner {
    /// It offers membership in its group.
    Adds {
        group: GroupId,
        name: String,
        label: String,
    },
    /// It wants to join.
    Joins { label: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Operation {
    Add {
        group: GroupId,
        change: [u8; 32],
        name: String,
        label: String,
    },
    Join {
        label: String,
    },
    Finish {
        group: GroupId,
        revision: RevisionId,
    },
}

/// What two compatible hellos lead to.
pub(crate) enum Course {
    /// A new join: ask both users, then compare the code. Approved devices need neither.
    Code(Partner),
    /// Deliver a join which was approved before.
    Finish(GroupId, RevisionId),
}

fn put_text(bytes: &mut Vec<u8>, text: &str) {
    bytes.push(u8::try_from(text.len()).expect("checked text fits one byte"));
    bytes.extend(text.as_bytes());
}

/// The own hello, with a new nonce.
pub(super) fn build(role: Role, plan: &Plan) -> Result<Vec<u8>, Failure> {
    let mut bytes = MAGIC.to_vec();
    bytes.extend(PROTOCOL_VERSION.to_be_bytes());
    bytes.push(role.byte());
    bytes.extend(encode_operation(plan)?);
    Ok(bytes)
}
/// What this device wants: the operation, a new nonce and the fields.
pub(crate) fn encode_operation(plan: &Plan) -> Result<Vec<u8>, Failure> {
    let mut nonce = [0; NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|_| Failure::RandomUnavailable)?;
    // 1 was a check of the code without any change.
    let operation = match plan {
        Plan::Add(_) => 2,
        Plan::Join { .. } => 3,
        Plan::Finish { .. } => 4,
    };
    let mut bytes = vec![operation];
    bytes.extend(nonce);
    match plan {
        Plan::Add(offer) => {
            bytes.extend(offer.group.0);
            bytes.extend(offer.commitment(&nonce));
            put_text(&mut bytes, &offer.name);
            put_text(&mut bytes, &offer.approver_label);
        }
        Plan::Join { label } => {
            if !valid_label(label) {
                return Err(Failure::InvalidLabel);
            }
            put_text(&mut bytes, label);
        }
        Plan::Finish {
            group, revision, ..
        } => {
            bytes.extend(group.0);
            bytes.extend(revision.0);
        }
    }
    Ok(bytes)
}

pub(super) fn nonce(hello: &[u8]) -> &[u8] {
    &hello[NONCE_START..HEADER_BYTES]
}

fn id(bytes: &mut &[u8]) -> Option<[u8; 32]> {
    let (id, rest) = bytes.split_first_chunk()?;
    *bytes = rest;
    (*id != [0; 32]).then_some(*id)
}
fn text(bytes: &mut &[u8], limit: usize) -> Option<String> {
    let (length, rest) = bytes.split_first()?;
    let (text, rest) = rest.split_at_checked(usize::from(*length))?;
    *bytes = rest;
    let text = std::str::from_utf8(text).ok()?;
    (text.len() <= limit && !text.chars().any(char::is_control)).then(|| text.to_owned())
}

/// The role byte and the operation of a hello whose version is ours.
pub(super) fn parse(hello: &[u8]) -> Result<(u8, Operation), Failure> {
    let (prefix, operation) = hello
        .split_at_checked(PREFIX_BYTES)
        .ok_or(Failure::InvalidMessage)?;
    let role = prefix[6];
    if !(1..=2).contains(&role) {
        return Err(Failure::InvalidMessage);
    }
    decode_operation(operation).map(|(operation, _)| (role, operation))
}
/// The reverse of [`encode_operation`], with the nonce.
pub(crate) fn decode_operation(bytes: &[u8]) -> Result<(Operation, [u8; NONCE_BYTES]), Failure> {
    let (operation, rest) = bytes.split_first().ok_or(Failure::InvalidMessage)?;
    let (nonce, mut fields) = rest
        .split_first_chunk::<NONCE_BYTES>()
        .ok_or(Failure::InvalidMessage)?;
    let fields = &mut fields;
    let operation = match *operation {
        2 => (|| {
            Some(Operation::Add {
                group: GroupId(id(fields)?),
                change: id(fields)?,
                name: text(fields, MAX_GROUP_NAME_BYTES)?,
                label: text(fields, MAX_LABEL_BYTES)?,
            })
        })(),
        3 => text(fields, MAX_LABEL_BYTES).map(|label| Operation::Join { label }),
        4 => (|| {
            Some(Operation::Finish {
                group: GroupId(id(fields)?),
                revision: RevisionId(id(fields)?),
            })
        })(),
        _ => return Err(Failure::Unsupported),
    };
    operation
        .filter(|_| fields.is_empty())
        .map(|operation| (operation, *nonce))
        .ok_or(Failure::InvalidMessage)
}

/// Whether the two devices want the same thing. `peer_key` is proven, but not verified.
pub(crate) fn course(
    plan: &Plan,
    peer: &Operation,
    peer_key: &[u8; 32],
) -> Result<Course, Failure> {
    match (plan, peer) {
        (Plan::Add(offer), Operation::Join { label }) => {
            if offer.members.contains(peer_key) {
                Err(Failure::AlreadyMember)
            } else if offer.full {
                Err(Failure::GroupFull)
            } else {
                Ok(Course::Code(Partner::Joins {
                    label: label.clone(),
                }))
            }
        }
        (
            Plan::Join { .. },
            Operation::Add {
                group, name, label, ..
            },
        ) => Ok(Course::Code(Partner::Adds {
            group: *group,
            name: name.clone(),
            label: label.clone(),
        })),
        (Plan::Add(offer), Operation::Finish { group, revision }) if offer.group == *group => {
            Ok(Course::Finish(*group, *revision))
        }
        (
            Plan::Finish {
                group, revision, ..
            },
            Operation::Add { group: theirs, .. },
        ) if group == theirs => Ok(Course::Finish(*group, *revision)),
        (Plan::Add(_), Operation::Finish { .. }) => Err(Failure::NothingToFinish),
        (Plan::Finish { .. }, Operation::Add { .. }) => Err(Failure::OtherGroup),
        (Plan::Add(offer), Operation::Add { group, .. }) if offer.group == *group => {
            Err(Failure::AlreadyMember)
        }
        (Plan::Add(_), Operation::Add { .. }) => Err(Failure::TwoGroups),
        (
            Plan::Join { .. } | Plan::Finish { .. },
            Operation::Join { .. } | Operation::Finish { .. },
        ) => Err(Failure::NoGroup),
    }
}
