//! A join which this device has approved and signed, but which it does not know to be complete.
//!
//! `<profile>/membership/pending-join` is written **before** the signature leaves this device. From
//! then on the other device may complete the revision at any time, so only it can say how the join
//! ended. The file grants nothing: this device has no group, trusts nobody and accepts only the
//! one revision it approved. It lies beside the membership database, like the pairing limits,
//! because a profile without a group has no such database.
use super::{
    store::{self, MembershipStore, StoreError},
    *,
};
use crate::freshness;
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};

const FILE: &str = "pending-join";
const MAGIC: &[u8; 5] = b"OCPJ\x01";
const DIGEST_DOMAIN: &[u8] = b"our-clipboard/pending-join/v1\0";
const HEAD: usize = 5 + 32 + 32;
const DIGEST: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingJoin {
    owner: [u8; 32],
    approver: [u8; 32],
    body: RevisionBody,
    id: RevisionId,
    group: GroupId,
}
impl PendingJoin {
    /// `None` unless `body` is a join signed by exactly these two devices.
    pub(crate) fn new(owner: [u8; 32], approver: [u8; 32], body: RevisionBody) -> Option<Self> {
        let mut signers = [owner, approver];
        signers.sort();
        let fits = body.kind == RevisionKind::Join
            && body.signers == signers
            && body.members.iter().any(|member| member.key == owner);
        if !fits {
            return None;
        }
        Some(Self {
            owner,
            approver,
            id: body.id().ok()?,
            group: body.group?,
            body,
        })
    }
    /// The device which can complete the join. Its key was verified with the pairing code, or this
    /// device's user had approved it before.
    pub fn approver(&self) -> [u8; 32] {
        self.approver
    }
    /// The exact result this device's user approved.
    pub fn body(&self) -> &RevisionBody {
        &self.body
    }
    pub fn id(&self) -> RevisionId {
        self.id
    }
    pub fn group(&self) -> GroupId {
        self.group
    }

    /// Never replaces another pending join.
    pub(crate) fn save(&self, profile: &Path) -> Result<(), StoreError> {
        let directory = profile.join(store::DIRECTORY);
        freshness::create_private(&directory)?;
        let mut bytes = [&MAGIC[..], &self.owner, &self.approver].concat();
        bytes.extend(self.body.to_bytes().map_err(|_| StoreError::InvalidState)?);
        bytes.extend(hash(DIGEST_DOMAIN, &bytes));
        let mut file = crate::private::temp_in(&directory).map_err(|_| StoreError::Storage)?;
        file.write_all(&bytes)
            .and_then(|()| file.as_file().sync_all())
            .map_err(|_| StoreError::Storage)?;
        file.persist_noclobber(directory.join(FILE))
            .map_err(|_| StoreError::Storage)?;
        Ok(freshness::sync(&directory)?)
    }

    pub(crate) fn load(profile: &Path, owner: [u8; 32]) -> Result<Option<Self>, StoreError> {
        let path = profile.join(store::DIRECTORY).join(FILE);
        if !store::private_file(&path)? {
            return Ok(None);
        }
        let limit = HEAD + MAX_REVISION_BYTES + DIGEST;
        let mut bytes = Vec::new();
        crate::private::open(&path)
            .map_err(|_| StoreError::Storage)?
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| StoreError::Storage)?;
        if bytes.len() <= HEAD + DIGEST || bytes.len() > limit || bytes[..4] != MAGIC[..4] {
            return Err(StoreError::InvalidState);
        }
        if bytes[4] != MAGIC[4] {
            return Err(StoreError::UnsupportedVersion);
        }
        let (content, digest) = bytes.split_at(bytes.len() - DIGEST);
        if hash(DIGEST_DOMAIN, content) != *digest {
            return Err(StoreError::InvalidState);
        }
        let key = |at: usize| -> [u8; 32] { content[at..at + 32].try_into().expect("32 bytes") };
        if key(5) != owner {
            return Err(StoreError::WrongScope);
        }
        let body =
            RevisionBody::from_bytes(&content[HEAD..]).map_err(|_| StoreError::InvalidState)?;
        Self::new(owner, key(37), body)
            .map(Some)
            .ok_or(StoreError::InvalidState)
    }

    /// Forgets a pending join, even a damaged one. `false` if there is none.
    pub fn discard(profile: &Path) -> Result<bool, StoreError> {
        let directory = profile.join(store::DIRECTORY);
        let path = directory.join(FILE);
        if !store::private_file(&path)? {
            return Ok(false);
        }
        fs::remove_file(path).map_err(|_| StoreError::Storage)?;
        freshness::sync(&directory)?;
        Ok(true)
    }
}

/// How this profile stands to a group.
pub enum LocalGroup {
    None,
    /// Approved here, not known to be complete. **Not a member.**
    Pending(PendingJoin),
    Member(MembershipStore),
}
impl LocalGroup {
    /// Reads the state after any interruption. A group which this device was leaving is left. A completed join whose pending file was left behind
    /// by a crash is only a member; the file is removed.
    pub fn open(profile: &Path, owner: [u8; 32]) -> Result<Self, StoreError> {
        let opened = MembershipStore::open(profile, owner);
        #[cfg(feature = "os-keyring")]
        let opened = super::farewell::settle(profile, owner, opened);
        let store = match opened {
            Ok(store) => Some(store),
            Err(StoreError::NotInitialized) => None,
            Err(error) => return Err(error),
        };
        let pending = PendingJoin::load(profile, owner)?;
        Ok(match (store, pending) {
            (Some(store), Some(pending)) => {
                if store.chain()?.revision(pending.id()).is_none() {
                    return Err(StoreError::InvalidState);
                }
                PendingJoin::discard(profile)?;
                Self::Member(store)
            }
            (Some(store), None) => Self::Member(store),
            (None, Some(pending)) => Self::Pending(pending),
            (None, None) => Self::None,
        })
    }
}
#[cfg(test)]
mod tests;
