//! The accepted revisions of this device's group, and the head it stands at, kept on disk.
//!
//! ```text
//! <profile>/membership.state                  creation record: owner key and group ID
//! <profile>/membership/membership.sqlite3     revisions, this device's head, applied removals
//! <profile>/membership/membership.lock        held by the one open store
//! ```
//!
//! **Only accepted revisions are written.** A change is judged by [`Chain`] together with
//! everything already stored, and the whole call is one transaction: either all of it is kept, or
//! nothing changes. Every open repeats that judgement, so a stored byte is never trusted because
//! it is stored.
//!
//! **The head is this device's own choice and only moves forward.** It follows a revision while
//! that revision has exactly one successor. Where two successors are known it stays, and it never
//! crosses to another branch. A fork is read from [`MembershipStore::chain`]. A successor which was
//! approved by a device that is out here is not followed. It is kept like another branch, because nobody
//! can tell whether it was signed before its signer was removed.
//!
//! **A removal on another branch is applied once and stays applied**, also when the device which has
//! signed it is removed later. [`Chain::revoke`] says which ones are applied. They are written in the
//! transaction which stores their revisions, since the revisions alone would not tell it any more.
//!
//! **There is always room for the next removal**, since each member can use up only its own: see [`super::room`].
//! What exceeds that is dropped, also when it was kept before.
//!
//! **Not converging:** two devices at the same head can differ in whom they trust, if one of them had
//! a removal before that of its signer, and the other one after it. The second one cannot tell it
//! from the revenge of a removed device. No text passes between a device and one which it does not
//! trust, so such a member gets text only from those who had not heard of its removal in time. An
//! ordinary removal by any member with the right puts it out everywhere.
//!
//! **Not protected:** replacing the profile's membership files with an older, complete copy is not
//! detected. The device trusts that older state until a peer shows it newer revisions. Deleting
//! both the record and the database looks like a profile which never had a group.
//!
//! One group per profile. Leave notices are not stored yet. Pairing limits have their own database
//! beside this one ([`crate::pairing::limits`]), and a pending join its own file
//! ([`super::pending`]): a device which is only asking to join has no group, and so no database of
//! this store.
use super::{
    chain::{
        Chain, ChainError, ChainPolicy, JoinGrants, MAX_CHAIN_BYTES, MAX_CHAIN_REVISIONS,
        Rejection, Revoked, Status,
    },
    room::{self, MAX_STORED_HISTORIES},
    *,
};
use crate::freshness::{self, StateError};
use rusqlite::{Connection, params};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

#[cfg(test)]
pub(crate) mod tests;

/// A new member never gets a right its approver lacks. The product has one member-management
/// right (adding and removing together), so this refuses nothing it creates.
pub(crate) const POLICY: ChainPolicy = ChainPolicy {
    join_grants: JoinGrants::HeldByApprover,
};
/// Far above what [`MAX_STORED_HISTORIES`] need; a larger file is not read.
const MAX_DATABASE_BYTES: u64 = 256 * 1024 * 1024;
/// Version 3 was never in use.
const SCHEMA_VERSION: i64 = 4;
/// Without the applied removals. Such a store is brought to the present version when it is opened, like the next one.
const FIRST_SCHEMA_VERSION: i64 = 1;
/// It could hold removals which are in force but not among the revisions: see [`StoreError::RemovalNotKept`].
const SECOND_SCHEMA_VERSION: i64 = 2;
const REMOVALS_TABLE: &str = "CREATE TABLE removals (id BLOB PRIMARY KEY NOT NULL);";
pub(crate) const DIRECTORY: &str = "membership";
const DATABASE: &str = "membership.sqlite3";
const LOCK: &str = "membership.lock";
const RECORD: &str = "membership.state";
const RECORD_MAGIC: &[u8; 4] = b"OCMS";
const RECORD_VERSION: u8 = 1;
const RECORD_BYTES: usize = 4 + 1 + 32 + 32;
const FIRST_DIGEST_DOMAIN: &[u8] = b"our-clipboard/membership-store/v1\0";
const SECOND_DIGEST_DOMAIN: &[u8] = b"our-clipboard/membership-store/v2\0";
const DIGEST_DOMAIN: &[u8] = b"our-clipboard/membership-store/v4\0";

/// Carries no name, key, identifier or path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// This profile has never had a group.
    NotInitialized,
    /// A group was recorded, but its database is gone.
    Missing,
    AlreadyExists,
    Busy,
    /// A directory or file is a symlink, of the wrong type or open to other users.
    InvalidDirectory,
    /// Stored data is corrupt or inconsistent.
    InvalidState,
    UnsupportedVersion,
    /// An earlier version has applied a removal without keeping it. This one cannot do that, and without the removal
    /// the device would be trusted again.
    RemovalNotKept,
    /// The stored data is intact, but an earlier version has accepted a change which the rules do not allow
    /// any more. This device can neither follow it nor leave it out: what builds on it can be a removal.
    NotAllowedAnyMore,
    /// The store belongs to another device key.
    WrongScope,
    /// This device is not a member at the head of the history offered for a new store.
    NotAMember,
    /// A new store needs a history with one head.
    Forked,
    /// A revision was refused; nothing was stored.
    Rejected(Rejection),
    /// A revision follows one which is neither stored nor offered; nothing was stored.
    MissingParents,
    /// More revisions were offered at once than a history can have.
    Full,
    Storage,
    /// An earlier commit failed, so what is on disk is unknown until the store is reopened.
    Poisoned,
}
impl StoreError {
    pub fn message(self) -> &'static str {
        match self {
            Self::NotInitialized => "This profile has no group membership.",
            Self::Missing => {
                "Group membership data is missing; recover it rather than starting again."
            }
            Self::AlreadyExists => "This profile already has group membership data.",
            Self::Busy => "Another process holds the membership lock.",
            Self::InvalidDirectory => {
                "Group membership requires private, non-symlink files and directories."
            }
            Self::InvalidState => "Group membership data is corrupt; it was not reset.",
            Self::UnsupportedVersion => {
                "Group membership data has an unsupported version; it was not changed."
            }
            Self::RemovalNotKept => {
                "An earlier version has removed a device from this group without room to keep the removal. This version cannot go on with that: the device would be trusted again. Nothing was changed. The group has to be founded again; see 'If a group cannot go on' in docs/PAIRING.md."
            }
            Self::NotAllowedAnyMore => {
                "An earlier version of this application accepted a change of this group which is not allowed any more, so the group cannot go on. The data is not damaged, but it needs a new group; see 'If a group cannot go on' in docs/PAIRING.md."
            }
            Self::WrongScope => "Group membership data belongs to another device identity.",
            Self::NotAMember => "This device is not a member of the offered group history.",
            Self::Forked => "The offered group history is forked.",
            Self::Rejected(rejection) => rejection.message(),
            Self::MissingParents => "Membership history is incomplete; earlier changes are needed.",
            Self::Full => "The offered group history has too many changes.",
            Self::Storage => "Group membership data could not be read or committed.",
            Self::Poisoned => {
                "Group membership is unavailable after a storage failure; reopen before continuing."
            }
        }
    }
}
impl From<StateError> for StoreError {
    fn from(error: StateError) -> Self {
        match error {
            StateError::Busy => Self::Busy,
            StateError::InvalidDirectory => Self::InvalidDirectory,
            _ => Self::Storage,
        }
    }
}

/// The one open handle of a profile's group membership. Holding it excludes every other.
pub struct MembershipStore {
    connection: Connection,
    _lock: File,
    group: GroupId,
    revisions: Vec<Revision>,
    ids: BTreeSet<RevisionId>,
    head: RevisionId,
    revoked: Revoked,
    /// Counts all which was ever stored, also what was dropped since this store was opened.
    entries: usize,
    poisoned: bool,
}

struct Paths {
    profile: PathBuf,
    directory: PathBuf,
    database: PathBuf,
    record: PathBuf,
}
impl Paths {
    fn new(profile: &Path) -> Self {
        let directory = profile.join(DIRECTORY);
        Self {
            profile: profile.to_owned(),
            database: directory.join(DATABASE),
            record: profile.join(RECORD),
            directory,
        }
    }
}

/// Whether an owner-only regular file is there. Anything else at the path is refused.
pub(crate) fn private_file(path: &Path) -> Result<bool, StoreError> {
    checked_file(path, crate::private::is_private)
}

/// The same for a database's journal, which SQLite creates itself.
pub(crate) fn private_journal(path: &Path) -> Result<bool, StoreError> {
    checked_file(path, crate::private::is_private_sidecar)
}

fn checked_file(
    path: &Path,
    is_private: fn(&Path, &fs::Metadata) -> bool,
) -> Result<bool, StoreError> {
    let metadata = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(StoreError::Storage),
        Ok(metadata) => metadata,
    };
    if !metadata.file_type().is_file() || !is_private(path, &metadata) {
        return Err(StoreError::InvalidDirectory);
    }
    Ok(true)
}

/// The group named by the creation record, if there is one.
fn read_record(paths: &Paths, owner: &[u8; 32]) -> Result<Option<GroupId>, StoreError> {
    if !private_file(&paths.record)? {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    crate::private::open(&paths.record)
        .map_err(|_| StoreError::Storage)?
        .take(RECORD_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| StoreError::Storage)?;
    if bytes.len() < 5 || &bytes[..4] != RECORD_MAGIC {
        return Err(StoreError::InvalidState);
    }
    if bytes[4] != RECORD_VERSION {
        return Err(StoreError::UnsupportedVersion);
    }
    if bytes.len() != RECORD_BYTES {
        return Err(StoreError::InvalidState);
    }
    if bytes[5..37] != *owner {
        return Err(StoreError::WrongScope);
    }
    let group = bytes[37..].try_into().expect("length was checked");
    Ok(Some(GroupId(group)))
}

fn write_record(paths: &Paths, owner: &[u8; 32], group: GroupId) -> Result<(), StoreError> {
    let mut file = crate::private::temp_in(&paths.profile).map_err(|_| StoreError::Storage)?;
    let bytes = [&RECORD_MAGIC[..], &[RECORD_VERSION], owner, &group.0].concat();
    file.write_all(&bytes)
        .and_then(|_| file.as_file().sync_all())
        .map_err(|_| StoreError::Storage)?;
    file.persist_noclobber(&paths.record)
        .map_err(|_| StoreError::Storage)?;
    Ok(freshness::sync(&paths.profile)?)
}

/// Opens an existing database. Opening it rolls back an interrupted transaction.
fn connect(paths: &Paths) -> Result<Connection, StoreError> {
    private_journal(&paths.directory.join(format!("{DATABASE}-journal")))?;
    let size = fs::symlink_metadata(&paths.database)
        .map_err(|_| StoreError::Storage)?
        .len();
    if size > MAX_DATABASE_BYTES {
        return Err(StoreError::InvalidState);
    }
    freshness::connect(&paths.database).map_err(|_| StoreError::InvalidState)
}

fn number(connection: &Connection, sql: &str) -> Result<i64, StoreError> {
    connection
        .query_row(sql, [], |row| row.get(0))
        .map_err(|_| StoreError::InvalidState)
}

/// Whether the creating transaction never committed, so that nothing was ever trusted here.
pub(crate) fn never_created(connection: &Connection) -> Result<bool, StoreError> {
    Ok(number(connection, "PRAGMA user_version")? == 0
        && number(connection, "SELECT count(*) FROM sqlite_schema")? == 0)
}

/// Lets tests end the process between two effects.
fn crash_point() {
    #[cfg(test)]
    tests::crash_point();
}

fn first_digest_of(head: RevisionId, ids: &BTreeSet<RevisionId>) -> [u8; 32] {
    let mut content = head.0.to_vec();
    for id in ids {
        content.extend(id.0);
    }
    hash(FIRST_DIGEST_DOMAIN, &content)
}
/// The same for a store of the second version without removals which it has not kept.
fn second_digest_of(head: RevisionId, ids: &BTreeSet<RevisionId>, revoked: &Revoked) -> [u8; 32] {
    let mut content = digest_content(head, ids, revoked);
    content.extend(0u64.to_be_bytes());
    hash(SECOND_DIGEST_DOMAIN, &content)
}
/// What a store has to hold together, so that nothing of it can get lost unnoticed.
fn digest_of(head: RevisionId, ids: &BTreeSet<RevisionId>, revoked: &Revoked) -> [u8; 32] {
    hash(DIGEST_DOMAIN, &digest_content(head, ids, revoked))
}
fn digest_content(head: RevisionId, ids: &BTreeSet<RevisionId>, revoked: &Revoked) -> Vec<u8> {
    let mut content = head.0.to_vec();
    for set in [ids, &revoked.removals] {
        content.extend((set.len() as u64).to_be_bytes());
        for id in set {
            content.extend(id.0);
        }
    }
    content
}

fn id_of(revision: &Revision) -> RevisionId {
    revision
        .body()
        .id()
        .expect("a Revision holds a validated body")
}

/// The revisions which follow each revision directly.
type Successors = BTreeMap<RevisionId, Vec<RevisionId>>;
/// Those among `ids`.
fn successors(chain: &Chain<'_>, ids: impl Iterator<Item = RevisionId>) -> Successors {
    let mut successors = Successors::new();
    for id in ids {
        if let Some(parent) = chain.parent(id) {
            successors.entry(parent).or_default().push(id);
        }
    }
    successors
}

/// Follows the history from `head` for as long as there is only one way on. A change by a device which is
/// out is no way.
fn advance(
    chain: &Chain<'_>,
    successors: &Successors,
    mut head: RevisionId,
    revoked: &Revoked,
) -> RevisionId {
    let next = |head| {
        let following = successors.get(&head)?;
        let mut ways = (following.iter()).filter(|next| !chain.is_by_revoked(**next, revoked));
        ways.next().filter(|_| ways.next().is_none())
    };
    while let Some(only) = next(head) {
        head = *only;
    }
    head
}

/// Where a device at `head` stands once it knows all of `chain`, and what is revoked then. `before` is what was in force.
///
/// It first follows what those could sign whom it has trusted until now, and then applies the removals. So a
/// change which arrives together with the removal of its signer still counts, like one which came
/// just before. If somebody is out after that, only one of two ways may be left, so it looks again.
fn settle(
    chain: &Chain<'_>,
    head: RevisionId,
    before: &BTreeSet<RevisionId>,
) -> (RevisionId, Revoked) {
    let is_known = |id: &RevisionId| chain.revision(*id).is_some();
    let before = &Revoked {
        removals: before.iter().copied().filter(is_known).collect(),
    };
    let all = successors(chain, chain.ids());
    let (mut at, mut revoked) = (head, before.clone());
    loop {
        let next = advance(chain, &all, at, &revoked);
        let now = chain.revoke(head, next, before);
        if next == at && now == revoked {
            return (at, revoked);
        }
        (at, revoked) = (next, now);
    }
}

/// Where a device stands, and all it keeps.
struct Place {
    head: RevisionId,
    revoked: Revoked,
    kept: BTreeSet<RevisionId>,
}
/// [`settle`] for a device which keeps only that for which there is [`room`]. A removal for which there is none is
/// not accepted, as if it had never arrived.
fn settle_down(mut chain: Chain<'_>, from: RevisionId, before: &BTreeSet<RevisionId>) -> Place {
    let mut place = loop {
        let (head, revoked) = settle(&chain, from, before);
        match room::keep(&chain, head, &revoked, before) {
            Ok(kept) => {
                break Place {
                    head,
                    revoked,
                    kept,
                };
            }
            Err(refused) => {
                let without: BTreeSet<RevisionId> = (chain.ids())
                    .filter(|id| chain.lineage(*id).all(|id| !refused.contains(&id)))
                    .collect();
                chain = chain.only(|id| without.contains(&id));
            }
        }
    };
    // The next start has nothing to judge by but what is kept. Little of what is dropped can matter for that, but if
    // it does, this device has to go on from there at once.
    loop {
        chain = chain.only(|id| place.kept.contains(&id));
        let in_force = &place.revoked.removals;
        let (head, revoked) = settle(&chain, place.head, in_force);
        let kept = room::keep(&chain, head, &revoked, &revoked.removals);
        let next = Place {
            head,
            // All of them are accepted already.
            kept: kept.unwrap_or_else(|_| place.kept.clone()),
            revoked,
        };
        let is_settled = next.head == place.head
            && next.kept.len() == place.kept.len()
            && (next.revoked.removals.iter()).all(|id| in_force.contains(id));
        place = next;
        if is_settled {
            return place;
        }
    }
}

fn judge(group: GroupId, revisions: &[Revision]) -> Result<Chain<'_>, StoreError> {
    judge_histories(MAX_STORED_HISTORIES, group, revisions)
}
fn judge_histories(
    histories: usize,
    group: GroupId,
    revisions: &[Revision],
) -> Result<Chain<'_>, StoreError> {
    Chain::evaluate_histories(histories, group, revisions, POLICY).map_err(|error| match error {
        ChainError::TooManyRevisions | ChainError::TooLarge => StoreError::Full,
    })
}

/// Judges an unsigned join as the store will judge it once it is signed.
pub(super) fn check_join(body: &RevisionBody, parent: &RevisionBody) -> Result<(), Rejection> {
    super::chain::judge(body, parent, POLICY).map(|_| ())
}

/// Whether the next start will accept so many and so large revisions.
fn fits<'a>(revisions: impl Iterator<Item = &'a Revision>) -> bool {
    let (mut count, mut size) = (0, 0);
    for revision in revisions {
        count += 1;
        size += revision.to_wire().len();
    }
    #[cfg(test)]
    let histories = tests::stored_histories();
    #[cfg(not(test))]
    let histories = MAX_STORED_HISTORIES;
    count <= histories * MAX_CHAIN_REVISIONS && size <= histories * MAX_CHAIN_BYTES
}

struct Saved {
    group: GroupId,
    revisions: Vec<Revision>,
    ids: BTreeSet<RevisionId>,
    head: RevisionId,
    revoked: Revoked,
    version: i64,
}

fn read_ids(connection: &Connection, sql: &str) -> Result<BTreeSet<RevisionId>, StoreError> {
    let corrupt = |_| StoreError::InvalidState;
    let mut statement = connection.prepare(sql).map_err(corrupt)?;
    let rows = statement
        .query_map([], |row| row.get(0).map(RevisionId))
        .map_err(corrupt)?;
    let mut ids = BTreeSet::new();
    for id in rows {
        if ids.len() == MAX_STORED_HISTORIES * MAX_CHAIN_REVISIONS
            || !ids.insert(id.map_err(corrupt)?)
        {
            return Err(StoreError::InvalidState);
        }
    }
    Ok(ids)
}

/// Whether these can be the applied removals of a device at `head`: each one is a stored removal, and none which
/// has to be applied is missing. One can be in the own history, if that is the only way which was left on. It
/// has no other effect there than its own.
fn is_consistent(chain: &Chain<'_>, head: RevisionId, revoked: &Revoked) -> bool {
    revoked
        .removals
        .iter()
        .all(|id| chain.removed(*id).is_some())
        && chain.revoke(head, head, revoked) == *revoked
}

/// Whether nothing else is wrong with these than what an earlier version has accepted. They are the ones which are
/// refused now, and what builds on them.
fn is_refused_only_now<'a>(
    chain: &Chain<'_>,
    mut refused: impl Iterator<Item = &'a RevisionId>,
) -> bool {
    refused.all(|id| {
        matches!(
            chain.rejection(*id),
            Some(
                Rejection::TooLateToJoin | Rejection::UnexpectedNotice | Rejection::RejectedParent
            )
        )
    })
}

/// Reads and judges everything again; writes nothing.
fn load(connection: &Connection, owner: &[u8; 32]) -> Result<Saved, StoreError> {
    let corrupt = |_| StoreError::InvalidState;
    let integrity: String = connection
        .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
        .map_err(corrupt)?;
    if integrity != "ok" {
        return Err(StoreError::InvalidState);
    }
    let version = number(connection, "PRAGMA user_version")?;
    if ![FIRST_SCHEMA_VERSION, SECOND_SCHEMA_VERSION, SCHEMA_VERSION].contains(&version) {
        return Err(StoreError::UnsupportedVersion);
    }
    let (saved_owner, group, head, digest): ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) = connection
        .query_row(
            "SELECT owner,group_id,head,digest FROM local WHERE id=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .map_err(corrupt)?;
    if saved_owner != *owner {
        return Err(StoreError::WrongScope);
    }
    let (group, head) = (GroupId(group), RevisionId(head));

    let mut statement = connection
        .prepare("SELECT id,wire FROM revisions")
        .map_err(corrupt)?;
    let mut rows = statement.query([]).map_err(corrupt)?;
    let mut revisions = Vec::new();
    let mut ids = BTreeSet::new();
    let mut size = 0;
    while let Some(row) = rows.next().map_err(corrupt)? {
        let id = RevisionId(row.get(0).map_err(corrupt)?);
        let wire = row
            .get_ref(1)
            .and_then(|value| Ok(value.as_blob()?))
            .map_err(corrupt)?;
        size += wire.len();
        if revisions.len() == MAX_STORED_HISTORIES * MAX_CHAIN_REVISIONS
            || wire.len() > MAX_REVISION_BYTES
            || size > MAX_STORED_HISTORIES * MAX_CHAIN_BYTES
        {
            return Err(StoreError::InvalidState);
        }
        let revision = Revision::from_wire(wire).map_err(|error| match error {
            MembershipError::UnsupportedVersion => StoreError::UnsupportedVersion,
            _ => StoreError::InvalidState,
        })?;
        if id_of(&revision) != id || !ids.insert(id) {
            return Err(StoreError::InvalidState);
        }
        revisions.push(revision);
    }

    let chain = judge(group, &revisions).map_err(|_| StoreError::InvalidState)?;
    let known = match version {
        FIRST_SCHEMA_VERSION => Revoked::default(),
        _ => Revoked {
            removals: read_ids(connection, "SELECT id FROM removals")?,
        },
    };
    if version == SECOND_SCHEMA_VERSION && number(connection, "SELECT count(*) FROM unkept")? > 0 {
        return Err(StoreError::RemovalNotKept);
    }
    let expected = match version {
        FIRST_SCHEMA_VERSION => first_digest_of(head, &ids),
        SECOND_SCHEMA_VERSION => second_digest_of(head, &ids, &known),
        _ => digest_of(head, &ids, &known),
    };
    if digest != expected || !ids.contains(&head) {
        return Err(StoreError::InvalidState);
    }
    let mut refused = (ids.iter())
        .filter(|id| chain.revision(**id).is_none())
        .peekable();
    if refused.peek().is_some() {
        return Err(match is_refused_only_now(&chain, refused) {
            true => StoreError::NotAllowedAnyMore,
            false => StoreError::InvalidState,
        });
    }
    let all = successors(&chain, chain.ids());
    if (version != FIRST_SCHEMA_VERSION && !is_consistent(&chain, head, &known))
        || advance(&chain, &all, head, &known) != head
    {
        return Err(StoreError::InvalidState);
    }
    if version == SCHEMA_VERSION {
        drop(chain);
        return Ok(Saved {
            group,
            revisions,
            ids,
            head,
            revoked: known,
            version,
        });
    }
    // The first version has written down no removals. It applied them, except that a removal means only the
    // memberships of its device and of its signer which it knew. The second one has kept less than there is room for.
    let place = settle_down(chain, head, &known.removals);
    revisions.retain(|revision| place.kept.contains(&id_of(revision)));
    Ok(Saved {
        group,
        revisions,
        ids: place.kept,
        head: place.head,
        revoked: place.revoked,
        version,
    })
}

/// The first copy with valid signatures of every revision not already in `known`.
fn unknown<'a>(
    offered: &'a [Revision],
    known: &BTreeSet<RevisionId>,
) -> Result<BTreeMap<RevisionId, &'a Revision>, StoreError> {
    if offered.len() > MAX_CHAIN_REVISIONS {
        return Err(StoreError::Full);
    }
    let mut good = BTreeMap::new();
    let mut unsigned = BTreeSet::new();
    for revision in offered {
        let id = id_of(revision);
        if known.contains(&id) || good.contains_key(&id) {
            continue;
        }
        if revision.verify_signatures().is_ok() {
            good.insert(id, revision);
        } else {
            unsigned.insert(id);
        }
    }
    if unsigned.iter().any(|id| !good.contains_key(id)) {
        return Err(StoreError::Rejected(Rejection::InvalidSignature));
    }
    Ok(good)
}

/// Every one of `ids` has to be part of the history.
fn require_accepted<'a>(
    chain: &Chain<'_>,
    ids: impl Iterator<Item = &'a RevisionId>,
) -> Result<(), StoreError> {
    let mut missing = false;
    for id in ids {
        if let Some(rejection) = chain.rejection(*id)
            && rejection != Rejection::RejectedParent
        {
            return Err(StoreError::Rejected(rejection));
        }
        missing |= chain.revision(*id).is_none();
    }
    if !missing {
        Ok(())
    } else if chain.missing().is_empty() {
        Err(StoreError::Rejected(Rejection::RejectedParent))
    } else {
        Err(StoreError::MissingParents)
    }
}

/// `added` are the new ones among `ids`, and `dropped` those which are none of them any more.
fn write(
    connection: &Connection,
    (added, dropped): (&[&Revision], &[RevisionId]),
    head: RevisionId,
    ids: &BTreeSet<RevisionId>,
    revoked: &Revoked,
) -> rusqlite::Result<()> {
    for id in dropped {
        connection.execute("DELETE FROM revisions WHERE id=?1", params![id.0])?;
    }
    for revision in added {
        connection.execute(
            "INSERT INTO revisions VALUES (?1,?2)",
            params![id_of(revision).0, revision.to_wire()],
        )?;
    }
    connection.execute("DELETE FROM removals", [])?;
    for id in &revoked.removals {
        connection.execute("INSERT INTO removals VALUES (?1)", params![id.0])?;
    }
    connection.execute(
        "UPDATE local SET head=?1,digest=?2 WHERE id=1",
        params![head.0, digest_of(head, ids, revoked)],
    )?;
    Ok(())
}

/// Brings a store of an earlier version to the present one, in one transaction.
fn migrate(connection: &mut Connection, saved: &Saved) -> rusqlite::Result<()> {
    let stored = read_ids(connection, "SELECT id FROM revisions");
    let stored = stored.map_err(|_| rusqlite::Error::InvalidQuery)?;
    let dropped: Vec<RevisionId> = stored.difference(&saved.ids).copied().collect();
    let transaction = connection.transaction()?;
    transaction.execute_batch(match saved.version {
        FIRST_SCHEMA_VERSION => REMOVALS_TABLE,
        // Nothing is in it: see `load`.
        _ => "DROP TABLE unkept;",
    })?;
    transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    let changed = (&[][..], &dropped[..]);
    write(
        &transaction,
        changed,
        saved.head,
        &saved.ids,
        &saved.revoked,
    )?;
    crash_point();
    transaction.commit()
}

impl MembershipStore {
    /// Creates the store of a profile which has none, from the complete history of the group this
    /// device founded or was approved into. `group` is the group the caller trusts, `owner` this
    /// device's public key, `profile` the existing private identity profile directory.
    pub fn initialize(
        profile: &Path,
        owner: [u8; 32],
        group: GroupId,
        history: &[Revision],
    ) -> Result<Self, StoreError> {
        // Judge first, so that a refused history leaves no file behind.
        let new = unknown(history, &BTreeSet::new())?;
        let ids: BTreeSet<RevisionId> = new.keys().copied().collect();
        let revisions: Vec<Revision> = new.into_values().cloned().collect();
        let chain = judge(group, &revisions)?;
        require_accepted(&chain, ids.iter())?;
        let head = match chain.status() {
            Status::Head(head) => head,
            Status::Conflict { .. } => return Err(StoreError::Forked),
            Status::Empty => return Err(StoreError::MissingParents),
        };
        let member = chain
            .revision(head)
            .is_some_and(|body| body.members.iter().any(|member| member.key == owner));
        if !member {
            return Err(StoreError::NotAMember);
        }
        drop(chain);

        let paths = Paths::new(profile);
        freshness::private_directory(&paths.profile)?;
        let recorded = read_record(&paths, &owner)?.is_some();
        if recorded && !private_file(&paths.database)? {
            return Err(StoreError::Missing);
        }
        freshness::create_private(&paths.directory)?;
        private_file(&paths.directory.join(LOCK))?;
        let lock = freshness::lock_file(&paths.directory, LOCK)?;
        // Another process may have finished between the first look and the lock.
        if read_record(&paths, &owner)?.is_some() {
            return Err(StoreError::AlreadyExists);
        }
        if !private_file(&paths.database)? {
            crate::private::create_new(&paths.database).map_err(|_| StoreError::Storage)?;
        }
        let mut connection = connect(&paths)?;
        if !never_created(&connection)? {
            return Err(StoreError::AlreadyExists);
        }
        let created = (|| {
            let transaction = connection.transaction()?;
            transaction.execute_batch(
                "CREATE TABLE local (
                    id INTEGER PRIMARY KEY CHECK(id=1), owner BLOB NOT NULL,
                    group_id BLOB NOT NULL, head BLOB NOT NULL, digest BLOB NOT NULL
                );
                CREATE TABLE revisions (id BLOB PRIMARY KEY NOT NULL, wire BLOB NOT NULL);",
            )?;
            transaction.execute_batch(REMOVALS_TABLE)?;
            transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            transaction.execute(
                "INSERT INTO local VALUES (1,?1,?2,?3,?3)",
                params![owner, group.0, head.0],
            )?;
            let added: Vec<&Revision> = revisions.iter().collect();
            write(&transaction, (&added, &[]), head, &ids, &Revoked::default())?;
            transaction.commit()
        })();
        created.map_err(|_| StoreError::Storage)?;
        // Persist the new directory entry before the record can name it.
        freshness::sync(&paths.directory)?;
        write_record(&paths, &owner, group)?;
        Ok(Self {
            connection,
            _lock: lock,
            group,
            entries: revisions.len(),
            revisions,
            ids,
            head,
            revoked: Revoked::default(),
            poisoned: false,
        })
    }

    /// Opens an existing store and judges its content again. Nothing is created or reset, except
    /// that a creation record lost to a crash right after the database commit is written, and that
    /// a store of an earlier version is brought to the present one.
    pub fn open(profile: &Path, owner: [u8; 32]) -> Result<Self, StoreError> {
        let paths = Paths::new(profile);
        freshness::private_directory(&paths.profile)?;
        let recorded = read_record(&paths, &owner)?;
        let absent = if recorded.is_some() {
            StoreError::Missing
        } else {
            StoreError::NotInitialized
        };
        match fs::symlink_metadata(&paths.directory) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(absent),
            _ => freshness::private_directory(&paths.directory)?,
        }
        private_file(&paths.directory.join(LOCK))?;
        let lock = freshness::lock_file(&paths.directory, LOCK)?;
        let recorded = read_record(&paths, &owner)?;
        if !private_file(&paths.database)? {
            return Err(absent);
        }
        let mut connection = connect(&paths)?;
        if never_created(&connection)? {
            return Err(if recorded.is_some() {
                StoreError::InvalidState
            } else {
                StoreError::NotInitialized
            });
        }
        let saved = load(&connection, &owner)?;
        match recorded {
            Some(group) if group != saved.group => return Err(StoreError::InvalidState),
            Some(_) => {}
            None => write_record(&paths, &owner, saved.group)?,
        }
        if saved.version != SCHEMA_VERSION {
            migrate(&mut connection, &saved).map_err(|_| StoreError::Storage)?;
        }
        Ok(Self {
            connection,
            _lock: lock,
            group: saved.group,
            entries: saved.revisions.len() + saved.revoked.len(),
            revisions: saved.revisions,
            ids: saved.ids,
            head: saved.head,
            revoked: saved.revoked,
            poisoned: false,
        })
    }

    /// Stores revisions, in any order, if every one is accepted together with those already
    /// stored; otherwise nothing changes. Revisions already stored are ignored, and those for which there is no
    /// [`room`] are not kept. The head moves as far as the history allows without choosing between
    /// branches.
    pub fn append(&mut self, offered: &[Revision]) -> Result<(), StoreError> {
        self.healthy()?;
        let new = unknown(offered, &self.ids)?;
        if new.is_empty() {
            return Ok(());
        }
        let mut all = self.revisions.clone();
        all.extend(new.values().map(|revision| (*revision).clone()));
        let chain = judge_histories(MAX_STORED_HISTORIES + 1, self.group, &all)?;
        require_accepted(&chain, new.keys())?;
        // All of them are judged together, and only then something may be dropped.
        let place = settle_down(chain, self.head, &self.revoked.removals);
        self.commit(all, place)
    }

    /// Stores what was judged, if it changes anything. `all` are the stored revisions and then the new ones.
    fn commit(&mut self, all: Vec<Revision>, place: Place) -> Result<(), StoreError> {
        let Place {
            head,
            revoked,
            kept,
        } = place;
        if kept == self.ids && head == self.head && revoked == self.revoked {
            return Ok(());
        }
        // The rooms never need that much, but whoever is wrong about that must not end up with a store which does not open.
        if !fits(
            all.iter()
                .filter(|revision| kept.contains(&id_of(revision))),
        ) {
            return Err(StoreError::Full);
        }
        let stored = self.revisions.len();
        let is_kept = |revision: &&Revision| kept.contains(&id_of(revision));
        let added: Vec<&Revision> = all[stored..].iter().filter(is_kept).collect();
        let dropped: Vec<RevisionId> = self.ids.difference(&kept).copied().collect();
        let applied = revoked.removals.difference(&self.revoked.removals).count();
        let committed = (|| {
            let transaction = self.connection.transaction()?;
            write(&transaction, (&added, &dropped), head, &kept, &revoked)?;
            crash_point();
            transaction.commit()
        })();
        crash_point();
        committed.map_err(|_: rusqlite::Error| {
            self.poisoned = true;
            StoreError::Storage
        })?;
        self.entries += added.len() + applied;
        self.revisions = all;
        (self.revisions).retain(|revision| kept.contains(&id_of(revision)));
        self.ids = kept;
        self.head = head;
        self.revoked = revoked;
        #[cfg(test)]
        self.assert_it_opens_again();
        Ok(())
    }

    /// Nothing may be written which the next start would refuse.
    #[cfg(test)]
    fn assert_it_opens_again(&self) {
        let owner = (self.connection)
            .query_row("SELECT owner FROM local", [], |row| row.get(0))
            .expect("an owner");
        let saved = load(&self.connection, &owner).expect("what was written is accepted");
        assert!(saved.head == self.head && saved.revoked == self.revoked);
    }

    #[cfg(test)]
    pub(crate) fn fail_writes_for_test(&self) {
        let blocked = self.connection.execute_batch("PRAGMA query_only=ON;");
        blocked.expect("a test database");
    }

    fn healthy(&self) -> Result<(), StoreError> {
        if self.poisoned {
            Err(StoreError::Poisoned)
        } else {
            Ok(())
        }
    }

    pub fn group(&self) -> GroupId {
        self.group
    }

    /// The revision this device stands at. In a fork it is one of the branches, or the point
    /// before them.
    pub fn head(&self) -> Result<RevisionId, StoreError> {
        self.healthy()?;
        Ok(self.head)
    }

    /// The stored revisions, in no particular order.
    pub fn revisions(&self) -> Result<&[Revision], StoreError> {
        self.healthy()?;
        Ok(&self.revisions)
    }

    /// Grows with everything that is stored, so it tells whether there is something new since this store was
    /// opened.
    pub fn entries(&self) -> Result<usize, StoreError> {
        self.healthy()?;
        Ok(self.entries)
    }

    /// The removals on other branches which have taken effect here.
    pub fn revoked(&self) -> Result<&Revoked, StoreError> {
        self.healthy()?;
        Ok(&self.revoked)
    }

    /// The devices which this one trusts at its head: [`Chain::trusted_members`].
    pub fn trusted_members(&self) -> Result<BTreeSet<[u8; 32]>, StoreError> {
        Ok(self.chain()?.trusted_members(self.head, &self.revoked))
    }

    /// The history of this device's head, oldest first. Other branches are left out.
    pub fn history(&self) -> Result<Vec<&Revision>, StoreError> {
        let chain = self.chain()?;
        let own: BTreeSet<RevisionId> = chain.lineage(self.head).collect();
        let mut history: Vec<&Revision> = self
            .revisions
            .iter()
            .filter(|revision| own.contains(&id_of(revision)))
            .collect();
        history.sort_by_key(|revision| revision.body().height);
        Ok(history)
    }

    /// The stored history: heads, conflicts, members and trust. Signatures are verified again on
    /// every call, so keep the result while it is needed.
    pub fn chain(&self) -> Result<Chain<'_>, StoreError> {
        self.healthy()?;
        judge(self.group, &self.revisions)
    }
}
