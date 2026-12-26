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
//! crosses to another branch. A fork is read from [`MembershipStore::chain`].
//!
//! **A removal on another branch is applied once and stays applied**, also when the device which has
//! signed it is removed later. [`Chain::revoke`] says which ones are applied. They are written in the
//! transaction which stores their revisions, since the revisions alone would not tell it any more.
//! If a removal cannot be kept because there are too many branches or revisions already, the
//! change is refused like any other, but the membership which it ends is still written down. This
//! only takes trust away, so it needs no evidence later.
//!
//! **A device which has left** says so itself, in a [`LeaveNotice`]. Its membership ends when that arrives,
//! alone or inside a revision. The list stays as it is until somebody changes it for another
//! reason, and the notice is kept for that. See [`super::change`].
//!
//! **Not converging:** two devices at the same head can differ in whom they trust, if one of them had
//! a removal before that of its signer, and the other one after it. The second one cannot tell it
//! from the revenge of a removed device. No text passes between a device and one which it does not
//! trust, so such a member gets text only from those who had not heard of its removal in time. An
//! ordinary removal by any member with the right puts it out everywhere.
//!
//! **Not protected:** replacing the profile's membership files with an older, complete copy is not
//! detected. The device trusts that older state until a peer shows it newer revisions. Deleting
//! both the record and the database looks like a profile which never had a group. That is what leaving
//! the group does.
//!
//! One group per profile. Pairing limits have their own database
//! beside this one ([`crate::pairing::limits`]), and a pending join its own file
//! ([`super::pending`]): a device which is only asking to join has no group, and so no database of
//! this store.
use super::{
    chain::{
        Chain, ChainError, ChainPolicy, JoinGrants, MAX_CHAIN_BYTES, Rejection, Revoked, Status,
    },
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
/// Most competing heads kept.
pub const MAX_STORED_HEADS: usize = 8;
/// Most revisions kept outside the history of this device's head.
pub const MAX_BRANCH_REVISIONS: usize = 64;
/// How many removed devices are still told that they are.
const MAX_DISMISSED: usize = 8;
const MAX_REVISIONS: usize = super::chain::MAX_CHAIN_REVISIONS;
/// Far above what a full chain needs; a larger file is not read.
const MAX_DATABASE_BYTES: u64 = 16 * 1024 * 1024;
const SCHEMA_VERSION: i64 = 3;
/// Without the applied removals. Such a store is brought to the present version when it is opened.
const FIRST_SCHEMA_VERSION: i64 = 1;
/// Without the notices of devices which have left.
const SECOND_SCHEMA_VERSION: i64 = 2;
/// Those which version 2 has added.
const REVOKED_TABLES: &str = "CREATE TABLE removals (id BLOB PRIMARY KEY NOT NULL);
    CREATE TABLE ended (admission BLOB PRIMARY KEY NOT NULL);
    PRAGMA user_version=2;";
/// The one which version 3 has added. A notice is stored by the admission which it ends.
const NOTICES_TABLE: &str =
    "CREATE TABLE notices (admission BLOB PRIMARY KEY NOT NULL, wire BLOB NOT NULL);
    PRAGMA user_version=3;";
pub(crate) const DIRECTORY: &str = "membership";
const DATABASE: &str = "membership.sqlite3";
const LOCK: &str = "membership.lock";
const RECORD: &str = "membership.state";
const RECORD_MAGIC: &[u8; 4] = b"OCMS";
const RECORD_VERSION: u8 = 1;
const RECORD_BYTES: usize = 4 + 1 + 32 + 32;
const FIRST_DIGEST_DOMAIN: &[u8] = b"our-clipboard/membership-store/v1\0";
const SECOND_DIGEST_DOMAIN: &[u8] = b"our-clipboard/membership-store/v2\0";
const DIGEST_DOMAIN: &[u8] = b"our-clipboard/membership-store/v3\0";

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
    /// The revision or size limit of one group is reached. No revision was stored, but whom a
    /// removal among them takes out is not trusted any more.
    Full,
    /// The same for the limit on competing branches.
    TooManyBranches,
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
            Self::WrongScope => "Group membership data belongs to another device identity.",
            Self::NotAMember => "This device is not a member of the offered group history.",
            Self::Forked => "The offered group history is forked.",
            Self::Rejected(rejection) => rejection.message(),
            Self::MissingParents => "Membership history is incomplete; earlier changes are needed.",
            Self::Full => "The group membership history is full.",
            Self::TooManyBranches => "Too many conflicting membership changes to keep.",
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
    notices: Notices,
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

/// The record goes last, since the group could be opened again as long as the database is there.
#[cfg(feature = "os-keyring")]
fn erase_files(paths: &Paths) -> Result<(), StoreError> {
    let journal = paths.directory.join(format!("{DATABASE}-journal"));
    for path in [&journal, &paths.database] {
        if private_journal(path)? {
            fs::remove_file(path).map_err(|_| StoreError::Storage)?;
        }
    }
    freshness::sync(&paths.directory)?;
    crash_point();
    if private_file(&paths.record)? {
        fs::remove_file(&paths.record).map_err(|_| StoreError::Storage)?;
    }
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
fn second_digest_of(head: RevisionId, ids: &BTreeSet<RevisionId>, revoked: &Revoked) -> [u8; 32] {
    let sets = [ids, &revoked.removals, &revoked.admissions];
    hash(SECOND_DIGEST_DOMAIN, &digest_content(head, &sets))
}
/// What a store has to hold together, so that nothing of it can get lost unnoticed.
fn digest_of(
    head: RevisionId,
    ids: &BTreeSet<RevisionId>,
    revoked: &Revoked,
    notices: &Notices,
) -> [u8; 32] {
    let left: BTreeSet<RevisionId> = notices.keys().copied().collect();
    let sets = [ids, &revoked.removals, &revoked.admissions, &left];
    hash(DIGEST_DOMAIN, &digest_content(head, &sets))
}
fn digest_content(head: RevisionId, sets: &[&BTreeSet<RevisionId>]) -> Vec<u8> {
    let mut content = head.0.to_vec();
    for set in sets {
        content.extend((set.len() as u64).to_be_bytes());
        for id in *set {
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

/// How many revisions follow each revision directly.
fn successors(revisions: &[Revision]) -> BTreeMap<RevisionId, Vec<RevisionId>> {
    let mut successors: BTreeMap<RevisionId, Vec<RevisionId>> = BTreeMap::new();
    for revision in revisions {
        for parent in &revision.body().parents {
            successors.entry(*parent).or_default().push(id_of(revision));
        }
    }
    successors
}

/// Follows the history from `head` for as long as there is only one way on.
fn advance(revisions: &[Revision], mut head: RevisionId) -> RevisionId {
    let successors = successors(revisions);
    while let Some([only]) = successors.get(&head).map(Vec::as_slice) {
        head = *only;
    }
    head
}

/// Where a device at `head` stands once it has all of `revisions`, which `chain` has judged, and what is
/// revoked then. The first `in_history` of them are the history to follow before the others.
fn settle(
    chain: &Chain<'_>,
    (revisions, in_history): (&[Revision], usize),
    head: RevisionId,
    revoked: &Revoked,
) -> (RevisionId, Revoked) {
    let next = advance(revisions, advance(&revisions[..in_history], head));
    (next, chain.revoke(head, next, revoked))
}

fn judge(group: GroupId, revisions: &[Revision]) -> Result<Chain<'_>, StoreError> {
    Chain::evaluate(group, revisions, POLICY).map_err(|error| match error {
        ChainError::TooManyRevisions | ChainError::TooLarge => StoreError::Full,
    })
}

/// Judges an unsigned change as the store will judge it once it is signed.
pub(super) fn check_change(body: &RevisionBody, parent: &RevisionBody) -> Result<(), Rejection> {
    super::chain::judge(body, parent, POLICY).map(|_| ())
}

/// The fork limits, for a history in which every revision is accepted.
fn within_branch_limits(chain: &Chain<'_>, total: usize, head: RevisionId) -> bool {
    let heads = match chain.status() {
        Status::Conflict { heads, .. } => heads.len(),
        _ => 1,
    };
    let own = chain
        .revision(head)
        .and_then(|body| usize::try_from(body.height).ok())
        .map_or(0, |height| height + 1);
    heads <= MAX_STORED_HEADS && total.saturating_sub(own) <= MAX_BRANCH_REVISIONS
}

/// The verified notices, by the admission which each of them ends.
type Notices = BTreeMap<RevisionId, LeaveNotice>;

/// Reads and checks the notices again, which have to belong to memberships that are ended.
fn read_notices(
    connection: &Connection,
    (chain, group): (&Chain<'_>, GroupId),
    revoked: &Revoked,
) -> Result<Notices, StoreError> {
    let corrupt = |_| StoreError::InvalidState;
    let mut statement = connection
        .prepare("SELECT admission,wire FROM notices")
        .map_err(corrupt)?;
    let mut rows = statement.query([]).map_err(corrupt)?;
    let mut notices = Notices::new();
    while let Some(row) = rows.next().map_err(corrupt)? {
        let admission = RevisionId(row.get(0).map_err(corrupt)?);
        let wire: [u8; NOTICE_BYTES] = row.get(1).map_err(corrupt)?;
        let notice = LeaveNotice::from_wire(&wire).map_err(|_| StoreError::InvalidState)?;
        let valid = notice.admitted_at == admission
            && revoked.admissions.contains(&admission)
            && chain.admits(admission, &notice.device)
            && notice.verify(group).is_ok();
        if !valid || notices.insert(admission, notice).is_some() {
            return Err(StoreError::InvalidState);
        }
    }
    Ok(notices)
}
/// Takes over the notices which are not known yet, and ends their memberships.
fn end_by(new: Vec<&LeaveNotice>, known: &Notices, revoked: &mut Revoked) -> Notices {
    let new = new.into_iter().map(|notice| (notice.admitted_at, notice));
    let new: Notices = new
        .filter(|(admission, _)| !known.contains_key(admission))
        .map(|(admission, notice)| (admission, notice.clone()))
        .collect();
    revoked.admissions.extend(new.keys());
    new
}

struct Saved {
    group: GroupId,
    revisions: Vec<Revision>,
    ids: BTreeSet<RevisionId>,
    head: RevisionId,
    revoked: Revoked,
    notices: Notices,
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
        if ids.len() == MAX_REVISIONS || !ids.insert(id.map_err(corrupt)?) {
            return Err(StoreError::InvalidState);
        }
    }
    Ok(ids)
}

/// Whether these can be the applied removals of a device at `head`: each one is a removal on another
/// branch, and none which has to be applied there is missing.
fn is_consistent(chain: &Chain<'_>, head: RevisionId, revoked: &Revoked) -> bool {
    let history: BTreeSet<RevisionId> = chain.lineage(head).collect();
    let is_removal = |id| {
        chain
            .revision(id)
            .is_some_and(|body| body.kind == RevisionKind::Remove)
    };
    revoked
        .removals
        .iter()
        .all(|id| !history.contains(id) && is_removal(*id))
        && chain.revoke(head, head, revoked) == *revoked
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
    if !(FIRST_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&version) {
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
        if revisions.len() == MAX_REVISIONS
            || wire.len() > MAX_REVISION_BYTES
            || size > MAX_CHAIN_BYTES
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
    if ids.iter().any(|id| chain.revision(*id).is_none())
        || !ids.contains(&head)
        || advance(&revisions, head) != head
        || !within_branch_limits(&chain, ids.len(), head)
    {
        return Err(StoreError::InvalidState);
    }
    let mut revoked = if version == FIRST_SCHEMA_VERSION {
        // What that version applied, except that a removal does not end a later membership.
        chain.revoke(head, head, &Revoked::default())
    } else {
        Revoked {
            removals: read_ids(connection, "SELECT id FROM removals")?,
            admissions: read_ids(connection, "SELECT admission FROM ended")?,
        }
    };
    let mut notices = match version {
        SCHEMA_VERSION => read_notices(connection, (&chain, group), &revoked)?,
        _ => Notices::new(),
    };
    let expected = match version {
        FIRST_SCHEMA_VERSION => first_digest_of(head, &ids),
        SECOND_SCHEMA_VERSION => second_digest_of(head, &ids, &revoked),
        _ => digest_of(head, &ids, &revoked, &notices),
    };
    if digest != expected || !is_consistent(&chain, head, &revoked) {
        return Err(StoreError::InvalidState);
    }
    if version != SCHEMA_VERSION {
        // Earlier versions have kept what is inside the revisions, and not looked at it.
        let embedded = chain.embedded_notices(group, ids.iter().copied());
        notices = end_by(embedded, &notices, &mut revoked);
    }
    drop(chain);
    Ok(Saved {
        group,
        revisions,
        ids,
        head,
        revoked,
        notices,
        version,
    })
}

/// The first copy with valid signatures of every revision not already in `known`.
fn unknown<'a>(
    offered: &'a [Revision],
    known: &BTreeSet<RevisionId>,
) -> Result<BTreeMap<RevisionId, &'a Revision>, StoreError> {
    if offered.len() > MAX_REVISIONS {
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

/// `added` are the new ones among `ids`. What is revoked already is left as it is.
fn insert(
    connection: &Connection,
    added: &[Revision],
    head: RevisionId,
    ids: &BTreeSet<RevisionId>,
    (revoked, notices): (&Revoked, &Notices),
) -> rusqlite::Result<()> {
    for revision in added {
        connection.execute(
            "INSERT INTO revisions VALUES (?1,?2)",
            params![id_of(revision).0, revision.to_wire()],
        )?;
    }
    for (sql, set) in [
        (
            "INSERT OR IGNORE INTO removals VALUES (?1)",
            &revoked.removals,
        ),
        (
            "INSERT OR IGNORE INTO ended VALUES (?1)",
            &revoked.admissions,
        ),
    ] {
        for id in set {
            connection.execute(sql, params![id.0])?;
        }
    }
    for (admission, notice) in notices {
        connection.execute(
            "INSERT OR IGNORE INTO notices VALUES (?1,?2)",
            params![admission.0, notice.to_wire()],
        )?;
    }
    connection.execute(
        "UPDATE local SET head=?1,digest=?2 WHERE id=1",
        params![head.0, digest_of(head, ids, revoked, notices)],
    )?;
    Ok(())
}

/// Brings a store of an earlier version to the present one, in one transaction.
fn migrate(connection: &mut Connection, saved: &Saved) -> rusqlite::Result<()> {
    let transaction = connection.transaction()?;
    if saved.version == FIRST_SCHEMA_VERSION {
        transaction.execute_batch(REVOKED_TABLES)?;
    }
    transaction.execute_batch(NOTICES_TABLE)?;
    let ended = (&saved.revoked, &saved.notices);
    insert(&transaction, &[], saved.head, &saved.ids, ended)?;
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
        let mut revoked = Revoked::default();
        let embedded = chain.embedded_notices(group, ids.iter().copied());
        let notices = end_by(embedded, &Notices::new(), &mut revoked);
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
            transaction.execute_batch(REVOKED_TABLES)?;
            transaction.execute_batch(NOTICES_TABLE)?;
            transaction.execute(
                "INSERT INTO local VALUES (1,?1,?2,?3,?3)",
                params![owner, group.0, head.0],
            )?;
            insert(&transaction, &revisions, head, &ids, (&revoked, &notices))?;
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
            revisions,
            ids,
            head,
            revoked,
            notices,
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
            revisions: saved.revisions,
            ids: saved.ids,
            head: saved.head,
            revoked: saved.revoked,
            notices: saved.notices,
            poisoned: false,
        })
    }

    /// Deletes the group of this profile, so that it can have another one. The clock state of the group and
    /// everything of other groups or approved pairs stays. Only for [`super::farewell`], which finishes this
    /// after an interruption: the record alone would say that the database was lost.
    #[cfg(feature = "os-keyring")]
    pub(super) fn erase(self, profile: &Path) -> Result<(), StoreError> {
        let Self {
            connection, _lock, ..
        } = self;
        // An open file cannot be deleted on Windows.
        connection.close().map_err(|_| StoreError::Storage)?;
        erase_files(&Paths::new(profile))
    }
    /// The same if the database is gone already.
    #[cfg(feature = "os-keyring")]
    pub(super) fn erase_rest(
        profile: &Path,
        owner: [u8; 32],
        group: GroupId,
    ) -> Result<(), StoreError> {
        let paths = Paths::new(profile);
        let _lock = freshness::lock_file(&paths.directory, LOCK)?;
        if read_record(&paths, &owner)? != Some(group) {
            return Err(StoreError::Missing);
        }
        erase_files(&paths)
    }

    /// Stores revisions, in any order, if every one is accepted together with those already
    /// stored; otherwise nothing changes, except as [`StoreError::Full`] says. Revisions already
    /// stored are ignored. The head moves as far as the history allows without choosing between
    /// branches.
    pub fn append(&mut self, offered: &[Revision]) -> Result<(), StoreError> {
        self.append_with(offered, &[])
    }

    /// Stores the history which a peer stands at, and in the same transaction revisions from beside it,
    /// on which its removals from other branches rest. The head follows the history before the
    /// others are looked at, so that they do not look like a second way on. What the removals do is
    /// judged along the whole way of the head: see [`Chain::revoke`].
    pub fn append_with(
        &mut self,
        history: &[Revision],
        beside: &[Revision],
    ) -> Result<(), StoreError> {
        self.healthy()?;
        let mut new = unknown(history, &self.ids)?;
        let known = self.ids.iter().chain(new.keys()).copied().collect();
        let others = unknown(beside, &known)?;
        let in_history = self.revisions.len() + new.len();
        let in_order = new.values().chain(others.values());
        let added: Vec<Revision> = in_order.map(|revision| (*revision).clone()).collect();
        new.extend(others);
        if new.is_empty() {
            return Ok(());
        }
        if self.revisions.len() + new.len() > MAX_REVISIONS {
            self.revoke_only(&new)?;
            return Err(StoreError::Full);
        }
        let mut ids = self.ids.clone();
        ids.extend(new.keys());
        let mut revisions = self.revisions.clone();
        revisions.extend(added.iter().cloned());
        let chain = match judge(self.group, &revisions) {
            Err(StoreError::Full) => {
                self.revoke_only(&new)?;
                return Err(StoreError::Full);
            }
            chain => chain?,
        };
        require_accepted(&chain, new.keys())?;
        let known = (&revisions[..], in_history);
        let (head, mut revoked) = settle(&chain, known, self.head, &self.revoked);
        let embedded = chain.embedded_notices(self.group, added.iter().map(id_of));
        let left = end_by(embedded, &self.notices, &mut revoked);
        if !within_branch_limits(&chain, ids.len(), head) {
            self.revoke_only(&new)?;
            return Err(StoreError::TooManyBranches);
        }
        drop(chain);

        self.commit(&added, head, &ids, revoked, left)?;
        self.revisions = revisions;
        self.ids = ids;
        self.head = head;
        Ok(())
    }

    /// There is no room for these revisions. Writes down whom the removals among them take out, judged
    /// beside everything that is stored. That is what they would have done if there had been room.
    fn revoke_only(&mut self, new: &BTreeMap<RevisionId, &Revision>) -> Result<(), StoreError> {
        let mut revisions = self.revisions.clone();
        revisions.extend(new.values().map(|revision| (*revision).clone()));
        // The stored ones, a history and what is beside it are each within the limits of one history.
        let chain = Chain::evaluate_histories(3, self.group, &revisions, POLICY)
            .map_err(|_| StoreError::Full)?;
        let applied = chain.revoke(self.head, self.head, &self.revoked);
        let embedded = chain.embedded_notices(self.group, new.keys().copied());
        // A notice needs no room here, but the admission which it ends has to be known.
        let embedded = embedded.into_iter();
        let embedded = embedded.filter(|notice| self.ids.contains(&notice.admitted_at));
        let ended = chain.ended(self.head, &applied);
        // Those which are ended by a removal that is kept need nothing else.
        let known = chain.ended(self.head, &self.revoked);
        let mut revoked = self.revoked.clone();
        revoked.admissions.extend(ended.difference(&known));
        let left = end_by(embedded.collect(), &self.notices, &mut revoked);
        drop(chain);
        if revoked == self.revoked && left.is_empty() {
            return Ok(());
        }
        let ids = self.ids.clone();
        self.commit(&[], self.head, &ids, revoked, left)
    }

    /// Takes over what devices have said about their own leaving. All of them have to be signed by their
    /// devices, for this group. One which names no admission known here has no effect and is not kept.
    pub fn depart(&mut self, offered: &[LeaveNotice]) -> Result<(), StoreError> {
        self.healthy()?;
        if (offered.iter()).any(|notice| notice.verify(self.group).is_err()) {
            return Err(StoreError::Rejected(Rejection::InvalidSignature));
        }
        let mut revoked = self.revoked.clone();
        let chain = self.chain()?;
        let known = offered.iter();
        let known = known.filter(|notice| chain.admits(notice.admitted_at, &notice.device));
        let left = end_by(known.collect(), &self.notices, &mut revoked);
        drop(chain);
        if left.is_empty() {
            return Ok(());
        }
        let ids = self.ids.clone();
        self.commit(&[], self.head, &ids, revoked, left)
    }

    /// The members of the list which have left, each with its own word for it.
    pub fn departed(&self) -> Result<Vec<&LeaveNotice>, StoreError> {
        let chain = self.chain()?;
        let current = |notice: &&LeaveNotice| {
            chain.admission(self.head, &notice.device) == Some(notice.admitted_at)
        };
        Ok(self.notices.values().filter(current).collect())
    }

    /// `left` are the new notices. What is revoked and known of them is only taken over once it is stored.
    fn commit(
        &mut self,
        added: &[Revision],
        head: RevisionId,
        ids: &BTreeSet<RevisionId>,
        revoked: Revoked,
        left: Notices,
    ) -> Result<(), StoreError> {
        let mut notices = self.notices.clone();
        notices.extend(left);
        let committed = (|| {
            let transaction = self.connection.transaction()?;
            insert(&transaction, added, head, ids, (&revoked, &notices))?;
            crash_point();
            transaction.commit()
        })();
        crash_point();
        committed.map_err(|_: rusqlite::Error| {
            self.poisoned = true;
            StoreError::Storage
        })?;
        self.revoked = revoked;
        self.notices = notices;
        Ok(())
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

    /// Grows with everything that is stored, so it tells whether there is something new.
    pub fn entries(&self) -> Result<usize, StoreError> {
        self.healthy()?;
        Ok(self.revisions.len() + self.revoked.len())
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

    /// The devices which were removed last and are not trusted here, each with the revision which has
    /// removed it. That one may be shown to the device; see [`super::exchange::dismiss`].
    pub fn dismissed(&self) -> Result<Vec<([u8; 32], Revision)>, StoreError> {
        let removals = self.chain()?.dismissed(self.head, &self.revoked);
        let revision = |id| self.revisions.iter().find(|known| id_of(known) == id);
        Ok((removals.into_iter().take(MAX_DISMISSED))
            .filter_map(|(key, id)| Some((key, revision(id)?.clone())))
            .collect())
    }

    /// What another device at this head needs to apply the removals from other branches which are in
    /// force here: them and the revisions which lead to them. If this device stands where the history
    /// splits, also those which follow directly, so that the other one stays there as well.
    pub fn beside(&self) -> Result<Vec<&Revision>, StoreError> {
        let chain = self.chain()?;
        let history: BTreeSet<RevisionId> = chain.lineage(self.head).collect();
        let next = (self.revisions.iter())
            .filter(|revision| revision.body().parents.contains(&self.head))
            .map(id_of);
        let removals = self.revoked.removals.iter().copied();
        let wanted: BTreeSet<RevisionId> = removals
            .filter(|id| chain.ends_at(self.head, *id))
            .chain(next)
            .flat_map(|id| chain.lineage(id).take_while(|id| !history.contains(id)))
            .collect();
        let of_them = |revision: &&Revision| wanted.contains(&id_of(revision));
        Ok(self.revisions.iter().filter(of_them).collect())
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
