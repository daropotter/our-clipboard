//! The accepted revisions of this device's group, and the head it stands at, kept on disk.
//!
//! ```text
//! <profile>/membership.state                  creation record: owner key and group ID
//! <profile>/membership/membership.sqlite3     revisions and this device's head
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
//! crosses to another branch. A fork is read from [`MembershipStore::chain`]; removals on other
//! branches are applied by [`Chain::trusted_members`].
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
    chain::{Chain, ChainError, ChainPolicy, JoinGrants, MAX_CHAIN_BYTES, Rejection, Status},
    *,
};
use crate::freshness::{self, StateError};
use rusqlite::{Connection, params};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

#[cfg(test)]
mod tests;

/// A new member never gets a right its approver lacks. The product has one member-management
/// right (adding and removing together), so this refuses nothing it creates.
pub(crate) const POLICY: ChainPolicy = ChainPolicy {
    join_grants: JoinGrants::HeldByApprover,
};
/// Most competing heads kept.
pub const MAX_STORED_HEADS: usize = 8;
/// Most revisions kept outside the history of this device's head.
pub const MAX_BRANCH_REVISIONS: usize = 64;
const MAX_REVISIONS: usize = super::chain::MAX_CHAIN_REVISIONS;
/// Far above what a full chain needs; a larger file is not read.
const MAX_DATABASE_BYTES: u64 = 16 * 1024 * 1024;
const SCHEMA_VERSION: i64 = 1;
pub(crate) const DIRECTORY: &str = "membership";
const DATABASE: &str = "membership.sqlite3";
const LOCK: &str = "membership.lock";
const RECORD: &str = "membership.state";
const RECORD_MAGIC: &[u8; 4] = b"OCMS";
const RECORD_VERSION: u8 = 1;
const RECORD_BYTES: usize = 4 + 1 + 32 + 32;
const DIGEST_DOMAIN: &[u8] = b"our-clipboard/membership-store/v1\0";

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
    /// The revision or size limit of one group is reached; nothing was stored.
    Full,
    /// The limit on competing branches is reached; nothing was stored.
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
    let metadata = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(StoreError::Storage),
        Ok(metadata) => metadata,
    };
    if !metadata.file_type().is_file() {
        return Err(StoreError::InvalidDirectory);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(StoreError::InvalidDirectory);
        }
    }
    Ok(true)
}

/// The group named by the creation record, if there is one.
fn read_record(paths: &Paths, owner: &[u8; 32]) -> Result<Option<GroupId>, StoreError> {
    if !private_file(&paths.record)? {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    File::open(&paths.record)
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
    let mut file =
        tempfile::NamedTempFile::new_in(&paths.profile).map_err(|_| StoreError::Storage)?;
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
    private_file(&paths.directory.join(format!("{DATABASE}-journal")))?;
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

fn digest_of(head: RevisionId, ids: &BTreeSet<RevisionId>) -> [u8; 32] {
    let mut content = head.0.to_vec();
    for id in ids {
        content.extend(id.0);
    }
    hash(DIGEST_DOMAIN, &content)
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

fn judge(group: GroupId, revisions: &[Revision]) -> Result<Chain<'_>, StoreError> {
    Chain::evaluate(group, revisions, POLICY).map_err(|error| match error {
        ChainError::TooManyRevisions | ChainError::TooLarge => StoreError::Full,
    })
}

/// Judges an unsigned join as the store will judge it once it is signed.
pub(super) fn check_join(body: &RevisionBody, parent: &RevisionBody) -> Result<(), Rejection> {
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

struct Saved {
    group: GroupId,
    revisions: Vec<Revision>,
    ids: BTreeSet<RevisionId>,
    head: RevisionId,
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
    if number(connection, "PRAGMA user_version")? != SCHEMA_VERSION {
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
        || digest != digest_of(head, &ids)
    {
        return Err(StoreError::InvalidState);
    }
    drop(chain);
    Ok(Saved {
        group,
        revisions,
        ids,
        head,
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

fn insert(
    connection: &Connection,
    revisions: &[Revision],
    head: RevisionId,
    ids: &BTreeSet<RevisionId>,
) -> rusqlite::Result<()> {
    for revision in revisions {
        connection.execute(
            "INSERT INTO revisions VALUES (?1,?2)",
            params![id_of(revision).0, revision.to_wire()],
        )?;
    }
    connection.execute(
        "UPDATE local SET head=?1,digest=?2 WHERE id=1",
        params![head.0, digest_of(head, ids)],
    )?;
    Ok(())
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
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options
                .open(&paths.database)
                .map_err(|_| StoreError::Storage)?;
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
                CREATE TABLE revisions (id BLOB PRIMARY KEY NOT NULL, wire BLOB NOT NULL);
                PRAGMA user_version=1;",
            )?;
            transaction.execute(
                "INSERT INTO local VALUES (1,?1,?2,?3,?3)",
                params![owner, group.0, head.0],
            )?;
            insert(&transaction, &revisions, head, &ids)?;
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
            poisoned: false,
        })
    }

    /// Opens an existing store and judges its content again. Nothing is created or reset, except
    /// that a creation record lost to a crash right after the database commit is written.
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
        let connection = connect(&paths)?;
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
        Ok(Self {
            connection,
            _lock: lock,
            group: saved.group,
            revisions: saved.revisions,
            ids: saved.ids,
            head: saved.head,
            poisoned: false,
        })
    }

    /// Stores revisions, in any order, if every one is accepted together with those already
    /// stored; otherwise nothing changes. Revisions already stored are ignored. The head moves as
    /// far as the history allows without choosing between branches.
    pub fn append(&mut self, offered: &[Revision]) -> Result<(), StoreError> {
        self.healthy()?;
        let new = unknown(offered, &self.ids)?;
        if new.is_empty() {
            return Ok(());
        }
        if self.revisions.len() + new.len() > MAX_REVISIONS {
            return Err(StoreError::Full);
        }
        let mut ids = self.ids.clone();
        ids.extend(new.keys());
        let mut revisions = self.revisions.clone();
        revisions.extend(new.values().map(|revision| (*revision).clone()));
        let chain = judge(self.group, &revisions)?;
        require_accepted(&chain, new.keys())?;
        let head = advance(&revisions, self.head);
        if !within_branch_limits(&chain, ids.len(), head) {
            return Err(StoreError::TooManyBranches);
        }
        drop(chain);

        let added = &revisions[self.revisions.len()..];
        let committed = (|| {
            let transaction = self.connection.transaction()?;
            insert(&transaction, added, head, &ids)?;
            transaction.commit()
        })();
        if committed.is_err() {
            self.poisoned = true;
            return Err(StoreError::Storage);
        }
        self.revisions = revisions;
        self.ids = ids;
        self.head = head;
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
