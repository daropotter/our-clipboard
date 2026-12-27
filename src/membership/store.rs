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
//! If a removal cannot be kept because there are too many branches or revisions already, the
//! change is refused like any other, but whom it removes is still written down. This only takes trust
//! away, so it needs no evidence later.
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
//! **A device which has left** says so itself, in a [`LeaveNotice`]. Its membership ends when that arrives,
//! alone or inside a revision. The list stays as it is until somebody changes it for another
//! reason, and the notice is kept for that. See [`super::change`].
//!
//! One group per profile. Pairing limits have their own database
//! beside this one ([`crate::pairing::limits`]), and a pending join its own file
//! ([`super::pending`]): a device which is only asking to join has no group, and so no database of
//! this store.
use super::{
    chain::{
        Chain, ChainError, ChainPolicy, JoinGrants, MAX_CHAIN_BYTES, MAX_UNKEPT, Rejection,
        Revoked, Status, Unkept,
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
/// Most competing heads kept. One of them is the place of this device, also while that is not a head,
/// because something follows it which this device does not follow. Otherwise its own next change would find
/// no room.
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
    CREATE TABLE unkept (
        gone BLOB NOT NULL, known BLOB NOT NULL, removal BLOB NOT NULL,
        PRIMARY KEY (gone, known, removal)
    );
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
            Self::NotAllowedAnyMore => {
                "An earlier version of this application accepted a change of this group which is not allowed any more, so the group cannot go on. The data is not damaged, but it needs a new group; see 'If a group cannot go on' in docs/PAIRING.md."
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
    if private_journal(&journal)? {
        fs::remove_file(journal).map_err(|_| StoreError::Storage)?;
    }
    if private_file(&paths.database)? {
        fs::remove_file(&paths.database).map_err(|_| StoreError::Storage)?;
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
    hash(SECOND_DIGEST_DOMAIN, &digest_content(head, ids, revoked))
}
/// What a store has to hold together, so that nothing of it can get lost unnoticed. The notices themselves
/// are signed.
fn digest_of(head: RevisionId, ids: &BTreeSet<RevisionId>, revoked: &Revoked) -> [u8; 32] {
    let mut content = digest_content(head, ids, revoked);
    content.extend((revoked.left.len() as u64).to_be_bytes());
    for admission in revoked.left.keys() {
        content.extend(admission.0);
    }
    hash(DIGEST_DOMAIN, &content)
}
fn digest_content(head: RevisionId, ids: &BTreeSet<RevisionId>, revoked: &Revoked) -> Vec<u8> {
    let mut content = head.0.to_vec();
    for set in [ids, &revoked.removals] {
        content.extend((set.len() as u64).to_be_bytes());
        for id in set {
            content.extend(id.0);
        }
    }
    content.extend((revoked.unkept.len() as u64).to_be_bytes());
    for unkept in &revoked.unkept {
        content.extend(unkept.gone);
        content.extend(unkept.known.0);
        content.extend(unkept.removal.0);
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
fn successors(revisions: &[Revision]) -> Successors {
    let mut successors = Successors::new();
    for revision in revisions {
        for parent in &revision.body().parents {
            successors.entry(*parent).or_default().push(id_of(revision));
        }
    }
    successors
}

/// Follows the history from `head` for as long as there is only one way on. A change by a device which is
/// out is no way.
fn advance(
    chain: &Chain<'_>,
    revisions: &[Revision],
    mut head: RevisionId,
    revoked: &Revoked,
) -> RevisionId {
    let successors = successors(revisions);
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

/// Where a device at `head` stands once it knows all of `chain` and keeps `kept` of it, and what is revoked
/// then.
///
/// It first follows what those could sign whom it has trusted until now, and then applies the removals. So a
/// change which arrives together with the removal of its signer still counts, like one which came
/// just before. If somebody is out after that, only one of two ways may be left, so it looks again.
///
/// For a device which has left by itself this does not hold, since its notice, one of `notices`, says up to
/// where it knew the history. What it has signed later does not count, unless this device had applied or
/// followed that before it heard of the notice: neither is ever taken back.
///
/// The first `in_history` of `kept` are the history which it follows before the removals and all others are
/// looked at. What a peer says beside its history must not look like a second way on, nor like the only
/// one if a removal which comes with it says that it is none.
fn settle(
    chain: &Chain<'_>,
    (kept, in_history): (&[Revision], usize),
    head: RevisionId,
    before: &Revoked,
    notices: &Notices,
) -> (RevisionId, Revoked) {
    let ids: BTreeSet<RevisionId> = kept.iter().map(id_of).collect();
    let before = &Revoked {
        left: ends_of(notices, &ids),
        ..chain.as_kept(before, &ids)
    };
    // As it can be written down, because the next start has nothing else to judge by.
    let revoke = |at| chain.as_kept(&chain.revoke(head, at, before), &ids);
    let mut at = advance(chain, &kept[..in_history], head, before);
    let mut revoked = revoke(at);
    loop {
        let next = advance(chain, kept, at, &revoked);
        let now = revoke(next);
        if next == at && now == revoked {
            return (at, revoked);
        }
        (at, revoked) = (next, now);
    }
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

/// How many other versions end in `kept`, for a device at `head`.
fn other_heads(kept: &[Revision], head: RevisionId) -> usize {
    let followed = successors(kept);
    let ids = kept.iter().map(id_of);
    ids.filter(|id| *id != head && !followed.contains_key(id))
        .count()
}

/// Why these cannot all be kept by a device at `head`, if they are too many. `most_others` is for
/// [`other_heads`].
fn no_room(
    chain: &Chain<'_>,
    kept: &[Revision],
    head: RevisionId,
    most_others: usize,
) -> Option<StoreError> {
    let size: usize = kept.iter().map(|revision| revision.to_wire().len()).sum();
    if kept.len() > MAX_REVISIONS || size > MAX_CHAIN_BYTES {
        return Some(StoreError::Full);
    }
    let own = chain
        .revision(head)
        .and_then(|body| usize::try_from(body.height).ok())
        .map_or(0, |height| height + 1);
    let fits = other_heads(kept, head) <= most_others
        && kept.len().saturating_sub(own) <= MAX_BRANCH_REVISIONS;
    (!fits).then_some(StoreError::TooManyBranches)
}

/// The verified notices, by the admission which each of them ends.
type Notices = BTreeMap<RevisionId, LeaveNotice>;

/// In the form for [`Revoked::left`], for a device which keeps only `kept`.
fn ends_of(
    notices: &Notices,
    kept: &BTreeSet<RevisionId>,
) -> BTreeMap<RevisionId, Option<RevisionId>> {
    let last = |notice: &LeaveNotice| Some(notice.last_head).filter(|id| kept.contains(id));
    (notices.iter())
        .map(|(admission, notice)| (*admission, last(notice)))
        .collect()
}
/// Reads and checks the notices again.
fn read_notices(
    connection: &Connection,
    chain: &Chain<'_>,
    group: GroupId,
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
            && chain.admits(admission, &notice.device)
            && notice.verify(group).is_ok();
        if !valid || notices.insert(admission, notice).is_some() {
            return Err(StoreError::InvalidState);
        }
    }
    Ok(notices)
}
/// Those which end a membership for the first time. A device can have signed several for the same one, with
/// different heads. The first counts, and of those which come together always the same.
fn first_notices<'a>(offered: impl Iterator<Item = &'a LeaveNotice>, known: &Notices) -> Notices {
    let mut new = Notices::new();
    for notice in offered.filter(|notice| !known.contains_key(&notice.admitted_at)) {
        let first = new
            .entry(notice.admitted_at)
            .or_insert_with(|| notice.clone());
        if notice.to_wire() < first.to_wire() {
            *first = notice.clone();
        }
    }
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

/// Those of the removals which were not kept.
fn read_unkept(connection: &Connection) -> Result<BTreeSet<Unkept>, StoreError> {
    let corrupt = |_| StoreError::InvalidState;
    let sql = "SELECT gone,known,removal FROM unkept";
    let mut statement = connection.prepare(sql).map_err(corrupt)?;
    let read = |row: &rusqlite::Row<'_>| {
        Ok(Unkept {
            gone: row.get(0)?,
            known: RevisionId(row.get(1)?),
            removal: RevisionId(row.get(2)?),
        })
    };
    let rows = statement.query_map([], read).map_err(corrupt)?;
    let mut unkept = BTreeSet::new();
    for row in rows {
        let most = MAX_REVISIONS * MAX_MEMBERS + MAX_UNKEPT;
        if unkept.len() == most || !unkept.insert(row.map_err(corrupt)?) {
            return Err(StoreError::InvalidState);
        }
    }
    Ok(unkept)
}

/// Whether these can be the applied removals of a device at `head`: each one is a stored removal, or says who
/// was a member where in the own history, and none which has to be applied is missing. One can be in the
/// own history, if that is the only way which was left on. It has no other effect there than its own.
fn is_consistent(chain: &Chain<'_>, head: RevisionId, revoked: &Revoked) -> bool {
    let is_removal = |id| {
        chain
            .revision(id)
            .is_some_and(|body| body.kind == RevisionKind::Remove)
    };
    // Not always at that revision itself: that can be an earlier removal of the same device.
    let was_member = |id, key: &[u8; 32]| {
        (chain.revision(id)).is_some_and(|body| body.members.iter().any(|m| m.key == *key))
    };
    revoked.removals.iter().all(|id| is_removal(*id))
        && revoked.unkept.iter().all(|unkept| {
            let is_kept =
                unkept.removal != unkept.known && chain.revision(unkept.removal).is_some();
            let mut before = chain.lineage(unkept.known);
            !is_kept && before.any(|id| was_member(id, &unkept.gone))
        })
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
    let mut notices = match version {
        SCHEMA_VERSION => read_notices(connection, &chain, group)?,
        _ => Notices::new(),
    };
    let known = match version {
        FIRST_SCHEMA_VERSION => Revoked::default(),
        _ => Revoked {
            removals: read_ids(connection, "SELECT id FROM removals")?,
            unkept: read_unkept(connection)?,
            left: ends_of(&notices, &ids),
        },
    };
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
    // An earlier version has kept no place for the own next change.
    if no_room(&chain, &revisions, head, MAX_STORED_HEADS).is_some()
        || (version != FIRST_SCHEMA_VERSION && !is_consistent(&chain, head, &known))
        || advance(&chain, &revisions, head, &known) != head
    {
        return Err(StoreError::InvalidState);
    }
    let (head, revoked) = if version == SCHEMA_VERSION {
        (head, known)
    } else {
        // The second version has kept the notices inside of the revisions, and not looked at them. The first one
        // has written down no removals. It applied them, except that a removal means only the
        // memberships of its device and of its signer which it knew.
        let embedded = chain.embedded_notices(group, ids.iter().copied());
        notices = first_notices(embedded.into_iter(), &notices);
        let all = (&revisions[..], revisions.len());
        settle(&chain, all, head, &known, &notices)
    };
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

/// What storing some revisions comes to.
struct Outcome {
    /// The stored ones and then the new ones.
    all: Vec<Revision>,
    /// How many of these are stored then.
    kept: usize,
    head: RevisionId,
    revoked: Revoked,
    /// The new notices.
    left: Notices,
    trusted: BTreeSet<[u8; 32]>,
    /// Why not all new ones are kept.
    refused: Option<StoreError>,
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

/// `added` are the new ones among `ids`.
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
    for id in &revoked.removals {
        connection.execute("INSERT OR IGNORE INTO removals VALUES (?1)", params![id.0])?;
    }
    connection.execute("DELETE FROM unkept", [])?;
    for unkept in &revoked.unkept {
        connection.execute(
            "INSERT INTO unkept VALUES (?1,?2,?3)",
            params![unkept.gone, unkept.known.0, unkept.removal.0],
        )?;
    }
    for (admission, notice) in notices {
        connection.execute(
            "INSERT OR IGNORE INTO notices VALUES (?1,?2)",
            params![admission.0, notice.to_wire()],
        )?;
    }
    connection.execute(
        "UPDATE local SET head=?1,digest=?2 WHERE id=1",
        params![head.0, digest_of(head, ids, revoked)],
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
        let embedded = chain.embedded_notices(group, ids.iter().copied());
        let notices = first_notices(embedded.into_iter(), &Notices::new());
        let revoked = Revoked {
            left: ends_of(&notices, &ids),
            ..Revoked::default()
        };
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
    /// The same if the database is gone already. Another process may have finished it meanwhile. Then the
    /// record is gone as well, and there is nothing left to do.
    #[cfg(feature = "os-keyring")]
    pub(super) fn erase_rest(
        profile: &Path,
        owner: [u8; 32],
        group: GroupId,
    ) -> Result<(), StoreError> {
        let paths = Paths::new(profile);
        let _lock = freshness::lock_file(&paths.directory, LOCK)?;
        // It has joined a group since then. The next start judges that store as usual.
        if private_file(&paths.database)? {
            return Err(StoreError::Busy);
        }
        match read_record(&paths, &owner)? {
            None => Ok(()),
            Some(recorded) if recorded == group => erase_files(&paths),
            Some(_) => Err(StoreError::Missing),
        }
    }

    /// Stores revisions, in any order, if every one is accepted together with those already
    /// stored; otherwise nothing changes, except as [`StoreError::Full`] says. Revisions already
    /// stored are ignored. The head moves as far as the history allows without choosing between
    /// branches.
    pub fn append(&mut self, offered: &[Revision]) -> Result<(), StoreError> {
        self.append_with(offered, &[], &[])
    }

    /// Stores the history which a peer stands at, and in the same transaction revisions from beside it,
    /// on which its removals from other branches rest. What the removals do is judged along the whole way
    /// of the head: see [`settle`].
    ///
    /// If there is no room for those beside it, that is no reason to refuse the history. Then only that is
    /// kept, together with whom the removals take out.
    pub fn append_with(
        &mut self,
        history: &[Revision],
        beside: &[Revision],
        notices: &[LeaveNotice],
    ) -> Result<(), StoreError> {
        self.append_if((history, beside, notices), |_| true)
            .map(|_| ())
    }

    /// Takes over what devices have said about their own leaving. All of them have to be signed by their
    /// devices, for this group. One which names no admission known here, or an earlier one of a device which
    /// is listed again, has no effect and is not kept.
    pub fn depart(&mut self, notices: &[LeaveNotice]) -> Result<(), StoreError> {
        self.append_with(&[], &[], notices)
    }

    /// [`Self::append_with`], but only if `accept` agrees with whom this device would trust then. Otherwise
    /// nothing is stored, and this is false.
    pub fn append_if(
        &mut self,
        offered: (&[Revision], &[Revision], &[LeaveNotice]),
        accept: impl FnOnce(&BTreeSet<[u8; 32]>) -> bool,
    ) -> Result<bool, StoreError> {
        let stored = self.revisions.len();
        let outcome = self.outcome(offered)?;
        if !accept(&outcome.trusted) {
            return Ok(false);
        }
        let Outcome {
            all,
            kept,
            head,
            revoked,
            left,
            ..
        } = outcome;
        if kept > stored || head != self.head || revoked != self.revoked {
            self.commit(&all[stored..kept], head, revoked, left)?;
        }
        outcome.refused.map_or(Ok(true), Err)
    }

    /// What [`Self::append_with`] does with these. Changes nothing.
    fn outcome(
        &self,
        (history, beside, notices): (&[Revision], &[Revision], &[LeaveNotice]),
    ) -> Result<Outcome, StoreError> {
        self.healthy()?;
        if (notices.iter()).any(|notice| notice.verify(self.group).is_err()) {
            return Err(StoreError::Rejected(Rejection::InvalidSignature));
        }
        let new = unknown(history, &self.ids)?;
        let known = self.ids.iter().chain(new.keys()).copied().collect();
        let others = unknown(beside, &known)?;
        let stored = self.revisions.len();
        if new.is_empty() && others.is_empty() && notices.is_empty() {
            return Ok(Outcome {
                all: self.revisions.clone(),
                kept: stored,
                head: self.head,
                revoked: self.revoked.clone(),
                left: Notices::new(),
                trusted: self.trusted_members()?,
                refused: None,
            });
        }
        let mut all = self.revisions.clone();
        all.extend(new.values().map(|revision| (*revision).clone()));
        let in_history = all.len();
        all.extend(others.values().map(|revision| (*revision).clone()));
        // The stored ones, a history and what is beside it are each within the limits of one history.
        let chain =
            Chain::evaluate_histories(3, self.group, &all, POLICY).map_err(|_| StoreError::Full)?;
        require_accepted(&chain, new.keys().chain(others.keys()))?;
        // The history can be kept alone, so nothing in it may follow only what is beside it.
        let mut parents = new.values().flat_map(|revision| &revision.body().parents);
        if parents.any(|parent| others.contains_key(parent)) {
            return Err(StoreError::MissingParents);
        }
        // A notice needs no room, but the admission which it ends has to be kept.
        let embedded = chain.embedded_notices(self.group, all[stored..].iter().map(id_of));
        let good = notices.iter();
        let good = good.filter(|notice| chain.admits(notice.admitted_at, &notice.device));
        // Whoever repeats an old one changes nothing, not even what is stored.
        let good = good.filter(|notice| chain.is_about_the_last(self.head, notice));
        let left = first_notices(good.chain(embedded), &self.notices);
        let left_of = |kept: usize| -> Notices {
            let known = |id: &RevisionId| all[..kept].iter().any(|known| id_of(known) == *id);
            let left = left.iter().filter(|(admission, _)| known(admission));
            left.map(|(id, notice)| (*id, notice.clone())).collect()
        };
        let settled = |kept: usize| {
            let part = (&all[..kept], kept.min(in_history));
            let mut notices = self.notices.clone();
            notices.extend(left_of(kept));
            settle(&chain, part, self.head, &self.revoked, &notices)
        };
        // So a store which already has one too many goes on as long as they do not become more.
        let most_others = other_heads(&self.revisions, self.head).max(MAX_STORED_HEADS - 1);
        let too_many = |kept: usize| no_room(&chain, &all[..kept], settled(kept).0, most_others);
        // Everything, or the history alone, or nothing but whom the removals take out.
        let (kept, refused) = if too_many(all.len()).is_none() {
            (all.len(), None)
        } else {
            match too_many(in_history) {
                None => (in_history, None),
                refused => (stored, refused),
            }
        };
        let (head, revoked) = settled(kept);
        let trusted = chain.trusted_members(head, &revoked);
        let left = left_of(kept);
        drop(chain);
        Ok(Outcome {
            all,
            kept,
            head,
            revoked,
            left,
            trusted,
            refused,
        })
    }

    /// Whom this device will trust after it has stored this removal: at once, and when it follows the removal
    /// itself. The second one can take longer, if other ways on are known, and then the changes on which the
    /// removal builds have their effect here as well. Changes nothing.
    #[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
    pub(crate) fn trusted_after(
        &self,
        removal: &[Revision],
    ) -> Result<[BTreeSet<[u8; 32]>; 2], StoreError> {
        let Outcome {
            all,
            trusted,
            refused,
            ..
        } = self.outcome((removal, &[], &[]))?;
        // One which is not kept is never followed.
        let last = removal.last().filter(|_| refused.is_none());
        let Some(last) = last.map(id_of) else {
            return Ok([trusted.clone(), trusted]);
        };
        let chain =
            Chain::evaluate_histories(3, self.group, &all, POLICY).map_err(|_| StoreError::Full)?;
        let revoked = chain.revoke(self.head, last, &self.revoked);
        let there = chain.trusted_members(last, &revoked);
        drop(chain);
        Ok([trusted, there])
    }

    /// Whether this notice, or another one for the same membership, has ended the last membership of its
    /// device. That can also be one on another branch, because nobody can tell which of the two is later.
    pub fn is_over(&self, notice: &LeaveNotice) -> Result<bool, StoreError> {
        let stored = self.notices.get(&notice.admitted_at);
        Ok(stored.is_some_and(|stored| stored.device == notice.device)
            && !self.trusted_members()?.contains(&notice.device)
            && self.chain()?.is_about_the_last(self.head, notice))
    }

    /// The members of the list which have left, each with its own word for it.
    pub fn departed(&self) -> Result<Vec<&LeaveNotice>, StoreError> {
        self.departed_at(self.head)
    }
    /// The same for the list at another revision. A device can have been paired again there, or not yet.
    pub(super) fn departed_at(&self, at: RevisionId) -> Result<Vec<&LeaveNotice>, StoreError> {
        let chain = self.chain()?;
        let current =
            |notice: &&LeaveNotice| chain.admission(at, &notice.device) == Some(notice.admitted_at);
        Ok(self.notices.values().filter(current).collect())
    }

    /// Stores `added`, which have been judged, with where they lead. `left` are the new notices.
    fn commit(
        &mut self,
        added: &[Revision],
        head: RevisionId,
        revoked: Revoked,
        left: Notices,
    ) -> Result<(), StoreError> {
        let mut ids = self.ids.clone();
        ids.extend(added.iter().map(id_of));
        let committed = (|| {
            let transaction = self.connection.transaction()?;
            insert(&transaction, added, head, &ids, (&revoked, &left))?;
            crash_point();
            transaction.commit()
        })();
        crash_point();
        committed.map_err(|_: rusqlite::Error| {
            self.poisoned = true;
            StoreError::Storage
        })?;
        self.revisions.extend_from_slice(added);
        self.ids = ids;
        self.head = head;
        self.revoked = revoked;
        self.notices.extend(left);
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
        assert!(saved.notices == self.notices);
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

    /// The devices which have ended their last membership by themselves, the latest first, each with
    /// its own word for it. As many of them.
    pub fn farewells(&self) -> Result<Vec<&LeaveNotice>, StoreError> {
        let chain = self.chain()?;
        let trusted = chain.trusted_members(self.head, &self.revoked);
        let dismissed = chain.dismissed(self.head, &self.revoked);
        let mut seen: BTreeSet<[u8; 32]> = dismissed.iter().map(|(key, _)| *key).collect();
        seen.extend(trusted);
        let height = |notice: &&LeaveNotice| {
            let admission = chain.revision(notice.admitted_at);
            std::cmp::Reverse(admission.map(|body| body.height))
        };
        let mut notices: Vec<&LeaveNotice> = self.notices.values().collect();
        notices.sort_by_key(height);
        notices.retain(|notice| seen.insert(notice.device));
        notices.truncate(MAX_DISMISSED);
        Ok(notices)
    }

    /// The revisions which follow this one directly. Not what a device has signed which is out here: that is no
    /// way on for anybody who knows it.
    fn ways_on(
        &self,
        chain: &Chain<'_>,
        successors: &Successors,
        from: RevisionId,
    ) -> Vec<RevisionId> {
        let next = successors.get(&from).into_iter().flatten().copied();
        next.filter(|next| !chain.is_by_revoked(*next, &self.revoked))
            .collect()
    }

    /// Whoever has signed the changes among which this device does not choose, so that it stays before them.
    #[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
    pub(crate) fn undecided_by(&self) -> Result<BTreeSet<[u8; 32]>, StoreError> {
        let chain = self.chain()?;
        let ways = self.ways_on(&chain, &successors(&self.revisions), self.head);
        let signers = ways.into_iter().filter_map(|way| chain.approver(way));
        Ok(signers.map(|(key, _)| key).collect())
    }

    /// The version of the list which the next change of `own`, this device, has to follow. That is the own head,
    /// unless this device stands before several ways on and one of them is a change of its own. A second
    /// one beside that would only be one more way, and the device could never go on.
    pub(crate) fn own_tip(&self, own: &[u8; 32]) -> Result<RevisionId, StoreError> {
        let (chain, successors) = (self.chain()?, successors(&self.revisions));
        let is_own =
            |change: &RevisionId| chain.approver(*change).is_some_and(|(by, _)| by == *own);
        let mut tip = self.head;
        loop {
            let ways = self.ways_on(&chain, &successors, tip);
            let mut ours = ways.into_iter().filter(is_own);
            let (Some(next), None) = (ours.next(), ours.next()) else {
                return Ok(tip);
            };
            tip = advance(&chain, &self.revisions, next, &self.revoked);
        }
    }

    /// The members of the followed list which can still be removed: those whom no removal in force has put out.
    /// Also one which has only left, since what its key had signed before that can still count.
    #[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
    pub(crate) fn removable_members(&self) -> Result<BTreeSet<[u8; 32]>, StoreError> {
        let mut revoked = self.revoked.clone();
        revoked.left.clear();
        Ok(self.chain()?.trusted_members(self.head, &revoked))
    }

    /// The versions of the list from which `own`, this device, could take `target` out, the best one first. That
    /// is [`Self::own_tip`]. But others can have changed the list after the last own change, and those who are
    /// members only there count for nothing at the head: a new key of the target's owner could take out the
    /// target there, or this device, and nobody could remove the target any more. So the earlier own changes
    /// follow, and at last the head. Not every version between them: the new key would be a member there.
    ///
    /// For a target which is out here already there is only the first one. Otherwise a removal which another
    /// member has made there as well would be made a second time beside it, and the group would split.
    #[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
    pub(crate) fn places_to_remove(
        &self,
        own: &[u8; 32],
        target: &[u8; 32],
    ) -> Result<Vec<RevisionId>, StoreError> {
        let tip = self.own_tip(own)?;
        if !self.removable_members()?.contains(target) {
            return Ok(vec![tip]);
        }
        let chain = self.chain()?;
        let is_own = |change| chain.approver(change).is_some_and(|(by, _)| by == *own);
        let has_both = |at: &RevisionId| {
            let members = chain.revision(*at).map_or(&[][..], |body| &body.members);
            let has = |key: &[u8; 32]| members.iter().any(|member| member.key == *key);
            has(own) && has(target)
        };
        let later = chain.lineage(tip).take_while(|at| *at != self.head);
        let later = later.filter(|at| *at == tip || is_own(*at));
        Ok(later.chain([self.head]).filter(has_both).collect())
    }

    /// Whoever is out here, but still a member of this earlier version of the list. Of the latest own version
    /// nobody is named: another member can have taken them out in a version which is as good.
    #[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
    pub(crate) fn taken_out_since(
        &self,
        at: RevisionId,
        own: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>, StoreError> {
        if at == self.own_tip(own)? {
            return Ok(vec![]);
        }
        let chain = self.chain()?;
        let trusted = chain.trusted_members(at, &self.revoked);
        let members = chain.revision(at).map_or(&[][..], |body| &body.members);
        let out = members.iter().map(|member| member.key);
        Ok(out.filter(|key| !trusted.contains(key)).collect())
    }

    /// The members which have signed something after the followed list: the other ways on, and what the own
    /// change builds on.
    #[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
    pub(crate) fn signers_after_head(
        &self,
        own: &[u8; 32],
    ) -> Result<BTreeSet<[u8; 32]>, StoreError> {
        let mut signers = self.undecided_by()?;
        let (chain, tip) = (self.chain()?, self.own_tip(own)?);
        let changes = chain.lineage(tip).take_while(|at| *at != self.head);
        signers.extend(
            changes
                .filter_map(|at| chain.approver(at))
                .map(|(by, _)| by),
        );
        signers.remove(own);
        Ok(signers)
    }

    /// What another device at this head needs to apply the removals from other branches which are in
    /// force here: them and the revisions which lead to them. If this device stands where the history
    /// splits, also everything which follows there, so that both judge the same ways on: one of them can turn
    /// out to be none, and then the next split decides how far they go. These are at most
    /// [`MAX_BRANCH_REVISIONS`]. Not what a device has signed which is out here, nor what follows that: it is no
    /// way on for anybody who knows it.
    pub fn beside(&self) -> Result<Vec<&Revision>, StoreError> {
        let chain = self.chain()?;
        let history: BTreeSet<RevisionId> = chain.lineage(self.head).collect();
        let successors = successors(&self.revisions);
        let ways_on = |from| self.ways_on(&chain, &successors, from);
        let mut follows = ways_on(self.head);
        let mut at = 0;
        while let Some(from) = follows.get(at) {
            follows.extend(ways_on(*from));
            at += 1;
        }
        let removals = self.revoked.removals.iter().copied();
        let wanted: BTreeSet<RevisionId> = removals
            .filter(|id| chain.ends_at(self.head, *id))
            .flat_map(|id| chain.lineage(id).take_while(|id| !history.contains(id)))
            .chain(follows)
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
