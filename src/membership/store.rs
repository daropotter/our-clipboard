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
//! **There is always room for the next removal of a listed device**, since each member can use up only its own: see
//! [`super::room`].
//! What exceeds that is dropped, also when it was kept before.
//!
//! **What a peer tells counts here in the order in which it counts there**: see [`settle`]. So no member can bring
//! something to the others which it has ruled out for itself.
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
        Chain, ChainError, ChainPolicy, JoinGrants, MAX_CHAIN_BYTES, MAX_CHAIN_REVISIONS,
        Rejection, Revoked, Status,
    },
    room::{self, Keeps, MAX_STORED_HISTORIES},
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
/// How many removed devices are still told that they are.
const MAX_DISMISSED: usize = 8;
/// Most histories which are taken as what stands beside that of a peer.
pub(super) const MAX_BESIDE_HISTORIES: usize = 2;
/// Most removals of which a peer says that they are in force there. All in a message can be one.
pub(super) const MAX_TOLD_REMOVALS: usize = MAX_BESIDE_HISTORIES * MAX_CHAIN_REVISIONS;
/// Above what [`MAX_STORED_HISTORIES`] need; a larger file is not read. This assumes that a change needs one page of 4 KiB:
/// the largest has less than 4,000 bytes. So 176 MiB of changes make a file of about 182 MiB. Larger changes could need more
/// than this, and the next start would refuse what was written.
const MAX_DATABASE_BYTES: u64 = 256 * 1024 * 1024;
/// Version 3 was never in use.
const SCHEMA_VERSION: i64 = 5;
/// Without the applied removals and the notices of devices which have left. Such a store is brought to the present
/// version when it is opened, like the next two.
const FIRST_SCHEMA_VERSION: i64 = 1;
/// It could hold removals which are in force but not among the revisions: see [`StoreError::RemovalNotKept`].
const SECOND_SCHEMA_VERSION: i64 = 2;
/// Without the notices only.
const FOURTH_SCHEMA_VERSION: i64 = 4;
const REMOVALS_TABLE: &str = "CREATE TABLE removals (id BLOB PRIMARY KEY NOT NULL);";
/// A notice is stored by the admission which it ends.
const NOTICES_TABLE: &str =
    "CREATE TABLE notices (admission BLOB PRIMARY KEY NOT NULL, wire BLOB NOT NULL);";
pub(crate) const DIRECTORY: &str = "membership";
const DATABASE: &str = "membership.sqlite3";
const LOCK: &str = "membership.lock";
const RECORD: &str = "membership.state";
const RECORD_MAGIC: &[u8; 4] = b"OCMS";
const RECORD_VERSION: u8 = 1;
const RECORD_BYTES: usize = 4 + 1 + 32 + 32;
const FIRST_DIGEST_DOMAIN: &[u8] = b"our-clipboard/membership-store/v1\0";
const SECOND_DIGEST_DOMAIN: &[u8] = b"our-clipboard/membership-store/v2\0";
const FOURTH_DIGEST_DOMAIN: &[u8] = b"our-clipboard/membership-store/v4\0";
const DIGEST_DOMAIN: &[u8] = b"our-clipboard/membership-store/v5\0";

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
    /// There is not enough room to store these changes without losing the effect of an earlier removal. Nothing was stored.
    LetsBackIn,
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
            Self::LetsBackIn => {
                "There is no room for these changes of the group without trusting a removed device again. Nothing was changed."
            }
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
    owner: [u8; 32],
    group: GroupId,
    revisions: Vec<Revision>,
    ids: BTreeSet<RevisionId>,
    head: RevisionId,
    revoked: Revoked,
    notices: Notices,
    /// Counts all which was ever stored, also what was dropped since this store was opened.
    entries: usize,
    removal_generation: u64,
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
/// The same for a store of the second version without removals which it has not kept.
fn second_digest_of(head: RevisionId, ids: &BTreeSet<RevisionId>, revoked: &Revoked) -> [u8; 32] {
    let mut content = digest_content(head, &[ids, &revoked.removals]);
    content.extend(0u64.to_be_bytes());
    hash(SECOND_DIGEST_DOMAIN, &content)
}
fn fourth_digest_of(head: RevisionId, ids: &BTreeSet<RevisionId>, revoked: &Revoked) -> [u8; 32] {
    let content = digest_content(head, &[ids, &revoked.removals]);
    hash(FOURTH_DIGEST_DOMAIN, &content)
}
/// What a store has to hold together, so that nothing of it can get lost unnoticed. The notices themselves
/// are signed.
fn digest_of(head: RevisionId, ids: &BTreeSet<RevisionId>, revoked: &Revoked) -> [u8; 32] {
    let left: BTreeSet<RevisionId> = revoked.left.keys().copied().collect();
    let content = digest_content(head, &[ids, &revoked.removals, &left]);
    hash(DIGEST_DOMAIN, &content)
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

/// The revisions which follow each revision directly.
type Successors = BTreeMap<RevisionId, Vec<RevisionId>>;
/// Those among `ids`.
fn successors(chain: &Chain<'_>, ids: impl Iterator<Item = RevisionId>) -> Successors {
    let mut successors = Successors::new();
    for id in ids {
        for parent in chain.parents(id) {
            successors.entry(*parent).or_default().push(id);
        }
    }
    successors
}

/// The revisions which follow this one directly. Not what a device has signed which is out here: that is no
/// way on for anybody who knows it.
fn ways_on(
    chain: &Chain<'_>,
    successors: &Successors,
    from: RevisionId,
    revoked: &Revoked,
) -> Vec<RevisionId> {
    let next = successors.get(&from).into_iter().flatten().copied();
    next.filter(|next| !chain.is_by_revoked(*next, revoked))
        .collect()
}
/// Everything which follows this one on such ways, the nearest first.
fn following(
    chain: &Chain<'_>,
    successors: &Successors,
    from: RevisionId,
    revoked: &Revoked,
) -> Vec<RevisionId> {
    let mut follows = ways_on(chain, successors, from, revoked);
    // A change can follow several others.
    let mut seen: BTreeSet<RevisionId> = follows.iter().copied().collect();
    let mut at = 0;
    while let Some(from) = follows.get(at) {
        let next = ways_on(chain, successors, *from, revoked).into_iter();
        follows.extend(next.filter(|next| seen.insert(*next)));
        at += 1;
    }
    follows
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

/// The part of what a peer has shown which counts first: see [`settle`].
struct Order<'a> {
    /// The history of its head, and the removals from other branches which are in force there.
    in_force: BTreeSet<RevisionId>,
    /// The notices which this device had before.
    known: &'a Notices,
}

/// Where a device at `head` stands once it knows all of `chain`, and what is revoked then.
///
/// It first follows what those could sign whom it has trusted until now, and then applies the removals. So a
/// change which arrives together with the removal of its signer still counts, like one which came
/// just before. If somebody is out after that, only one of two ways may be left, so it looks again.
///
/// For a device which has left by itself this does not hold, since its notice, one of `notices`, says up to
/// where it knew the history. What it has signed later does not count, unless this device had applied or
/// followed that before it heard of the notice: neither is ever taken back.
///
/// `history` is what it follows before the removals and all others are looked at. What a peer says beside its
/// history must not look like a second way on, nor like the only one if a removal which comes with it
/// says that it is none.
///
/// **What a peer has shown counts in the order in which it counts for the peer**, if that is `told`: first its
/// history and the removals which are in force there, and then the rest, as if that came in a second message. A
/// removal which has no effect there can be in the message only because others build on it. If all counted at
/// once, a member could bring its own removal to the others, which it has ruled out long ago by
/// removing its signer.
fn settle(
    chain: &Chain<'_>,
    history: &BTreeSet<RevisionId>,
    head: RevisionId,
    before: &BTreeSet<RevisionId>,
    notices: &Notices,
    told: Option<&Order<'_>>,
) -> (RevisionId, Revoked) {
    let is_known = |id: &RevisionId| chain.revision(*id).is_some();
    let earlier = |notices| Revoked {
        removals: before.iter().copied().filter(is_known).collect(),
        left: ends_of(notices, chain),
    };
    let first = &earlier(told.map_or(notices, |told| told.known));
    let known = history.iter().copied().filter(is_known);
    let mut at = advance(chain, &successors(chain, known), head, first);
    let first_stop = at;
    let judge = |to| match told {
        None => chain.revoke(head, to, first),
        Some(told) => {
            let mut revoked = chain.revoke_of(head, to, first, |id| told.in_force.contains(id));
            revoked.left = ends_of(notices, chain);
            // As far as this device follows the history of the peer, that comes first as well. What does not follow its
            // own head is not on its way.
            let mut way = chain.ancestors(to, |id| !chain.is_ancestor(head, *id));
            let start = way.find(|id| *id == first_stop || told.in_force.contains(id));
            chain.revoke(start.unwrap_or(first_stop), to, &revoked)
        }
    };
    let mut revoked = judge(at);
    let all = successors(chain, chain.ids());
    loop {
        let next = advance(chain, &all, at, &revoked);
        let now = judge(next);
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
/// How often one message can make a device judge it again. The members of an ordinary group never cause that.
const MAX_ROUNDS: usize = 3;
/// [`settle`] for a device which keeps only that for which there is [`room`]. A removal for which there is none is
/// not accepted, as if it had never arrived: all is judged once more without it.
///
/// That happens at most `rounds` times. Several members which have said too much, or one with several keys, could
/// otherwise have one removal refused at each place on the way. After that a removal without room is only not kept.
/// This device still follows the history, and nothing else is lost by that.
fn settle_down(
    mut chain: Chain<'_>,
    history: &BTreeSet<RevisionId>,
    from: RevisionId,
    before: &BTreeSet<RevisionId>,
    notices: &Notices,
    told: Option<&Order<'_>>,
    mut rounds: usize,
) -> Place {
    let mut place = loop {
        let (head, revoked) = settle(&chain, history, from, before, notices, told);
        let Keeps { mut kept, refused } = room::keep(&chain, head, &revoked, before);
        if !refused.is_empty() {
            let without: BTreeSet<RevisionId> = (chain.ids())
                .filter(|id| chain.lineage(*id).all(|id| !refused.contains(&id)))
                .collect();
            if rounds > 0 {
                rounds -= 1;
                chain = chain.only(|id| without.contains(&id));
                continue;
            }
            // It can be near enough to be kept as one of the other changes, and would be in force then.
            kept.retain(|id| without.contains(id));
        }
        break Place {
            head,
            revoked,
            kept,
        };
    };
    // The next start has nothing to judge by but what is kept. Little of what is dropped can matter for that, but if
    // it does, this device has to go on from there at once.
    loop {
        chain = chain.only(|id| place.kept.contains(&id));
        let in_force = &place.revoked.removals;
        let (head, revoked) = settle(&chain, &place.kept, place.head, in_force, notices, None);
        // All of them are accepted already, so none is refused.
        let Keeps { kept, .. } = room::keep(&chain, head, &revoked, &revoked.removals);
        let next = Place {
            head,
            kept,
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

/// Whether somebody who was out for a device at `from`, with `before` in force, is not out any more at `place`, only
/// because a removal was dropped for lack of [`room`]. `chain` is everything which was judged.
///
/// Those which are still in force say the same as before. So this compares only what the lost ones say with
/// what is said now: who is out in the followed list, and which changes are without effect that were followed now or could
/// be next. A later pairing which counts is one for both, and a removal in force has its effect whoever has signed it.
///
/// If all that is new `is_own`, only whom this device would trust at once counts. What it could follow next must not keep it from
/// removing a hostile member, or whoever has shown such a change could prevent that. The user can remove that one next.
///
/// The rules of [`room::keep`] prevent most of this, and here the rest is refused. **One case is left:** a removal
/// which ends only a later membership of a listed device, one which the followed list has not reached. The device is out
/// here for another reason, so nothing is noticed when that removal is dropped, and it can be trusted when this one goes
/// on to that membership. See `docs/PAIRING.md`.
fn lets_back_in(
    chain: &Chain<'_>,
    from: RevisionId,
    before: &Revoked,
    place: &Place,
    is_own: bool,
) -> bool {
    let (head, now) = (place.head, &place.revoked);
    let Revoked { removals, left } = before;
    let before = removals;
    let lost = &Revoked {
        removals: before.difference(&now.removals).copied().collect(),
        // The last head which a device has named says which of its changes are later. It can be dropped as well.
        left: (left
            .iter()
            .filter(|(admission, last)| now.left.get(admission) != Some(last)))
        .map(|(admission, last)| (*admission, *last))
        .collect(),
    };
    if lost.is_empty() {
        return false;
    }
    let trusted = |revoked| chain.trusted_members(head, revoked);
    if !trusted(now).is_subset(&trusted(lost)) {
        return true;
    }
    if is_own {
        return false;
    }
    let successors = successors(chain, place.kept.iter().copied());
    let mut ways = following(chain, &successors, head, now);
    ways.extend(chain.ancestors(head, |id| chain.is_ancestor(*id, from)));
    (ways.iter()).any(|id| !before.contains(id) && chain.is_by_revoked(*id, lost))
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

/// Judges an unsigned change as the store will judge it once it is signed.
pub(super) fn check_change(body: &RevisionBody, parent: &RevisionBody) -> Result<(), Rejection> {
    super::chain::judge(body, parent, POLICY).map(|_| ())
}

/// The verified notices, by the admission which each of them ends.
type Notices = BTreeMap<RevisionId, LeaveNotice>;

/// In the form for [`Revoked::left`], for a device which knows `chain`.
fn ends_of(notices: &Notices, chain: &Chain<'_>) -> BTreeMap<RevisionId, Option<RevisionId>> {
    let is_known = |id: &RevisionId| chain.revision(*id).is_some();
    let last = |notice: &LeaveNotice| Some(notice.last_head).filter(is_known);
    (notices.iter())
        .filter(|(admission, _)| is_known(admission))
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
    let known_versions = [
        FIRST_SCHEMA_VERSION,
        SECOND_SCHEMA_VERSION,
        FOURTH_SCHEMA_VERSION,
        SCHEMA_VERSION,
    ];
    if !known_versions.contains(&version) {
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
    let removals = match version {
        FIRST_SCHEMA_VERSION => BTreeSet::new(),
        _ => read_ids(connection, "SELECT id FROM removals")?,
    };
    if version == SECOND_SCHEMA_VERSION && number(connection, "SELECT count(*) FROM unkept")? > 0 {
        return Err(StoreError::RemovalNotKept);
    }
    let notices = match version {
        SCHEMA_VERSION => read_notices(connection, &chain, group)?,
        _ => Notices::new(),
    };
    let known = Revoked {
        removals,
        left: ends_of(&notices, &chain),
    };
    let expected = match version {
        FIRST_SCHEMA_VERSION => first_digest_of(head, &ids),
        SECOND_SCHEMA_VERSION => second_digest_of(head, &ids, &known),
        FOURTH_SCHEMA_VERSION => fourth_digest_of(head, &ids, &known),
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
    // An earlier version can have judged a removal differently which builds on another one in force. That is settled
    // below.
    let is_sound = match version {
        SCHEMA_VERSION => is_consistent(&chain, head, &known),
        _ => (known.removals.iter()).all(|id| chain.removed(*id).is_some()),
    };
    if !is_sound || advance(&chain, &all, head, &known) != head {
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
            notices,
            version,
        });
    }
    // No earlier version has looked at the notices inside of the revisions. The first one has written down no
    // removals either. It applied them, except that a removal means only the memberships of its device and of its
    // signer which it knew. The second one has kept less than there is room for.
    let embedded = chain.embedded_notices(group, ids.iter().copied());
    let mut notices = first_notices(embedded.into_iter(), &notices);
    let place = settle_down(
        chain,
        &ids,
        head,
        &known.removals,
        &notices,
        None,
        usize::MAX,
    );
    revisions.retain(|revision| place.kept.contains(&id_of(revision)));
    notices.retain(|admission, _| place.kept.contains(admission));
    let (ids, head, revoked) = (place.kept, place.head, place.revoked);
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
    place: Place,
    /// Those whose admissions are kept, the stored ones included.
    notices: Notices,
    trusted: BTreeSet<[u8; 32]>,
    /// The height of the head which a peer claims, if all this justifies it.
    claimed: Option<u64>,
}

/// The first copy with valid signatures of every revision not already in `known`.
fn unknown<'a>(
    offered: &'a [Revision],
    known: &BTreeSet<RevisionId>,
    histories: usize,
) -> Result<BTreeMap<RevisionId, &'a Revision>, StoreError> {
    if offered.len() > histories * MAX_CHAIN_REVISIONS {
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
    (revoked, notices): (&Revoked, &Notices),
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
    connection.execute("DELETE FROM notices", [])?;
    for (admission, notice) in notices {
        connection.execute(
            "INSERT INTO notices VALUES (?1,?2)",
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
    let stored = read_ids(connection, "SELECT id FROM revisions");
    let stored = stored.map_err(|_| rusqlite::Error::InvalidQuery)?;
    let dropped: Vec<RevisionId> = stored.difference(&saved.ids).copied().collect();
    let transaction = connection.transaction()?;
    match saved.version {
        FIRST_SCHEMA_VERSION => transaction.execute_batch(REMOVALS_TABLE)?,
        // Nothing is in it: see `load`.
        SECOND_SCHEMA_VERSION => transaction.execute_batch("DROP TABLE unkept;")?,
        _ => {}
    }
    transaction.execute_batch(NOTICES_TABLE)?;
    transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    let ended = (&saved.revoked, &saved.notices);
    write(&transaction, (&[], &dropped), saved.head, &saved.ids, ended)?;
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
        let new = unknown(history, &BTreeSet::new(), 1)?;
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
            left: ends_of(&notices, &chain),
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
            transaction.execute_batch(REMOVALS_TABLE)?;
            transaction.execute_batch(NOTICES_TABLE)?;
            transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            transaction.execute(
                "INSERT INTO local VALUES (1,?1,?2,?3,?3)",
                params![owner, group.0, head.0],
            )?;
            let added: Vec<&Revision> = revisions.iter().collect();
            write(
                &transaction,
                (&added, &[]),
                head,
                &ids,
                (&revoked, &notices),
            )?;
            transaction.commit()
        })();
        created.map_err(|_| StoreError::Storage)?;
        // Persist the new directory entry before the record can name it.
        freshness::sync(&paths.directory)?;
        write_record(&paths, &owner, group)?;
        Ok(Self {
            connection,
            _lock: lock,
            owner,
            group,
            entries: revisions.len() + revoked.len(),
            revisions,
            ids,
            head,
            revoked,
            removal_generation: 0,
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
            owner,
            group: saved.group,
            entries: saved.revisions.len() + saved.revoked.len(),
            revisions: saved.revisions,
            ids: saved.ids,
            head: saved.head,
            revoked: saved.revoked,
            removal_generation: 0,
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
    /// stored; otherwise nothing changes. Revisions already stored are ignored, and those for which there is no
    /// [`room`] are not kept. The head moves as far as the history allows without choosing between
    /// branches.
    pub fn append(&mut self, offered: &[Revision]) -> Result<(), StoreError> {
        self.append_with(offered, &[], &[])
    }

    /// Stores the history which a peer stands at, and in the same transaction revisions from beside it,
    /// on which its removals from other branches rest. What the removals do is judged along the whole way
    /// of the head: see [`settle`].
    ///
    /// All of them are judged together, and only then something may be dropped.
    pub fn append_with(
        &mut self,
        history: &[Revision],
        beside: &[Revision],
        notices: &[LeaveNotice],
    ) -> Result<(), StoreError> {
        self.append_if((history, beside, notices), |_| true)
            .map(|_| ())
    }
    /// The same for a peer which claims to stand at `claimed`, with these removals in force. They say only
    /// in which order all this counts here: see [`settle`]. Returns the height of that revision if it is
    /// accepted together with all these, also if it is not kept.
    pub(super) fn append_claimed(
        &mut self,
        offered: (&[Revision], &[Revision], &[LeaveNotice]),
        claimed: (RevisionId, &[RevisionId]),
    ) -> Result<Option<u64>, StoreError> {
        let outcome = self.outcome(offered, Some(claimed))?;
        let height = outcome.claimed;
        self.commit(outcome)?;
        Ok(height)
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
        self.append_claimed_if(offered, None, accept)
    }
    /// The same with what a peer claims: see [`Self::append_claimed`].
    pub(super) fn append_claimed_if(
        &mut self,
        offered: (&[Revision], &[Revision], &[LeaveNotice]),
        claimed: Option<(RevisionId, &[RevisionId])>,
        accept: impl FnOnce(&BTreeSet<[u8; 32]>) -> bool,
    ) -> Result<bool, StoreError> {
        let outcome = self.outcome(offered, claimed)?;
        if !accept(&outcome.trusted) {
            return Ok(false);
        }
        self.commit(outcome)?;
        Ok(true)
    }

    /// What [`Self::append_with`] does with these. Changes nothing.
    fn outcome(
        &self,
        (history, beside, notices): (&[Revision], &[Revision], &[LeaveNotice]),
        claimed: Option<(RevisionId, &[RevisionId])>,
    ) -> Result<Outcome, StoreError> {
        self.healthy()?;
        if (notices.iter()).any(|notice| notice.verify(self.group).is_err()) {
            return Err(StoreError::Rejected(Rejection::InvalidSignature));
        }
        let new = unknown(history, &self.ids, 1)?;
        let in_history: BTreeSet<RevisionId> = self.ids.iter().chain(new.keys()).copied().collect();
        let others = unknown(beside, &in_history, MAX_BESIDE_HISTORIES)?;
        let mut all = self.revisions.clone();
        all.extend(new.values().map(|revision| (*revision).clone()));
        all.extend(others.values().map(|revision| (*revision).clone()));
        let histories = MAX_STORED_HISTORIES + 1 + MAX_BESIDE_HISTORIES;
        let chain = judge_histories(histories, self.group, &all)?;
        require_accepted(&chain, new.keys().chain(others.keys()))?;
        // It is followed before all others, so nothing in it may follow only what is beside it.
        let mut parents = new.values().flat_map(|revision| &revision.body().parents);
        if parents.any(|parent| others.contains_key(parent)) {
            return Err(StoreError::MissingParents);
        }
        let told = claimed.map(|(head, removals)| Order {
            in_force: chain
                .lineage(head)
                .chain(removals.iter().copied())
                .collect(),
            known: &self.notices,
        });
        let claimed = claimed.and_then(|(id, _)| Some(chain.revision(id)?.height));
        let mut known = self.notices.clone();
        let place = if new.is_empty() && others.is_empty() && notices.is_empty() {
            Place {
                head: self.head,
                revoked: self.revoked.clone(),
                kept: self.ids.clone(),
            }
        } else {
            // The admission which a notice ends has to be known.
            let added = new.keys().chain(others.keys()).copied();
            let embedded = chain.embedded_notices(self.group, added);
            let good = notices.iter();
            let good = good.filter(|notice| chain.admits(notice.admitted_at, &notice.device));
            // Whoever repeats an old one changes nothing, not even what is stored.
            let good = good.filter(|notice| chain.is_about_the_last(self.head, notice));
            known.extend(first_notices(good.chain(embedded), &self.notices));
            let before = &self.revoked.removals;
            let from = self.head;
            let place = settle_down(
                chain.clone(),
                &in_history,
                from,
                before,
                &known,
                told.as_ref(),
                MAX_ROUNDS,
            );
            let is_by_owner = |id| chain.approver(id).is_some_and(|(by, _)| by == self.owner);
            let is_own = others.is_empty() && notices.is_empty();
            let is_own = is_own && new.keys().copied().all(is_by_owner);
            if lets_back_in(&chain, from, &self.revoked, &place, is_own) {
                return Err(StoreError::LetsBackIn);
            }
            known.retain(|admission, _| place.kept.contains(admission));
            place
        };
        let trusted = chain.trusted_members(place.head, &place.revoked);
        drop(chain);
        Ok(Outcome {
            all,
            place,
            notices: known,
            trusted,
            claimed,
        })
    }

    /// Whom this device will trust after it has stored this removal: at once, and when it follows the removal
    /// itself. The second one can take longer, if other ways on are known, and then the changes on which the
    /// removal builds have their effect here as well. None if there is no [`room`] for it. Changes nothing.
    #[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
    pub(crate) fn trusted_after(
        &self,
        removal: &[Revision],
    ) -> Result<Option<[BTreeSet<[u8; 32]>; 2]>, StoreError> {
        let outcome = self.outcome((removal, &[], &[]), None)?;
        let Outcome {
            all,
            trusted,
            place,
            ..
        } = outcome;
        let last = removal.last().map(id_of).ok_or(StoreError::InvalidState)?;
        if !place.kept.contains(&last) {
            return Ok(None);
        }
        let chain = judge_histories(MAX_STORED_HISTORIES + 1, self.group, &all)?;
        let revoked = chain.revoke(self.head, last, &self.revoked);
        let there = chain.trusted_members(last, &revoked);
        drop(chain);
        Ok(Some([trusted, there]))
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

    /// Stores what was judged, if it changes anything.
    fn commit(&mut self, outcome: Outcome) -> Result<(), StoreError> {
        let Outcome {
            all,
            place,
            notices,
            ..
        } = outcome;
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
        let newly = |now: usize, known: usize| now.saturating_sub(known);
        let applied = revoked.removals.difference(&self.revoked.removals).count()
            + (revoked.left.keys())
                .filter(|admission| !self.revoked.left.contains_key(admission))
                .count();
        let entries = newly(kept.len() + dropped.len(), self.ids.len()) + applied;
        let committed = (|| {
            let transaction = self.connection.transaction()?;
            let ended = (&revoked, &notices);
            write(&transaction, (&added, &dropped), head, &kept, ended)?;
            crash_point();
            transaction.commit()
        })();
        crash_point();
        committed.map_err(|_: rusqlite::Error| {
            self.poisoned = true;
            StoreError::Storage
        })?;
        self.revisions = all;
        (self.revisions).retain(|revision| kept.contains(&id_of(revision)));
        self.ids = kept;
        self.head = head;
        if self.revoked != revoked {
            self.removal_generation += 1;
        }
        self.revoked = revoked;
        self.notices = notices;
        self.entries += entries;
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

    /// Grows with everything that is stored, so it tells whether there is something new since this store was
    /// opened.
    pub fn entries(&self) -> Result<usize, StoreError> {
        self.healthy()?;
        Ok(self.entries)
    }

    /// Changes whenever the applied removals of this open store change, or the notices of those who have left, even
    /// if their count stays the same. Connections using the store cannot outlive this handle.
    pub(crate) fn removal_generation(&self) -> Result<u64, StoreError> {
        self.healthy()?;
        Ok(self.removal_generation)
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

    /// Whoever has signed the changes among which this device does not choose, so that it stays before them.
    #[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
    pub(crate) fn undecided_by(&self) -> Result<BTreeSet<[u8; 32]>, StoreError> {
        let chain = self.chain()?;
        let ways = ways_on(
            &chain,
            &successors(&chain, chain.ids()),
            self.head,
            &self.revoked,
        );
        let signers = ways.into_iter().filter_map(|way| chain.approver(way));
        Ok(signers.map(|(key, _)| key).collect())
    }

    /// The version of the list which the next change of `own`, this device, has to follow. That is the own head,
    /// unless this device stands before several ways on and one of them is a change of its own. A second
    /// one beside that would only be one more way, and the device could never go on.
    pub(crate) fn own_tip(&self, own: &[u8; 32]) -> Result<RevisionId, StoreError> {
        let chain = self.chain()?;
        let successors = successors(&chain, chain.ids());
        let is_own =
            |change: &RevisionId| chain.approver(*change).is_some_and(|(by, _)| by == *own);
        let mut tip = self.head;
        loop {
            let ways = ways_on(&chain, &successors, tip, &self.revoked);
            let mut ours = ways.into_iter().filter(is_own);
            let (Some(next), None) = (ours.next(), ours.next()) else {
                return Ok(tip);
            };
            tip = advance(&chain, &successors, next, &self.revoked);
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

    /// The versions of the list from which `own`, this device, could take `target` out, the latest first: those to
    /// which the own changes lead, the own changes, and at last the head. After one of them others can have changed
    /// the list, and those who are members only there count for nothing at the head: a new key of the
    /// target's owner could take out the target there, or this device, or anybody else. So an earlier version
    /// can be the better one. The head always is good enough: see [`super::change::removal`].
    ///
    /// For a target which is out here already there is only [`Self::own_tip`]. Otherwise a removal which another
    /// member has made there as well would be made a second time beside it, and the group would split.
    #[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
    pub(crate) fn places_to_remove(
        &self,
        own: &[u8; 32],
        target: &[u8; 32],
    ) -> Result<Vec<RevisionId>, StoreError> {
        if !self.removable_members()?.contains(target) {
            return Ok(vec![self.own_tip(own)?]);
        }
        let chain = self.chain()?;
        let successors = successors(&chain, chain.ids());
        let height = |at: RevisionId| chain.revision(at).map(|body| body.height);
        let has_both = |at: &RevisionId| {
            let members = chain.revision(*at).map_or(&[][..], |body| &body.members);
            let has = |key: &[u8; 32]| members.iter().any(|member| member.key == *key);
            has(own) && has(target)
        };
        let mut places: Vec<RevisionId> = following(&chain, &successors, self.head, &self.revoked)
            .into_iter()
            .filter(|change| chain.approver(*change).is_some_and(|(by, _)| by == *own))
            .flat_map(|change| [advance(&chain, &successors, change, &self.revoked), change])
            .chain([self.head])
            .filter(has_both)
            .collect();
        places.sort_by_key(|at| (std::cmp::Reverse(height(*at)), *at));
        places.dedup();
        Ok(places)
    }

    /// Whom `own`, this device, has removed, but who is still a member of this version of the list. Nobody whom
    /// only others have removed: that would be an own removal then, and count for those who do not trust that
    /// member any more.
    #[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
    pub(crate) fn taken_out_elsewhere(
        &self,
        at: RevisionId,
        own: &[u8; 32],
    ) -> Result<BTreeSet<[u8; 32]>, StoreError> {
        let chain = self.chain()?;
        let removals = self.revoked.removals.iter().copied();
        Ok(removals
            .filter(|removal| chain.approver(*removal).is_some_and(|(by, _)| by == *own))
            .filter(|removal| chain.ends_at(at, *removal))
            .filter_map(|removal| chain.removed(removal))
            .collect())
    }

    /// The member of the followed list which has let `key` in, directly or through others, in the version of the list
    /// at `at`. None if it was in the followed list before, or is in neither.
    #[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
    pub(crate) fn let_in_by(
        &self,
        mut at: RevisionId,
        key: &[u8; 32],
    ) -> Result<Option<[u8; 32]>, StoreError> {
        let chain = self.chain()?;
        let mut key = *key;
        let mut by = None;
        while let Some(admission) = chain.admission(at, &key)
            && !chain.is_ancestor(admission, self.head)
            && let Some(approver) = chain.approver(admission)
        {
            (key, at) = approver;
            by = Some(key);
        }
        Ok(by)
    }

    /// Whether `by` has let `key` in, directly or through others, on the way from the followed list to `at`. Unlike in
    /// [`Self::let_in_by`], `by` can be a device which the followed list does not have.
    #[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
    pub(crate) fn has_let_in(
        &self,
        by: &[u8; 32],
        mut at: RevisionId,
        key: &[u8; 32],
    ) -> Result<bool, StoreError> {
        let chain = self.chain()?;
        let mut key = *key;
        while let Some(admission) = chain.admission(at, &key)
            && !chain.is_ancestor(admission, self.head)
            && let Some(approver) = chain.approver(admission)
        {
            (key, at) = approver;
            if key == *by {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// What another device at this head needs to apply the removals from other branches which are in
    /// force here: them and the revisions which lead to them. If this device stands where the history
    /// splits, also everything which follows there, so that both judge the same ways on: one of them can turn
    /// out to be none, and then the next split decides how far they go. Not what a device has signed which is
    /// out here, nor what follows that: it is no way on for anybody who knows it.
    ///
    /// If that is more than fits into a message, which takes several members that have filled their [`room`], the own
    /// removals come first, and then the nearest ones.
    pub fn beside(&self) -> Result<Vec<&Revision>, StoreError> {
        let chain = self.chain()?;
        let known: BTreeMap<RevisionId, &Revision> =
            (self.revisions.iter().map(|known| (id_of(known), known))).collect();
        let (shown, _) = self.told(&chain, MAX_TOLD_REMOVALS);
        Ok(shown.iter().map(|id| known[id]).collect())
    }

    /// The removals from other branches which are in force here for this list, to be told with [`Self::beside`].
    pub(super) fn in_force(&self) -> Result<Vec<RevisionId>, StoreError> {
        Ok(self.told(&self.chain()?, MAX_TOLD_REMOVALS).1)
    }

    /// What is told with at most `most` changes, and at most so many removals which are in force. If there are more, all
    /// those which are shown are named. The other device would count one which is not named after those which are, and
    /// one of these can be the removal of its signer.
    fn told(&self, chain: &Chain<'_>, most: usize) -> (BTreeSet<RevisionId>, Vec<RevisionId>) {
        let history: BTreeSet<RevisionId> = chain.lineage(self.head).collect();
        let sizes: BTreeMap<RevisionId, usize> = (self.revisions.iter())
            .map(|known| (id_of(known), known.to_wire().len()))
            .collect();
        let to = |id| chain.ancestors(id, |id| history.contains(id));
        let removals = self.revoked.removals.iter().copied();
        let is_own = |id| chain.approver(id).is_some_and(|(by, _)| by == self.owner);
        let mut removals: Vec<(bool, usize, RevisionId)> = removals
            .filter(|id| chain.ends_at(self.head, *id))
            .map(|id| (!is_own(id), to(id).count(), id))
            .collect();
        removals.sort();
        let mut in_force: Vec<RevisionId> = removals.into_iter().map(|(_, _, id)| id).collect();
        let all = successors(chain, chain.ids());
        let follows = following(chain, &all, self.head, &self.revoked);
        let mut shown: BTreeSet<RevisionId> = BTreeSet::new();
        let mut size = 0;
        for change in in_force.iter().copied().chain(follows) {
            let new = chain.ancestors(change, |id| history.contains(id) || shown.contains(id));
            let new: Vec<RevisionId> = new.collect();
            let needed: usize = new.iter().map(|id| sizes[id]).sum();
            if shown.len() + new.len() <= most
                && size + needed <= MAX_BESIDE_HISTORIES * MAX_CHAIN_BYTES
            {
                size += needed;
                shown.extend(new);
            }
        }
        // This keeps the order otherwise.
        in_force.sort_by_key(|id| !shown.contains(id));
        in_force.truncate(most);
        (shown, in_force)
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
