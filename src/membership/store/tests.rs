use super::*;
use crate::freshness::STATE_TEST_LOCK;
use StoreError as E;
use std::{cell::Cell, sync::MutexGuard};

mod notices;
pub(crate) mod removals;
mod returns;

const HELPER_PROFILE: &str = "OUR_CLIPBOARD_TEST_MEMBERSHIP_PROFILE";
const HELPER_MODE: &str = "OUR_CLIPBOARD_TEST_MEMBERSHIP_MODE";

// Forked crash helpers briefly inherit other tests' locks, so these share the state test lock.
pub(crate) fn serial() -> MutexGuard<'static, ()> {
    STATE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}
pub(crate) fn profile() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    crate::private::restrict(directory.path()).unwrap();
    directory
}
#[cfg(unix)]
fn mode(path: &Path, bits: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}

pub(crate) fn device(seed: u8) -> DeviceIdentity {
    DeviceIdentity::from_test_seed(seed)
}
pub(crate) fn key(seed: u8) -> [u8; 32] {
    device(seed).public_key()
}
pub(crate) const OWNER: u8 = 1;

pub(crate) fn sign(body: RevisionBody) -> Revision {
    // Deriving a key takes longer than signing with it.
    static SEEDS: std::sync::LazyLock<BTreeMap<[u8; 32], u8>> =
        std::sync::LazyLock::new(|| (1..=100).map(|seed| (key(seed), seed)).collect());
    let signatures = body
        .signers
        .iter()
        .map(|wanted| body.sign(&device(SEEDS[wanted])).unwrap())
        .collect();
    Revision::assemble(body, signatures).unwrap()
}
fn member(seed: u8, manages: bool) -> Member {
    Member {
        key: key(seed),
        rights: Rights {
            may_add: manages,
            may_remove: manages,
        },
        label: format!("device {seed}"),
    }
}
pub(crate) fn genesis() -> Revision {
    sign(RevisionBody {
        kind: RevisionKind::Genesis,
        group: None,
        height: 0,
        parents: vec![],
        entropy: Some([7; 32]),
        pairing_request: [0; 16],
        pairing_binding: [0; 32],
        name: "Home".into(),
        aliases: vec![],
        members: vec![member(OWNER, true)],
        leave_notices: vec![],
        signers: vec![key(OWNER)],
    })
}
pub(crate) fn group() -> GroupId {
    genesis().body().group_id().unwrap()
}
fn child(parent: &Revision, kind: RevisionKind) -> RevisionBody {
    let body = parent.body();
    RevisionBody {
        kind,
        group: Some(group()),
        height: body.height + 1,
        parents: vec![id_of(parent)],
        entropy: None,
        leave_notices: vec![],
        signers: vec![],
        ..body.clone()
    }
}
pub(crate) fn join(parent: &Revision, by: u8, new: u8, manages: bool) -> Revision {
    let mut body = child(parent, RevisionKind::Join);
    body.members.push(member(new, manages));
    body.members.sort_by_key(|member| member.key);
    body.signers = vec![key(by), key(new)];
    body.signers.sort();
    sign(body)
}
/// The notice of a device which was added at `admitted` and knows `head`.
pub(crate) fn leaves(gone: u8, admitted: &Revision, head: &Revision) -> LeaveNotice {
    LeaveNotice::sign(&device(gone), group(), id_of(admitted), id_of(head))
}
/// [`remove`] which carries this notice.
pub(crate) fn remove_with(parent: &Revision, by: u8, gone: u8, notice: LeaveNotice) -> Revision {
    let mut body = child(parent, RevisionKind::Remove);
    body.members.retain(|member| member.key != key(gone));
    body.signers = vec![key(by)];
    body.leave_notices = vec![notice];
    sign(body)
}
pub(crate) fn remove(parent: &Revision, by: u8, gone: u8) -> Revision {
    let mut body = child(parent, RevisionKind::Remove);
    body.members.retain(|member| member.key != key(gone));
    body.signers = vec![key(by)];
    sign(body)
}
/// Genesis, then 2 (manages) and 3 join.
fn base() -> Vec<Revision> {
    let first = genesis();
    let second = join(&first, OWNER, 2, true);
    let third = join(&second, OWNER, 3, false);
    vec![first, second, third]
}
pub(crate) fn create(
    directory: &Path,
    history: &[Revision],
) -> Result<MembershipStore, StoreError> {
    MembershipStore::initialize(directory, key(OWNER), group(), history)
}
fn open(directory: &Path) -> Result<MembershipStore, StoreError> {
    MembershipStore::open(directory, key(OWNER))
}
fn open_error(directory: &Path) -> StoreError {
    open(directory).map(|_| ()).unwrap_err()
}
fn create_error(directory: &Path, history: &[Revision]) -> StoreError {
    create(directory, history).map(|_| ()).unwrap_err()
}
/// Head and stored IDs.
fn state(store: &MembershipStore) -> (RevisionId, BTreeSet<RevisionId>) {
    (
        store.head().unwrap(),
        store.revisions().unwrap().iter().map(id_of).collect(),
    )
}
fn database(directory: &Path) -> PathBuf {
    directory.join(DIRECTORY).join(DATABASE)
}
fn journal(directory: &Path) -> PathBuf {
    directory
        .join(DIRECTORY)
        .join(format!("{DATABASE}-journal"))
}
fn sql(directory: &Path, statement: &str) {
    Connection::open(database(directory))
        .unwrap()
        .execute_batch(statement)
        .unwrap();
}
/// A store holding [`base`].
fn populated() -> (tempfile::TempDir, Vec<Revision>) {
    let directory = profile();
    let history = base();
    drop(create(directory.path(), &history).unwrap());
    (directory, history)
}

#[test]
fn history_and_head_survive_reopen() {
    let _serial = serial();
    let directory = profile();
    let history = base();
    assert_eq!(open_error(directory.path()), E::NotInitialized);
    let mut store = create(directory.path(), &history[..1]).unwrap();
    assert_eq!(store.group(), group());
    // Any order, repeats included.
    store
        .append(&[history[2].clone(), history[1].clone(), history[2].clone()])
        .unwrap();
    let saved = state(&store);
    assert_eq!(saved.0, id_of(&history[2]));
    store.append(&history).unwrap();
    assert_eq!(state(&store), saved);
    drop(store);
    let store = open(directory.path()).unwrap();
    assert_eq!(state(&store), saved);
    let chain = store.chain().unwrap();
    assert_eq!(chain.status(), Status::Head(saved.0));
    assert_eq!(
        store.trusted_members().unwrap(),
        [key(1), key(2), key(3)].into_iter().collect()
    );
    drop(chain);
    drop(store);
    assert_eq!(create_error(directory.path(), &history), E::AlreadyExists);
}

#[test]
fn a_refused_revision_changes_nothing() {
    let _serial = serial();
    let (directory, history) = populated();
    let head = history.last().unwrap();
    let before = fs::read(database(directory.path())).unwrap();
    let mut store = open(directory.path()).unwrap();
    let saved = state(&store);
    let mut wire = remove(head, OWNER, 3).to_wire();
    *wire.last_mut().unwrap() ^= 1;
    let badly_signed = Revision::from_wire(&wire).unwrap();
    let unauthorised = remove(head, 3, 2);
    let good = remove(head, OWNER, 3);
    let orphan = remove(&good, OWNER, 2);
    let after_refused = join(&unauthorised, OWNER, 4, false);
    for (offered, error) in [
        (
            vec![badly_signed.clone()],
            E::Rejected(Rejection::InvalidSignature),
        ),
        // One bad revision refuses the good one offered with it.
        (
            vec![good.clone(), unauthorised.clone()],
            E::Rejected(Rejection::SignerLacksRight),
        ),
        (
            vec![unauthorised.clone(), after_refused],
            E::Rejected(Rejection::SignerLacksRight),
        ),
        (vec![orphan.clone()], E::MissingParents),
    ] {
        assert_eq!(store.append(&offered), Err(error));
        assert_eq!(state(&store), saved);
    }
    assert_eq!(fs::read(database(directory.path())).unwrap(), before);
    // A bad copy does not hide a good one.
    store.append(&[badly_signed, good.clone()]).unwrap();
    assert_eq!(store.head(), Ok(id_of(&good)));
}

#[test]
fn a_refused_history_creates_no_files() {
    let _serial = serial();
    let directory = profile();
    let history = base();
    let fork = join(&history[1], OWNER, 4, false);
    for (offered, error) in [
        (vec![], E::MissingParents),
        (history[1..].to_vec(), E::MissingParents),
        ([&history[..], &[fork]].concat(), E::Forked),
    ] {
        assert_eq!(create_error(directory.path(), &offered), error);
    }
    assert_eq!(
        MembershipStore::initialize(directory.path(), key(9), group(), &history).err(),
        Some(E::NotAMember)
    );
    assert_eq!(
        MembershipStore::initialize(directory.path(), key(1), GroupId([5; 32]), &history).err(),
        Some(E::Rejected(Rejection::ForeignGroup))
    );
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[test]
fn a_fork_is_kept_and_reported_after_reopen() {
    let _serial = serial();
    let (directory, history) = populated();
    let ours = join(&history[2], OWNER, 4, false);
    // Branches from before device 3 joined, and removes device 2.
    let theirs = remove(&history[1], OWNER, 2);
    let mut store = open(directory.path()).unwrap();
    store.append(std::slice::from_ref(&theirs)).unwrap();
    assert_eq!(store.head(), Ok(id_of(&history[2])));
    // The own branch still moves on; the other one is never adopted.
    store.append(std::slice::from_ref(&ours)).unwrap();
    assert_eq!(store.head(), Ok(id_of(&ours)));
    drop(store);
    let store = open(directory.path()).unwrap();
    assert_eq!(store.head(), Ok(id_of(&ours)));
    let chain = store.chain().unwrap();
    let mut heads = vec![id_of(&ours), id_of(&theirs)];
    heads.sort();
    assert_eq!(
        chain.status(),
        Status::Conflict {
            heads: &heads,
            common_ancestor: id_of(&history[1]),
        }
    );
    // The removal on the other branch is applied all the same.
    assert!(!store.trusted_members().unwrap().contains(&key(2)));
}

#[test]
fn the_head_stops_where_two_successors_arrive_together() {
    let _serial = serial();
    let (directory, history) = populated();
    let one = join(&history[2], OWNER, 4, false);
    let two = remove(&history[2], OWNER, 3);
    let mut store = open(directory.path()).unwrap();
    store.append(&[one.clone(), two]).unwrap();
    assert_eq!(store.head(), Ok(id_of(&history[2])));
    store.append(&[join(&one, OWNER, 5, false)]).unwrap();
    assert_eq!(store.head(), Ok(id_of(&history[2])));
    drop(store);
    assert_eq!(
        open(directory.path()).unwrap().head(),
        Ok(id_of(&history[2]))
    );
}

#[test]
fn branch_limits_and_the_chain_limit_are_enforced() {
    let _serial = serial();
    let (directory, history) = populated();
    let mut store = open(directory.path()).unwrap();
    // Seven other branches beside the own head.
    let others: Vec<_> = (10..17)
        .map(|new| join(&history[0], OWNER, new, false))
        .collect();
    store.append(&others).unwrap();
    assert_eq!(
        store.append(&[join(&history[0], OWNER, 30, false)]),
        Err(E::TooManyBranches)
    );
    // Extending one of them up to the revision limit of the branches is allowed, not past it.
    let mut tip = others[0].clone();
    let mut extension = Vec::new();
    for round in 0..MAX_BRANCH_REVISIONS - others.len() {
        tip = if round % 2 == 0 {
            join(&tip, OWNER, 20, false)
        } else {
            remove(&tip, OWNER, 20)
        };
        extension.push(tip.clone());
    }
    store.append(&extension).unwrap();
    let saved = state(&store);
    assert_eq!(
        store.append(&[join(&tip, OWNER, 21, false)]),
        Err(E::TooManyBranches)
    );
    assert_eq!(state(&store), saved);
    // The own branch is not a side branch.
    store.append(&[remove(&history[2], OWNER, 3)]).unwrap();
    drop(store);
    open(directory.path()).unwrap();

    let many = vec![history[0].clone(); MAX_REVISIONS + 1];
    let mut store = open(directory.path()).unwrap();
    assert_eq!(store.append(&many), Err(E::Full));
}

/// Stands in for a full history; building a real one is the chain's test, and slow. The real history stays
/// as it is, with every parent of what is offered next. Only copies of its first revision follow. So nothing
/// is missing, and the number alone is the reason to refuse. Returns the real history.
fn fill(store: &mut MembershipStore) -> Vec<Revision> {
    let real = store.revisions.clone();
    let copies = std::iter::repeat_n(real[0].clone(), MAX_REVISIONS - real.len());
    store.revisions.extend(copies);
    assert!(store.revisions.starts_with(&real) && store.revisions.len() == MAX_REVISIONS);
    assert!(store.chain().unwrap().missing().is_empty());
    real
}

#[test]
fn a_full_history_takes_nothing_more() {
    let _serial = serial();
    let (directory, history) = populated();
    let mut store = open(directory.path()).unwrap();
    fill(&mut store);
    assert_eq!(store.append(&[remove(&history[2], OWNER, 3)]), Err(E::Full));
    drop(store);
    assert_eq!(
        open(directory.path()).unwrap().head(),
        Ok(id_of(&history[2]))
    );
}

#[test]
fn a_second_handle_is_refused_until_the_first_is_gone() {
    let _serial = serial();
    let (directory, history) = populated();
    let store = open(directory.path()).unwrap();
    assert_eq!(open_error(directory.path()), E::Busy);
    assert_eq!(create_error(directory.path(), &history), E::Busy);
    helper(directory.path(), "busy", true);
    drop(store);
    open(directory.path()).unwrap();
}

#[test]
fn a_failed_commit_poisons_the_handle_and_keeps_the_old_state() {
    let _serial = serial();
    let (directory, history) = populated();
    let mut store = open(directory.path()).unwrap();
    let saved = state(&store);
    store
        .connection
        .execute_batch("PRAGMA query_only=ON")
        .unwrap();
    let next = [remove(&history[2], OWNER, 3)];
    assert_eq!(store.append(&next), Err(E::Storage));
    assert_eq!(store.append(&next), Err(E::Poisoned));
    assert_eq!(store.head(), Err(E::Poisoned));
    assert_eq!(store.chain().err(), Some(E::Poisoned));
    assert_eq!(store.revisions().err(), Some(E::Poisoned));
    drop(store);
    assert_eq!(state(&open(directory.path()).unwrap()), saved);
}

/// Runs this test binary again as [`crash_helper`].
pub(crate) fn helper(directory: &Path, mode: &str, succeeds: bool) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["membership::store::tests::crash_helper", "--exact"])
        .env(HELPER_PROFILE, directory)
        .env(HELPER_MODE, mode)
        .output()
        .unwrap();
    assert_eq!(output.status.success(), succeeds, "helper: {mode}");
}

thread_local! {
    /// How many crash points this thread still passes. None in all tests but the helper.
    static CRASH_AFTER: Cell<Option<u32>> = const { Cell::new(None) };
}
/// The process ends at the crash point after so many others.
pub(crate) fn crash_after(points: u32) {
    CRASH_AFTER.set(Some(points));
}
pub(crate) fn crash_point() {
    if let Some(left) = CRASH_AFTER.get() {
        CRASH_AFTER.set(Some(
            left.checked_sub(1).unwrap_or_else(|| std::process::abort()),
        ));
    }
}

/// Does nothing unless started by [`helper`].
#[test]
fn crash_helper() {
    let (Some(directory), Ok(mode)) =
        (std::env::var_os(HELPER_PROFILE), std::env::var(HELPER_MODE))
    else {
        return;
    };
    let directory = PathBuf::from(directory);
    if mode == "busy" {
        assert_eq!(open_error(&directory), E::Busy);
        return;
    }
    if let Some(at) = mode.strip_prefix("change ") {
        removals::die_in_a_change(&directory, at.parse().unwrap());
    }
    #[cfg(feature = "os-keyring")]
    if let Some(at) = mode.strip_prefix("leave ") {
        crate::membership::farewell::tests::die_while_leaving(&directory, at.parse().unwrap());
    }
    let store = open(&directory).unwrap();
    // Die inside a transaction which already rewrote pages of the database file.
    store
        .connection
        .execute_batch(
            "PRAGMA cache_size=1; BEGIN IMMEDIATE;
             UPDATE revisions SET wire=zeroblob(8000);
             UPDATE local SET head=zeroblob(32);",
        )
        .unwrap();
    std::process::abort();
}

#[test]
fn a_crash_inside_a_transaction_leaves_the_last_committed_state() {
    let _serial = serial();
    let (directory, _) = populated();
    let saved = state(&open(directory.path()).unwrap());
    let committed = fs::read(database(directory.path())).unwrap();
    helper(directory.path(), "crash", false);
    let torn = fs::read(database(directory.path())).unwrap();
    let log = fs::read(journal(directory.path())).unwrap();
    assert_ne!(torn, committed, "the crash must leave a changed file");
    assert_eq!(state(&open(directory.path()).unwrap()), saved);

    // The same crash with a damaged journal: the old state or a refusal, never a mixture.
    for length in [0, 1, 512, log.len() / 2, log.len() - 1] {
        fs::write(database(directory.path()), &torn).unwrap();
        fs::write(journal(directory.path()), &log[..length]).unwrap();
        crate::private::restrict(&journal(directory.path())).unwrap();
        if let Ok(store) = open(directory.path()) {
            assert_eq!(state(&store), saved, "journal length {length}");
        }
    }
}

#[test]
fn every_interrupted_creation_step_is_recoverable() {
    let _serial = serial();
    let history = base();
    // Only the directory, or an empty database: nothing was ever trusted.
    for leftover in [false, true] {
        let directory = profile();
        let membership = directory.path().join(DIRECTORY);
        freshness::create_private(&membership).unwrap();
        if leftover {
            fs::write(database(directory.path()), []).unwrap();
            crate::private::restrict(&database(directory.path())).unwrap();
        }
        assert_eq!(open_error(directory.path()), E::NotInitialized);
        create(directory.path(), &history).unwrap();
    }
    // A committed database without its record is adopted, and the record written.
    let (directory, _) = populated();
    let record = directory.path().join(RECORD);
    let bytes = fs::read(&record).unwrap();
    fs::remove_file(&record).unwrap();
    assert_eq!(create_error(directory.path(), &history), E::AlreadyExists);
    open(directory.path()).unwrap();
    assert_eq!(fs::read(&record).unwrap(), bytes);
}

#[test]
fn a_lost_database_is_never_a_first_use() {
    let _serial = serial();
    let (directory, history) = populated();
    fs::remove_file(database(directory.path())).unwrap();
    assert_eq!(open_error(directory.path()), E::Missing);
    assert_eq!(create_error(directory.path(), &history), E::Missing);
    fs::remove_dir_all(directory.path().join(DIRECTORY)).unwrap();
    assert_eq!(open_error(directory.path()), E::Missing);
    assert_eq!(create_error(directory.path(), &history), E::Missing);

    let (directory, _) = populated();
    fs::write(database(directory.path()), []).unwrap();
    assert_eq!(open_error(directory.path()), E::InvalidState);
}

#[test]
fn a_damaged_record_is_refused() {
    let _serial = serial();
    let (directory, _) = populated();
    let record = directory.path().join(RECORD);
    let good = fs::read(&record).unwrap();
    let changed = |index: usize| {
        let mut bytes = good.clone();
        bytes[index] ^= 2;
        bytes
    };
    for (bytes, error) in [
        (vec![], E::InvalidState),
        (changed(0), E::InvalidState),
        (changed(4), E::UnsupportedVersion),
        (changed(5), E::WrongScope),
        (changed(40), E::InvalidState),
        (good[..good.len() - 1].to_vec(), E::InvalidState),
        ([&good[..], &[0]].concat(), E::InvalidState),
    ] {
        fs::write(&record, bytes).unwrap();
        assert_eq!(open_error(directory.path()), error);
    }
    fs::write(&record, &good).unwrap();
    assert_eq!(
        MembershipStore::open(directory.path(), key(2)).err(),
        Some(E::WrongScope)
    );
    // Without the record, the database still names its owner.
    fs::remove_file(&record).unwrap();
    assert_eq!(
        MembershipStore::open(directory.path(), key(2)).err(),
        Some(E::WrongScope)
    );
    assert!(!record.exists());
}

#[test]
fn damaged_rows_and_unknown_versions_are_refused() {
    let _serial = serial();
    for (statement, error) in [
        ("PRAGMA user_version=4", E::UnsupportedVersion),
        ("PRAGMA user_version=0", E::UnsupportedVersion),
        ("DROP TABLE local", E::InvalidState),
        ("DROP TABLE revisions", E::InvalidState),
        ("DELETE FROM local", E::InvalidState),
        ("UPDATE local SET owner=zeroblob(32)", E::WrongScope),
        ("UPDATE local SET group_id=zeroblob(32)", E::InvalidState),
        ("UPDATE local SET head=zeroblob(32)", E::InvalidState),
        ("UPDATE local SET head=x'00'", E::InvalidState),
        ("UPDATE local SET digest=zeroblob(32)", E::InvalidState),
        (
            "UPDATE revisions SET id=zeroblob(32) WHERE rowid=1",
            E::InvalidState,
        ),
        (
            "UPDATE revisions SET wire=x'00' WHERE rowid=1",
            E::InvalidState,
        ),
        (
            "UPDATE revisions SET wire=zeroblob(16385) WHERE rowid=1",
            E::InvalidState,
        ),
        (
            "UPDATE revisions SET wire='text' WHERE rowid=1",
            E::InvalidState,
        ),
        // Any row lost, including one nothing follows.
        ("DELETE FROM revisions WHERE rowid=1", E::InvalidState),
        ("DELETE FROM revisions WHERE rowid=3", E::InvalidState),
    ] {
        let (directory, _) = populated();
        sql(directory.path(), statement);
        assert_eq!(open_error(directory.path()), error, "{statement}");
    }
}

#[test]
fn stored_revisions_are_judged_again() {
    let _serial = serial();
    let (directory, history) = populated();
    let replace = |wire: Vec<u8>, row: &Revision| {
        Connection::open(database(directory.path()))
            .unwrap()
            .execute(
                "UPDATE revisions SET wire=?1 WHERE id=?2",
                params![wire, id_of(row).0],
            )
            .unwrap();
    };
    let good = history[2].to_wire();
    let mut altered = good.clone();
    *altered.last_mut().unwrap() ^= 1;
    replace(altered, &history[2]);
    assert_eq!(open_error(directory.path()), E::InvalidState);
    let mut future = good.clone();
    future[4] = 2;
    replace(future, &history[2]);
    assert_eq!(open_error(directory.path()), E::UnsupportedVersion);
    replace(good, &history[2]);
    open(directory.path()).unwrap();
}

#[test]
fn a_head_moved_back_on_disk_is_refused() {
    let _serial = serial();
    let (directory, history) = populated();
    let older = id_of(&history[1]);
    let ids = history.iter().map(id_of).collect();
    Connection::open(database(directory.path()))
        .unwrap()
        .execute(
            "UPDATE local SET head=?1,digest=?2",
            params![older.0, digest_of(older, &ids, &Revoked::default())],
        )
        .unwrap();
    assert_eq!(open_error(directory.path()), E::InvalidState);
}

#[test]
fn damaged_database_bytes_never_change_the_answer() {
    let _serial = serial();
    let (directory, _) = populated();
    let saved = state(&open(directory.path()).unwrap());
    let good = fs::read(database(directory.path())).unwrap();
    for length in [1, 16, 100, good.len() / 2, good.len() - 1] {
        fs::write(database(directory.path()), &good[..length]).unwrap();
        // A cut inside unused space may go unnoticed, but only with the same answer.
        if let Ok(store) = open(directory.path()) {
            assert_eq!(state(&store), saved, "length {length}");
        }
        let _ = fs::remove_file(journal(directory.path()));
    }
    for index in (0..good.len()).step_by(61) {
        let mut bytes = good.clone();
        bytes[index] ^= 0xff;
        fs::write(database(directory.path()), &bytes).unwrap();
        if let Ok(store) = open(directory.path()) {
            assert_eq!(state(&store), saved, "byte {index}");
        }
        let _ = fs::remove_file(journal(directory.path()));
    }
    fs::write(database(directory.path()), vec![0; 17 * 1024 * 1024]).unwrap();
    assert_eq!(open_error(directory.path()), E::InvalidState);
}

#[cfg(unix)]
#[test]
fn files_are_owner_only_and_open_permissions_are_refused() {
    use std::os::unix::fs::PermissionsExt;
    let _serial = serial();
    let (directory, history) = populated();
    let paths = [
        (directory.path().to_owned(), 0o700),
        (directory.path().join(DIRECTORY), 0o700),
        (database(directory.path()), 0o600),
        (directory.path().join(DIRECTORY).join(LOCK), 0o600),
        (directory.path().join(RECORD), 0o600),
    ];
    for (path, bits) in &paths {
        let actual = fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(actual, *bits, "{path:?}");
        mode(path, bits | 0o040);
        assert_eq!(
            open_error(directory.path()),
            E::InvalidDirectory,
            "{path:?}"
        );
        let error = create_error(directory.path(), &history);
        assert_eq!(error, E::InvalidDirectory, "{path:?}");
        mode(path, *bits);
    }
    open(directory.path()).unwrap();
}

#[cfg(unix)]
#[test]
fn symlinks_are_refused() {
    use std::os::unix::fs::symlink;
    let _serial = serial();
    let (directory, _) = populated();
    let elsewhere = profile();
    for path in [
        directory.path().join(DIRECTORY),
        database(directory.path()),
        directory.path().join(DIRECTORY).join(LOCK),
        directory.path().join(RECORD),
    ] {
        let moved = elsewhere.path().join("moved");
        fs::rename(&path, &moved).unwrap();
        symlink(&moved, &path).unwrap();
        assert_eq!(
            open_error(directory.path()),
            E::InvalidDirectory,
            "{path:?}"
        );
        fs::remove_file(&path).unwrap();
        fs::rename(&moved, &path).unwrap();
    }
    symlink(elsewhere.path().join("absent"), journal(directory.path())).unwrap();
    assert_eq!(open_error(directory.path()), E::InvalidDirectory);
    fs::remove_file(journal(directory.path())).unwrap();
    open(directory.path()).unwrap();
}
