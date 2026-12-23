use super::*;
use crate::freshness::STATE_TEST_LOCK;
use LimitError as E;
use std::{cell::Cell, path::PathBuf, rc::Rc, sync::MutexGuard};

const HELPER_PROFILE: &str = "OUR_CLIPBOARD_TEST_PAIRING_PROFILE";
const HELPER_MODE: &str = "OUR_CLIPBOARD_TEST_PAIRING_MODE";
const START: u64 = 1_800_000_000_000;
const SECOND: u64 = 1000;
const MINUTE: u64 = 60 * SECOND;
const DAY: u64 = 24 * 60 * MINUTE;
const A: [u8; 32] = [1; 32];
const B: [u8; 32] = [2; 32];

#[derive(Clone)]
struct TestClock(Rc<Cell<Option<u64>>>);
impl TestClock {
    fn new() -> Self {
        Self(Rc::new(Cell::new(Some(START))))
    }
    fn set(&self, now: u64) {
        self.0.set(Some(now));
    }
    fn pass(&self, ms: u64) {
        self.set(self.0.get().unwrap() + ms);
    }
    fn back(&self, ms: u64) {
        self.set(self.0.get().unwrap() - ms);
    }
}
impl Clock for TestClock {
    fn now_ms(&self) -> Option<u64> {
        self.0.get()
    }
}

// Forked crash helpers briefly inherit other tests' locks, so these share the state test lock.
fn serial() -> MutexGuard<'static, ()> {
    STATE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}
fn profile() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    crate::private::restrict(directory.path()).unwrap();
    directory
}
#[cfg(unix)]
fn mode(path: &Path, bits: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}
fn open(directory: &Path, clock: &TestClock) -> Limiter<TestClock> {
    Limiter::open(directory, Policy::DEFAULT, clock.clone()).unwrap()
}
fn open_error(directory: &Path) -> LimitError {
    Limiter::open(directory, Policy::DEFAULT, TestClock::new())
        .map(|_| ())
        .unwrap_err()
}
fn fresh() -> (tempfile::TempDir, TestClock, Limiter<TestClock>) {
    let directory = profile();
    let clock = TestClock::new();
    let limiter = open(directory.path(), &clock);
    (directory, clock, limiter)
}
fn database(directory: &Path) -> PathBuf {
    directory.join(store::DIRECTORY).join(DATABASE)
}
fn cooldown(secs: u64) -> Result<(), E> {
    Err(E::Cooldown {
        retry_after_secs: secs,
    })
}
fn locked(secs: u64) -> Result<(), E> {
    Err(E::LockedOut {
        retry_after_secs: secs,
    })
}
/// A session with one wrong code which is then cancelled.
fn fail(limiter: &mut Limiter<TestClock>, candidate: [u8; 32]) {
    limiter.start_session(candidate).unwrap();
    limiter.record_attempt().unwrap();
    limiter.wrong_code().unwrap();
    limiter.end_session().unwrap();
}
/// Failed sessions of `A`, each after the delay of the one before.
fn fail_times(limiter: &mut Limiter<TestClock>, clock: &TestClock, times: u32) {
    for round in 0..times {
        if round > 0 {
            clock.pass(MINUTE);
        }
        fail(limiter, A);
    }
}

#[test]
fn the_default_policy_has_the_agreed_numbers() {
    let policy = Policy::DEFAULT;
    assert_eq!(policy.attempts_per_code, 3);
    assert_eq!(policy.code_lifetime.as_secs(), 120);
    assert_eq!(policy.cooldown.as_secs(), 60);
    assert_eq!(policy.failed_sessions_before_lockout, 3);
    assert_eq!(policy.lockout.as_secs(), 3600);
    assert_eq!(policy.quiet_reset.as_secs(), 86_400);
}

#[test]
fn the_third_wrong_code_ends_the_code_and_starts_the_cooldown() {
    let _serial = serial();
    let (_directory, clock, mut limiter) = fresh();
    limiter.start_session(A).unwrap();
    for (attempt, left) in [(1, 2), (2, 1), (3, 0)] {
        assert_eq!(limiter.record_attempt(), Ok(attempt));
        assert_eq!(limiter.wrong_code(), Ok(left));
    }
    assert_eq!(limiter.record_attempt(), Err(E::NoSession));
    assert_eq!(limiter.end_session(), Ok(()));
    assert_eq!(limiter.check(A), cooldown(60));
    assert_eq!(limiter.start_session(A), cooldown(60));
    clock.pass(MINUTE - SECOND - 1);
    assert_eq!(limiter.check(A), cooldown(2));
    clock.pass(SECOND);
    assert_eq!(limiter.check(A), cooldown(1));
    clock.pass(1);
    assert_eq!(limiter.check(A), Ok(()));
    limiter.start_session(A).unwrap();
}

#[test]
fn the_third_failed_session_and_each_later_one_lock_for_an_hour() {
    let _serial = serial();
    let (_directory, clock, mut limiter) = fresh();
    fail_times(&mut limiter, &clock, 2);
    assert_eq!(limiter.check(A), cooldown(60));
    clock.pass(MINUTE);
    fail(&mut limiter, A);
    assert_eq!(limiter.check(A), locked(3600));
    assert_eq!(limiter.start_session(A), locked(3600));
    // The others wait only the short delay.
    assert_eq!(limiter.check(B), cooldown(60));
    clock.pass(MINUTE);
    assert_eq!(limiter.check(B), Ok(()));
    clock.pass(59 * MINUTE - 1);
    assert_eq!(limiter.check(A), locked(1));
    clock.pass(1);
    assert_eq!(limiter.check(A), Ok(()));
    fail(&mut limiter, A);
    assert_eq!(limiter.check(A), locked(3600));
}

#[test]
fn pairing_forgets_the_failures() {
    let _serial = serial();
    let (_directory, clock, mut limiter) = fresh();
    fail_times(&mut limiter, &clock, 2);
    clock.pass(MINUTE);
    limiter.start_session(A).unwrap();
    for _ in 0..2 {
        limiter.record_attempt().unwrap();
        limiter.wrong_code().unwrap();
    }
    assert_eq!(limiter.record_attempt(), Ok(3));
    limiter.correct_code().unwrap();
    limiter.paired().unwrap();
    assert_eq!(limiter.check(A), Ok(()));
    fail_times(&mut limiter, &clock, 2);
    assert_eq!(limiter.check(A), cooldown(60));
}

#[test]
fn a_day_without_a_failure_forgets_them() {
    let _serial = serial();
    for (wait, expected) in [(DAY - 1, locked(3600)), (DAY, cooldown(60))] {
        let (_directory, clock, mut limiter) = fresh();
        fail_times(&mut limiter, &clock, 2);
        clock.pass(wait);
        fail(&mut limiter, A);
        assert_eq!(limiter.check(A), expected, "{wait}");
    }
}

#[test]
fn a_session_without_a_wrong_code_costs_nothing() {
    let _serial = serial();
    let (directory, clock, mut limiter) = fresh();
    for _ in 0..5 {
        limiter.start_session(A).unwrap();
        limiter.end_session().unwrap();
        // Right at once, then refused at the final approval.
        limiter.start_session(A).unwrap();
        limiter.record_attempt().unwrap();
        limiter.correct_code().unwrap();
        limiter.end_session().unwrap();
        // The process ends with the session open.
        limiter.start_session(A).unwrap();
        drop(limiter);
        limiter = open(directory.path(), &clock);
        assert_eq!(limiter.check(A), Ok(()));
    }
}

#[test]
fn a_wrong_code_counts_however_the_session_ends_without_pairing() {
    let _serial = serial();
    for correct_later in [false, true] {
        let (_directory, _clock, mut limiter) = fresh();
        limiter.start_session(A).unwrap();
        limiter.record_attempt().unwrap();
        limiter.wrong_code().unwrap();
        if correct_later {
            limiter.record_attempt().unwrap();
            limiter.correct_code().unwrap();
        }
        limiter.end_session().unwrap();
        assert_eq!(limiter.check(A), cooldown(60));
    }
}

#[test]
fn a_dropped_connection_consumes_one_attempt() {
    let _serial = serial();
    let (_directory, clock, mut limiter) = fresh();
    for round in 0..3 {
        limiter.start_session(A).unwrap();
        limiter.record_attempt().unwrap();
        assert_eq!(limiter.record_attempt(), Err(E::AttemptPending));
        limiter.end_session().unwrap();
        limiter.end_session().unwrap();
        if round < 2 {
            assert_eq!(limiter.check(A), cooldown(60));
            clock.pass(MINUTE);
        }
    }
    assert_eq!(limiter.check(A), locked(3600));
}

#[test]
fn steps_out_of_order_are_refused() {
    let _serial = serial();
    let (_directory, _clock, mut limiter) = fresh();
    assert_eq!(limiter.record_attempt(), Err(E::NoSession));
    assert_eq!(limiter.wrong_code(), Err(E::NoSession));
    assert_eq!(limiter.correct_code(), Err(E::NoSession));
    assert_eq!(limiter.paired(), Err(E::NoSession));
    limiter.start_session(A).unwrap();
    assert_eq!(limiter.start_session(A), Err(E::SessionOpen));
    assert_eq!(limiter.start_session(B), Err(E::SessionOpen));
    assert_eq!(limiter.wrong_code(), Err(E::NoAttempt));
    assert_eq!(limiter.correct_code(), Err(E::NoAttempt));
    assert_eq!(limiter.paired(), Err(E::NotVerified));
    limiter.record_attempt().unwrap();
    assert_eq!(limiter.paired(), Err(E::NotVerified));
    limiter.correct_code().unwrap();
    assert_eq!(limiter.wrong_code(), Err(E::NoAttempt));
    assert_eq!(limiter.record_attempt(), Err(E::CodeUsed));
    limiter.paired().unwrap();
    assert_eq!(limiter.paired(), Err(E::NoSession));
}

#[test]
fn a_code_lives_for_two_minutes() {
    let _serial = serial();
    let (_directory, clock, mut limiter) = fresh();
    limiter.start_session(A).unwrap();
    clock.pass(2 * MINUTE - 1);
    limiter.record_attempt().unwrap();
    clock.pass(1);
    // The recorded attempt still gets its result.
    limiter.wrong_code().unwrap();
    assert_eq!(limiter.record_attempt(), Err(E::CodeExpired));
    limiter.end_session().unwrap();
    assert_eq!(limiter.check(A), cooldown(60));
    clock.pass(MINUTE);
    limiter.start_session(A).unwrap();
    clock.pass(2 * MINUTE);
    assert_eq!(limiter.record_attempt(), Err(E::CodeExpired));
}

#[test]
fn a_restart_keeps_what_is_left_to_wait() {
    let _serial = serial();
    let (directory, clock, mut limiter) = fresh();
    fail_times(&mut limiter, &clock, 3);
    drop(limiter);
    clock.pass(10 * MINUTE);
    let mut limiter = open(directory.path(), &clock);
    assert_eq!(limiter.check(A), locked(3000));
    drop(limiter);
    clock.pass(50 * MINUTE);
    limiter = open(directory.path(), &clock);
    assert_eq!(limiter.check(A), Ok(()));
    fail(&mut limiter, A);
    assert_eq!(limiter.check(A), locked(3600));
}

#[test]
fn a_clock_moved_back_shortens_nothing() {
    let _serial = serial();
    for restart in [false, true] {
        let (directory, clock, mut limiter) = fresh();
        fail_times(&mut limiter, &clock, 3);
        clock.pass(10 * MINUTE);
        assert_eq!(limiter.check(A), locked(3000));
        if restart {
            drop(limiter);
            clock.back(DAY);
            limiter = open(directory.path(), &clock);
        } else {
            clock.back(DAY);
        }
        assert_eq!(limiter.check(A), locked(3000));
        // From there the rest is waited as usual.
        clock.pass(50 * MINUTE - 1);
        assert_eq!(limiter.check(A), locked(1));
        clock.pass(1);
        assert_eq!(limiter.check(A), Ok(()));
        // Only the time actually counted makes the day without a failure.
        clock.pass(23 * 60 * MINUTE - 1);
        fail(&mut limiter, A);
        assert_eq!(limiter.check(A), locked(3600));
    }
}

#[test]
fn a_clock_moved_back_expires_the_open_code() {
    let _serial = serial();
    let (_directory, clock, mut limiter) = fresh();
    limiter.start_session(A).unwrap();
    clock.back(1);
    assert_eq!(limiter.record_attempt(), Err(E::CodeExpired));
    clock.pass(SECOND);
    assert_eq!(limiter.record_attempt(), Err(E::CodeExpired));
}

#[test]
fn a_clock_moved_forward_is_believed() {
    let _serial = serial();
    let (_directory, clock, mut limiter) = fresh();
    fail_times(&mut limiter, &clock, 3);
    // A documented limit, also for a clock which only returns from being set back.
    clock.back(60 * MINUTE);
    assert_eq!(limiter.check(A), locked(3600));
    clock.pass(60 * MINUTE);
    assert_eq!(limiter.check(A), Ok(()));
}

#[test]
fn an_unreadable_clock_refuses_every_step() {
    let _serial = serial();
    let (_directory, clock, mut limiter) = fresh();
    clock.0.set(None);
    assert_eq!(limiter.check(A), Err(E::Clock));
    assert_eq!(limiter.start_session(A), Err(E::Clock));
}

#[test]
fn many_candidates_stay_bounded_and_keep_the_locked_one() {
    let _serial = serial();
    let (directory, clock, mut limiter) = fresh();
    fail_times(&mut limiter, &clock, 3);
    for number in 0..MAX_CANDIDATES as u16 + 5 {
        // Stays inside the lockout of `A`.
        clock.pass(MINUTE / 10);
        limiter.state.device_left_ms = 0;
        let mut key = [3; 32];
        key[..2].copy_from_slice(&number.to_be_bytes());
        fail(&mut limiter, key);
    }
    assert_eq!(limiter.state.candidates.len(), MAX_CANDIDATES);
    assert!(limiter.check(A).unwrap_err().retry_after_secs().unwrap() > 60);
    drop(limiter);
    open(directory.path(), &clock);
}

/// Runs this test binary again as [`crash_helper`].
fn helper(directory: &Path, mode: &str, succeeds: bool) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["pairing::limits::tests::crash_helper", "--exact"])
        .env(HELPER_PROFILE, directory)
        .env(HELPER_MODE, mode)
        .output()
        .unwrap();
    assert_eq!(output.status.success(), succeeds, "helper: {mode}");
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
    let mut limiter = open(&directory, &TestClock::new());
    limiter.start_session(A).unwrap();
    limiter.record_attempt().unwrap();
    std::process::abort();
}

#[test]
fn a_crash_between_the_record_and_the_result_keeps_the_attempt() {
    let _serial = serial();
    let (directory, clock, limiter) = fresh();
    drop(limiter);
    for round in 0..3 {
        helper(directory.path(), "crash", false);
        // The delay starts when the loss is noticed, however late that is.
        clock.pass(10 * MINUTE);
        let mut limiter = open(directory.path(), &clock);
        let expected = if round < 2 {
            cooldown(60)
        } else {
            locked(3600)
        };
        assert_eq!(limiter.check(A), expected);
        drop(limiter);
        // The helper starts from its own clock, so clear the delay first.
        clock.pass(60 * MINUTE);
        limiter = open(directory.path(), &clock);
        assert_eq!(limiter.check(A), Ok(()));
        drop(limiter);
        clock.set(START);
        open(directory.path(), &clock);
    }
}

#[test]
fn the_attempt_is_on_disk_before_the_call_returns() {
    let _serial = serial();
    let (directory, _clock, mut limiter) = fresh();
    limiter.start_session(A).unwrap();
    limiter.record_attempt().unwrap();
    let other = Connection::open(database(directory.path())).unwrap();
    assert_eq!(load(&other).unwrap().session, Some(Session::new(A, 1)));
}

#[test]
fn a_failed_commit_allows_nothing_and_poisons_the_handle() {
    let _serial = serial();
    let (directory, clock, mut limiter) = fresh();
    limiter.start_session(A).unwrap();
    limiter
        .connection
        .execute_batch("PRAGMA query_only=ON")
        .unwrap();
    assert_eq!(limiter.record_attempt(), Err(E::Storage));
    assert_eq!(limiter.record_attempt(), Err(E::Poisoned));
    assert_eq!(limiter.check(A), Err(E::Poisoned));
    drop(limiter);
    assert_eq!(open(directory.path(), &clock).check(A), Ok(()));
}

#[test]
fn a_second_handle_is_refused_until_the_first_is_gone() {
    let _serial = serial();
    let (directory, clock, limiter) = fresh();
    assert_eq!(open_error(directory.path()), E::Busy);
    helper(directory.path(), "busy", true);
    drop(limiter);
    open(directory.path(), &clock);
}

#[test]
fn limits_do_not_look_like_a_group() {
    let _serial = serial();
    let (directory, _clock, _limiter) = fresh();
    assert_eq!(
        store::MembershipStore::open(directory.path(), A).err(),
        Some(StoreError::NotInitialized)
    );
}

#[test]
fn lost_or_damaged_state_is_never_a_first_use() {
    let _serial = serial();
    let (directory, _, limiter) = fresh();
    drop(limiter);
    fs::remove_file(database(directory.path())).unwrap();
    assert_eq!(open_error(directory.path()), E::Missing);
    fs::remove_dir_all(directory.path().join(store::DIRECTORY)).unwrap();
    assert_eq!(open_error(directory.path()), E::Missing);
    fs::write(database(directory.path()), []).unwrap();
    crate::private::restrict(&database(directory.path())).unwrap();
    assert_eq!(open_error(directory.path()), E::InvalidState);

    for (statement, error) in [
        ("PRAGMA user_version=2", E::UnsupportedVersion),
        ("DROP TABLE limits", E::InvalidState),
        ("DELETE FROM limits", E::InvalidState),
        ("UPDATE limits SET state=x'00'", E::InvalidState),
        ("UPDATE limits SET state='text'", E::InvalidState),
        ("UPDATE limits SET digest=zeroblob(32)", E::InvalidState),
    ] {
        let (directory, _, limiter) = fresh();
        drop(limiter);
        Connection::open(database(directory.path()))
            .unwrap()
            .execute_batch(statement)
            .unwrap();
        assert_eq!(open_error(directory.path()), error, "{statement}");
    }

    let (directory, _, limiter) = fresh();
    drop(limiter);
    for (bytes, error) in [
        (&b""[..], E::InvalidState),
        (b"OCPL\x02", E::UnsupportedVersion),
        (b"XXXX\x01", E::InvalidState),
        (b"OCPL\x01\0", E::InvalidState),
    ] {
        fs::write(directory.path().join(RECORD), bytes).unwrap();
        assert_eq!(open_error(directory.path()), error);
    }
    fs::write(directory.path().join(RECORD), RECORD_BYTES).unwrap();
    fs::write(database(directory.path()), vec![0; 2 * 1024 * 1024]).unwrap();
    assert_eq!(open_error(directory.path()), E::InvalidState);
}

#[test]
fn a_record_lost_after_creation_is_written_again() {
    let _serial = serial();
    let (directory, clock, mut limiter) = fresh();
    fail(&mut limiter, A);
    drop(limiter);
    fs::remove_file(directory.path().join(RECORD)).unwrap();
    assert_eq!(open(directory.path(), &clock).check(A), cooldown(60));
    assert!(directory.path().join(RECORD).exists());
}

#[test]
fn only_the_canonical_encoding_is_read() {
    let record = Record {
        failures: 1,
        left_ms: 2,
        quiet_ms: 3,
    };
    let state = State {
        seen_ms: START,
        device_left_ms: 5,
        session: Some(Session::new(A, 2)),
        candidates: [(A, record), (B, record)].into_iter().collect(),
    };
    let good = state.encode();
    assert_eq!(State::decode(&good), Some(state));
    for length in 0..good.len() {
        assert_eq!(State::decode(&good[..length]), None, "{length}");
    }
    assert_eq!(State::decode(&[&good[..], &[0]].concat()), None);
    let mut unsorted = good.clone();
    let second = good.len() - 52;
    unsorted[second..second + 32].copy_from_slice(&A);
    assert_eq!(State::decode(&unsorted), None);
}

#[cfg(unix)]
#[test]
fn open_permissions_and_symlinks_are_refused() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let _serial = serial();
    let (directory, _, limiter) = fresh();
    drop(limiter);
    let elsewhere = profile();
    for path in [
        directory.path().join(store::DIRECTORY),
        database(directory.path()),
        directory.path().join(store::DIRECTORY).join(LOCK),
        directory.path().join(RECORD),
    ] {
        let bits = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(bits & 0o077, 0, "{path:?}");
        mode(&path, bits | 0o040);
        assert_eq!(
            open_error(directory.path()),
            E::InvalidDirectory,
            "{path:?}"
        );
        mode(&path, bits);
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
    open(directory.path(), &TestClock::new());
}
