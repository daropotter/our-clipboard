//! How often a candidate may try a pairing code, kept on disk so that no restart, crash or
//! disconnection gives an attempt back.
//!
//! A **session** is one code shown for one candidate over one connection. Each try of the code is
//! recorded before anyone can learn whether it was right:
//!
//! ```text
//! check / start_session          refused during a cooldown or lockout
//!   record_attempt               committed to disk; only then send or check the confirmation tag
//!     wrong_code | correct_code
//!   paired | end_session         end_session: cancelled, disconnected, timed out
//! ```
//!
//! Both devices keep these limits, keyed by the candidate's device key, and both call
//! [`Limiter::record_attempt`] before their first message from which the other side can learn the
//! result. An attempt whose result never arrives counts as a wrong code.
//!
//! | Rule | [`Policy::DEFAULT`] |
//! | --- | --- |
//! | Tries of one code | 3; the third wrong one ends the session and the code |
//! | Lifetime of a code | 120 s, ending early with the correct code |
//! | Failed session | one which ended without pairing after a wrong or unanswered try |
//! | After a failed session | 60 s for that candidate, and 60 s for every other candidate |
//! | From the third failed session on | 60 min for that candidate, after each one |
//! | Count of failed sessions returns to zero | on pairing, or after 24 h without a failure |
//!
//! **Time.** Only the progress of the wall clock between two calls is counted. A clock found to
//! have moved back counts nothing and expires the open code; what was left of a delay is then
//! waited in full from the new time.
//!
//! **Not protected:** a clock moved forward is believed, also when it only returns after having
//! been moved back. Replacing the files with an older copy, or deleting both the creation record
//! and the database, is not detected. Limits are not yet shared between group members, and a
//! candidate which changes its device key meets only the 60 s delay.
use crate::freshness::{self, StateError};
use crate::membership::store::{self, StoreError};
use ring::digest;
use rusqlite::{Connection, params};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[cfg(test)]
mod tests;

/// Most candidates remembered. Each needs a session which a person accepted.
pub const MAX_CANDIDATES: usize = 256;
const DATABASE: &str = "pairing.sqlite3";
const LOCK: &str = "pairing.lock";
const RECORD: &str = "pairing.state";
const RECORD_BYTES: &[u8; 5] = b"OCPL\x01";
const SCHEMA_VERSION: i64 = 1;
const MAX_DATABASE_BYTES: u64 = 1024 * 1024;
const DIGEST_DOMAIN: &[u8] = b"our-clipboard/pairing-limits/v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub attempts_per_code: u8,
    pub code_lifetime: Duration,
    pub cooldown: Duration,
    pub failed_sessions_before_lockout: u32,
    pub lockout: Duration,
    pub quiet_reset: Duration,
}
impl Policy {
    pub const DEFAULT: Self = Self {
        attempts_per_code: 3,
        code_lifetime: Duration::from_secs(120),
        cooldown: Duration::from_secs(60),
        failed_sessions_before_lockout: 3,
        lockout: Duration::from_secs(60 * 60),
        quiet_reset: Duration::from_secs(24 * 60 * 60),
    };
}

/// Wall-clock time in milliseconds since the Unix epoch; `None` if it cannot be read.
pub trait Clock {
    fn now_ms(&self) -> Option<u64>;
}
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;
impl Clock for SystemClock {
    fn now_ms(&self) -> Option<u64> {
        let since = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        u64::try_from(since.as_millis()).ok()
    }
}

/// Carries no name, key, code, identifier or path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitError {
    /// Wait after a failed session.
    Cooldown {
        retry_after_secs: u64,
    },
    /// Wait after repeated failed sessions of this candidate.
    LockedOut {
        retry_after_secs: u64,
    },
    /// Only one session at a time.
    SessionOpen,
    NoSession,
    /// The previous attempt has no result yet.
    AttemptPending,
    NoAttempt,
    CodeExpired,
    /// The correct code was already given.
    CodeUsed,
    /// Pairing cannot succeed without the correct code.
    NotVerified,
    Clock,
    Busy,
    /// Limits were recorded, but their database is gone.
    Missing,
    InvalidDirectory,
    InvalidState,
    UnsupportedVersion,
    Storage,
    /// An earlier commit failed, so what is on disk is unknown until the limiter is reopened.
    Poisoned,
}
impl LimitError {
    /// Whole seconds, rounded up, until a new session may be tried.
    pub fn retry_after_secs(self) -> Option<u64> {
        match self {
            Self::Cooldown { retry_after_secs } | Self::LockedOut { retry_after_secs } => {
                Some(retry_after_secs)
            }
            _ => None,
        }
    }
    pub fn message(self) -> &'static str {
        match self {
            Self::Cooldown { .. } => "Pairing failed recently; wait before trying again.",
            Self::LockedOut { .. } => "Pairing is locked after repeated failures.",
            Self::SessionOpen => "A pairing session is already open.",
            Self::NoSession => "No pairing session is open.",
            Self::AttemptPending => "The previous code attempt is not finished.",
            Self::NoAttempt => "No code attempt is waiting for its result.",
            Self::CodeExpired => "The pairing code has expired.",
            Self::CodeUsed => "The pairing code was already used.",
            Self::NotVerified => "The pairing code was not confirmed.",
            Self::Clock => "The system clock could not be read.",
            Self::Busy => "Another process holds the pairing limits.",
            Self::Missing => "Pairing limit data is missing; it was not reset.",
            Self::InvalidDirectory => {
                "Pairing limits require private, non-symlink files and directories."
            }
            Self::InvalidState => "Pairing limit data is corrupt; it was not reset.",
            Self::UnsupportedVersion => {
                "Pairing limit data has an unsupported version; it was not changed."
            }
            Self::Storage => "Pairing limit data could not be read or committed.",
            Self::Poisoned => {
                "Pairing limits are unavailable after a storage failure; reopen before continuing."
            }
        }
    }
}
impl From<StateError> for LimitError {
    fn from(error: StateError) -> Self {
        match error {
            StateError::Busy => Self::Busy,
            StateError::InvalidDirectory => Self::InvalidDirectory,
            _ => Self::Storage,
        }
    }
}
impl From<StoreError> for LimitError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::InvalidDirectory => Self::InvalidDirectory,
            StoreError::InvalidState => Self::InvalidState,
            _ => Self::Storage,
        }
    }
}

/// The failed sessions of one candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Record {
    failures: u32,
    /// Delay still to be waited.
    left_ms: u64,
    /// Time counted since the latest failure.
    quiet_ms: u64,
}

/// Only `candidate` and `counted` are stored: a session never survives its process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Session {
    candidate: [u8; 32],
    /// Attempts which make this session a failed one unless it pairs.
    counted: u8,
    attempts: u8,
    pending: bool,
    correct: bool,
    age_ms: u64,
    expired: bool,
}
impl Session {
    fn new(candidate: [u8; 32], counted: u8) -> Self {
        Self {
            candidate,
            counted,
            attempts: 0,
            pending: false,
            correct: false,
            age_ms: 0,
            expired: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct State {
    /// Wall-clock time of the latest call.
    seen_ms: u64,
    /// Delay which applies to every candidate.
    device_left_ms: u64,
    session: Option<Session>,
    candidates: BTreeMap<[u8; 32], Record>,
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

impl State {
    /// Counts the time since the latest call.
    fn advance(&mut self, now: u64, policy: &Policy) {
        let elapsed = now.saturating_sub(self.seen_ms);
        if let Some(session) = &mut self.session {
            session.age_ms = session.age_ms.saturating_add(elapsed);
            session.expired |= now < self.seen_ms;
        }
        self.seen_ms = now;
        self.device_left_ms = self.device_left_ms.saturating_sub(elapsed);
        let quiet = millis(policy.quiet_reset);
        self.candidates.retain(|_, record| {
            record.left_ms = record.left_ms.saturating_sub(elapsed);
            record.quiet_ms = record.quiet_ms.saturating_add(elapsed);
            record.left_ms > 0 || record.quiet_ms < quiet
        });
    }

    fn allowed(&self, candidate: &[u8; 32], policy: &Policy) -> Result<(), LimitError> {
        let record = self.candidates.get(candidate);
        if let Some(record) = record
            && record.failures >= policy.failed_sessions_before_lockout
            && record.left_ms > 0
        {
            return Err(LimitError::LockedOut {
                retry_after_secs: record.left_ms.div_ceil(1000),
            });
        }
        let left = record.map_or(0, |record| record.left_ms);
        match left.max(self.device_left_ms) {
            0 => Ok(()),
            left => Err(LimitError::Cooldown {
                retry_after_secs: left.div_ceil(1000),
            }),
        }
    }

    /// Ends the session which did not pair, if one is open.
    fn close(&mut self, policy: &Policy) {
        let Some(session) = self.session.take() else {
            return;
        };
        if session.counted == 0 {
            return;
        }
        if !self.candidates.contains_key(&session.candidate)
            && self.candidates.len() >= MAX_CANDIDATES
        {
            // Forget the one without a delay which has been quiet longest.
            let oldest = self
                .candidates
                .iter()
                .max_by_key(|(_, record)| (record.left_ms == 0, record.quiet_ms))
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                self.candidates.remove(&oldest);
            }
        }
        let record = self.candidates.entry(session.candidate).or_insert(Record {
            failures: 0,
            left_ms: 0,
            quiet_ms: 0,
        });
        record.failures = record.failures.saturating_add(1);
        record.left_ms = millis(
            if record.failures >= policy.failed_sessions_before_lockout {
                policy.lockout
            } else {
                policy.cooldown
            },
        );
        record.quiet_ms = 0;
        self.device_left_ms = self.device_left_ms.max(millis(policy.cooldown));
    }

    fn pending_session(&mut self) -> Result<&mut Session, LimitError> {
        let session = self.session.as_mut().ok_or(LimitError::NoSession)?;
        if !session.pending {
            return Err(LimitError::NoAttempt);
        }
        Ok(session)
    }

    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(self.seen_ms.to_be_bytes());
        bytes.extend(self.device_left_ms.to_be_bytes());
        match &self.session {
            None => bytes.push(0),
            Some(session) => {
                bytes.push(1);
                bytes.extend(session.candidate);
                bytes.push(session.counted);
            }
        }
        bytes.extend((self.candidates.len() as u16).to_be_bytes());
        for (key, record) in &self.candidates {
            bytes.extend(key);
            bytes.extend(record.failures.to_be_bytes());
            bytes.extend(record.left_ms.to_be_bytes());
            bytes.extend(record.quiet_ms.to_be_bytes());
        }
        bytes
    }

    /// Accepts only what [`State::encode`] writes.
    fn decode(mut bytes: &[u8]) -> Option<Self> {
        fn take<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
            let (head, rest) = bytes.split_first_chunk::<N>()?;
            *bytes = rest;
            Some(*head)
        }
        let input = &mut bytes;
        let seen_ms = u64::from_be_bytes(take(input)?);
        let device_left_ms = u64::from_be_bytes(take(input)?);
        let session = match take::<1>(input)? {
            [0] => None,
            [1] => {
                let candidate = take(input)?;
                let [counted] = take(input)?;
                Some(Session::new(candidate, counted))
            }
            _ => return None,
        };
        let count = usize::from(u16::from_be_bytes(take(input)?));
        if count > MAX_CANDIDATES {
            return None;
        }
        let mut candidates = BTreeMap::new();
        for _ in 0..count {
            let key: [u8; 32] = take(input)?;
            if candidates.last_key_value().is_some_and(|(k, _)| *k >= key) {
                return None;
            }
            let record = Record {
                failures: u32::from_be_bytes(take(input)?),
                left_ms: u64::from_be_bytes(take(input)?),
                quiet_ms: u64::from_be_bytes(take(input)?),
            };
            if record.failures == 0 {
                return None;
            }
            candidates.insert(key, record);
        }
        input.is_empty().then_some(Self {
            seen_ms,
            device_left_ms,
            session,
            candidates,
        })
    }
}

fn digest_of(state: &[u8]) -> Vec<u8> {
    let mut context = digest::Context::new(&digest::SHA256);
    context.update(DIGEST_DOMAIN);
    context.update(state);
    context.finish().as_ref().to_vec()
}

fn save(connection: &Connection, state: &State) -> rusqlite::Result<()> {
    let bytes = state.encode();
    // One statement, so one transaction.
    connection.execute(
        "INSERT OR REPLACE INTO limits VALUES (1,?1,?2)",
        params![bytes, digest_of(&bytes)],
    )?;
    Ok(())
}

fn load(connection: &Connection) -> Result<State, LimitError> {
    let corrupt = |_| LimitError::InvalidState;
    let integrity: String = connection
        .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
        .map_err(corrupt)?;
    if integrity != "ok" {
        return Err(LimitError::InvalidState);
    }
    let version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(corrupt)?;
    if version != SCHEMA_VERSION {
        return Err(LimitError::UnsupportedVersion);
    }
    let (bytes, digest): (Vec<u8>, Vec<u8>) = connection
        .query_row("SELECT state,digest FROM limits WHERE id=1", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .map_err(corrupt)?;
    if digest != digest_of(&bytes) {
        return Err(LimitError::InvalidState);
    }
    State::decode(&bytes).ok_or(LimitError::InvalidState)
}

/// Whether the creation record is there and readable.
fn recorded(path: &Path) -> Result<bool, LimitError> {
    if !store::private_file(path)? {
        return Ok(false);
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|_| LimitError::Storage)?
        .take(RECORD_BYTES.len() as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| LimitError::Storage)?;
    if bytes == RECORD_BYTES {
        Ok(true)
    } else if bytes.len() >= 5 && bytes[..4] == RECORD_BYTES[..4] && bytes[4] != RECORD_BYTES[4] {
        Err(LimitError::UnsupportedVersion)
    } else {
        Err(LimitError::InvalidState)
    }
}

fn write_record(profile: &Path) -> Result<(), LimitError> {
    let mut file = tempfile::NamedTempFile::new_in(profile).map_err(|_| LimitError::Storage)?;
    file.write_all(RECORD_BYTES)
        .and_then(|_| file.as_file().sync_all())
        .map_err(|_| LimitError::Storage)?;
    file.persist_noclobber(profile.join(RECORD))
        .map_err(|_| LimitError::Storage)?;
    Ok(freshness::sync(profile)?)
}

/// The one open handle of a profile's pairing limits. Holding it excludes every other.
///
/// Every call commits before it returns. An error from a call means that the step it stands for
/// must not be taken.
pub struct Limiter<C: Clock = SystemClock> {
    connection: Connection,
    _lock: File,
    clock: C,
    policy: Policy,
    state: State,
    poisoned: bool,
}

impl<C: Clock> Limiter<C> {
    /// Opens the limits of the existing private identity profile directory, creating them on first
    /// use. A session left open by an earlier process is ended here, as disconnected.
    pub fn open(profile: &Path, policy: Policy, clock: C) -> Result<Self, LimitError> {
        freshness::private_directory(profile)?;
        let directory = profile.join(store::DIRECTORY);
        let database = directory.join(DATABASE);
        let record = profile.join(RECORD);
        recorded(&record)?;
        freshness::create_private(&directory)?;
        store::private_file(&directory.join(LOCK))?;
        let lock = freshness::lock_file(&directory, LOCK)?;
        let recorded = recorded(&record)?;
        if !store::private_file(&database)? {
            if recorded {
                return Err(LimitError::Missing);
            }
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(&database).map_err(|_| LimitError::Storage)?;
        }
        store::private_file(&directory.join(format!("{DATABASE}-journal")))?;
        let size = fs::symlink_metadata(&database)
            .map_err(|_| LimitError::Storage)?
            .len();
        if size > MAX_DATABASE_BYTES {
            return Err(LimitError::InvalidState);
        }
        let mut connection = freshness::connect(&database).map_err(|_| LimitError::InvalidState)?;
        if store::never_created(&connection)? {
            // With a record, an empty database is a loss and not a first use.
            if recorded {
                return Err(LimitError::InvalidState);
            }
            let created = (|| {
                let transaction = connection.transaction()?;
                transaction.execute_batch(
                    "CREATE TABLE limits (
                        id INTEGER PRIMARY KEY CHECK(id=1), state BLOB NOT NULL,
                        digest BLOB NOT NULL
                    );
                    PRAGMA user_version=1;",
                )?;
                save(&transaction, &State::default())?;
                transaction.commit()
            })();
            created.map_err(|_| LimitError::Storage)?;
        }
        let state = load(&connection)?;
        if !recorded {
            // Persist the new directory entry before the record can name it.
            freshness::sync(&directory)?;
            write_record(profile)?;
        }
        let mut limiter = Self {
            connection,
            _lock: lock,
            clock,
            policy,
            state,
            poisoned: false,
        };
        limiter.update(|state, policy| {
            state.close(policy);
            Ok(())
        })?;
        Ok(limiter)
    }

    /// Counts the elapsed time, applies `step` and commits both. A `step` which refuses must not
    /// have changed anything; the time counted is committed all the same.
    fn update<T>(
        &mut self,
        step: impl FnOnce(&mut State, &Policy) -> Result<T, LimitError>,
    ) -> Result<T, LimitError> {
        if self.poisoned {
            return Err(LimitError::Poisoned);
        }
        let now = self.clock.now_ms().ok_or(LimitError::Clock)?;
        let mut next = self.state.clone();
        next.advance(now, &self.policy);
        let result = step(&mut next, &self.policy);
        if next != self.state {
            if save(&self.connection, &next).is_err() {
                self.poisoned = true;
                return Err(LimitError::Storage);
            }
            self.state = next;
        }
        result
    }

    /// Whether a session with `candidate` may start now, and if not, for how long.
    pub fn check(&mut self, candidate: [u8; 32]) -> Result<(), LimitError> {
        self.update(|state, policy| state.allowed(&candidate, policy))
    }

    /// Opens the session of a new code; its lifetime starts here.
    pub fn start_session(&mut self, candidate: [u8; 32]) -> Result<(), LimitError> {
        self.update(|state, policy| {
            if state.session.is_some() {
                return Err(LimitError::SessionOpen);
            }
            state.allowed(&candidate, policy)?;
            state.session = Some(Session::new(candidate, 0));
            Ok(())
        })
    }

    /// Records one try of the code and returns its number, from 1. Only after success may the
    /// caller send or check anything which tells whether the code was right.
    pub fn record_attempt(&mut self) -> Result<u8, LimitError> {
        self.update(|state, policy| {
            let session = state.session.as_mut().ok_or(LimitError::NoSession)?;
            if session.pending {
                return Err(LimitError::AttemptPending);
            }
            if session.correct {
                return Err(LimitError::CodeUsed);
            }
            if session.expired
                || session.age_ms >= millis(policy.code_lifetime)
                || session.attempts >= policy.attempts_per_code
            {
                return Err(LimitError::CodeExpired);
            }
            session.attempts += 1;
            session.counted += 1;
            session.pending = true;
            Ok(session.attempts)
        })
    }

    /// The recorded attempt was wrong. Returns the tries left; at zero the session has ended.
    pub fn wrong_code(&mut self) -> Result<u8, LimitError> {
        self.update(|state, policy| {
            let session = state.pending_session()?;
            session.pending = false;
            let left = policy.attempts_per_code.saturating_sub(session.attempts);
            if left == 0 {
                state.close(policy);
            }
            Ok(left)
        })
    }

    /// The recorded attempt was right, so it does not count. Earlier wrong ones still do, unless
    /// [`Limiter::paired`] follows.
    pub fn correct_code(&mut self) -> Result<(), LimitError> {
        self.update(|state, _| {
            let session = state.pending_session()?;
            session.pending = false;
            session.correct = true;
            session.counted = session.counted.saturating_sub(1);
            Ok(())
        })
    }

    /// Pairing succeeded: the session ends and the candidate's failures are forgotten.
    pub fn paired(&mut self) -> Result<(), LimitError> {
        self.update(|state, _| {
            let session = state.session.ok_or(LimitError::NoSession)?;
            if !session.correct {
                return Err(LimitError::NotVerified);
            }
            state.candidates.remove(&session.candidate);
            state.session = None;
            Ok(())
        })
    }

    /// The session ends without pairing, for whatever reason. Does nothing if none is open, so it
    /// is safe on every path out; [`Limiter::check`] tells what delay follows.
    pub fn end_session(&mut self) -> Result<(), LimitError> {
        self.update(|state, policy| {
            state.close(policy);
            Ok(())
        })
    }
}
