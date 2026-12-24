//! Transactional metadata only; no clipboard text or private signing keys.
use super::*;
use crate::events::EventKey;
use rusqlite::{Connection, OpenFlags, params};
use std::{
    fs::{self, File},
    path::Path,
};
const MAX_SOURCES: usize = 1024;
pub(super) const DATABASE: &str = "admission.sqlite3";
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateError {
    Storage,
    InvalidState,
    WrongScope,
    Busy,
    InvalidDirectory,
    AlreadyExists,
    Missing,
    Poisoned,
    Admission(AdmissionError),
    SequenceExhausted,
}
impl StateError {
    pub fn message(self) -> &'static str {
        match self {
            Self::Storage => {
                "Durable state could not be committed; reopen and recover before continuing."
            }
            Self::InvalidState => "Durable state is corrupt or unsupported; it was not reset.",
            Self::WrongScope => {
                "Durable state belongs to another device/group or requires a fresh receiver session."
            }
            Self::Busy => "Another process holds the durable state lock.",
            Self::InvalidDirectory => "Durable state requires a private, non-symlink directory.",
            Self::AlreadyExists => "Durable state already exists; open it instead of initializing.",
            Self::Missing => {
                "Durable state is missing; recover it rather than silently resetting counters."
            }
            Self::Poisoned => {
                "Durable state is unavailable after a storage failure; reopen before continuing."
            }
            Self::Admission(_) => "Event admission or logical clock validation failed.",
            Self::SequenceExhausted => "The durable publication sequence is exhausted.",
        }
    }
}
/// One owner per dedicated directory. Initialize explicitly once; open never recreates state.
/// Successful decisions/reservations are committed before they become visible to the caller.
pub struct DurableAdmission {
    connection: Connection,
    _lock: File,
    state: Admission,
    sequence: u64,
    capacity: usize,
    poisoned: bool,
    /// The last recorded local event and the winner before it. Memory only.
    local: Option<(admission::Winner, Option<admission::Winner>)>,
}
impl DurableAdmission {
    pub fn initialize(
        directory: &Path,
        receiver: ReceiverSession,
        capacity: usize,
    ) -> Result<Self, StateError> {
        Self::initialize_locked(lock(directory)?, directory, receiver, capacity)
    }
    /// `lock` must be the value returned by [`lock`] for this same directory.
    pub(super) fn initialize_locked(
        lock: File,
        directory: &Path,
        receiver: ReceiverSession,
        capacity: usize,
    ) -> Result<Self, StateError> {
        #[cfg(all(test, feature = "clipboard"))]
        let _time_stands_still = scenario::writing();
        if capacity == 0 || capacity > MAX_SOURCES {
            return Err(StateError::InvalidState);
        }
        let path = directory.join(DATABASE);
        crate::private::create_new(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                StateError::AlreadyExists
            } else {
                StateError::Storage
            }
        })?;
        let connection = connect(&path)?;
        connection
            .execute_batch(
                "CREATE TABLE local (
                id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL,
                group_id BLOB NOT NULL, receiver BLOB NOT NULL, receiver_session BLOB NOT NULL,
                capacity INTEGER NOT NULL, sequence BLOB NOT NULL, clock BLOB NOT NULL,
                winner_clock BLOB, winner_source BLOB, winner_hash BLOB
            );
            CREATE TABLE sources (
                source BLOB PRIMARY KEY, membership BLOB NOT NULL, session BLOB NOT NULL,
                sequence BLOB NOT NULL, lamport BLOB NOT NULL
            );",
            )
            .map_err(|_| StateError::Storage)?;
        let mut store = Self {
            connection,
            _lock: lock,
            state: Admission::new(receiver, capacity, LamportClock::default()),
            sequence: 0,
            capacity,
            poisoned: false,
            local: None,
        };
        store.save(&store.state.clone(), 0, capacity)?;
        // Persist the new database directory entry as well as SQLite's EXTRA-sync transaction.
        #[cfg(unix)]
        File::open(directory)
            .and_then(|f| f.sync_all())
            .map_err(|_| StateError::Storage)?;
        Ok(store)
    }
    pub fn open(
        directory: &Path,
        receiver: ReceiverSession,
        capacity: usize,
    ) -> Result<Self, StateError> {
        Self::open_locked(lock(directory)?, directory, receiver, capacity)
    }
    /// `lock` must be the value returned by [`lock`] for this same directory.
    pub(super) fn open_locked(
        lock: File,
        directory: &Path,
        receiver: ReceiverSession,
        capacity: usize,
    ) -> Result<Self, StateError> {
        #[cfg(all(test, feature = "clipboard"))]
        let _time_stands_still = scenario::writing();
        let connection = connect(&existing_database(directory)?)?;
        let binding = receiver.binding;
        let saved = load(&connection, receiver, capacity)?;
        if saved.previous_session == binding.session.0 {
            return Err(StateError::WrongScope);
        }
        let mut store = Self {
            connection,
            _lock: lock,
            state: saved.state,
            sequence: saved.sequence,
            capacity,
            poisoned: false,
            local: None,
        };
        store.save(&store.state.clone(), store.sequence, capacity)?;
        Ok(store)
    }
    #[cfg(test)]
    pub(super) fn fail_writes_for_test(&self) {
        self.connection
            .execute_batch("PRAGMA query_only=ON")
            .unwrap();
    }
    pub(super) fn is_winner(&self, event: &VerifiedTextEvent<'_>) -> bool {
        self.state
            .winner
            .as_ref()
            .is_some_and(|w| w.order == event.order_key() && w.hash == event.envelope_hash())
    }
    pub(super) fn assess(
        &self,
        event: &VerifiedTextEvent<'_>,
        estimate: &ClockEstimate,
        now: u64,
    ) -> Result<Freshness, ClockError> {
        estimate.assess(event, &self.state.receiver, now)
    }
    pub fn clock(&self) -> u64 {
        self.state.clock()
    }
    pub fn winner_source(&self) -> Option<DeviceId> {
        self.state.winner_source()
    }
    pub fn winner_clock(&self) -> u64 {
        self.state.winner_clock()
    }
    pub fn winner_hash(&self) -> Option<[u8; 32]> {
        self.state.winner.as_ref().map(|winner| winner.hash)
    }
    pub fn winner_order(&self) -> Option<(u64, DeviceId)> {
        self.state.winner.as_ref().map(|winner| winner.order)
    }
    pub fn receiver(&self) -> &ReceiverSession {
        &self.state.receiver
    }
    /// See [`ReplayGuard::seen`].
    pub fn seen(&self, event: &EventKey, hash: &[u8; 32]) -> ReplayDecision {
        self.state.seen(event, hash)
    }
    fn healthy(&self) -> Result<(), StateError> {
        if self.poisoned {
            Err(StateError::Poisoned)
        } else {
            Ok(())
        }
    }
    /// Reserve before signing/sending. Crashes may leave gaps; reserved numbers are never reused.
    pub fn reserve_publication(&mut self) -> Result<(u64, u64), StateError> {
        self.healthy()?;
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or(StateError::SequenceExhausted)?;
        let mut next = self.state.clone();
        let clock = next.clock.tick().map_err(StateError::Admission)?;
        self.commit(next, sequence)?;
        Ok((sequence, clock))
    }
    /// Record a newly observed local copy after reserving/signing it, before network publication.
    /// A reservation alone has no clipboard contents and is not a selected local winner.
    /// Serialize reserve_publication -> sign -> record_local_event -> network publication.
    /// The caller must supply a new, ready local observation with its original timestamps/TTL.
    /// Interleaved admission invalidates an older reservation: re-evaluate the current local
    /// observation, reserve again and re-sign explicitly; never rewrite a signed clock here.
    pub fn record_local_event(&mut self, event: &VerifiedTextEvent<'_>) -> Result<(), StateError> {
        self.healthy()?;
        let c = event.context();
        let binding = self.state.receiver.binding;
        if event.source() != binding.receiver
            || c.group != binding.group
            || c.membership != binding.membership
            || c.session != binding.session
            || c.sequence != self.sequence
            || c.lamport != self.state.clock()
        {
            return Err(StateError::Admission(AdmissionError::Replay(
                EventError::InvalidContext,
            )));
        }
        if let Some(w) = &self.state.winner
            && w.order == event.order_key()
        {
            return if w.hash == event.envelope_hash() {
                Ok(())
            } else {
                Err(StateError::Admission(AdmissionError::ConflictingOrder))
            };
        }
        let mut next = self.state.clone();
        let winner = admission::Winner {
            order: event.order_key(),
            hash: event.envelope_hash(),
        };
        let previous = next.winner.replace(winner.clone());
        self.commit(next, self.sequence)?;
        self.local = Some((winner, previous));
        Ok(())
    }
    /// Give up the last recorded local event, which no peer has ever received:
    /// the winner before it is the newest value anyone shares. The caller vouches
    /// that it was not sent. The logical clock and the reserved sequence are kept,
    /// and peer events are compared exactly as before. Returns false, changing
    /// nothing, once another event has won.
    pub fn retract_unpublished(&mut self) -> Result<bool, StateError> {
        self.healthy()?;
        let Some((event, previous)) = self.local.take() else {
            return Ok(false);
        };
        let current = self.state.winner.as_ref();
        if current.is_none_or(|w| w.order != event.order || w.hash != event.hash) {
            return Ok(false);
        }
        let mut next = self.state.clone();
        next.winner = previous;
        self.commit(next, self.sequence)?;
        Ok(true)
    }
    pub fn activate_authenticated_source(
        &mut self,
        binding: SessionBinding,
    ) -> Result<(), StateError> {
        self.healthy()?;
        let mut next = self.state.clone();
        next.activate_authenticated_source(binding)
            .map_err(StateError::Admission)?;
        self.commit(next, self.sequence)
    }
    /// See [`Admission::rebind_membership`]. The receiver and all sources change in one commit.
    /// A local event signed before this can no longer be recorded; retract an unpublished one
    /// first.
    pub fn rebind_membership(
        &mut self,
        membership: [u8; 32],
        sources: &[SessionBinding],
    ) -> Result<(), StateError> {
        self.healthy()?;
        let mut next = self.state.clone();
        next.rebind_membership(membership, sources)
            .map_err(StateError::Admission)?;
        self.commit(next, self.sequence)
    }
    /// Persist an authenticated peer's handshake watermark before later reservations.
    pub fn observe_watermark(&mut self, watermark: u64) -> Result<(), StateError> {
        self.healthy()?;
        let mut next = self.state.clone();
        next.observe_watermark(watermark)
            .map_err(StateError::Admission)?;
        if next.clock() == self.state.clock() {
            return Ok(());
        }
        self.commit(next, self.sequence)
    }
    /// See [`Admission::forget_beyond`]. In one commit; the stored state is as valid as before.
    pub fn forget_beyond(&mut self, ceiling: u64) -> Result<(), StateError> {
        self.healthy()?;
        let mut next = self.state.clone();
        next.forget_beyond(ceiling, self.sequence);
        self.commit(next, self.sequence)?;
        self.local = None;
        Ok(())
    }
    pub fn admit(
        &mut self,
        event: &VerifiedTextEvent<'_>,
        estimate: &ClockEstimate,
        now_ms: u64,
    ) -> Result<AdmissionDecision, StateError> {
        self.healthy()?;
        let mut next = self.state.clone();
        let decision = next
            .admit(event, estimate, now_ms)
            .map_err(StateError::Admission)?;
        if matches!(
            decision,
            AdmissionDecision::WinnerSelected | AdmissionDecision::OlderCandidate
        ) {
            self.commit(next, self.sequence)?;
        }
        Ok(decision)
    }
    fn commit(&mut self, next: Admission, sequence: u64) -> Result<(), StateError> {
        let capacity = self.capacity;
        if let Err(e) = self.save(&next, sequence, capacity) {
            self.poisoned = true;
            return Err(e);
        }
        self.state = next;
        self.sequence = sequence;
        Ok(())
    }
    fn save(
        &mut self,
        state: &Admission,
        sequence: u64,
        capacity: usize,
    ) -> Result<(), StateError> {
        #[cfg(all(test, feature = "clipboard"))]
        let _time_stands_still = scenario::writing();
        save(&mut self.connection, state, sequence, capacity)
    }
}
fn save(
    connection: &mut Connection,
    state: &Admission,
    sequence: u64,
    capacity: usize,
) -> Result<(), StateError> {
    let tx = connection.transaction().map_err(|_| StateError::Storage)?;
    let binding = state.receiver.binding;
    let (wc, ws, wh) = match &state.winner {
        Some(w) => (
            Some(w.order.0.to_be_bytes().to_vec()),
            Some(w.order.1.0.to_vec()),
            Some(w.hash.to_vec()),
        ),
        None => (None, None, None),
    };
    tx.execute(
        "INSERT OR REPLACE INTO local VALUES (1,1,?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![
            binding.group.as_slice(),
            binding.receiver.0.as_slice(),
            binding.session.0.as_slice(),
            capacity as u32,
            sequence.to_be_bytes().as_slice(),
            state.clock().to_be_bytes().as_slice(),
            wc,
            ws,
            wh
        ],
    )
    .map_err(|_| StateError::Storage)?;
    tx.execute("DELETE FROM sources", [])
        .map_err(|_| StateError::Storage)?;
    for (binding, sequence, lamport) in state.replay.watermarks() {
        tx.execute(
            "INSERT INTO sources VALUES (?1,?2,?3,?4,?5)",
            params![
                binding.source.0.as_slice(),
                binding.membership.as_slice(),
                binding.session.0.as_slice(),
                sequence.to_be_bytes().as_slice(),
                lamport.to_be_bytes().as_slice()
            ],
        )
        .map_err(|_| StateError::Storage)?;
    }
    tx.commit().map_err(|_| StateError::Storage)?;
    Ok(())
}
struct Saved {
    state: Admission,
    sequence: u64,
    previous_session: [u8; 16],
}
/// Validate every stored value without writing anything.
fn load(
    connection: &Connection,
    receiver: ReceiverSession,
    capacity: usize,
) -> Result<Saved, StateError> {
    if capacity == 0 || capacity > MAX_SOURCES {
        return Err(StateError::InvalidState);
    }
    let integrity: String = connection
        .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
        .map_err(|_| StateError::InvalidState)?;
    if integrity != "ok" {
        return Err(StateError::InvalidState);
    }
    let mut statement = connection
        .prepare(
            "SELECT version,group_id,receiver,receiver_session,capacity,sequence,clock,
                winner_clock,winner_source,winner_hash FROM local WHERE id=1",
        )
        .map_err(|_| StateError::InvalidState)?;
    let mut rows = statement.query([]).map_err(|_| StateError::InvalidState)?;
    let row = rows
        .next()
        .map_err(|_| StateError::InvalidState)?
        .ok_or(StateError::InvalidState)?;
    let version: i64 = row.get(0).map_err(|_| StateError::InvalidState)?;
    let group = blob::<32>(row, 1)?;
    let device = blob::<32>(row, 2)?;
    let previous_session = blob::<16>(row, 3)?;
    let saved_capacity: u32 = row.get(4).map_err(|_| StateError::InvalidState)?;
    if version != 1 || saved_capacity as usize != capacity {
        return Err(StateError::InvalidState);
    }
    if group != receiver.binding.group || device != receiver.binding.receiver.0 {
        return Err(StateError::WrongScope);
    }
    let sequence = u64::from_be_bytes(blob(row, 5)?);
    let clock = u64::from_be_bytes(blob(row, 6)?);
    let mut state = Admission::new(receiver, capacity, LamportClock::from_watermark(clock));
    let winner_clock = optional_blob::<8>(row, 7)?;
    let winner_source = optional_blob::<32>(row, 8)?;
    let winner_hash = optional_blob::<32>(row, 9)?;
    match (winner_clock, winner_source, winner_hash) {
        (None, None, None) => {}
        (Some(c), Some(source), Some(hash)) => {
            let c = u64::from_be_bytes(c);
            // A local copy is selected at its reserved clock; remote admission
            // increments beyond the remote winner. Both equal and lower are valid.
            if c == 0 || c > clock {
                return Err(StateError::InvalidState);
            }
            state.winner = Some(admission::Winner {
                order: (c, DeviceId(source)),
                hash,
            });
        }
        _ => return Err(StateError::InvalidState),
    }
    drop(rows);
    drop(statement);
    if sequence > clock {
        return Err(StateError::InvalidState);
    }
    let mut statement = connection
        .prepare("SELECT source,membership,session,sequence,lamport FROM sources LIMIT 1025")
        .map_err(|_| StateError::InvalidState)?;
    let mut rows = statement.query([]).map_err(|_| StateError::InvalidState)?;
    while let Some(row) = rows.next().map_err(|_| StateError::InvalidState)? {
        let source = DeviceId(blob(row, 0)?);
        let membership = blob(row, 1)?;
        let session = SessionId(blob(row, 2)?);
        let seq = u64::from_be_bytes(blob(row, 3)?);
        let lamport = u64::from_be_bytes(blob(row, 4)?);
        if (lamport >= clock && lamport != 0) || (seq != 0 && lamport == 0) {
            return Err(StateError::InvalidState);
        }
        state
            .replay
            .restore_watermark(
                SessionBinding {
                    group,
                    membership,
                    source,
                    session,
                },
                seq,
                lamport,
            )
            .map_err(|_| StateError::InvalidState)?;
    }
    drop(rows);
    drop(statement);
    Ok(Saved {
        state,
        sequence,
        previous_session,
    })
}
/// The database must already be a regular file; it is never created here.
fn existing_database(directory: &Path) -> Result<std::path::PathBuf, StateError> {
    let path = directory.join(DATABASE);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(StateError::Missing),
        Ok(m) if m.file_type().is_file() && crate::private::windows_acl_allows(&path, false) => {
            Ok(path)
        }
        _ => Err(StateError::InvalidState),
    }
}
/// Stored Lamport clock after full validation. A writable connection rolls back an
/// interrupted transaction; a read-only one never changes the directory.
pub(super) fn stored_clock(
    directory: &Path,
    receiver: ReceiverSession,
    capacity: usize,
    read_only: bool,
) -> Result<u64, StateError> {
    let path = existing_database(directory)?;
    let connection = if read_only {
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| StateError::Storage)?;
        connection
            .execute_batch("PRAGMA trusted_schema=OFF;")
            .map_err(|_| StateError::Storage)?;
        connection
    } else {
        connect(&path)?
    };
    Ok(load(&connection, receiver, capacity)?.state.clock())
}
/// See [`Admission::forget_beyond`]. Done before a session exists, so that already its first hello
/// states a plausible clock. The caller holds the lock.
pub(super) fn lower_stored_clock(
    directory: &Path,
    receiver: ReceiverSession,
    capacity: usize,
    ceiling: u64,
) -> Result<u64, StateError> {
    let mut connection = connect(&existing_database(directory)?)?;
    let Saved {
        mut state,
        sequence,
        ..
    } = load(&connection, receiver, capacity)?;
    state.forget_beyond(ceiling, sequence);
    save(&mut connection, &state, sequence, capacity)?;
    Ok(state.clock())
}
fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], StateError> {
    bytes.try_into().map_err(|_| StateError::InvalidState)
}
fn blob<const N: usize>(row: &rusqlite::Row<'_>, column: usize) -> Result<[u8; N], StateError> {
    let b = row.get_ref(column).map_err(|_| StateError::InvalidState)?;
    array(b.as_blob().map_err(|_| StateError::InvalidState)?)
}
fn optional_blob<const N: usize>(
    row: &rusqlite::Row<'_>,
    column: usize,
) -> Result<Option<[u8; N]>, StateError> {
    match row.get_ref(column).map_err(|_| StateError::InvalidState)? {
        rusqlite::types::ValueRef::Null => Ok(None),
        rusqlite::types::ValueRef::Blob(bytes) => Ok(Some(array(bytes)?)),
        _ => Err(StateError::InvalidState),
    }
}
pub(crate) fn connect(path: &Path) -> Result<Connection, StateError> {
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| StateError::Storage)?;
    connection
        .execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA synchronous=EXTRA; PRAGMA trusted_schema=OFF; PRAGMA fullfsync=ON;",
        )
        .map_err(|_| StateError::Storage)?;
    Ok(connection)
}
/// Owner-only, non-symlink directory.
pub(crate) fn private_directory(directory: &Path) -> Result<(), StateError> {
    let metadata = fs::symlink_metadata(directory).map_err(|_| StateError::InvalidDirectory)?;
    if !metadata.file_type().is_dir() {
        return Err(StateError::InvalidDirectory);
    }
    if !crate::private::is_private(directory, &metadata) {
        return Err(StateError::InvalidDirectory);
    }
    Ok(())
}
pub(super) const LOCK_FILE: &str = "admission.lock";
pub(super) fn lock(directory: &Path) -> Result<File, StateError> {
    lock_file(directory, LOCK_FILE)
}
/// Exclusive advisory lock on `name` in a private directory, held until the file is dropped.
pub(crate) fn lock_file(directory: &Path, name: &str) -> Result<File, StateError> {
    lock_with(directory, name, File::try_lock)
}
/// Marks a profile as in use by a clipboard session, until the file is dropped. A group session
/// is alone; sessions with approved peers only exclude a group session, not each other.
#[cfg(feature = "clipboard")]
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
pub(crate) fn lock_runtime(profile: &Path, group: bool) -> Result<File, StateError> {
    let mode = if group {
        File::try_lock
    } else {
        File::try_lock_shared
    };
    lock_with(profile, "runtime.lock", mode)
}
fn lock_with(
    directory: &Path,
    name: &str,
    mode: fn(&File) -> Result<(), fs::TryLockError>,
) -> Result<File, StateError> {
    private_directory(directory)?;
    let path = directory.join(name);
    if fs::symlink_metadata(&path).is_ok_and(|m| !m.file_type().is_file()) {
        return Err(StateError::InvalidDirectory);
    }
    let file = crate::private::open_lock(&path, true).map_err(|_| StateError::Storage)?;
    mode(&file).map_err(|e| match e {
        fs::TryLockError::WouldBlock => StateError::Busy,
        _ => StateError::Storage,
    })?;
    Ok(file)
}
#[cfg(test)]
mod tests;

/// Uses only temporary metadata and synthetic identities; never opens the user's state/store.
pub fn probe() -> Result<String, StateError> {
    let directory = tempfile::tempdir().map_err(|_| StateError::Storage)?;
    crate::private::restrict(directory.path()).map_err(|_| StateError::Storage)?;
    let receiver = DeviceIdentity::generate()
        .map_err(|_| StateError::Storage)?
        .id();
    let binding = ReceiverBinding {
        group: [1; 32],
        membership: [2; 32],
        receiver,
        session: SessionId::random().map_err(|_| StateError::Storage)?,
    };
    let gate = |binding| {
        ReceiverSession::after_authenticated_handshake(binding, 0, 30_000)
            .map_err(|_| StateError::InvalidState)
    };
    let mut state = DurableAdmission::initialize(directory.path(), gate(binding)?, 2)?;
    if state.reserve_publication()? != (1, 1) {
        return Err(StateError::InvalidState);
    }
    drop(state);
    let restarted = ReceiverBinding {
        session: SessionId::random().map_err(|_| StateError::Storage)?,
        ..binding
    };
    let mut state = DurableAdmission::open(directory.path(), gate(restarted)?, 2)?;
    if state.reserve_publication()? != (2, 2) {
        return Err(StateError::InvalidState);
    }
    Ok("Temporary durable state reopened. Publication sequence and Lamport reservations survived restart. No clipboard text or private keys stored.".into())
}
