//! Durable admission location for one approved pair of device keys, or for one membership group.
//! Metadata only.
//!
//! `<profile>/state/<group>/` holds the database. `<profile>/peers/<group>.state`
//! records, beside the peer approval, that it was created, so that a lost database
//! is never mistaken for first use and silently restarted from zero.
use super::{
    durable::{self, DATABASE, LOCK_FILE},
    *,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
/// Replay sources per database. It is stored and must match on every open, so it
/// is not the current peer count of one: later group members fit without a
/// migration. It stays small because every commit rewrites all source rows.
pub const ADMISSION_CAPACITY: usize = 64;
const RECORD_MAGIC: &[u8; 5] = b"OCAS\x01";
/// The same for a group, which the record then names instead of a peer key.
const GROUP_RECORD_MAGIC: &[u8; 5] = b"OCGS\x01";
const RECORD_BYTES: usize = 5 + 32 + 32;

/// Order-independent identifier of two device keys; the signed event group of a
/// pair pilot. Both values hashed here are public.
pub fn pair_group(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let mut keys = [a, b];
    keys.sort();
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    digest.update(b"our-clipboard/ssh-pilot-pair/v1\0");
    for key in keys {
        digest.update(&key);
    }
    let mut group = [0; 32];
    group.copy_from_slice(digest.finish().as_ref());
    group
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerStateStatus {
    /// Never created; the first authenticated session creates it.
    Absent,
    Present,
    /// An interrupted write exists. Only a launch may roll it back, so the
    /// content was not validated.
    RecoveryPending,
}

struct Scope {
    owner: [u8; 32],
    magic: &'static [u8; 5],
    /// The peer key, or the group ID.
    subject: [u8; 32],
    group: [u8; 32],
    directory: PathBuf,
    peers: PathBuf,
    record: PathBuf,
}
impl Scope {
    fn new(profile: &Path, owner: [u8; 32], peer: [u8; 32]) -> Self {
        Self::with(profile, owner, RECORD_MAGIC, peer, pair_group(owner, peer))
    }
    fn of_group(profile: &Path, owner: [u8; 32], group: [u8; 32]) -> Self {
        Self::with(profile, owner, GROUP_RECORD_MAGIC, group, group)
    }
    fn with(
        profile: &Path,
        owner: [u8; 32],
        magic: &'static [u8; 5],
        subject: [u8; 32],
        group: [u8; 32],
    ) -> Self {
        let id = Self::id(group);
        Self {
            owner,
            magic,
            subject,
            group,
            directory: profile.join("state").join(&id),
            peers: profile.join("peers"),
            record: profile.join("peers").join(format!("{id}.state")),
        }
    }
    fn id(group: [u8; 32]) -> String {
        group.iter().map(|b| format!("{b:02x}")).collect()
    }
    /// Whether creation was recorded. Any other content fails closed.
    fn recorded(&self) -> Result<bool, StateError> {
        match fs::symlink_metadata(&self.record) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Ok(m) if m.file_type().is_file() => {}
            _ => return Err(StateError::InvalidState),
        }
        let mut bytes = Vec::new();
        crate::private::open(&self.record)
            .map_err(|_| StateError::Storage)?
            .take(RECORD_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| StateError::Storage)?;
        if bytes.len() != RECORD_BYTES || &bytes[..5] != self.magic {
            return Err(StateError::InvalidState);
        }
        if bytes[5..37] != self.owner || bytes[37..] != self.subject {
            return Err(StateError::WrongScope);
        }
        Ok(true)
    }
    fn save_record(&self) -> Result<(), StateError> {
        let mut file = crate::private::temp_in(&self.peers).map_err(|_| StateError::Storage)?;
        file.write_all(self.magic)
            .and_then(|_| file.write_all(&self.owner))
            .and_then(|_| file.write_all(&self.subject))
            .and_then(|_| file.as_file().sync_all())
            .map_err(|_| StateError::Storage)?;
        file.persist_noclobber(&self.record)
            .map_err(|_| StateError::Storage)?;
        sync(&self.peers)
    }
    fn exists(&self, path: &Path) -> Result<bool, StateError> {
        match fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(StateError::Storage),
        }
    }
    /// The database session is irrelevant for validation, and nobody else ever uses it.
    fn receiver(&self) -> Result<ReceiverSession, StateError> {
        ReceiverSession::after_authenticated_handshake(
            ReceiverBinding {
                group: self.group,
                membership: [0; 32],
                receiver: DeviceId::from_public_key(&self.owner),
                session: SessionId([0; 16]),
            },
            0,
            1,
        )
        .map_err(|_| StateError::InvalidState)
    }
    fn clock(&self, read_only: bool) -> Result<u64, StateError> {
        let receiver = self.receiver()?;
        durable::stored_clock(&self.directory, receiver, ADMISSION_CAPACITY, read_only)
    }
}

pub(crate) fn sync(directory: &Path) -> Result<(), StateError> {
    #[cfg(unix)]
    File::open(directory)
        .and_then(|d| d.sync_all())
        .map_err(|_| StateError::Storage)?;
    #[cfg(not(unix))]
    let _ = directory;
    Ok(())
}
pub(crate) fn create_private(directory: &Path) -> Result<(), StateError> {
    match crate::private::create_directory(directory) {
        Ok(()) => sync(directory.parent().ok_or(StateError::InvalidDirectory)?)?,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(StateError::Storage),
    }
    durable::private_directory(directory)
}

/// Exclusive ownership of the state of one pair or group, held from before the handshake so
/// that the hello can carry the stored clock and a second process is refused.
pub struct PeerState {
    scope: Scope,
    lock: File,
    clock: u64,
    create: bool,
    recorded: bool,
}
impl PeerState {
    /// `profile` is the existing private identity profile directory. Creates only
    /// directories and the lock file, never counters.
    pub fn acquire(profile: &Path, owner: [u8; 32], peer: [u8; 32]) -> Result<Self, StateError> {
        Self::acquire_scope(profile, Scope::new(profile, owner, peer))
    }
    /// The same for all members of a group together, whose sessions share one order.
    pub fn acquire_group(
        profile: &Path,
        owner: [u8; 32],
        group: [u8; 32],
    ) -> Result<Self, StateError> {
        Self::acquire_scope(profile, Scope::of_group(profile, owner, group))
    }
    fn acquire_scope(profile: &Path, scope: Scope) -> Result<Self, StateError> {
        durable::private_directory(profile)?;
        create_private(&scope.peers)?;
        if scope.recorded()? && !scope.exists(&scope.directory.join(DATABASE))? {
            // A concurrent creator writes the database before the record.
            return Err(StateError::Missing);
        }
        create_private(&profile.join("state"))?;
        create_private(&scope.directory)?;
        let lock = durable::lock(&scope.directory)?;
        let recorded = scope.recorded()?;
        let create = !scope.exists(&scope.directory.join(DATABASE))?;
        if create && recorded {
            return Err(StateError::Missing);
        }
        let clock = if create { 0 } else { scope.clock(false)? };
        Ok(Self {
            scope,
            lock,
            clock,
            create,
            recorded,
        })
    }
    /// Stored Lamport clock, advertised in the first hello.
    pub fn watermark(&self) -> u64 {
        self.clock
    }
    /// Lower a stored clock which cannot be right by this computer's date. To be called before each
    /// hello: two devices which both state such a clock would otherwise refuse each other, and
    /// never start the session in which each would lower its own. Returns whether it was lowered.
    pub fn check_date(&mut self, wall: &WallClock) -> Result<bool, StateError> {
        if wall.reach(self.clock) != Reach::Beyond {
            return Ok(false);
        }
        self.clock = durable::lower_stored_clock(
            &self.scope.directory,
            self.scope.receiver()?,
            ADMISSION_CAPACITY,
            wall.ceiling(),
        )?;
        Ok(true)
    }
    /// Start a new receiver session. Creation is recorded only after the database
    /// is durable; a database left without a record by a crash is adopted.
    pub fn open(self, receiver: ReceiverSession) -> Result<DurableAdmission, StateError> {
        let binding = receiver.binding;
        if binding.group != self.scope.group
            || binding.receiver != DeviceId::from_public_key(&self.scope.owner)
        {
            return Err(StateError::WrongScope);
        }
        let open = if self.create {
            DurableAdmission::initialize_locked
        } else {
            DurableAdmission::open_locked
        };
        let state = open(
            self.lock,
            &self.scope.directory,
            receiver,
            ADMISSION_CAPACITY,
        )?;
        if !self.recorded {
            self.scope.save_record()?;
        }
        Ok(state)
    }
    /// Read-only report: creates, repairs and rolls back nothing.
    pub fn inspect(
        profile: &Path,
        owner: [u8; 32],
        peer: [u8; 32],
    ) -> Result<PeerStateStatus, StateError> {
        Self::inspect_scope(profile, Scope::new(profile, owner, peer))
    }
    /// The same for the state of a group.
    pub fn inspect_group(
        profile: &Path,
        owner: [u8; 32],
        group: [u8; 32],
    ) -> Result<PeerStateStatus, StateError> {
        Self::inspect_scope(profile, Scope::of_group(profile, owner, group))
    }
    fn inspect_scope(profile: &Path, scope: Scope) -> Result<PeerStateStatus, StateError> {
        durable::private_directory(profile)?;
        let recorded = scope.recorded()?;
        let state = profile.join("state");
        for directory in [&state, &scope.directory] {
            if !scope.exists(directory)? {
                return if recorded {
                    Err(StateError::Missing)
                } else {
                    Ok(PeerStateStatus::Absent)
                };
            }
            durable::private_directory(directory)?;
        }
        // Probe an existing lock without creating one.
        let lock_path = scope.directory.join(LOCK_FILE);
        let _lock = if scope.exists(&lock_path)? {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(lock_path)
                .map_err(|_| StateError::Storage)?;
            file.try_lock().map_err(|e| match e {
                std::fs::TryLockError::WouldBlock => StateError::Busy,
                _ => StateError::Storage,
            })?;
            Some(file)
        } else {
            None
        };
        if !scope.exists(&scope.directory.join(DATABASE))? {
            return if recorded {
                Err(StateError::Missing)
            } else {
                Ok(PeerStateStatus::Absent)
            };
        }
        if scope.exists(&scope.directory.join(format!("{DATABASE}-journal")))? {
            return Ok(PeerStateStatus::RecoveryPending);
        }
        scope.clock(true)?;
        Ok(PeerStateStatus::Present)
    }
    /// Directory and record name of a pair, for deliberate manual reset.
    pub fn identifier(owner: [u8; 32], peer: [u8; 32]) -> String {
        Scope::id(pair_group(owner, peer))
    }
}
#[cfg(test)]
mod tests;
