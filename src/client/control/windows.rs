//! The Windows endpoint of the control channel: a named pipe in the local pipe namespace.
use super::{
    Control,
    wire::{Answer, MAX_ANSWER, MAX_REQUEST, Reason, Request},
};
use crate::freshness::{StateError, lock_file};
use std::{
    fmt::Write as _,
    fs::{self, File},
    io::{self, ErrorKind},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::null_mut,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY,
        ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
        WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::SECURITY_ATTRIBUTES,
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
    },
    System::{
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
            GetNamedPipeServerProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_TYPE_BYTE, PIPE_WAIT,
        },
        Threading::{CreateEventW, ResetEvent, WaitForSingleObject},
    },
};

const LOCK: &str = "control.lock";
const PIPE_PREFIX: &str = r"\\.\pipe\our-clipboard-control-";
/// Whole time of one connection at the endpoint, however its bytes are spread.
pub(super) const CONNECTION: Duration = Duration::from_millis(500);
/// A caller may have to wait for a few others.
const CALL: Duration = Duration::from_secs(5);
/// How soon the endpoint notices that the client ends.
const SHUTDOWN_POLL: Duration = Duration::from_millis(200);
/// Larger than the longest request or answer, so a write does not wait for a reader.
const BUFFER: u32 = 8192;

const DIRECTORY: &str = "The profile directory is not safe for the control pipe: it must be a real directory which belongs to you and is closed to others. Nothing was started or changed.";
const IN_USE: &str = "Another client already uses this profile.";
const FAILED: &str = "The control pipe could not be created safely; nothing was started.";
const MISSING: &str = "This identity profile does not exist here.";
const UNTRUSTED: &str =
    "The profile directory does not belong to you or is open to others; the client was not asked.";
const NO_ANSWER: &str =
    "The client did not answer; it may be busy, suspended or ending. Try again.";
const UNREACHABLE: &str = "A client seems to hold this profile, but its control pipe cannot be reached. It may be starting, ending or suspended; then restart the client.";
const OTHER_USER: &str = "The control pipe is not served by your user; nothing was sent.";
const USED: &str = "The control pipe could not be used.";
const UNKNOWN: &str = "The client answered in an unknown way; it may be another version.";

/// The local pipe name of the profile directory. A canonical path hashes to a fixed name, and
/// the owner-only descriptor on the pipe keeps other users out even if they guess it.
fn pipe_name(directory: &Path) -> io::Result<Vec<u16>> {
    let canonical = fs::canonicalize(directory)?;
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    for unit in canonical.as_os_str().encode_wide() {
        hash.update(&unit.to_le_bytes());
    }
    let digest = hash.finish();
    let mut name = String::from(PIPE_PREFIX);
    for byte in digest.as_ref() {
        write!(name, "{byte:02x}").expect("writing to String cannot fail");
    }
    let mut units: Vec<u16> = name.encode_utf16().collect();
    units.push(0);
    Ok(units)
}
/// The lock of the one client of a profile. A command which finds no working pipe also holds it
/// for a moment ([`unused`]), so a busy lock is asked for again before it counts.
fn claim(directory: &Path) -> Result<File, &'static str> {
    let until = Instant::now() + Duration::from_millis(200);
    loop {
        match lock_file(directory, LOCK) {
            Ok(lock) => return Ok(lock),
            Err(StateError::Busy) if Instant::now() < until => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(StateError::Busy) => return Err(IN_USE),
            Err(StateError::InvalidDirectory) => return Err(DIRECTORY),
            Err(_) => return Err(FAILED),
        }
    }
}
/// Whether surely no client holds the profile, whatever its pipe looks like. Creates nothing.
fn unused(directory: &Path) -> bool {
    match crate::private::open_lock(&directory.join(LOCK), false) {
        // Commands do not exclude each other.
        Ok(lock) => lock.try_lock_shared().is_ok(),
        Err(e) => e.kind() == ErrorKind::NotFound,
    }
}
fn create_pipe(name: &[u16]) -> io::Result<OwnedHandle> {
    crate::private::with_owner_only_security(false, |attributes: &SECURITY_ATTRIBUTES| {
        // SAFETY: the name is NUL-terminated, and the attributes and the descriptor they point
        // to live for the whole call.
        let handle = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                BUFFER,
                BUFFER,
                0,
                attributes,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a new valid handle that nothing else owns.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    })
}
fn open_pipe(name: &[u16]) -> io::Result<OwnedHandle> {
    // SAFETY: the name is NUL-terminated. No security attributes are passed, and
    // IDENTIFICATION stops the server from impersonating this caller.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new valid handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// An event for overlapped I/O on one pipe handle. It is manual-reset and reset before each
/// operation, so a completion never belongs to the previous operation.
struct WaitEvent(OwnedHandle);
impl WaitEvent {
    fn new() -> io::Result<Self> {
        // SAFETY: the call takes plain scalar and null arguments and returns a new handle.
        let handle = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the call succeeded, so this is a new handle that we own.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(handle) }))
    }
    fn reset(&self) -> io::Result<()> {
        // SAFETY: the event handle is open.
        if unsafe { ResetEvent(self.handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    fn handle(&self) -> HANDLE {
        self.0.as_raw_handle()
    }
}
/// Time left until `deadline` in milliseconds for a wait, at least one.
fn wait_millis(deadline: Instant) -> io::Result<u32> {
    let left = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| io::Error::from(ErrorKind::TimedOut))?;
    let millis = left.as_millis();
    Ok(if millis == 0 {
        1
    } else {
        u32::try_from(millis).unwrap_or(u32::MAX)
    })
}
/// Cancel a pending operation and wait until the system is done with its `OVERLAPPED`.
/// # Safety
/// `overlapped` must be the structure of an operation started on `handle` which may still be
/// pending, and must stay at its address until this returns.
unsafe fn cancel(handle: HANDLE, overlapped: &OVERLAPPED) {
    // SAFETY: the caller promises that `overlapped` belongs to a pending operation on `handle`.
    unsafe {
        CancelIoEx(handle, overlapped);
        let mut count = 0_u32;
        GetOverlappedResult(handle, overlapped, &mut count, 1);
    }
}
/// Start one overlapped operation and wait for it until `deadline`. It returns the number of
/// bytes transferred, or `TimedOut` after cancelling the operation.
fn overlapped(
    handle: HANDLE,
    event: &WaitEvent,
    deadline: Instant,
    start: impl FnOnce(*mut OVERLAPPED) -> windows_sys::core::BOOL,
) -> io::Result<u32> {
    event.reset()?;
    let mut overlapped = OVERLAPPED {
        hEvent: event.handle(),
        ..OVERLAPPED::default()
    };
    let started = start(&mut overlapped);
    if started != 0 {
        let mut count = 0_u32;
        // SAFETY: the operation completed synchronously and `overlapped` is still valid.
        if unsafe { GetOverlappedResult(handle, &overlapped, &mut count, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(count);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
        return Err(error);
    }
    loop {
        let millis = match wait_millis(deadline) {
            Ok(millis) => millis,
            Err(error) => {
                // SAFETY: the operation is pending on this stack structure.
                unsafe { cancel(handle, &overlapped) };
                return Err(error);
            }
        };
        // SAFETY: the event handle is open and `overlapped` is pending on `handle`.
        let wait = unsafe { WaitForSingleObject(event.handle(), millis) };
        if wait == WAIT_OBJECT_0 {
            let mut count = 0_u32;
            // SAFETY: the event signalled completion of this operation.
            if unsafe { GetOverlappedResult(handle, &overlapped, &mut count, 0) } != 0 {
                return Ok(count);
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32) {
                return Err(ErrorKind::TimedOut.into());
            }
            return Err(error);
        }
        if wait == WAIT_TIMEOUT {
            if Instant::now() < deadline {
                continue;
            }
            // SAFETY: the operation is pending on this stack structure.
            unsafe { cancel(handle, &overlapped) };
            return Err(ErrorKind::TimedOut.into());
        }
        if wait == WAIT_FAILED {
            let error = io::Error::last_os_error();
            // SAFETY: the operation is pending on this stack structure.
            unsafe { cancel(handle, &overlapped) };
            return Err(error);
        }
    }
}
/// Wait for a client to connect to the listening pipe, or for the endpoint to end.
/// True when a client connected.
fn connect(pipe: HANDLE, event: &WaitEvent, ended: &AtomicBool) -> io::Result<bool> {
    event.reset()?;
    let mut overlapped = OVERLAPPED {
        hEvent: event.handle(),
        ..OVERLAPPED::default()
    };
    // SAFETY: the pipe handle is open and `overlapped` is a live, writable structure.
    let connected = unsafe { ConnectNamedPipe(pipe, &mut overlapped) };
    if connected != 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(code) if code == ERROR_PIPE_CONNECTED as i32 => return Ok(true),
        Some(code) if code == ERROR_IO_PENDING as i32 => {}
        _ => return Err(error),
    }
    loop {
        if ended.load(Ordering::Relaxed) {
            // SAFETY: `overlapped` belongs to the pending connection.
            unsafe { cancel(pipe, &overlapped) };
            return Ok(false);
        }
        // SAFETY: the pipe handle and the event are open.
        let wait = unsafe { WaitForSingleObject(event.handle(), SHUTDOWN_POLL.as_millis() as u32) };
        if wait == WAIT_OBJECT_0 {
            let mut count = 0_u32;
            // SAFETY: the event signalled completion of the connection.
            if unsafe { GetOverlappedResult(pipe, &overlapped, &mut count, 0) } != 0 {
                return Ok(true);
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32) {
                return Ok(false);
            }
            return Err(error);
        }
        if wait == WAIT_FAILED {
            let error = io::Error::last_os_error();
            // SAFETY: the connection is still pending on this stack structure.
            unsafe { cancel(pipe, &overlapped) };
            return Err(error);
        }
    }
}
/// Exactly one line of at most `limit` bytes, without its newline, within `deadline`.
fn read_line(
    handle: HANDLE,
    event: &WaitEvent,
    limit: usize,
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    let mut line = vec![0_u8; limit];
    let mut length = 0;
    loop {
        let room =
            u32::try_from(limit - length).map_err(|_| io::Error::from(ErrorKind::InvalidData))?;
        let buffer = line.as_mut_ptr();
        // SAFETY: `buffer` points to the unwritten part of `line`, which has `room` bytes.
        let count = overlapped(handle, event, deadline, |overlapped| unsafe {
            ReadFile(handle, buffer.add(length), room, null_mut(), overlapped)
        })? as usize;
        if count == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        length += count;
        match line[..length].iter().position(|byte| *byte == b'\n') {
            Some(end) if end + 1 == length => {
                line.truncate(end);
                return Ok(line);
            }
            // More after the line, or no end within the limit.
            Some(_) => return Err(ErrorKind::InvalidData.into()),
            None if length == limit => return Err(ErrorKind::InvalidData.into()),
            None => {}
        }
    }
}
fn write_all(
    handle: HANDLE,
    event: &WaitEvent,
    mut bytes: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    while !bytes.is_empty() {
        let count = overlapped(handle, event, deadline, |overlapped| unsafe {
            // SAFETY: `bytes` is a live slice of exactly the stated length for this call.
            WriteFile(
                handle,
                bytes.as_ptr(),
                u32::try_from(bytes.len()).unwrap_or(u32::MAX),
                null_mut(),
                overlapped,
            )
        })? as usize;
        if count == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        bytes = &bytes[count..];
    }
    Ok(())
}
/// Drain what the caller sent beyond its request until it closes its end or the deadline.
/// This lets the answer be read before `DisconnectNamedPipe` discards anything unread.
fn wait_for_close(pipe: HANDLE, event: &WaitEvent, deadline: Instant) {
    let mut scratch = [0_u8; 64];
    while Instant::now() < deadline {
        let buffer = scratch.as_mut_ptr();
        // SAFETY: `scratch` is writable for its whole length.
        let outcome = overlapped(pipe, event, deadline, |overlapped| unsafe {
            ReadFile(pipe, buffer, scratch.len() as u32, null_mut(), overlapped)
        });
        match outcome {
            Ok(count) if count > 0 => {}
            _ => return,
        }
    }
}

/// The profile as held by a running client. Dropping it stops the pipe and frees the profile.
pub(in crate::client) struct Endpoint {
    /// Dropped before the lock, so the pipe goes away first.
    _listening: Listening,
    /// Released last.
    _lock: File,
}
struct Listening {
    _pipe: Arc<OwnedHandle>,
    ended: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}
impl Drop for Listening {
    fn drop(&mut self) {
        self.ended.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
impl Endpoint {
    /// Claim an existing profile directory. Fails if another client runs or the directory is
    /// not a private directory of this user.
    pub fn open(directory: &Path, control: Control) -> Result<Self, &'static str> {
        let lock = claim(directory)?;
        let name = pipe_name(directory).map_err(|_| DIRECTORY)?;
        let pipe = Arc::new(create_pipe(&name).map_err(|_| FAILED)?);
        let ended = Arc::new(AtomicBool::new(false));
        let stop = ended.clone();
        let serving = pipe.clone();
        let thread = thread::Builder::new()
            .name("control".into())
            .spawn(move || serve(&serving, &control, &stop))
            .map_err(|_| FAILED)?;
        Ok(Self {
            _listening: Listening {
                _pipe: pipe,
                ended,
                thread: Some(thread),
            },
            _lock: lock,
        })
    }
}
/// One caller at a time; a second is refused as busy by the single pipe instance.
fn serve(pipe: &OwnedHandle, control: &Control, ended: &AtomicBool) {
    let event = match WaitEvent::new() {
        Ok(event) => event,
        Err(_) => return,
    };
    let handle = pipe.as_raw_handle();
    while !ended.load(Ordering::Relaxed) {
        match connect(handle, &event, ended) {
            Ok(true) => {}
            Ok(false) => break,
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
        }
        // Another user is refused before anything it sent is read.
        if client_is_ours(handle) {
            let _ = answer(handle, &event, control);
        }
        // SAFETY: `handle` is this instance of the server end of the pipe.
        let _ = unsafe { DisconnectNamedPipe(handle) };
    }
}
/// Another user gets no answer at all, and nothing it sent is read.
fn client_is_ours(pipe: HANDLE) -> bool {
    let mut process = 0_u32;
    // SAFETY: the pipe handle is connected and `process` is a writable slot.
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut process) } == 0 {
        return false;
    }
    crate::private::process_belongs_to_current_user(process).unwrap_or(false)
}
fn server_is_ours(pipe: HANDLE) -> bool {
    let mut process = 0_u32;
    // SAFETY: the pipe handle is connected and `process` is a writable slot.
    if unsafe { GetNamedPipeServerProcessId(pipe, &mut process) } == 0 {
        return false;
    }
    crate::private::process_belongs_to_current_user(process).unwrap_or(false)
}
fn answer(pipe: HANDLE, event: &WaitEvent, control: &Control) -> io::Result<()> {
    let deadline = Instant::now() + CONNECTION;
    let answer = match read_line(pipe, event, MAX_REQUEST, deadline) {
        Ok(line) => match Request::decode(&line) {
            Ok(request) => match control.command(request) {
                Ok(status) => Answer::Ok { status },
                Err(reason) => Answer::Refused { reason },
            },
            Err(reason) => Answer::Refused { reason },
        },
        Err(error) if error.kind() == ErrorKind::InvalidData => Answer::Refused {
            reason: Reason::InvalidRequest,
        },
        Err(error) => return Err(error),
    };
    write_all(pipe, event, &answer.encode(), deadline)?;
    wait_for_close(pipe, event, deadline);
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum CallError {
    /// Nobody serves a pipe, and nobody holds the lock.
    NotRunning,
    Failed(&'static str),
}
fn nobody(directory: &Path) -> CallError {
    if unused(directory) {
        CallError::NotRunning
    } else {
        CallError::Failed(UNREACHABLE)
    }
}
/// Ask the client of a profile.
pub(super) fn call(directory: &Path, request: Request) -> Result<Answer, CallError> {
    let metadata = match fs::symlink_metadata(directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Err(CallError::Failed(MISSING));
        }
        Err(_) => return Err(CallError::Failed(UNTRUSTED)),
    };
    if !metadata.file_type().is_dir() || !crate::private::is_private(directory, &metadata) {
        return Err(CallError::Failed(UNTRUSTED));
    }
    let name = pipe_name(directory).map_err(|_| CallError::Failed(UNTRUSTED))?;
    let deadline = Instant::now() + CALL;
    let handle = loop {
        match open_pipe(&name) {
            Ok(handle) => break handle,
            Err(error) => {
                let busy = error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32);
                if busy && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                return Err(match error.raw_os_error() {
                    Some(code) if code == ERROR_FILE_NOT_FOUND as i32 => nobody(directory),
                    Some(code) if code == ERROR_PIPE_BUSY as i32 => CallError::Failed(NO_ANSWER),
                    _ => CallError::Failed(USED),
                });
            }
        }
    };
    if !server_is_ours(handle.as_raw_handle()) {
        return Err(CallError::Failed(OTHER_USER));
    }
    let event = WaitEvent::new().map_err(|_| CallError::Failed(USED))?;
    let line = write_all(handle.as_raw_handle(), &event, &request.encode(), deadline)
        .and_then(|()| read_line(handle.as_raw_handle(), &event, MAX_ANSWER, deadline))
        .map_err(|_| CallError::Failed(NO_ANSWER))?;
    Answer::decode(&line).ok_or(CallError::Failed(UNKNOWN))
}

#[cfg(test)]
mod tests;
