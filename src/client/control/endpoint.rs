//! The socket: who may own it, who may connect, and how long a connection may take.
use super::{
    Control,
    wire::{Answer, MAX_ANSWER, MAX_REQUEST, Reason, Request},
};
use crate::freshness::{StateError, lock_file};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{Mode, OFlags},
};
use std::{
    fs::{self, File, Metadata},
    io::{self, ErrorKind, Read, Write},
    os::{
        fd::{AsFd, AsRawFd},
        unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{SocketAddr, UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub(in crate::client) const SOCKET: &str = "control.sock";
const LOCK: &str = "control.lock";
/// Whole time of one connection at the endpoint, however its bytes are spread.
pub(super) const CONNECTION: Duration = Duration::from_millis(500);
/// A caller may have to wait for a few others.
const CALL: Duration = Duration::from_secs(5);
/// How soon the endpoint notices that the client ends.
const SHUTDOWN_POLL: Duration = Duration::from_millis(200);

const DIRECTORY: &str = "The profile directory is not safe for the control socket: it must be a real directory which belongs to you and is closed to group and others (mode 0700). Nothing was started or changed.";
const OCCUPIED: &str = "control.sock in the profile directory is not a socket of yours; it was neither followed nor removed. Remove it if you do not need it.";
const IN_USE: &str = "Another client already uses this profile.";
const TOO_LONG: &str = "The path of the profile directory is too long for a control socket, so this client cannot be asked or controlled. Use a shorter profile name or OUR_CLIPBOARD_CONFIG_DIR.";
const FAILED: &str = "The control socket could not be created safely; nothing was started.";

fn user() -> u32 {
    rustix::process::geteuid().as_raw()
}
/// A real directory of this user which nobody else can enter.
fn directory_is_private(metadata: &Metadata) -> bool {
    metadata.file_type().is_dir()
        && metadata.uid() == user()
        && metadata.permissions().mode() & 0o077 == 0
}
/// None if there is nothing at the path. Links are looked at, not followed.
fn socket_metadata(path: &Path) -> Result<Option<Metadata>, &'static str> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() && metadata.uid() == user() => {
            Ok(Some(metadata))
        }
        Ok(_) => Err(OCCUPIED),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(DIRECTORY),
    }
}
/// About 100 bytes; a longer path is never cut.
fn fits(path: &Path) -> bool {
    SocketAddr::from_pathname(path).is_ok()
}
fn same(a: &Metadata, b: &Metadata) -> bool {
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

/// The profile as held by a running client. Dropping it removes the socket and frees the profile.
pub(in crate::client) struct Endpoint {
    /// None only where the path does not fit into a socket address.
    _listening: Option<Listening>,
    /// Released last.
    _lock: File,
}
struct Listening {
    path: PathBuf,
    socket: Metadata,
    ended: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}
impl Endpoint {
    /// Claim an existing profile directory. Fails if another client runs or anything at the path
    /// is not what this module would have put there.
    pub fn open(directory: &Path, control: Control) -> Result<Self, &'static str> {
        // Held open, so that the directory checked here can be told from one put in its place.
        let opened: File = rustix::fs::open(
            directory,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| DIRECTORY)?
        .into();
        let checked = opened.metadata().map_err(|_| DIRECTORY)?;
        if !directory_is_private(&checked) {
            return Err(DIRECTORY);
        }
        let lock = lock_file(directory, LOCK).map_err(|error| match error {
            StateError::Busy => IN_USE,
            _ => FAILED,
        })?;
        let path = directory.join(SOCKET);
        if !fits(&path) {
            eprintln!("CONTROL: {TOO_LONG}");
            return Ok(Self {
                _listening: None,
                _lock: lock,
            });
        }
        if socket_metadata(&path)?.is_some() {
            // Every client holds the lock, so nobody should answer.
            match UnixStream::connect(&path) {
                Ok(_) => return Err(IN_USE),
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                    fs::remove_file(&path).map_err(|_| FAILED)?;
                }
                Err(_) => return Err(FAILED),
            }
        }
        // Never replaces an entry: whatever appeared at the path by now makes this fail.
        let listener = UnixListener::bind(&path).map_err(|_| FAILED)?;
        // Until here the mode of the directory alone keeps others out.
        let socket = fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .ok()
            .and_then(|()| socket_metadata(&path).ok().flatten())
            .filter(|socket| socket.permissions().mode() & 0o077 == 0);
        let unchanged = fs::symlink_metadata(directory).is_ok_and(|now| same(&now, &checked));
        let (Some(socket), true, Ok(())) = (socket, unchanged, listener.set_nonblocking(true))
        else {
            return Err(FAILED);
        };
        let ended = Arc::new(AtomicBool::new(false));
        let stop = ended.clone();
        let thread = thread::Builder::new()
            .name("control".into())
            .spawn(move || serve(&listener, &control, &stop))
            .map_err(|_| FAILED)?;
        Ok(Self {
            _listening: Some(Listening {
                path,
                socket,
                ended,
                thread: Some(thread),
            }),
            _lock: lock,
        })
    }
}
impl Drop for Listening {
    fn drop(&mut self) {
        self.ended.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        if let Ok(Some(found)) = socket_metadata(&self.path)
            && same(&found, &self.socket)
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// One caller at a time; the others wait in the kernel's queue of bounded length.
fn serve(listener: &UnixListener, control: &Control, ended: &AtomicBool) {
    while !ended.load(Ordering::Relaxed) {
        match ready(listener, PollFlags::IN, Instant::now() + SHUTDOWN_POLL) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::TimedOut => continue,
            Err(_) => {
                thread::sleep(SHUTDOWN_POLL);
                continue;
            }
        }
        match listener.accept() {
            // A caller which breaks the rules or leaves is only disconnected.
            Ok((stream, _)) => drop(answer(&stream, user(), control)),
            // For example no free descriptor: the caller stays in the queue.
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
}
/// Another user gets no answer at all, and nothing it sent is read.
fn answer(stream: &UnixStream, owner: u32, control: &Control) -> io::Result<()> {
    if peer_user(stream)? != owner {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let deadline = Instant::now() + CONNECTION;
    stream.set_nonblocking(true)?;
    let answer = match read_line(stream, MAX_REQUEST, deadline) {
        Ok(line) => match Request::decode(&line) {
            Ok(Request::Status) => Answer::Ok {
                status: control.status(),
            },
            Err(reason) => Answer::Refused { reason },
        },
        Err(e) if e.kind() == ErrorKind::InvalidData => Answer::Refused {
            reason: Reason::InvalidRequest,
        },
        Err(e) => return Err(e),
    };
    write_all(stream, &answer.encode(), deadline)
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum CallError {
    /// There is no client: no socket, or one which nobody serves.
    NotRunning,
    Failed(&'static str),
}
/// Ask the client of a profile.
pub(super) fn call(directory: &Path, request: Request) -> Result<Answer, CallError> {
    const NO_ANSWER: CallError =
        CallError::Failed("The client did not answer; it may be ending. Try again.");
    match fs::symlink_metadata(directory) {
        Ok(metadata) if directory_is_private(&metadata) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(CallError::Failed(
                "This identity profile does not exist here.",
            ));
        }
        _ => {
            return Err(CallError::Failed(
                "The profile directory does not belong to you or is open to others; the client was not asked.",
            ));
        }
    }
    let path = directory.join(SOCKET);
    if !fits(&path) {
        return Err(CallError::Failed(TOO_LONG));
    }
    if socket_metadata(&path).map_err(CallError::Failed)?.is_none() {
        return Err(CallError::NotRunning);
    }
    let stream = UnixStream::connect(&path).map_err(|e| match e.kind() {
        ErrorKind::ConnectionRefused | ErrorKind::NotFound => CallError::NotRunning,
        _ => CallError::Failed("The control socket could not be used."),
    })?;
    if peer_user(&stream).ok() != Some(user()) {
        return Err(CallError::Failed(
            "The control socket is served by another user; nothing was sent.",
        ));
    }
    let deadline = Instant::now() + CALL;
    let line = stream
        .set_nonblocking(true)
        .and_then(|()| write_all(&stream, &request.encode(), deadline))
        .and_then(|()| read_line(&stream, MAX_ANSWER, deadline))
        .map_err(|_| NO_ANSWER)?;
    Answer::decode(&line).ok_or(CallError::Failed(
        "The client answered in an unknown way; it may be another version.",
    ))
}

/// Exactly one line of at most `limit` bytes, without its newline. The stream does not block.
fn read_line(mut stream: &UnixStream, limit: usize, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut line = vec![0; limit];
    let mut length = 0;
    loop {
        ready(stream, PollFlags::IN, deadline)?;
        match stream.read(&mut line[length..]) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(count) => length += count,
            Err(e) if retry(&e) => continue,
            Err(e) => return Err(e),
        }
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
fn write_all(mut stream: &UnixStream, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        ready(stream, PollFlags::OUT, deadline)?;
        match stream.write(bytes) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(count) => bytes = &bytes[count..],
            Err(e) if retry(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
fn retry(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
}
/// Wait until the descriptor can be used or has failed, which its next use then tells. Socket
/// timeouts would not do: macOS refuses to set one after the other end has closed.
fn ready(fd: &impl AsFd, flags: PollFlags, deadline: Instant) -> io::Result<()> {
    loop {
        let left = deadline
            .checked_duration_since(Instant::now())
            .ok_or(ErrorKind::TimedOut)?;
        let left = Timespec::try_from(left).map_err(|_| ErrorKind::InvalidInput)?;
        match poll(&mut [PollFd::new(fd, flags)], Some(&left)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => {}
            Ok(_) => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }
}
/// The effective user of the other end when it connected or began to listen, from the kernel.
#[cfg(target_os = "linux")]
fn peer_user(stream: &UnixStream) -> io::Result<u32> {
    // Not rustix: it has no value for a process ID of 0, which the kernel reports for a caller in
    // another PID namespace.
    let mut credentials = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let expected = size_of::<libc::ucred>() as libc::socklen_t;
    let mut size = expected;
    // SAFETY: the descriptor is open for the whole call. The kernel writes at most `size` bytes to
    // `credentials`, a live value of the type which SO_PEERCRED has and for which every bit
    // pattern is valid, and then the written size to `size`.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast(),
            &mut size,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if size != expected {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(credentials.uid)
}
#[cfg(target_os = "macos")]
fn peer_user(stream: &UnixStream) -> io::Result<u32> {
    let (mut user, mut group) = (u32::MAX, u32::MAX);
    // SAFETY: the descriptor is open for the whole call, and both pointers are to live, writable
    // values of the expected type.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut user, &mut group) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(user)
}

#[cfg(test)]
mod tests;
