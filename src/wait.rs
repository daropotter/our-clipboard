//! Waiting for the network, the clipboard or another thread without waking up all the time.
use std::{net::TcpStream, time::Duration};

/// Return once `socket` has something to read, has ended or has failed, and after `limit` at the
/// latest. Nothing is read.
///
/// On Windows it does not return when this end is shut down, not even if that was done before. The
/// answer of the peer, which closes its end or sends something, ends the wait there.
pub(crate) fn readable(socket: &TcpStream, limit: Duration) {
    // After an error the caller tries to read, so it may not come back at once.
    if poll_read(socket, limit).is_err() {
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[cfg(unix)]
fn poll_read(socket: &TcpStream, limit: Duration) -> Result<(), ()> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let limit = Timespec::try_from(limit).map_err(drop)?;
    poll(&mut [PollFd::new(socket, PollFlags::IN)], Some(&limit)).map_err(drop)?;
    Ok(())
}

#[cfg(windows)]
fn poll_read(socket: &TcpStream, limit: Duration) -> Result<(), ()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{POLLRDNORM, SOCKET_ERROR, WSAPOLLFD, WSAPoll};
    let mut entry = WSAPOLLFD {
        fd: socket.as_raw_socket() as _,
        events: POLLRDNORM,
        revents: 0,
    };
    let limit = i32::try_from(limit.as_millis()).unwrap_or(i32::MAX).max(1);
    // SAFETY: one initialized entry, which outlives the call, for a socket which `socket` owns.
    match unsafe { WSAPoll(&mut entry, 1, limit) } {
        SOCKET_ERROR => Err(()),
        _ => Ok(()),
    }
}

#[cfg(not(any(unix, windows)))]
fn poll_read(_: &TcpStream, _: Duration) -> Result<(), ()> {
    Err(())
}

/// How one who waits for a change of the clipboard can learn of it.
#[cfg_attr(not(feature = "clipboard"), allow(dead_code))]
pub(crate) enum Changes<'a> {
    /// There is something to read here when it may have changed.
    #[cfg(unix)]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Signalled(std::os::fd::BorrowedFd<'a>),
    /// Nothing tells. It has to be looked at this often.
    Sampled(Duration, std::marker::PhantomData<&'a ()>),
}

#[cfg_attr(not(feature = "clipboard"), allow(dead_code))]
impl Changes<'_> {
    pub fn every(interval: Duration) -> Self {
        Self::Sampled(interval, std::marker::PhantomData)
    }
}

#[cfg(feature = "clipboard")]
pub(crate) use bell::Bell;

/// Wakes the one thread which waits for it. A ring while nobody waits is kept.
#[cfg(all(feature = "clipboard", unix))]
mod bell {
    use super::Changes;
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use std::{
        io::{self, Read, Write},
        os::unix::net::UnixStream,
        sync::Arc,
        time::Duration,
    };

    #[derive(Clone)]
    pub(crate) struct Bell(Arc<(UnixStream, UnixStream)>);

    impl Bell {
        pub fn new() -> io::Result<Self> {
            let (ring, hear) = UnixStream::pair()?;
            ring.set_nonblocking(true)?;
            hear.set_nonblocking(true)?;
            Ok(Self(Arc::new((ring, hear))))
        }
        pub fn ring(&self) {
            // A full buffer holds enough rings already.
            let _ = (&self.0.0).write(&[0]);
        }
        /// Until a ring, a change of the clipboard or `limit`, and no longer than until the
        /// clipboard has to be looked at again. True if the clipboard has said something.
        pub fn wait(&self, changes: Changes<'_>, limit: Duration) -> bool {
            let hear = PollFd::new(&self.0.1, PollFlags::IN);
            let (mut alone, mut both);
            let (entries, limit): (&mut [PollFd<'_>], _) = match changes {
                Changes::Signalled(fd) => {
                    both = [hear, PollFd::from_borrowed_fd(fd, PollFlags::IN)];
                    (&mut both, limit)
                }
                Changes::Sampled(interval, _) => {
                    alone = [hear];
                    (&mut alone, limit.min(interval))
                }
            };
            let polled = Timespec::try_from(limit)
                .ok()
                .and_then(|limit| poll(entries, Some(&limit)).ok());
            if polled.is_none() {
                std::thread::sleep(Duration::from_millis(5));
                return false;
            }
            let signalled = entries.get(1).is_some_and(|e| !e.revents().is_empty());
            let mut rings = [0; 64];
            while matches!((&self.0.1).read(&mut rings), Ok(1..)) {}
            signalled
        }
    }
}

#[cfg(all(feature = "clipboard", not(unix)))]
mod bell {
    use super::Changes;
    use std::{
        io,
        sync::{Arc, Condvar, Mutex, PoisonError},
        time::Duration,
    };

    #[derive(Clone)]
    pub(crate) struct Bell(Arc<(Mutex<bool>, Condvar)>);

    impl Bell {
        pub fn new() -> io::Result<Self> {
            Ok(Self(Arc::default()))
        }
        pub fn ring(&self) {
            *self.0.0.lock().unwrap_or_else(PoisonError::into_inner) = true;
            self.0.1.notify_one();
        }
        /// Until a ring or `limit`, and no longer than until the clipboard has to be looked at
        /// again. False: nothing here is told by the clipboard itself.
        pub fn wait(&self, changes: Changes<'_>, limit: Duration) -> bool {
            let Changes::Sampled(interval, _) = changes;
            let rung = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
            let waited = self
                .0
                .1
                .wait_timeout_while(rung, limit.min(interval), |rung| !*rung);
            let (mut rung, _) = waited.unwrap_or_else(PoisonError::into_inner);
            *rung = false;
            false
        }
    }
}

#[cfg(all(test, feature = "clipboard"))]
mod tests {
    use super::*;
    use std::time::Instant;

    const NEVER: Duration = Duration::from_secs(30);
    const SOON: Duration = Duration::from_secs(10);

    #[test]
    fn a_ring_ends_the_wait_and_is_kept_until_somebody_waits() {
        let bell = Bell::new().unwrap();
        for _ in 0..100_000 {
            bell.ring();
        }
        let started = Instant::now();
        assert!(!bell.wait(Changes::every(NEVER), NEVER));
        let other = bell.clone();
        let ringer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            other.ring();
        });
        assert!(!bell.wait(Changes::every(NEVER), NEVER));
        assert!(started.elapsed() < SOON);
        ringer.join().unwrap();
    }

    #[test]
    fn without_a_ring_the_wait_ends_when_the_clipboard_has_to_be_looked_at() {
        let bell = Bell::new().unwrap();
        let started = Instant::now();
        assert!(!bell.wait(Changes::every(Duration::from_millis(20)), NEVER));
        assert!(!bell.wait(Changes::every(NEVER), Duration::from_millis(20)));
        assert!(started.elapsed() >= Duration::from_millis(30));
        assert!(started.elapsed() < SOON);
    }

    #[cfg(unix)]
    #[test]
    fn a_clipboard_which_says_something_ends_the_wait() {
        use std::{io::Write, os::fd::AsFd, os::unix::net::UnixStream};
        let bell = Bell::new().unwrap();
        let (mut server, client) = UnixStream::pair().unwrap();
        assert!(!bell.wait(
            Changes::Signalled(client.as_fd()),
            Duration::from_millis(10)
        ));
        server.write_all(&[1]).unwrap();
        let started = Instant::now();
        assert!(bell.wait(Changes::Signalled(client.as_fd()), NEVER));
        assert!(started.elapsed() < SOON);
    }
}
