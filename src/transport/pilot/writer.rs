//! The thread which writes to one connection, and what waits for it: one message, and apart from that
//! one piece of a long text. The message goes first. So a clock reply waits for the piece which is just
//! being written and never for the rest of the text, however long that is.
use super::*;
use crate::transport::chunks::MIN_CHUNK_FRAME;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use zeroize::Zeroizing;

type Message = (Kind, Zeroizing<Vec<u8>>);
#[derive(Default)]
struct Waiting {
    message: Option<Message>,
    piece: Option<Message>,
    /// The connection was given up. A message which waits is still sent, a piece of text is not.
    closed: bool,
    /// The thread has ended, so nothing is sent any more.
    ended: bool,
}
#[derive(Default)]
struct Shared {
    waiting: Mutex<Waiting>,
    changed: Condvar,
}
impl Shared {
    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// What is written next. None once there will be nothing more.
    fn next(&self) -> Option<Message> {
        let mut waiting = self.waiting();
        loop {
            if let Some(next) = waiting.message.take().or_else(|| waiting.piece.take()) {
                return Some(next);
            }
            if waiting.closed {
                return None;
            }
            waiting = self
                .changed
                .wait(waiting)
                .unwrap_or_else(|e| e.into_inner());
        }
    }
}
/// Ends the thread when it is dropped.
pub(super) struct Writer(Arc<Shared>);
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Queued {
    Yes,
    NoRoom,
    /// The connection is broken.
    Never,
}
impl Writer {
    /// `failed` is told why the thread has ended, unless this was dropped before.
    pub fn spawn(
        mut output: impl Write + Send + 'static,
        failed: impl FnOnce(Error) + Send + 'static,
    ) -> Self {
        /// Also if the thread panics.
        struct Ended(Arc<Shared>);
        impl Drop for Ended {
            fn drop(&mut self) {
                let mut waiting = self.0.waiting();
                (waiting.message, waiting.piece) = (None, None);
                waiting.ended = true;
            }
        }
        let shared = Arc::<Shared>::default();
        let ended = Ended(shared.clone());
        thread::spawn(move || {
            while let Some((kind, bytes)) = ended.0.next() {
                if let Err(error) = wire::send(&mut output, kind, &bytes) {
                    failed(error);
                    break;
                }
            }
        });
        Self(shared)
    }
    /// Bytes for which there is no room are overwritten, as after they were sent.
    pub fn queue(&self, kind: Kind, bytes: Zeroizing<Vec<u8>>) -> Queued {
        let mut waiting = self.0.waiting();
        if waiting.ended {
            return Queued::Never;
        }
        let place = match kind {
            // One without text says that no more will come, which is a message.
            Kind::Chunk if bytes.len() > MIN_CHUNK_FRAME => &mut waiting.piece,
            _ => &mut waiting.message,
        };
        if place.is_some() {
            return Queued::NoRoom;
        }
        *place = Some((kind, bytes));
        self.0.changed.notify_one();
        Queued::Yes
    }
    /// Whether there is room for a message.
    pub fn has_room(&self) -> bool {
        self.0.waiting().message.is_none()
    }
    /// Whether a piece waits. A message which is queued now goes before it.
    pub fn piece_waits(&self) -> bool {
        self.0.waiting().piece.is_some()
    }
    /// Whether anything is queued which the thread has not begun to write.
    #[cfg(test)]
    pub fn waits(&self) -> bool {
        let waiting = self.0.waiting();
        waiting.message.is_some() || waiting.piece.is_some()
    }
}
impl Drop for Writer {
    fn drop(&mut self) {
        let mut waiting = self.0.waiting();
        waiting.closed = true;
        waiting.piece = None;
        self.0.changed.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{Receiver, Sender, channel, sync_channel};

    /// Each write waits until the test lets it pass, and is shown to the test then.
    struct Slow {
        passes: Receiver<()>,
        written: Sender<Vec<u8>>,
    }
    impl Write for Slow {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.passes.recv().map_err(std::io::Error::other)?;
            self.written
                .send(bytes.to_vec())
                .map_err(std::io::Error::other)?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    struct Slowly {
        writer: Option<Writer>,
        pass: Sender<()>,
        written: Receiver<Vec<u8>>,
        failed: Receiver<Error>,
    }
    const LONG: Duration = Duration::from_secs(20);
    impl Slowly {
        fn new() -> Self {
            let (pass, passes) = channel();
            let (written_tx, written) = channel();
            let (failed_tx, failed) = channel();
            let slow = Slow {
                passes,
                written: written_tx,
            };
            let writer = Writer::spawn(slow, move |error| failed_tx.send(error).unwrap());
            Self {
                writer: Some(writer),
                pass,
                written,
                failed,
            }
        }
        fn queue(&self, kind: Kind, bytes: Vec<u8>) -> Queued {
            let writer = self.writer.as_ref().unwrap();
            writer.queue(kind, Zeroizing::new(bytes))
        }
        /// The thread has taken what was queued and is writing it.
        fn is_taken(&self) {
            let until = Instant::now() + LONG;
            while self.writer.as_ref().unwrap().waits() {
                assert!(Instant::now() < until, "never taken");
                thread::sleep(Duration::from_millis(1));
            }
        }
        /// Gives up the connection. The kinds of all frames which are written until the thread ends.
        fn rest(self) -> Vec<u8> {
            // Before anything more is written, or it would depend on who is faster.
            drop(self.writer);
            // The thread ends earlier than it needs all of them.
            for _ in 0..100 {
                let _ = self.pass.send(());
            }
            let written: Vec<u8> = self.written.iter().flatten().collect();
            let mut left = &written[..];
            let mut kinds = Vec::new();
            while !left.is_empty() {
                let (kind, _) = wire::read_frame(&mut left, wire::Version::Second).unwrap();
                kinds.push(kind as u8);
            }
            kinds
        }
    }
    const CHUNK: Kind = Kind::Chunk;
    const READY: Kind = Kind::Ready;

    #[test]
    fn a_message_waits_for_one_piece_of_text_and_not_for_the_next_one() {
        let slowly = Slowly::new();
        assert_eq!(slowly.queue(CHUNK, vec![1; 1000]), Queued::Yes);
        slowly.is_taken();
        // Each has a place of its own.
        assert_eq!(slowly.queue(CHUNK, vec![2; 1000]), Queued::Yes);
        assert_eq!(slowly.queue(CHUNK, vec![3; 1000]), Queued::NoRoom);
        assert_eq!(slowly.queue(READY, vec![1]), Queued::Yes);
        assert_eq!(slowly.queue(READY, vec![1]), Queued::NoRoom);
        // The word that no more text will come is a message.
        assert_eq!(slowly.queue(CHUNK, vec![0; 8]), Queued::NoRoom);
        let writer = slowly.writer.as_ref().unwrap();
        let next = writer.0.next().map(|(kind, _)| kind);
        assert_eq!(next, Some(READY));
        assert_eq!(slowly.queue(READY, vec![1]), Queued::Yes);
        let more = std::iter::from_fn(|| writer.waits().then(|| writer.0.next().unwrap().0));
        assert_eq!(more.collect::<Vec<_>>(), [READY, CHUNK]);
        assert_eq!(slowly.rest(), [CHUNK as u8]);
    }
    #[test]
    fn what_waits_when_the_connection_is_given_up_is_sent_unless_it_is_text() {
        let slowly = Slowly::new();
        assert_eq!(slowly.queue(READY, vec![1]), Queued::Yes);
        slowly.is_taken();
        assert_eq!(slowly.queue(CHUNK, vec![2; 1000]), Queued::Yes);
        assert_eq!(slowly.queue(READY, vec![1]), Queued::Yes);
        assert_eq!(slowly.rest(), [READY as u8; 2]);
    }
    #[test]
    fn a_broken_connection_is_reported_once_and_takes_nothing_more() {
        let (error_tx, error) = sync_channel(1);
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let writer = Writer::spawn(Broken, move |error| error_tx.send(error).unwrap());
        let queue = || writer.queue(READY, Zeroizing::new(vec![1]));
        assert_eq!(queue(), Queued::Yes);
        assert_eq!(error.recv_timeout(LONG), Ok(Error::Io));
        let until = Instant::now() + LONG;
        while queue() != Queued::Never {
            assert!(Instant::now() < until);
        }
        assert!(error.recv().is_err());
        // What no connection can carry is the fault of this device.
        let slowly = Slowly::new();
        assert_eq!(slowly.queue(READY, vec![1; 2]), Queued::Yes);
        assert_eq!(slowly.failed.recv_timeout(LONG), Ok(Error::Frame));
    }
}
