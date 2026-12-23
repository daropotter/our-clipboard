//! Which copy wins after a restart, an outage or Idle: the real session loop over
//! a loopback relay or memory pipes, with a clipboard that only exists in the test.
use super::super::outbound::tests::Harness;
use super::*;
use crate::identity::DeviceIdentity;
use std::{
    cell::{Cell, RefCell},
    path::PathBuf,
    sync::mpsc::{Receiver, Sender, channel},
};

const WAIT: Duration = Duration::from_secs(20);
/// Long enough that a busy test machine still delivers within it.
const TTL: u32 = 3000;

thread_local! {
    static FAKE: RefCell<Option<Fake>> = const { RefCell::new(None) };
    static SAMPLE_LIFETIME_MS: Cell<Option<u64>> = const { Cell::new(None) };
}
/// A shorter clock sample lifetime for the session on this thread.
pub(super) fn sample_lifetime_ms() -> Option<u64> {
    SAMPLE_LIFETIME_MS.get()
}
/// The clipboard installed for the session on this thread, if a test did so.
pub(super) fn fake_clipboard() -> Option<Box<dyn NativeSession>> {
    FAKE.with_borrow_mut(Option::take)
        .map(|fake| Box::new(fake) as Box<dyn NativeSession>)
}
struct Fake {
    copies: Receiver<&'static str>,
    /// Told once the session has dealt with a copy and asks for the next one.
    taken: Sender<()>,
    applied: Sender<String>,
    /// What the clipboard holds: the latest of its copies and applied texts.
    content: Arc<Mutex<String>>,
    unreported: bool,
}
impl NativeSession for Fake {
    fn rebaseline_observer(&mut self) -> std::result::Result<(), &'static str> {
        Ok(())
    }
    fn apply_received_text(&mut self, text: &str) -> std::result::Result<(), &'static str> {
        *self.content.lock().unwrap() = text.into();
        self.applied.send(text.into()).map_err(|_| "test ended")
    }
    fn next_local_text(
        &mut self,
        timeout: Duration,
    ) -> std::result::Result<Option<String>, &'static str> {
        if std::mem::take(&mut self.unreported) {
            let _ = self.taken.send(());
        }
        let copy = self.copies.recv_timeout(timeout).ok();
        self.unreported = copy.is_some();
        if let Some(text) = copy {
            *self.content.lock().unwrap() = text.into();
        }
        Ok(copy.map(String::from))
    }
}

fn process(seed: u8) -> SigningPeer {
    SigningPeer::with_identity(DeviceIdentity::from_test_seed(seed)).unwrap()
}
fn approved(own: &SigningPeer, peer: u8) -> ApprovedPair {
    let key = DeviceIdentity::from_test_seed(peer).public_key();
    ApprovedPair::new(own.identity.clone(), key).unwrap()
}
type Streams = (Box<dyn Read + Send>, Box<dyn Write + Send>);
/// Two connected ends in memory. Dropping one end disconnects the other.
fn pipes() -> (Streams, Streams) {
    let (a_in, b_out) = std::io::pipe().unwrap();
    let (b_in, a_out) = std::io::pipe().unwrap();
    (
        (Box::new(a_in), Box::new(a_out)),
        (Box::new(b_in), Box::new(b_out)),
    )
}

/// One computer: a real session on its own thread with a fake clipboard.
struct Device {
    directory: tempfile::TempDir,
    copies: Sender<&'static str>,
    taken: Receiver<()>,
    applied: Receiver<String>,
    content: Arc<Mutex<String>>,
    thread: Option<thread::JoinHandle<Result<()>>>,
}
impl Device {
    /// Runs over `streams`, or meets the peer at the relay; reconnects there.
    fn start(seed: u8, peer: u8, streams: Option<Streams>, relay: Option<&Harness>) -> Self {
        Self::with_sample_lifetime(None, seed, peer, streams, relay)
    }
    fn with_sample_lifetime(
        lifetime_ms: Option<u64>,
        seed: u8,
        peer: u8,
        streams: Option<Streams>,
        relay: Option<&Harness>,
    ) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);
        let config = Config {
            role: "test",
            seconds: Some(60),
            ttl: TTL,
            drift: 1000,
            granularity: 1,
            reconnect: relay.is_some(),
            experimental_wayland: false,
            idle_file: Some(path("idle").to_str().unwrap().into()),
            pause_file: Some(path("pause").to_str().unwrap().into()),
            #[cfg(target_os = "linux")]
            logind_idle: false,
            #[cfg(target_os = "macos")]
            macos_session_idle: false,
        };
        let status = File::create(path("status")).unwrap();
        let signing = process(seed);
        let reconnect = relay.map(|relay| {
            Arc::new(Reconnector {
                tls: PeerTls::Approved(approved(&signing, peer)),
                url: relay.url.clone(),
                token: relay.token.clone(),
                outer: relay.outer.clone(),
                cancel: Arc::new(AtomicBool::new(false)),
                window: RECONNECT_WINDOW,
                tcp_wait: RECONNECT_TCP_WAIT,
            })
        });
        let enrollment = Enrollment {
            signing,
            peer: ExpectedPeer {
                key: DeviceIdentity::from_test_seed(peer).public_key(),
                session: None,
            },
            durable: None,
        };
        let (copies, copied) = channel();
        let (taken_tx, taken) = channel();
        let (applied_tx, applied) = channel();
        let content = Arc::new(Mutex::new(String::new()));
        let held = content.clone();
        let thread = thread::spawn(move || {
            FAKE.set(Some(Fake {
                copies: copied,
                taken: taken_tx,
                applied: applied_tx,
                content: held,
                unreported: false,
            }));
            SAMPLE_LIFETIME_MS.set(lifetime_ms);
            let _cancel = reconnect.as_ref().map(|r| r.cancel_on_drop());
            let ((input, output), guard) = match streams {
                Some(streams) => (streams, None),
                None => {
                    let (input, output, guard) = reconnect
                        .as_ref()
                        .unwrap()
                        .initial()
                        .map_err(|_| Error::Io)?;
                    let streams: Streams = (Box::new(input), Box::new(output));
                    (streams, Some(guard))
                }
            };
            let mut status = Reporter::new(Some(status));
            session(
                input,
                output,
                &config,
                guard,
                reconnect,
                Some(enrollment),
                &mut status,
            )
        });
        Self {
            directory,
            copies,
            taken,
            applied,
            content,
            thread: Some(thread),
        }
    }
    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }
    /// Wait until the content-free status stream has `value` `times` times.
    fn wait(&self, value: &str, times: usize) {
        let until = Instant::now() + WAIT;
        let value = format!("\"{value}\"");
        loop {
            let status = std::fs::read_to_string(self.path("status")).unwrap();
            if status.matches(&value).count() >= times {
                return;
            }
            let running = !self.thread.as_ref().unwrap().is_finished();
            assert!(running && Instant::now() < until, "no {value}: {status}");
            thread::sleep(Duration::from_millis(5));
        }
    }
    /// The user copies text; returns once the session has dealt with it.
    fn copy(&self, text: &'static str) {
        self.copies.send(text).unwrap();
        self.taken.recv_timeout(WAIT).unwrap();
    }
    /// What the session next writes to this clipboard.
    fn receives(&self) -> Option<String> {
        self.applied.recv_timeout(WAIT / 2).ok()
    }
    /// End the process with everything it only held in memory.
    fn stop(mut self) -> Result<()> {
        std::fs::write(self.path("pause"), []).unwrap();
        self.thread.take().unwrap().join().unwrap()
    }
}

/// The other end driven by hand, to fix the order of messages.
struct Peer {
    protocol: Protocol,
    input: Box<dyn Read + Send>,
    output: Box<dyn Write + Send>,
}
impl Peer {
    /// `before_hello` runs once the session's hello has arrived and before this
    /// end answers it, so the session cannot have adopted the transport yet.
    fn meet(seed: u8, (mut input, mut output): Streams, before_hello: impl FnOnce()) -> Self {
        let hello = Hello::receive(&mut input).unwrap();
        before_hello();
        let own = process(seed);
        Hello {
            peer: own.public(),
            ttl: TTL,
            watermark: 0,
        }
        .send(&mut output)
        .unwrap();
        let config = Config {
            role: "peer",
            seconds: None,
            ttl: TTL,
            drift: 1000,
            granularity: 1,
            reconnect: false,
            experimental_wayland: false,
            idle_file: None,
            pause_file: None,
            #[cfg(target_os = "linux")]
            logind_idle: false,
            #[cfg(target_os = "macos")]
            macos_session_idle: false,
        };
        let settings = settings(own.public(), hello.peer, &config).unwrap();
        let mut protocol = Protocol::with_settings(own, hello.peer, settings, None).unwrap();
        protocol.observe_watermark(hello.watermark).unwrap();
        Self {
            protocol,
            input,
            output,
        }
    }
    /// Answer the session until it says it is ready, then say so as well.
    fn synchronize(&mut self) {
        loop {
            match wire::read_any(&mut self.input).unwrap() {
                (Kind::Request, bytes) => {
                    let reply = self.protocol.clock_reply(&bytes).unwrap();
                    wire::send(&mut self.output, Kind::Reply, &reply).unwrap();
                }
                (Kind::Ready, _) => break,
                _ => panic!("unexpected frame"),
            }
        }
        self.protocol.wait_ready().unwrap();
        wire::send(&mut self.output, Kind::Ready, &[1]).unwrap();
    }
    fn send(&mut self, event: &SignedTextEvent) {
        // Repeated like the session does: the first may still be of uncertain age.
        for _ in 0..3 {
            thread::sleep(Duration::from_millis(200));
            // A session which already ended reports its own error at the join.
            let _ = wire::send(&mut self.output, Kind::Event, &event.to_wire());
        }
    }
    fn copy(&mut self, text: &str) -> SignedTextEvent {
        let event = self.protocol.sign(text).unwrap();
        self.protocol.record_local(&event).unwrap();
        event
    }
}

/// The peer learns this clock from the hello alone. Copies selected after that
/// hello, but before the restarted peer is accepted, are never sent to it.
#[test]
fn a_restarted_peer_wins_over_copies_made_after_the_hello_it_received() {
    let relay = Harness::new();
    let (ours, theirs) = pipes();
    let a = Device::start(1, 2, Some(ours), Some(&relay));
    let mut b = Peer::meet(2, theirs, || {});
    b.synchronize();
    a.wait("ready", 1);
    drop(b);
    a.wait("disconnected", 1);
    let own = process(2);
    let (input, output, _guard) = outbound::connect_pair(
        &approved(&own, 1),
        &relay.url,
        &relay.token,
        relay.outer.clone(),
    )
    .unwrap();
    let mut b = Peer::meet(2, (Box::new(input), Box::new(output)), || {
        a.copy("one lost copy");
        a.copy("another lost copy");
    });
    a.wait("peer_session_replaced", 1);
    b.synchronize();
    a.wait("ready", 2);
    let fresh = b.copy("fresh after the restart");
    b.send(&fresh);
    assert_eq!(a.receives().as_deref(), Some("fresh after the restart"));
    a.stop().unwrap();
}

/// A copy made while the restarted peer is still in its quiet period is refused
/// there as older than its session, but must not outrank what it copies later.
#[test]
fn a_restarted_peer_wins_over_copies_made_in_its_quiet_period() {
    for (survivor, restarted) in [(1, 2), (2, 1)] {
        let relay = Harness::new();
        let (ours, theirs) = pipes();
        let a = Device::start(survivor, restarted, Some(ours), Some(&relay));
        let mut first = Peer::meet(restarted, theirs, || {});
        first.synchronize();
        a.wait("ready", 1);
        drop(first);
        a.wait("disconnected", 1);
        let b = Device::start(restarted, survivor, None, Some(&relay));
        a.wait("peer_session_replaced", 1);
        a.copy("one early copy");
        a.copy("another early copy");
        b.wait("ready", 1);
        a.wait("ready", 2);
        // Longer than the TTL: nothing is in flight in either direction.
        thread::sleep(Duration::from_millis(u64::from(TTL) + 500));
        b.copy("fresh from the restarted side");
        assert_eq!(
            a.receives().as_deref(),
            Some("fresh from the restarted side")
        );
        a.copy("fresh from the survivor");
        assert_eq!(b.receives().as_deref(), Some("fresh from the survivor"));
        a.stop().unwrap();
        let _ = b.stop();
    }
}

/// Idle drops a selected copy before it is sent. The peer cannot know about it.
#[test]
fn a_copy_dropped_by_idle_does_not_outrank_a_later_peer_copy() {
    let (ours, theirs) = pipes();
    let a = Device::start(1, 2, Some(ours), None);
    let b = Device::start(2, 1, Some(theirs), None);
    a.wait("ready", 1);
    b.wait("ready", 1);
    b.copy("first");
    assert_eq!(a.receives().as_deref(), Some("first"));
    b.wait("peer_application_confirmed", 1);
    a.copy("never sent");
    std::fs::write(a.path("idle"), []).unwrap();
    a.wait("idle", 1);
    b.copy("copied during idle");
    a.wait("peer_buffered_idle", 1);
    // Not deleted: on Windows a deletion in progress is an error to the polling
    // engine, which then stops by design.
    std::fs::rename(a.path("idle"), a.path("idle-ended")).unwrap();
    assert_eq!(a.receives().as_deref(), Some("copied during idle"));
    a.stop().unwrap();
    let _ = b.stop();
}

/// An event which is refused by age still shows how far its source's clock is.
#[test]
fn a_local_copy_is_ordered_after_a_peer_event_refused_by_age() {
    let (ours, theirs) = pipes();
    let a = Device::start(1, 2, Some(ours), None);
    let mut b = Peer::meet(2, theirs, || {});
    b.synchronize();
    a.wait("ready", 1);
    b.copy("superseded");
    let expired = b.protocol.sign_expired("too old").unwrap();
    b.send(&expired);
    a.copy("newer");
    let event = loop {
        if let (Kind::Event, bytes) = wire::read_any(&mut b.input).unwrap() {
            break SignedTextEvent::from_wire(&bytes).unwrap();
        }
    };
    assert!(event.context().lamport > expired.context().lamport);
    a.stop().unwrap();
}

/// Late or lost clock replies let the last sample expire on a working connection.
/// Ages are then unknown: text is not applied, but the session must survive.
#[test]
fn an_expired_clock_sample_skips_peer_text_without_ending_the_session() {
    let ended = [true, false].map(|idle| {
        let (ours, theirs) = pipes();
        // Outlives the quiet period; the next regular probe comes only after 5 s.
        let a = Device::with_sample_lifetime(Some(u64::from(TTL) + 1000), 1, 2, Some(ours), None);
        let mut b = Peer::meet(2, theirs, || {});
        b.synchronize();
        a.wait("ready", 1);
        if idle {
            std::fs::write(a.path("idle"), []).unwrap();
            a.wait("idle", 1);
            let buffered = b.copy("buffered until the sample expires");
            b.send(&buffered);
            a.wait("peer_buffered_idle", 1);
        }
        thread::sleep(Duration::from_millis(1500));
        let event = b.copy("arrives after the sample expired");
        b.send(&event);
        thread::sleep(Duration::from_millis(300));
        assert!(a.applied.try_recv().is_err(), "applied text of unknown age");
        a.stop()
    });
    assert_eq!(ended, [Ok(()), Ok(())], "[buffered, arriving]");
}

/// Copies made on both sides at once: one wins everywhere, whichever that is.
/// Once the first has been delivered, the later one wins.
#[test]
fn simultaneous_copies_converge_on_one_text() {
    let (ours, theirs) = pipes();
    let a = Device::start(1, 2, Some(ours), None);
    let b = Device::start(2, 1, Some(theirs), None);
    a.wait("ready", 1);
    b.wait("ready", 1);
    let content = |device: &Device| device.content.lock().unwrap().clone();
    let rounds = [
        (0, "a1", "b1"),
        (200, "a2", "b2"),
        (330, "a3", "b3"),
        (340, "a4", "b4"),
        (350, "a5", "b5"),
    ];
    for (apart_ms, from_a, from_b) in rounds {
        a.copy(from_a);
        thread::sleep(Duration::from_millis(apart_ms));
        b.copy(from_b);
        let until = Instant::now() + WAIT / 2;
        while content(&a) != content(&b) {
            assert!(Instant::now() < until, "{apart_ms} ms apart: diverged");
            thread::sleep(Duration::from_millis(5));
        }
        let agreed = content(&a);
        assert!([from_a, from_b].contains(&agreed.as_str()));
        // Longer than the send retry: a repeated event changes nothing.
        thread::sleep(Duration::from_millis(SEND_RETRY_INTERVAL_MS + 200));
        assert_eq!([content(&a), content(&b)], [agreed.clone(), agreed]);
    }
    a.copy("first");
    while content(&b) != "first" {
        thread::sleep(Duration::from_millis(5));
    }
    b.copy("second");
    assert!(std::iter::from_fn(|| a.receives()).any(|text| text == "second"));
    a.stop().unwrap();
    let _ = b.stop();
}
