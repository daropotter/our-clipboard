//! One disposable transport generation; application protocol state stays in the owner loop.
use super::group::Member;
use super::status::State as StatusState;
use super::wire::Version;
use super::writer::{Queued, Writer};
use super::*;
use crate::{
    freshness::{Reach, WallClock},
    membership::exchange::Contents,
    wait::Bell,
};
use outbound::{RelayError, RelayLifetime, RelayParts};
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    mpsc::{Receiver, SyncSender},
};
use zeroize::Zeroizing;
fn code(error: Error) -> u8 {
    match error {
        Error::Io => 1,
        Error::Authentication => 2,
        _ => 3,
    }
}
/// The group and the membership head which both ends of a link agreed on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Context {
    pub group: [u8; 32],
    pub membership: [u8; 32],
    /// The local store's removal generation at the end of the membership exchange.
    pub removal_generation: u64,
}
/// What the membership exchange has in this version of the group protocol.
pub(super) fn contents_of(version: u8) -> Contents {
    match version {
        0..=2 => Contents::History,
        _ => Contents::WithRemovals,
    }
}
/// Bounds the membership exchange, which can carry a whole history.
const MEET_LIMIT: Duration = Duration::from_secs(60);
/// How long a connected peer may take for its hello. In a test it may first have to wait for the
/// disk, which takes as long as it takes.
const HELLO_LIMIT: Duration = Duration::from_secs(if cfg!(test) { 60 } else { 15 });
/// A frame or why there is none. It can be text, so it is overwritten once it was looked at or cannot be.
pub(super) type Incoming = Result<(Kind, Zeroizing<Vec<u8>>)>;
pub(super) struct Link {
    pub incoming: Receiver<Incoming>,
    writer: Writer,
    fault: Arc<AtomicU8>,
    _guard: Option<RelayLifetime>,
    /// Peer's Lamport clock from this transport generation's hello. Not judged yet: whoever takes
    /// the link over does that, see [`Link::check_date`].
    pub watermark: u64,
    /// Peer session and TTL from the same hello.
    pub peer: PublicPeer,
    pub ttl: u32,
    /// Lamport clock which this device's own hello stated on this transport.
    pub told: u64,
    /// None for an approved pair, whose context follows from the two keys.
    pub context: Option<Context>,
    pub version: Version,
    /// Rung after each frame which is put into `incoming`, once the session has set it.
    pub bell: Arc<OnceLock<Bell>>,
    /// So many messages find no room next, whether or not there is some.
    #[cfg(test)]
    pub refuses: std::cell::Cell<u32>,
}
fn read_frames(
    mut input: impl Read,
    version: Version,
    incoming: SyncSender<Incoming>,
    failed: Arc<AtomicU8>,
    bell: Arc<OnceLock<Bell>>,
) {
    loop {
        let frame = wire::read_frame(&mut input, version);
        let frame = frame.map(|(kind, bytes)| (kind, Zeroizing::new(bytes)));
        let stop = frame.is_err();
        if let Err(error) = frame.as_ref() {
            failed.fetch_max(code(*error), Ordering::Relaxed);
        }
        let taken = incoming.send(frame).is_ok();
        if let Some(bell) = bell.get() {
            bell.ring();
        }
        if !taken || stop {
            break;
        }
    }
}
fn spawn_writer(output: impl Write + Send + 'static, failed: Arc<AtomicU8>) -> Writer {
    Writer::spawn(output, move |error| {
        failed.fetch_max(code(error), Ordering::Relaxed);
    })
}
/// Wait for the thread which runs the first messages. None means that it ended without a result,
/// was cancelled or took too long.
fn await_setup<T>(
    result: &Receiver<T>,
    limit: Duration,
    control: Option<&outbound::SetupControl>,
) -> Option<T> {
    let until = Instant::now() + limit;
    let until = control.map_or(until, |c| c.until.min(until));
    loop {
        if control.is_some_and(|c| c.cancel.load(Ordering::Relaxed)) || Instant::now() >= until {
            return None;
        }
        match result.recv_timeout(Duration::from_millis(25)) {
            Ok(result) => return Some(result),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return None,
        }
    }
}
impl Link {
    pub fn open(
        input: impl Read + Send + 'static,
        mut output: impl Write + Send + 'static,
        own: Hello,
        expected: Option<ExpectedPeer>,
        guard: Option<RelayLifetime>,
        control: Option<&outbound::SetupControl>,
    ) -> Result<(Self, Hello)> {
        let told = own.watermark;
        own.send(&mut output)?;
        let (hello_tx, hello_rx) = mpsc::sync_channel(1);
        let (incoming_tx, incoming) = mpsc::sync_channel(1);
        let fault = Arc::new(AtomicU8::new(0));
        let failed = fault.clone();
        let bell = Arc::<OnceLock<Bell>>::default();
        let rung = bell.clone();
        thread::spawn(move || {
            let mut input = input;
            let peer = Hello::receive(&mut input);
            let valid = peer.is_ok();
            if hello_tx.send(peer).is_err() || !valid {
                return;
            }
            read_frames(input, Version::First, incoming_tx, failed, rung);
        });
        let hello = await_setup(&hello_rx, HELLO_LIMIT, control).ok_or(Error::Io)??;
        if expected.is_some_and(|e| !same_peer(e, hello.peer)) {
            return Err(Error::Authentication);
        }
        Ok((
            Self {
                incoming,
                writer: spawn_writer(output, fault.clone()),
                fault,
                _guard: guard,
                watermark: hello.watermark,
                peer: hello.peer,
                ttl: hello.ttl,
                told,
                context: None,
                version: Version::First,
                bell,
                #[cfg(test)]
                refuses: Default::default(),
            },
            hello,
        ))
    }
    /// The same for a member of the group. No frame is read or written, and so no text can pass,
    /// before both ends stand at the same stored membership head.
    pub fn open_member(
        mut input: impl Read + Send + 'static,
        mut output: impl Write + Send + 'static,
        own: Hello,
        (member, peer, contents): (Arc<Member>, [u8; 32], Contents),
        version: Version,
        guard: Option<RelayLifetime>,
        control: Option<&outbound::SetupControl>,
    ) -> std::result::Result<(Self, Hello), Failure> {
        let told = own.watermark;
        let (met_tx, met) = mpsc::sync_channel(1);
        thread::spawn(move || {
            let result = member.meet(&peer, own, contents, &mut input, &mut output);
            // Without a receiver the wait is over, and this closes the streams.
            let _ = met_tx.send(result.map(|agreed| (agreed, input, output)));
        });
        // Leaving early drops the guard, which ends the transport and with it the thread.
        let ((hello, context), input, output) =
            await_setup(&met, MEET_LIMIT, control).ok_or(Failure::Transport)??;
        let (incoming_tx, incoming) = mpsc::sync_channel(1);
        let fault = Arc::new(AtomicU8::new(0));
        let failed = fault.clone();
        let bell = Arc::<OnceLock<Bell>>::default();
        let rung = bell.clone();
        thread::spawn(move || read_frames(input, version, incoming_tx, failed, rung));
        Ok((
            Self {
                incoming,
                writer: spawn_writer(output, fault.clone()),
                fault,
                _guard: guard,
                watermark: hello.watermark,
                peer: hello.peer,
                ttl: hello.ttl,
                told,
                context: Some(context),
                version,
                bell,
                #[cfg(test)]
                refuses: Default::default(),
            },
            hello,
        ))
    }
    /// Refuses the link if the peer's Lamport clock cannot be right by this computer's date.
    pub fn check_date(self, wall: &WallClock) -> std::result::Result<Self, Failure> {
        match wall.reach(self.watermark) {
            Reach::Allowed | Reach::Soon => Ok(self),
            Reach::Beyond => Err(Failure::ClockBeyondDate),
        }
    }
    pub fn failure(&self) -> Option<Error> {
        match self.fault.load(Ordering::Relaxed) {
            0 => None,
            1 => Some(Error::Io),
            2 => Some(Error::Authentication),
            _ => Some(Error::Frame),
        }
    }
    pub fn has_room(&self) -> bool {
        #[cfg(test)]
        if self.refuses.get() > 0 {
            return false;
        }
        self.failure().is_none() && self.writer.has_room()
    }
    /// See [`Writer::piece_waits`].
    pub fn piece_waits(&self) -> bool {
        self.writer.piece_waits()
    }
    /// See [`Writer::waits`].
    #[cfg(test)]
    pub fn waits(&self) -> bool {
        self.writer.waits()
    }
    pub fn disconnected(&self) {
        self.fault.fetch_max(1, Ordering::Relaxed);
    }
    /// False if there is no room now. There is some for one [`Kind::Chunk`] and for one other frame, which
    /// goes first. The bytes can be text, so they are overwritten once they were sent or cannot be.
    pub fn queue(&self, kind: Kind, bytes: Vec<u8>) -> Result<bool> {
        let bytes = Zeroizing::new(bytes);
        // An older member would take it for invalid data.
        if !self.version.has(kind) {
            return Err(Error::Worker);
        }
        if let Some(error) = self.failure() {
            return if error == Error::Io {
                Ok(false)
            } else {
                Err(error)
            };
        }
        #[cfg(test)]
        if let Some(left) = self.refuses.get().checked_sub(1) {
            self.refuses.set(left);
            return Ok(false);
        }
        match self.writer.queue(kind, bytes) {
            Queued::Yes => Ok(true),
            Queued::NoRoom => Ok(false),
            Queued::Never => {
                self.fault.fetch_max(1, Ordering::Relaxed);
                Ok(false)
            }
        }
    }
}
fn same_peer(expected: ExpectedPeer, actual: PublicPeer) -> bool {
    expected.key == actual.key && expected.session.is_none_or(|s| s == actual.session)
}
/// The TTL is immutable for a session; only the watermark may move on reconnect.
/// A new session, where one is accepted at all, states its own TTL.
fn check_resumed(current: (PublicPeer, u32), hello: &Hello) -> Result<()> {
    if current.0.session != hello.peer.session || current.1 == hello.ttl {
        Ok(())
    } else {
        Err(Error::Frame)
    }
}
/// How the inner TLS session authenticates the peer; never changes in a run. For a group the
/// question which key may connect is asked again for each connection.
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
pub(super) enum PeerTls {
    Offers {
        identity: RelayIdentity,
        peer: PublicOffer,
        room: Room,
        side: Side,
    },
    Approved(ApprovedPair),
    /// One other member, by its key.
    Group(Arc<Member>, [u8; 32]),
}
impl PeerTls {
    /// What a replacement transport must present. Offers bind one peer session.
    /// An approval or membership binds the device key only, so a restarted peer may return.
    pub fn resume_expectation(&self, peer: PublicPeer) -> ExpectedPeer {
        match self {
            Self::Offers { .. } => peer.into(),
            Self::Approved(_) | Self::Group(..) => ExpectedPeer {
                key: peer.key,
                session: None,
            },
        }
    }
}
/// Why one transport attempt did not produce a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Transport,
    Capacity,
    Timeout,
    /// Relay TLS or access credential.
    AccessDenied,
    /// The peer did not authenticate as the pinned one.
    PeerRejected,
    /// The peer's Lamport clock is beyond what this computer's date and time allow.
    ClockBeyondDate,
    /// Invalid data from the peer or relay, for example another revision.
    Protocol,
    /// The two devices' group memberships have forked.
    MembershipConflict,
    /// One of the devices is not a member, or its membership state was not accepted.
    MembershipRefused,
    /// This process cannot continue.
    Local,
}
impl Failure {
    pub(super) fn error(self) -> Error {
        match self {
            Self::Transport | Self::Capacity | Self::Timeout => Error::Io,
            Self::AccessDenied
            | Self::PeerRejected
            | Self::ClockBeyondDate
            | Self::MembershipConflict
            | Self::MembershipRefused => Error::Authentication,
            Self::Protocol => Error::Frame,
            Self::Local => Error::Setup,
        }
    }
    /// Whether the peer may no longer share this device's membership.
    pub(super) fn of_membership(self) -> bool {
        matches!(self, Self::MembershipConflict | Self::MembershipRefused)
    }
    fn of_hello(error: Error) -> Self {
        match error {
            Error::Io => Self::Transport,
            Error::Authentication => Self::PeerRejected,
            Error::Frame => Self::Protocol,
            Error::Setup | Error::Worker => Self::Local,
        }
    }
}
impl From<RelayError> for Failure {
    fn from(error: RelayError) -> Self {
        match error {
            RelayError::Transport => Self::Transport,
            RelayError::Timeout => Self::Timeout,
            RelayError::Capacity => Self::Capacity,
            RelayError::Authentication => Self::AccessDenied,
            RelayError::PeerAuthentication => Self::PeerRejected,
            RelayError::Protocol => Self::Protocol,
            RelayError::Configuration => Self::Local,
        }
    }
}
/// Identifies one link of a session, counted from 0. A pair has only link 0.
pub(crate) type LinkId = usize;
/// The runner's retry policy and what it reports while there is no transport. A policy for a pair
/// may ignore which link it is asked about.
pub(crate) trait Supervision {
    /// A transport attempt starts.
    fn attempting(&mut self, link: LinkId);
    /// The delay before the next attempt, or None if the failure ends the session.
    /// `joined` tells whether the attempt had reached the relay room.
    fn failed(&mut self, link: LinkId, failure: Failure, joined: bool, jitter: u32) -> Option<u64>;
    fn connected(&mut self, link: LinkId);
    /// State of a disconnected link, with the delay announced for the next attempt.
    fn status(&self, link: LinkId, joined: bool) -> (StatusState, Option<u64>);
    /// One state for all links, while none is connected.
    fn overall(&self, links: &[(LinkId, bool)]) -> (StatusState, Option<u64>) {
        links
            .first()
            .map_or((StatusState::Disconnected, None), |(link, joined)| {
                self.status(*link, *joined)
            })
    }
}
/// A pilot repeats transport failures quickly and stops on every other one.
#[derive(Default)]
pub(super) struct PilotRetry {
    failures: u32,
}
impl Supervision for PilotRetry {
    fn attempting(&mut self, _: LinkId) {}
    fn failed(&mut self, _: LinkId, failure: Failure, _: bool, jitter: u32) -> Option<u64> {
        if failure.error() != Error::Io {
            return None;
        }
        let delay = delay_ms(self.failures, jitter as u8);
        self.failures = self.failures.saturating_add(1);
        Some(delay)
    }
    fn connected(&mut self, _: LinkId) {
        self.failures = 0;
    }
    fn status(&self, _: LinkId, _: bool) -> (StatusState, Option<u64>) {
        (StatusState::Disconnected, None)
    }
}
/// One running transport attempt.
pub(super) struct Attempt {
    pub result: Receiver<std::result::Result<Link, Failure>>,
    pub joined: Arc<AtomicBool>,
}
/// How every link of a session reaches the relay.
#[derive(Clone)]
pub(super) struct Relay {
    pub url: String,
    pub token: Arc<AccessToken>,
    pub outer: Arc<ClientConfig>,
    /// How long one attempt may wait for the peer.
    pub window: Duration,
    pub tcp_wait: Duration,
}
pub(super) struct Reconnector {
    pub tls: PeerTls,
    pub relay: Relay,
    pub cancel: Arc<AtomicBool>,
}
pub(super) struct Cancel(Arc<AtomicBool>);
impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}
impl Reconnector {
    /// `member` is the current end of a group connection; only [`Self::spawn`] makes those.
    fn connect(
        &self,
        member: Option<&ApprovedPair>,
        control: Option<&outbound::SetupControl>,
        patience: Option<&outbound::Patience>,
    ) -> std::result::Result<RelayParts, RelayError> {
        let Relay { url, token, .. } = &self.relay;
        let outer = self.relay.outer.clone();
        let pair = match &self.tls {
            PeerTls::Offers {
                identity,
                peer,
                room,
                side,
            } => {
                return outbound::connect_controlled(
                    identity,
                    outbound::RelayOptions {
                        url,
                        room: *room,
                        side: *side,
                        token,
                        peer,
                        outer,
                    },
                    control,
                );
            }
            PeerTls::Approved(pair) => pair,
            PeerTls::Group(..) => member.ok_or(RelayError::Configuration)?,
        };
        outbound::connect_pair_controlled(pair, url, token, outer, control, patience)
    }
    pub fn initial(&self) -> std::result::Result<RelayParts, RelayError> {
        self.connect(None, None, None)
    }
    pub fn cancel_on_drop(&self) -> Cancel {
        Cancel(self.cancel.clone())
    }
    /// `previous` is the peer session and TTL which this transport continues.
    pub fn spawn(
        self: &Arc<Self>,
        own: PublicPeer,
        ttl: u32,
        watermark: Arc<AtomicU64>,
        expected: ExpectedPeer,
        previous: Option<(PublicPeer, u32)>,
        budget: Duration,
    ) -> Attempt {
        let (tx, result) = mpsc::sync_channel(1);
        let joined = Arc::new(AtomicBool::new(false));
        let config = self.clone();
        let patience = outbound::Patience {
            tcp_wait: self.relay.tcp_wait,
            joined: joined.clone(),
        };
        thread::spawn(move || {
            let result = (|| {
                let control = outbound::SetupControl {
                    until: Instant::now() + budget.min(config.relay.window),
                    cancel: config.cancel.clone(),
                    finished: Arc::new(AtomicBool::new(false)),
                };
                let member = match &config.tls {
                    PeerTls::Group(member, peer) => {
                        Some(((member.clone(), *peer), member.pair(peer)?))
                    }
                    _ => None,
                };
                let (input, output, guard) = config.connect(
                    member.as_ref().map(|(_, pair)| pair),
                    Some(&control),
                    Some(&patience),
                )?;
                // Read the clock after pairing: copies can be selected while waiting.
                let own = Hello {
                    peer: own,
                    ttl,
                    watermark: watermark.load(Ordering::Relaxed),
                };
                let (guard, setup) = (Some(guard), Some(&control));
                let (link, hello) = match member {
                    Some((member, _)) => {
                        let agreed = outbound::group_version(&input)?;
                        let version = match agreed {
                            0 | 1 => Version::First,
                            _ => Version::Second,
                        };
                        let end = (member.0, member.1, contents_of(agreed));
                        Link::open_member(input, output, own, end, version, guard, setup)?
                    }
                    None => Link::open(input, output, own, Some(expected), guard, setup)
                        .map_err(Failure::of_hello)?,
                };
                if let Some(previous) = previous {
                    check_resumed(previous, &hello).map_err(Failure::of_hello)?;
                }
                control.finished.store(true, Ordering::Relaxed);
                Ok(link)
            })();
            let _ = tx.send(result);
        });
        Attempt { result, joined }
    }
}
pub(super) fn clock_stalled(now: u64, last: u64) -> bool {
    now < last || now - last > wire::CLOCK_SAMPLE_LIFETIME_MS + PROBE_TIMEOUT_MS
}
pub(super) fn delay_ms(failures: u32, jitter: u8) -> u64 {
    (250u64.saturating_mul(1u64 << failures.min(4)) + u64::from(jitter)).min(4000)
}
#[cfg(test)]
mod tests {
    use super::*;
    /// Endless frames which a later version may have added.
    struct Flood(Arc<std::sync::atomic::AtomicUsize>);
    impl Read for Flood {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            const FRAME: &[u8; 10] = b"OCdf\x01\xff\0\0\0\0";
            for byte in buffer.iter_mut() {
                *byte = FRAME[self.0.fetch_add(1, Ordering::Relaxed) % FRAME.len()];
            }
            Ok(buffer.len())
        }
    }
    #[test]
    fn ignored_frames_wait_for_the_session_like_all_others() {
        let read = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (incoming_tx, incoming) = mpsc::sync_channel(1);
        let input = Flood(read.clone());
        let reader = thread::spawn(move || {
            read_frames(
                input,
                Version::Second,
                incoming_tx,
                Default::default(),
                Default::default(),
            )
        });
        for taken in 1..=5 {
            let frame = incoming.recv_timeout(Duration::from_secs(10)).unwrap();
            assert_eq!(frame, Ok((Kind::Ignored, Zeroizing::default())));
            thread::sleep(Duration::from_millis(20));
            // One in the queue and one which waits for room there.
            assert!(read.load(Ordering::Relaxed) <= (taken + 2) * 10);
        }
        drop(incoming);
        reader.join().unwrap();
    }
    #[test]
    fn only_the_same_public_key_and_session_can_resume() {
        let a = SigningPeer::new().unwrap().public();
        let b = SigningPeer::new().unwrap().public();
        assert!(same_peer(a.into(), a));
        assert!(!same_peer(a.into(), b));
        assert!(!same_peer(
            a.into(),
            PublicPeer {
                key: a.key,
                session: b.session
            }
        ));
        assert!(!same_peer(
            a.into(),
            PublicPeer {
                key: b.key,
                session: a.session
            }
        ));
    }
    #[test]
    fn first_contact_of_an_approved_pair_still_pins_the_hello_key() {
        let peer = SigningPeer::new().unwrap().public();
        let expected = ExpectedPeer {
            key: peer.key,
            session: None,
        };
        assert!(same_peer(expected, peer));
        assert!(!same_peer(expected, SigningPeer::new().unwrap().public()));
    }
    #[test]
    fn silent_connection_loss_cannot_keep_a_stale_clock_link_alive_forever() {
        let limit = wire::CLOCK_SAMPLE_LIFETIME_MS + PROBE_TIMEOUT_MS;
        assert!(!clock_stalled(100, 100));
        assert!(!clock_stalled(100 + limit, 100));
        assert!(clock_stalled(101 + limit, 100));
        assert!(clock_stalled(99, 100));
    }
    #[test]
    fn changed_session_hello_is_rejected_before_any_frame_dispatch() {
        let own = SigningPeer::new().unwrap().public();
        let expected = SigningPeer::new().unwrap().public();
        let changed = PublicPeer {
            key: expected.key,
            session: own.session,
        };
        let mut hello = Vec::new();
        hello_for(changed, 9).send(&mut hello).unwrap();
        assert!(matches!(
            Link::open(
                std::io::Cursor::new(hello),
                Vec::new(),
                hello_for(own, 0),
                Some(expected.into()),
                None,
                None
            ),
            Err(Error::Authentication)
        ));
    }
    fn hello_for(peer: PublicPeer, watermark: u64) -> Hello {
        Hello {
            peer,
            ttl: 2000,
            watermark,
        }
    }
    #[test]
    fn only_an_approval_lets_a_new_peer_session_resume() {
        let identity = |seed| Arc::new(crate::identity::DeviceIdentity::from_test_seed(seed));
        let key = identity(2).public_key();
        let peer = PublicPeer {
            key,
            session: SigningPeer::new().unwrap().public().session,
        };
        let restarted = PublicPeer {
            key,
            session: SigningPeer::new().unwrap().public().session,
        };
        let stranger = SigningPeer::new().unwrap().public();
        let approved = PeerTls::Approved(ApprovedPair::new(identity(1), key).unwrap());
        assert!(same_peer(approved.resume_expectation(peer), restarted));
        assert!(!same_peer(approved.resume_expectation(peer), stranger));
        let offers = PeerTls::Offers {
            identity: RelayIdentity::generate().unwrap(),
            peer: RelayIdentity::generate().unwrap().public_offer(),
            room: Room::parse(&"1".repeat(64)).unwrap(),
            side: Side::A,
        };
        assert!(same_peer(offers.resume_expectation(peer), peer));
        assert!(!same_peer(offers.resume_expectation(peer), restarted));
    }
    #[test]
    fn resume_accepts_a_moved_watermark_but_not_a_changed_ttl() {
        let own = SigningPeer::new().unwrap().public();
        let peer = SigningPeer::new().unwrap().public();
        let mut bytes = Vec::new();
        hello_for(peer, 9).send(&mut bytes).unwrap();
        let (link, hello) = Link::open(
            std::io::Cursor::new(bytes),
            Vec::new(),
            hello_for(own, 0),
            Some(peer.into()),
            None,
            None,
        )
        .unwrap();
        assert_eq!(link.watermark, 9);
        assert_eq!(check_resumed((peer, 2000), &hello), Ok(()));
        assert_eq!(check_resumed((peer, 3000), &hello), Err(Error::Frame));
        // A different session has no earlier TTL to keep.
        assert_eq!(check_resumed((own, 3000), &hello), Ok(()));
    }
    #[test]
    fn retry_never_masks_auth_or_protocol_errors_and_backoff_is_bounded() {
        for error in [
            RelayError::Authentication,
            RelayError::PeerAuthentication,
            RelayError::Configuration,
            RelayError::Protocol,
        ] {
            let failure = Failure::from(error);
            assert_eq!(PilotRetry::default().failed(0, failure, false, 0), None);
            assert_ne!(failure.error(), Error::Io);
        }
        for error in [
            RelayError::Transport,
            RelayError::Timeout,
            RelayError::Capacity,
        ] {
            let mut pilot = PilotRetry::default();
            assert_eq!(pilot.failed(0, error.into(), false, 0), Some(250));
            assert_eq!(pilot.failed(0, error.into(), false, 0), Some(500));
            pilot.connected(0);
            assert_eq!(pilot.failed(0, error.into(), false, 0), Some(250));
        }
        assert_eq!(delay_ms(0, 0), 250);
        assert_eq!(delay_ms(1, 0), 500);
        assert_eq!(delay_ms(100, 255), 4000);
    }
}
