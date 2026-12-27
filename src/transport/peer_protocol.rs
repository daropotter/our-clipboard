//! Bounded synthetic protocol; public signing keys/sessions come from trusted setup pipes.
use super::chunks::{ABILITIES_BYTES, MAX_CHUNK_FRAME, MIN_CHUNK_FRAME, ROOM_BYTES, is_fetch};
use super::offer::{ANSWER_BYTES, OFFER_BYTES, Offer};
use super::*;
use crate::freshness::{BufferError, BufferedDelivery};
use crate::native_session::NativeSession;
use crate::receipts::{
    Answer, DeliveryOutcome, DeliveryTracker, ExpectedReceiver, RECEIPT_BYTES, RECEIPT_V2_BYTES,
    ReceiptContext, ReceiptDecision, SignedApplicationReceipt, SignedReceipt, SkipReason,
    VerifiedReceipt,
};
use crate::{
    events::{
        EventContext, EventError, ReplayDecision, SessionBinding, SessionId, SignedTextEvent,
        TEXT_EVENT_WIRE_OVERHEAD,
    },
    freshness::{
        ADMISSION_CAPACITY, AdmissionError, AgeClaim, BootClock, ClockBinding, ClockError,
        ClockEstimate, ClockPolicy, ClockProbe, ClockReply, ClockRequest, DeliveryDecision,
        DeliveryError, DeliveryReceiver, DurableAdmission, Freshness, PeerState, PendingEvent,
        ReceiverBinding, ReceiverSession, SessionClock, StateError,
    },
    identity::{DeviceId, DeviceIdentity},
};
use zeroize::Zeroizing;
/// A probe crosses the relay twice, so this is twice the sum of both devices' latencies to it.
/// Each age interval contains the measured round trip of its own sample: a slower one costs usable
/// TTL, never safety. Both ends decide for themselves; nothing on the wire carries this.
pub(super) const CLOCK_MAX_RTT_MS: u64 = 1000;
pub(super) const CLOCK_SAMPLE_LIFETIME_MS: u64 = 20_000;
// Avoid creating the first event exactly on the uncertain quiet-period boundary.
// Every candidate still undergoes the full interval-based freshness check.
const QUIET_BOUNDARY_MARGIN_MS: u64 = 100;
pub(super) const TTL: u32 = 2000;
const MAX_HELLO_TTL: u32 = 30_000;
const HELLO_MAGIC: &[u8; 4] = b"OChl";
const HELLO_VERSION: u8 = 1;
// No capability is defined yet; an unknown bit is never silently ignored.
const HELLO_FLAGS: u8 = 0;
/// flags, TTL, public key, session and Lamport watermark after magic/version.
const HELLO_BODY_BYTES: usize = 1 + 4 + 32 + 16 + 8;
/// How many replaced sessions are remembered for each peer.
const MAX_RETIRED_SESSIONS: usize = 64;
const GROUP: [u8; 32] = [1; 32];
const MEMBERSHIP: [u8; 32] = [2; 32];
const FRAME_MAGIC: &[u8; 5] = b"OCdf\x01";
/// Which frames a connection carries. Both ends agreed on it in the TLS handshake; pairs and older
/// group members only know the first one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Version {
    #[default]
    First,
    /// Receipts of version 2 instead of those of version 1, and frames which may be ignored.
    Second,
}
/// In the second version a frame of an unknown kind from here on is ignored, so that later versions
/// can add some. Only its payload is skipped while reading; it takes its place in the queue and
/// among the frames of a round like any other, so that many of them cost no more. Every other
/// unknown kind is invalid data, as in the first version.
///
/// The kinds for passing on events are in this range: the first builds with the second version do
/// not know them. They never answer an offer, so they are never sent a [`Kind::Forward`].
const FIRST_IGNORABLE_KIND: u8 = 128;
const MAX_IGNORED_BYTES: usize = 64 * 1024;
/// The largest event which one frame passes on, so that nobody ever takes it for invalid data.
pub(super) const MAX_FORWARD_BYTES: usize = MAX_IGNORED_BYTES;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Request = 1,
    Reply = 2,
    Event = 3,
    Applied = 4,
    Ready = 5,
    Retry = 6,
    Rejected = 7,
    /// A receipt of version 2.
    Receipt = 8,
    /// This device holds the text of an event of another member: see [`super::offer::Offer`].
    Offer = 128,
    /// Whether it is wanted.
    Answer = 129,
    /// An event of another member which was asked for, as its source has signed it.
    Forward = 130,
    /// A receipt of version 2 which passes through another member, as its receiver has signed it.
    PassedReceipt = 131,
    /// What the peer understands beyond the version. Builds which do not say it know nothing of the
    /// kinds below, and are never sent any.
    Abilities = 132,
    /// The event of an offer is wanted in pieces: see [`super::chunks`].
    Fetch = 133,
    /// How much more of it there is room for.
    Room = 134,
    /// A piece of it.
    Chunk = 135,
    /// Any other kind from [`FIRST_IGNORABLE_KIND`] on, without its payload. Never sent.
    Ignored = 0,
}
impl Version {
    pub fn has(self, kind: Kind) -> bool {
        match kind {
            Kind::Applied => self == Self::First,
            Kind::Receipt
            | Kind::Offer
            | Kind::Answer
            | Kind::Forward
            | Kind::PassedReceipt
            | Kind::Abilities
            | Kind::Fetch
            | Kind::Room
            | Kind::Chunk => self == Self::Second,
            Kind::Ignored => false,
            _ => true,
        }
    }
}
fn valid(kind: Kind, n: usize) -> bool {
    match kind {
        Kind::Request => n == 197,
        Kind::Reply => n == 282,
        Kind::Event => (TEXT_EVENT_WIRE_OVERHEAD + 1
            ..=crate::text::MAX_TEXT_BYTES + TEXT_EVENT_WIRE_OVERHEAD)
            .contains(&n),
        Kind::Applied => n == RECEIPT_BYTES,
        Kind::Receipt | Kind::PassedReceipt => n == RECEIPT_V2_BYTES,
        Kind::Offer => n == OFFER_BYTES,
        Kind::Answer => n == ANSWER_BYTES,
        Kind::Forward => (TEXT_EVENT_WIRE_OVERHEAD + 1..=MAX_FORWARD_BYTES).contains(&n),
        Kind::Abilities => n == ABILITIES_BYTES,
        Kind::Fetch => is_fetch(n),
        Kind::Room => n == ROOM_BYTES,
        Kind::Chunk => (MIN_CHUNK_FRAME..=MAX_CHUNK_FRAME).contains(&n),
        Kind::Retry | Kind::Rejected => n == 32,
        Kind::Ready => n == 1,
        Kind::Ignored => false,
    }
}
pub(super) fn send(stream: &mut impl Write, kind: Kind, bytes: &[u8]) -> Result<()> {
    if !valid(kind, bytes.len()) {
        return Err(Error::Frame);
    }
    stream.write_all(FRAME_MAGIC).map_err(io_error)?;
    stream.write_all(&[kind as u8]).map_err(io_error)?;
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .map_err(io_error)?;
    stream.write_all(bytes).map_err(io_error)?;
    stream.flush().map_err(io_error)
}
pub(super) fn receive(stream: &mut impl Read, kind: Kind) -> Result<Vec<u8>> {
    let mut header = [0; 10];
    stream.read_exact(&mut header).map_err(io_error)?;
    let n = u32::from_be_bytes(header[6..].try_into().map_err(|_| Error::Frame)?) as usize;
    if &header[..5] != FRAME_MAGIC || header[5] != kind as u8 || !valid(kind, n) {
        return Err(Error::Frame);
    }
    let mut bytes = vec![0; n];
    stream.read_exact(&mut bytes).map_err(io_error)?;
    Ok(bytes)
}
#[cfg(test)]
pub(super) fn read_any(stream: &mut impl Read) -> Result<(Kind, Vec<u8>)> {
    read_frame(stream, Version::First)
}
pub(super) fn read_frame(stream: &mut impl Read, version: Version) -> Result<(Kind, Vec<u8>)> {
    let mut h = [0; 10];
    stream.read_exact(&mut h).map_err(io_error)?;
    let n = u32::from_be_bytes(h[6..].try_into().map_err(|_| Error::Frame)?) as usize;
    let kind = match h[5] {
        1 => Kind::Request,
        2 => Kind::Reply,
        3 => Kind::Event,
        4 => Kind::Applied,
        5 => Kind::Ready,
        6 => Kind::Retry,
        7 => Kind::Rejected,
        8 => Kind::Receipt,
        128 => Kind::Offer,
        129 => Kind::Answer,
        130 => Kind::Forward,
        131 => Kind::PassedReceipt,
        132 => Kind::Abilities,
        133 => Kind::Fetch,
        134 => Kind::Room,
        135 => Kind::Chunk,
        FIRST_IGNORABLE_KIND.. if version == Version::Second => {
            if &h[..5] != FRAME_MAGIC || n > MAX_IGNORED_BYTES {
                return Err(Error::Frame);
            }
            let skipped = std::io::copy(&mut stream.take(n as u64), &mut std::io::sink());
            return match skipped.map_err(io_error)? {
                skipped if skipped == n as u64 => Ok((Kind::Ignored, Vec::new())),
                _ => Err(Error::Io),
            };
        }
        _ => return Err(Error::Frame),
    };
    if &h[..5] != FRAME_MAGIC || !version.has(kind) || !valid(kind, n) {
        return Err(Error::Frame);
    }
    // It can be text, and the rest of it may never come.
    let mut bytes = Zeroizing::new(vec![0; n]);
    stream.read_exact(&mut bytes).map_err(io_error)?;
    Ok((kind, std::mem::take(&mut *bytes)))
}
#[derive(Clone, Copy)]
pub(super) struct PublicPeer {
    pub key: [u8; 32],
    pub session: SessionId,
}
impl From<PublicPeer> for ExpectedReceiver {
    fn from(peer: PublicPeer) -> Self {
        Self {
            device: DeviceId::from_public_key(&peer.key),
            session: peer.session,
        }
    }
}
/// What is known about a peer before its hello.
#[derive(Clone, Copy)]
pub(super) struct ExpectedPeer {
    pub key: [u8; 32],
    /// Unknown only for an approved pair, whose inner TLS already proved the key.
    /// Offers bind one session, which reconnects must present again.
    pub session: Option<SessionId>,
}
impl From<PublicPeer> for ExpectedPeer {
    fn from(peer: PublicPeer) -> Self {
        Self {
            key: peer.key,
            session: Some(peer.session),
        }
    }
}
/// First message on every transport generation, inside the pinned inner TLS.
/// Wire: magic, version, flags, TTL, key, session, watermark; integers big-endian.
#[derive(Clone, Copy)]
pub(super) struct Hello {
    pub peer: PublicPeer,
    /// Sender's session TTL; it must not change when the session reconnects.
    pub ttl: u32,
    /// Sender's Lamport clock, so copies the receiver never saw still order first.
    pub watermark: u64,
}
impl Hello {
    pub fn send(&self, out: &mut impl Write) -> Result<()> {
        let mut bytes = Vec::with_capacity(HELLO_MAGIC.len() + 1 + HELLO_BODY_BYTES);
        bytes.extend_from_slice(HELLO_MAGIC);
        bytes.push(HELLO_VERSION);
        bytes.push(HELLO_FLAGS);
        bytes.extend(self.ttl.to_be_bytes());
        bytes.extend_from_slice(&self.peer.key);
        bytes.extend_from_slice(&self.peer.session.0);
        bytes.extend(self.watermark.to_be_bytes());
        out.write_all(&bytes).map_err(io_error)?;
        out.flush().map_err(io_error)
    }
    pub fn receive(input: &mut impl Read) -> Result<Self> {
        // Reject another protocol or version before waiting for a body of this layout.
        let mut prefix = [0; 5];
        input.read_exact(&mut prefix).map_err(io_error)?;
        if &prefix[..4] != HELLO_MAGIC || prefix[4] != HELLO_VERSION {
            return Err(Error::Frame);
        }
        let mut flags = [0; 1];
        let mut ttl = [0; 4];
        let mut key = [0; 32];
        let mut session = [0; 16];
        let mut watermark = [0; 8];
        input.read_exact(&mut flags).map_err(io_error)?;
        input.read_exact(&mut ttl).map_err(io_error)?;
        input.read_exact(&mut key).map_err(io_error)?;
        input.read_exact(&mut session).map_err(io_error)?;
        input.read_exact(&mut watermark).map_err(io_error)?;
        let ttl = u32::from_be_bytes(ttl);
        if flags[0] != HELLO_FLAGS || !(1..=MAX_HELLO_TTL).contains(&ttl) {
            return Err(Error::Frame);
        }
        Ok(Self {
            peer: PublicPeer {
                key,
                session: SessionId(session),
            },
            ttl,
            watermark: u64::from_be_bytes(watermark),
        })
    }
}
pub(super) struct SigningPeer {
    /// Shared, never copied: an approved-pair transport signs with the same key.
    pub(super) identity: Arc<DeviceIdentity>,
    public: PublicPeer,
}
impl SigningPeer {
    pub fn new() -> Result<Self> {
        Self::with_identity(DeviceIdentity::generate().map_err(|_| Error::Setup)?)
    }
    pub fn with_identity(identity: DeviceIdentity) -> Result<Self> {
        let public = PublicPeer {
            key: identity.public_key(),
            session: SessionId::random().map_err(|_| Error::Setup)?,
        };
        Ok(Self {
            identity: Arc::new(identity),
            public,
        })
    }
    pub fn public(&self) -> PublicPeer {
        self.public
    }
}
#[derive(Clone, Copy)]
pub(super) struct Settings {
    pub group: [u8; 32],
    pub membership: [u8; 32],
    pub ttl: u32,
    pub policy: ClockPolicy,
}
/// What became of a buffered event which was tried again.
pub(super) enum Retried {
    Nothing,
    /// It cannot be applied any more.
    Dropped(DeliveryOutcome),
    /// None if the write failed; the event is then kept.
    Tried(Box<SignedTextEvent>, Option<DeliveryDecision>),
}
/// What makes an event invalid here, as opposed to one which is only skipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Flaw {
    /// The device which it names as its source has not signed it, or it is of another group. Everybody
    /// can tell, and nobody accepts such an event.
    Forged,
    /// Its source is not trusted here. Another member may not know that yet.
    UntrustedSource,
    /// It names a membership head, or a session of its source, which is not the one known here.
    NotCurrent,
    /// Its source has also signed something else which cannot be true together with it: two events
    /// with the same number or the same place in the order, or a later one with a lower clock. Only
    /// who has seen both can tell.
    Contradiction,
    /// Its clock is beyond what the date of this computer allows. That of another one may allow it.
    BeyondDate,
}
impl Flaw {
    /// Whether the device which has sent the event to this one is at fault. A source always is, for
    /// what it has signed itself. Another member is only if it had to refuse the event as well. Else
    /// a source could make two honest members close their connection.
    pub fn blames_sender(self, is_source: bool) -> bool {
        is_source || self == Self::Forged
    }
}
/// Why an event was not even considered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refused {
    Flaw(Flaw),
    /// Not because of the event.
    Failed(Error),
}
impl From<Flaw> for Refused {
    fn from(flaw: Flaw) -> Self {
        Self::Flaw(flaw)
    }
}
impl From<Error> for Refused {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}
/// For whoever got the event from its source.
impl From<Refused> for Error {
    fn from(refused: Refused) -> Self {
        match refused {
            Refused::Flaw(_) => Self::Frame,
            Refused::Failed(error) => error,
        }
    }
}
pub(super) struct Protocol {
    signing: SigningPeer,
    /// The current session of every peer met in this run, the first one first. A pair has one.
    peers: Vec<PublicPeer>,
    /// The latest replaced sessions of each peer; none of them can become current again.
    retired: Vec<([u8; 32], SessionId)>,
    /// Earlier membership heads of this session's group; always empty for a pair.
    former: Vec<[u8; 32]>,
    delivery: BufferedDelivery,
    settings: Settings,
    ready_at: u64,
    /// Ephemeral state lives and dies with the session; durable state has none.
    _directory: Option<tempfile::TempDir>,
}
impl Protocol {
    pub fn new(signing: SigningPeer, peer: PublicPeer) -> Result<Self> {
        Self::with_settings(
            signing,
            peer,
            Settings {
                group: GROUP,
                membership: MEMBERSHIP,
                ttl: TTL,
                policy: ClockPolicy::new(
                    CLOCK_MAX_RTT_MS,
                    CLOCK_SAMPLE_LIFETIME_MS,
                    Some(1000),
                    Some(1),
                )
                .map_err(|_| Error::Setup)?,
            },
            None,
        )
    }
    pub fn with_settings(
        signing: SigningPeer,
        peer: PublicPeer,
        settings: Settings,
        durable: Option<PeerState>,
    ) -> Result<Self> {
        let mut protocol = Self::without_peers(signing, settings, durable)?;
        protocol.admit_member(peer)?;
        Ok(protocol)
    }
    /// A group session which has admitted nobody yet. Its quiet period starts now.
    pub fn without_peers(
        signing: SigningPeer,
        settings: Settings,
        durable: Option<PeerState>,
    ) -> Result<Self> {
        let now = now()?;
        let gate = ReceiverSession::after_authenticated_handshake(
            ReceiverBinding {
                group: settings.group,
                membership: settings.membership,
                receiver: signing.identity.id(),
                session: signing.public.session,
            },
            now,
            settings.ttl,
        )
        .map_err(|_| Error::Frame)?;
        let (state, directory) = match durable {
            Some(durable) => {
                let state = durable.open(gate).map_err(|error| {
                    eprintln!("{}", state_message(error));
                    Error::Worker
                })?;
                (state, None)
            }
            None => {
                let (state, directory) = ephemeral_state(gate)?;
                (state, Some(directory))
            }
        };
        let delivery = BufferedDelivery::new(
            DeliveryReceiver::new(state),
            crate::text::MAX_TEXT_BYTES + TEXT_EVENT_WIRE_OVERHEAD,
        )
        .map_err(|_| Error::Setup)?;
        Ok(Self {
            signing,
            peers: Vec::new(),
            retired: Vec::new(),
            former: Vec::new(),
            delivery,
            ready_at: now + u64::from(settings.ttl) + QUIET_BOUNDARY_MARGIN_MS,
            settings,
            _directory: directory,
        })
    }
    /// Adopt the session named by an authenticated hello; true if it is a new one.
    /// The old session is retired: its pending event is dropped and its replay
    /// sequence restarts, while the Lamport clock and watermarks are kept. The
    /// local session, and so its quiet boundary, does not change. The caller
    /// decides whether this peer may replace its session at all, and must discard
    /// its clock estimate and unconfirmed publication.
    pub fn replace_peer_session(&mut self, peer: PublicPeer) -> Result<bool> {
        let at = self
            .peers
            .iter()
            .position(|known| known.key == peer.key)
            .ok_or(Error::Authentication)?;
        if self.retired.contains(&(peer.key, peer.session)) {
            return Err(Error::Authentication);
        }
        let old = self.peers[at].session;
        if peer.session == old {
            return Ok(false);
        }
        self.activate(peer)?;
        // A device which returns to an even older session gains nothing over starting a new one.
        // Either way its events must be fresh and ordered after all which it has sent before.
        let same = |(key, _): &([u8; 32], SessionId)| *key == peer.key;
        if self.retired.iter().filter(|known| same(known)).count() >= MAX_RETIRED_SESSIONS
            && let Some(oldest) = self.retired.iter().position(same)
        {
            self.retired.remove(oldest);
        }
        self.retired.push((peer.key, old));
        self.peers[at] = peer;
        Ok(true)
    }
    /// The same for a device which was just met as a trusted member at the session's membership
    /// head. Unlike the peer of a pair it may be new to this session, or have been away while the
    /// head moved.
    pub fn admit_member(&mut self, peer: PublicPeer) -> Result<bool> {
        if self.peers.iter().any(|known| known.key == peer.key) {
            let replaced = self.replace_peer_session(peer)?;
            if !replaced {
                self.activate(peer)?;
            }
            return Ok(replaced);
        }
        self.activate(peer)?;
        self.peers.push(peer);
        Ok(false)
    }
    /// From now on events of this session are considered, if they name the current membership.
    /// There is room for a limited number of devices over the life of a group; being one too many
    /// concerns that device alone.
    fn activate(&mut self, peer: PublicPeer) -> Result<()> {
        self.delivery
            .activate_authenticated_source(SessionBinding {
                group: self.settings.group,
                membership: self.settings.membership,
                source: DeviceId::from_public_key(&peer.key),
                session: peer.session,
            })
            .map_err(receive_error)
    }
    /// The only peer of a controlled fixture.
    fn sole_peer(&self) -> PublicPeer {
        self.peers[0]
    }
    pub fn membership(&self) -> [u8; 32] {
        self.settings.membership
    }
    /// The group has a new membership head. The receiver moves to it, no peer is considered until
    /// [`Self::admit_member`] says that it was met there, and a buffered event is dropped, all in
    /// one step. The local session with its quiet boundary, the sequences, the Lamport clock and
    /// the current winner stay. The caller must first discard its publication, and then its clock
    /// estimates, which belong to the old head.
    pub fn rebind_membership(&mut self, membership: [u8; 32]) -> Result<()> {
        self.delivery
            .rebind_membership(membership, &[])
            .map_err(|_| Error::Worker)?;
        self.former.push(self.settings.membership);
        self.settings.membership = membership;
        Ok(())
    }
    /// Whether an event names an earlier membership head. It is dropped without an error, since
    /// its source may have signed it just before it learned the new one.
    pub fn is_former(&self, event: &SignedTextEvent) -> bool {
        self.former.contains(&event.context().membership)
    }
    #[cfg(test)]
    pub fn add_former(&mut self, membership: [u8; 32]) {
        self.former.push(membership);
    }
    /// Forget a buffered event of a device which may no longer be a member.
    pub fn drop_pending_from(&mut self, peer: &[u8; 32]) {
        self.delivery
            .drop_pending_from(DeviceId::from_public_key(peer));
    }
    /// The device whose event is buffered.
    pub fn pending_source(&self) -> Option<DeviceId> {
        self.delivery.pending_source().map(|b| b.source)
    }
    #[cfg(test)]
    pub fn own(&self) -> PublicPeer {
        self.signing.public
    }
    #[cfg(test)]
    pub fn pending_session(&self) -> Option<SessionId> {
        self.delivery.pending_source().map(|b| b.session)
    }
    fn incoming_binding(&self, peer: &PublicPeer) -> ClockBinding {
        ClockBinding {
            group: self.settings.group,
            membership: self.settings.membership,
            source: DeviceId::from_public_key(&peer.key),
            source_session: peer.session,
            receiver: self.signing.identity.id(),
            receiver_session: self.signing.public.session,
        }
    }
    pub fn calibrate(&self, stream: &mut (impl Read + Write)) -> Result<ClockEstimate> {
        let peer = self.sole_peer();
        let probe =
            ClockProbe::start(self.incoming_binding(&peer), now()?).map_err(|_| Error::Frame)?;
        send(stream, Kind::Request, &probe.request().to_wire())?;
        let reply =
            ClockReply::from_wire(&receive(stream, Kind::Reply)?).map_err(|_| Error::Frame)?;
        // Explicit test-host assumptions; not production-wide bounds.
        probe
            .finish(&reply, &peer.key, now()?, self.settings.policy)
            .map_err(|_| Error::Frame)
    }
    pub fn answer_clock(&self, stream: &mut (impl Read + Write)) -> Result<()> {
        let request =
            ClockRequest::from_wire(&receive(stream, Kind::Request)?).map_err(|_| Error::Frame)?;
        let received = now()?;
        let b = request.binding();
        let expected = self.incoming_binding(&self.sole_peer());
        if b.group != expected.group
            || b.membership != expected.membership
            || b.source != expected.receiver
            || b.source_session != expected.receiver_session
            || b.receiver != expected.source
            || b.receiver_session != expected.source_session
        {
            return Err(Error::Frame);
        }
        let reply = ClockReply::sign(&request, &self.signing.identity, received, now()?)
            .map_err(|_| Error::Frame)?;
        send(stream, Kind::Reply, &reply.to_wire())
    }
    pub fn wait_ready(&self) -> Result<()> {
        while now()? < self.ready_at {
            thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }
    /// Apply the watermark from a verified hello before any later local copy.
    pub fn observe_watermark(&mut self, watermark: u64) -> Result<()> {
        self.delivery
            .observe_watermark(watermark)
            .map_err(receive_error)
    }
    /// The own clock is implausible by this computer's date. The caller must first discard its
    /// publication, and end every connection: see [`crate::freshness::Admission`].
    pub fn forget_beyond(&mut self, ceiling: u64) -> Result<()> {
        self.delivery
            .forget_beyond(ceiling)
            .map_err(|_| Error::Worker)
    }
    /// Current Lamport clock, advertised in the next hello.
    pub fn watermark(&self) -> u64 {
        self.delivery.clock()
    }
    /// Lamport clock of the copy which currently wins here. A device which has not been told of
    /// it can make copies that lose here.
    pub fn winner_clock(&self) -> u64 {
        self.delivery.winner_clock()
    }
    /// Whether this is the copy which currently wins here. Another one can have the same clock.
    pub fn is_winner(&self, event: &SignedTextEvent) -> bool {
        self.winner_clock() == event.context().lamport
            && self.delivery.winner_hash() == Some(event.envelope_hash())
    }
    /// Whether this event was admitted before. Its signature must have been verified.
    pub fn seen(&self, event: &ReceiptContext) -> ReplayDecision {
        self.delivery.seen(&event.event, &event.envelope_hash)
    }
    pub fn winner_hash(&self) -> Option<[u8; 32]> {
        self.delivery.winner_hash()
    }
    pub fn is_own(&self, device: DeviceId) -> bool {
        device == self.signing.identity.id()
    }
    /// Whether the offered event would win here and is not here yet. That its source has signed it is
    /// only known once it is.
    pub fn needs(&self, offer: &Offer) -> bool {
        if self.winner_hash() == Some(offer.hash) {
            return !self.delivery.has_text(&offer.hash);
        }
        let order = Some((offer.lamport, offer.source));
        let key = offer.key(self.settings.group);
        order > self.delivery.winner_order()
            && self.delivery.seen(&key, &offer.hash) == ReplayDecision::New
    }
    /// Whether an event with this number and hash was admitted before, or a later one of its source.
    pub fn seen_offered(&self, offer: &Offer) -> ReplayDecision {
        let key = offer.key(self.settings.group);
        self.delivery.seen(&key, &offer.hash)
    }
    fn claim(&self, offer: &Offer) -> AgeClaim {
        AgeClaim {
            source: SessionBinding {
                group: self.settings.group,
                membership: self.settings.membership,
                source: offer.source,
                session: offer.session,
            },
            created_boot_ms: offer.created_boot_ms,
            ttl_ms: offer.ttl_ms,
        }
    }
    /// How long the offered event can still be applied. None if that is not known.
    pub fn left_ms(&self, offer: &Offer, estimate: &ClockEstimate) -> Option<u64> {
        let now = SessionClock.now_ms().ok()?;
        let left = estimate.left_ms(&self.claim(offer), self.delivery.receiver(), now);
        left.ok()
    }
    /// How old the offered event is now, if it is what the offer says.
    pub fn freshness_of(
        &self,
        offer: &Offer,
        estimate: &ClockEstimate,
    ) -> std::result::Result<Freshness, ClockError> {
        let claim = self.claim(offer);
        estimate.assess_claim(&claim, self.delivery.receiver(), SessionClock.now_ms()?)
    }
    /// Whether this event still wins here, but its text is gone before it was applied. Its signature
    /// must have been verified.
    pub fn lost(&self, event: &ReceiptContext) -> bool {
        self.seen(event) == ReplayDecision::Duplicate
            && self.delivery.winner_hash() == Some(event.envelope_hash)
            && !self.delivery.has_text(&event.envelope_hash)
    }
    /// Raise the clock to that of an event from the current session of its source, as an older
    /// device does it: at once. A session puts the commit off.
    #[cfg(test)]
    pub fn observe_event_clock(
        &mut self,
        event: &SignedTextEvent,
        peer: &PublicPeer,
    ) -> Result<()> {
        let lamport = event.context().lamport;
        // An admitted event has already moved the clock beyond its own.
        if lamport <= self.watermark() || !self.is_from(event, peer) {
            return Ok(());
        }
        self.observe_watermark(lamport)
    }
    /// Whether the current session of this peer has signed the event.
    pub fn is_from(&self, event: &SignedTextEvent, peer: &PublicPeer) -> bool {
        self.flaw(event, &peer.key, Some(peer.session)).is_none()
    }
    /// What keeps this from being an event of the device with this key, whose current session is
    /// known from its hello, if it was met. None if nothing does.
    pub fn flaw(
        &self,
        event: &SignedTextEvent,
        key: &[u8; 32],
        session: Option<SessionId>,
    ) -> Option<Flaw> {
        let context = event.context();
        if context.group != self.settings.group || event.verify_with_trusted_key(key).is_err() {
            Some(Flaw::Forged)
        } else if context.membership != self.settings.membership || session != Some(context.session)
        {
            Some(Flaw::NotCurrent)
        } else {
            None
        }
    }
    /// States a clock, as a hello does, on a connection which is in use. It is an event
    /// which every receiver so far refuses by its age and still takes the clock from. So no version
    /// applies it, and none treats it as invalid unless it would also refuse a hello with this clock:
    /// it claims to be as old as the computer has been running, with the shortest TTL there is.
    /// It has no place in the order. Its sequence means nothing, since no receiver gets as far as
    /// looking at it, and nothing is reserved or stored for it, so that this is possible while Idle.
    ///
    /// Builds from before this function treat it like any other late copy, which has two side
    /// effects there. It takes the place of a copy of this device which is held because it is too
    /// young; that one is then applied when it is sent again, or not at all if this device becomes
    /// Idle before. And on a connection of the second version it is answered with a receipt, which
    /// is ignored here but takes one of the few places in that peer's list: after many statements
    /// it may not report any more that it lost a buffered copy.
    pub fn clock_statement(&self, clock: u64) -> Result<SignedTextEvent> {
        SignedTextEvent::sign(
            EventContext {
                group: self.settings.group,
                membership: self.settings.membership,
                session: self.signing.public.session,
                sequence: 1,
                lamport: clock,
                created_unix_ms: 0,
                created_boot_ms: 0,
                ttl_ms: 1,
            },
            // An event cannot be empty.
            "-",
            &self.signing.identity,
        )
        .map_err(|_| Error::Frame)
    }
    /// No session copies text at the moment its computer starts.
    pub fn is_clock_statement(event: &SignedTextEvent) -> bool {
        event.context().created_boot_ms == 0
    }
    /// The last recorded local event was dropped before it was ever sent.
    pub fn retract_unpublished(&mut self) -> Result<()> {
        self.delivery
            .retract_unpublished()
            .map_err(|_| Error::Worker)
    }
    pub fn sign(&mut self, text: &str) -> Result<SignedTextEvent> {
        let (sequence, lamport) = self
            .delivery
            .reserve_publication()
            .map_err(|_| Error::Worker)?;
        let utc = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::Setup)?
            .as_millis();
        SignedTextEvent::sign(
            EventContext {
                group: self.settings.group,
                membership: self.settings.membership,
                session: self.signing.public.session,
                sequence,
                lamport,
                created_unix_ms: u64::try_from(utc).map_err(|_| Error::Setup)?,
                created_boot_ms: now()?,
                ttl_ms: self.settings.ttl,
            },
            text,
            &self.signing.identity,
        )
        .map_err(|_| Error::Frame)
    }
    /// Whether the peer may be told to copy. Its first copy must be younger than the quiet
    /// boundary beyond the uncertainty of the clock sample, or no wait could make it acceptable.
    pub fn ready(&self, estimate: &ClockEstimate) -> Result<bool> {
        let now = now()?;
        let uncertainty = estimate.uncertainty_ms(now).map_err(|_| Error::Setup)?;
        let extra = uncertainty.saturating_sub(QUIET_BOUNDARY_MARGIN_MS);
        Ok(now >= self.ready_at.saturating_add(extra))
    }
    pub fn close(&mut self) {
        self.delivery.close();
    }
    pub fn set_idle(&mut self, idle: bool) -> Result<()> {
        self.delivery.set_idle(idle).map_err(|_| Error::Worker)
    }
    /// Drop a buffered event which can no longer be applied. An expired clock sample
    /// also releases it. That is expected during an outage, or on a slow connection
    /// whose samples are all rejected, and must not terminate the live session.
    /// Returns what became of the event if it was dropped.
    pub fn maintain(&mut self, estimate: &ClockEstimate) -> Result<Option<DeliveryOutcome>> {
        let buffered = self.delivery.pending_source().is_some();
        match self.delivery.maintain(estimate, &SessionClock) {
            Ok(dropped) => Ok(dropped
                .and_then(|reason| DeliveryOutcome::of(Some(DeliveryDecision::Skipped(reason))))),
            // Its source can send it again, for a new sample to admit.
            Err(BufferError::Clock(ClockError::StaleCalibration)) => {
                Ok(buffered.then_some(DeliveryOutcome::Skipped(SkipReason::AgeUnknown)))
            }
            Err(error) => Err(receive_error(error)),
        }
    }
    /// The same while a buffered event waits for a new clock sample. See [`BufferedDelivery::expire`].
    pub fn expire(&mut self, estimate: &ClockEstimate) -> Result<Option<DeliveryOutcome>> {
        let expired = self.delivery.expire(estimate, &SessionClock);
        let expired = expired.map_err(receive_error)?;
        Ok(expired.then_some(DeliveryOutcome::Skipped(SkipReason::Expired)))
    }
    pub fn receive_idle(
        &mut self,
        event: &SignedTextEvent,
        peer: &PublicPeer,
        estimate: &ClockEstimate,
    ) -> std::result::Result<Option<DeliveryDecision>, Refused> {
        if !self.delivery.is_idle() {
            return Err(Error::Setup.into());
        }
        // Deferred admission never calls this actuator. No native clipboard handle is needed.
        let result = self
            .delivery
            .receive(event, &peer.key, estimate, &SessionClock, |_| Err(()));
        unknown_age_is_skipped(result)
            .map(Some)
            .map_err(|error| self.refused(event, error))
    }
    pub fn receive_live(
        &mut self,
        event: &SignedTextEvent,
        peer: &PublicPeer,
        estimate: &ClockEstimate,
        session: &mut dyn NativeSession,
    ) -> std::result::Result<Option<DeliveryDecision>, Refused> {
        let result = self
            .delivery
            .receive(event, &peer.key, estimate, &SessionClock, |text| {
                session.apply_received_text(text).map_err(|_| ())
            });
        match unknown_age_is_skipped(result) {
            Ok(d) => Ok(Some(d)),
            Err(BufferError::Delivery(DeliveryError::ApplyFailed)) => Ok(None),
            Err(error) => Err(self.refused(event, error)),
        }
    }
    /// Tells what is wrong with the event from what is wrong here. Each flaw is an
    /// [`Error::Frame`] of [`receive_error`].
    fn refused(&self, event: &SignedTextEvent, error: BufferError) -> Refused {
        let flaw = match error {
            BufferError::Verification(_) => Flaw::Forged,
            BufferError::Delivery(DeliveryError::State(StateError::Admission(reason))) => {
                match reason {
                    AdmissionError::ConflictingOrder
                    | AdmissionError::Replay(
                        EventError::ConflictingEvent | EventError::ClockNotAdvanced,
                    ) => Flaw::Contradiction,
                    AdmissionError::Clock(ClockError::WrongContext)
                    | AdmissionError::Replay(
                        EventError::UnknownSession
                        | EventError::RetiredSession
                        | EventError::MembershipMismatch,
                    ) => {
                        if event.context().group == self.settings.group {
                            Flaw::NotCurrent
                        } else {
                            Flaw::Forged
                        }
                    }
                    AdmissionError::LogicalClockExhausted => Flaw::BeyondDate,
                    _ => return receive_error(error).into(),
                }
            }
            error => return receive_error(error).into(),
        };
        flaw.into()
    }
    pub fn start_probe(&self, peer: &PublicPeer) -> Result<ClockProbe> {
        ClockProbe::start(self.incoming_binding(peer), now()?).map_err(|_| Error::Frame)
    }
    pub fn finish_probe(
        &self,
        probe: ClockProbe,
        reply: &ClockReply,
        peer: &PublicPeer,
    ) -> std::result::Result<ClockEstimate, ClockError> {
        let now = SessionClock.now_ms()?;
        probe.finish(reply, &peer.key, now, self.settings.policy)
    }
    pub fn clock_reply(&self, bytes: &[u8], peer: &PublicPeer) -> Result<Vec<u8>> {
        let request = ClockRequest::from_wire(bytes).map_err(|_| Error::Frame)?;
        let b = request.binding();
        let e = self.incoming_binding(peer);
        let received = now()?;
        if b.group != e.group
            || b.membership != e.membership
            || b.source != e.receiver
            || b.receiver != e.source
            || b.source_session != e.receiver_session
            || b.receiver_session != e.source_session
        {
            return Err(Error::Frame);
        }
        Ok(
            ClockReply::sign(&request, &self.signing.identity, received, now()?)
                .map_err(|_| Error::Frame)?
                .to_wire(),
        )
    }
    pub fn record_local(&mut self, event: &SignedTextEvent) -> Result<()> {
        let v = event
            .verify_with_trusted_key(&self.signing.public.key)
            .map_err(|_| Error::Frame)?;
        self.delivery
            .record_local_event(&v)
            .map_err(|_| Error::Worker)
    }
    pub fn receipt_bytes(
        &self,
        event: &SignedTextEvent,
        peer: &PublicPeer,
        decision: DeliveryDecision,
    ) -> Result<Vec<u8>> {
        let v = event
            .verify_with_trusted_key(&peer.key)
            .map_err(|_| Error::Frame)?;
        Ok(SignedApplicationReceipt::sign_applied(
            &v,
            decision,
            &self.signing.identity,
            self.signing.public.session,
        )
        .map_err(|_| Error::Frame)?
        .to_wire())
    }
    /// A receipt of version 1. An invalid one is ignored, as always in that version.
    pub fn read_applied(&self, bytes: &[u8], peer: &PublicPeer) -> Option<VerifiedReceipt> {
        let receipt = SignedApplicationReceipt::from_wire(bytes).ok()?;
        receipt.verify_with_trusted_key(&peer.key).ok()
    }
    /// Try a buffered event of `peer` again.
    pub fn retry(
        &mut self,
        peer: &PublicPeer,
        estimate: &ClockEstimate,
        session: &mut dyn NativeSession,
    ) -> Result<Retried> {
        if let Some(outcome) = self.maintain(estimate)? {
            return Ok(Retried::Dropped(outcome));
        }
        let Some(event) = self.delivery.pending_event().map_err(|_| Error::Frame)? else {
            return Ok(Retried::Nothing);
        };
        let decision = self.receive_live(&event, peer, estimate, session)?;
        Ok(Retried::Tried(Box::new(event), decision))
    }
    /// What a receipt for this event is bound to. Its signature must have been verified.
    pub fn receipt_context(&self, event: &SignedTextEvent) -> ReceiptContext {
        self.own_receipt(PendingEvent {
            key: event.key(),
            membership: event.context().membership,
            hash: event.envelope_hash(),
        })
    }
    /// The same for an event which its source has offered.
    pub fn offered_receipt_context(&self, offer: &Offer) -> ReceiptContext {
        self.own_receipt(PendingEvent {
            key: offer.key(self.settings.group),
            membership: self.settings.membership,
            hash: offer.hash,
        })
    }
    /// Whether the event which wins here comes after this one in the order.
    pub fn is_older(&self, offer: &Offer) -> bool {
        self.delivery.winner_order() > Some((offer.lamport, offer.source))
    }
    /// The same for the buffered event.
    pub fn pending_receipt_context(&self) -> Option<ReceiptContext> {
        self.delivery.pending_id().map(|id| self.own_receipt(id))
    }
    fn own_receipt(&self, event: PendingEvent) -> ReceiptContext {
        ReceiptContext {
            event: event.key,
            membership: event.membership,
            envelope_hash: event.hash,
            receiver: self.signing.identity.id(),
            receiver_session: self.signing.public.session,
        }
    }
    /// What to say about an event which was buffered and is not any more, without having been
    /// judged again. If it still holds its place, nothing newer has replaced it. If it never had one,
    /// it has only waited to be judged, and nothing is known about its order.
    pub fn outcome_of_lost(&self, event: &ReceiptContext) -> DeliveryOutcome {
        match self.delivery.winner_hash() {
            Some(winner)
                if winner != event.envelope_hash && self.seen(event) != ReplayDecision::New =>
            {
                DeliveryOutcome::Skipped(SkipReason::Older)
            }
            _ => DeliveryOutcome::Failed,
        }
    }
    pub fn sign_receipt(&self, context: ReceiptContext, answer: Answer) -> Result<SignedReceipt> {
        SignedReceipt::sign(context, answer, &self.signing.identity).map_err(|_| Error::Worker)
    }
    /// A receipt of version 2 from the device at the other end. None if it is not from that device
    /// or not about an event of this one. Nobody sends such a receipt, and it counts for nothing: those
    /// of others have a frame of their own.
    pub fn read_receipt(&self, bytes: &[u8], peer: &PublicPeer) -> Result<Option<VerifiedReceipt>> {
        let receipt = SignedReceipt::from_wire(bytes).map_err(|_| Error::Frame)?;
        let context = receipt.context();
        if context.receiver != DeviceId::from_public_key(&peer.key)
            || context.event.source != self.signing.identity.id()
        {
            return Ok(None);
        }
        let verified = receipt.verify_with_trusted_key(&peer.key);
        verified.map(Some).map_err(|_| Error::Authentication)
    }
    /// A receipt which passes through others, of the member with this key. None if it does not belong
    /// here. Whoever passes it on has checked the signature, or should have.
    pub fn read_passed(
        &self,
        receipt: &SignedReceipt,
        key: &[u8; 32],
    ) -> Result<Option<VerifiedReceipt>> {
        let verified = receipt.verify_with_trusted_key(key);
        let verified = verified.map_err(|_| Error::Frame)?;
        let context = receipt.context();
        let current = context.event.group == self.settings.group
            && context.membership == self.settings.membership
            && context.event.source != context.receiver;
        Ok(current.then_some(verified))
    }
    /// The receipts of an own event; nobody is expected yet.
    pub fn receipts(&self, event: &SignedTextEvent) -> Result<DeliveryTracker> {
        let verified = event
            .verify_with_trusted_key(&self.signing.public.key)
            .map_err(|_| Error::Authentication)?;
        Ok(DeliveryTracker::without_targets(&verified))
    }
    pub fn tracker(&self, event: &SignedTextEvent) -> Result<DeliveryTracker> {
        let mut tracker = self.receipts(event)?;
        tracker
            .expect(self.sole_peer().into())
            .map_err(|_| Error::Frame)?;
        Ok(tracker)
    }
    pub fn send_receipt(
        &self,
        stream: &mut impl Write,
        decision: DeliveryDecision,
        event: &SignedTextEvent,
        tamper: bool,
    ) -> Result<()> {
        let verified = event
            .verify_with_trusted_key(&self.sole_peer().key)
            .map_err(|_| Error::Authentication)?;
        let receipt = SignedApplicationReceipt::sign_applied(
            &verified,
            decision,
            &self.signing.identity,
            self.signing.public.session,
        )
        .map_err(|_| Error::Frame)?;
        let mut bytes = receipt.to_wire();
        if tamper {
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
        }
        send(stream, Kind::Applied, &bytes)
    }
    pub fn expect_applied(
        &self,
        stream: &mut impl Read,
        tracker: &mut DeliveryTracker,
    ) -> Result<ReceiptDecision> {
        let receipt = SignedApplicationReceipt::from_wire(&receive(stream, Kind::Applied)?)
            .map_err(|_| Error::Frame)?;
        let verified = receipt
            .verify_with_trusted_key(&self.sole_peer().key)
            .map_err(|_| Error::Authentication)?;
        tracker.observe(&verified).map_err(|_| Error::Frame)
    }
    pub fn sign_expired(&mut self, text: &str) -> Result<SignedTextEvent> {
        let event = self.sign(text)?;
        let mut context = event.context();
        context.created_boot_ms = now()?
            .checked_sub(u64::from(self.settings.ttl) + 500)
            .ok_or(Error::Setup)?;
        SignedTextEvent::sign(context, text, &self.signing.identity).map_err(|_| Error::Frame)
    }
    pub fn apply(
        &mut self,
        event: &SignedTextEvent,
        estimate: &ClockEstimate,
        session: &mut dyn NativeSession,
        fail: bool,
    ) -> Result<Option<DeliveryDecision>> {
        let peer = self.sole_peer();
        event
            .verify_with_trusted_key(&peer.key)
            .map_err(|_| Error::Authentication)?;
        let decision = self
            .delivery
            .receive(event, &peer.key, estimate, &SessionClock, |text| {
                if fail {
                    return Err(());
                }
                session.apply_received_text(text).map_err(|_| ())
            });
        match decision {
            Err(BufferError::Delivery(DeliveryError::ApplyFailed)) if fail => Ok(None),
            Ok(d) => Ok(Some(d)),
            Err(_) => Err(Error::Frame),
        }
    }
}
/// Whether this device or the peer is at fault. A group closes only the connection of a peer
/// which sent something invalid; a failure of the own state or clock ends every session.
fn receive_error(error: BufferError) -> Error {
    match error {
        BufferError::Delivery(DeliveryError::State(StateError::Admission(
            AdmissionError::Clock(ClockError::Unavailable | ClockError::ClockRegressed),
        )))
        | BufferError::Delivery(DeliveryError::Clock(
            ClockError::Unavailable | ClockError::ClockRegressed,
        ))
        | BufferError::Clock(ClockError::Unavailable | ClockError::ClockRegressed) => Error::Setup,
        BufferError::Delivery(DeliveryError::State(StateError::Admission(_))) => Error::Frame,
        BufferError::Closed | BufferError::Delivery(DeliveryError::State(_)) => Error::Worker,
        _ => Error::Frame,
    }
}
/// Without a current clock sample the age of an event has no bound. Nothing is
/// applied then; the source repeats a fresh event, which a new sample can admit.
fn unknown_age_is_skipped(
    result: std::result::Result<DeliveryDecision, BufferError>,
) -> std::result::Result<DeliveryDecision, BufferError> {
    match result {
        Err(BufferError::Delivery(
            DeliveryError::Clock(ClockError::StaleCalibration)
            | DeliveryError::State(StateError::Admission(AdmissionError::Clock(
                ClockError::StaleCalibration,
            ))),
        )) => Ok(DeliveryDecision::Skipped(Freshness::Uncertain)),
        other => other,
    }
}
fn ephemeral_state(gate: ReceiverSession) -> Result<(DurableAdmission, tempfile::TempDir)> {
    let directory = tempfile::tempdir().map_err(io_error)?;
    crate::private::restrict(directory.path()).map_err(io_error)?;
    let state = DurableAdmission::initialize(directory.path(), gate, ADMISSION_CAPACITY)
        .map_err(|_| Error::Worker)?;
    Ok((state, directory))
}
/// Content-free and specific enough to act on; see docs/PEER-TRUST.md.
pub(super) fn state_message(error: StateError) -> &'static str {
    match error {
        StateError::Missing => {
            "Admission state unusable: missing although it was created for this peer; counters were not reset. Restore it or reset it deliberately (docs/PEER-TRUST.md)."
        }
        StateError::Busy => {
            "Admission state unusable: in use by another pilot with this profile and peer."
        }
        StateError::WrongScope => {
            "Admission state unusable: it belongs to another device pair; it was not reset. See docs/PEER-TRUST.md."
        }
        _ => {
            "Admission state unusable: corrupt, unsupported, inaccessible or not private; it was not reset. See docs/PEER-TRUST.md."
        }
    }
}
pub(super) fn now() -> Result<u64> {
    SessionClock.now_ms().map_err(|_| Error::Setup)
}
pub(super) fn read_event(stream: &mut impl Read) -> Result<SignedTextEvent> {
    SignedTextEvent::from_wire(&receive(stream, Kind::Event)?).map_err(|_| Error::Frame)
}
pub(super) fn send_event(stream: &mut impl Write, event: &SignedTextEvent) -> Result<()> {
    // Give these controlled localhost samples age beyond clock granularity/RTT uncertainty.
    thread::sleep(Duration::from_millis(100));
    send(stream, Kind::Event, &event.to_wire())
}
pub(super) fn expect_control_hash(
    stream: &mut impl Read,
    kind: Kind,
    event: &SignedTextEvent,
) -> Result<()> {
    if receive(stream, kind)?.as_slice() == event.envelope_hash() {
        Ok(())
    } else {
        Err(Error::Frame)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::freshness::scenario::{self, pass};
    fn frame(kind: u8, length: usize) -> Vec<u8> {
        let length_field = u32::try_from(length).unwrap().to_be_bytes();
        [
            FRAME_MAGIC.as_slice(),
            &[kind],
            &length_field,
            &vec![0; length],
        ]
        .concat()
    }
    #[test]
    fn each_version_has_its_own_receipts_and_only_the_second_skips_unknown_frames() {
        let ready = frame(Kind::Ready as u8, 1);
        let ignored = Ok((Kind::Ignored, Vec::new()));
        for (version, applied, receipt) in [
            (Version::First, true, false),
            (Version::Second, false, true),
        ] {
            let accepts = |bytes: &[u8]| read_frame(&mut &bytes[..], version);
            assert_eq!(accepts(&ready), Ok((Kind::Ready, vec![0])));
            let old = accepts(&frame(Kind::Applied as u8, RECEIPT_BYTES));
            assert_eq!(old.is_ok(), applied);
            let new = accepts(&frame(Kind::Receipt as u8, RECEIPT_V2_BYTES));
            assert_eq!(new.is_ok(), receipt);
            for length in [RECEIPT_V2_BYTES - 1, RECEIPT_V2_BYTES + 1] {
                let wrong = accepts(&frame(Kind::Receipt as u8, length));
                assert_eq!(wrong, Err(Error::Frame));
            }
            for (kind, lengths) in [
                (Kind::Offer, OFFER_BYTES..=OFFER_BYTES),
                (Kind::Answer, ANSWER_BYTES..=ANSWER_BYTES),
                (
                    Kind::Forward,
                    TEXT_EVENT_WIRE_OVERHEAD + 1..=MAX_FORWARD_BYTES,
                ),
                (Kind::PassedReceipt, RECEIPT_V2_BYTES..=RECEIPT_V2_BYTES),
                (Kind::Abilities, ABILITIES_BYTES..=ABILITIES_BYTES),
                (Kind::Fetch, 44..=44),
                (Kind::Fetch, 188..=188),
                (Kind::Room, ROOM_BYTES..=ROOM_BYTES),
                (Kind::Chunk, MIN_CHUNK_FRAME..=MAX_CHUNK_FRAME),
            ] {
                let (shortest, longest) = (*lengths.start(), *lengths.end());
                for (length, valid) in [
                    (shortest - 1, false),
                    (shortest, true),
                    (longest, true),
                    (longest + 1, false),
                ] {
                    let read = accepts(&frame(kind as u8, length));
                    if valid && version == Version::Second {
                        assert_eq!(read, Ok((kind, vec![0; length])));
                    } else {
                        assert_eq!(read, Err(Error::Frame), "{kind:?} {length}");
                    }
                    assert_eq!(send(&mut Vec::new(), kind, &vec![0; length]).is_ok(), valid);
                }
                assert_eq!(version.has(kind), version == Version::Second);
                // Builds of the second version from before these kinds skip them.
                assert!(kind as u8 >= FIRST_IGNORABLE_KIND && longest <= MAX_IGNORED_BYTES);
            }
            for kind in [0, 9, 127] {
                assert_eq!(accepts(&frame(kind, 0)), Err(Error::Frame));
            }
            for kind in [136, 255] {
                for length in [0, 1, MAX_IGNORED_BYTES] {
                    let later = [frame(kind, length), ready.clone()].concat();
                    let mut stream = &later[..];
                    let read = read_frame(&mut stream, version);
                    if version == Version::First {
                        assert_eq!(read, Err(Error::Frame));
                        continue;
                    }
                    assert_eq!(read, ignored);
                    let next = read_frame(&mut stream, version);
                    assert_eq!(next, Ok((Kind::Ready, vec![0])));
                }
                // Refused by its header, and not waited for.
                let header = &frame(kind, MAX_IGNORED_BYTES + 1)[..10];
                assert_eq!(accepts(header), Err(Error::Frame));
                let mut foreign = frame(kind, 0);
                foreign[0] ^= 1;
                assert_eq!(accepts(&foreign), Err(Error::Frame));
            }
        }
        let cut_off = &frame(136, 5)[..12];
        assert!(read_frame(&mut &cut_off[..], Version::Second).is_err());
    }
    #[test]
    fn header_limits_are_checked_before_reading_or_allocating_payload() {
        for (kind, n) in [
            (Kind::Event, 0),
            (Kind::Event, 10_000_223),
            (Kind::Reply, 283),
            (Kind::Applied, 31),
        ] {
            let mut header = FRAME_MAGIC.to_vec();
            header.push(kind as u8);
            header.extend((n as u32).to_be_bytes());
            assert!(matches!(
                receive(&mut header.as_slice(), kind),
                Err(Error::Frame)
            ));
        }
    }
    #[test]
    fn wrong_type_version_and_truncated_frames_are_rejected() {
        let mut bytes = vec![];
        send(&mut bytes, Kind::Applied, &[1; RECEIPT_BYTES]).unwrap();
        assert!(receive(&mut bytes.as_slice(), Kind::Retry).is_err());
        let mut wrong = bytes.clone();
        wrong[4] = 2;
        assert!(receive(&mut wrong.as_slice(), Kind::Applied).is_err());
        assert!(receive(&mut &bytes[..bytes.len() - 1], Kind::Applied).is_err());
    }
    #[test]
    fn hash_only_ack_cannot_be_mistaken_for_signed_application_receipt() {
        assert!(send(&mut vec![], Kind::Applied, &[0; 32]).is_err());
        let mut bytes = vec![];
        send(&mut bytes, Kind::Retry, &[0; 32]).unwrap();
        assert!(receive(&mut bytes.as_slice(), Kind::Applied).is_err());
    }
    fn hello_bytes(ttl: u32, watermark: u64) -> Vec<u8> {
        let mut bytes = Vec::new();
        Hello {
            peer: PublicPeer {
                key: [7; 32],
                session: SessionId([9; 16]),
            },
            ttl,
            watermark,
        }
        .send(&mut bytes)
        .unwrap();
        bytes
    }
    #[test]
    fn hello_has_a_fixed_versioned_layout_and_leaves_following_frames_unread() {
        let mut bytes = hello_bytes(30_000, 0x0102_0304_0506_0708);
        assert_eq!(bytes.len(), 66);
        assert_eq!(&bytes[..10], b"OChl\x01\x00\x00\x00\x75\x30");
        assert_eq!(&bytes[58..], &[1, 2, 3, 4, 5, 6, 7, 8]);
        bytes.push(42);
        let mut input = bytes.as_slice();
        let hello = Hello::receive(&mut input).unwrap();
        assert_eq!(hello.peer.key, [7; 32]);
        assert_eq!(hello.peer.session, SessionId([9; 16]));
        assert_eq!(hello.ttl, 30_000);
        assert_eq!(hello.watermark, 0x0102_0304_0506_0708);
        assert_eq!(input, [42]);
    }
    #[test]
    fn hello_rejects_unknown_magic_version_flags_and_ttl() {
        let valid = hello_bytes(1, 0);
        assert!(Hello::receive(&mut valid.as_slice()).is_ok());
        for (index, value) in [(0, b'X'), (4, 0), (4, 2), (5, 1), (5, 0x80)] {
            let mut bytes = valid.clone();
            bytes[index] = value;
            assert!(matches!(
                Hello::receive(&mut bytes.as_slice()),
                Err(Error::Frame)
            ));
        }
        for ttl in [0, MAX_HELLO_TTL + 1, u32::MAX] {
            assert!(matches!(
                Hello::receive(&mut hello_bytes(ttl, 0).as_slice()),
                Err(Error::Frame)
            ));
        }
        // The unversioned 48-byte hello of earlier revisions: key then session.
        assert!(matches!(
            Hello::receive(&mut [7; 48].as_slice()),
            Err(Error::Frame)
        ));
    }
    #[test]
    fn truncated_hello_is_an_io_failure_and_never_partially_accepted() {
        let valid = hello_bytes(2000, 5);
        for length in 0..valid.len() {
            assert!(matches!(
                Hello::receive(&mut &valid[..length]),
                Err(Error::Io)
            ));
        }
    }
    /// Both clock probes travel through memory: no socket or clipboard is involved.
    fn estimate(receiver: &Protocol, source: &Protocol) -> ClockEstimate {
        let (own, peer) = (receiver.own(), source.own());
        let probe = receiver.start_probe(&peer).unwrap();
        let reply = source.clock_reply(&probe.request().to_wire(), &own);
        receiver
            .finish_probe(
                probe,
                &ClockReply::from_wire(&reply.unwrap()).unwrap(),
                &peer,
            )
            .unwrap()
    }
    #[test]
    fn fresh_copy_after_peer_copies_expired_offline_is_still_selected() {
        let _time = scenario::by_hand();
        let a = SigningPeer::new().unwrap();
        let b = SigningPeer::new().unwrap();
        let (a_public, b_public) = (a.public(), b.public());
        let mut a = Protocol::new(a, b_public).unwrap();
        let mut b = Protocol::new(b, a_public).unwrap();
        pass(u64::from(TTL) + QUIET_BOUNDARY_MARGIN_MS);
        // A selects three local copies which never reach B and expire.
        for _ in 0..3 {
            let lost = a.sign("expired while disconnected").unwrap();
            a.record_local(&lost).unwrap();
        }
        pass(u64::from(TTL) + 100);
        // The reconnect hello is all B learns about the lost copies.
        let mut wire = Vec::new();
        Hello {
            peer: a_public,
            ttl: TTL,
            watermark: a.watermark(),
        }
        .send(&mut wire)
        .unwrap();
        b.observe_watermark(Hello::receive(&mut wire.as_slice()).unwrap().watermark)
            .unwrap();
        let fresh = b.sign("fresh copy").unwrap();
        b.record_local(&fresh).unwrap();
        pass(100);
        a.set_idle(true).unwrap();
        let estimate = estimate(&a, &b);
        assert_eq!(
            a.receive_idle(&fresh, &b_public, &estimate).unwrap(),
            Some(DeliveryDecision::BufferedIdle {
                envelope_hash: fresh.envelope_hash()
            })
        );
    }
    fn durable(root: &std::path::Path, signing: SigningPeer, peer: PublicPeer) -> Protocol {
        let state = PeerState::acquire(root, signing.public().key, peer.key).unwrap();
        let settings = Settings {
            group: crate::freshness::pair_group(signing.public().key, peer.key),
            membership: MEMBERSHIP,
            ttl: TTL,
            policy: ClockPolicy::new(
                CLOCK_MAX_RTT_MS,
                CLOCK_SAMPLE_LIFETIME_MS,
                Some(1000),
                Some(1),
            )
            .unwrap(),
        };
        Protocol::with_settings(signing, peer, settings, Some(state)).unwrap()
    }
    fn profile() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        crate::private::restrict(directory.path()).unwrap();
        directory
    }
    /// One process pair: fresh sessions, hello watermarks, one delivered copy each way.
    /// Returns the publication counters each side reserved.
    fn run_pair(roots: [&std::path::Path; 2]) -> [(u64, u64); 2] {
        let side = |seed| SigningPeer::with_identity(DeviceIdentity::from_test_seed(seed)).unwrap();
        let (a, b) = (side(1), side(2));
        let (a_public, b_public) = (a.public(), b.public());
        let mut sides = [
            durable(roots[0], a, b_public),
            durable(roots[1], b, a_public),
        ];
        let watermarks = [sides[0].watermark(), sides[1].watermark()];
        sides[0].observe_watermark(watermarks[1]).unwrap();
        sides[1].observe_watermark(watermarks[0]).unwrap();
        pass(u64::from(TTL) + QUIET_BOUNDARY_MARGIN_MS);
        let mut counters = [(0, 0); 2];
        for from in [0, 1] {
            let to = 1 - from;
            let event = sides[from].sign("fresh copy after restart").unwrap();
            sides[from].record_local(&event).unwrap();
            counters[from] = (event.context().sequence, event.context().lamport);
            pass(100);
            sides[to].set_idle(true).unwrap();
            let estimate = estimate(&sides[to], &sides[from]);
            let from_public = sides[from].own();
            assert_eq!(
                sides[to]
                    .receive_idle(&event, &from_public, &estimate)
                    .unwrap(),
                Some(DeliveryDecision::BufferedIdle {
                    envelope_hash: event.envelope_hash()
                })
            );
            sides[to].set_idle(false).unwrap();
        }
        counters
    }
    /// `Error::Frame` closes one connection, anything else would end the session.
    #[test]
    fn one_device_too_many_over_the_life_of_a_group_is_its_own_problem() {
        let directory = profile();
        let own = SigningPeer::with_identity(DeviceIdentity::from_test_seed(1)).unwrap();
        let state = PeerState::acquire_group(directory.path(), own.public().key, [7; 32]).unwrap();
        let settings = Settings {
            group: [7; 32],
            membership: [8; 32],
            ttl: 1000,
            policy: ClockPolicy::new(100, 20_000, Some(1000), Some(1)).unwrap(),
        };
        let mut protocol = Protocol::without_peers(own, settings, Some(state)).unwrap();
        let mut devices = (0..=crate::freshness::ADMISSION_CAPACITY as u8).map(|number| {
            let identity = DeviceIdentity::from_test_seed(100 + number);
            SigningPeer::with_identity(identity).unwrap().public()
        });
        let last = devices.next_back().unwrap();
        let mut head = 8;
        for device in devices {
            head += 1;
            protocol.rebind_membership([head; 32]).unwrap();
            protocol.admit_member(device).unwrap();
        }
        assert!(matches!(protocol.admit_member(last), Err(Error::Frame)));
        assert!(protocol.sign("still working").is_ok());
    }
    #[test]
    fn durable_restarts_keep_counting_and_a_reset_side_recovers_through_the_hello() {
        let _time = scenario::by_hand();
        let _serial = crate::freshness::STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (a, b) = (profile(), profile());
        let roots = [a.path(), b.path()];
        let first = run_pair(roots);
        let second = run_pair(roots);
        for side in [0, 1] {
            assert!(second[side].0 > first[side].0, "sequence restarted");
            assert!(second[side].1 > first[side].1, "Lamport clock restarted");
        }
        // Deliberate reset of one side: its sequence restarts in a new session,
        // and the other side's hello raises its clock above everything it sent.
        std::fs::remove_dir_all(a.path().join("state")).unwrap();
        std::fs::remove_dir_all(a.path().join("peers")).unwrap();
        let reset = run_pair(roots);
        assert_eq!(reset[0].0, 1);
        assert!(reset[0].1 > second[0].1);
        assert!(reset[1].0 > second[1].0);
    }
}
