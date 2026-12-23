//! Encrypted channel between two devices which do **not trust each other yet**.
//!
//! Both dial out to the relay and meet in the room of a public [`ConnectionNumber`]. They run
//! TLS 1.3 with raw device keys, like an approved pair, but any Ed25519 key is accepted. TLS
//! proves that the peer holds the key it presents. It does **not** prove whose key that is: the
//! partner may be a stranger or someone sitting between the two devices. Only the pairing code
//! can decide this later, bound to the three public values of [`EnrollmentChannel`].
//! [`connect_approved`] is the exception: it opens the same kind of channel, but only to one device
//! which this one has approved before.
//!
//! An [`EnrollmentChannel`] is not a session. It shares no type with [`RelayParts`], implements
//! neither `Read` nor `Write`, and carries only a few small messages for a limited time:
//!
//! ```compile_fail,E0308
//! use our_clipboard::transport::outbound::{RelayParts, enroll::EnrollmentChannel};
//! fn session(_: RelayParts) {}
//! fn misuse(channel: EnrollmentChannel) {
//!     session(channel)
//! }
//! ```
//! ```compile_fail,E0277
//! use our_clipboard::transport::outbound::enroll::EnrollmentChannel;
//! fn stream(_: impl std::io::Read) {}
//! fn misuse(channel: EnrollmentChannel) {
//!     stream(channel)
//! }
//! ```
//! The same functions accept an approved session, so nothing else stops the examples above:
//! ```
//! use our_clipboard::transport::outbound::RelayParts;
//! fn session(_: RelayParts) {}
//! fn stream(_: impl std::io::Read) {}
//! fn use_approved(parts: RelayParts, other: RelayParts) {
//!     session(parts);
//!     stream(other.0)
//! }
//! ```
use super::{
    pair::{ApprovedPair, Config, DeviceKey, KeyRule, refuse_key, spki},
    *,
};
use crate::{identity::DeviceIdentity, membership::MAX_REVISION_BYTES};
use rustls::pki_types::SubjectPublicKeyInfoDer;
use std::result::Result;
mod number;
pub use number::ConnectionNumber;

/// Visible to the relay. An approved pair requires another value, so the two never meet.
const ALPN: &[u8] = b"our-clipboard-enroll/1";
/// RFC 5705 leaves labels with this prefix to private use.
const EXPORTER_LABEL: &[u8] = b"EXPERIMENTAL our-clipboard/enrollment-channel/v1";
/// Below the relay's own limit, so that this device gives up first.
const MEETING_TIMEOUT: Duration = Duration::from_secs(110);
/// Hard limit of an established channel, whatever the dialogue on it does. It is longer than the
/// 120 s life of a pairing code, which starts only after both users have approved the partner;
/// `pairing::session` checks at compile time that its steps fit.
pub const CHANNEL_LIFETIME: Duration = Duration::from_secs(220);
/// How often a waiting read looks for new data.
const READ_INTERVAL: Duration = Duration::from_millis(2);
const TCP_WAIT: Duration = Duration::from_secs(5);
/// Two approved devices always meet in the same room. An attempt which was killed there stays with
/// the relay for up to two minutes and turns the next one away; this outlasts it.
const RETRY_FOR: Duration = Duration::from_secs(150);
const RETRY_DELAY: Duration = Duration::from_secs(1);
/// Enough for a hello with one group name and one device label, and for the code exchange.
pub const MAX_MESSAGE: usize = 1024;
/// Time for the membership change which follows a right code: the history, up to five minutes for
/// two people to read the exact member list, and the last answers. `pairing::commit` checks at
/// compile time that its steps fit.
pub const AUTHENTICATED_LIFETIME: Duration = Duration::from_secs(400);
/// Then a message can hold one membership revision with its kind.
pub const MAX_AUTHENTICATED_MESSAGE: usize = MAX_REVISION_BYTES + 1;

/// Contains no number, key, address or received data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollError {
    /// The typed text is not a connection number.
    InvalidNumber,
    RandomUnavailable,
    /// Invalid relay address or access settings.
    Configuration,
    /// The relay's certificate or this device's access token was refused.
    RelayAuthentication,
    Capacity,
    Transport,
    /// Nobody came in time, or the channel reached its time limit.
    Timeout,
    Cancelled,
    /// No secure channel with the other end: another protocol, an unusable key, or this device's
    /// own key.
    PeerSetup,
    /// A message has a size that is not allowed, or the protected stream was damaged.
    InvalidMessage,
}
impl EnrollError {
    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidNumber => "Connection number must be eight letters or digits.",
            Self::RandomUnavailable => "Secure random numbers are unavailable.",
            Self::Configuration => "Invalid relay configuration.",
            Self::RelayAuthentication => "Relay TLS/access authentication failed.",
            Self::Capacity => "Relay capacity is exhausted.",
            Self::Transport => "Connection for pairing was lost.",
            Self::Timeout => "Pairing connection timed out. Start again with a new number.",
            Self::Cancelled => "Pairing connection was cancelled.",
            Self::PeerSetup => "No secure connection with the other device.",
            Self::InvalidMessage => "The other device sent invalid pairing data.",
        }
    }
}
impl From<RelayError> for EnrollError {
    fn from(error: RelayError) -> Self {
        match error {
            RelayError::Configuration => Self::Configuration,
            RelayError::Authentication => Self::RelayAuthentication,
            RelayError::PeerAuthentication => Self::PeerSetup,
            RelayError::Transport | RelayError::Protocol => Self::Transport,
            RelayError::Capacity => Self::Capacity,
            RelayError::Timeout => Self::Timeout,
        }
    }
}

/// Encodings of the points of small order, without the sign bit. For such a key a signature
/// exists that needs no private key, so it cannot identify a device.
const SMALL_ORDER: [[u8; 32]; 7] = {
    let mut p = [0xff; 32];
    p[31] = 0x7f;
    let (mut minus_one, mut zero, mut one) = (p, p, p);
    minus_one[0] = 0xec;
    zero[0] = 0xed;
    one[0] = 0xee;
    let mut canonical_one = [0; 32];
    canonical_one[0] = 1;
    [
        [0; 32],
        canonical_one,
        [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x05,
        ],
        [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0x7a,
        ],
        minus_one,
        zero,
        one,
    ]
};

/// Accepts every usable device key except this device's own.
#[derive(Debug)]
struct AnyOtherDevice {
    own: [u8; 32],
}
impl AnyOtherDevice {
    fn device_key(&self, presented: &CertificateDer<'_>) -> Option<[u8; 32]> {
        let key: [u8; 32] = *presented.as_ref().last_chunk()?;
        let mut unsigned = key;
        unsigned[31] &= 0x7f;
        // Only the one canonical encoding of an Ed25519 key, without parameters.
        (spki(&key).as_ref() == presented.as_ref()
            && key != self.own
            && !SMALL_ORDER.contains(&unsigned))
        .then_some(key)
    }
}
impl KeyRule for AnyOtherDevice {
    fn accept(
        &self,
        presented: &CertificateDer<'_>,
    ) -> Result<SubjectPublicKeyInfoDer<'_>, rustls::Error> {
        self.device_key(presented)
            .map(|key| spki(&key))
            .ok_or_else(refuse_key)
    }
}

/// Relay access, set up on both devices beforehand; pairing does not transfer it.
pub struct EnrollmentRelay<'a> {
    pub url: &'a str,
    pub token: &'a AccessToken,
    pub outer: Arc<ClientConfig>,
}

/// Encrypted, but to an **unverified** partner, unless it comes from [`connect_approved`]. See the
/// module documentation.
///
/// Until the pairing code is confirmed, send nothing about members, relays or addresses.
pub struct EnrollmentChannel {
    stream: Secure,
    guard: RelayLifetime,
    own_key: [u8; 32],
    peer_key: [u8; 32],
    binding: [u8; 32],
    side: Side,
    until: Instant,
    max_message: usize,
    cancel: Arc<AtomicBool>,
    failed: Option<EnrollError>,
    /// The start of a message, with its length, whose rest has not arrived yet.
    partial: Vec<u8>,
}
/// Meet the partner in the room of `number` and set up the channel. Blocks for up to 110 s;
/// setting `cancel` ends the wait, and later the channel, except during name resolution and up to
/// 5 s of a TCP connect. Every attempt needs a new number.
pub fn connect(
    identity: Arc<DeviceIdentity>,
    number: ConnectionNumber,
    relay: EnrollmentRelay<'_>,
    cancel: Arc<AtomicBool>,
) -> Result<EnrollmentChannel, EnrollError> {
    connect_within(
        identity,
        number,
        relay,
        cancel,
        (MEETING_TIMEOUT, CHANNEL_LIFETIME),
    )
}
fn connect_within(
    identity: Arc<DeviceIdentity>,
    number: ConnectionNumber,
    relay: EnrollmentRelay<'_>,
    cancel: Arc<AtomicBool>,
    (meeting, lifetime): (Duration, Duration),
) -> Result<EnrollmentChannel, EnrollError> {
    let (room, side) = (number.room(), number.side());
    let rule = AnyOtherDevice {
        own: identity.public_key(),
    };
    let handshake =
        Config::raw_key(DeviceKey::certified(identity.clone()), rule, side, ALPN)?.handshake()?;
    let end = (room, side, handshake, ALPN);
    open(&identity, end, &relay, cancel, (meeting, lifetime))
}
/// Meet the device with the key `peer`, which this device's user has approved before; TLS accepts
/// no other one. For turning the approved pair into a group.
///
/// Blocks until the other device comes, for up to 110 s; a lost connection is tried again for some
/// time before. `cancel` works as for [`connect`].
pub fn connect_approved(
    identity: Arc<DeviceIdentity>,
    peer: [u8; 32],
    relay: EnrollmentRelay<'_>,
    cancel: Arc<AtomicBool>,
) -> Result<EnrollmentChannel, EnrollError> {
    let pair = ApprovedPair::for_upgrade(identity.clone(), peer)?;
    let retry_until = Instant::now() + RETRY_FOR;
    loop {
        let end = (pair.room, pair.side(), pair.handshake()?, pair.protocol);
        let limits = (MEETING_TIMEOUT, CHANNEL_LIFETIME);
        match open(&identity, end, &relay, cancel.clone(), limits) {
            // An unreachable relay fails before anything looks at `cancel`.
            Err(EnrollError::Transport) if cancel.load(Ordering::Relaxed) => {
                return Err(EnrollError::Cancelled);
            }
            Err(EnrollError::Transport) if Instant::now() < retry_until => {
                thread::sleep(RETRY_DELAY)
            }
            result => return result,
        }
    }
}
fn open(
    identity: &DeviceIdentity,
    (room, side, handshake, protocol): (Room, Side, Handshake, &'static [u8]),
    EnrollmentRelay { url, token, outer }: &EnrollmentRelay<'_>,
    cancel: Arc<AtomicBool>,
    (meeting, lifetime): (Duration, Duration),
) -> Result<EnrollmentChannel, EnrollError> {
    // Never marked as finished, so that deadline and cancellation stay in force on the socket.
    let control = SetupControl {
        until: Instant::now() + meeting,
        cancel: cancel.clone(),
        finished: Arc::new(AtomicBool::new(false)),
    };
    let established = open_wss_within(url, token, outer.clone(), Some(&control), TCP_WAIT)
        .and_then(|opened| establish(opened, room, handshake, Some(protocol), Some(&control)));
    if cancel.load(Ordering::Relaxed) {
        return Err(EnrollError::Cancelled);
    }
    let (stream, guard) = established?;
    EnrollmentChannel::new(identity, side, (stream, guard), lifetime, cancel)
}
impl EnrollmentChannel {
    fn new(
        identity: &DeviceIdentity,
        side: Side,
        (mut stream, guard): (Secure, RelayLifetime),
        lifetime: Duration,
        cancel: Arc<AtomicBool>,
    ) -> Result<Self, EnrollError> {
        let own_key = identity.public_key();
        let (certificates, binding) = match &stream {
            Secure::A(s) => (s.conn.peer_certificates(), export(&s.conn)),
            Secure::B(s) => (s.conn.peer_certificates(), export(&s.conn)),
        };
        let Some([presented]) = certificates else {
            return Err(EnrollError::PeerSetup);
        };
        let peer_key = AnyOtherDevice { own: own_key }
            .device_key(presented)
            .ok_or(EnrollError::PeerSetup)?;
        let binding = binding.map_err(|_| EnrollError::PeerSetup)?;
        let until = Instant::now() + lifetime;
        let network = stream.network()?;
        network.deadline = Some(until);
        network.poll = true;
        Ok(Self {
            stream,
            guard,
            own_key,
            peer_key,
            binding,
            side,
            until,
            max_message: MAX_MESSAGE,
            cancel,
            failed: None,
            partial: Vec::new(),
        })
    }
    pub fn own_key(&self) -> [u8; 32] {
        self.own_key
    }
    /// The key whose possession the partner proved. **Nobody has verified whose key it is.**
    pub fn unverified_peer_key(&self) -> [u8; 32] {
        self.peer_key
    }
    /// TLS exporter value of this connection. Both ends of one TLS connection have the same; with
    /// someone in between, the two devices have different ones.
    ///
    /// By the design of TLS 1.3 it covers the handshake only up to the server's `Finished`, and
    /// so not the key of side A. Whoever uses it must bind both keys as well.
    pub fn channel_binding(&self) -> [u8; 32] {
        self.binding
    }
    /// Side B showed the connection number and side A typed it; of two approved devices, the one
    /// with the lower key is side A. This orders the two ends; it
    /// does not say on which device the pairing code is typed.
    pub fn side(&self) -> Side {
        self.side
    }
    /// Allows the size and time of a membership change. Only for a partner who is not a stranger
    /// any more: `verified` is the key which the pairing code confirmed, now or for the join being
    /// finished, or an approved one. The limits stay as they are for any other key.
    pub fn authenticated(&mut self, verified: [u8; 32]) -> Result<(), EnrollError> {
        if verified != self.peer_key {
            return Err(EnrollError::PeerSetup);
        }
        self.in_force()?;
        self.until = Instant::now() + AUTHENTICATED_LIFETIME;
        self.max_message = MAX_AUTHENTICATED_MESSAGE;
        self.stream.network()?.deadline = Some(self.until);
        Ok(())
    }
    /// Send one message of 1 to [`MAX_MESSAGE`] bytes, or more once [`Self::authenticated`].
    pub fn send(&mut self, message: &[u8]) -> Result<(), EnrollError> {
        if message.is_empty() || message.len() > self.max_message {
            return Err(EnrollError::InvalidMessage);
        }
        let mut frame = Vec::with_capacity(2 + message.len());
        frame.extend((message.len() as u16).to_be_bytes());
        frame.extend(message);
        self.exchange(|stream, _| {
            stream.write_all(&frame)?;
            stream.flush()
        })
    }
    /// Wait for one message, at most until the channel expires.
    pub fn receive(&mut self) -> Result<Vec<u8>, EnrollError> {
        loop {
            if let Some(message) = self.receive_within(Duration::from_secs(1))? {
                return Ok(message);
            }
        }
    }
    /// Wait at most about `wait` for one message. `None` means that it has not arrived
    /// completely; what has is kept for the next call.
    pub fn receive_within(&mut self, wait: Duration) -> Result<Option<Vec<u8>>, EnrollError> {
        let until = Instant::now() + wait;
        let max_message = self.max_message;
        self.exchange(|stream, partial| {
            loop {
                let missing = match partial.as_slice() {
                    [high, low, body @ ..] => {
                        let length = usize::from(u16::from_be_bytes([*high, *low]));
                        if !(1..=max_message).contains(&length) {
                            return Err(io::ErrorKind::InvalidData.into());
                        }
                        length - body.len()
                    }
                    length => 2 - length.len(),
                };
                if missing == 0 {
                    let message = partial.split_off(2);
                    partial.clear();
                    return Ok(Some(message));
                }
                // Never reads beyond this message.
                let mut buffer = [0; 256];
                let end = missing.min(buffer.len());
                match stream.read(&mut buffer[..end]) {
                    Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(read) => {
                        partial.extend(&buffer[..read]);
                        continue;
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) => {}
                    Err(e) => return Err(e),
                }
                if Instant::now() >= until {
                    return Ok(None);
                }
                thread::sleep(READ_INTERVAL);
            }
        })
    }
    /// The first failure is final: the stream may have stopped inside a message.
    fn exchange<T>(
        &mut self,
        step: impl FnOnce(&mut Secure, &mut Vec<u8>) -> io::Result<T>,
    ) -> Result<T, EnrollError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        // Buffered data could otherwise still be used after the deadline.
        let result = self.in_force().and_then(|()| {
            let result = step(&mut self.stream, &mut self.partial);
            self.in_force()?;
            result.map_err(stream_error)
        });
        if let Err(error) = result {
            self.failed = Some(error);
            let _ = self.guard.0.shutdown(Shutdown::Both);
        }
        result
    }
    fn in_force(&self) -> Result<(), EnrollError> {
        if self.cancel.load(Ordering::Relaxed) {
            Err(EnrollError::Cancelled)
        } else if Instant::now() >= self.until {
            Err(EnrollError::Timeout)
        } else {
            Ok(())
        }
    }
}
fn stream_error(error: io::Error) -> EnrollError {
    let tls = error.get_ref().and_then(|e| e.downcast_ref());
    match (tls, error.kind()) {
        // Side A finishes its handshake before side B has judged the key of A.
        (Some(rustls::Error::AlertReceived(_)), _) => EnrollError::PeerSetup,
        (_, io::ErrorKind::InvalidData) => EnrollError::InvalidMessage,
        _ => EnrollError::Transport,
    }
}
fn export<D>(conn: &rustls::ConnectionCommon<D>) -> Result<[u8; 32], rustls::Error> {
    conn.export_keying_material([0; 32], EXPORTER_LABEL, None)
}
#[cfg(test)]
mod tests;
