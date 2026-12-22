//! Proof that two devices know the same six-digit code, without revealing it.
//!
//! CPace over ristretto255 with SHA-512 and mandatory key confirmation. The cryptography is the
//! vendored 1Password implementation (`vendor/cpace/VENDORED.md`); this module only fixes its
//! inputs, its message encoding and the order in which results become available:
//!
//! ```text
//!  Typer                                       Displayer
//!  Typer::start        ------- share ------->  Displayer::respond
//!  Typer::finish       <------ share --------
//!                      -------- tag -------->  DisplayerUnconfirmed::confirm
//!  TyperUnconfirmed::confirm <-- tag ---------
//! ```
//!
//! The device on which the code is typed always speaks first. Each step consumes the previous
//! state, so one start tests at most one code. The session key is used only for confirmation and
//! is never handed out; success is [`Confirmed`].
//!
//! **Limiting attempts is the caller's duty.** The displaying device must durably record an
//! attempt *before* calling [`DisplayerUnconfirmed::confirm`]; the typing device must count one
//! once it has sent its tag and got no valid tag back.
use cpace::{CPace, ChannelIdentifier, NetworkEncoder, Packet, SessionID, UnverifiedNegotiation};
use ring::digest;
use zeroize::{Zeroize, Zeroizing};
#[cfg(test)]
mod tests;

const PROTOCOL_LABEL: &[u8] = b"our-clipboard/pairing-cpace-ristretto255-sha512\0";
const SESSION_ID_DOMAIN: &[u8] = b"our-clipboard/pairing-cpace-sid/v1\0";
const BINDING_DOMAIN: &[u8] = b"our-clipboard/pairing-binding/v1\0";

pub const CODE_DIGITS: usize = 6;
pub const SHARE_BYTES: usize = 32;
pub const TAG_BYTES: usize = 64;

/// Public key share, as sent. Any bytes may arrive; they are validated on use.
pub type Share = [u8; SHARE_BYTES];
/// Key confirmation tag, as sent.
pub type Tag = [u8; TAG_BYTES];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PakeError {
    /// The code is not exactly six ASCII digits.
    InvalidCode,
    /// The context names one device in both roles.
    InvalidContext,
    /// The peer's share is malformed, the neutral element, or this device's own share.
    InvalidShare,
    /// The peer used another code or saw another context, or a message was altered. Which of
    /// these happened cannot be known.
    NotConfirmed,
    RandomUnavailable,
}
impl PakeError {
    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidCode => "Pairing code must be six digits.",
            Self::InvalidContext => "A device cannot pair with itself.",
            Self::InvalidShare => "Pairing key share is invalid.",
            Self::NotConfirmed => "Pairing code was not confirmed.",
            Self::RandomUnavailable => "Secure random numbers are unavailable.",
        }
    }
}

/// The six digits. Wiped on drop; deliberately without `Debug`, `Clone` or a getter.
pub struct PairingCode(Zeroizing<[u8; CODE_DIGITS]>);
impl PairingCode {
    pub fn from_digits(digits: &[u8]) -> Result<Self, PakeError> {
        if !digits.iter().all(u8::is_ascii_digit) {
            return Err(PakeError::InvalidCode);
        }
        let digits = digits.try_into().map_err(|_| PakeError::InvalidCode)?;
        Ok(Self(Zeroizing::new(digits)))
    }
}

/// Everything both devices must agree on besides the code. All of it is public; a difference in
/// any field makes confirmation fail.
#[derive(Clone, Copy)]
pub struct PairingContext {
    /// Ed25519 key of the device on which the code is typed.
    pub typer_key: [u8; 32],
    /// Ed25519 key of the device which shows the code.
    pub displayer_key: [u8; 32],
    pub protocol_version: u16,
    /// Hash of both hello messages, and so of the group, the operation and the offered versions.
    pub hello_hash: [u8; 32],
    /// TLS exporter value of this connection.
    pub channel_binding: [u8; 32],
    /// Unique to this connection and both nonces.
    pub request_id: [u8; 16],
    /// Number of this attempt within the request. It must differ for every attempt.
    pub attempt: u8,
}
impl PairingContext {
    fn session_id(&self) -> SessionID {
        let hash = sha256(&[SESSION_ID_DOMAIN, &self.request_id, &[self.attempt]]);
        hash[..cpace::SESSION_ID_BYTES]
            .try_into()
            .expect("a session ID is shorter than SHA-256")
    }
    /// Runs `use_parts` with the two identities, in role order, and the remaining context.
    fn with_channel_parts<T>(&self, use_parts: impl FnOnce(&[&[u8]; 2], &[&[u8]; 6]) -> T) -> T {
        use_parts(
            &[&self.typer_key, &self.displayer_key],
            &[
                PROTOCOL_LABEL,
                &self.protocol_version.to_be_bytes(),
                &self.hello_hash,
                &self.channel_binding,
                &self.request_id,
                &[self.attempt],
            ],
        )
    }
    /// The channel identifier (CI) exactly as the vendored code hashes it into the generator.
    fn channel_identifier(&self) -> [u8; 64] {
        self.with_channel_parts(|ids, extra| cpace::hasher_lv_cat(&[&ids[..], &extra[..]].concat()))
    }
    fn begin(&self, code: &PairingCode) -> Result<CPace, PakeError> {
        if self.typer_key == self.displayer_key {
            return Err(PakeError::InvalidContext);
        }
        self.with_channel_parts(|ids, extra| {
            let channel = ChannelIdentifier {
                id_a: ids[0],
                id_b: ids[1],
                extra_context: extra,
            };
            CPace::new(&self.session_id(), &code.0[..], &channel, &Message)
        })
        .map_err(|_| PakeError::RandomUnavailable)
    }
    fn binding(&self, typer_share: &Share, displayer_share: &Share) -> [u8; 32] {
        sha256(&[
            BINDING_DOMAIN,
            &self.request_id,
            &self.channel_identifier(),
            typer_share,
            displayer_share,
        ])
    }
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut context = digest::Context::new(&digest::SHA256);
    for part in parts {
        context.update(part);
    }
    context
        .finish()
        .as_ref()
        .try_into()
        .expect("SHA-256 has 32 bytes")
}

/// `lv_cat(Y, AD)` with empty associated data, the transcript part required by section 6.3 of
/// draft-irtf-cfrg-cpace-21. Upstream's own encoders have no length prefixes.
struct Message;
impl Message {
    const LEN: usize = 1 + SHARE_BYTES + 1;
    const SHARE_LEN: u8 = SHARE_BYTES as u8;
}
impl NetworkEncoder for Message {
    fn network_encode_with(&self, share: &Packet) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        out.push(Self::SHARE_LEN);
        out.extend_from_slice(share);
        out.push(0);
        out
    }
    fn network_decode_from(message: &[u8]) -> Result<(Self, Packet), cpace::Error> {
        match message {
            [Self::SHARE_LEN, share @ .., 0] => share
                .try_into()
                .map(|share| (Self, share))
                .map_err(|_| cpace::Error::InvalidMsgSize),
            _ => Err(cpace::Error::InvalidMsgEncoding),
        }
    }
}

fn own_share(state: &CPace) -> Share {
    Message::network_decode_from(state.message())
        .expect("own message uses this encoding")
        .1
}

/// An echoed share must be refused: both sides' tags would then cover the same bytes, so a peer
/// ignorant of the code could "confirm" by echoing the tag as well.
fn refuse_echo(own: &Share, peer: &Share) -> Result<(), PakeError> {
    (own != peer).then_some(()).ok_or(PakeError::InvalidShare)
}

/// The derived key before the peer has proven that it has it too.
struct Negotiation {
    /// Present until `verify` consumes it.
    inner: Option<UnverifiedNegotiation>,
    binding: [u8; 32],
}
impl Negotiation {
    fn new(inner: UnverifiedNegotiation, binding: [u8; 32]) -> Self {
        Self {
            inner: Some(inner),
            binding,
        }
    }
    fn tag(&self) -> Tag {
        self.inner.as_ref().expect("not yet verified").tag()
    }
    fn verify(mut self, peer_tag: &Tag) -> Result<Confirmed, PakeError> {
        let inner = self.inner.take().expect("not yet verified");
        // Compares in constant time. The returned key has served its purpose.
        inner
            .verify_tag(peer_tag)
            .map(|key| drop(Zeroizing::new(key)))
            .map_err(|_| PakeError::NotConfirmed)?;
        Ok(Confirmed {
            binding: self.binding,
        })
    }
}
impl Drop for Negotiation {
    fn drop(&mut self) {
        if let Some(inner) = &mut self.inner {
            inner.isk.zeroize();
        }
    }
}

/// Proof that the peer knew the code and saw the same context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Confirmed {
    binding: [u8; 32],
}
impl Confirmed {
    #[cfg(test)]
    pub(super) fn for_test(binding: [u8; 32]) -> Self {
        Self { binding }
    }
    /// Public hash of the request, the context and both shares, equal on both devices. It ties a
    /// later signed statement to this pairing and is not a key.
    pub fn pairing_binding(&self) -> [u8; 32] {
        self.binding
    }
}

/// The device on which the code is typed, waiting for the other share.
pub struct Typer {
    state: CPace,
    context: PairingContext,
}
impl Typer {
    pub fn start(code: &PairingCode, context: PairingContext) -> Result<(Self, Share), PakeError> {
        let state = context.begin(code)?;
        let share = own_share(&state);
        Ok((Self { state, context }, share))
    }
    /// The returned tag lets the receiver test one code, so sending it counts as an attempt.
    pub fn finish(self, peer_share: &Share) -> Result<(TyperUnconfirmed, Tag), PakeError> {
        let own = own_share(&self.state);
        refuse_echo(&own, peer_share)?;
        let (inner, _) = self
            .state
            .initiator_process_message::<Message>(Message.network_encode_with(peer_share))
            .map_err(|_| PakeError::InvalidShare)?;
        let negotiation = Negotiation::new(inner, self.context.binding(&own, peer_share));
        let tag = negotiation.tag();
        Ok((TyperUnconfirmed(negotiation), tag))
    }
}

/// The typing device after sending its tag, waiting for the other tag.
pub struct TyperUnconfirmed(Negotiation);
impl TyperUnconfirmed {
    pub fn confirm(self, peer_tag: &Tag) -> Result<Confirmed, PakeError> {
        self.0.verify(peer_tag)
    }
}

/// Entry point for the device which shows the code.
pub struct Displayer;
impl Displayer {
    pub fn respond(
        code: &PairingCode,
        context: PairingContext,
        peer_share: &Share,
    ) -> Result<(DisplayerUnconfirmed, Share), PakeError> {
        let (received, _) =
            CPace::responder_process_message::<Message>(Message.network_encode_with(peer_share))
                .map_err(|_| PakeError::InvalidShare)?;
        let state = context.begin(code)?;
        let own = own_share(&state);
        refuse_echo(&own, peer_share)?;
        let inner = received
            .finish(state)
            .map_err(|_| PakeError::InvalidShare)?;
        let negotiation = Negotiation::new(inner, context.binding(peer_share, &own));
        Ok((DisplayerUnconfirmed(negotiation), own))
    }
}

/// The displaying device after sending its share, waiting for the other tag.
pub struct DisplayerUnconfirmed(Negotiation);
impl DisplayerUnconfirmed {
    /// Checks the typing device's tag. Only success yields this device's own tag, so a wrong
    /// guess learns nothing beyond the refusal. Record the attempt before calling this.
    pub fn confirm(self, peer_tag: &Tag) -> Result<(Confirmed, Tag), PakeError> {
        let own_tag = self.0.tag();
        Ok((self.0.verify(peer_tag)?, own_tag))
    }
}
