//! The pairing dialogue: from an encrypted channel to an unverified partner to the proof that the
//! users of both devices share one six-digit code.
//!
//! ```text
//!  Displayer (shows the code)                         Typer (the code is typed here)
//!  hello          <--------------------------------->  hello
//!  user approves the partner                           user approves the partner
//!                 <---------------------------------  accept
//!  creates and shows the code
//!                  --------------------------------->  code ready
//!                                                      user types the code
//!                 <---------------------------------  share(n)     attempt n = 1, 2, 3
//!                  --------------------------------->  share(n)
//!                                                      records the attempt
//!                 <---------------------------------  tag(n)
//!  records the attempt, checks the tag
//!                  --------------------------------->  tag(n), or wrong(n) and a next attempt
//!                                                      checks the tag
//!                 <---------------------------------  done
//! ```
//!
//! Either device can send `stop` instead of any message. Anything else out of order, repeated or
//! of another size ends the session.
//!
//! **What the code confirms.** With `lv(x)` = two-byte length and `x`, and side A the TLS client:
//!
//! ```text
//! H          = SHA-256("our-clipboard/pairing-hello/v1\0" || lv(hello A) || lv(hello B))
//! request_id = first 16 bytes of SHA-256("our-clipboard/pairing-request/v1\0" || H || exporter)
//! ```
//!
//! `H` covers protocol version, role, both nonces and the group change this pairing is for; see
//! [`super::hello`]. It enters the CPace channel
//! identifier together with **both device keys in role order**, the TLS exporter, `request_id` and
//! the attempt number; see [`PairingContext`]. The exporter alone does not cover the key of side A.
//!
//! **Time.** Every step has a limit of its own: [`HELLO_LIMIT`], [`APPROVAL_LIMIT`], the life of
//! the code ([`Policy::DEFAULT`], 120 s from the moment it is shown) and [`ANSWER_LIMIT`]. Their
//! sum fits in the hard limit of the channel.
//!
//! [`Session`] does no input or output and reads no clock except the limiter's. It takes
//! [`Event`]s and returns [`Output`]s. An attempt is committed to disk before the output which
//! could reveal whether the code was right.
use super::{
    hello::{self, Course, Operation, PROTOCOL_VERSION, Partner, Plan},
    limits::{Clock, LimitError, Limiter, Policy},
    pake::{
        CODE_DIGITS, Confirmed, Displayer, DisplayerUnconfirmed, PairingCode, PairingContext,
        PakeError, SHARE_BYTES, Share, TAG_BYTES, Tag, Typer, TyperUnconfirmed,
    },
};
use crate::{
    membership::{GroupId, RevisionId},
    transport::outbound::{
        Side,
        enroll::{CHANNEL_LIFETIME, EnrollError, EnrollmentChannel},
    },
};
use ring::digest;
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
#[cfg(test)]
mod tests;

/// For the partner's first message.
pub const HELLO_LIMIT: Duration = Duration::from_secs(10);
/// For both users to approve the partner.
pub const APPROVAL_LIMIT: Duration = Duration::from_secs(60);
/// For an answer which needs no user.
pub const ANSWER_LIMIT: Duration = Duration::from_secs(10);
/// The last attempt may start just before the code expires; two answers can follow it.
const _: () = assert!(
    HELLO_LIMIT.as_secs()
        + APPROVAL_LIMIT.as_secs()
        + Policy::DEFAULT.code_lifetime.as_secs()
        + 2 * ANSWER_LIMIT.as_secs()
        < CHANNEL_LIFETIME.as_secs()
);

const HELLO_DOMAIN: &[u8] = b"our-clipboard/pairing-hello/v1\0";
const REQUEST_DOMAIN: &[u8] = b"our-clipboard/pairing-request/v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Creates and shows the code.
    Displayer,
    /// The code is typed on this device.
    Typer,
}
impl Role {
    pub(super) fn byte(self) -> u8 {
        match self {
            Self::Displayer => 1,
            Self::Typer => 2,
        }
    }
}

/// Why a device ended the session, as told to the other one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Cancelled = 1,
    Refused = 2,
    TimedOut = 3,
    /// It must wait after failed sessions, or cannot record attempts.
    Unavailable = 4,
    InvalidData = 5,
    /// The two devices are in the same group already.
    AlreadyMember = 6,
}

impl Stop {
    pub(super) fn from_wire(byte: u8) -> Option<Self> {
        Some(match byte {
            1 => Self::Cancelled,
            2 => Self::Refused,
            3 => Self::TimedOut,
            4 => Self::Unavailable,
            5 => Self::InvalidData,
            6 => Self::AlreadyMember,
            _ => return None,
        })
    }
}

/// Contains no code, key, number or received data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Cancelled,
    /// This device's user refused the partner.
    Refused,
    /// The other device ended the session.
    Stopped(Stop),
    /// No approval or answer in time.
    Timeout,
    CodeExpired,
    /// Three wrong codes.
    CodeRejected,
    /// The other device accepted the code but could not prove that it knows it.
    PeerNotConfirmed,
    /// Both devices show the code, or both want to type it.
    SameRole,
    /// Another protocol version or operation.
    Unsupported,
    InvalidMessage,
    /// The devices have the same group already.
    AlreadyMember,
    /// Neither device has a group.
    NoGroup,
    /// Each device has another group.
    TwoGroups,
    /// This device's group takes no further device.
    GroupFull,
    /// This device approved a join with another device than this one, and does not know its end.
    OtherJoinPending,
    /// The approved join belongs to another group than the other device's.
    OtherGroup,
    /// On the member: an unverified device asked to finish a join of another group.
    NothingToFinish,
    InvalidLabel,
    RandomUnavailable,
    Limit(LimitError),
    Channel(EnrollError),
}
impl Failure {
    pub fn message(self) -> &'static str {
        match self {
            Self::Cancelled => "Pairing was cancelled.",
            Self::Refused => "You refused the other device. Nothing was approved.",
            Self::Stopped(Stop::Cancelled) => "Pairing was cancelled on the other device.",
            Self::Stopped(Stop::Refused) => "The other device refused this pairing request.",
            Self::Stopped(Stop::TimedOut) => "The other device stopped waiting.",
            Self::Stopped(Stop::Unavailable) => "The other device cannot pair now; try later.",
            Self::Stopped(Stop::InvalidData) => "The other device rejected the pairing data.",
            Self::AlreadyMember | Self::Stopped(Stop::AlreadyMember) => {
                "The two devices are in the same group already, or its member list still names the device which wants to join. Then a member has to take it out with 'group remove' first."
            }
            Self::NoGroup => "Neither device has a group. Run 'group create' on one of them first.",
            Self::TwoGroups => "Both devices have a group. Groups cannot be merged yet.",
            Self::GroupFull => {
                "This device's group cannot take another device. 'pair' allows at most five, 'peer upgrade' two."
            }
            Self::OtherJoinPending => {
                "A join approved with another device is still pending; see 'group show'."
            }
            Self::OtherGroup => {
                "The pending join belongs to another group than the other device's."
            }
            Self::NothingToFinish => "Pairing ended. Nothing changed on this device.",
            Self::InvalidLabel => "A label has at most 64 bytes and no control characters.",
            Self::Timeout => "Pairing timed out. Start again with a new number.",
            Self::CodeExpired => "The pairing code has expired. Start again with a new number.",
            Self::CodeRejected => "Three wrong codes. This code is no longer valid.",
            Self::PeerNotConfirmed => "The other device could not prove that it knows the code.",
            Self::SameRole => "One device must run 'pair start' and the other one 'pair join'.",
            Self::Unsupported => "The other device uses an unsupported pairing version.",
            Self::InvalidMessage => "The other device sent invalid pairing data.",
            Self::RandomUnavailable => "Secure random numbers are unavailable.",
            Self::Limit(error) => error.message(),
            Self::Channel(error) => error.message(),
        }
    }
    /// What to tell the other device, if it does not know already.
    pub(crate) fn stop(self) -> Option<Stop> {
        match self {
            Self::Cancelled => Some(Stop::Cancelled),
            Self::Refused => Some(Stop::Refused),
            Self::Timeout | Self::CodeExpired => Some(Stop::TimedOut),
            Self::Limit(_)
            | Self::RandomUnavailable
            | Self::GroupFull
            | Self::OtherJoinPending
            | Self::InvalidLabel => Some(Stop::Unavailable),
            Self::AlreadyMember => Some(Stop::AlreadyMember),
            Self::PeerNotConfirmed | Self::SameRole | Self::Unsupported | Self::InvalidMessage => {
                Some(Stop::InvalidData)
            }
            // Both devices see these from the two hellos.
            Self::NoGroup | Self::TwoGroups | Self::OtherGroup | Self::NothingToFinish => None,
            Self::Stopped(_) | Self::CodeRejected | Self::Channel(_) => None,
        }
    }
}
impl From<LimitError> for Failure {
    fn from(error: LimitError) -> Self {
        match error {
            LimitError::CodeExpired => Self::CodeExpired,
            error => Self::Limit(error),
        }
    }
}
impl From<PakeError> for Failure {
    fn from(error: PakeError) -> Self {
        match error {
            PakeError::RandomUnavailable => Self::RandomUnavailable,
            _ => Self::InvalidMessage,
        }
    }
}

/// The end of a session without pairing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    pub failure: Failure,
    /// The delay before this partner may be tried again, if there is one.
    pub delay: Option<LimitError>,
}

/// Proof that the user of the device with `peer_key` had the code of this session.
///
/// This is **not** an approval: it grants no trust, membership or clipboard access. The next step
/// is [`super::commit`]: it asks both users about the exact change and has both devices sign it.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paired {
    pub(super) peer_key: [u8; 32],
    pub(super) request_id: [u8; 16],
    pub(super) confirmed: Confirmed,
    /// What the other device said it wants; confirmed by the code.
    pub(super) agreed: Agreed,
}
/// The part of the other hello which the membership change needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Agreed {
    Nothing,
    /// This device adds the other one, under this label.
    Adding {
        label: String,
    },
    /// This device joins `group`; `change` with its nonce fixes the content.
    Joining {
        group: GroupId,
        change: [u8; 32],
        nonce: [u8; 32],
        /// The label this device gave itself.
        label: String,
    },
}
impl Agreed {
    /// What `peer`, whose hello had `nonce`, adds to this device's own plan.
    pub(crate) fn new(plan: &Plan, peer: Operation, nonce: [u8; hello::NONCE_BYTES]) -> Self {
        match (plan, peer) {
            (Plan::Add(_), Operation::Join { label }) => Self::Adding { label },
            (Plan::Join { label }, Operation::Add { group, change, .. }) => Self::Joining {
                group,
                change,
                nonce,
                label: label.clone(),
            },
            _ => Self::Nothing,
        }
    }
}
impl Paired {
    pub fn peer_key(&self) -> [u8; 32] {
        self.peer_key
    }
    pub fn request_id(&self) -> [u8; 16] {
        self.request_id
    }
    /// Public hash of the confirmed transcript, equal on both devices. Not a key.
    pub fn pairing_binding(&self) -> [u8; 32] {
        self.confirmed.pairing_binding()
    }
}

/// What entitles [`super::commit`] to ask both users about a membership change.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grounds {
    pub(super) peer_key: [u8; 32],
    /// Request ID and binding of the pairing; the signed change names them.
    pub(super) pairing: ([u8; 16], [u8; 32]),
    pub(super) agreed: Agreed,
}
impl From<Paired> for Grounds {
    fn from(paired: Paired) -> Self {
        Self {
            peer_key: paired.peer_key,
            pairing: (paired.request_id(), paired.pairing_binding()),
            agreed: paired.agreed,
        }
    }
}
impl Grounds {
    /// Without a code, for [`crate::membership::upgrade`] only: this device's user has approved
    /// `peer_key` before, by its full fingerprint, and TLS has proved it on this channel. A zero
    /// pairing in the signed change says that there was none.
    #[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
    pub(crate) fn approved(peer_key: [u8; 32], agreed: Agreed) -> Self {
        Self {
            peer_key,
            pairing: ([0; 16], [0; 32]),
            agreed,
        }
    }
    pub fn peer_key(&self) -> [u8; 32] {
        self.peer_key
    }
}

/// Two devices which can finish an earlier join. No code was compared: whoever continues has to
/// rely on what was approved and stored before, for exactly this peer key.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resumed {
    pub(crate) peer_key: [u8; 32],
    pub(crate) group: GroupId,
    pub(crate) revision: RevisionId,
}
impl Resumed {
    pub fn peer_key(&self) -> [u8; 32] {
        self.peer_key
    }
}

/// A new code, to be shown once on this device's screen and nowhere else. Wiped on drop;
/// deliberately without `Debug`, `Display` or `Clone`:
///
/// ```compile_fail,E0277
/// fn log(code: our_clipboard::pairing::session::ShownCode) {
///     println!("{code:?}")
/// }
/// ```
pub struct ShownCode(Zeroizing<[u8; CODE_DIGITS]>);
impl ShownCode {
    /// Uniform over 000000 to 999999.
    fn generate() -> Result<Self, PakeError> {
        let mut random = Zeroizing::new([0; 4]);
        loop {
            getrandom::fill(random.as_mut()).map_err(|_| PakeError::RandomUnavailable)?;
            if let Some(code) = Self::from_random(u32::from_be_bytes(*random)) {
                return Ok(code);
            }
        }
    }
    /// `None` for the values above the last full million, which would favour some codes.
    fn from_random(random: u32) -> Option<Self> {
        const CODES: u32 = 10u32.pow(CODE_DIGITS as u32);
        if random >= u32::MAX - u32::MAX % CODES {
            return None;
        }
        let mut rest = random % CODES;
        let mut digits = Zeroizing::new([0; CODE_DIGITS]);
        for digit in digits.iter_mut().rev() {
            *digit = b'0' + (rest % 10) as u8;
            rest /= 10;
        }
        Some(Self(digits))
    }
    /// For the screen only.
    pub fn digits(&self) -> &str {
        std::str::from_utf8(&self.0[..]).expect("ASCII digits")
    }
}

/// What this device knows about its channel.
#[derive(Clone, Copy)]
pub struct ChannelFacts {
    pub own_key: [u8; 32],
    pub unverified_peer_key: [u8; 32],
    pub channel_binding: [u8; 32],
    pub side: Side,
}
impl From<&EnrollmentChannel> for ChannelFacts {
    fn from(channel: &EnrollmentChannel) -> Self {
        Self {
            own_key: channel.own_key(),
            unverified_peer_key: channel.unverified_peer_key(),
            channel_binding: channel.channel_binding(),
            side: channel.side(),
        }
    }
}

/// Deliberately without `Debug`: it can hold a code.
pub enum Event {
    Message(Vec<u8>),
    /// The user wants to continue with the partner shown.
    Approve,
    Refuse,
    /// The user typed a code.
    Code(PairingCode),
    Cancel,
    /// Only time has passed. Send it regularly.
    Tick,
    /// The channel cannot be used any more.
    Lost(EnrollError),
}

/// Deliberately without `Debug`: it can hold a code.
pub enum Output {
    Send(Vec<u8>),
    /// Ask whether to continue with the partner, whose key and claims nobody has verified.
    AskApproval(Partner),
    /// Show the code to the user of this device.
    ShowCode(ShownCode),
    AskCode,
    /// A wrong code was tried on the device where it is typed.
    WrongCode {
        tries_left: u8,
    },
    /// The last one if an earlier join can be finished.
    Resumed(Resumed),
    /// The last one otherwise.
    Finished(Result<Paired, Ended>),
}

enum Message {
    Hello(Vec<u8>),
    Accept,
    CodeReady,
    Share(u8, Share),
    Tag(u8, Tag),
    Wrong(u8),
    Done,
    Stop(Stop),
}
impl Message {
    fn encode(&self) -> Vec<u8> {
        match self {
            Self::Hello(hello) => hello.clone(),
            Self::Accept => vec![2],
            Self::CodeReady => vec![3],
            Self::Share(attempt, share) => [&[4, *attempt], &share[..]].concat(),
            Self::Tag(attempt, tag) => [&[5, *attempt], &tag[..]].concat(),
            Self::Wrong(attempt) => vec![6, *attempt],
            Self::Done => vec![7],
            Self::Stop(reason) => vec![8, *reason as u8],
        }
    }
    /// Accepts only the exact size of each message.
    fn decode(bytes: &[u8]) -> Result<Self, Failure> {
        Ok(match bytes {
            [b'O', b'C', b'E', b'H', rest @ ..] => {
                // Another version may have another size.
                if rest.first_chunk() != Some(&PROTOCOL_VERSION.to_be_bytes()) {
                    return Err(Failure::Unsupported);
                }
                Self::Hello(bytes.to_vec())
            }
            [2] => Self::Accept,
            [3] => Self::CodeReady,
            [4, attempt, share @ ..] if share.len() == SHARE_BYTES => {
                Self::Share(*attempt, share.try_into().expect("size checked"))
            }
            [5, attempt, tag @ ..] if tag.len() == TAG_BYTES => {
                Self::Tag(*attempt, tag.try_into().expect("size checked"))
            }
            [6, attempt] => Self::Wrong(*attempt),
            [7] => Self::Done,
            [8, reason] => Self::Stop(Stop::from_wire(*reason).ok_or(Failure::InvalidMessage)?),
            _ => return Err(Failure::InvalidMessage),
        })
    }
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut context = digest::Context::new(&digest::SHA256);
    for part in parts {
        context.update(part);
    }
    let hash = context.finish();
    hash.as_ref().try_into().expect("SHA-256 has 32 bytes")
}

/// The values of one request, known once both hellos are.
#[derive(Clone, Copy)]
struct Request {
    hello_hash: [u8; 32],
    id: [u8; 16],
}
impl Request {
    fn new(own: &[u8], peer: &[u8], side: Side, exporter: &[u8; 32]) -> Self {
        let (a, b) = match side {
            Side::A => (own, peer),
            Side::B => (peer, own),
        };
        let length = |hello: &[u8]| (hello.len() as u16).to_be_bytes();
        let hello_hash = sha256(&[HELLO_DOMAIN, &length(a), a, &length(b), b]);
        let id = sha256(&[REQUEST_DOMAIN, &hello_hash, exporter]);
        Self {
            hello_hash,
            id: *id.first_chunk().expect("longer than an ID"),
        }
    }
}

enum State {
    Hello {
        own: Vec<u8>,
    },
    Approval {
        request: Request,
        /// This device's user approved.
        own: bool,
        /// The other user did; only the displaying device is told.
        peer: bool,
    },
    /// Displayer: the code is on the screen. `tag_due` after this device has sent its share.
    Shown {
        request: Request,
        code: PairingCode,
        attempt: u8,
        tag_due: Option<DisplayerUnconfirmed>,
    },
    /// Displayer: the code was right; does the other device know it too?
    Confirming {
        request: Request,
        confirmed: Confirmed,
    },
    /// Typer: waiting for the user.
    Typing {
        request: Request,
        attempt: u8,
    },
    /// Typer: waiting for the other share.
    Sharing {
        request: Request,
        attempt: u8,
        typer: Typer,
    },
    /// Typer: the attempt is recorded and the tag sent.
    Checking {
        request: Request,
        attempt: u8,
        unconfirmed: TyperUnconfirmed,
    },
    Over,
}

/// One dialogue on one channel. See the module documentation.
pub struct Session<'l, C: Clock> {
    limiter: &'l mut Limiter<C>,
    role: Role,
    channel: ChannelFacts,
    plan: Plan,
    agreed: Agreed,
    state: State,
    /// End of the current step.
    until: Instant,
    /// End of the code, once there is one.
    code_until: Option<Instant>,
    outputs: VecDeque<Output>,
}
impl<'l, C: Clock> Session<'l, C> {
    /// Ends at once if this partner has to wait after failed sessions.
    pub fn start(
        limiter: &'l mut Limiter<C>,
        role: Role,
        plan: Plan,
        channel: ChannelFacts,
        now: Instant,
    ) -> Self {
        let mut session = Self {
            limiter,
            role,
            channel,
            plan,
            agreed: Agreed::Nothing,
            state: State::Over,
            until: now + HELLO_LIMIT,
            code_until: None,
            outputs: VecDeque::new(),
        };
        match session.open() {
            Ok(own) => {
                session.send(Message::Hello(own.clone()));
                session.state = State::Hello { own };
            }
            Err(failure) => session.fail(failure),
        }
        session
    }

    /// The own hello, unless this partner must not get one.
    fn open(&mut self) -> Result<Vec<u8>, Failure> {
        let peer = self.channel.unverified_peer_key;
        self.limiter.check(peer)?;
        match &self.plan {
            // Nobody else learns of the pending join.
            Plan::Finish { approver, .. } if *approver != peer => Err(Failure::OtherJoinPending),
            plan => hello::build(self.role, plan),
        }
    }

    /// The next thing to do. Take all of them before the next event.
    pub fn next_output(&mut self) -> Option<Output> {
        self.outputs.pop_front()
    }

    /// Ignored once the session has finished.
    pub fn handle(&mut self, now: Instant, event: Event) {
        let state = std::mem::replace(&mut self.state, State::Over);
        if matches!(state, State::Over) {
            return;
        }
        // A message which was on time but is read late is late.
        let next = if now >= self.until && !matches!(event, Event::Lost(_)) {
            Err(if self.code_until.is_some_and(|until| now >= until) {
                Failure::CodeExpired
            } else {
                Failure::Timeout
            })
        } else {
            self.step(now, state, event)
        };
        match next {
            Ok(state) => self.state = state,
            Err(failure) => self.fail(failure),
        }
    }

    fn step(&mut self, now: Instant, state: State, event: Event) -> Result<State, Failure> {
        match (state, event) {
            (state, Event::Tick) => Ok(state),
            (_, Event::Cancel) => Err(Failure::Cancelled),
            (_, Event::Lost(error)) => Err(Failure::Channel(error)),
            (state, Event::Message(bytes)) => match Message::decode(&bytes)? {
                Message::Stop(reason) => Err(Failure::Stopped(reason)),
                message => self.receive(now, state, message),
            },
            (State::Approval { own: false, .. }, Event::Refuse) => Err(Failure::Refused),
            (
                State::Approval {
                    request,
                    own: false,
                    peer,
                },
                Event::Approve,
            ) => {
                if self.role == Role::Typer {
                    self.send(Message::Accept);
                }
                self.approved(now, request, true, peer)
            }
            (State::Typing { request, attempt }, Event::Code(code)) => {
                let (typer, share) = Typer::start(&code, self.context(request, attempt))?;
                self.send(Message::Share(attempt, share));
                self.until = now + ANSWER_LIMIT;
                Ok(State::Sharing {
                    request,
                    attempt,
                    typer,
                })
            }
            // Input which nobody asked for.
            (state, Event::Approve | Event::Refuse | Event::Code(_)) => Ok(state),
        }
    }

    fn receive(&mut self, now: Instant, state: State, message: Message) -> Result<State, Failure> {
        match (state, message) {
            (State::Hello { own }, Message::Hello(peer)) => {
                let (role, operation) = hello::parse(&peer)?;
                if role == self.role.byte() {
                    return Err(Failure::SameRole);
                }
                let peer_key = self.channel.unverified_peer_key;
                let partner = match hello::course(&self.plan, &operation, &peer_key)? {
                    Course::Code(partner) => partner,
                    Course::Finish(group, revision) => {
                        self.outputs.push_back(Output::Resumed(Resumed {
                            peer_key,
                            group,
                            revision,
                        }));
                        return Ok(State::Over);
                    }
                };
                let nonce = hello::nonce(&peer).try_into().expect("32 bytes");
                self.agreed = Agreed::new(&self.plan, operation, nonce);
                let ChannelFacts {
                    side,
                    channel_binding,
                    ..
                } = self.channel;
                self.until = now + APPROVAL_LIMIT;
                self.outputs.push_back(Output::AskApproval(partner));
                Ok(State::Approval {
                    request: Request::new(&own, &peer, side, &channel_binding),
                    own: false,
                    peer: false,
                })
            }
            (
                State::Approval {
                    request,
                    own,
                    peer: false,
                },
                Message::Accept,
            ) if self.role == Role::Displayer => self.approved(now, request, own, true),
            (
                State::Approval {
                    request, own: true, ..
                },
                Message::CodeReady,
            ) if self.role == Role::Typer => {
                self.open_code(now)?;
                self.outputs.push_back(Output::AskCode);
                Ok(State::Typing {
                    request,
                    attempt: 1,
                })
            }
            (
                State::Shown {
                    request,
                    code,
                    attempt,
                    tag_due: None,
                },
                Message::Share(n, share),
            ) if n == attempt => {
                let context = self.context(request, attempt);
                let (unconfirmed, own) = Displayer::respond(&code, context, &share)?;
                self.send(Message::Share(attempt, own));
                self.until = self.until.min(now + ANSWER_LIMIT);
                Ok(State::Shown {
                    request,
                    code,
                    attempt,
                    tag_due: Some(unconfirmed),
                })
            }
            (
                State::Shown {
                    request,
                    code,
                    attempt,
                    tag_due: Some(unconfirmed),
                },
                Message::Tag(n, tag),
            ) if n == attempt => {
                self.record(attempt)?;
                if let Ok((confirmed, own_tag)) = unconfirmed.confirm(&tag) {
                    self.limiter.correct_code()?;
                    self.send(Message::Tag(attempt, own_tag));
                    self.until = now + ANSWER_LIMIT;
                    return Ok(State::Confirming { request, confirmed });
                }
                let tries_left = self.limiter.wrong_code()?;
                self.send(Message::Wrong(attempt));
                self.wrong(tries_left)?;
                Ok(State::Shown {
                    request,
                    code,
                    attempt: attempt + 1,
                    tag_due: None,
                })
            }
            (State::Confirming { request, confirmed }, Message::Done) => {
                self.paired(request, confirmed, None)
            }
            (
                State::Sharing {
                    request,
                    attempt,
                    typer,
                },
                Message::Share(n, share),
            ) if n == attempt => {
                let (unconfirmed, tag) = typer.finish(&share)?;
                self.record(attempt)?;
                self.send(Message::Tag(attempt, tag));
                self.until = now + ANSWER_LIMIT;
                Ok(State::Checking {
                    request,
                    attempt,
                    unconfirmed,
                })
            }
            (
                State::Checking {
                    request,
                    attempt,
                    unconfirmed,
                },
                Message::Tag(n, tag),
            ) if n == attempt => {
                let Ok(confirmed) = unconfirmed.confirm(&tag) else {
                    self.limiter.wrong_code()?;
                    return Err(Failure::PeerNotConfirmed);
                };
                self.limiter.correct_code()?;
                self.paired(request, confirmed, Some(Message::Done))
            }
            (
                State::Checking {
                    request, attempt, ..
                },
                Message::Wrong(n),
            ) if n == attempt => {
                let tries_left = self.limiter.wrong_code()?;
                self.wrong(tries_left)?;
                self.outputs.push_back(Output::AskCode);
                Ok(State::Typing {
                    request,
                    attempt: attempt + 1,
                })
            }
            _ => Err(Failure::InvalidMessage),
        }
    }

    /// The code is created only when both users have approved, so that none of its life is lost.
    fn approved(
        &mut self,
        now: Instant,
        request: Request,
        own: bool,
        peer: bool,
    ) -> Result<State, Failure> {
        if !(own && peer) {
            return Ok(State::Approval { request, own, peer });
        }
        let shown = ShownCode::generate()?;
        let code = PairingCode::from_digits(&shown.0[..])?;
        self.open_code(now)?;
        self.outputs.push_back(Output::ShowCode(shown));
        self.send(Message::CodeReady);
        Ok(State::Shown {
            request,
            code,
            attempt: 1,
            tag_due: None,
        })
    }

    fn open_code(&mut self, now: Instant) -> Result<(), Failure> {
        self.limiter
            .start_session(self.channel.unverified_peer_key)?;
        self.until = now + Policy::DEFAULT.code_lifetime;
        self.code_until = Some(self.until);
        Ok(())
    }

    /// Must succeed before this device's tag is sent or the other one is checked.
    fn record(&mut self, attempt: u8) -> Result<(), Failure> {
        // The number also separates the key exchanges of one session.
        (self.limiter.record_attempt()? == attempt)
            .then_some(())
            .ok_or(Failure::Limit(LimitError::InvalidState))
    }

    fn wrong(&mut self, tries_left: u8) -> Result<(), Failure> {
        if tries_left == 0 {
            return Err(Failure::CodeRejected);
        }
        self.until = self.code_until.unwrap_or(self.until);
        self.outputs.push_back(Output::WrongCode { tries_left });
        Ok(())
    }

    fn paired(
        &mut self,
        request: Request,
        confirmed: Confirmed,
        last: Option<Message>,
    ) -> Result<State, Failure> {
        self.limiter.paired()?;
        if let Some(message) = last {
            self.send(message);
        }
        self.outputs.push_back(Output::Finished(Ok(Paired {
            peer_key: self.channel.unverified_peer_key,
            request_id: request.id,
            confirmed,
            agreed: std::mem::replace(&mut self.agreed, Agreed::Nothing),
        })));
        Ok(State::Over)
    }

    fn fail(&mut self, failure: Failure) {
        if let Some(reason) = failure.stop() {
            self.send(Message::Stop(reason));
        }
        // If this cannot be stored, the session stays open on disk and is ended, with the same
        // result, when the limits are next opened.
        let _ = self.limiter.end_session();
        let delay = self.limiter.check(self.channel.unverified_peer_key).err();
        self.outputs.push_back(Output::Finished(Err(Ended {
            failure,
            delay: delay.filter(|error| error.retry_after_secs().is_some()),
        })));
    }

    fn send(&mut self, message: Message) {
        self.outputs.push_back(Output::Send(message.encode()));
    }

    fn context(&self, request: Request, attempt: u8) -> PairingContext {
        let ChannelFacts {
            own_key,
            unverified_peer_key,
            channel_binding,
            ..
        } = self.channel;
        let (typer_key, displayer_key) = match self.role {
            Role::Typer => (own_key, unverified_peer_key),
            Role::Displayer => (unverified_peer_key, own_key),
        };
        PairingContext {
            typer_key,
            displayer_key,
            protocol_version: PROTOCOL_VERSION,
            hello_hash: request.hello_hash,
            channel_binding,
            request_id: request.id,
            attempt,
        }
    }
}
