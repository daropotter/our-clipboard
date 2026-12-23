//! A member as the source of events, apart from the link which leads to it.
//!
//! An event is judged with the key, session and clock of the device which has signed it. The link it
//! arrives on decides only whether text may pass at all, and who is at fault for a frame which is
//! invalid. Today every event arrives on the link of its own source, see [`Arrival::direct`]; the two
//! are told apart so that this can change without another look at every rule.
//!
//! What belongs to which, and how long it lives:
//!
//! | Of the source ([`Source`]) | Ends with |
//! | --- | --- |
//! | `known`: session and TTL | replaced by the next hello |
//! | `estimate`: its clock | a new session, a new membership head, or its own lifetime |
//! | `held`: an event too young to be judged | the link it arrived on, or that of the source |
//! | `reports`: own receipts about its events | a new session or a new head |
//! | `knows` | set anew by each hello |
//! | `copied`, `others` | the own clock is lowered |
//! | `behind` | the member is removed |
//!
//! | Of the link ([`Channel`]) | Because |
//! | --- | --- |
//! | transport, attempts, backoff, `version` | they are the connection |
//! | `probes`, `last_verified_clock`, `calibrated` | they ask whether this connection is alive and fast enough; only the resulting estimate says something about the source |
//! | `sent_ready`, `peer_ready` | text may pass on this connection |
//! | `ahead` | a clock which came over this connection has to wait, whoever stated it first: the peer has it already |
//! | `since`, `last_sent`, `told`, `heard`, `last_statement`, `lowered` | they are about what this device sends there |
//! | `wrote` | one commit for each link and round |
//! | what was announced about it | it names the link |
//!
//! If an event is invalid, [`Flaw::blames_sender`](wire::Flaw::blames_sender) says whether that is the
//! fault of the link. It is for everything which its peer had to refuse as well, like a malformed
//! frame or a wrong signature. What only the source has done, like signing two events with the same
//! number, costs a link to anybody else nothing: the event is dropped.
//!
//! Every trusted member has one channel, and with it one source. Both end when the member is removed.
//! The replay and Lamport watermarks of each source, which outlive all this, are in the admission
//! state on disk.
use super::channel::Channel;
use super::link::LinkId;
use super::*;
use crate::{
    events::SignedTextEvent, freshness::ClockEstimate, identity::DeviceId, receipts::ReceiptOutbox,
};

/// Where an event came from. The two mean different things, even while they name the same member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Arrival {
    /// The link it was read from. A connection which replaces that one has the same number.
    pub link: LinkId,
    /// The member whose key, session and clock it is judged with.
    pub source: DeviceId,
}
impl Arrival {
    /// Of an event which the peer at the other end of this link has made itself. Nobody passes on
    /// the events of others yet. Whatever an event says about its source, it is judged as one of the
    /// peer, and one of anybody else therefore has the wrong signature.
    pub fn direct(channel: &Channel) -> Self {
        Self {
            link: channel.id,
            source: channel.device,
        }
    }
}
/// Text of the source whose age is not certain yet.
pub(super) struct Held {
    pub event: Arc<SignedTextEvent>,
    pub arrival: Arrival,
    /// It was created before this, so its TTL has passed at the latest one TTL later.
    pub since: u64,
    pub next_check: u64,
}
/// What is known about one member as the source of events.
#[derive(Default)]
pub(super) struct Source {
    /// Its session, with its TTL, once it was met in this run. Only its own hello says that, never an
    /// event.
    pub known: Option<(PublicPeer, u32)>,
    pub estimate: Option<ClockEstimate>,
    /// Its next copy is ordered after this: it was told this clock, or has made a copy at it.
    /// Its hello does not count, since it can lower its clock after that.
    pub knows: u64,
    /// The clocks of its own latest copy, and of the latest one of any other member which won here.
    pub copied: u64,
    pub others: u64,
    /// It was found not to know the order, which goes on without it. It is told from then on.
    pub behind: bool,
    /// Its latest event, if that is too young to be judged. At most one.
    pub held: Option<Held>,
    /// What this device has said and has yet to say about its events, on a connection of the second
    /// version.
    pub reports: ReceiptOutbox,
}
impl Source {
    /// Its hello on a new link, which also told it this clock. The estimate of a session stays valid
    /// for its own lifetime; whoever finds that the session is a new one ends that.
    pub fn met(&mut self, peer: PublicPeer, ttl: u32, told: u64) {
        self.known = Some((peer, ttl));
        self.knows = told;
        self.reports.send_again();
    }
    /// The link to it is gone or new.
    pub fn link_ended(&mut self) {
        self.held = None;
    }
    /// Clock samples and receipts are bound to the membership head.
    pub fn head_moved(&mut self) {
        self.estimate = None;
        self.reports.clear();
    }
    /// The own clock was lowered, and with it every clock it is compared to.
    pub fn clock_lowered(&mut self) {
        (self.copied, self.others) = (0, 0);
    }
}
