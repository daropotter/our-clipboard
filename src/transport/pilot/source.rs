//! A member as the source of events, apart from the link which leads to it.
//!
//! An event is judged with the key, session and clock of the device which has signed it. The link it
//! arrives on decides only whether text may pass at all, and who is at fault for a frame which is
//! invalid. An event arrives on the link of its own source, or on that of a member which passes it on:
//! see [`Slot`](super::relay_slot::Slot). How it is judged does not depend on that:
//!
//! - Whoever passes on an event of somebody else has to check its signature first. So that is checked
//!   here before anything else, and a wrong one always closes the link which has brought it.
//! - The age is judged by the clock samples of the source alone. They stay usable for five minutes
//!   after its link has ended, with wider bounds: see [`ClockEstimate::retain`]. On a connection of
//!   the first version they are not kept for longer than before.
//! - A buffered text is applied whether or not the link of its source is there, if that was of the
//!   second version. If that link brings invalid data, the text is dropped here, whatever link it came
//!   on. It is still what its source has signed, so while it is valid it may come from another member.
//! - A held event ends with the link which has brought it, and not with that of its source.
//! - An event which was admitted before is ignored if another link brings it again, unless its text was
//!   lost here meanwhile. Nobody may use up the [`Limits`] of a source with its own old events.
//!
//! Receipts go to the source itself while its link is ready, and to everybody else otherwise.
//!
//! What belongs to which, and how long it lives:
//!
//! | Of the source ([`Source`]) | Ends with |
//! | --- | --- |
//! | `known`: session and TTL | replaced by the next hello |
//! | `estimate`: its clock | a new session, a new membership head, or its own lifetime |
//! | `held`: an event which cannot be judged yet | its TTL, the link it arrived on, invalid data from the source, a new session or a new head |
//! | `limits`: what it may still make this device do | the member is removed |
//! | `announced`: long texts which it has offered itself | a receipt for each, a new session or a new head |
//! | `reports`: own receipts about its events | a new session or a new head |
//! | `passed`: receipts of others about its events | a new session, a new head, or the removal of who has signed it |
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
use super::limit::{self, Allowance, Limits};
use super::link::LinkId;
use super::*;
use crate::{
    events::SignedTextEvent,
    freshness::ClockEstimate,
    identity::DeviceId,
    receipts::{PassedReceipts, ReceiptContext, ReceiptOutbox},
    transport::offer::Offer,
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
    /// Of an event which its peer has not said to pass on. Whatever it says about its source, it is
    /// judged as one of the peer, and one of anybody else therefore has the wrong signature.
    pub fn direct(channel: &Channel) -> Self {
        Self {
            link: channel.id,
            source: channel.device,
        }
    }
    /// Of an event in a frame which is for the events of others.
    pub fn passed_on(channel: &Channel, event: &SignedTextEvent) -> Self {
        Self {
            link: channel.id,
            source: event.source(),
        }
    }
}
/// The newest event of a source which cannot be judged yet: its age is not certain, or the source has
/// used up its [`Limits`], or both. One place is enough for the two reasons, since only the newest event
/// matters in either case. It is judged once neither holds, as if it arrived then.
pub(super) struct Held {
    pub event: Arc<SignedTextEvent>,
    pub arrival: Arrival,
    /// It was created before this, so its TTL has passed at the latest one TTL later.
    pub since: u64,
    /// Its own receipts name it.
    pub context: ReceiptContext,
    /// Its age is not looked at again before this.
    pub next_check: u64,
    /// The source was told that it is buffered here, and has to be told what becomes of it.
    pub told: bool,
    /// Older events which were given up for it without being judged. The source is told that when
    /// this one was judged, so that it cannot cause more receipts than its limit allows.
    pub replaced: Vec<ReceiptContext>,
}
/// How many texts of one source can wait for a word about what became of them. The oldest goes first.
const MAX_ANNOUNCED: usize = 8;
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
    /// At most one, so that a member can fill no more memory than one text takes.
    pub held: Option<Held>,
    /// What this device has said and has yet to say about its events, on a connection of the second
    /// version.
    pub reports: ReceiptOutbox,
    /// Its latest long texts, which it has offered itself and which were not judged yet. It has to hear
    /// what becomes of one which is never fetched.
    pub announced: Vec<Offer>,
    /// What others have said about its events, for the source or for who is nearer to it.
    pub passed: PassedReceipts,
    /// It outlives connections and sessions. A member could renew it otherwise.
    pub limits: Limits,
    /// How many receipts about its events are still passed on for each of the others, and for those
    /// which that one brings itself apart from the rest.
    pub receipts: Vec<(DeviceId, bool, Allowance)>,
}
impl Source {
    /// Its hello on a new link, which also told it this clock. The estimate of a session stays valid
    /// for its own lifetime; whoever finds that the session is a new one ends that.
    pub fn met(&mut self, peer: PublicPeer, ttl: u32, told: u64) {
        self.known = Some((peer, ttl));
        self.knows = told;
        self.reports.send_again();
    }
    /// It has offered a text of its own.
    pub fn announces(&mut self, offer: Offer) {
        self.knows = self.knows.max(offer.lamport);
        self.copied = self.copied.max(offer.lamport);
        if !self.announced.contains(&offer) {
            if self.announced.len() == MAX_ANNOUNCED {
                self.announced.remove(0);
            }
            self.announced.push(offer);
        }
    }
    /// The link to it is gone or new. An event which another one has brought still waits. Where text
    /// can come over other links, the estimate is kept for that.
    pub fn link_ended(&mut self, link: LinkId) {
        self.held.take_if(|held| held.arrival.link == link);
        if let Some(estimate) = &mut self.estimate {
            estimate.retain();
        }
    }
    /// It has a new session. What the old one has signed is not valid any more, whoever brings it.
    pub fn restarted(&mut self) {
        self.held = None;
        self.announced.clear();
        self.reports.clear();
        self.passed.clear();
    }
    /// Clock samples and receipts are bound to the membership head.
    pub fn head_moved(&mut self) {
        self.estimate = None;
        self.held = None;
        self.announced.clear();
        self.reports.clear();
        self.passed.clear();
    }
    /// Whether another receipt of this member about an event of this source is looked at, and if it `is_new`
    /// also counted. `itself` says that the signer has brought it.
    pub fn takes_receipt(
        &mut self,
        signer: DeviceId,
        itself: bool,
        is_new: bool,
        now: u64,
    ) -> bool {
        let at = self
            .receipts
            .iter()
            .position(|(device, direct, _)| (*device, *direct) == (signer, itself));
        let at = at.unwrap_or_else(|| {
            self.receipts.push((signer, itself, Allowance::default()));
            self.receipts.len() - 1
        });
        let allowance = &mut self.receipts[at].2;
        let allowed = allowance.has(limit::RECEIPTS, now);
        if allowed && is_new {
            allowance.take(limit::RECEIPTS, now);
        }
        allowed
    }
    /// This other member was removed.
    pub fn forget(&mut self, signer: DeviceId) {
        self.passed.forget(signer);
        self.receipts.retain(|(device, ..)| *device != signer);
    }
    /// The own clock was lowered, and with it every clock it is compared to.
    pub fn clock_lowered(&mut self) {
        (self.copied, self.others) = (0, 0);
    }
}
