//! What this device may pass on for another member, and what passes about that on each link.
//!
//! There is no routing. Each member keeps the one event which wins there, as its source has signed it,
//! and offers it to every linked member which may lack it. Only who asks for it is sent the text. So an
//! event goes over any chain of members, and ends where everybody has it: a device admits each event
//! once, and offers only what it has admitted.
//!
//! Only members with the second version of the protocol take part, as source, in between and at the end.
//!
//! A text which fits in one frame is sent in one. A longer one passes in pieces, and only between two
//! members which have both said that they understand that: see [`chunks`](super::super::chunks).
use super::flow::Flow;
use super::transfer::Supply;
use crate::{
    events::SignedTextEvent,
    identity::DeviceId,
    transport::{
        chunks::{self, Fetch, MAX_REQUESTS, Room},
        offer::Offer,
    },
};
use zeroize::Zeroizing;

/// An offer without an answer is made again after this long. The other end may not know the source
/// yet, or be of a build which does not know offers.
const OFFER_AGAIN_MS: u64 = 2_000;
/// Whoever was asked and has sent nothing for this long does not keep others from being asked.
const SUPPLY_TIMEOUT_MS: u64 = 3_000;
/// How long the source itself has to send its event before somebody else is asked, while it is linked.
const SOURCE_FIRST_MS: u64 = 1_000;
/// How often one event is asked for and sent on one connection. The second time is for a text which
/// was lost before it was applied.
const MAX_SENDS: u8 = 2;
/// A longer event may take so long on a slow connection that a clock reply behind it is too late.
/// So after each one a clock reply has to leave before the next one.
const LONG_BYTES: usize = 4 * 1024;

/// The one event which this device may pass on: it is of another member, was admitted here, still wins, and
/// is still valid by the clock of its source. Or it is the latest copy of this device, if that is too
/// long to be sent without a question. Whoever uses it checks that again. As soon as that ends,
/// this copy of the text is overwritten in memory. One which was handed to a connection before is
/// overwritten when it was sent, or when that connection ends. While its age is only `uncertain`, it is kept
/// and nobody hears of it.
pub(super) struct Slot {
    pub offer: Offer,
    wire: Zeroizing<Vec<u8>>,
    /// It was judged while Idle, where the limit for large texts does not hold, and has not counted yet for
    /// that of what is passed on.
    pub uncounted: bool,
    /// By the latest clock sample it could be past its TTL, or from before this session. A sample from
    /// before a connection was lost has wider bounds, so the next one can settle that. The source does not
    /// send the text again once it was answered.
    pub uncertain: bool,
    /// By the boot clock of this device.
    arrived: u64,
}
impl Slot {
    pub fn of(event: &SignedTextEvent, now: u64) -> Self {
        Self {
            offer: Offer::of(event),
            wire: Zeroizing::new(event.to_wire()),
            uncounted: false,
            uncertain: false,
            arrived: now,
        }
    }
    /// It was made before it arrived, so it is past its TTL by now whatever any sample says.
    pub fn is_over(&self, ttl: u32, now: u64) -> bool {
        now.saturating_sub(self.arrived) >= u64::from(self.offer.ttl_ms.min(ttl))
    }
    /// The bytes which the source has signed.
    pub fn wire(&self) -> Vec<u8> {
        self.wire.to_vec()
    }
    /// One frame cannot carry it.
    fn is_in_pieces(&self) -> bool {
        self.offer.is_in_pieces()
    }
    fn is_long(&self) -> bool {
        self.wire.len() > LONG_BYTES
    }
}
/// The latest offer of the peer.
struct Offered {
    offer: Offer,
    /// When it came first.
    since: u64,
    /// The peer was told that the text is not needed.
    declined: bool,
    /// When the text was asked for, while it has not come.
    asked: Option<u64>,
    asks: u8,
    taken: u8,
    /// The peer has said that it will send no more of it. It offers it again if that changes.
    gone: bool,
}
/// What the peer was told about the event in the slot of this device.
struct Told {
    hash: [u8; 32],
    /// When it was offered last, if it was.
    offered: Option<u64>,
    /// It has the text or has asked for it.
    answered: bool,
    wanted: bool,
    /// How often it was sent, or asked for in pieces.
    sends: u8,
    /// How many bytes were sent in pieces.
    sent: usize,
}
/// What to do on a link about the event in the slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Next {
    Nothing,
    Offer,
    Send,
    /// The next piece of it.
    Piece,
}
/// Of one connection. All of it ends with that.
#[derive(Default)]
pub(super) struct Exchange {
    offered: Option<Offered>,
    told: Option<Told>,
    /// The peer was asked for a text and did not send it in time, or has offered another one instead.
    /// It is not waited for any more until it sends one.
    unreliable: bool,
    /// When it was given up last.
    failed: u64,
    /// No clock reply has left since the last long event.
    long: bool,
    /// The source whose receipts were sent last there, for others.
    pub receipts_of: Option<DeviceId>,
    /// The peer has said that it understands texts in pieces. Until then it is one which does not.
    in_pieces: bool,
    /// The number of the latest request to the peer for such a text.
    requests: u32,
    /// How much of a text in pieces the connection holds, as far as it is known.
    pub flow: Flow,
    /// The latest request of the peer for a text in pieces, until it was looked at.
    request: Option<Fetch>,
    supply: Option<Supply>,
    /// The peer has to be told that no more will come for this request.
    ended: Option<u32>,
}
impl Exchange {
    pub fn offered(&mut self, offer: Offer, now: u64) {
        match &mut self.offered {
            // It has not got the answer, or lost the text and has it again.
            Some(known) if known.offer == offer => (known.declined, known.gone) = (false, false),
            known => {
                // Else it could be the one who is asked for as long as it changes its offer. For a text
                // in pieces members take turns instead.
                let left = |o: &Offered| o.asked.is_some() && !o.offer.is_in_pieces();
                self.unreliable |= known.as_ref().is_some_and(left);
                *known = Some(Offered {
                    offer,
                    since: now,
                    declined: false,
                    asked: None,
                    asks: 0,
                    taken: 0,
                    gone: false,
                })
            }
        }
    }
    pub fn offer(&self) -> Option<Offer> {
        self.offered.as_ref().map(|offered| offered.offer)
    }
    /// Everything in the two has to agree. An offer which says something else about the same event is
    /// false, and may not stand in the way of a true one.
    pub fn offers(&self, offer: &Offer) -> bool {
        self.offered.as_ref().is_some_and(|o| o.offer == *offer)
    }
    /// Whether the peer still has to be told that its offer is not needed. If it was offered the
    /// same event, it knows.
    pub fn declines(&self) -> bool {
        let known = |hash| self.told_about(hash).is_some_and(|t| t.offered.is_some());
        (self.offered.as_ref()).is_some_and(|o| !o.declined && !known(&o.offer.hash))
    }
    pub fn declined(&mut self) {
        if let Some(offered) = &mut self.offered {
            offered.declined = true;
        }
    }
    /// The peer has had its time to send what it was asked for. For a text in pieces, that is since the
    /// last one of them.
    pub fn is_late(&self, now: u64) -> bool {
        let asked = self.offered.as_ref().and_then(|offered| offered.asked);
        asked.is_some_and(|asked| now.saturating_sub(asked) >= SUPPLY_TIMEOUT_MS)
    }
    /// Whoever sends a text in pieces is left only for somebody else: see
    /// [`fetching`](super::engine).
    pub fn check_supply(&mut self, now: u64) {
        if self.is_late(now) && self.offer().is_some_and(|offer| !offer.is_in_pieces()) {
            self.gave_up(now);
        }
    }
    /// It was asked for this text and has some time left to send it.
    pub fn supplies(&self, offer: &Offer) -> bool {
        let asked = |offered: &Offered| offered.asked.is_some();
        !self.unreliable && self.offers(offer) && self.offered.as_ref().is_some_and(asked)
    }
    /// Who is asked earlier than others. Those who have let this device down are asked last, and of two
    /// of them the one which did so longer ago. They are asked at once if nobody else could be: who only
    /// offers an event does not keep others from being asked.
    pub fn turn(&self) -> (bool, u64) {
        (self.unreliable, self.failed)
    }
    /// Whether the peer may be asked for what it offers. `source_linked` says that the source is
    /// somebody else, who can send the event itself.
    pub fn may_be_asked(&self, source_linked: bool, now: u64) -> bool {
        self.offered.as_ref().is_some_and(|offered| {
            offered.asked.is_none()
                && !offered.gone
                // For a text in pieces that is counted with what has come of it.
                && (offered.asks < MAX_SENDS || offered.offer.is_in_pieces())
                && !(source_linked && now.saturating_sub(offered.since) < SOURCE_FIRST_MS)
        })
    }
    pub fn asked(&mut self, now: u64) {
        if let Some(offered) = &mut self.offered {
            offered.asked = Some(now);
            offered.asks = offered.asks.saturating_add(1);
            offered.declined = false;
        }
    }
    pub fn takes_pieces(&self) -> bool {
        self.in_pieces
    }
    /// The peer was asked for its offer in pieces, and whether or not it has sent some of them, it is
    /// expected to go on.
    pub fn is_asked_for(&self, offer: &Offer) -> bool {
        let offered = self.offered.as_ref();
        offered.is_some_and(|offered| offered.offer == *offer && offered.asked.is_some())
    }
    pub fn next_request(&self) -> u32 {
        self.requests + 1
    }
    pub fn fetched(&mut self, now: u64) {
        self.requests += 1;
        self.asked(now);
    }
    /// Whether there was a request with this number, whatever became of it.
    pub fn has_requested(&self, number: u32) -> bool {
        number <= self.requests
    }
    /// The peer has sent a part of the text, or can do so only now.
    pub fn progress(&mut self, now: u64) {
        if let Some(asked) = self.offered.as_mut().and_then(|o| o.asked.as_mut()) {
            *asked = now;
        }
    }
    /// The text is not wanted from the peer any more, which is not its fault.
    pub fn stopped(&mut self) {
        if let Some(offered) = &mut self.offered {
            offered.asked = None;
        }
    }
    /// It is, since it does not send it in time.
    fn gave_up(&mut self, now: u64) {
        self.stopped();
        (self.unreliable, self.failed) = (true, now);
    }
    /// The peer sends no more of this text. It may have offered another one since.
    pub fn withdrawn(&mut self, offer: &Offer) {
        if let Some(offered) = self.offered.as_mut().filter(|o| o.offer == *offer) {
            (offered.asked, offered.gone) = (None, true);
        }
    }
    /// The peer has sent this event. Returns its offer if it was asked for that, also if the time for
    /// it has passed. What nobody has asked for is not looked at any further, or the peer could use
    /// up what is left of the limits of the source.
    pub fn take(&mut self, hash: &[u8; 32]) -> Option<Offer> {
        let offered = self.offered.as_mut()?;
        if offered.offer.hash != *hash || offered.taken >= offered.asks {
            return None;
        }
        offered.taken += 1;
        offered.asked = None;
        // It knows that the text is here now.
        offered.declined = true;
        self.unreliable = false;
        Some(offered.offer)
    }
    fn told_about(&self, hash: &[u8; 32]) -> Option<&Told> {
        self.told.as_ref().filter(|told| told.hash == *hash)
    }
    fn told_about_mut(&mut self, hash: &[u8; 32]) -> &mut Told {
        let known = self.told.take_if(|told| told.hash == *hash);
        self.told.insert(known.unwrap_or(Told {
            hash: *hash,
            offered: None,
            answered: false,
            wanted: false,
            sends: 0,
            sent: 0,
        }))
    }
    /// The peer has this event: it has sent or offered it.
    pub fn has(&mut self, hash: &[u8; 32]) {
        self.told_about_mut(hash).answered = true;
    }
    /// The answer to an offer of this device. One to an earlier offer does not matter any more.
    pub fn answered(&mut self, hash: &[u8; 32], wanted: bool) {
        if let Some(told) = self.told.as_mut().filter(|told| told.hash == *hash) {
            (told.answered, told.wanted) = (true, wanted);
        }
        // What is on its way in pieces is not needed any more.
        self.supply
            .take_if(|supply| supply.hash == *hash && !wanted);
    }
    /// The peer has said what it understands.
    pub fn is_able(&mut self, abilities: u32) {
        self.in_pieces = abilities & chunks::CHUNKS != 0;
    }
    pub fn requested(&mut self, fetch: Fetch) {
        self.request = Some(fetch);
    }
    pub fn has_room(&mut self, room: Room) {
        if let Some(supply) = &mut self.supply {
            supply.give(room);
        }
    }
    /// What the peer has asked for in pieces is sent as long as it is in the slot. `slot` is None if this
    /// device may not send that to the peer now.
    pub fn serve(&mut self, slot: Option<&Slot>) {
        let slot = slot.filter(|slot| slot.is_in_pieces());
        if let Some(fetch) = self.request.take() {
            // The peer waits for nothing else any more.
            (self.supply, self.ended) = (None, Some(fetch.number));
            if let Some(slot) = slot.filter(|slot| slot.offer.hash == fetch.hash) {
                let told = self.told_about_mut(&fetch.hash);
                told.answered = true;
                // The hash of all of it may have to be computed for each request, and it is sent as often
                // in pieces as in one.
                let left = (usize::from(MAX_SENDS) * slot.wire.len()).saturating_sub(told.sent);
                if told.sends < MAX_REQUESTS && left > 0 {
                    told.sends += 1;
                    self.ended = None;
                    self.supply = Some(Supply::start(&fetch, &slot.wire, left));
                }
            }
        }
        if let Some(supply) = self.supply.take_if(|supply| supply.is_used_up()) {
            self.ended = Some(supply.number);
        }
        let gone = |supply: &mut Supply| slot.is_none_or(|slot| slot.offer.hash != supply.hash);
        if let Some(supply) = self.supply.take_if(gone) {
            self.ended = Some(supply.number);
            // It is offered again if that changes.
            self.told = None;
        }
    }
    /// The request for which the peer still has to be told that no more will come. That goes before a
    /// new offer, or the peer would take this device for one which does not send what it has offered.
    pub fn ended(&self) -> Option<u32> {
        self.ended
    }
    pub fn told_end(&mut self) {
        self.ended = None;
    }
    /// The next piece of the event in the slot and where it ends.
    pub fn piece(&self, slot: &Slot) -> Option<(Vec<u8>, usize)> {
        self.supply.as_ref().map(|supply| supply.piece(&slot.wire))
    }
    /// True for the last one.
    pub fn sent_piece(&mut self, slot: &Slot, end: usize) -> bool {
        let Some(supply) = &mut self.supply else {
            return false;
        };
        let more = end - supply.next();
        supply.sent(end);
        self.told_about_mut(&slot.offer.hash).sent += more;
        self.supply.take_if(|_| end == slot.wire.len()).is_some()
    }
    /// Whether a text in pieces could be sent in this moment.
    pub fn is_sending(&self) -> bool {
        self.supply.as_ref().is_some_and(Supply::has_room)
    }
    /// `quiet` says that no text in pieces may be sent now.
    pub fn next(&mut self, slot: &Slot, quiet: bool, now: u64) -> Next {
        if slot.is_in_pieces() && (!self.in_pieces || self.supply.is_some()) {
            return match self.is_sending() && !quiet {
                true => Next::Piece,
                false => Next::Nothing,
            };
        }
        let hash = &slot.offer.hash;
        if self.offers(&slot.offer) {
            // Remembered, since its next offer takes the place of this one.
            self.has(hash);
        }
        let told = self.told_about(hash);
        if let Some(told) = told.filter(|told| told.wanted && !slot.is_in_pieces()) {
            return match told.sends < MAX_SENDS && !(slot.is_long() && self.long) {
                true => Next::Send,
                false => Next::Nothing,
            };
        }
        let lately = |told: &Told| {
            let offered = told.offered;
            told.answered || offered.is_some_and(|at| now.saturating_sub(at) < OFFER_AGAIN_MS)
        };
        if told.is_some_and(lately) {
            return Next::Nothing;
        }
        Next::Offer
    }
    pub fn did(&mut self, what: Next, slot: &Slot, now: u64) {
        let told = self.told_about_mut(&slot.offer.hash);
        match what {
            Next::Nothing | Next::Piece => {}
            Next::Offer => told.offered = Some(now),
            Next::Send => {
                told.wanted = false;
                told.sends += 1;
                self.long |= slot.is_long();
            }
        }
    }
    /// A clock reply is on its way to the peer, behind everything which was sent before.
    pub fn clock_reply_sent(&mut self) {
        self.long = false;
    }
}
