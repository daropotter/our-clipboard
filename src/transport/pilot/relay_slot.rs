//! What this device may pass on for another member, and what passes about that on each link.
//!
//! There is no routing. Each member keeps the one event which wins there, as its source has signed it,
//! and offers it to every linked member which may lack it. Only who asks for it is sent the text. So an
//! event goes over any chain of members, and ends where everybody has it: a device admits each event
//! once, and offers only what it has admitted.
//!
//! Only members with the second version of the protocol take part, as source, in between and at the end.
use super::*;
use crate::{events::SignedTextEvent, identity::DeviceId, transport::offer::Offer};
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

/// The one event of another member which this device may pass on: it was admitted here, still wins, and
/// is still valid by the clock of its source. Whoever uses it checks that again. As soon as that ends,
/// this copy of the text is overwritten in memory. One which was handed to a connection before is
/// overwritten when it was sent, or when that connection ends.
pub(super) struct Slot {
    pub offer: Offer,
    wire: Zeroizing<Vec<u8>>,
}
impl Slot {
    /// None for an event which one frame cannot carry. Longer ones are not passed on yet: a frame
    /// of several megabytes would hold up everything else on the connection.
    pub fn of(event: &SignedTextEvent) -> Option<Self> {
        let offer = Offer::of(event);
        (offer.size as usize <= wire::MAX_FORWARD_BYTES).then(|| Self {
            offer,
            wire: Zeroizing::new(event.to_wire()),
        })
    }
    /// The bytes which the source has signed.
    pub fn wire(&self) -> Vec<u8> {
        self.wire.to_vec()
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
}
/// What the peer was told about the event in the slot of this device.
struct Told {
    hash: [u8; 32],
    /// When it was offered last, if it was.
    offered: Option<u64>,
    /// It has the text or has asked for it.
    answered: bool,
    wanted: bool,
    sends: u8,
}
/// What to do on a link about the event in the slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Next {
    Nothing,
    Offer,
    Send,
}
/// Of one connection. All of it ends with that.
#[derive(Default)]
pub(super) struct Exchange {
    offered: Option<Offered>,
    told: Option<Told>,
    /// The peer was asked for a text and did not send it in time, or has offered another one instead.
    /// It is not waited for any more until it sends one.
    unreliable: bool,
    /// No clock reply has left since the last long event.
    long: bool,
    /// The source whose receipts were sent last there, for others.
    pub receipts_of: Option<DeviceId>,
}
impl Exchange {
    pub fn offered(&mut self, offer: Offer, now: u64) {
        match &mut self.offered {
            // It has not got the answer, or lost the text and has it again.
            Some(known) if known.offer == offer => known.declined = false,
            known => {
                // Else it could be the one who is asked for as long as it changes its offer.
                self.unreliable |= known.as_ref().is_some_and(|o| o.asked.is_some());
                *known = Some(Offered {
                    offer,
                    since: now,
                    declined: false,
                    asked: None,
                    asks: 0,
                    taken: 0,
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
    /// The peer has had its time to send what it was asked for.
    pub fn check_supply(&mut self, now: u64) {
        let late = |asked: &mut u64| now.saturating_sub(*asked) >= SUPPLY_TIMEOUT_MS;
        if let Some(offered) = &mut self.offered
            && offered.asked.take_if(late).is_some()
        {
            self.unreliable = true;
        }
    }
    /// It was asked for this text and has some time left to send it.
    pub fn supplies(&self, offer: &Offer) -> bool {
        let asked = |offered: &Offered| offered.asked.is_some();
        !self.unreliable && self.offers(offer) && self.offered.as_ref().is_some_and(asked)
    }
    /// Those who have let this device down are asked last. They are asked at once if nobody else could
    /// be: who only offers an event does not keep others from being asked.
    pub fn is_asked_last(&self) -> bool {
        self.unreliable
    }
    /// Whether the peer may be asked for what it offers. `source_linked` says that the source is
    /// somebody else, who can send the event itself.
    pub fn may_be_asked(&self, source_linked: bool, now: u64) -> bool {
        self.offered.as_ref().is_some_and(|offered| {
            offered.asked.is_none()
                && offered.asks < MAX_SENDS
                && !(source_linked && now.saturating_sub(offered.since) < SOURCE_FIRST_MS)
        })
    }
    pub fn asked(&mut self, now: u64) {
        if let Some(offered) = &mut self.offered {
            offered.asked = Some(now);
            offered.asks += 1;
            offered.declined = false;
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
    }
    pub fn next(&mut self, slot: &Slot, now: u64) -> Next {
        let hash = &slot.offer.hash;
        if self.offers(&slot.offer) {
            // Remembered, since its next offer takes the place of this one.
            self.has(hash);
        }
        let told = self.told_about(hash);
        if let Some(told) = told.filter(|told| told.wanted) {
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
            Next::Nothing => {}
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
