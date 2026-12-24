//! How a session passes on the winning event of another member, and gets it from one. See
//! [`relay_slot`](super::super::relay_slot) for what is remembered about it.
use super::super::relay_slot::{Next, Slot};
use super::*;
use crate::transport::offer::{Answer as OfferAnswer, Offer, Wish};

/// Until the rest is there: receipts do not come back this way yet.
const SWITCHED_ON: bool = cfg!(test);
/// Whether this device needs a text which it is offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Need {
    Yes,
    /// It has the text, or would not use it.
    No,
    /// It could not be judged now. That can change, so nothing is said.
    Unknown,
}
impl Session<'_> {
    /// Whether this device passes on what others have made. The only place which decides that: a
    /// device in Idle keeps the event, but does not pass it on yet. It is still a receiver.
    fn passes_on(&self) -> bool {
        SWITCHED_ON && self.peers.roster.is_some() && !self.idle
    }
    /// The event has just been admitted or found to be here already, and it wins. Whoever has brought it
    /// is its source or has offered it, like others which have it as well.
    pub(super) fn keep_for_others(&mut self, from: usize, event: &SignedTextEvent) {
        if self.peers.roster.is_none() || self.peers.channels[from].version != Version::Second {
            self.slot = None;
            return;
        }
        let hash = event.envelope_hash();
        if (self.slot.as_ref()).is_none_or(|slot| slot.offer.hash != hash) {
            self.slot = Slot::of(event);
        }
        for channel in &mut self.peers.channels {
            if channel.exchange.offers(&hash) {
                channel.exchange.has(&hash);
            }
        }
    }
    /// A local copy, a newer event, the end of its TTL, of its source or of the session of that, or a
    /// missing clock sample all end it.
    fn check_slot(&mut self) {
        let current = |slot: &Slot| {
            let offer = &slot.offer;
            let from = self.peers.source(offer.source)?;
            let source = &self.peers.channels[from].source;
            let (peer, _) = source.known?;
            let valid = self.protocol.freshness_of(offer, source.estimate.as_ref()?);
            let valid = matches!(valid, Ok(Freshness::Fresh | Freshness::TooYoung));
            let wins = self.protocol.winner_hash() == Some(offer.hash);
            (valid && wins && peer.session == offer.session).then_some(())
        };
        if self.slot.as_ref().and_then(current).is_none() {
            self.slot = None;
        }
    }
    /// Ask for what is needed here, and offer or send what others may need.
    pub(super) fn pass_on(&mut self, now: u64) -> Result<()> {
        self.check_slot();
        for channel in &mut self.peers.channels {
            channel.exchange.check_supply(now);
        }
        for at in 0..self.peers.channels.len() {
            let channel = &self.peers.channels[at];
            if !channel.ready() || channel.version != Version::Second {
                continue;
            }
            let result = self.answer_offer(at, now);
            let result = result.and_then(|()| self.offer_slot(at, now));
            self.contain(at, now, result)?;
        }
        Ok(())
    }
    fn offer_slot(&mut self, at: usize, now: u64) -> Result<()> {
        let Some(slot) = self.slot.as_ref().filter(|_| self.passes_on()) else {
            return Ok(());
        };
        let channel = &mut self.peers.channels[at];
        if channel.device == slot.offer.source {
            return Ok(());
        }
        let next = channel.exchange.next(slot, now);
        let queued = match next {
            Next::Nothing => return Ok(()),
            Next::Offer => channel.queue(Kind::Offer, slot.offer.to_wire())?,
            Next::Send => channel.queue(Kind::Forward, slot.wire())?,
        };
        if queued {
            channel.exchange.did(next, slot, now);
            if next == Next::Send {
                channel.tell(slot.offer.lamport);
            }
        }
        Ok(())
    }
    /// The latest offer of this peer, if it still needs an answer. That is looked at in each round: a
    /// text which was not needed can be lost here later.
    fn answer_offer(&mut self, at: usize, now: u64) -> Result<()> {
        let Some(offer) = self.peers.channels[at].exchange.offer() else {
            return Ok(());
        };
        let wish = match self.need(&offer) {
            Need::Yes if self.asks(at, &offer, now) => Wish::Want,
            Need::No if self.peers.channels[at].exchange.declines() => Wish::Have,
            _ => return Ok(()),
        };
        let channel = &mut self.peers.channels[at];
        let hash = offer.hash;
        let answer = OfferAnswer { hash, wish };
        if channel.queue(Kind::Answer, answer.to_wire())? {
            match wish {
                Wish::Have => channel.exchange.declined(),
                Wish::Want => channel.exchange.asked(now),
            }
        }
        Ok(())
    }
    /// One supplier at a time for each event. The others which offer it are asked if that one does not
    /// send it.
    fn asks(&self, at: usize, offer: &Offer, now: u64) -> bool {
        let channels = &self.peers.channels;
        let source = channels.iter().position(|c| c.device == offer.source);
        let source_linked = source.is_some_and(|from| from != at && channels[from].ready());
        let mut others = channels.iter().enumerate();
        let another = others.any(|(i, other)| {
            let better = other
                .exchange
                .is_better(&channels[at].exchange, &offer.hash);
            i != at && other.ready() && (better || other.exchange.supplies(&offer.hash))
        });
        !another && channels[at].exchange.may_be_asked(source_linked, now)
    }
    fn need(&self, offer: &Offer) -> Need {
        if self.protocol.is_own(offer.source) {
            return Need::No;
        }
        let Some(from) = self.peers.source(offer.source) else {
            return Need::Unknown;
        };
        let channel = &self.peers.channels[from];
        let source = &channel.source;
        // Also if it is of another session of its source, since a sample is bound to one.
        let Some(estimate) = &source.estimate else {
            return Need::Unknown;
        };
        if channel.version != Version::Second
            || offer.size as usize > wire::MAX_FORWARD_BYTES
            || self.own.wall.reach(offer.lamport) != Reach::Allowed
            || !(self.idle || self.clipboard.is_some())
        {
            return Need::Unknown;
        }
        let newer = |held: &Held| held.event.context().lamport >= offer.lamport;
        if source.held.as_ref().is_some_and(newer) || !self.protocol.needs(offer) {
            return Need::No;
        }
        match self.protocol.freshness_of(offer, estimate) {
            Ok(Freshness::Fresh | Freshness::TooYoung) => Need::Yes,
            Ok(Freshness::Muted) | Err(_) => Need::Unknown,
            Ok(_) => Need::No,
        }
    }
    pub(super) fn offered(&mut self, at: usize, bytes: &[u8]) -> Result<()> {
        let offer = Offer::from_wire(bytes)?;
        let now = wire::now()?;
        self.peers.channels[at].exchange.offered(offer, now);
        Ok(())
    }
    pub(super) fn offer_answered(&mut self, at: usize, bytes: &[u8]) -> Result<()> {
        let OfferAnswer { hash, wish } = OfferAnswer::from_wire(bytes)?;
        let exchange = &mut self.peers.channels[at].exchange;
        exchange.answered(&hash, wish == Wish::Want);
        Ok(())
    }
    /// An event which the peer passes on. It is judged by its source like every other one.
    pub(super) fn passed_on(&mut self, at: usize, bytes: &[u8]) -> Result<()> {
        let event = SignedTextEvent::from_wire(bytes).map_err(|_| Error::Frame)?;
        let channel = &mut self.peers.channels[at];
        let arrival = Arrival::passed_on(channel, &event);
        match channel.exchange.take(&event.envelope_hash()) {
            // The hash is right, so whoever has made the offer had the event and lied about it.
            Some(offer) if offer != Offer::of(&event) => Err(Error::Frame),
            Some(_) => self.event(arrival, &Arc::new(event)),
            None => {
                let from = self.peers.source(arrival.source);
                let key = from.map(|from| self.peers.channels[from].key);
                let flaw = key.and_then(|key| self.protocol.flaw(&event, &key, None));
                match flaw {
                    Some(Flaw::Forged) => Err(Error::Frame),
                    _ => Ok(()),
                }
            }
        }
    }
}
