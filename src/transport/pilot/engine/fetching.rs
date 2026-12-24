//! How a session gets a long text in pieces. Which member is asked for it is decided like for every other
//! text, see [`passing`](super::passing); here is what follows from its taking so long.
//!
//! - **One transfer for each connection**, and one supplier for each text. So as long as nobody says
//!   something wrong there is one at a time. A limit of one for the whole device would let a single
//!   member keep the texts of all others out: an offer is not signed, so it can promise something newer
//!   again and again and then send it slowly or never. On its own connection it keeps out nobody else.
//! - A supplier is left if its connection has ended or if it is plainly too slow, and for somebody else
//!   who has the text as well if nothing has come for three seconds. It is also left for somebody else
//!   after half of the time which was left when it was asked, since nobody can tell before the end
//!   whether what it sends is right. That does not hold for the source itself, whose text it is.
//! - Whether the text is still needed is asked in each round. What has come of it is overwritten in
//!   memory as soon as it is not.
use super::*;
use crate::transport::{
    chunks::Chunk,
    offer::Offer,
    pilot::download::{Download, Progress},
};

impl Session<'_> {
    /// How long this text can still be applied, if that is known.
    fn left_ms(&self, offer: &Offer) -> Option<u64> {
        let from = self.peers.source(offer.source)?;
        let estimate = self.peers.channels[from].source.estimate.as_ref()?;
        self.protocol.left_ms(offer, estimate)
    }
    /// Whether there is any use in asking this peer for a long text now.
    pub(super) fn may_fetch(&self, at: usize, offer: &Offer, now: u64) -> bool {
        let channels = &self.peers.channels;
        let Some(from) = self.peers.source(offer.source) else {
            return false;
        };
        let able = |at: usize| channels[at].exchange.takes_pieces();
        // A source of an older build sends all of it in one frame, for as long as it is linked.
        if !able(at) || (channels[from].ready() && !able(from)) {
            return false;
        }
        // Its turn has not come if there are too many. It is asked for then, if it is still valid.
        if !self.is_within_limits(from, offer, now) {
            return false;
        }
        let download = self.downloads.iter().find(|d| d.offer == *offer);
        let supplier = download.and_then(|d| self.peers.link(d.supplier()?));
        // Whoever has failed before is left as soon as there is somebody else.
        let last = |at: usize| channels[at].exchange.is_asked_last();
        if supplier.is_some_and(|supplier| last(at) || !last(supplier)) {
            return false;
        }
        let here = download.map_or(0, |download| download.bytes().len());
        let left = self.left_ms(offer);
        left.is_none_or(|left| Download::can_come(offer, here, left))
    }
    fn is_within_limits(&self, from: usize, offer: &Offer, now: u64) -> bool {
        let known = self.protocol.has_seen(offer);
        let large = self.large_every_ms(from, offer.lamport, known);
        let limits = &self.peers.channels[from].source.limits;
        limits.next_for(offer.text_bytes(), self.o.ttl, large) <= now
    }
    /// Ask this peer for all of the text, or for the rest of it.
    pub(super) fn fetch(&mut self, at: usize, offer: Offer, now: u64) -> Result<()> {
        if !self.peers.channels[at].has_room() {
            return Ok(());
        }
        let known = self.downloads.iter().position(|d| d.offer == offer);
        let here = known.map_or(&[][..], |i| self.downloads[i].bytes());
        let channel = &mut self.peers.channels[at];
        let fetch = Download::request(&offer, here, channel.exchange.next_request());
        if !channel.queue(Kind::Fetch, fetch.to_wire())? {
            return Ok(());
        }
        let (link, is_source) = (channel.id, channel.device == offer.source);
        let i = known.unwrap_or_else(|| {
            // Those without a supplier are only kept in case that somebody goes on with them.
            if self.downloads.len() >= self.peers.channels.len() {
                let left = self.downloads.iter().position(|d| d.supplier().is_none());
                self.downloads.remove(left.unwrap_or(0));
            }
            self.downloads.push(Download::new(offer));
            self.downloads.len() - 1
        });
        if fetch.from > 0 {
            eprintln!(
                "[{}] Asking this member for the rest of a long text.",
                self.peers.channels[at].name
            );
        }
        let before = self.downloads[i].supplier();
        if let Some(before) = before.and_then(|link| self.peers.link(link)) {
            self.peers.channels[before].exchange.stopped();
        }
        let left = self.left_ms(&offer).filter(|_| !is_source);
        let turn_ends = left.map_or(u64::MAX, |left| now + left / 2);
        self.downloads[i].asked(link, &fetch, turn_ends, now);
        self.peers.channels[at].exchange.fetched(now);
        Ok(())
    }
    /// Give up what is not needed any more, and whoever does not send it as it should.
    pub(super) fn check_downloads(&mut self, now: u64) {
        for i in (0..self.downloads.len()).rev() {
            let offer = self.downloads[i].offer;
            let at = self.downloads[i].supplier();
            let at = at.and_then(|link| self.peers.link(link)).filter(|at| {
                let channel = &self.peers.channels[*at];
                channel.ready() && channel.exchange.is_asked_for(&offer)
            });
            if self.need(&offer) != passing::Need::Yes {
                // An offer which is not needed is answered as ever.
                if let Some(at) = at {
                    self.peers.channels[at].exchange.stopped();
                }
                self.downloads.remove(i);
                continue;
            }
            let Some(at) = at else {
                self.downloads[i].leave_supplier();
                continue;
            };
            let (download, left) = (&self.downloads[i], self.left_ms(&offer));
            let too_slow = left.is_some_and(|left| download.is_too_slow(left, now));
            let stopped = self.peers.channels[at].exchange.is_late(now);
            let over = download.turn_is_over(now);
            let leave = (stopped && self.somebody_else_has(at, &offer, true, now))
                || (over && self.somebody_else_has(at, &offer, false, now));
            if !(too_slow || leave) {
                continue;
            }
            let channel = &mut self.peers.channels[at];
            eprintln!(
                "[{}] A long text comes too slowly from this member.",
                channel.name
            );
            match too_slow {
                true => channel.exchange.is_hopeless(now),
                false => channel.exchange.gave_up(now),
            }
            self.downloads[i].leave_supplier();
        }
    }
    /// Whether another member could be asked for this now, one which has failed before only with `anybody`.
    fn somebody_else_has(&self, at: usize, offer: &Offer, anybody: bool, now: u64) -> bool {
        let mut others = self.peers.channels.iter().enumerate();
        others.any(|(i, other)| {
            i != at
                && other.ready()
                && other.exchange.takes_pieces()
                && other.exchange.offers(offer)
                && (anybody || !other.exchange.is_asked_last())
                && other.exchange.may_be_asked(false, now)
        })
    }
    /// Tell the suppliers how much more there is room for.
    pub(super) fn give_room(&mut self, now: u64) -> Result<()> {
        for i in 0..self.downloads.len() {
            let at = self.downloads[i].supplier();
            let Some(at) = at.and_then(|link| self.peers.link(link)) else {
                continue;
            };
            let result = self.give_room_for(i, at, now);
            self.contain(at, now, result)?;
        }
        Ok(())
    }
    fn give_room_for(&mut self, i: usize, at: usize, now: u64) -> Result<()> {
        let channel = &mut self.peers.channels[at];
        let download = &mut self.downloads[i];
        if channel.probes.needs_quiet() {
            return Ok(());
        }
        let Some(room) = download.more_room() else {
            return Ok(());
        };
        let waited = download.waits_for_room();
        if channel.queue(Kind::Room, room.to_wire())? {
            download.gave(room, now);
            if waited {
                // Only now it can go on.
                channel.exchange.progress(now);
            }
        }
        Ok(())
    }
    /// A piece of a text. One for a request which was given up can still be on its way.
    pub(super) fn piece(&mut self, at: usize, bytes: &[u8]) -> Result<()> {
        let piece = Chunk::from_wire(bytes)?;
        let now = wire::now()?;
        let channel = &mut self.peers.channels[at];
        if !channel.exchange.has_requested(piece.number) {
            return Err(Error::Frame);
        }
        let link = channel.id;
        let mut downloads = self.downloads.iter();
        let Some(i) = downloads.position(|d| d.comes_from(link, piece.number)) else {
            return Ok(());
        };
        let estimate = channel.source.estimate.as_ref();
        let round_trip_ms = estimate.map_or(0, ClockEstimate::round_trip_ms);
        match self.downloads[i].take(&piece, round_trip_ms, now)? {
            Progress::More => {
                channel.exchange.progress(now);
                self.give_room_for(i, at, now)
            }
            Progress::Ended => {
                channel.exchange.withdrawn();
                Ok(())
            }
            Progress::All => {
                let download = self.downloads.remove(i);
                let event = SignedTextEvent::from_wire(download.bytes());
                let offer = download.offer;
                drop(download);
                let event = event.map_err(|_| Error::Frame)?;
                channel.exchange.take(&offer.hash);
                // It has offered the event, or has compared what was here before with its own copy.
                if Offer::of(&event) != offer {
                    return Err(Error::Frame);
                }
                let arrival = Arrival::passed_on(channel, &event);
                self.event(arrival, &Arc::new(event))
            }
        }
    }
}
