//! How a session gets a long text in pieces. Which member is asked for it is decided like for every other
//! text, see [`passing`](super::passing); here is what follows from its taking so long.
//!
//! - **One transfer for each connection**, and one supplier for each text. So as long as nobody says
//!   something wrong there is one at a time. A limit of one for the whole device would let a single
//!   member keep the texts of all others out: an offer is not signed, so it can promise something newer
//!   again and again and then send it slowly or never. On its own connection it keeps out nobody else.
//! - A supplier is left as soon as its connection has ended, and for somebody else who has the text as
//!   well if nothing has come for three seconds. While there is nobody else it is waited for: most of the
//!   text can be here, and the connection may only have stopped for a moment.
//! - **Members other than the source take turns.** Nobody can tell before the end whether what one of
//!   them sends is right. So none gets much more time than another one, whoever came first or comes back
//!   on a new connection. That costs little if all of them are honest, since each goes on where the last
//!   one has stopped.
//! - The source goes on as long as something comes from it, unless it is plainly too slow. If it has
//!   stopped it is asked again after one turn of somebody else.
//! - Whether the text is still needed is asked in each round. What has come of it is overwritten in
//!   memory as soon as it is not.
use super::*;
use crate::transport::{
    chunks::Chunk,
    offer::Offer,
    pilot::download::{Download, Progress, TURN_MS},
};

impl Session<'_> {
    /// How long this text can still be applied, if that is known.
    fn left_ms(&self, offer: &Offer) -> Option<u64> {
        let from = self.peers.source(offer.source)?;
        let estimate = self.peers.channels[from].source.estimate.as_ref()?;
        self.protocol.left_ms(offer, estimate)
    }
    /// Whether this peer is the one to ask for a long text now.
    pub(super) fn fetches(&self, at: usize, offer: &Offer, now: u64) -> bool {
        let channels = &self.peers.channels;
        let Some(from) = self.peers.source(offer.source) else {
            return false;
        };
        // A source of an older build sends all of it in one frame, for as long as it is linked.
        if channels[from].ready() && !channels[from].exchange.takes_pieces() {
            return false;
        }
        // Its turn has not come if there are too many. It is asked for then, if it is still valid.
        if !self.is_within_limits(from, offer, now) {
            return false;
        }
        let new = Download::new(*offer);
        let known = self.downloads.iter().find(|d| d.offer == *offer);
        let download = known.unwrap_or(&new);
        let left = self.left_ms(offer);
        download.supplier().is_none()
            && self.next_supplier(download, None, now) == Some(at)
            && left.is_none_or(|left| download.can_come(left))
    }
    /// Who is asked for this text next, other than the peer on the link `but`: whoever has had its turn
    /// for the shortest time, and of several the source.
    fn next_supplier(&self, download: &Download, but: Option<usize>, now: u64) -> Option<usize> {
        let (offer, channels) = (&download.offer, &self.peers.channels);
        let can = |at: &usize| {
            let (channel, exchange) = (&channels[*at], &channels[*at].exchange);
            Some(*at) != but
                && channel.ready()
                && exchange.takes_pieces()
                && exchange.offers(offer)
                && exchange.may_be_asked(self.source_linked(*at, offer), now)
                && download.may_ask(channel.id)
        };
        (0..channels.len()).filter(can).min_by_key(|at| {
            let channel = &channels[*at];
            let spent = download.spent(channel.id, now);
            (spent, channel.device != offer.source, *at)
        })
    }
    fn is_within_limits(&self, from: usize, offer: &Offer, now: u64) -> bool {
        let known = self.protocol.seen_offered(offer) != ReplayDecision::New;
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
        let i = known.unwrap_or_else(|| {
            self.downloads.push(Download::new(offer));
            self.downloads.len() - 1
        });
        let channel = &mut self.peers.channels[at];
        let fetch = self.downloads[i].request(channel.id, channel.exchange.next_request());
        if !channel.queue(Kind::Fetch, fetch.to_wire())? {
            return Ok(());
        }
        channel.exchange.fetched(now);
        let download = &mut self.downloads[i];
        if !fetch.parts.is_empty() && !std::mem::replace(&mut download.said, true) {
            eprintln!(
                "[{}] Asking this member for the rest of a long text.",
                channel.name
            );
        }
        let link = channel.id;
        download.asked(link, fetch, now);
        // Each connection has one place for what has come. So nobody can fill that of another one.
        for (other, download) in self.downloads.iter_mut().enumerate() {
            if other != i {
                download.forget_part(link);
            }
        }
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
            let left = self.left_ms(&offer);
            let can_come = left.is_none_or(|left| self.downloads[i].can_come(left));
            if self.need(&offer) != passing::Need::Yes || !can_come {
                // An offer which is not needed is answered as ever.
                if let Some(at) = at {
                    self.peers.channels[at].exchange.stopped();
                }
                self.downloads.remove(i);
                continue;
            }
            let Some(at) = at else {
                self.downloads[i].leave_supplier(true, now);
                continue;
            };
            let download = &self.downloads[i];
            let Some(next) = self.next_supplier(download, Some(at), now) else {
                continue;
            };
            let channels = &self.peers.channels;
            let stopped = channels[at].exchange.is_late(now);
            let is_source = channels[at].device == offer.source;
            let too_slow = left.is_some_and(|left| download.is_too_slow(left, now));
            let spent = |at: usize| download.spent(channels[at].id, now);
            let over = spent(at) >= spent(next) + TURN_MS && (too_slow || !is_source);
            if !(stopped || over) {
                continue;
            }
            let link = channels[at].id;
            self.peers.channels[at].exchange.stopped();
            self.downloads[i].leave_supplier(!is_source || too_slow, now);
            if stopped {
                self.downloads[i].has_stopped(link);
            }
        }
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
        // A clock reply which waits for room goes first.
        if channel.probes.needs_quiet() || channel.reply.is_some() {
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
                channel.exchange.withdrawn(&self.downloads[i].offer);
                Ok(())
            }
            Progress::Lost => {
                channel.exchange.stopped();
                Ok(())
            }
            Progress::All => {
                let download = self.downloads.remove(i);
                let event = SignedTextEvent::from_wire(download.text(link));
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
