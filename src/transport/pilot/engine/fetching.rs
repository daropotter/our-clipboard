//! How a session gets a long text in pieces. Whether it is needed is decided like for every other text,
//! see [`passing`](super::passing); here is what follows from its taking so long.
//!
//! - **One transfer for each connection**, and one supplier for each text. So as long as nobody says
//!   something wrong there is one at a time. A limit of one for the whole device would let a single
//!   member keep the texts of all others out: an offer is not signed, so it can promise something newer
//!   again and again and then send it slowly or never. On its own connection it keeps out nobody else.
//! - Members take turns by the rule in [`turns`](super::super::turns).
//! - What was completed and is wrong costs its member the link and its own part, and nobody else anything.
//! - Whether the text is still needed is asked in each round. What has come of it is overwritten in
//!   memory as soon as it is not.
use super::*;
use crate::transport::{
    chunks::Chunk,
    offer::Offer,
    pilot::{
        download::{Download, Progress},
        turns::TURN_MS,
    },
};

/// Parts which only wait for the answer of somebody who was told of them. One malicious member alone can
/// not reach that in a group of five.
const MAX_LEFT_PARTS: usize = 4;

impl Session<'_> {
    /// How long this text can still be applied, if that is known.
    fn left_ms(&self, offer: &Offer) -> Option<u64> {
        let from = self.peers.source(offer.source)?;
        let estimate = self.peers.channels[from].source.estimate.as_ref()?;
        self.protocol.left_ms(offer, estimate)
    }
    /// Whether anybody is asked for this text now, whoever has it.
    fn is_fetched(&self, offer: &Offer, now: u64) -> bool {
        let channels = &self.peers.channels;
        let Some(from) = self.peers.source(offer.source) else {
            return false;
        };
        // A source of an older build sends all of it in one frame, for as long as it is linked.
        if channels[from].ready() && !channels[from].exchange.takes_pieces() {
            return false;
        }
        // Its turn has not come if there are too many. It is asked for then, if it is still valid.
        self.is_within_limits(from, offer, now)
    }
    /// Who is asked for this text next, other than the peer on the link `but`: see
    /// [`turns`](super::super::turns).
    fn next_in_line(&self, offer: &Offer, but: Option<usize>, now: u64) -> Option<usize> {
        let channels = &self.peers.channels;
        let can = |at: &usize| {
            let (channel, exchange) = (&channels[*at], &channels[*at].exchange);
            Some(*at) != but
                && channel.ready()
                && channel.has_room()
                && exchange.takes_pieces()
                && exchange.offers(offer)
                && exchange.may_be_asked(self.source_linked(*at, offer), now)
                && self.turns.may_ask(channel.id, offer)
        };
        (0..channels.len()).filter(can).min_by_key(|at| {
            let channel = &channels[*at];
            let last = self.turns.last(channel.id, offer);
            (last, channel.device != offer.source, *at)
        })
    }
    /// Whether the peer at `at`, which was asked for this text, may be left for somebody else.
    fn turn_is_over(&self, download: &Download, at: usize, now: u64) -> bool {
        let (offer, channel) = (&download.offer, &self.peers.channels[at]);
        let left = self.left_ms(offer);
        let too_slow = |left| download.is_too_slow(left, &channel.exchange.flow, now);
        if channel.device == offer.source && !left.is_some_and(too_slow) {
            return channel.exchange.is_late(now);
        }
        download.asked_for_ms(now) >= TURN_MS
    }
    /// Ask for each long text which is needed, and let the next one have its turn.
    pub(super) fn fetch_texts(&mut self, now: u64) -> Result<()> {
        let mut looked_at = Vec::new();
        for at in 0..self.peers.channels.len() {
            let offer = self.peers.channels[at].exchange.offer();
            let offer = offer.filter(|o| o.is_in_pieces() && !looked_at.contains(o));
            let Some(offer) = offer else { continue };
            looked_at.push(offer);
            if self.need(&offer) != passing::Need::Yes || !self.is_fetched(&offer, now) {
                continue;
            }
            let new = Download::new(offer);
            let known = self.downloads.iter().position(|d| d.offer == offer);
            let download = known.map_or(&new, |i| &self.downloads[i]);
            let left = self.left_ms(&offer);
            if left.is_some_and(|left| !download.can_come(left)) {
                continue;
            }
            let supplier = download.supplier().and_then(|link| self.peers.link(link));
            if supplier.is_some_and(|at| !self.turn_is_over(download, at, now)) {
                continue;
            }
            let Some(next) = self.next_in_line(&offer, supplier, now) else {
                continue;
            };
            if let (Some(i), Some(at)) = (known, supplier) {
                let channel = &mut self.peers.channels[at];
                let round_trip_ms = channel.round_trip_ms();
                self.downloads[i].cut_off(round_trip_ms, &mut channel.exchange.flow, now);
                channel.exchange.stopped();
                self.end_turn(i, now);
            }
            let result = self.fetch(next, offer, now);
            self.contain(next, now, result)?;
        }
        Ok(())
    }
    /// Nobody sends this text any more for now.
    fn end_turn(&mut self, i: usize, now: u64) {
        let download = &mut self.downloads[i];
        if let Some(link) = download.supplier() {
            self.turns.ended(link, &download.offer, now);
            download.leave_supplier();
        }
    }
    fn is_within_limits(&self, from: usize, offer: &Offer, now: u64) -> bool {
        let known = self.protocol.seen_offered(offer) != ReplayDecision::New;
        let large = self.large_every_ms(from, offer.lamport, known);
        let limits = &self.peers.channels[from].source.limits;
        limits.next_for(offer.text_bytes(), self.o.ttl, large) <= now
    }
    /// Ask this peer for all of the text, or for the rest of it.
    fn fetch(&mut self, at: usize, offer: Offer, now: u64) -> Result<()> {
        let known = self.downloads.iter().position(|d| d.offer == offer);
        let i = known.unwrap_or_else(|| {
            self.downloads.push(Download::new(offer));
            self.downloads.len() - 1
        });
        let channel = &mut self.peers.channels[at];
        let exchange = &mut channel.exchange;
        if channel.device != offer.source {
            exchange.flow.begins_a_turn();
        }
        let number = exchange.next_request();
        let fetch = self.downloads[i].request(channel.id, number, &exchange.flow);
        if !channel.queue(Kind::Fetch, fetch.to_wire())? {
            return Ok(());
        }
        channel.exchange.fetched(now);
        self.turns.asked(channel.id, &offer, now, self.o.ttl);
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
        let left: usize = self.downloads.iter().map(Download::left_parts).sum();
        for (other, download) in self.downloads.iter_mut().enumerate() {
            if other != i {
                download.forget_part(link, left < MAX_LEFT_PARTS);
            }
        }
        Ok(())
    }
    /// Give up what is not needed any more, and whoever cannot send it any more.
    pub(super) fn check_downloads(&mut self, now: u64) {
        self.turns.prune(now);
        for i in (0..self.downloads.len()).rev() {
            let offer = self.downloads[i].offer;
            let at = self.downloads[i].supplier();
            let at = at.and_then(|link| self.peers.link(link)).filter(|at| {
                let channel = &self.peers.channels[*at];
                channel.ready() && channel.exchange.is_asked_for(&offer)
            });
            let left = self.left_ms(&offer);
            let can_come = left.is_none_or(|left| self.downloads[i].can_come(left));
            let needed = self.need(&offer) == passing::Need::Yes && can_come;
            match at {
                Some(_) if needed => {}
                // An offer which is not needed is answered as ever.
                Some(at) => self.peers.channels[at].exchange.stopped(),
                None => self.end_turn(i, now),
            }
            if !needed || self.downloads[i].is_empty() {
                self.downloads.remove(i);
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
        let Some(room) = download.more_room(&channel.exchange.flow) else {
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
        let round_trip_ms = channel.round_trip_ms();
        let flow = &mut channel.exchange.flow;
        match self.downloads[i].take(&piece, round_trip_ms, flow, now)? {
            Progress::More => {
                channel.exchange.progress(now);
                self.give_room_for(i, at, now)
            }
            Progress::Ended => {
                let offer = &self.downloads[i].offer;
                channel.exchange.withdrawn(offer);
                self.turns.ended(link, offer, now);
                Ok(())
            }
            // Only if too many parts were left. That was no turn, and it is asked again at once.
            Progress::Lost => {
                channel.exchange.stopped();
                Ok(())
            }
            Progress::All => {
                let offer = self.downloads[i].offer;
                let event = SignedTextEvent::from_wire(self.downloads[i].text(link));
                // It has offered the event, or has compared what was here before with its own copy.
                let event = event.ok().filter(|event| Offer::of(event) == offer);
                let Some(event) = event else {
                    self.end_turn(i, now);
                    self.turns.never_again(link, &offer);
                    self.downloads[i].forget_part(link, false);
                    return Err(Error::Frame);
                };
                self.downloads.remove(i);
                channel.exchange.take(&offer.hash);
                let arrival = Arrival::passed_on(channel, &event);
                self.event(arrival, &Arc::new(event))
            }
        }
    }
}
