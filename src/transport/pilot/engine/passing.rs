//! How a session passes on the winning event of another member, and gets it from one. See
//! [`relay_slot`](super::super::relay_slot) for what is remembered about it.
use super::super::relay_slot::{Next, Slot};
use super::super::transfer;
use super::*;
use crate::transport::offer::{Answer as OfferAnswer, Offer, Wish};

/// Whether this device needs a text which it is offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Need {
    Yes,
    /// It has the text, or would not use it.
    No,
    /// It could not be judged now. That can change, so nothing is said.
    Unknown,
}
impl Session<'_> {
    /// The event has just been admitted or found to be here already, and it wins. Whoever has brought it
    /// is its source or has offered it, like others which have it as well.
    ///
    /// A device in Idle does all of this too. Idle is about the native clipboard, which nothing here
    /// touches, and about new copies of this device.
    pub(super) fn keep_for_others(&mut self, from: usize, event: &SignedTextEvent) {
        if self.peers.roster.is_none() || self.peers.channels[from].version != Version::Second {
            self.slot = None;
            return;
        }
        let offer = Offer::of(event);
        if (self.slot.as_ref()).is_none_or(|slot| slot.offer != offer) {
            let mut slot = Slot::of(event);
            slot.uncounted = self.idle;
            self.slot = Some(slot);
        }
        for channel in &mut self.peers.channels {
            if channel.exchange.offers(&offer) {
                channel.exchange.has(&offer.hash);
            }
        }
    }
    /// A local copy, a newer event, the end of its TTL, of its source or of the session of that, or a
    /// missing clock sample all end it. Also if its TTL could be over. That it could be from before this
    /// session only holds it back.
    pub(super) fn check_slot(&mut self) {
        // Whether its age is uncertain, if it stays.
        let current = |slot: &Slot| {
            let offer = &slot.offer;
            let wins = self.protocol.winner_hash() == Some(offer.hash);
            if self.protocol.is_own(offer.source) {
                // It is not sent any more after its TTL, see [`Self::publish`].
                let out = self.outgoing.as_ref()?;
                return (wins && out.event.context().sequence == offer.sequence).then_some(false);
            }
            let from = self.peers.source(offer.source)?;
            let source = &self.peers.channels[from].source;
            let (peer, _) = source.known?;
            let estimate = source.estimate.as_ref()?;
            let uncertain = match self.protocol.freshness_of(offer, estimate) {
                Ok(Freshness::Fresh | Freshness::TooYoung) => false,
                Ok(Freshness::Uncertain) if self.protocol.left_ms(offer, estimate)? > 0 => true,
                _ => return None,
            };
            (wins && peer.session == offer.session).then_some(uncertain)
        };
        let uncertain = self.slot.as_ref().and_then(current);
        match (&mut self.slot, uncertain) {
            (Some(slot), Some(uncertain)) => slot.uncertain = uncertain,
            _ => self.slot = None,
        }
    }
    /// Whether the source is over the limit for large texts, for one which was judged while Idle. Every other
    /// text passes at once.
    fn is_held_up(&self, slot: &Slot, now: u64) -> bool {
        let from = self
            .peers
            .source(slot.offer.source)
            .filter(|_| slot.uncounted);
        from.is_some_and(|from| {
            let limits = &self.peers.channels[from].source.limits;
            !limits.may_pass_on(slot.offer.text_bytes(), self.o.ttl, now)
        })
    }
    /// Somebody was offered what is in the slot, or sent a part of it. Before that it does not count: maybe
    /// nobody is there who needs it.
    fn count_passed(&mut self, now: u64) {
        let Some(slot) = self.slot.as_mut().filter(|slot| slot.uncounted) else {
            return;
        };
        slot.uncounted = false;
        if let Some(from) = self.peers.source(slot.offer.source) {
            let limits = &mut self.peers.channels[from].source.limits;
            limits.passed_on(slot.offer.text_bytes(), self.o.ttl, now);
        }
    }
    /// Ask for what is needed here, and offer or send what others may need.
    pub(super) fn pass_on(&mut self, now: u64) -> Result<()> {
        self.check_slot();
        for channel in &mut self.peers.channels {
            channel.exchange.check_supply(now);
        }
        self.check_downloads(now);
        self.settle_announced(now)?;
        let mut order: Vec<_> = (0..self.peers.channels.len()).collect();
        order.sort_by_key(|at| self.peers.channels[*at].exchange.turn());
        for at in order {
            let channel = &self.peers.channels[at];
            if !channel.ready() || channel.version != Version::Second {
                continue;
            }
            let result = self.answer_offer(at, now);
            let result = result.and_then(|()| self.offer_slot(at, false, now));
            self.contain(at, now, result)?;
        }
        self.fetch_texts(now)?;
        self.give_room(now)
    }
    /// Whether a text is on its way in pieces.
    pub(super) fn is_busy(&self) -> bool {
        let mut channels = self.peers.channels.iter();
        channels.any(|channel| channel.exchange.is_sending())
            || self.downloads.iter().any(|d| d.supplier().is_some())
    }
    /// Whether what is in the slot may go to this peer now. Asked again before each piece. `early` is for
    /// an own copy whose regular time has not come.
    fn may_have_slot(&self, at: usize, early: bool, now: u64) -> bool {
        let channel = &self.peers.channels[at];
        let Some(slot) = &self.slot else {
            return false;
        };
        if !self.protocol.is_own(slot.offer.source) {
            let others = slot.offer.source != channel.device;
            return others && !slot.uncertain && !self.is_held_up(slot, now);
        }
        self.outgoing.as_ref().is_some_and(|out| {
            let outcome = out.tracker.outcome(channel.device);
            (early || out.published || now >= out.send_after)
                && slot.offer.created_boot_ms >= channel.since
                && !outcome.is_some_and(DeliveryOutcome::settled)
        })
    }
    /// Offer to this peer what is in the slot, or send what it has asked for of it.
    pub(super) fn offer_slot(&mut self, at: usize, early: bool, now: u64) -> Result<()> {
        let may = self.may_have_slot(at, early, now);
        let slot = self.slot.as_ref().filter(|_| may);
        let channel = &mut self.peers.channels[at];
        channel.exchange.serve(slot);
        if let Some(number) = channel.exchange.ended() {
            if !channel.queue(Kind::Chunk, transfer::end_of(number))? {
                return Ok(());
            }
            channel.exchange.told_end();
        }
        let Some(slot) = slot else {
            return Ok(());
        };
        let next = channel
            .exchange
            .next(slot, channel.probes.needs_quiet(), now);
        let queued = match next {
            Next::Nothing => return Ok(()),
            // The last piece of a text can still wait, which would come after the offer.
            Next::Offer if channel.link.as_ref().is_some_and(Link::piece_waits) => return Ok(()),
            Next::Offer => channel.queue(Kind::Offer, slot.offer.to_wire())?,
            Next::Send => channel.queue(Kind::Forward, slot.wire())?,
            Next::Piece => {
                let Some((piece, end)) = channel.exchange.piece(slot) else {
                    return Ok(());
                };
                if channel.queue(Kind::Chunk, piece)? {
                    if channel.exchange.sent_piece(slot, end) {
                        channel.tell(slot.offer.lamport);
                    }
                    self.count_passed(now);
                }
                return Ok(());
            }
        };
        if queued {
            channel.exchange.did(next, slot, now);
            let own = self.protocol.is_own(slot.offer.source);
            if next == Next::Send || own {
                channel.tell(slot.offer.lamport);
            }
            if let Some(out) = self.outgoing.as_mut().filter(|_| own) {
                // The peer knows its place in the order now, and says what becomes of it.
                out.published = true;
                expect(&mut out.tracker, channel)?;
            }
            self.count_passed(now);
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
            // Who is asked for a text in pieces is decided for all links at once.
            Need::Yes if !offer.is_in_pieces() && self.asks(at, &offer, now) => Wish::Want,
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
        let mut others = channels.iter().enumerate();
        let another =
            others.any(|(i, other)| i != at && other.ready() && other.exchange.supplies(offer));
        let source_linked = self.source_linked(at, offer);
        !another && channels[at].exchange.may_be_asked(source_linked, now)
    }
    /// Whether the source of the event is connected, and is somebody else than this peer.
    pub(super) fn source_linked(&self, at: usize, offer: &Offer) -> bool {
        let channels = &self.peers.channels;
        let source = channels.iter().position(|c| c.device == offer.source);
        source.is_some_and(|from| from != at && channels[from].ready())
    }
    /// Whether this device has no clipboard, and has this text to pass it on. It needs it for nothing else.
    pub(super) fn passes_on_only(&self, hash: &[u8; 32]) -> bool {
        let slot = self.slot.as_ref();
        self.o.no_clipboard && slot.is_some_and(|slot| slot.offer.hash == *hash)
    }
    pub(super) fn need(&self, offer: &Offer) -> Need {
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
            || self.own.wall.reach(offer.lamport) != Reach::Allowed
            || !(self.idle || self.clipboard.is_some())
        {
            return Need::Unknown;
        }
        let newer = |held: &Held| held.event.context().lamport >= offer.lamport;
        // Its source has made another copy after it, which is here or was offered by the source itself.
        let replaced = offer.lamport < source.copied;
        let here = self.passes_on_only(&offer.hash);
        let held = source.held.as_ref().is_some_and(newer);
        if replaced || held || here || !self.protocol.needs(offer) {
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
        if self.peers.channels[at].device == offer.source {
            self.announced(at, offer)?;
        }
        self.peers.channels[at].exchange.offered(offer, now);
        Ok(())
    }
    /// The peer offers an event of its own, which is too long to be sent without a question. What that says
    /// about its clock counts, as if it had sent the event: it is the source which says so.
    fn announced(&mut self, at: usize, offer: Offer) -> Result<()> {
        let known = self.peers.channels[at].source.known;
        if known.map(|(peer, _)| peer.session) != Some(offer.session) {
            return Err(Error::Frame);
        }
        let reach = self.own.wall.reach(offer.lamport);
        if reach != Reach::Allowed {
            self.peers.beyond_date(at, self.status)?;
        }
        if reach == Reach::Beyond {
            return Err(Error::Frame);
        }
        let channel = &mut self.peers.channels[at];
        channel.source.announces(offer);
        if let Some(clock) = channel.hear(offer.lamport, &self.own.wall) {
            self.stated = self.stated.max(clock);
        }
        Ok(())
    }
    /// Tell each source what became of a text which it has offered and which is not fetched. As soon as it
    /// is, it is judged and answered like every other one.
    fn settle_announced(&mut self, now: u64) -> Result<()> {
        // See [`Self::send_receipts`].
        if self.outgoing.as_ref().is_some_and(|out| !out.published) {
            return Ok(());
        }
        for at in 0..self.peers.channels.len() {
            for offer in std::mem::take(&mut self.peers.channels[at].source.announced) {
                let seen = self.protocol.seen_offered(&offer);
                if seen == ReplayDecision::Duplicate {
                    continue;
                }
                let source = &self.peers.channels[at].source;
                let held = source.held.as_ref();
                let held = held.is_some_and(|held| held.context.envelope_hash == offer.hash);
                let outcome = if held {
                    None
                } else if seen == ReplayDecision::RetiredSequence || self.protocol.is_older(&offer)
                {
                    Some(DeliveryOutcome::Skipped(SkipReason::Older))
                } else {
                    let age = source.estimate.as_ref();
                    let age = age.and_then(|age| self.protocol.freshness_of(&offer, age).ok());
                    let age = age.filter(|age| {
                        // Everything else can still change.
                        matches!(age, Freshness::Expired | Freshness::BeforeSession)
                    });
                    age.and_then(|age| DeliveryOutcome::of(Some(DeliveryDecision::Skipped(age))))
                };
                let source = &mut self.peers.channels[at].source;
                let known = |outcome| source.reports.next(&offer.hash, outcome).is_none();
                if outcome.is_some_and(known) {
                    continue;
                }
                match outcome.filter(|_| source.limits.next_for(0, self.o.ttl, None) <= now) {
                    None => source.announced.push(offer),
                    Some(outcome) => {
                        source.limits.take_unseen(self.o.ttl, now);
                        let context = self.protocol.offered_receipt_context(&offer);
                        let told = self.acknowledge(at, context, outcome);
                        self.contain(at, now, told)?;
                    }
                }
            }
        }
        Ok(())
    }
    /// Whether this event of a member comes in pieces from that member itself, too.
    pub(super) fn is_in_pieces(&self, from: usize, event: &SignedTextEvent) -> bool {
        self.peers.channels[from].takes_in_pieces(event)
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
    /// The signer says what became of a copy of this device, on its own link or through another member,
    /// from which it can have the copy as well. `at` is the signer.
    pub(super) fn confirmed_by(&mut self, at: usize, receipt: &VerifiedReceipt) -> Result<()> {
        let known = self.peers.channels[at].source.known;
        if known.map(|(peer, _)| peer.session) != Some(receipt.context().receiver_session) {
            return Ok(());
        }
        if let Some(out) = &mut self.outgoing {
            out.tracker.reached(receipt);
        }
        self.ledger.reached(receipt);
        self.confirmed(at, receipt)
    }
    /// A receipt which another member has signed, or the peer for somebody else than this device. It is
    /// for this device, or waits here to be passed on.
    pub(super) fn passed_receipt(&mut self, at: usize, bytes: &[u8]) -> Result<()> {
        let receipt = SignedReceipt::from_wire(bytes).map_err(|_| Error::Frame)?;
        let context = receipt.context();
        // Another member may still trust a device which was removed here.
        let Some(signer) = self.peers.source(context.receiver) else {
            return Ok(());
        };
        let key = self.peers.channels[signer].key;
        if self.protocol.is_own(context.event.source) {
            return match self.protocol.read_passed(&receipt, &key)? {
                Some(verified) => self.confirmed_by(signer, &verified),
                None => Ok(()),
            };
        }
        let Some(from) = self.peers.source(context.event.source) else {
            return Ok(());
        };
        let (link, channel) = (self.peers.channels[at].id, &mut self.peers.channels[from]);
        // One which cannot be sent to its source would be of no use.
        let known = channel.source.known;
        let known = known.filter(|(peer, _)| peer.session == context.event.session);
        let Some((_, ttl)) = known.filter(|_| channel.version == Version::Second) else {
            return Ok(());
        };
        // Neither what is known already nor what exceeds the limit is worth a look at the signature. It
        // only counts for its signer once that was found to be right.
        let (now, source) = (wire::now()?, &mut channel.source);
        if source.passed.knows(&context, receipt.answer(), bytes, link)
            || !source.takes_receipt(context.receiver, at == signer, false, now)
        {
            return Ok(());
        }
        let Some(verified) = self.protocol.read_passed(&receipt, &key)? else {
            return Ok(());
        };
        source.takes_receipt(context.receiver, at == signer, true, now);
        // It arrives after the event was made, and its source listens for two TTLs from then on.
        let until = now + 2 * u64::from(ttl);
        source.passed.take(&verified, bytes.to_vec(), link, until);
        Ok(())
    }
    /// The receipts of others go to the source while its link is ready. Otherwise they and the own ones
    /// go to everybody else, once on each connection: somebody may be nearer to it. A link has room for
    /// one at a time, so sources take turns as well as those who have signed.
    pub(super) fn pass_receipts(&mut self, now: u64) -> Result<()> {
        if self.peers.roster.is_none() {
            return Ok(());
        }
        for channel in &mut self.peers.channels {
            channel.source.passed.prune(now);
        }
        for to in 0..self.peers.channels.len() {
            let channel = &self.peers.channels[to];
            if !channel.ready() || channel.version != Version::Second {
                continue;
            }
            let mut result = Ok(true);
            while result == Ok(true) {
                result = self.pass_receipts_to(to);
            }
            self.contain(to, now, result.map(|_| ()))?;
        }
        Ok(())
    }
    /// One receipt about the events of each source. False if there is nothing more, or no room.
    fn pass_receipts_to(&mut self, to: usize) -> Result<bool> {
        let channels = &mut self.peers.channels;
        let count = channels.len();
        let last = channels[to].exchange.receipts_of;
        let last = channels.iter().position(|c| Some(c.device) == last);
        let first = last.map_or(0, |last| last + 1);
        let mut more = false;
        for from in (first..first + count).map(|from| from % count) {
            let linked = channels[from].ready();
            if channels[from].version != Version::Second || linked != (from == to) {
                continue;
            }
            let (link, reader) = (channels[to].id, channels[to].device);
            let mut source = std::mem::take(&mut channels[from].source);
            let send = |wire| channels[to].queue(Kind::PassedReceipt, wire);
            let mut sent = match linked {
                true => Ok(None),
                false => source.reports.pass(link, send),
            };
            if sent == Ok(None) {
                sent = source.passed.pass(link, reader, send);
            }
            channels[from].source = source;
            match sent? {
                None => {}
                Some(false) => return Ok(false),
                Some(true) => {
                    channels[to].exchange.receipts_of = Some(channels[from].device);
                    more = true;
                }
            }
        }
        Ok(more)
    }
}
