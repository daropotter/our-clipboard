//! A long text which comes here in the pieces of [`chunks`](super::super::chunks), until all of it is
//! here. What has come is no event: nothing looks into it before that.
//!
//! One member at a time sends it. If that one stops, another one goes on where it has stopped, after it
//! has compared the hash of what is here. So whoever sends the last piece has said that everything
//! before it is right as well, and is the one to blame if the whole is not what was offered.
use super::super::chunks::{CHUNK_BYTES, Chunk, Fetch, Room, hash_of};
use super::link::LinkId;
use super::*;
use crate::transport::offer::Offer;
use std::collections::VecDeque;
use zeroize::{Zeroize, Zeroizing};

/// How much may be on its way at first, at least and at most. Everything else which the sender has to
/// say waits for what is on its way, so this follows how long that takes.
const FIRST_WINDOW: usize = 2 * CHUNK_BYTES;
const LEAST_WINDOW: usize = CHUNK_BYTES / 4;
const MOST_WINDOW: usize = 16 * CHUNK_BYTES;
/// Beyond the round trip of a clock probe: there may be more on its way if it takes less than the first
/// one, and there has to be less if it takes longer than the second one. A clock reply which comes behind
/// it still has to arrive within [`wire::CLOCK_MAX_RTT_MS`].
const SHORT_DELAY_MS: u64 = 200;
const LONG_DELAY_MS: u64 = 400;
/// Nothing is expected to come faster than so many bytes in a millisecond.
const FASTEST: u64 = 10_000;
/// Before this it says nothing how fast it was so far. That is measured over at least a second.
const SPEED_KNOWN_AFTER_MS: u64 = 3_000;
const SPEED_OVER_MS: u64 = 1_000;
/// A connection is not expected to become so many times as fast as it was at its best.
const FASTER: u64 = 4;

/// Who sends the text at the moment.
struct Supplier {
    link: LinkId,
    number: u32,
    since: u64,
    /// When somebody else has a turn, if there is anybody.
    turn_ends: u64,
    /// Nothing has come from it yet.
    silent: bool,
    /// Bytes in a second when it was fastest, and what has come since when, for the next measurement.
    speed: Option<u64>,
    measured: (u64, u64),
    /// When something has come from it last.
    came: u64,
    /// It may send the text up to here.
    until: usize,
    /// When it was given room up to where, while that has not come.
    given: VecDeque<(usize, u64)>,
    window: usize,
    /// When the window was changed last. What was given before says nothing about it.
    changed: u64,
}
pub(super) struct Download {
    pub offer: Offer,
    /// It has room for the whole text from the start, so that no part of it is ever moved and left behind
    /// in memory. The memory itself is only used up by what comes.
    bytes: Zeroizing<Vec<u8>>,
    supplier: Option<Supplier>,
}
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Progress {
    More,
    /// This was the last piece.
    All,
    /// The supplier will send no more.
    Ended,
}
impl Download {
    pub fn new(offer: Offer) -> Self {
        Self {
            offer,
            bytes: Zeroizing::new(Vec::with_capacity(offer.size as usize)),
            supplier: None,
        }
    }
    fn size(&self) -> usize {
        self.offer.size as usize
    }
    /// What has come so far.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// The request to a member for the rest.
    pub fn request(offer: &Offer, here: &[u8], number: u32) -> Fetch {
        let left = offer.size as usize - here.len();
        Fetch {
            number,
            hash: offer.hash,
            from: here.len() as u32,
            prefix: hash_of(here),
            room: FIRST_WINDOW.min(left) as u32,
        }
    }
    /// That member was asked. Whoever was asked before is not listened to any more.
    pub fn asked(&mut self, link: LinkId, fetch: &Fetch, turn_ends: u64, now: u64) {
        let until = (fetch.from + fetch.room) as usize;
        self.supplier = Some(Supplier {
            link,
            number: fetch.number,
            since: now,
            turn_ends,
            silent: true,
            speed: None,
            measured: (0, now),
            came: now,
            until,
            given: [(until, now)].into(),
            window: FIRST_WINDOW,
            changed: now,
        });
    }
    /// The link of who sends the text at the moment.
    pub fn supplier(&self) -> Option<LinkId> {
        self.supplier.as_ref().map(|supplier| supplier.link)
    }
    pub fn leave_supplier(&mut self) {
        self.supplier = None;
    }
    pub fn comes_from(&self, link: LinkId, number: u32) -> bool {
        let supplier = self.supplier.as_ref();
        supplier.is_some_and(|s| s.link == link && s.number == number)
    }
    /// The next piece for the request which is open. An error is the fault of who has sent it: an honest
    /// one leaves no gap, repeats nothing and stays within the room which it has. `round_trip_ms` is that
    /// of a clock probe on this connection.
    pub fn take(&mut self, piece: &Chunk<'_>, round_trip_ms: u64, now: u64) -> Result<Progress> {
        let size = self.size();
        let Some(supplier) = &mut self.supplier else {
            return Err(Error::Setup);
        };
        if piece.bytes.is_empty() {
            self.supplier = None;
            return Ok(Progress::Ended);
        }
        if std::mem::take(&mut supplier.silent) && piece.offset == 0 && !self.bytes.is_empty() {
            // It has something else at the start than what is here. One of the two is wrong, and nobody
            // knows which one, so this one has to send all of it.
            let room = supplier.until - self.bytes.len();
            self.bytes.zeroize();
            supplier.until = room;
            supplier.given = [(room, supplier.since)].into();
        }
        let end = self.bytes.len() + piece.bytes.len();
        if piece.offset as usize != self.bytes.len() || end > supplier.until {
            return Err(Error::Frame);
        }
        self.bytes.extend_from_slice(piece.bytes);
        supplier.measure(piece.bytes.len() as u64, now);
        supplier.follow(end, round_trip_ms, now);
        Ok(match end == size {
            true => Progress::All,
            false => Progress::More,
        })
    }
    /// More room which can be given now. There is none before the first piece, since that shows where the
    /// supplier starts, and all which there is was given with the request.
    pub fn more_room(&self) -> Option<Room> {
        let supplier = self.supplier.as_ref()?;
        let until = (self.bytes.len() + supplier.window).min(self.size());
        let more = until.saturating_sub(supplier.until);
        // Not a little after each little piece.
        let enough = more >= CHUNK_BYTES.min(supplier.window / 2);
        (more > 0 && (enough || until == self.size())).then_some(Room {
            number: supplier.number,
            until: until as u32,
        })
    }
    pub fn gave(&mut self, room: Room, now: u64) {
        if let Some(supplier) = &mut self.supplier {
            supplier.until = room.until as usize;
            supplier.given.push_back((supplier.until, now));
        }
    }
    /// All which the supplier may send has come, so it is not its turn to do something.
    pub fn waits_for_room(&self) -> bool {
        (self.supplier.as_ref()).is_some_and(|supplier| supplier.until == self.bytes.len())
    }
    pub fn turn_is_over(&self, now: u64) -> bool {
        (self.supplier.as_ref()).is_some_and(|supplier| now >= supplier.turn_ends)
    }
    /// Whether there is any hope that the event comes within this time, if so much of it is here.
    pub fn can_come(offer: &Offer, here: usize, left_ms: u64) -> bool {
        (offer.size as usize - here) as u64 <= FASTEST * left_ms
    }
    /// Whether the rest cannot come within this time, going by how fast it was so far. That is only said
    /// if it is plain.
    pub fn is_too_slow(&self, left_ms: u64, now: u64) -> bool {
        let here = self.bytes.len();
        let missing = (self.size() - here) as u64;
        !Self::can_come(&self.offer, here, left_ms)
            || self.supplier.as_ref().is_some_and(|supplier| {
                let slow = |speed| missing * 1_000 > FASTER * speed * left_ms;
                now.saturating_sub(supplier.since) >= SPEED_KNOWN_AFTER_MS
                    && supplier.speed.is_some_and(slow)
            })
    }
}
impl Supplier {
    /// The connection can have stopped for a while. That says nothing about how fast it is, and the best
    /// of all measurements counts.
    fn measure(&mut self, bytes: u64, now: u64) {
        if now.saturating_sub(std::mem::replace(&mut self.came, now)) >= SPEED_KNOWN_AFTER_MS {
            self.measured = (0, now);
            return;
        }
        let (received, since) = &mut self.measured;
        *received += bytes;
        let elapsed = now.saturating_sub(*since);
        if elapsed >= SPEED_OVER_MS {
            self.speed = self.speed.max(Some(*received * 1_000 / elapsed));
            self.measured = (0, now);
        }
    }
    /// The text is here up to `end`. How long that took says how much may be on its way.
    fn follow(&mut self, end: usize, round_trip_ms: u64, now: u64) {
        let mut asked = None;
        while let Some((_, at)) = self.given.pop_front_if(|(until, _)| *until <= end) {
            asked = Some(at);
        }
        let Some(at) = asked.filter(|at| *at >= self.changed) else {
            return;
        };
        let delay = now.saturating_sub(at).saturating_sub(round_trip_ms);
        let window = match delay {
            0..SHORT_DELAY_MS => (self.window + self.window / 2).min(MOST_WINDOW),
            SHORT_DELAY_MS..=LONG_DELAY_MS => self.window,
            _ => (self.window / 2).max(LEAST_WINDOW),
        };
        if window != self.window {
            (self.window, self.changed) = (window, now);
        }
    }
}
#[cfg(test)]
mod tests;
