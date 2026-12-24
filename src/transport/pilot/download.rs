//! A long text which comes here in the pieces of [`chunks`](super::super::chunks), until all of it is
//! here. What has come is no event: nothing looks into it before that.
//!
//! One member at a time sends it, and each has a [`Part`] of its own: all of the text up to some byte, as
//! that member has it. A member which goes on with the part of another one has compared the hash of that
//! with its own copy, and it gets a copy of that part. So
//!
//! - one member answers for each part as a whole, and the one whose part gets complete is the one to
//!   blame if it is not what was offered;
//! - nobody can spoil what somebody else has sent. Whoever is asked next is told of all parts, and goes on
//!   with the longest one which is right.
use super::super::chunks::{Chunk, Fetch, MAX_PARTS, MAX_REQUESTS, Room};
use super::flow::Flow;
use super::link::LinkId;
use super::*;
use crate::transport::offer::Offer;
use ring::digest::{Context, SHA256};
use std::collections::VecDeque;
use zeroize::Zeroizing;

/// So much longer than another one which has the text as well a member may have sent it, all its turns
/// together, before that one has a turn. Each turn after the first one is twice as long.
pub(super) const TURN_MS: u64 = 3_000;
/// Nothing is expected to come faster than so many bytes in a millisecond.
const FASTEST: u64 = 10_000;
/// Before this it says nothing how fast it was so far. That is measured over at least a second.
const SPEED_KNOWN_AFTER_MS: u64 = 3_000;
const SPEED_OVER_MS: u64 = 1_000;
/// A connection is not expected to become so many times as fast as it was at its best.
const FASTER: u64 = 4;

/// The text up to some byte, as this member has it.
struct Part {
    link: LinkId,
    /// It has room for the whole text from the start, so that nothing of it is ever moved and left
    /// behind in memory. The memory itself is only used up by what comes.
    bytes: Zeroizing<Vec<u8>>,
    /// Of these bytes, so that no request takes long.
    hash: Context,
}
impl Part {
    fn new(link: LinkId, size: usize) -> Self {
        Self {
            link,
            bytes: Zeroizing::new(Vec::with_capacity(size)),
            hash: Context::new(&SHA256),
        }
    }
    fn push(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
        self.hash.update(bytes);
    }
    fn len(&self) -> usize {
        self.bytes.len()
    }
    fn hash(&self) -> [u8; 32] {
        let hash = self.hash.clone().finish();
        hash.as_ref().try_into().expect("SHA256 has fixed size")
    }
}
/// What is remembered about a member for this text, also while its connection is lost.
struct Member {
    link: LinkId,
    asks: u8,
    /// How long it has had its turn.
    spent: u64,
    flow: Flow,
}
/// Who sends the text at the moment.
struct Supplier {
    link: LinkId,
    number: u32,
    since: u64,
    /// The parts which it was told of.
    parts: Vec<(u32, [u8; 32])>,
    /// Nothing has come from it yet.
    silent: bool,
    /// How much it may send, wherever it starts.
    room: usize,
    /// It may send the text up to here.
    until: usize,
    /// When it was given room up to where, while that has not come.
    given: VecDeque<(usize, u64)>,
    /// What was given before this says nothing about the window of now.
    round: u64,
    speed: Speed,
}
/// How fast a member was at its best. It may have stopped for a while, which says nothing about that.
struct Speed {
    /// When its first piece came. How long that took is no matter of speed.
    first: Option<u64>,
    came: u64,
    /// Bytes in a second.
    best: Option<u64>,
    /// What has come since when.
    measured: (u64, u64),
}
pub(super) struct Download {
    pub offer: Offer,
    parts: Vec<Part>,
    members: Vec<Member>,
    supplier: Option<Supplier>,
    /// It was logged that several members send it.
    pub said: bool,
}
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Progress {
    More,
    /// This was the last piece.
    All,
    /// The supplier will send no more.
    Ended,
    /// It goes on with a part which is not here any more. That is nobody's fault.
    Lost,
}
impl Download {
    pub fn new(offer: Offer) -> Self {
        Self {
            offer,
            parts: Vec::new(),
            members: Vec::new(),
            supplier: None,
            said: false,
        }
    }
    fn size(&self) -> usize {
        self.offer.size as usize
    }
    fn part(&self, link: LinkId) -> Option<&Part> {
        self.parts.iter().find(|part| part.link == link)
    }
    /// The longest part.
    pub fn here(&self) -> usize {
        self.parts.iter().map(Part::len).max().unwrap_or(0)
    }
    /// All of the text, from the member which has sent the last piece.
    pub fn text(&self, link: LinkId) -> &[u8] {
        self.part(link).map_or(&[], |part| &part.bytes)
    }
    /// Nothing is here, and nobody is asked.
    pub fn is_empty(&self) -> bool {
        self.parts.is_empty() && self.supplier.is_none()
    }
    /// This member sends something else now. What others have got from it stays.
    pub fn forget_part(&mut self, link: LinkId) {
        self.parts.retain(|part| part.link != link);
    }
    #[cfg(test)]
    pub fn parts(&self) -> usize {
        self.parts.len()
    }
    fn member(&mut self, link: LinkId) -> &mut Member {
        let at = self.members.iter().position(|member| member.link == link);
        let at = at.unwrap_or_else(|| {
            self.members.push(Member {
                link,
                asks: 0,
                spent: 0,
                flow: Flow::default(),
            });
            self.members.len() - 1
        });
        &mut self.members[at]
    }
    /// How long this member has had its turn, up to now.
    pub fn spent(&self, link: LinkId, now: u64) -> u64 {
        let mut members = self.members.iter();
        let before = members.find(|m| m.link == link).map_or(0, |m| m.spent);
        let supplier = self.supplier.as_ref().filter(|s| s.link == link);
        before + supplier.map_or(0, |s| now.saturating_sub(s.since))
    }
    pub fn may_ask(&self, link: LinkId) -> bool {
        let member = self.members.iter().find(|member| member.link == link);
        member.is_none_or(|member| member.asks < MAX_REQUESTS)
    }
    /// The request to this member for the text, or for the rest of it.
    pub fn request(&mut self, link: LinkId, number: u32) -> Fetch {
        // The part of the member itself first, since it has said that this one is right.
        let mut parts: Vec<_> = self.parts.iter().filter(|part| part.len() > 0).collect();
        parts.sort_by_key(|part| (part.link != link, std::cmp::Reverse(part.len())));
        let mut told: Vec<(u32, [u8; 32])> = Vec::new();
        for part in parts {
            // The answer tells them apart by their length.
            let length = part.len() as u32;
            if told.len() < MAX_PARTS && told.iter().all(|(known, _)| *known != length) {
                told.push((length, part.hash()));
            }
        }
        let flow = self.member(link).flow;
        Fetch {
            number,
            hash: self.offer.hash,
            room: flow.window() as u32,
            piece: flow.piece() as u32,
            parts: told,
        }
    }
    /// That member was asked. Whoever was asked before is not listened to any more.
    pub fn asked(&mut self, link: LinkId, fetch: Fetch, now: u64) {
        self.member(link).asks += 1;
        self.supplier = Some(Supplier {
            link,
            number: fetch.number,
            since: now,
            silent: true,
            room: fetch.room as usize,
            parts: fetch.parts,
            until: 0,
            given: VecDeque::new(),
            round: now,
            speed: Speed {
                first: None,
                came: now,
                best: None,
                measured: (0, now),
            },
        });
    }
    /// The link of who sends the text at the moment.
    pub fn supplier(&self) -> Option<LinkId> {
        self.supplier.as_ref().map(|supplier| supplier.link)
    }
    /// Its turn has ended. With `counts` the time of that is held against it.
    pub fn leave_supplier(&mut self, counts: bool, now: u64) {
        if let Some(supplier) = self.supplier.take()
            && counts
        {
            let member = self.member(supplier.link);
            member.spent += now.saturating_sub(supplier.since);
        }
    }
    /// It has stopped. Anybody else has a turn first, and a longer one.
    pub fn has_stopped(&mut self, link: LinkId) {
        let longest = self.members.iter().map(|member| member.spent).max();
        self.member(link).spent = longest.unwrap_or(0) + TURN_MS;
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
        if piece.bytes.is_empty() {
            self.leave_supplier(true, now);
            return Ok(Progress::Ended);
        }
        if self.supplier.as_ref().is_some_and(|s| s.silent)
            && !self.starts_at(piece.offset as usize)?
        {
            self.leave_supplier(false, now);
            return Ok(Progress::Lost);
        }
        let Some(supplier) = &mut self.supplier else {
            return Err(Error::Setup);
        };
        let link = supplier.link;
        let mut parts = self.parts.iter_mut();
        let part = parts.find(|part| part.link == link).ok_or(Error::Setup)?;
        let end = part.len() + piece.bytes.len();
        if piece.offset as usize != part.len() || end > supplier.until.min(size) {
            return Err(Error::Frame);
        }
        part.push(piece.bytes);
        supplier.speed.measure(piece.bytes.len() as u64, now);
        let mut asked = None;
        while let Some((_, at)) = supplier.given.pop_front_if(|(until, _)| *until <= end) {
            asked = Some(at);
        }
        if let Some(at) = asked.filter(|at| *at >= supplier.round) {
            supplier.round = now;
            let flow = &mut self.member(link).flow;
            flow.round(now.saturating_sub(at), round_trip_ms);
        }
        Ok(match end == size {
            true => Progress::All,
            false => Progress::More,
        })
    }
    /// The first piece says which part the supplier goes on with. False if that is gone.
    fn starts_at(&mut self, offset: usize) -> Result<bool> {
        let size = self.size();
        let Some(supplier) = &mut self.supplier else {
            return Err(Error::Setup);
        };
        let link = supplier.link;
        let told = supplier.parts.iter();
        let told = told.copied().find(|(length, _)| *length as usize == offset);
        let own = self.parts.iter().position(|part| part.link == link);
        // It has said before that its own part is right.
        let own_length = own.map_or(0, |own| self.parts[own].len());
        if (told.is_none() && offset != 0) || offset < own_length {
            return Err(Error::Frame);
        }
        supplier.silent = false;
        supplier.until = offset + supplier.room;
        supplier.given = [(supplier.until.min(size), supplier.since)].into();
        if own.is_some() && offset == own_length {
            return Ok(true);
        }
        let mut part = Part::new(link, size);
        if let Some((_, hash)) = told {
            let mut parts = self.parts.iter();
            let same = parts.find(|part| part.len() == offset && part.hash() == hash);
            let Some(same) = same else {
                return Ok(false);
            };
            part.bytes.extend_from_slice(&same.bytes);
            part.hash = same.hash.clone();
        }
        match own {
            Some(own) => self.parts[own] = part,
            None => self.parts.push(part),
        }
        Ok(true)
    }
    /// More room which can be given now. There is none before the first piece, since that shows where the
    /// supplier starts, and all which there is was given with the request.
    pub fn more_room(&self) -> Option<Room> {
        let supplier = self.supplier.as_ref().filter(|s| !s.silent)?;
        let flow = self.members.iter().find(|m| m.link == supplier.link)?.flow;
        let here = self.part(supplier.link)?.len();
        let until = (here + flow.window()).min(self.size());
        let more = until.saturating_sub(supplier.until);
        // Not a little after each little piece.
        let enough = more >= flow.piece().min(flow.window() / 4);
        (more > 0 && (enough || until == self.size())).then_some(Room {
            number: supplier.number,
            until: until as u32,
            piece: flow.piece() as u32,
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
        self.supplier.as_ref().is_some_and(|supplier| {
            let here = self.part(supplier.link).map_or(0, Part::len);
            !supplier.silent && supplier.until <= here
        })
    }
    /// Whether there is any hope that the rest comes within this time.
    pub fn can_come(&self, left_ms: u64) -> bool {
        (self.size() - self.here()) as u64 <= FASTEST * left_ms
    }
    /// Whether the supplier cannot send the rest within this time, going by how fast it was so far. That
    /// is only said if it is plain, and somebody else is asked then. If there is nobody else, it goes on.
    pub fn is_too_slow(&self, left_ms: u64, now: u64) -> bool {
        self.supplier.as_ref().is_some_and(|supplier| {
            let here = self.part(supplier.link).map_or(0, Part::len);
            let missing = (self.size() - here) as u64;
            let mut members = self.members.iter();
            let growing = members.any(|m| m.link == supplier.link && m.flow.is_growing());
            let known = |since: u64| now.saturating_sub(since) >= SPEED_KNOWN_AFTER_MS;
            // Unless even the room which it was given long ago is not used up.
            let growing = growing && !supplier.given.front().is_some_and(|(_, at)| known(*at));
            let speed = &supplier.speed;
            !growing
                && speed.first.is_some_and(known)
                && (speed.best).is_some_and(|best| missing * 1_000 > FASTER * best * left_ms)
        })
    }
}
impl Speed {
    fn measure(&mut self, bytes: u64, now: u64) {
        let paused = now.saturating_sub(std::mem::replace(&mut self.came, now));
        if self.first.is_none() || paused >= SPEED_OVER_MS {
            self.first.get_or_insert(now);
            self.measured = (0, now);
            return;
        }
        let (received, since) = &mut self.measured;
        *received += bytes;
        let elapsed = now.saturating_sub(*since);
        if elapsed >= SPEED_OVER_MS {
            self.best = self.best.max(Some(*received * 1_000 / elapsed));
            self.measured = (0, now);
        }
    }
}
#[cfg(test)]
mod tests;
