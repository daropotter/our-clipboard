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
//!   with the longest one which is right. Of two parts with exactly the same length only one is told, since
//!   the answer names a part by its length. So a wrong one can hide the part of a third member, and then
//!   the one who is asked goes on where it has stopped itself.
//!
//! Who is asked, and for how long, is in [`turns`](super::turns).
use super::super::chunks::{Chunk, Fetch, MAX_PARTS, Room};
use super::flow::Flow;
use super::link::LinkId;
use super::*;
use crate::transport::offer::Offer;
use ring::digest::{Context, SHA256};
use std::collections::VecDeque;
use zeroize::Zeroize;

/// Nothing is expected to come faster than so many bytes in a millisecond.
const FASTEST: u64 = 10_000;
/// Before this it says nothing how fast it was so far.
const SPEED_KNOWN_AFTER_MS: u64 = 3_000;
/// SHA-256 works on so many bytes at once.
const BLOCK_BYTES: usize = 64;

/// The text up to some byte, as this member has it.
struct Part {
    /// None if that member sends something else now, and somebody may still go on with this.
    link: Option<LinkId>,
    /// It has room for the whole text from the start, so that nothing of it is ever moved and left
    /// behind in memory. The memory itself is only used up by what comes.
    bytes: Vec<u8>,
    /// Of the first `hashed` bytes, so that no request takes long. These are whole blocks, since the
    /// hash would keep a copy of the rest.
    hash: Context,
    hashed: usize,
}
impl Drop for Part {
    /// Only what was used, or somebody could make this device overwrite 10 MB with each byte it sends.
    fn drop(&mut self) {
        self.bytes.as_mut_slice().zeroize();
    }
}
impl Part {
    fn new(link: LinkId, size: usize) -> Self {
        Self {
            link: Some(link),
            bytes: Vec::with_capacity(size),
            hash: Context::new(&SHA256),
            hashed: 0,
        }
    }
    fn push(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
        let whole = self.bytes.len() / BLOCK_BYTES * BLOCK_BYTES;
        self.hash.update(&self.bytes[self.hashed..whole]);
        self.hashed = whole;
    }
    fn len(&self) -> usize {
        self.bytes.len()
    }
    fn hash(&self) -> [u8; 32] {
        let mut hash = self.hash.clone();
        hash.update(&self.bytes[self.hashed..]);
        let hash = hash.finish();
        hash.as_ref().try_into().expect("SHA256 has fixed size")
    }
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
    /// It was given room up to where, when, and how much was here then, while that has not come.
    given: VecDeque<(usize, u64, usize)>,
    /// What was given before this says nothing about the window of now.
    round: u64,
    /// When its first piece came, and how much has come from it since then. How long it took until then
    /// is no matter of speed.
    first: Option<u64>,
    received: u64,
}
pub(super) struct Download {
    pub offer: Offer,
    parts: Vec<Part>,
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
            supplier: None,
            said: false,
        }
    }
    fn size(&self) -> usize {
        self.offer.size as usize
    }
    fn part(&self, link: LinkId) -> Option<&Part> {
        self.parts.iter().find(|part| part.link == Some(link))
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
    /// This member sends something else now. What others have got from it stays. If somebody was told of
    /// this part and has not answered yet, it can stay until then as well. Else that answer would be lost,
    /// and with it all which is on its way.
    pub fn forget_part(&mut self, link: LinkId, may_stay: bool) {
        let stays = may_stay && self.supplier.as_ref().is_some_and(|s| s.silent);
        let mut parts = self.parts.iter_mut();
        if let Some(part) = parts.find(|part| part.link == Some(link)) {
            part.link = None;
        }
        if !stays {
            self.drop_left_parts();
        }
    }
    fn drop_left_parts(&mut self) {
        self.parts.retain(|part| part.link.is_some());
    }
    /// How many parts are only here for who goes on with one of them.
    pub fn left_parts(&self) -> usize {
        self.parts.iter().filter(|part| part.link.is_none()).count()
    }
    #[cfg(test)]
    pub fn parts(&self) -> usize {
        self.parts.len()
    }
    /// The request to this member for the text, or for the rest of it.
    pub fn request(&self, link: LinkId, number: u32, flow: &Flow) -> Fetch {
        // The part of the member itself first, since it has said that this one is right.
        let mut parts: Vec<_> = self.parts.iter().filter(|part| part.len() > 0).collect();
        parts.sort_by_key(|part| (part.link != Some(link), std::cmp::Reverse(part.len())));
        let mut told: Vec<(u32, [u8; 32])> = Vec::new();
        for part in parts {
            // The answer tells them apart by their length.
            let length = part.len() as u32;
            if told.len() < MAX_PARTS && told.iter().all(|(known, _)| *known != length) {
                told.push((length, part.hash()));
            }
        }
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
            first: None,
            received: 0,
        });
    }
    /// The link of who sends the text at the moment.
    pub fn supplier(&self) -> Option<LinkId> {
        self.supplier.as_ref().map(|supplier| supplier.link)
    }
    pub fn leave_supplier(&mut self) {
        self.supplier = None;
        self.drop_left_parts();
    }
    /// How long ago the supplier was asked.
    pub fn asked_for_ms(&self, now: u64) -> u64 {
        let since = self.supplier.as_ref().map_or(now, |s| s.since);
        now.saturating_sub(since)
    }
    pub fn comes_from(&self, link: LinkId, number: u32) -> bool {
        let supplier = self.supplier.as_ref();
        supplier.is_some_and(|s| s.link == link && s.number == number)
    }
    /// The next piece for the request which is open. An error is the fault of who has sent it: an honest
    /// one leaves no gap, repeats nothing and stays within the room which it has. `round_trip_ms` is that
    /// of a clock probe on this connection, and `flow` is what is known about it.
    pub fn take(
        &mut self,
        piece: &Chunk<'_>,
        round_trip_ms: u64,
        flow: &mut Flow,
        now: u64,
    ) -> Result<Progress> {
        let size = self.size();
        if piece.bytes.is_empty() {
            self.leave_supplier();
            return Ok(Progress::Ended);
        }
        if self.supplier.as_ref().is_some_and(|s| s.silent)
            && !self.starts_at(piece.offset as usize)?
        {
            self.leave_supplier();
            return Ok(Progress::Lost);
        }
        let Some(supplier) = &mut self.supplier else {
            return Err(Error::Setup);
        };
        let link = supplier.link;
        let mut parts = self.parts.iter_mut();
        let part = parts.find(|part| part.link == Some(link));
        let part = part.ok_or(Error::Setup)?;
        let end = part.len() + piece.bytes.len();
        if piece.offset as usize != part.len() || end > supplier.until.min(size) {
            return Err(Error::Frame);
        }
        part.push(piece.bytes);
        match supplier.first {
            None => {
                supplier.first = Some(now);
                flow.begins(now.saturating_sub(supplier.since), piece.bytes.len());
            }
            Some(_) => supplier.received += piece.bytes.len() as u64,
        }
        let mut asked = None;
        while let Some((_, at, from)) = supplier.given.pop_front_if(|(until, ..)| *until <= end) {
            asked = Some((at, from));
        }
        if let Some((at, from)) = asked.filter(|(at, _)| *at >= supplier.round) {
            supplier.round = now;
            let took_ms = now.saturating_sub(at);
            flow.round(end - from, end == size, took_ms, round_trip_ms);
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
        let own = self.parts.iter().position(|part| part.link == Some(link));
        // It has said before that its own part is right.
        let own_length = own.map_or(0, |own| self.parts[own].len());
        if (told.is_none() && offset != 0) || offset < own_length {
            return Err(Error::Frame);
        }
        supplier.silent = false;
        supplier.until = offset + supplier.room;
        supplier.given = [(supplier.until.min(size), supplier.since, offset)].into();
        if own.is_some() && offset == own_length {
            self.drop_left_parts();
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
            (part.hash, part.hashed) = (same.hash.clone(), same.hashed);
        }
        match own {
            Some(own) => self.parts[own] = part,
            None => self.parts.push(part),
        }
        self.drop_left_parts();
        Ok(true)
    }
    /// More room which can be given now. There is none before the first piece, since that shows where the
    /// supplier starts, and all which there is was given with the request.
    pub fn more_room(&self, flow: &Flow) -> Option<Room> {
        let supplier = self.supplier.as_ref().filter(|s| !s.silent)?;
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
        let here = self.supplier().map_or(0, |link| self.text(link).len());
        if let Some(supplier) = &mut self.supplier {
            supplier.until = room.until as usize;
            supplier.given.push_back((supplier.until, now, here));
        }
    }
    /// The supplier is left. If its window has not come by now, that shows how slow the connection is.
    pub fn cut_off(&self, round_trip_ms: u64, flow: &mut Flow, now: u64) {
        let here = self.supplier().map_or(0, |link| self.text(link).len());
        let given = self.supplier.as_ref().and_then(|s| s.given.front());
        if let Some((_, at, from)) = given.filter(|(_, _, from)| here > *from) {
            flow.round(here - from, true, now.saturating_sub(*at), round_trip_ms);
        }
    }
    /// How far a supplier may send the text which goes on here.
    #[cfg(test)]
    pub fn room_from(&self, from: usize) -> usize {
        let supplier = self.supplier.as_ref().unwrap();
        match supplier.silent {
            true => from + supplier.room,
            false => supplier.until,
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
    /// Whether the supplier would not send the rest within this time if it goes on as before. Somebody
    /// else has a turn then. If there is nobody, it goes on.
    pub fn is_too_slow(&self, left_ms: u64, flow: &Flow, now: u64) -> bool {
        self.supplier.as_ref().is_some_and(|supplier| {
            let here = self.part(supplier.link).map_or(0, Part::len);
            let missing = (self.size() - here) as u64;
            let known = |since: u64| now.saturating_sub(since) >= SPEED_KNOWN_AFTER_MS;
            // It may become faster, unless even the room which it was given long ago is not used up.
            let growing =
                flow.is_growing() && !supplier.given.front().is_some_and(|(_, at, _)| known(*at));
            let sending = supplier.first.filter(|first| known(*first));
            !growing
                && sending
                    .is_some_and(|first| missing * (now - first) > supplier.received * left_ms)
        })
    }
}
#[cfg(test)]
mod tests;
