//! Who sends a long text, and for how long. This is the whole rule:
//!
//! 1. One member sends it at a time. Only who has offered exactly this text, and whose connection takes a
//!    message at this moment, can be asked for it.
//! 2. Whoever was asked is not left within [`TURN_MS`], unless its connection ends or it says that it
//!    sends no more. After that it is left as soon as somebody else can be asked. If there is nobody, it
//!    goes on.
//! 3. For the source of the text that time starts again with each piece which comes from it. So it is
//!    only left if it has stopped, or if it is plainly too slow to be in time.
//! 4. The next one is who has had its last turn the longest time ago. Who had none goes first, and of
//!    several of them the source.
//!
//! That does not end with a connection, with another offer in between or with what is here of the text.
//! And nobody can spoil what somebody else has sent: see [`Download`](super::download::Download).
//!
//! It follows that a member whose connection needs N milliseconds for the text has sent all of it after
//!
//! ```text
//! (m + 1) * N + m * TURN_MS
//! ```
//!
//! at the latest, if m others have offered it and never send anything right: for each of its own turns
//! it waits for one turn of each of them. That is 2 N + 3 s for one and 3 N + 6 s for two of them. Each
//! turn also takes a round trip until its first piece comes, and what is still on its way when it ends is
//! lost. That is a small part of a turn, since the [`Flow`](super::flow::Flow) begins with less for who
//! takes turns and learns from one which has ended too early.
//!
//! This bound does not hold on slow connections with round trips of about 600 ms and more. There most of
//! each turn passes until the window has grown, so it can take several times as long, and the text can miss
//! its TTL.
//!
//! An honest source alone takes N, since nobody interrupts it. One which is not honest can take longer
//! turns than others by looking as if it were in time, but only with a text of its own.
//!
//! `ordering_tests::schedules` tries this with many random schedules.
use super::link::LinkId;
use crate::{
    membership::exchange::MAX_TTL_MS,
    transport::{chunks::MAX_REQUESTS, offer::Offer},
};

pub(super) const TURN_MS: u64 = 3_000;
/// Nobody runs out of requests who has used all of its turns.
const _: () = assert!(MAX_REQUESTS as u64 > MAX_TTL_MS as u64 / TURN_MS + 1);
/// How many texts are remembered for each connection.
const MAX_TEXTS: usize = 8;

struct Turn {
    link: LinkId,
    offer: Offer,
    asks: u8,
    /// When its last turn has ended.
    ended: u64,
    until: u64,
}
/// The turns which members had with each text, until its TTL has passed.
#[derive(Default)]
pub(super) struct Turns {
    turns: Vec<Turn>,
    /// When the last turn had ended which is not remembered any more, for each connection. Else a member
    /// could offer other texts until its turns are forgotten, and then go first again.
    forgotten: Vec<(LinkId, u64)>,
}
impl Turns {
    fn find(&self, link: LinkId, offer: &Offer) -> Option<&Turn> {
        let mut turns = self.turns.iter();
        turns.find(|turn| turn.link == link && turn.offer == *offer)
    }
    /// Zero if it had none.
    pub fn last(&self, link: LinkId, offer: &Offer) -> u64 {
        let forgotten = self.forgotten.iter().find(|(of, _)| *of == link);
        let forgotten = forgotten.map_or(0, |(_, ended)| *ended);
        self.find(link, offer).map_or(forgotten, |turn| turn.ended)
    }
    /// It was not asked for this text too often.
    pub fn may_ask(&self, link: LinkId, offer: &Offer) -> bool {
        let turn = self.find(link, offer);
        turn.is_none_or(|turn| turn.asks < MAX_REQUESTS)
    }
    pub fn asked(&mut self, link: LinkId, offer: &Offer, now: u64, ttl_ms: u32) {
        let same = |turn: &Turn| turn.link == link && turn.offer == *offer;
        if self.turns.iter().any(same) {
            return;
        }
        let of_link = self.turns.iter().enumerate();
        let of_link = of_link.filter(|(_, turn)| turn.link == link);
        if of_link.clone().count() >= MAX_TEXTS
            && let Some((oldest, _)) = of_link.min_by_key(|(_, turn)| turn.ended)
        {
            self.forget(oldest);
        }
        let ended = self.last(link, offer);
        self.turns.push(Turn {
            link,
            offer: *offer,
            asks: 0,
            ended,
            until: now + u64::from(ttl_ms.min(offer.ttl_ms)),
        });
    }
    fn forget(&mut self, at: usize) {
        let Turn { link, ended, .. } = self.turns.remove(at);
        match self.forgotten.iter_mut().find(|(of, _)| *of == link) {
            Some((_, last)) => *last = (*last).max(ended),
            None => self.forgotten.push((link, ended)),
        }
    }
    /// Its turn is over, for whatever reason. Only that counts as one, and not each request.
    pub fn ended(&mut self, link: LinkId, offer: &Offer, now: u64) {
        let same = |turn: &&mut Turn| turn.link == link && turn.offer == *offer;
        if let Some(turn) = self.turns.iter_mut().find(same) {
            turn.ended = now;
            turn.asks = turn.asks.saturating_add(1);
        }
    }
    /// What it has sent was wrong.
    pub fn never_again(&mut self, link: LinkId, offer: &Offer) {
        let same = |turn: &&mut Turn| turn.link == link && turn.offer == *offer;
        if let Some(turn) = self.turns.iter_mut().find(same) {
            turn.asks = MAX_REQUESTS;
        }
    }
    /// A text which has expired is not needed any more, whatever is said about it.
    pub fn prune(&mut self, now: u64) {
        self.turns.retain(|turn| now < turn.until);
    }
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.turns.len()
    }
}
#[cfg(test)]
mod tests;
