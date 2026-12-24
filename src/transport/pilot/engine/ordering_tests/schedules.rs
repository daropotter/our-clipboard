//! Many random schedules of the rule in [`turns`](super::super::super::turns): one honest member with
//! enough time among others which are honest but unlucky, or are not honest at all. Device 1 is the
//! receiver and runs the real session; devices 2 to 5 are simulated, each on a connection of its own which
//! carries one thing after the other. Each schedule begins with new connections and follows from its number
//! alone. If one fails, run it alone with that number. What the rule promises is computed before it runs.
use super::passing::*;
use super::pieces::*;
use super::several::*;
use super::*;
use crate::transport::{
    chunks::{CHUNK_BYTES, Fetch, MAX_REQUESTS, Room},
    offer::Offer,
    pilot::{transfer::Supply, turns::TURN_MS},
};
use std::collections::VecDeque;

const TICK_MS: u64 = 100;
const TTL_MS: u32 = 30_000;
/// What a retained clock sample leaves of it, for a text which is three seconds old.
const VALID_MS: u64 = 24_000;
/// More of them were tried while the rule was made. These take some seconds.
const SCHEDULES: u64 = 60;

/// The same numbers for the same schedule on every computer.
struct Dice(u64);
impl Dice {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % limit
    }
    fn between(&mut self, least: u64, most: u64) -> u64 {
        least + self.below(most - least + 1)
    }
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Role {
    /// Has the text, sends it at a steady rate and loses its connection once at most.
    Steady,
    /// Has the text as well, but stops for a while or loses its connection now and then.
    Unlucky,
    /// The device which has made the text. It sends it until it stops for good.
    Source,
    /// Does something else each time it is asked, or the same one again and again.
    Liar,
}
/// What a member does while it has a turn.
#[derive(Clone, Copy, Debug)]
enum Way {
    /// All of what it has at its rate.
    Sends,
    /// Something at first, and then one byte before each time it would be left for having stopped.
    Drips,
    Silent,
    /// As much as it is given room for.
    Hurries,
    /// A piece which has no place there.
    Breaks,
    Ends,
    /// One byte more than anybody had, and then it ends.
    Adds,
}
struct Member {
    seed: u8,
    role: Role,
    input: Taken,
    peer: PublicPeer,
    /// What it sends.
    wire: Vec<u8>,
    /// Bytes which its connection carries in a millisecond, and how much later they arrive.
    rate: usize,
    later_ms: u64,
    /// What is on its way, and when it arrives. The connection is used until then.
    pipe: VecDeque<(u64, Frame)>,
    used: u64,
    offers_at: u64,
    away_until: u64,
    /// When the source stops for good.
    ends_at: u64,
    /// What an honest one is sending, and how much it has sent on this connection.
    supply: Option<Supply>,
    sent: usize,
    /// What a liar is asked for.
    number: u32,
    at: usize,
    until: usize,
    ticks: u64,
    way: Way,
    /// What it always does.
    habit: Option<Way>,
    /// In so many ticks it still offers something false before it offers the text again.
    falsely: u64,
    false_ones: u64,
    /// How much of its text has come.
    here: usize,
    requests: usize,
    closed: bool,
}
impl Member {
    fn new(seed: u8, input: Taken, peer: PublicPeer) -> Self {
        Self {
            seed,
            role: Role::Steady,
            input,
            peer,
            wire: Vec::new(),
            rate: 1,
            later_ms: 0,
            pipe: VecDeque::new(),
            used: 0,
            offers_at: 0,
            away_until: 0,
            ends_at: u64::MAX,
            supply: None,
            sent: 0,
            number: 0,
            at: 0,
            until: 0,
            ticks: 0,
            way: Way::Sends,
            habit: None,
            falsely: 0,
            false_ones: 0,
            here: 0,
            requests: 0,
            closed: false,
        }
    }
    /// Nothing of the last connection is left.
    fn is_connected(&mut self, input: Taken) {
        (self.input, self.closed) = (input, false);
        self.pipe.clear();
        (self.used, self.sent, self.number, self.supply) = (0, 0, 0, None);
    }
    fn puts(&mut self, frame: Frame, now: u64) {
        self.used = self.used.max(now) + (frame.1.len() / self.rate) as u64;
        self.pipe.push_back((self.used + self.later_ms, frame));
    }
    /// Nothing arrives for so long.
    fn stops(&mut self, for_ms: u64, now: u64) {
        self.used = self.used.max(now) + for_ms;
        self.pipe.iter_mut().for_each(|(at, _)| *at += for_ms);
    }
    fn hears(&mut self, frames: &[Frame], asked_for: &[u8; 32], now: u64, dice: &mut Dice) {
        for (kind, bytes) in frames {
            if *kind == Kind::Fetch {
                let fetch = Fetch::from_wire(bytes).unwrap();
                if fetch.hash != *asked_for {
                    // It has nothing like that.
                    self.puts(end(fetch.number), now);
                    continue;
                }
                self.requests += 1;
                match self.role {
                    Role::Liar => self.is_asked(&fetch, dice),
                    Role::Source if now >= self.ends_at => {}
                    _ => {
                        let left = 2 * self.wire.len() - self.sent;
                        let supply = Supply::start(&fetch, &self.wire, left);
                        let (from, here) = (supply.next(), self.here);
                        assert!(
                            from >= here,
                            "{here} bytes had come, and it starts at {from}"
                        );
                        self.supply = Some(supply);
                    }
                }
            } else if *kind == Kind::Room {
                let room = Room::from_wire(bytes).unwrap();
                if room.number == self.number {
                    self.until = self.until.max(room.until as usize);
                }
                if let Some(supply) = &mut self.supply {
                    supply.give(room);
                }
            }
        }
    }
    /// A liar can also go on where somebody else has stopped, whatever that is.
    fn is_asked(&mut self, fetch: &Fetch, dice: &mut Dice) {
        let parts = fetch.parts.iter().map(|(length, _)| *length as usize);
        self.at = parts.max().unwrap_or(0);
        self.until = self.at + fetch.room as usize;
        (self.number, self.ticks) = (fetch.number, 0);
        self.way = self.habit.unwrap_or(match dice.below(9) {
            0 => Way::Sends,
            1..=3 => Way::Drips,
            4 => Way::Silent,
            5 => Way::Hurries,
            6 => Way::Breaks,
            7 => Way::Ends,
            _ => Way::Adds,
        });
    }
    /// Everything for which there is room goes to the connection at once.
    fn sends(&mut self, now: u64, dice: &mut Dice) {
        if let Some(mut supply) = self.supply.take() {
            while supply.has_room() && supply.next() < self.wire.len() {
                let (piece, end) = supply.piece(&self.wire);
                self.sent += end - supply.next();
                supply.sent(end);
                self.puts((Kind::Chunk, piece), now);
            }
            if supply.next() == self.wire.len() {
                return;
            }
            match supply.is_used_up() {
                true => self.puts(end(supply.number), now),
                false => self.supply = Some(supply),
            }
        }
        if self.number == 0 {
            return;
        }
        self.ticks += 1;
        let in_tick = self.rate * TICK_MS as usize;
        let count = match self.way {
            Way::Sends => in_tick,
            Way::Drips if self.ticks < 4 => in_tick,
            Way::Drips => usize::from(self.ticks.is_multiple_of(29)),
            Way::Silent => 0,
            Way::Hurries => self.wire.len(),
            Way::Breaks if self.ticks == dice.between(1, 20) => {
                return self.puts(piece(self.number, self.at + 1, b"rubbish"), now);
            }
            Way::Breaks => in_tick,
            Way::Ends | Way::Adds if self.ticks > 1 => {
                let number = std::mem::take(&mut self.number);
                return self.puts(end(number), now);
            }
            Way::Ends => 0,
            Way::Adds => 1,
        };
        let to = (self.at + count).min(self.until).min(self.wire.len());
        while self.at < to {
            let next = to.min(self.at + CHUNK_BYTES);
            self.puts(piece(self.number, self.at, &self.wire[self.at..next]), now);
            self.at = next;
        }
    }
}
impl Steps<'_, '_> {
    /// One round of the session, and what it says to each member.
    fn hears_all(&mut self, ends: &mut [Member]) -> Vec<Vec<Frame>> {
        self.maintains();
        self.session.send(wire::now().unwrap()).unwrap();
        let heard = ends.iter_mut().map(|end| {
            let mut said = Vec::new();
            let at = self.at(end.seed);
            if self.session.peers.channels[at].link.is_none() {
                return said;
            }
            let until = Instant::now() + WAIT;
            let refuses = self.link(end.seed).refuses.take();
            while self.link(end.seed).waits()
                || !self.link(end.seed).queue(Kind::Ready, vec![1]).unwrap()
            {
                assert!(Instant::now() < until, "no room");
                thread::sleep(Duration::from_micros(50));
            }
            self.link(end.seed).refuses.set(refuses);
            loop {
                match wire::read_frame(&mut end.input, Version::Second).unwrap() {
                    (Kind::Ready, _) => return said,
                    frame => said.push(frame),
                }
            }
        });
        heard.collect()
    }
    /// The member is on a new connection.
    fn returns(&mut self, end: &mut Member) {
        let input = self.meets(members_up_to(5), end.seed, end.peer);
        end.is_connected(Taken::from(input));
        self.hands(end, able()).unwrap();
    }
    /// What this device answers has left before the next frame comes. Else it would depend on the thread
    /// which writes whether there is room for another answer.
    fn hands(&mut self, end: &Member, frame: Frame) -> Result<()> {
        self.gives(end.seed, frame)?;
        let until = Instant::now() + WAIT;
        while self.link(end.seed).waits() {
            assert!(Instant::now() < until, "no room");
            thread::sleep(Duration::from_micros(50));
        }
        Ok(())
    }
    /// A clock probe of each of them, which has taken no time.
    fn knows_all_clocks(&mut self, peers: &[(u8, PublicPeer)]) {
        for (seed, peer) in peers {
            let now = wire::now().unwrap();
            let probe = self.session.protocol.start_probe(peer).unwrap();
            let reply = ClockReply::sign(probe.request(), &process(*seed).identity, now, now);
            let sample = self
                .session
                .protocol
                .finish_probe(probe, &reply.unwrap(), peer);
            self.source(*seed).estimate = Some(sample.unwrap().retainable());
        }
    }
}

/// How much of a turn brings nothing: a round trip until it begins, and what is on its way when it ends.
fn lost_ms(end: &Member) -> u64 {
    2 * end.later_ms + 400
}
/// Until when the text has come by the rule, whatever the others do: see
/// [`turns`](super::super::super::turns).
fn promise(steady: &Member, ends: &[Member], needs: u64, loses_link: Option<u64>) -> u64 {
    let others = ends.iter().filter(|end| end.offers_at < u64::MAX).count() as u64 - 1;
    let lost = lost_ms(steady);
    // Some round trips pass until the window is as large as the connection needs it.
    let needs = needs + 3 * (steady.later_ms + 2 * TICK_MS);
    let mut turns = needs.div_ceil(TURN_MS - lost);
    let mut until = steady.offers_at + needs + 500;
    if let Some(away) = loses_link {
        // That ends its turn early, and does not count against it otherwise.
        until += away;
        turns += 1;
    }
    until += turns * (lost + others * (TURN_MS + 2 * TICK_MS));
    // The first window of a very slow connection takes longer than a turn.
    until += ((8 * 4 * 1024 / steady.rate) as u64).saturating_sub(TURN_MS - lost);
    // Nobody interrupts the source while it is in time and goes on.
    let source = ends
        .iter()
        .find(|end| end.role == Role::Source && end.offers_at < u64::MAX);
    until += source.map_or(0, |source| {
        let own = (source.wire.len() / source.rate) as u64 + 2 * lost_ms(source);
        let own = match own {
            // That is plain as soon as its speed is known.
            _ if own > 3 * VALID_MS / 2 => 3 * TURN_MS,
            _ => own,
        };
        own.min((source.ends_at - source.offers_at).saturating_add(TURN_MS))
    });
    until
}

/// Returns how many others took part, if the rule has promised that the text comes.
fn schedule(
    steps: &mut Steps,
    ends: &mut [Member],
    peers: &[(u8, PublicPeer)],
    number: u64,
) -> Option<u64> {
    let mut dice = Dice(number.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    for end in ends.iter_mut() {
        if !end.closed {
            steps.loses(end.seed);
        }
        steps.returns(end);
    }
    steps.knows_all_clocks(peers);
    // In a quarter of them the honest one has a slow connection, and it is alone with a single other one.
    let slow = dice.below(4) == 0;
    // One which is linked in half of the others. Else it is device 5, which is away.
    let source_linked = !slow && dice.below(2) == 0;
    let source = peers.iter().find(|(seed, _)| *seed == 5).unwrap();
    let (rate, size) = match slow {
        true => {
            let rate = dice.between(11, 31) as usize;
            (
                rate,
                (rate * dice.between(5_000, 9_000) as usize).max(70_000),
            )
        }
        false => {
            let size = dice.between(100_000, 700_000) as usize;
            (size.div_ceil(dice.between(800, 5_000) as usize), size)
        }
    };
    let event = steps.made_by(source.1, 5, 100 * number + 1, &text_for(size));
    let (wire, offered) = (event.to_wire(), offer(&event));
    let hash = Offer::of(&event).hash;
    // At least one is honest and steady.
    let steady = dice.below(3) as usize;
    // The source comes in addition if it is linked.
    let others = match (slow, source_linked) {
        (true, _) => 1,
        (_, true) => dice.between(1, 2),
        _ => 2,
    };
    for (i, end) in ends.iter_mut().enumerate() {
        let is_source = end.seed == 5;
        let takes_part = match is_source {
            true => source_linked,
            false => (i + 3 - steady) % 3 <= others as usize,
        };
        end.role = match dice.below(3) {
            _ if i == steady => Role::Steady,
            _ if is_source => Role::Source,
            0 => Role::Unlucky,
            _ => Role::Liar,
        };
        end.wire = wire.clone();
        if end.role == Role::Liar {
            let wrong = dice.below(size as u64) as usize;
            end.wire[wrong..].fill(b'x');
        }
        end.rate = match end.role {
            Role::Steady => rate,
            _ => dice.between(5, size as u64 / 500) as usize,
        };
        end.later_ms = dice.between(0, if slow { 50 } else { 300 });
        end.offers_at = match takes_part {
            true => dice.between(0, if slow { 5 } else { 40 }) * TICK_MS,
            false => u64::MAX,
        };
        end.ends_at = match is_source && dice.below(3) > 0 {
            true => end.offers_at.saturating_add(dice.between(0, 80) * TICK_MS),
            false => u64::MAX,
        };
        end.habit = match dice.below(4) {
            0 => Some(Way::Adds),
            1 => Some(Way::Silent),
            _ => None,
        };
        (end.away_until, end.requests, end.here) = (0, 0, 0);
        (end.falsely, end.false_ones) = (0, 0);
    }
    if !source_linked {
        steps.loses(5);
        (ends[3].closed, ends[3].away_until) = (true, u64::MAX);
    }
    let others = ends.iter().filter(|end| end.offers_at < u64::MAX).count() as u64 - 1;
    let loses_link = (!slow && dice.below(2) == 0).then(|| dice.between(3, 10) * TICK_MS);
    let lost_at = ends[steady].offers_at + dice.between(1, 80) * TICK_MS;
    let needs = (wire.len() / rate) as u64;
    let bound = promise(&ends[steady], ends, needs, loses_link);
    let mut took = None;
    for now in (0..u64::from(TTL_MS)).step_by(TICK_MS as usize) {
        for end in ends.iter_mut() {
            if now < end.offers_at || (end.closed && now < end.away_until) {
                continue;
            }
            if end.offers_at == now || end.closed {
                if end.closed {
                    steps.returns(end);
                }
                steps.hands(end, offered.clone()).unwrap();
                continue;
            }
            let away = match end.role {
                Role::Steady => loses_link.filter(|_| now == lost_at),
                Role::Source => {
                    if now == end.ends_at {
                        end.supply = None;
                        end.pipe.clear();
                    }
                    let too = now == end.ends_at && dice.below(2) == 0;
                    too.then(|| dice.between(3, 30) * TICK_MS)
                }
                // Something happens about every four seconds.
                _ if dice.below(40) == 0 => match dice.below(4) {
                    0 => Some(dice.between(3, 30) * TICK_MS),
                    1 => {
                        end.stops(dice.between(5, 50) * TICK_MS, now);
                        None
                    }
                    2 if end.role == Role::Liar => {
                        end.falsely = dice.between(1, 12);
                        None
                    }
                    // Takes nothing from its connection for a while.
                    3 if end.role == Role::Liar => {
                        let refuses = &steps.link(end.seed).refuses;
                        refuses.set(if refuses.get() == 0 { u32::MAX } else { 0 });
                        None
                    }
                    _ => {
                        steps.hands(end, offered.clone()).unwrap();
                        None
                    }
                },
                _ => None,
            };
            if let Some(away) = away {
                steps.loses(end.seed);
                (end.closed, end.away_until) = (true, now + away);
                continue;
            }
            if end.falsely > 0 {
                end.falsely -= 1;
                end.false_ones += 1;
                let clock = 100 * number + 1 + end.false_ones % 98;
                let false_one = Offer {
                    sequence: clock,
                    lamport: clock,
                    hash: [clock as u8; 32],
                    ..Offer::of(&event)
                };
                let false_one = (Kind::Offer, false_one.to_wire());
                steps.hands(end, false_one).unwrap();
                if end.falsely == 0 {
                    // Not in the same round, or nobody would ask for the false one.
                    end.offers_at = now + TICK_MS;
                }
            }
            end.sends(now, &mut dice);
            while let Some((_, frame)) = end.pipe.pop_front_if(|(at, _)| *at <= now) {
                if steps.hands(end, frame).is_err() {
                    let blamed = end.role == Role::Liar;
                    assert!(blamed, "schedule {number}: an honest one is blamed");
                    (end.closed, end.away_until) = (true, now + dice.between(5, 50) * TICK_MS);
                    break;
                }
            }
        }
        for end in ends.iter_mut() {
            end.here = end.here.max(steps.has_from(end.seed));
        }
        let heard = steps.hears_all(ends);
        let is_fetch = |(kind, bytes): &Frame| {
            *kind == Kind::Fetch && Fetch::from_wire(bytes).unwrap().hash == hash
        };
        let asked = heard.iter().position(|frames| frames.iter().any(is_fetch));
        for (i, (end, frames)) in ends.iter_mut().zip(heard).enumerate() {
            if end.closed {
                continue;
            }
            end.hears(&frames, &hash, now, &mut dice);
            // It takes away its part while somebody else is about to go on with that.
            let habit = matches!(end.habit, Some(Way::Adds));
            if end.role == Role::Liar && habit && asked.is_some_and(|asked| asked != i) {
                end.falsely = end.falsely.max(1);
            }
        }
        // The limits, whatever anybody does.
        let downloads = &steps.session.downloads;
        let parts: usize = downloads.iter().map(|d| d.parts()).sum();
        let left: usize = downloads.iter().map(|d| d.left_parts()).sum();
        assert!(parts - left <= 4 && left <= 4, "schedule {number}");
        assert!(downloads.len() <= 4, "schedule {number}");
        assert!(steps.session.turns.len() <= 32, "schedule {number}");
        let applied = steps.is_applied();
        if !applied.is_empty() {
            took = Some(now);
            break;
        }
        pass(TICK_MS);
    }
    let what = format!(
        "schedule {number}: {:?}, needs {needs} ms from {} ms on, {others} others, {rate} bytes/ms",
        ends.iter()
            .map(|end| (end.role, end.habit, end.offers_at))
            .collect::<Vec<_>>(),
        ends[steady].offers_at,
    );
    // Without enough time there is no promise, but nothing may hang either.
    if bound < VALID_MS {
        let took = took.unwrap_or_else(|| panic!("never applied, promised {bound}: {what}"));
        assert!(took <= bound, "{took} ms instead of {bound}: {what}");
    }
    for end in ends.iter() {
        assert!(end.requests <= 2 * usize::from(MAX_REQUESTS), "{what}");
    }
    // Everything ends with the TTL at the latest.
    pass(u64::from(TTL_MS));
    steps.hears_all(ends);
    assert!(steps.session.downloads.is_empty(), "{what}");
    assert_eq!(steps.session.turns.len(), 0, "{what}");
    (bound < VALID_MS).then_some(others)
}
#[test]
fn an_honest_member_with_enough_time_always_gets_its_text_through() {
    let _alone = alone();
    Steps::run_for(TTL_MS, members_up_to(5), Version::Second, |steps, b, c| {
        pass(5_000);
        let mut ends: Vec<_> = (2..=5)
            .map(|seed| {
                let peer = match seed {
                    2 => b.protocol.own(),
                    3 => c.protocol.own(),
                    _ => process(seed).public(),
                };
                if seed <= 3 {
                    steps.loses(seed);
                }
                let input = Taken::from(steps.meets(members_up_to(5), seed, peer));
                Member::new(seed, input, peer)
            })
            .collect();
        let peers: Vec<_> = ends.iter().map(|end| (end.seed, end.peer)).collect();
        let mut promised = [0; 4];
        for number in 0..SCHEDULES {
            if let Some(others) = schedule(steps, &mut ends, &peers, number) {
                promised[others as usize] += 1;
            }
        }
        eprintln!("With so many others, from none to three: {promised:?}");
        assert!(promised[1] > SCHEDULES / 10 && promised[2] > SCHEDULES / 10);
    });
}
