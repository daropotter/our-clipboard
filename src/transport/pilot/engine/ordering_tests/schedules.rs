//! Many random schedules of the rule in [`turns`](super::super::super::turns): one honest member with
//! enough time among others which are honest but unlucky, or are not honest at all. Device 1 is the
//! receiver and runs the real session; devices 2 to 5 are simulated. Each schedule follows from its number
//! alone. If one fails, run it alone with that number.
use super::passing::*;
use super::pieces::*;
use super::several::*;
use super::*;
use crate::transport::{
    chunks::{CHUNK_BYTES, Fetch, MAX_REQUESTS, Room, hash_of},
    offer::Offer,
    pilot::turns::TURN_MS,
};

const TICK_MS: u64 = 100;
const TTL_MS: u32 = 30_000;
/// What a retained clock sample leaves of it, for a text which is three seconds old.
const VALID_MS: u64 = 24_000;
/// More of them were tried while the rule was made. These take some seconds.
const SCHEDULES: u64 = 40;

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
    /// Does something else each time it is asked.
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
}
struct Member {
    seed: u8,
    role: Role,
    input: Taken,
    peer: PublicPeer,
    /// What it sends.
    wire: Vec<u8>,
    /// Bytes in each tick.
    rate: usize,
    offers_at: u64,
    away_until: u64,
    stops_until: u64,
    number: u32,
    at: usize,
    until: usize,
    /// How much of its text has come.
    here: usize,
    ticks: u64,
    way: Way,
    requests: usize,
    closed: bool,
}
impl Member {
    fn hears(&mut self, frames: &[Frame], dice: &mut Dice) {
        for (kind, bytes) in frames {
            if *kind == Kind::Fetch {
                let fetch = Fetch::from_wire(bytes).unwrap();
                let parts = fetch.parts.iter().filter(|(length, hash)| {
                    let length = *length as usize;
                    hash_of(&self.wire[..length]) == *hash
                        // One which sends rubbish can also go on where somebody else has stopped.
                        || (self.role == Role::Liar && length > self.at)
                });
                let from = parts.map(|(length, _)| *length as usize).max().unwrap_or(0);
                let kept = self.role == Role::Liar || from >= self.here;
                assert!(
                    kept,
                    "{} bytes had come, and it starts at {from}",
                    self.here
                );
                self.at = from;
                self.until = from + fetch.room as usize;
                (self.number, self.ticks) = (fetch.number, 0);
                self.requests += 1;
                self.way = match (self.role, dice.below(8)) {
                    (Role::Steady | Role::Unlucky, _) | (_, 0) => Way::Sends,
                    (_, 1..=3) => Way::Drips,
                    (_, 4) => Way::Silent,
                    (_, 5) => Way::Hurries,
                    (_, 6) => Way::Breaks,
                    _ => Way::Ends,
                };
            } else if *kind == Kind::Room {
                let room = Room::from_wire(bytes).unwrap();
                if room.number == self.number {
                    self.until = self.until.max(room.until as usize);
                }
            }
        }
    }
    /// What it sends in this tick.
    fn frames(&mut self, dice: &mut Dice) -> Vec<Frame> {
        if self.number == 0 {
            return Vec::new();
        }
        self.ticks += 1;
        let count = match self.way {
            Way::Sends => self.rate,
            Way::Drips if self.ticks < 4 => self.rate,
            Way::Drips => usize::from(self.ticks.is_multiple_of(29)),
            Way::Silent => 0,
            Way::Hurries => self.wire.len(),
            Way::Breaks if self.ticks == dice.between(1, 20) => {
                return vec![piece(self.number, self.at + 1, b"rubbish")];
            }
            Way::Breaks => self.rate,
            Way::Ends => {
                let number = std::mem::take(&mut self.number);
                return vec![end(number)];
            }
        };
        let to = (self.at + count).min(self.until).min(self.wire.len());
        let mut frames = Vec::new();
        while self.at < to {
            let next = to.min(self.at + CHUNK_BYTES);
            frames.push(piece(self.number, self.at, &self.wire[self.at..next]));
            self.at = next;
        }
        frames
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
    /// The member is on a new connection and offers this.
    fn returns(&mut self, end: &mut Member, offer: &Frame) {
        end.input = Taken::from(self.meets(members_up_to(5), end.seed, end.peer));
        (end.number, end.closed) = (0, false);
        self.gives(end.seed, able()).unwrap();
        self.gives(end.seed, offer.clone()).unwrap();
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

/// Returns how many others took part, if the rule has promised that the text comes.
fn schedule(
    steps: &mut Steps,
    ends: &mut [Member],
    peers: &[(u8, PublicPeer)],
    number: u64,
) -> Option<u64> {
    let mut dice = Dice(number.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    steps.knows_all_clocks(peers);
    // One which is linked in half of them. Else it is device 5, which is away.
    let source_linked = dice.below(2) == 0;
    let source = peers.iter().find(|(seed, _)| *seed == 5).unwrap();
    let ticks = dice.between(8, 50);
    let size = dice.between(100_000, 700_000) as usize;
    let event = steps.made_by(source.1, 5, 10 * number + 1, &text_for(size));
    let (wire, offered) = (event.to_wire(), offer(&event));
    // At least one is honest and steady.
    let steady = dice.below(3) as usize;
    let others = dice.between(1, 2);
    for (i, end) in ends.iter_mut().enumerate() {
        let is_source = end.seed == 5;
        let takes_part = i == steady || (i < 3 && (i + 3 - steady) % 3 <= others as usize);
        let takes_part = takes_part || (is_source && source_linked);
        end.role = match dice.below(3) {
            _ if i == steady => Role::Steady,
            _ if is_source => Role::Unlucky,
            0 => Role::Unlucky,
            _ => Role::Liar,
        };
        end.wire = wire.clone();
        if end.role == Role::Liar {
            let wrong = dice.below(size as u64) as usize;
            end.wire[wrong..].fill(b'x');
        }
        end.rate = match end.role {
            Role::Steady => size.div_ceil(ticks as usize),
            _ => dice.between(500, size as u64 / 5) as usize,
        };
        let late = dice.between(0, 40) * TICK_MS;
        end.offers_at = if takes_part { late } else { u64::MAX };
        (end.away_until, end.stops_until, end.requests) = (0, 0, 0);
        (end.number, end.at, end.until, end.here) = (0, 0, 0, 0);
        if !end.closed {
            steps.link(end.seed).refuses.set(0);
        }
    }
    if !source_linked && !ends[3].closed {
        steps.loses(5);
        ends[3].closed = true;
    }
    let taking_part = ends.iter().filter(|end| end.offers_at < u64::MAX).count() as u64;
    let others = taking_part - 1;
    // The rule. Each turn also has to begin, and this test only looks every 100 ms.
    let needs = ticks * TICK_MS;
    let turns = needs.div_ceil(TURN_MS) * others + 1;
    let mut bound = ends[steady].offers_at + needs + others * (needs + TURN_MS);
    bound += turns * 300 + 1_000;
    // A lost connection ends its turn early, and does not count against it otherwise.
    let lost_at = match dice.below(2) {
        0 => ends[steady].offers_at + dice.between(1, 80) * TICK_MS,
        _ => u64::MAX,
    };
    let away = dice.between(3, 10) * TICK_MS;
    if lost_at < u64::MAX {
        bound += away + (others + 1) * (TURN_MS + 300);
    }
    let (mut took, mut held) = (None, 0);
    for now in (0..u64::from(TTL_MS)).step_by(TICK_MS as usize) {
        for end in ends.iter_mut() {
            if now < end.offers_at {
                continue;
            }
            if end.offers_at == now || (end.closed && now >= end.away_until) {
                match end.closed {
                    true => steps.returns(end, &offered),
                    false => steps.gives(end.seed, offered.clone()).unwrap(),
                }
                continue;
            }
            if end.closed {
                continue;
            }
            if end.role == Role::Steady && now == lost_at {
                steps.loses(end.seed);
                (end.closed, end.away_until) = (true, now + away);
                continue;
            }
            // Something happens about every four seconds.
            if end.role != Role::Steady && dice.below(40) == 0 {
                match dice.below(4) {
                    0 => {
                        steps.loses(end.seed);
                        end.closed = true;
                        end.away_until = now + dice.between(3, 30) * TICK_MS;
                        continue;
                    }
                    1 => end.stops_until = now + dice.between(5, 50) * TICK_MS,
                    // Offers it again, or something else and then this.
                    2 if end.role == Role::Liar => {
                        let clock = 10 * number + dice.between(2, 9);
                        let false_one = Offer {
                            sequence: clock,
                            lamport: clock,
                            ..Offer::of(&event)
                        };
                        let false_one = (Kind::Offer, false_one.to_wire());
                        steps.gives(end.seed, false_one).unwrap();
                        steps.gives(end.seed, offered.clone()).unwrap();
                    }
                    // Takes nothing from its connection for a while.
                    3 if end.role == Role::Liar => {
                        let refuses = &steps.link(end.seed).refuses;
                        refuses.set(if refuses.get() == 0 { u32::MAX } else { 0 });
                    }
                    _ => steps.gives(end.seed, offered.clone()).unwrap(),
                }
            }
            if now < end.stops_until {
                continue;
            }
            for frame in end.frames(&mut dice) {
                if steps.gives(end.seed, frame).is_err() {
                    assert_eq!(
                        end.role,
                        Role::Liar,
                        "schedule {number}: an honest one is blamed"
                    );
                    end.closed = true;
                    end.away_until = now + dice.between(5, 50) * TICK_MS;
                    break;
                }
            }
        }
        for end in ends.iter_mut() {
            end.here = end.here.max(steps.has_from(end.seed));
        }
        let heard = steps.hears_all(ends);
        for (end, frames) in ends.iter_mut().zip(heard) {
            if !end.closed {
                end.hears(&frames, &mut dice);
            }
        }
        let downloads = steps.session.downloads.iter();
        let mut of_it = downloads.filter(|d| d.offer == Offer::of(&event));
        let supplier = of_it.next().and_then(|d| d.supplier());
        if supplier == Some(steps.session.peers.channels[steps.at(5)].id) {
            held += TICK_MS;
        }
        // The limits, whatever anybody does.
        let downloads = &steps.session.downloads;
        let parts: usize = downloads.iter().map(|download| download.parts()).sum();
        assert!(parts <= 4 && downloads.len() <= 4, "schedule {number}");
        assert!(steps.session.turns.len() <= 32, "schedule {number}");
        let applied = steps.is_applied();
        if !applied.is_empty() {
            took = Some(now);
            break;
        }
        pass(TICK_MS);
    }
    let what = format!(
        "schedule {number}: {:?}, needs {needs} ms from {} ms on, {others} others",
        ends.iter()
            .map(|end| (end.role, end.offers_at))
            .collect::<Vec<_>>(),
        ends[steady].offers_at,
    );
    // The source is not left for others while it seems to be in time, so that comes in addition.
    // Without enough time there is no promise, but nothing may hang either.
    let bound = bound + held;
    if bound < VALID_MS {
        let took = took.unwrap_or_else(|| panic!("never applied: {what}"));
        assert!(took <= bound, "{took} ms instead of {bound}: {what}");
    }
    for end in ends.iter() {
        assert!(end.requests <= usize::from(MAX_REQUESTS), "{what}");
    }
    // Everything ends with the TTL at the latest.
    pass(u64::from(TTL_MS));
    steps.hears_all(ends);
    assert!(steps.session.downloads.is_empty(), "{what}");
    assert_eq!(steps.session.turns.len(), 0, "{what}");
    for end in ends.iter_mut().filter(|end| end.closed && end.seed != 5) {
        steps.returns(end, &offered);
    }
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
                steps.gives(seed, able()).unwrap();
                Member {
                    seed,
                    role: Role::Steady,
                    input,
                    peer,
                    wire: Vec::new(),
                    rate: 0,
                    offers_at: 0,
                    away_until: 0,
                    stops_until: 0,
                    number: 0,
                    at: 0,
                    until: 0,
                    here: 0,
                    ticks: 0,
                    way: Way::Sends,
                    requests: 0,
                    closed: false,
                }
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
