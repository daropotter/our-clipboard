//! Members which send the same long text one after the other, honest ones and others: how long each of them
//! has its turn, and that nobody can spoil or keep back what somebody else sends. Device 1 is the receiver.
//! Time passes only as a test says.
use super::asking::of_four;
use super::fetching::*;
use super::passing::*;
use super::pieces::*;
use super::several::*;
use super::*;
use crate::transport::{
    chunks::{CHUNK_BYTES, Fetch, Room, hash_of},
    offer::Offer,
    pilot::turns::TURN_MS,
};

const TICK_MS: u64 = 100;
/// 5 Mbit/s.
const RATE: usize = 62_500;
/// Takes eight seconds.
const SIZE: usize = 5_000_000;
const NEEDS_MS: u64 = 8_000;

/// How much a member sends in the tick with this number since it was asked, or first asked.
type Pace<'a> = &'a dyn Fn(u64) -> usize;
/// Device `seed`, which answers requests like a real one, but maybe with something else, or slowly.
struct Sender<'a> {
    seed: u8,
    wire: Vec<u8>,
    pace: Pace<'a>,
    number: u32,
    at: usize,
    until: usize,
    ticks: u64,
    /// Whether that number starts again with each request.
    again: bool,
    /// How much of its text has come here. What it sent after its turn is not kept.
    here: usize,
    /// Where it has gone on each time it was asked, and how much had come before.
    asked: Vec<usize>,
    stopped: Vec<usize>,
}
impl<'a> Sender<'a> {
    fn new(seed: u8, wire: Vec<u8>, pace: Pace<'a>) -> Self {
        Self {
            seed,
            wire,
            pace,
            number: 0,
            at: 0,
            until: 0,
            ticks: 0,
            again: true,
            here: 0,
            asked: Vec::new(),
            stopped: Vec::new(),
        }
    }
    fn hears(&mut self, frames: Vec<Frame>) {
        for (kind, bytes) in frames {
            if kind == Kind::Fetch {
                let fetch = Fetch::from_wire(&bytes).unwrap();
                let same = |(length, hash): &&(u32, [u8; 32])| {
                    hash_of(&self.wire[..*length as usize]) == *hash
                };
                let parts = fetch.parts.iter().filter(same);
                self.stopped.push(self.here);
                self.at = parts.map(|(length, _)| *length as usize).max().unwrap_or(0);
                self.until = self.at + fetch.room as usize;
                self.number = fetch.number;
                if self.again {
                    self.ticks = 0;
                }
                self.asked.push(self.at);
            } else if kind == Kind::Room {
                let room = Room::from_wire(&bytes).unwrap();
                if room.number == self.number {
                    self.until = self.until.max(room.until as usize);
                }
            }
        }
    }
    fn sends(&mut self, steps: &mut Steps) {
        if self.number == 0 {
            return;
        }
        let end = (self.at + (self.pace)(self.ticks))
            .min(self.until)
            .min(self.wire.len());
        self.ticks += 1;
        while self.at < end {
            let to = end.min(self.at + CHUNK_BYTES);
            let piece = piece(self.number, self.at, &self.wire[self.at..to]);
            steps.gives(self.seed, piece).unwrap();
            self.at = to;
        }
        self.here = self.here.max(steps.has_from(self.seed));
    }
}
/// How long it takes until the text is applied, if it is within this time.
fn run(
    steps: &mut Steps,
    ends: &mut Ends,
    senders: &mut [Sender],
    limit_ms: u64,
    mut each: impl FnMut(&mut Steps, &mut Ends, &mut [Sender], u64),
) -> Option<u64> {
    for waited in (0..limit_ms).step_by(TICK_MS as usize) {
        each(steps, ends, senders, waited);
        for sender in senders.iter_mut() {
            let frames = ends.hears(steps, sender.seed);
            sender.hears(frames);
            sender.sends(steps);
        }
        if !steps.is_applied().is_empty() {
            return Some(waited);
        }
        pass(TICK_MS);
    }
    None
}
/// A lot at first and then as little as possible, so that it looks fast and never stops.
fn drips(tick: u64) -> usize {
    match tick {
        0..10 => 50_000,
        _ => usize::from(tick.is_multiple_of(29)),
    }
}
fn all(_: u64) -> usize {
    RATE
}
impl Steps<'_, '_> {
    /// How much is here of the text which this member sends.
    pub(super) fn has_from(&mut self, seed: u8) -> usize {
        let at = self.at(seed);
        let link = self.session.peers.channels[at].id;
        let downloads = self.session.downloads.iter();
        downloads.map(|d| d.text(link).len()).max().unwrap_or(0)
    }
}
impl Sender<'_> {
    /// Nothing of what an honest member has sent is asked for again.
    fn loses_nothing(&self) -> bool {
        let mut turns = self.asked.iter().zip(&self.stopped);
        turns.all(|(from, stopped)| from >= stopped)
    }
}
/// See the rule in [`turns`](super::super::super::turns). Each turn also has to begin.
fn bound(others: u64) -> u64 {
    (others + 1) * NEEDS_MS + others * TURN_MS + 500
}

/// The source is away. Device 3 is honest, and device 2 sends rubbish which only shows at the end.
#[test]
fn a_member_which_sends_rubbish_costs_no_more_than_the_time_of_its_turns() {
    let _alone = alone();
    for (first, reconnects) in [(3, false), (2, false), (2, true), (3, true)] {
        Steps::fetches(|steps, ends, away| {
            let event = steps.long_by(away, 1, SIZE);
            let rubbish = vec![7; SIZE];
            let mut senders = [
                Sender::new(2, rubbish, &drips),
                Sender::new(3, event.to_wire(), &all),
            ];
            steps.gives(first, offer(&event)).unwrap();
            let mut offered = false;
            let took = run(
                steps,
                ends,
                &mut senders,
                25_000,
                |steps, _, senders, now| {
                    if now == 500 {
                        steps.gives(5 - first, offer(&event)).unwrap();
                        offered = true;
                    }
                    // What it has done so far does not end with its connection. Only its marks do.
                    let liar = &mut senders[0];
                    if reconnects && liar.ticks > 25 {
                        let at = steps.at(2);
                        let exchange = &mut steps.session.peers.channels[at].exchange;
                        *exchange = Default::default();
                        liar.number = 0;
                        steps.gives(2, able()).unwrap();
                        steps.gives(2, offer(&event)).unwrap();
                    }
                },
            );
            let what = format!("device {first} first, reconnects: {reconnects}");
            let took = took.unwrap_or_else(|| panic!("never applied: {what}"));
            assert!(took <= bound(1), "{took} ms: {what}");
            assert!(senders[1].loses_nothing(), "{:?}: {what}", senders[1].asked);
            assert!(steps.link_is_open(2) && steps.link_is_open(3), "{what}");
        });
    }
}
/// If its rubbish is complete first, that is all it was good for. It is right up to some byte, so that it
/// can also go on with what the honest one has sent.
#[test]
fn a_member_which_completes_a_wrong_text_loses_its_link_and_nobody_else_anything() {
    let _alone = alone();
    for right in [0, 4_000_000] {
        Steps::fetches(|steps, ends, away| {
            let event = steps.long_by(away, 1, SIZE);
            let wire = event.to_wire();
            let mut wrong = wire.clone();
            wrong[right..].fill(b'x');
            let mut honest = Sender::new(3, wire, &all);
            steps.gives(3, offer(&event)).unwrap();
            honest.hears(ends.hears(steps, 3));
            steps.gives(2, offer(&event)).unwrap();
            let mut liar = Sender::new(2, wrong, &|_| usize::MAX / 2);
            let mut closed = None;
            let took = (0..25_000).step_by(TICK_MS as usize).find(|waited| {
                honest.hears(ends.hears(steps, 3));
                honest.sends(steps);
                if steps.link_is_open(2) {
                    liar.hears(ends.hears(steps, 2));
                    let end = liar.until.min(liar.wire.len());
                    while closed.is_none() && liar.at < end {
                        let to = end.min(liar.at + CHUNK_BYTES);
                        let sent = piece(liar.number, liar.at, &liar.wire[liar.at..to]);
                        liar.at = to;
                        if steps.gives(2, sent).is_err() {
                            closed = Some(*waited);
                        }
                    }
                }
                // It comes back and is not asked for this text any more.
                if closed.is_some_and(|closed| closed + 500 == *waited) {
                    let input = steps.meets(of_four(), 2, ends.b.protocol.own());
                    ends.b.input = Box::new(Taken::from(input));
                    steps.gives(2, able()).unwrap();
                    steps.gives(2, offer(&event)).unwrap();
                }
                pass(TICK_MS);
                !steps.is_applied().is_empty()
            });
            let (took, closed) = (took.unwrap(), closed.unwrap());
            assert!(steps.link_is_open(2) && steps.link_is_open(3));
            assert_eq!(liar.asked.len(), 1);
            assert_eq!(liar.asked[0] > 0, right > 0);
            // It has cost its own turn, and the honest one goes on exactly where it was.
            assert!(closed <= 2 * TURN_MS && took <= NEEDS_MS + TURN_MS + 500);
            assert!(honest.asked.len() == 2 && honest.asked[1] >= 29 * RATE);
            assert_eq!(honest.asked[1], honest.stopped[1]);
        });
    }
}
/// It costs a request each time, and hardly anything of the text is sent twice.
#[test]
fn honest_members_which_take_turns_finish_the_text_together() {
    let _alone = alone();
    Steps::fetches(|steps, ends, away| {
        let event = steps.long_by(away, 1, SIZE);
        for seed in [2, 3] {
            steps.gives(seed, offer(&event)).unwrap();
        }
        let wire = event.to_wire();
        let mut senders = [2, 3].map(|seed| Sender::new(seed, wire.clone(), &all));
        let took = run(steps, ends, &mut senders, 25_000, |_, _, _, _| {});
        assert!(took.unwrap() <= NEEDS_MS + 500, "{took:?}");
        let [one, other] = senders.map(|sender| sender.asked);
        // Three seconds each, and the rest.
        assert_eq!((one.len(), other.len()), (2, 1));
        let turn = 30 * RATE;
        assert!(other[0].abs_diff(turn) <= RATE, "{other:?}");
        assert!(one[1].abs_diff(2 * turn) <= RATE, "{one:?}");
    });
}
/// Devices 2 and 3 are linked, and device 3 has made the text. Device 2 offers the same.
fn from_source(test: impl FnOnce(&mut Steps, &mut Ends)) {
    Steps::run_for(LASTING, members_up_to(3), Version::Second, |steps, b, c| {
        pass(5_000);
        for seed in [2, 3] {
            steps.gives(seed, able()).unwrap();
        }
        test(steps, &mut Ends { b, c });
    });
}
/// Its connection has stopped once. That says nothing about the next text.
#[test]
fn a_source_which_has_stopped_once_is_not_interrupted_later() {
    let _alone = alone();
    from_source(|steps, ends| {
        let event = long(ends.c, 1, SIZE);
        let rubbish = vec![7; SIZE];
        let stops = |tick: u64| if (10..40).contains(&tick) { 0 } else { RATE };
        let mut senders = [
            Sender::new(2, rubbish.clone(), &drips),
            Sender::new(3, event.to_wire(), &stops),
        ];
        senders[1].again = false;
        for seed in [3, 2] {
            steps.gives(seed, offer(&event)).unwrap();
        }
        let took = run(steps, ends, &mut senders, 25_000, |steps, _, _, now| {
            if now % 2_000 == 0 {
                steps.gives(2, offer(&event)).unwrap();
            }
        });
        // Three seconds until it was left, and one turn of the other one.
        let most = NEEDS_MS + 3_000 + TURN_MS + 500;
        assert!(took.unwrap() <= most, "{took:?}");
        assert_eq!(senders[0].asked, [0]);
        let asked = senders[1].asked.clone();
        assert!(asked.len() == 2 && asked[1] >= 10 * RATE, "{asked:?}");

        let next = long(ends.c, 2, SIZE);
        let mut senders = [
            Sender::new(2, rubbish, &drips),
            Sender::new(3, next.to_wire(), &all),
        ];
        for seed in [3, 2] {
            steps.gives(seed, offer(&next)).unwrap();
        }
        let took = run(steps, ends, &mut senders, 25_000, |steps, _, _, now| {
            if now % 2_000 == 0 {
                steps.gives(2, offer(&next)).unwrap();
            }
        });
        assert!(took.unwrap() <= NEEDS_MS + 300, "{took:?}");
        assert_eq!((senders[0].asked.len(), senders[1].asked.len()), (0, 1));
    });
}
/// It has sent for ten seconds by then. That does not count against it.
#[test]
fn a_source_whose_connection_was_lost_is_asked_again_after_one_turn() {
    let _alone = alone();
    from_source(|steps, ends| {
        // Takes sixteen seconds.
        let event = long(ends.c, 1, 2 * SIZE);
        let mut senders = [
            Sender::new(2, vec![7; 2 * SIZE], &drips),
            Sender::new(3, event.to_wire(), &all),
        ];
        for seed in [3, 2] {
            steps.gives(seed, offer(&event)).unwrap();
        }
        let took = run(
            steps,
            ends,
            &mut senders,
            25_000,
            |steps, ends, senders, now| {
                if now == 10_000 {
                    steps.loses(3);
                    senders[1].number = 0;
                }
                if now == 10_500 {
                    // It counts as a turn which ended then, however long it was.
                    let at = steps.at(3);
                    let link = steps.session.peers.channels[at].id;
                    let last = steps.session.turns.last(link, &Offer::of(&event));
                    assert_eq!(last + 500, wire::now().unwrap());

                    let input = steps.meet_third_again(ends.c.protocol.own());
                    ends.c.input = Box::new(Taken::from(input));
                    steps.gives(3, able()).unwrap();
                    steps.gives(3, offer(&event)).unwrap();
                }
            },
        );
        let took = took.unwrap();
        assert!(took <= 2 * NEEDS_MS + TURN_MS + 500, "{took}");
        assert!(senders[1].loses_nothing());
        assert_eq!((senders[0].asked.len(), senders[1].asked.len()), (1, 2));
    });
}
/// Neither had a turn yet, and both can be asked at the same moment.
#[test]
fn the_source_goes_first_of_those_who_had_no_turn() {
    let _alone = alone();
    from_source(|steps, ends| {
        let event = long(ends.c, 1, SIZE);
        for seed in [2, 3] {
            steps.gives(seed, offer(&event)).unwrap();
            steps.link(seed).refuses.set(u32::MAX);
        }
        for _ in 0..20 {
            steps.maintains();
            pass(TICK_MS);
        }
        for seed in [2, 3] {
            steps.link(seed).refuses.set(0);
        }
        assert_eq!(ends.asked(steps, 2), None);
        assert_eq!(ends.asked(steps, 3), Some((1, 0)));
    });
}
/// Its connection is so busy that not even a question finds room.
#[test]
fn a_member_which_cannot_be_asked_does_not_keep_others_from_being_asked() {
    let _alone = alone();
    for first in [2, 3] {
        Steps::fetches(|steps, ends, away| {
            let event = steps.long_by(away, 1, SIZE);
            for seed in [first, 5 - first] {
                steps.gives(seed, offer(&event)).unwrap();
            }
            steps.link(2).refuses.set(u32::MAX);
            let mut honest = Sender::new(3, event.to_wire(), &all);
            for waited in (0..=NEEDS_MS + 300).step_by(TICK_MS as usize) {
                assert!(waited <= NEEDS_MS + 200, "never applied");
                honest.hears(ends.hears(steps, 3));
                honest.sends(steps);
                if !steps.is_applied().is_empty() {
                    break;
                }
                pass(TICK_MS);
            }
            assert_eq!(honest.asked, [0], "it was interrupted for nobody");
        });
    }
}
/// The device in between may have a better connection to both.
#[test]
fn a_source_which_is_plainly_too_slow_takes_turns_like_everybody_else() {
    let _alone = alone();
    from_source(|steps, ends| {
        let event = long(ends.c, 1, SIZE);
        let slow = |_| 1_000;
        let wire = event.to_wire();
        let mut senders = [
            Sender::new(2, wire.clone(), &all),
            Sender::new(3, wire, &slow),
        ];
        for seed in [3, 2] {
            steps.gives(seed, offer(&event)).unwrap();
        }
        // A clock probe takes some time here, so there is a queue behind which nothing gets faster.
        let took = run(steps, ends, &mut senders, 25_000, |_, _, _, _| {});
        assert!(took.unwrap() <= 3_000 + 2 * NEEDS_MS, "{took:?}");
        assert!(!senders[0].asked.is_empty());
    });
}
/// Nobody else has the text. It would have been complete long before its TTL ends.
#[test]
fn a_source_which_begins_late_or_slowly_is_never_given_up() {
    let _alone = alone();
    // With the last one it looks for some seconds as if there were no hope.
    let cases = [
        (1_500, 2_000),
        (2_000, 2_000),
        (2_500, 2_000),
        (2_900, 2_000),
        (3_200, 2_000),
        (6_000, 2_000),
        (0, 7_000),
    ];
    for (silent_ms, slow_ms) in cases {
        from_source(|steps, ends| {
            let event = long(ends.c, 1, SIZE);
            let late = |tick: u64| match tick * TICK_MS {
                now if now < silent_ms => 0,
                // And slowly at first.
                now if now < silent_ms + slow_ms => 3_000,
                _ => RATE,
            };
            let mut senders = [Sender::new(3, event.to_wire(), &late)];
            steps.gives(3, offer(&event)).unwrap();
            let took = run(steps, ends, &mut senders, 25_000, |_, _, _, _| {});
            let most = silent_ms + slow_ms + NEEDS_MS + 300;
            assert!(
                took.is_some_and(|took| took <= most),
                "{silent_ms}: {took:?}"
            );
            assert_eq!(senders[0].asked, [0], "{silent_ms}");
        });
    }
}
/// Device 2 offers one text after the other in the name of device 4 while device 3 is away for a moment.
#[test]
fn nobody_can_throw_away_what_somebody_else_has_sent() {
    let _alone = alone();
    Steps::fetches(|steps, ends, away| {
        let event = steps.long_by(away, 1, 1_000_000);
        steps.gives(3, offer(&event)).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((1, 0)));
        steps.sends(3, 1, &event, (0, 100_000)).unwrap();
        steps.loses(3);
        for clock in 2..=9 {
            let promised = steps.long_by(away, clock, 900_000);
            steps.gives(2, offer(&promised)).unwrap();
            let (number, from) = ends.asked(steps, 2).unwrap();
            assert_eq!(from, 0);
            steps.sends(2, number, &promised, (0, 9)).unwrap();
            let parts = steps.session.downloads.iter().map(|d| d.parts());
            assert_eq!(parts.sum::<usize>(), 2, "one for each connection");
        }
        let input = steps.meet_third_again(ends.c.protocol.own());
        ends.c.input = Box::new(Taken::from(input));
        steps.gives(3, able()).unwrap();
        steps.gives(3, offer(&event)).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((1, 100_000)));
    });
}
/// Device 2 adds one byte, and offers something else while device 3 is about to go on after that byte.
#[test]
fn a_part_stays_until_who_was_told_of_it_has_answered() {
    let _alone = alone();
    Steps::fetches(|steps, ends, away| {
        let event = steps.long_by(away, 1, 1_000_000);
        steps.gives(2, offer(&event)).unwrap();
        assert_eq!(ends.asked(steps, 2), Some((1, 0)));
        steps.sends(2, 1, &event, (0, 1_000)).unwrap();
        steps.gives(2, end(1)).unwrap();
        steps.gives(3, offer(&event)).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((1, 1_000)));
        let promised = steps.long_by(away, 2, 900_000);
        steps.gives(2, offer(&promised)).unwrap();
        assert_eq!(ends.asked(steps, 2), Some((2, 0)));
        steps.gives(2, offer(&event)).unwrap();
        assert_eq!(ends.asked(steps, 2), None);
        let parts = |steps: &Steps| steps.session.downloads.iter().map(|d| d.parts()).sum();
        assert_eq!(parts(steps), 1_usize);
        // It is no less than what was asked for, and only one place is used again.
        steps.sends(3, 1, &event, (1_000, 20_000)).unwrap();
        assert_eq!((steps.has_from(3), parts(steps)), (20_000, 1));
        steps.finishes(ends, 3, 1, &event, 20_000);
        assert!(steps.has_applied(&event));
    });
}
/// Each request says how much is here, and each answer may cost the supplier a look at all of it.
#[test]
fn a_member_which_changes_its_offer_again_and_again_is_not_asked_for_ever() {
    let _alone = alone();
    Steps::fetches(|steps, ends, away| {
        let event = steps.long_by(away, 5, 1_000_000);
        let newest = made(ends.b, 3, "newest");
        steps.gives(2, (Kind::Event, newest.to_wire())).unwrap();
        // Nobody needs this one, or what is here of the other one would be forgotten.
        let older = Offer::of(&steps.long_by(away, 2, 70_000));
        let mut requests = 0;
        for round in 0..30 {
            steps.gives(3, offer(&event)).unwrap();
            if let Some((number, _)) = ends.asked(steps, 3) {
                requests += 1;
                steps.sends(3, number, &event, (0, 0)).unwrap();
                if round == 0 {
                    steps.sends(3, number, &event, (0, 100_000)).unwrap();
                }
            }
            steps.gives(3, (Kind::Offer, older.to_wire())).unwrap();
            assert_eq!(ends.asked(steps, 3), None);
        }
        assert_eq!(requests, 12);
        assert!(steps.link_is_open(3));
    });
    // Both are needed, and nothing is ever here of any.
    for sends in [0, 1] {
        Steps::fetches(|steps, ends, away| {
            let events = [5, 6].map(|clock| steps.long_by(away, clock, 1_000_000));
            let mut requests = [0, 0];
            for round in 0..60 {
                let event = &events[round % 2];
                steps.gives(3, offer(event)).unwrap();
                if let Some((number, from)) = ends.asked(steps, 3) {
                    assert_eq!(from, 0);
                    requests[round % 2] += 1;
                    steps.sends(3, number, event, (0, sends)).unwrap();
                    steps.gives(3, end(number)).unwrap();
                }
            }
            assert_eq!(requests, [12, 12]);
        });
    }
}
/// Both are read in one round. The word that no more will come is about the text before.
#[test]
fn the_end_of_one_text_says_nothing_about_the_next_offer() {
    let _alone = alone();
    Steps::fetches(|steps, ends, away| {
        let [one, next] = [1, 2].map(|clock| steps.long_by(away, clock, 100_000));
        steps.gives(3, offer(&one)).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((1, 0)));
        let (sender, incoming) = std::sync::mpsc::sync_channel(2);
        for (kind, bytes) in [offer(&next), end(1)] {
            sender.send(Ok((kind, bytes.into()))).unwrap();
        }
        steps.link(3).incoming = incoming;
        steps.offered.push(sender);
        steps.receives_from(3).unwrap();
        steps.receives_from(3).unwrap();
        assert_eq!(ends.asked(steps, 3), Some((2, 0)));
    });
}
