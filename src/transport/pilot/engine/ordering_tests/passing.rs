//! What a member does with the winning event of another one, step by step: device 1 passes it on. Time passes only as a test says, and nothing depends on how fast
//! frames are written.
use super::flood::event_made;
use super::several::*;
use super::sources::LONG_TTL;
use super::*;
use crate::transport::{
    offer::{Answer as OfferAnswer, Offer, Wish},
    pilot::group::tests::append,
};

pub(super) type Frame = (Kind, Vec<u8>);
pub(super) type Event = Arc<SignedTextEvent>;

/// Old enough to be judged by every clock sample, also a retained one.
pub(super) fn made(peer: &Peer, clock: u64, text: &str) -> Event {
    let created = wire::now().unwrap() - 3_000;
    Arc::new(event_made(peer, clock, text, created))
}
pub(super) fn answer(event: &SignedTextEvent, wish: Wish) -> Frame {
    let hash = event.envelope_hash();
    (Kind::Answer, OfferAnswer { hash, wish }.to_wire())
}
pub(super) fn offer(event: &SignedTextEvent) -> Frame {
    (Kind::Offer, Offer::of(event).to_wire())
}
pub(super) fn forward(event: &SignedTextEvent) -> Frame {
    (Kind::Forward, event.to_wire())
}
/// Those which are about passing on events.
pub(super) fn passing(frames: Vec<Frame>) -> Vec<Frame> {
    let kinds = [
        Kind::Offer,
        Kind::Answer,
        Kind::Forward,
        Kind::Fetch,
        Kind::Room,
        Kind::Chunk,
    ];
    let frames = frames.into_iter();
    frames.filter(|(kind, _)| kinds.contains(kind)).collect()
}
impl Steps<'_, '_> {
    /// Runs `test` once text of the source can be old enough for a retained clock sample.
    pub(super) fn pass_on(test: impl FnOnce(&mut Steps, &mut Peer, &mut Peer)) {
        Self::pass_on_in(members_up_to(3), Version::Second, test);
    }
    pub(super) fn pass_on_in(
        mode: Mode,
        version: Version,
        test: impl FnOnce(&mut Steps, &mut Peer, &mut Peer),
    ) {
        Self::run_for(LONG_TTL, mode, version, |steps, b, c| {
            pass(5_000);
            test(steps, b, c);
        });
    }
    /// Device `seed` sends this frame.
    pub(super) fn gives(&mut self, seed: u8, (kind, bytes): Frame) -> Result<()> {
        let (sender, incoming) = std::sync::mpsc::sync_channel(1);
        sender.send(Ok((kind, bytes.into()))).unwrap();
        self.link(seed).incoming = incoming;
        self.offered.push(sender);
        self.receives_from(seed)
    }
    /// What this device sends to one end until it has nothing more to say at this moment.
    pub(super) fn says(&mut self, seed: u8, end: &mut Peer) -> Vec<Frame> {
        let mut said = Vec::new();
        loop {
            for at in 0..self.session.peers.channels.len() {
                self.session.receive(at).unwrap();
            }
            self.maintains();
            self.session.send(wire::now().unwrap()).unwrap();
            let before = said.len();
            let at = self.at(seed);
            if self.session.peers.channels[at].link.is_none() {
                return said;
            }
            // Behind everything else. A piece of text which only waits would come after it.
            let until = Instant::now() + WAIT;
            while self.link(seed).waits() || !self.link(seed).queue(Kind::Ready, vec![1]).unwrap() {
                assert!(Instant::now() < until, "no room");
                thread::sleep(Duration::from_millis(1));
            }
            loop {
                match end.read().unwrap() {
                    (Kind::Ready, _) => break,
                    frame => said.push(frame),
                }
            }
            if said.len() == before {
                return said;
            }
        }
    }
    pub(super) fn is_applied(&self) -> Vec<String> {
        self.applied.try_iter().collect()
    }
    /// Device `seed` answers a clock probe of this device, on its link and at once.
    pub(super) fn is_sampled(&mut self, seed: u8, end: &Peer) {
        let (at, now) = (self.at(seed), wire::now().unwrap());
        let peer = end.protocol.own();
        let probe = self.session.protocol.start_probe(&peer).unwrap();
        let reply = ClockReply::sign(probe.request(), &process(seed).identity, now, now);
        self.session.peers.channels[at].probes.sent(probe, now);
        let reply = (Kind::Reply, reply.unwrap().to_wire());
        self.gives(seed, reply).unwrap();
        assert_eq!(self.session.peers.channels[at].last_verified_clock, now);
    }
    pub(super) fn holds_for_others(&self) -> bool {
        self.session.slot.is_some()
    }
}

/// Device 2 has made it, and device 3 cannot reach device 2.
#[test]
fn the_winning_event_is_offered_and_sent_unchanged_to_whoever_wants_it() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        assert_eq!(passing(steps.says(3, c)), []);
        let event = made(b, 1, "from device 2");
        steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
        assert_eq!(steps.is_applied(), ["from device 2"]);
        assert_eq!(passing(steps.says(3, c)), [offer(&event)]);
        // Never to its source.
        assert_eq!(passing(steps.says(2, b)), []);
        steps.gives(3, answer(&event, Wish::Want)).unwrap();
        assert_eq!(passing(steps.says(3, c)), [forward(&event)]);
        assert_eq!(steps.source(3).knows, 1);
        // Once more if it was lost there, and then never again.
        steps.gives(3, answer(&event, Wish::Want)).unwrap();
        assert_eq!(passing(steps.says(3, c)), [forward(&event)]);
        steps.gives(3, answer(&event, Wish::Want)).unwrap();
        pass(3_000);
        assert_eq!(passing(steps.says(3, c)), []);
        // A new event is a new matter.
        let next = made(b, 2, "the next one");
        steps.gives(2, (Kind::Event, next.to_wire())).unwrap();
        assert_eq!(passing(steps.says(3, c)), [offer(&next)]);
        // An answer to the one before does not count for it.
        steps.gives(3, answer(&event, Wish::Want)).unwrap();
        assert_eq!(passing(steps.says(3, c)), []);
        steps.gives(3, answer(&next, Wish::Have)).unwrap();
        pass(3_000);
        assert_eq!(passing(steps.says(3, c)), []);
        assert_eq!(steps.is_applied(), ["the next one"]);
    });
}
/// It may be of a build which does not know offers, or not know the source yet.
#[test]
fn an_offer_without_an_answer_is_repeated_until_the_event_expires() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        let event = made(b, 1, "text");
        steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
        let mut offers = Vec::new();
        for waited in (0..12_000).step_by(500) {
            let said = passing(steps.says(3, c));
            assert!(said.iter().all(|frame| *frame == offer(&event)));
            offers.extend(said.iter().map(|_| waited));
            pass(500);
        }
        // It is 3 s old at first and has a TTL of 10 s.
        assert_eq!(offers, [0, 2_000, 4_000, 6_000]);
        assert!(!steps.holds_for_others());
        // Too late to ask for it.
        steps.gives(3, answer(&event, Wish::Want)).unwrap();
        assert_eq!(passing(steps.says(3, c)), []);
    });
}
#[test]
fn nothing_is_offered_on_a_connection_of_the_first_version() {
    let _alone = alone();
    Steps::pass_on_in(members_up_to(3), Version::First, |steps, b, c| {
        let event = made(b, 1, "text");
        steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
        assert_eq!(steps.is_applied(), ["text"]);
        assert!(!steps.holds_for_others());
        assert_eq!(passing(steps.says(3, c)), []);
    });
    // Neither if only the source or only the other end has it.
    for (seed, held) in [(2, false), (3, true)] {
        Steps::pass_on(|steps, b, c| {
            let at = steps.at(seed);
            steps.session.peers.channels[at].version = Version::First;
            steps.link(seed).version = Version::First;
            let event = made(b, 1, "text");
            steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
            assert_eq!(steps.holds_for_others(), held);
            assert_eq!(passing(steps.says(3, c)), []);
        });
    }
}
/// It receives as before. What it got meanwhile is offered when Idle ends.
#[test]
fn a_device_in_idle_passes_nothing_on() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        let first = made(b, 1, "before Idle");
        steps.gives(2, (Kind::Event, first.to_wire())).unwrap();
        assert_eq!(passing(steps.says(3, c)), [offer(&first)]);
        steps.session.set_idle(true).unwrap();
        steps.gives(3, answer(&first, Wish::Want)).unwrap();
        assert_eq!(passing(steps.says(3, c)), []);
        let event = made(b, 2, "buffered");
        steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
        pass(2_500);
        assert_eq!(passing(steps.says(3, c)), []);
        steps.session.set_idle(false).unwrap();
        assert_eq!(passing(steps.says(3, c)), [offer(&event)]);
        assert_eq!(steps.is_applied(), ["before Idle", "buffered"]);
    });
}
#[test]
fn an_event_is_wiped_when_it_is_no_longer_valid_or_the_latest_one() {
    let _alone = alone();
    let Mode::Group(more) = next(&members_up_to(3), |head| {
        members::join(head, members::OWNER, 4, false)
    }) else {
        unreachable!()
    };
    type End<'a> = &'a dyn Fn(&mut Steps, &Peer, &Peer);
    let ends: [(&str, End); 9] = [
        ("its TTL has passed", &|_, _, _| pass(7_000)),
        ("a local copy", &|steps, _, _| steps.local_copy("newer")),
        ("a copy of another member", &|steps, _, c| {
            let newer = made(c, 2, "newer");
            steps.gives(3, (Kind::Event, newer.to_wire())).unwrap();
            // That one is offered to device 2.
            assert!(steps.holds_for_others());
        }),
        ("one which is too long", &|steps, b, _| {
            let long = made(b, 2, &"x".repeat(wire::MAX_FORWARD_BYTES));
            steps.gives(2, (Kind::Event, long.to_wire())).unwrap();
        }),
        ("the head has moved", &|steps, _, _| {
            append(&steps.member, &more[more.len() - 1..]);
            steps.session.follow(wire::now().unwrap()).unwrap();
            assert!(!steps.holds_for_others());
        }),
        ("the head moves just now", &|steps, _, _| {
            append(&steps.member, &more[more.len() - 1..]);
        }),
        ("the source was removed", &|steps, _, _| {
            let roster = steps.session.peers.roster.as_mut().unwrap();
            assert!(roster.standing.peers.remove(&members::key(2)));
        }),
        ("the source has a new session", &|steps, _, _| {
            let ttl = steps_ttl();
            steps.source(2).known = Some((process(2).public(), ttl));
        }),
        ("there is no clock sample of the source", &|steps, _, _| {
            steps.source(2).estimate = None;
        }),
    ];
    for (what, end) in ends {
        Steps::pass_on(|steps, b, c| {
            let event = made(b, 1, "passed on");
            steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
            assert_eq!(passing(steps.says(3, c)), [offer(&event)], "{what}");
            steps.gives(3, answer(&event, Wish::Want)).unwrap();
            end(steps, b, c);
            let said = passing(steps.says(3, c));
            assert!(!said.contains(&forward(&event)), "{what}");
            let slot = steps.session.slot.as_ref();
            // As long as the head is not followed, nothing is said, and it is wiped after that.
            let waits = what == "the head moves just now";
            assert_eq!(
                slot.is_some_and(|slot| slot.offer == Offer::of(&event)),
                waits,
                "{what}"
            );
            assert_eq!(said, [], "{what}");
        });
    }
}
/// Text of 4 KiB takes half a second at 64 kbit/s, one of 64 KiB eight seconds. The peer has to get a
/// clock reply within one second now and then.
#[test]
fn a_long_event_waits_for_a_clock_reply_after_the_one_before() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        let sent = |steps: &mut Steps, b: &Peer, c: &mut Peer, clock, bytes| {
            pass(500);
            let event = made(b, clock, &"x".repeat(bytes));
            steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
            assert_eq!(passing(steps.says(3, c)), [offer(&event)]);
            steps.gives(3, answer(&event, Wish::Want)).unwrap();
            !passing(steps.says(3, c)).is_empty()
        };
        let longest = wire::MAX_FORWARD_BYTES - crate::events::TEXT_EVENT_WIRE_OVERHEAD;
        assert!(sent(steps, b, c, 1, longest));
        assert!(!sent(steps, b, c, 2, longest));
        // Short ones pass.
        assert!(sent(steps, b, c, 3, 3_000));
        assert!(!sent(steps, b, c, 4, 5_000));
        let session = c.session;
        let probe = c.protocol.start_probe(&session).unwrap();
        let request = probe.request().to_wire();
        steps.gives(3, (Kind::Request, request)).unwrap();
        let said = steps.says(3, c);
        let kinds: Vec<_> = said.iter().map(|(kind, _)| *kind).collect();
        assert_eq!(kinds, [Kind::Reply, Kind::Forward]);
        // One byte more needs more than one frame.
        pass(500);
        let event = made(b, 5, &"x".repeat(longest + 1));
        steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
        assert_eq!(steps.is_applied().len(), 5);
        assert_eq!(passing(steps.says(3, c)), []);
    });
}

#[test]
fn malformed_offers_and_answers_close_only_the_link_which_brought_them() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        let event = made(b, 1, "text");
        let mut no_event = Offer::of(&event);
        no_event.sequence = 0;
        for frame in [
            (Kind::Offer, no_event.to_wire()),
            (Kind::Answer, vec![9; 33]),
        ] {
            assert_eq!(steps.gives(3, frame), Err(Error::Frame));
            assert!(steps.link_is_open(2) && !steps.link_is_open(3));
            steps.meet_third_again(c.protocol.own());
        }
        // A question about something else, or about nothing which was offered.
        steps.gives(3, answer(&event, Wish::Want)).unwrap();
        assert!(steps.link_is_open(3));
    });
}
