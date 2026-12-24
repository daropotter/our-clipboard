//! A member as the source of events, apart from the link which leads to it: what is remembered about
//! it for how long, and what an event does which arrives on the link of somebody else.
use super::flood::{event_at, event_made};
use super::several::*;
use super::*;
use crate::events::EventContext;
use crate::transport::pilot::group::tests::append;

/// Everything which this device remembers about a member as a source.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Remembered {
    session: SessionId,
    ttl: u32,
    estimate: bool,
    pub(super) held: bool,
    reports: usize,
    knows: u64,
    copied: u64,
    others: u64,
    behind: bool,
    /// Its text waits here for the end of Idle.
    pub(super) buffered: bool,
}
impl Steps<'_, '_> {
    pub(super) fn source(&mut self, seed: u8) -> &mut Source {
        let at = self.at(seed);
        &mut self.session.peers.channels[at].source
    }
    pub(super) fn remembered(&mut self, seed: u8) -> Remembered {
        let device = DeviceId::from_public_key(&members::key(seed));
        let buffered = self.session.protocol.pending_source() == Some(device);
        let source = self.source(seed);
        let (peer, ttl) = source.known.unwrap();
        Remembered {
            session: peer.session,
            ttl,
            estimate: source.estimate.is_some(),
            held: source.held.is_some(),
            reports: source.reports.len(),
            knows: source.knows,
            copied: source.copied,
            others: source.others,
            behind: source.behind,
            buffered,
        }
    }
    /// One event of device 3 is buffered and another one is held.
    fn fill(&mut self, c: &mut Peer) -> Remembered {
        self.session.set_idle(true).unwrap();
        let event = self.text_of_third(c, "buffered");
        self.offer(&event);
        let at = self.at(3);
        self.session.receive(at).unwrap();
        let source = self.source(3);
        (source.others, source.behind) = (7, true);
        let clock = event.context().lamport;
        self.hold(event_at(c, clock + 1, "held"));
        let filled = self.remembered(3);
        let expected = Remembered {
            session: c.protocol.own().session,
            ttl: TTL,
            estimate: true,
            held: true,
            reports: 1,
            knows: clock,
            copied: clock,
            others: 7,
            behind: true,
            buffered: true,
        };
        assert_eq!(filled, expected);
        filled
    }
    pub(super) fn link_is_open(&self, seed: u8) -> bool {
        let link = &self.session.peers.channels[self.at(seed)].link;
        link.as_ref().is_some_and(|link| link.failure().is_none())
    }
    /// What the session does with what this link has brought.
    pub(super) fn receives_from(&mut self, seed: u8) -> Result<()> {
        let at = self.at(seed);
        let result = self.session.receive(at);
        let now = wire::now().unwrap();
        self.session.contain(at, now, result).unwrap();
        result
    }
}

#[test]
fn a_source_is_remembered_beyond_its_link_and_no_longer_than_its_session_head_or_membership() {
    let _alone = alone();
    let more = next(&members_up_to(3), |head| {
        members::join(head, members::OWNER, 4, false)
    });
    let Mode::Group(more) = more else {
        unreachable!()
    };
    type Then<'a> = &'a dyn Fn(&mut Steps, &Peer, Remembered) -> Remembered;
    let cases: [(&str, Then); 6] = [
        ("the link is lost", &|steps, _, before| {
            let (at, now) = (steps.at(3), wire::now().unwrap());
            steps.session.disconnected(at, now).unwrap();
            Remembered {
                held: false,
                ..before
            }
        }),
        ("the link is replaced", &|steps, c, before| {
            // The new hello says it.
            let knows = steps.session.protocol.watermark();
            assert!(knows > before.knows);
            steps.meet_third_again(c.protocol.own());
            Remembered {
                held: false,
                knows,
                ..before
            }
        }),
        ("the source restarts", &|steps, _, before| {
            let restarted = process(3).public();
            let knows = steps.session.protocol.watermark();
            steps.meet_third_again(restarted);
            Remembered {
                session: restarted.session,
                estimate: false,
                held: false,
                reports: 0,
                knows,
                buffered: false,
                ..before
            }
        }),
        ("the link brought invalid data", &|steps, _, before| {
            steps.offer_frame(Kind::Ready, vec![0]);
            assert_eq!(steps.receives_from(3), Err(Error::Frame));
            Remembered {
                held: false,
                buffered: false,
                ..before
            }
        }),
        ("the head moves", &|steps, _, before| {
            append(&steps.member, &more[more.len() - 1..]);
            steps.session.follow(wire::now().unwrap()).unwrap();
            Remembered {
                estimate: false,
                held: false,
                reports: 0,
                buffered: false,
                ..before
            }
        }),
        ("the own clock is lowered", &|steps, _, before| {
            let wall = steps.session.own.wall.clone();
            let highest = wall.ceiling();
            steps.session.protocol.observe_watermark(highest).unwrap();
            wall.set(0);
            let now = wire::now().unwrap();
            steps.session.check_own_clock(now).unwrap();
            Remembered {
                held: false,
                copied: 0,
                others: 0,
                buffered: false,
                ..before
            }
        }),
    ];
    for (what, then) in cases {
        Steps::run_as(Version::Second, |steps, c| {
            let before = steps.fill(c);
            let expected = then(steps, c, before);
            assert_eq!(steps.remembered(3), expected, "{what}");
        });
    }
}

/// The link of a source which was removed goes with everything else, and none of it comes back.
#[test]
fn a_source_which_was_removed_is_a_new_one_when_it_returns() {
    let _alone = alone();
    Steps::run_as(Version::Second, |steps, c| {
        steps.fill(c);
        let other = steps.remembered(2);
        steps.remove_third();
        let now = wire::now().unwrap();
        steps.session.follow(now).unwrap();
        assert!(steps.session.peers.at(&members::key(3)).is_none());
        assert!(steps.session.protocol.pending_source().is_none());
        // Only the head has moved for the other one.
        let expected = Remembered {
            estimate: false,
            ..other
        };
        assert_eq!(steps.remembered(2), expected);
        let peers = &mut steps.session.peers;
        let roster = peers.roster.as_mut().unwrap();
        roster.standing.peers.insert(members::key(3));
        roster.fill(&mut peers.channels, now);
        let source = steps.source(3);
        assert!(source.known.is_none() && source.estimate.is_none() && source.held.is_none());
        assert!(source.reports.is_empty() && !source.behind);
        assert_eq!([source.knows, source.copied, source.others], [0; 3]);
    });
}

/// Nobody passes on events yet. One which is not of the peer is invalid data of that peer, however
/// good its signature is, and nothing happens to the member which it names.
#[test]
fn an_event_on_the_link_of_another_member_closes_that_link_and_does_not_touch_its_source() {
    let _alone = alone();
    type Foreign<'a> = &'a dyn Fn(&mut Steps, &mut Peer, &mut Peer) -> SignedTextEvent;
    let next = |steps: &Steps| steps.session.protocol.watermark() + 1;
    let cases: [(&str, Foreign); 6] = [
        ("of another member", &|steps, b, _| {
            event_at(b, next(steps), "of device 2")
        }),
        ("of this device", &|steps, _, _| {
            steps.local_copy("of device 1");
            pass(300);
            let out = steps.session.outgoing.as_mut().unwrap();
            // Sent before. Otherwise the event would make this device show it to everybody.
            out.published = true;
            SignedTextEvent::from_wire(&out.event.to_wire()).unwrap()
        }),
        ("of a stranger", &|steps, b, _| {
            let context = event_at(b, next(steps), "-").context();
            SignedTextEvent::sign(context, "of device 9", &process(9).identity).unwrap()
        }),
        ("in the name of another member", &|steps, b, c| {
            // The signature is of device 3, and the source is not.
            let of_second = event_at(b, next(steps), "the same text").to_wire();
            let of_third = event_at(c, next(steps), "the same text").to_wire();
            let signature = of_third.len() - 64;
            let forged = [&of_second[..signature], &of_third[signature..]].concat();
            SignedTextEvent::from_wire(&forged).unwrap()
        }),
        ("with a clock for later", &|steps, b, _| {
            event_at(b, steps.session.own.wall.ceiling() + (1 << 20), "soon")
        }),
        ("with an absurd clock", &|_, b, _| {
            event_at(b, u64::MAX / 2, "never")
        }),
    ];
    let refuses =
        |steps: &mut Steps, b: &mut Peer, c: &mut Peer, idle, (what, foreign): &(&str, Foreign)| {
            steps.session.set_idle(idle).unwrap();
            let event = foreign(steps, b, c);
            let clocks = |steps: &Steps| {
                let protocol = &steps.session.protocol;
                (protocol.watermark(), protocol.winner_clock())
            };
            let before = (clocks(steps), steps.remembered(2));
            let at = steps.at(3);
            // Before text may pass there, it is ignored unless its clock says too much.
            if !what.contains("clock") {
                steps.session.peers.channels[at].peer_ready = false;
                steps.offer(&event);
                assert_eq!(steps.receives_from(3), Ok(()), "{what}");
                assert!(steps.link_is_open(3));
                steps.session.peers.channels[at].peer_ready = true;
            }
            steps.offer(&event);
            assert_eq!(steps.receives_from(3), Err(Error::Frame), "{what}");
            assert!(!steps.link_is_open(3) && steps.link_is_open(2));
            assert_eq!((clocks(steps), steps.remembered(2)), before, "{what}");
            assert!(steps.applied.try_recv().is_err());
            assert!(!steps.session.peers.channels[at].announced_beyond);
        };
    // The member itself is heard as before.
    let hears = |steps: &mut Steps, b: &mut Peer| {
        steps.session.set_idle(false).unwrap();
        let event = event_at(b, next(steps), "from device 2");
        wire::send(&mut b.output, Kind::Event, &event.to_wire()).unwrap();
        steps.judges_second(|steps| steps.applied.try_recv().is_ok());
    };
    Steps::run_ends(members_up_to(3), Version::First, |steps, b, c| {
        refuses(steps, b, c, false, &cases[0]);
        hears(steps, b);
    });
    Steps::run_ends(members_up_to(3), Version::Second, |steps, b, c| {
        for case in &cases {
            for idle in [false, true] {
                // Nothing is copied while Idle.
                if idle && case.0 == "of this device" {
                    continue;
                }
                refuses(steps, b, c, idle, case);
                steps.meet_third_again(c.protocol.own());
            }
        }
        hears(steps, b);
    });
}
/// A pair has only this peer, so its session ends.
#[test]
fn an_event_of_another_device_ends_a_pair() {
    let (ours, theirs) = pipes();
    let mut a = Device::start(&Mode::Pair, 1, 2, Some(ours), None);
    let mut b = Peer::meet(&Mode::Pair, 2, theirs, || {});
    b.synchronize();
    a.wait("ready", 1);
    let context = b.copy("the context of a valid one").context();
    let foreign = SignedTextEvent::sign(context, "foreign", &process(3).identity).unwrap();
    b.send(&foreign);
    let thread = a.thread.take().unwrap();
    assert_eq!(thread.join().unwrap(), Err(Error::Frame));
}

/// The session never does this yet, see [`Arrival::direct`]. An event of device 2 which arrived on
/// the link of device 3.
impl Steps<'_, '_> {
    pub(super) fn passed_on(&self) -> Arrival {
        Arrival {
            link: self.session.peers.channels[self.at(3)].id,
            source: DeviceId::from_public_key(&members::key(2)),
        }
    }
}
#[test]
fn an_event_is_judged_by_its_source_whatever_link_it_arrives_on() {
    let _alone = alone();
    let sent = Steps::run_ends(members_up_to(3), Version::Second, |steps, b, _| {
        let clock = steps.session.protocol.watermark() + 1;
        let event = Arc::new(event_at(b, clock, "from device 2"));
        let third = steps.remembered(3);
        steps.session.event(steps.passed_on(), &event).unwrap();
        assert_eq!(steps.applied.try_recv().as_deref(), Ok("from device 2"));
        let second = steps.remembered(2);
        assert_eq!(
            (second.knows, second.copied, second.others),
            (clock, clock, 0)
        );
        assert_eq!(second.reports, 1);
        // It has heard of a copy which is not its own. Whoever passes it on knows its clock.
        let expected = Remembered {
            others: clock,
            knows: clock,
            ..third
        };
        assert_eq!(steps.remembered(3), expected);
        // Without a clock sample of the source its age is not known, however good that of the link is.
        steps.source(2).estimate = None;
        let event = Arc::new(event_at(b, clock + 1, "of unknown age"));
        steps.session.event(steps.passed_on(), &event).unwrap();
        assert!(steps.applied.try_recv().is_err());
        assert_eq!(steps.session.protocol.winner_clock(), clock);
        assert!(steps.link_is_open(2) && steps.link_is_open(3));
        // Its receipt goes to the source.
        steps.while_other(|| while b.read().unwrap().0 != Kind::Receipt {});
    });
    assert!(sent[1].iter().all(|(kind, _)| *kind != Kind::Receipt));
}
/// It ends with the link which has brought it, as one from the source itself does.
#[test]
fn a_held_event_is_judged_only_while_the_link_it_arrived_on_is_open() {
    let _alone = alone();
    for open in [true, false] {
        Steps::run_ends(members_up_to(3), Version::Second, |steps, b, _| {
            let clock = steps.session.protocol.watermark() + 1;
            let event = Arc::new(event_at(b, clock, "held"));
            let arrival = steps.passed_on();
            let at = steps.at(2);
            steps.session.hold(at, arrival, &event).unwrap();
            assert!(steps.remembered(2).held && !steps.remembered(3).held);
            pass(APPLY_RETRY_INTERVAL_MS);
            if !open {
                steps.link(3).disconnected();
            }
            // That of its source says nothing about it.
            steps.session.peers.channels[at].wrote = true;
            steps.session.maintain(wire::now().unwrap()).unwrap();
            assert_eq!(steps.applied.try_recv().is_ok(), open);
            assert!(!steps.remembered(2).held && steps.link_is_open(2));
        });
    }
}

/// The same event does different things to a link, depending on whether that is the link of its
/// source.
#[test]
fn a_flaw_of_the_source_costs_only_its_own_link() {
    let _alone = alone();
    let sign = |context, seed| SignedTextEvent::sign(context, "flawed", &process(seed).identity);
    type Change = fn(&mut EventContext);
    // Each follows a valid event.
    let cases: [(&str, Change); 8] = [
        ("the same number", |c| c.lamport += 1),
        ("the same place in the order", |c| c.sequence += 1),
        ("a lower clock", |c| {
            c.sequence += 1;
            c.lamport -= 1;
        }),
        ("the same in every respect but the text", |_| {}),
        ("another session", |c| {
            c.session = SessionId([9; 16]);
            c.sequence += 1;
            c.lamport += 1;
        }),
        ("an unknown head", |c| {
            c.membership = [9; 32];
            c.sequence += 1;
            c.lamport += 1;
        }),
        ("a clock beyond the date", |c| {
            c.sequence += 1;
            c.lamport = u64::MAX / 2;
        }),
        ("a statement of such a clock", |c| {
            c.created_boot_ms = 0;
            c.lamport = u64::MAX / 2;
        }),
    ];
    Steps::run_ends(members_up_to(3), Version::Second, |steps, b, c| {
        for (what, change) in cases {
            for idle in [false, true] {
                // Both events count for the allowance of their source.
                pass(1_000);
                steps.is_sampled(2, b);
                steps.session.set_idle(idle).unwrap();
                // From device 2, passed on by device 3.
                let valid = event_at(b, steps.session.protocol.watermark() + 1, "valid");
                steps
                    .session
                    .event(steps.passed_on(), &Arc::new(valid))
                    .unwrap();
                let valid = steps.session.protocol.winner_clock();
                assert_eq!(steps.applied.try_iter().count(), usize::from(!idle));
                let mut context = event_at(b, valid, "valid").context();
                change(&mut context);
                let flawed = Arc::new(sign(context, 2).unwrap());
                let before = [2, 3].map(|seed| steps.remembered(seed));
                let clock = steps.session.protocol.watermark();
                let result = steps.session.event(steps.passed_on(), &flawed);
                assert_eq!(result, Ok(()), "{what}");
                assert!(steps.link_is_open(2) && steps.link_is_open(3), "{what}");
                assert_eq!([2, 3].map(|seed| steps.remembered(seed)), before, "{what}");
                assert_eq!(steps.session.protocol.winner_clock(), valid);
                assert_eq!(steps.session.protocol.watermark(), clock);
                assert!(steps.applied.try_recv().is_err());
                assert!(!says_beyond(steps));
            }
        }
        steps.is_sampled(3, c);
        // What device 3 does itself.
        steps.session.set_idle(false).unwrap();
        for (what, change) in &cases[..7] {
            let clock = steps.session.protocol.watermark() + 1;
            let valid = event_at(c, clock, "valid");
            steps.offer(&valid);
            assert_eq!(steps.receives_from(3), Ok(()));
            let mut context = valid.context();
            change(&mut context);
            steps.offer(&sign(context, 3).unwrap());
            assert_eq!(steps.receives_from(3), Err(Error::Frame), "{what}");
            assert!(steps.link_is_open(2) && !steps.link_is_open(3), "{what}");
            steps.meet_third_again(c.protocol.own());
        }
    });
}
/// It is taken over when it is due, and it is not said that device 3 has set it.
#[test]
fn a_clock_for_later_is_not_announced_as_that_of_another_link() {
    let _alone = alone();
    Steps::run_ends(members_up_to(3), Version::Second, |steps, b, _| {
        let wall = steps.session.own.wall.clone();
        let soon = wall.ceiling() + (60_000 << 16);
        let event = Arc::new(event_at(b, soon, "soon"));
        let arrival = steps.passed_on();
        steps.session.event(arrival, &event).unwrap();
        let clocks = |steps: &Steps| {
            let protocol = &steps.session.protocol;
            (protocol.watermark(), protocol.winner_clock())
        };
        assert_eq!(clocks(steps), (0, 0));
        assert!(steps.applied.try_recv().is_err());
        assert!(steps.link_is_open(2) && steps.link_is_open(3));
        let at = steps.at(3);
        assert!(!steps.session.peers.channels[at].announced_beyond);
        assert!(!says_beyond(steps));
        wall.set(wall.unix_ms() + 60_000);
        let now = wire::now().unwrap();
        steps.session.greet(at, now).unwrap();
        assert_eq!(clocks(steps), (soon, 0));
        // The same from the peer itself is said.
        let event = event_at(b, wall.ceiling() + (60_000 << 16), "soon");
        let direct = Arrival::direct(&steps.session.peers.channels[steps.at(2)]);
        steps.session.event(direct, &Arc::new(event)).unwrap();
        assert!(says_beyond(steps));
    });
}
fn says_beyond(steps: &Steps) -> bool {
    let records = records(&steps.status);
    records
        .iter()
        .any(|r| r["event"] == "peer_clock_beyond_date")
}
/// Whoever passes on an event has checked its signature and its group, or should have.
#[test]
fn an_event_which_nobody_may_pass_on_closes_the_link_and_not_that_of_its_source() {
    let _alone = alone();
    const FORMER: [u8; 32] = [8; 32];
    type Forged = fn(EventContext) -> SignedTextEvent;
    let cases: [(&str, Forged); 5] = [
        ("of a former head", |context| {
            let membership = FORMER;
            let context = EventContext {
                membership,
                ..context
            };
            SignedTextEvent::sign(context, "forged", &process(3).identity).unwrap()
        }),
        ("of an unknown head as well", |context| {
            let membership = [9; 32];
            let context = EventContext {
                membership,
                ..context
            };
            SignedTextEvent::sign(context, "forged", &process(3).identity).unwrap()
        }),
        ("signed by the other end", |context| {
            let sign = |seed| SignedTextEvent::sign(context, "forged", &process(seed).identity);
            let [of_second, of_third] = [2, 3].map(|seed| sign(seed).unwrap().to_wire());
            let signature = of_third.len() - 64;
            let forged = [&of_second[..signature], &of_third[signature..]].concat();
            SignedTextEvent::from_wire(&forged).unwrap()
        }),
        ("of somebody else", |context| {
            SignedTextEvent::sign(context, "forged", &process(3).identity).unwrap()
        }),
        ("of another group", |context| {
            let group = [9; 32];
            let context = EventContext { group, ..context };
            SignedTextEvent::sign(context, "forged", &process(2).identity).unwrap()
        }),
    ];
    Steps::run_ends(members_up_to(3), Version::Second, |steps, b, c| {
        steps.session.protocol.add_former(FORMER);
        // What this device knows or lacks when the event arrives changes nothing.
        type State<'a> = &'a dyn Fn(&mut Steps);
        let states: [(&str, State); 7] = [
            ("ready", &|_| {}),
            ("the source was not met", &|steps| {
                steps.source(2).known = None;
            }),
            ("no clock sample of the source", &|steps| {
                steps.source(2).estimate = None;
            }),
            ("the link is not ready", &|steps| {
                let at = steps.at(3);
                steps.session.peers.channels[at].peer_ready = false;
            }),
            ("no clipboard yet", &|_| {}),
            ("Idle", &|steps| steps.session.set_idle(true).unwrap()),
            ("an own copy which nobody could be sent", &|steps| {
                for channel in &mut steps.session.peers.channels {
                    channel.peer_ready = false;
                }
                steps.local_copy("unshown");
            }),
        ];
        for (state, set) in states {
            for (what, forged) in cases {
                // An absurd clock is looked at before most of this.
                let clocks: &[u64] = match state {
                    "ready" => &[1, u64::MAX / 2],
                    _ => &[1],
                };
                for &clock in clocks {
                    let (known, estimate) = (steps.source(2).known, steps.source(2).estimate);
                    let context = event_at(b, clock, "-").context();
                    let event = Arc::new(forged(context));
                    set(steps);
                    let missing = state == "no clipboard yet";
                    let clipboard = missing.then(|| steps.session.clipboard.take());
                    let clocks = steps.session.protocol.watermark();
                    let (at, now) = (steps.at(3), wire::now().unwrap());
                    let result = steps.session.event(steps.passed_on(), &event);
                    assert_eq!(result, Err(Error::Frame), "{what}, {state}");
                    steps.session.contain(at, now, result).unwrap();
                    assert!(steps.link_is_open(2) && !steps.link_is_open(3), "{what}");
                    assert_eq!(steps.session.protocol.watermark(), clocks);
                    (steps.source(2).known, steps.source(2).estimate) = (known, estimate);
                    if let Some(clipboard) = clipboard {
                        steps.session.clipboard = clipboard;
                    }
                    steps.session.set_idle(false).unwrap();
                    let second = steps.at(2);
                    steps.session.peers.channels[second].peer_ready = true;
                    steps.meet_third_again(c.protocol.own());
                }
            }
        }
        assert_eq!(steps.remembered(2).copied, 0);
        assert!(steps.applied.try_recv().is_err());
        // An honest one under a former head is not blamed on whoever brought it.
        let context = EventContext {
            membership: FORMER,
            ..event_at(b, 1, "-").context()
        };
        let late = SignedTextEvent::sign(context, "late", &process(2).identity).unwrap();
        let result = steps.session.event(steps.passed_on(), &Arc::new(late));
        assert_eq!(result, Ok(()));
        assert!(steps.link_is_open(3) && steps.applied.try_recv().is_err());
    });
}

/// Longer than the bounds of a retained clock sample are apart.
pub(super) const LONG_TTL: u32 = 10_000;
/// Old enough to be judged by a retained clock sample as well.
fn passed_on_later(peer: &Peer, clock: u64, text: &str) -> Arc<SignedTextEvent> {
    Arc::new(event_made(peer, clock, text, wire::now().unwrap() - 3_000))
}
impl Steps<'_, '_> {
    pub(super) fn loses(&mut self, seed: u8) {
        let (at, now) = (self.at(seed), wire::now().unwrap());
        self.session.disconnected(at, now).unwrap();
    }
}
/// The source is gone, and another member passes its text on.
#[test]
fn the_clock_sample_of_a_source_is_kept_for_five_minutes_after_its_link() {
    let _alone = alone();
    Steps::run_for(
        LONG_TTL,
        members_up_to(3),
        Version::Second,
        |steps, b, _| {
            // No text is from before the session.
            pass(5_000);
            steps.loses(2);
            for (clock, (wait, text)) in (1..).zip([
                (0, Some("at once")),
                (20_000, Some("after its lifetime on a link")),
                (250_000, Some("minutes later")),
            ]) {
                pass(wait);
                let event = passed_on_later(b, clock, text.unwrap());
                steps.session.event(steps.passed_on(), &event).unwrap();
                assert_eq!(steps.applied.try_recv().ok().as_deref(), text);
                // Its receipt waits for the source.
                assert_eq!(steps.remembered(2).reports, usize::try_from(clock).unwrap());
                assert!(steps.session.outgoing.is_none());
            }
            // Expired for certain, by the same sample.
            let expired = event_made(b, 4, "expired", wire::now().unwrap() - 12_500);
            let arrival = steps.passed_on();
            steps.session.event(arrival, &Arc::new(expired)).unwrap();
            pass(50_000);
            let event = passed_on_later(b, 5, "of unknown age");
            steps.session.event(arrival, &event).unwrap();
            assert!(steps.applied.try_recv().is_err());
            assert_eq!(steps.session.protocol.winner_clock(), 3);
            // Its clock is known nevertheless.
            assert_eq!(steps.session.clock(), 5);
            assert!(steps.link_is_open(3));
        },
    );
}
/// As before for a connection of the first version, where no text comes over another link.
#[test]
fn a_buffered_text_does_not_need_the_link_of_its_source() {
    let _alone = alone();
    for (version, applied) in [(Version::First, false), (Version::Second, true)] {
        Steps::run_for(LONG_TTL, members_up_to(3), version, |steps, b, _| {
            pass(5_000);
            steps.session.set_idle(true).unwrap();
            let event = event_at(b, 1, "buffered");
            steps
                .session
                .event(steps.passed_on(), &Arc::new(event))
                .unwrap();
            assert!(steps.remembered(2).buffered);
            // Nor that which has brought it.
            steps.loses(2);
            steps.loses(3);
            steps.session.set_idle(false).unwrap();
            for passed in [500, 1_000, 1_000] {
                assert!(steps.applied.try_recv().is_err(), "too young");
                pass(passed);
                steps.session.maintain(wire::now().unwrap()).unwrap();
            }
            assert_eq!(steps.applied.try_recv().is_ok(), applied);
            let reports = usize::from(applied);
            assert_eq!(steps.remembered(2).reports, reports);
        });
    }
}
#[test]
fn a_buffered_text_expires_without_the_link_of_its_source() {
    let _alone = alone();
    Steps::run_for(
        LONG_TTL,
        members_up_to(3),
        Version::Second,
        |steps, b, _| {
            pass(5_000);
            steps.session.set_idle(true).unwrap();
            let event = event_at(b, 1, "buffered");
            steps
                .session
                .event(steps.passed_on(), &Arc::new(event))
                .unwrap();
            steps.loses(2);
            steps.session.set_idle(false).unwrap();
            // It may be older than its TTL by now, but is not for certain.
            pass(u64::from(LONG_TTL) - 1_500);
            steps.session.maintain(wire::now().unwrap()).unwrap();
            assert!(steps.applied.try_recv().is_err());
            assert!(!steps.remembered(2).buffered);
        },
    );
}
/// It came over the link of device 3 and ends with that one.
#[test]
fn a_held_event_from_another_member_outlives_the_link_of_its_source() {
    let _alone = alone();
    Steps::run_for(
        LONG_TTL,
        members_up_to(3),
        Version::Second,
        |steps, b, _| {
            pass(5_000);
            for (clock, lost) in [(1, 2), (2, 3)] {
                let event = Arc::new(event_made(b, clock, "held", wire::now().unwrap()));
                let (at, arrival) = (steps.at(2), steps.passed_on());
                steps.session.hold(at, arrival, &event).unwrap();
                steps.loses(lost);
                pass(2_500);
                steps.session.maintain(wire::now().unwrap()).unwrap();
                assert_eq!(steps.applied.try_recv().is_ok(), lost == 2);
                assert!(!steps.remembered(2).held);
            }
            // Nor does it outlive the session of its source.
            steps.source(2).restarted();
            assert_eq!(steps.remembered(2).reports, 0);
        },
    );
}
/// Its text was dropped with the link of its source, or could not be written. The source may not be
/// there to send it again.
#[test]
fn a_text_which_was_lost_here_is_taken_from_another_member() {
    let _alone = alone();
    Steps::run_ends(members_up_to(3), Version::Second, |steps, b, _| {
        let arrival = steps.passed_on();
        steps.session.set_idle(true).unwrap();
        let event = Arc::new(event_at(b, 1, "lost"));
        steps.session.event(arrival, &event).unwrap();
        steps.session.protocol.drop_pending_from(&members::key(2));
        steps.session.set_idle(false).unwrap();
        steps.maintains();
        assert!(steps.applied.try_recv().is_err());
        for expected in [Some("lost"), None] {
            steps.session.event(arrival, &event).unwrap();
            assert_eq!(steps.applied.try_recv().ok().as_deref(), expected);
        }
        // It still counts for its source.
        steps.session.set_idle(true).unwrap();
        let events: Vec<_> = (2..=6)
            .map(|clock| Arc::new(event_made(b, clock, "-", wire::now().unwrap() - 300)))
            .collect();
        for event in &events {
            steps.session.event(arrival, event).unwrap();
        }
        assert!(steps.remembered(2).held, "above the limit");
        steps.source(2).held = None;
        let buffered = steps.session.protocol.pending_receipt_context().unwrap();
        let last = events
            .iter()
            .find(|e| e.envelope_hash() == buffered.envelope_hash);
        let last = last.unwrap();
        steps.session.protocol.drop_pending_from(&members::key(2));
        steps.session.event(arrival, last).unwrap();
        assert!(steps.remembered(2).held && !steps.remembered(2).buffered);
        pass(500);
        steps.maintains();
        assert!(steps.remembered(2).buffered);
    });
}
#[test]
fn an_event_of_a_source_which_is_not_trusted_or_was_not_met_is_dropped() {
    let _alone = alone();
    Steps::run_ends(members_up_to(3), Version::Second, |steps, b, _| {
        let context = event_at(b, 1, "-").context();
        let sign = |seed| SignedTextEvent::sign(context, "text", &process(seed).identity).unwrap();
        let stranger = Arrival {
            source: DeviceId::from_public_key(&members::key(9)),
            ..steps.passed_on()
        };
        let dropped = |steps: &mut Steps, arrival, event| {
            assert_eq!(steps.session.event(arrival, &Arc::new(event)), Ok(()));
            assert!(steps.link_is_open(2) && steps.link_is_open(3));
            assert!(steps.applied.try_recv().is_err());
            assert_eq!(steps.session.protocol.watermark(), 0);
        };
        dropped(steps, stranger, sign(9));
        // Not met in this session.
        let known = steps.source(2).known.take();
        dropped(steps, steps.passed_on(), sign(2));
        steps.source(2).known = known;
        // Its channel can still be there.
        let roster = steps.session.peers.roster.as_mut().unwrap();
        assert!(roster.standing.peers.remove(&members::key(2)));
        dropped(steps, steps.passed_on(), sign(2));
        let roster = steps.session.peers.roster.as_mut().unwrap();
        roster.standing.peers.insert(members::key(2));
        steps
            .session
            .event(steps.passed_on(), &Arc::new(sign(2)))
            .unwrap();
        assert_eq!(steps.applied.try_recv().as_deref(), Ok("text"));
    });
}
/// The receipt cannot be sent, because the source has sent something malformed.
#[test]
fn a_broken_link_of_the_source_is_not_the_fault_of_the_link_which_brought_the_event() {
    let _alone = alone();
    for version in [Version::First, Version::Second] {
        Steps::run_ends(members_up_to(3), version, |steps, b, _| {
            let clock = steps.session.protocol.watermark() + 1;
            let event = Arc::new(event_at(b, clock, "from device 2"));
            b.output.write_all(&[0; 10]).unwrap();
            let until = Instant::now() + WAIT;
            while steps.link(2).failure() != Some(Error::Frame) {
                assert!(Instant::now() < until, "not read");
                thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(steps.session.event(steps.passed_on(), &event), Ok(()));
            assert_eq!(steps.applied.try_recv().as_deref(), Ok("from device 2"));
            let second = steps.at(2);
            assert!(steps.session.peers.channels[second].link.is_none());
            assert!(steps.link_is_open(3));
            assert!(steps.session.peers.channels[steps.at(3)].ready());
        });
    }
}
/// It is not judged again and again until its TTL has passed.
#[test]
fn a_held_event_which_turns_out_to_be_flawed_is_dropped_at_once() {
    let _alone = alone();
    Steps::run_ends(members_up_to(3), Version::Second, |steps, b, _| {
        let clock = steps.session.protocol.watermark() + 1;
        let (held, other) = (event_at(b, clock, "held"), event_at(b, clock, "other"));
        let (arrival, at) = (steps.passed_on(), steps.at(2));
        steps.session.hold(at, arrival, &Arc::new(held)).unwrap();
        // Of the same number, and judged first. It has the same clock, which ends what is held.
        let slot = steps.source(2).held.take();
        steps.session.event(arrival, &Arc::new(other)).unwrap();
        assert_eq!(steps.applied.try_recv().as_deref(), Ok("other"));
        steps.source(2).held = slot;
        pass(APPLY_RETRY_INTERVAL_MS);
        steps.session.maintain(wire::now().unwrap()).unwrap();
        assert!(!steps.remembered(2).held);
        assert!(steps.link_is_open(2) && steps.link_is_open(3));
        assert!(steps.applied.try_recv().is_err());
        // One which should never have been passed on is still the fault of that link.
        let forged = SignedTextEvent::sign(
            event_at(b, clock + 1, "-").context(),
            "forged",
            &process(3).identity,
        );
        let forged = Arc::new(forged.unwrap());
        steps.session.hold(at, arrival, &forged).unwrap();
        pass(APPLY_RETRY_INTERVAL_MS);
        steps.session.maintain(wire::now().unwrap()).unwrap();
        assert!(steps.link_is_open(2) && !steps.link_is_open(3));
    });
}
