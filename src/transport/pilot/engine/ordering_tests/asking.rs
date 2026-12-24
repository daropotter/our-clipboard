//! How a member gets the winning event of another one from somebody who passes it on, step by step.
//! Device 1 is the receiver. Time passes only as a test says.
use super::passing::*;
use super::several::*;
use super::sources::LONG_TTL;
use super::*;
use crate::events::EventContext;
use crate::transport::offer::{Answer as OfferAnswer, Offer, Wish};

fn changed(event: &SignedTextEvent, change: impl FnOnce(&mut EventContext)) -> Event {
    let mut context = event.context();
    change(&mut context);
    let seed =
        (1..=4).find(|seed| DeviceId::from_public_key(&members::key(*seed)) == event.source());
    let identity = process(seed.unwrap()).identity;
    Arc::new(SignedTextEvent::sign(context, "changed", &identity).unwrap())
}
impl Steps<'_, '_> {
    /// Device 4 was met in this session and is away.
    pub(super) fn has_met_fourth(&mut self) -> PublicPeer {
        let peer = process(4).public();
        self.session.protocol.admit_member(peer).unwrap();
        self.source(4).known = Some((peer, steps_ttl()));
        let probe = self.session.protocol.start_probe(&peer).unwrap();
        let now = wire::now().unwrap();
        let reply = ClockReply::sign(probe.request(), &process(4).identity, now, now).unwrap();
        let sample = self.session.protocol.finish_probe(probe, &reply, &peer);
        self.source(4).estimate = Some(sample.unwrap().retainable());
        let at = self.at(4);
        self.session.peers.channels[at].version = Version::Second;
        self.loses(4);
        peer
    }
    pub(super) fn made_by(&self, peer: PublicPeer, seed: u8, clock: u64, text: &str) -> Event {
        let context = EventContext {
            group: members::group().0,
            membership: self.session.protocol.membership(),
            session: peer.session,
            sequence: clock,
            lamport: clock,
            created_unix_ms: 1,
            created_boot_ms: wire::now().unwrap() - 3_000,
            ttl_ms: steps_ttl(),
        };
        Arc::new(SignedTextEvent::sign(context, text, &process(seed).identity).unwrap())
    }
}
pub(super) fn of_four() -> Mode {
    members_up_to(4)
}

/// Device 2 is gone. Device 3 has its text.
#[test]
fn an_event_is_asked_for_and_applied_without_its_source() {
    let _alone = alone();
    for idle in [false, true] {
        Steps::pass_on(|steps, b, c| {
            steps.loses(2);
            steps.session.set_idle(idle).unwrap();
            let event = made(b, 1, "from device 2");
            steps.gives(3, offer(&event)).unwrap();
            assert_eq!(passing(steps.says(3, c)), [answer(&event, Wish::Want)]);
            // An offer is no event: nothing of it counts yet.
            assert_eq!((steps.session.clock(), steps.source(3).knows), (0, 0));
            steps.gives(3, forward(&event)).unwrap();
            // It is told in time that the text is here, and is not offered it.
            steps.gives(3, offer(&event)).unwrap();
            assert_eq!(passing(steps.says(3, c)), [answer(&event, Wish::Have)]);
            assert_eq!(steps.source(3).knows, 1);
            steps.session.set_idle(false).unwrap();
            steps.says(3, c);
            assert_eq!(steps.is_applied(), ["from device 2"]);
            assert_eq!(steps.source(2).reports.len(), 1);
            // Again from the same member or, later, from the source itself.
            steps.gives(3, forward(&event)).unwrap();
            assert_eq!(passing(steps.says(3, c)), []);
            assert_eq!(steps.is_applied(), [""; 0]);
            assert!(steps.link_is_open(3));
        });
    }
}
/// Every member gets the text from its source and is offered it by the others.
#[test]
fn nobody_else_is_asked_while_the_source_can_send_its_event_itself() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        let event = made(b, 1, "text");
        steps.gives(3, offer(&event)).unwrap();
        pass(900);
        assert_eq!(passing(steps.says(3, c)), []);
        steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
        assert_eq!(passing(steps.says(3, c)), [answer(&event, Wish::Have)]);
        // The source does not send this one.
        let event = made(b, 2, "next");
        steps.gives(3, offer(&event)).unwrap();
        pass(900);
        assert_eq!(passing(steps.says(3, c)), []);
        pass(100);
        assert_eq!(passing(steps.says(3, c)), [answer(&event, Wish::Want)]);
        steps.gives(3, forward(&event)).unwrap();
        assert_eq!(steps.is_applied(), ["text", "next"]);
        // Both ends have got it from its source, and both offers are on their way.
        let event = made(b, 3, "crossing");
        steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
        assert_eq!(passing(steps.says(3, c)), [offer(&event)]);
        steps.gives(3, offer(&event)).unwrap();
        pass(4_000);
        assert_eq!(passing(steps.says(3, c)), []);
    });
}
/// An offer is only a claim. A wrong one costs a question at most.
#[test]
fn an_offer_which_is_of_no_use_changes_nothing() {
    let _alone = alone();
    Steps::pass_on_in(of_four(), Version::Second, |steps, b, c| {
        steps.loses(2);
        let current = made(b, 5, "current");
        steps.gives(3, offer(&current)).unwrap();
        steps.says(3, c);
        steps.gives(3, forward(&current)).unwrap();
        assert_eq!(steps.is_applied(), ["current"]);
        steps.says(3, c);
        let next = made(b, 6, "next");
        let ceiling = steps.session.own.wall.ceiling();
        let own = steps.session.own.peer;
        let away = process(4).public();
        let useless: [(&str, Offer, bool); 12] = [
            ("older", Offer::of(&made(b, 4, "older")), true),
            (
                "another version of the same event",
                Offer::of(&changed(&current, |_| {})),
                true,
            ),
            (
                "expired",
                Offer::of(&changed(&next, |c| c.created_boot_ms -= 7_100)),
                true,
            ),
            (
                "from before this session",
                Offer::of(&changed(&next, |c| {
                    c.created_boot_ms -= 17_000;
                    c.ttl_ms = 30_000;
                })),
                true,
            ),
            (
                "of this device",
                Offer::of(&steps.made_by(own, 1, 6, "own")),
                true,
            ),
            // The order is told only by whoever is linked, see `clock_statement`.
            (
                "a clock statement",
                Offer::of(&changed(&next, |c| {
                    (c.created_boot_ms, c.ttl_ms) = (0, 1);
                })),
                true,
            ),
            // Not said, since any of these can change.
            (
                "of a source which was not met",
                Offer::of(&steps.made_by(away, 4, 6, "away")),
                false,
            ),
            (
                "of a stranger",
                Offer::of(&steps.made_by(process(9).public(), 9, 6, "stranger")),
                false,
            ),
            (
                "of another session",
                Offer::of(&changed(&next, |c| c.session = SessionId([9; 16]))),
                false,
            ),
            (
                "with a clock for later",
                Offer::of(&changed(&next, |c| c.lamport = ceiling + 1)),
                false,
            ),
            (
                "with an absurd clock",
                Offer::of(&changed(&next, |c| c.lamport = u64::MAX)),
                false,
            ),
            (
                "too long for one frame",
                Offer {
                    size: wire::MAX_FORWARD_BYTES as u32 + 1,
                    ..Offer::of(&next)
                },
                false,
            ),
        ];
        let before = (steps.session.clock(), steps.remembered(2));
        for (what, offered, declined) in useless {
            steps.gives(3, (Kind::Offer, offered.to_wire())).unwrap();
            let hash = offered.hash;
            let wish = Wish::Have;
            let expected = declined.then(|| (Kind::Answer, OfferAnswer { hash, wish }.to_wire()));
            assert_eq!(
                passing(steps.says(3, c)),
                Vec::from_iter(expected),
                "{what}"
            );
            // Nobody has asked for it, so it is not even looked at.
            steps.gives(3, forward(&next)).unwrap();
            assert_eq!((steps.session.clock(), steps.remembered(2)), before);
            assert!(steps.link_is_open(3), "{what}");
        }
        assert_eq!(steps.is_applied(), [""; 0]);
        // Without a clock sample its age is not known.
        let estimate = steps.source(2).estimate.take();
        steps.gives(3, offer(&next)).unwrap();
        assert_eq!(passing(steps.says(3, c)), []);
        // As soon as there is one, the last offer is still good.
        steps.source(2).estimate = estimate;
        assert_eq!(passing(steps.says(3, c)), [answer(&next, Wish::Want)]);
    });
}
/// Device 4 has made it and is away. Devices 2 and 3 say that they have it.
#[test]
fn one_member_is_asked_and_the_next_one_if_it_does_not_answer() {
    let _alone = alone();
    Steps::pass_on_in(of_four(), Version::Second, |steps, b, c| {
        let away = steps.has_met_fourth();
        let event = steps.made_by(away, 4, 1, "first");
        let want = answer(&event, Wish::Want);
        steps.gives(3, offer(&event)).unwrap();
        assert_eq!(passing(steps.says(3, c)), std::slice::from_ref(&want));
        steps.gives(2, offer(&event)).unwrap();
        pass(2_900);
        assert_eq!(passing(steps.says(2, b)), []);
        pass(100);
        assert_eq!(passing(steps.says(2, b)), [want]);
        assert_eq!(passing(steps.says(3, c)), []);
        steps.gives(2, forward(&event)).unwrap();
        assert_eq!(steps.is_applied(), ["first"]);
        // Too late, but it was asked for.
        steps.gives(3, forward(&event)).unwrap();
        assert_eq!(steps.is_applied(), [""; 0]);
        assert!(steps.link_is_open(3) && steps.link_is_open(2));

        // From now on nobody waits for device 3, which has sent it in the end, only if it fails again.
        for (clock, waits) in [(2, true), (3, false)] {
            let event = steps.made_by(away, 4, clock, "next");
            let want = answer(&event, Wish::Want);
            steps.gives(3, offer(&event)).unwrap();
            assert_eq!(passing(steps.says(3, c)), std::slice::from_ref(&want));
            steps.gives(2, offer(&event)).unwrap();
            assert_eq!(passing(steps.says(2, b)).is_empty(), waits);
            if waits {
                pass(3_000);
                assert_eq!(passing(steps.says(2, b)), [want]);
            }
            steps.gives(2, forward(&event)).unwrap();
            assert_eq!(steps.is_applied(), ["next"]);
            // It is told that nobody needs it any more.
            assert_eq!(passing(steps.says(3, c)), [answer(&event, Wish::Have)]);
        }
        // Its link ends: the other one is asked at once.
        let event = steps.made_by(away, 4, 4, "last");
        steps.gives(2, offer(&event)).unwrap();
        assert_eq!(passing(steps.says(2, b)).len(), 1);
        steps.gives(3, offer(&event)).unwrap();
        assert_eq!(passing(steps.says(3, c)), []);
        steps.loses(2);
        assert_eq!(passing(steps.says(3, c)), [answer(&event, Wish::Want)]);
    });
}
/// One of them changes what it says about the event before its time is over.
#[test]
fn nobody_can_keep_others_from_being_asked_with_ever_new_offers() {
    let _alone = alone();
    for (liar, honest) in [(2, 3), (3, 2)] {
        Steps::pass_on_in(of_four(), Version::Second, |steps, b, c| {
            let away = steps.has_met_fourth();
            let event = steps.made_by(away, 4, 1, "text");
            let mut offered = Offer::of(&event);
            let mut says = |steps: &mut Steps, seed| {
                let end = if seed == 2 { &mut *b } else { &mut *c };
                passing(steps.says(seed, end))
            };
            steps.gives(liar, (Kind::Offer, offered.to_wire())).unwrap();
            assert_eq!(says(steps, liar).len(), 1);
            steps.gives(honest, offer(&event)).unwrap();
            pass(2_900);
            assert_eq!(says(steps, honest), []);
            offered.lamport += 1;
            steps.gives(liar, (Kind::Offer, offered.to_wire())).unwrap();
            // That is another offer, for whoever wants to believe it.
            assert_eq!(says(steps, liar).len(), 1);
            assert_eq!(says(steps, honest), [answer(&event, Wish::Want)]);
        });
    }
}
/// A member which has taken too long once is asked last. That may not mean never, whatever another one
/// says about the same event.
#[test]
fn a_false_offer_does_not_stand_in_the_way_of_a_true_one() {
    let _alone = alone();
    type Lie = fn(&mut Offer);
    let cases: [(&str, Lie, usize); 5] = [
        ("too long to be asked for", |o| o.size = 70_000, 0),
        ("an older one", |o| o.lamport -= 5, 1),
        ("expired", |o| o.created_boot_ms -= 9_000, 1),
        ("for later", |o| o.lamport = u64::MAX, 0),
        ("almost true", |o| o.ttl_ms -= 1, 1),
    ];
    for (liar, honest) in [(2, 3), (3, 2)] {
        Steps::pass_on_in(of_four(), Version::Second, |steps, b, c| {
            let away = steps.has_met_fourth();
            let mut says = |steps: &mut Steps, seed| {
                let end = if seed == 2 { &mut *b } else { &mut *c };
                let mut said = steps.says(seed, end);
                said.retain(|(kind, _)| *kind == Kind::Answer);
                said
            };
            for (clock, (what, lie, said)) in (10..).zip(cases) {
                let slow = steps.made_by(away, 4, 2 * clock, "slow");
                steps.gives(honest, offer(&slow)).unwrap();
                assert_eq!(says(steps, honest), [answer(&slow, Wish::Want)]);
                pass(3_000);
                let event = steps.made_by(away, 4, 2 * clock + 1, "text");
                let mut offered = Offer::of(&event);
                lie(&mut offered);
                steps.gives(liar, (Kind::Offer, offered.to_wire())).unwrap();
                assert_eq!(says(steps, liar).len(), said, "{what}");
                steps.gives(honest, offer(&event)).unwrap();
                let want = [answer(&event, Wish::Want)];
                let asked = says(steps, honest);
                assert!(asked.ends_with(&want), "{what}: {}", asked.len());
                steps.gives(honest, forward(&event)).unwrap();
                assert_eq!(steps.is_applied(), ["text"], "{what}");
                says(steps, liar);
            }
        });
    }
}
/// Devices 2 and 3 offer the same, one of which was slow before or was asked often enough.
#[test]
fn whoever_was_slow_is_asked_last_and_who_may_not_be_asked_again_keeps_nobody_waiting() {
    let _alone = alone();
    for (first, second) in [(2, 3), (3, 2)] {
        Steps::pass_on_in(of_four(), Version::Second, |steps, b, c| {
            let away = steps.has_met_fourth();
            let mut asked = |steps: &mut Steps, seed| {
                let end = if seed == 2 { &mut *b } else { &mut *c };
                let mut said = steps.says(seed, end);
                said.retain(|(kind, bytes)| *kind == Kind::Answer && bytes[32] == 2);
                said.len()
            };
            let slow = steps.made_by(away, 4, 1, "slow");
            steps.gives(first, offer(&slow)).unwrap();
            assert_eq!(asked(steps, first), 1);
            pass(3_000);
            let event = steps.made_by(away, 4, 2, "text");
            for seed in [first, second] {
                steps.gives(seed, offer(&event)).unwrap();
            }
            assert_eq!([second, first].map(|seed| asked(steps, seed)), [1, 0]);
            // The text is lost here each time.
            steps.session.set_idle(true).unwrap();
            let lose = |steps: &mut Steps| {
                assert!(steps.remembered(4).buffered);
                let key = members::key(4);
                steps.session.protocol.drop_pending_from(&key);
            };
            steps.gives(second, forward(&event)).unwrap();
            lose(steps);
            assert_eq!([second, first].map(|seed| asked(steps, seed)), [1, 0]);
            steps.gives(second, forward(&event)).unwrap();
            lose(steps);
            assert_eq!([second, first].map(|seed| asked(steps, seed)), [0, 1]);
        });
    }
}
/// Its computer sleeps or has lost the network: the connection looks fine until too long without a clock
/// reply. Device 3 comes back after that.
#[test]
fn a_source_which_falls_silent_takes_neither_its_text_nor_its_clock_with_it() {
    let _alone = alone();
    for idle in [false, true] {
        Steps::run_for(30_000, members_up_to(3), Version::Second, |steps, b, c| {
            pass(5_000);
            steps.loses(3);
            steps.is_sampled(2, b);
            steps.session.set_idle(idle).unwrap();
            let event = made(b, 1, "text");
            steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
            assert_eq!(steps.is_applied().len(), usize::from(!idle));
            let at = steps.at(2);
            let mut lost = None;
            for waited in (0..23_000).step_by(50) {
                pass(50);
                steps.maintains();
                let now = wire::now().unwrap();
                steps.session.send(now).unwrap();
                assert!(steps.holds_for_others(), "after {waited} ms");
                assert_eq!(steps.remembered(2).buffered, idle, "after {waited} ms");
                let channel = &steps.session.peers.channels[at];
                if lost.is_none() && link::clock_stalled(now, channel.last_verified_clock) {
                    steps.loses(2);
                    lost = Some(waited);
                }
            }
            assert_eq!(lost, Some(21_000));
            steps.session.set_idle(false).unwrap();
            steps.maintains();
            assert_eq!(steps.is_applied().len(), usize::from(idle));
            let input = steps.meet_third_again(c.protocol.own());
            c.input = Box::new(Taken::from(input));
            assert_eq!(passing(steps.says(3, c)), [offer(&event)]);
        });
    }
}
/// It has the same clock as a copy made here which nobody could be sent, and comes after that. Whoever
/// passes on an event does not repeat it.
#[test]
fn an_event_waits_for_an_own_copy_which_was_never_shown() {
    let _alone = alone();
    let id = |seed| DeviceId::from_public_key(&members::key(seed));
    assert!(id(3) > id(1));
    Steps::run_for(30_000, members_up_to(3), Version::Second, |steps, b, c| {
        pass(5_000);
        steps.loses(3);
        let at = steps.at(2);
        steps.session.peers.channels[at].since = u64::MAX;
        steps.local_copy("never shown");
        let own = steps.session.outgoing.as_ref().unwrap().event.context();
        pass(8_000);
        let event = made(c, own.lamport, "from device 3");
        steps.gives(2, offer(&event)).unwrap();
        assert_eq!(passing(steps.says(2, b)), [answer(&event, Wish::Want)]);
        steps.gives(2, forward(&event)).unwrap();
        // It is not lost, so nobody is asked again.
        for _ in 0..21 {
            assert_eq!(passing(steps.says(2, b)), []);
            assert_eq!(steps.is_applied(), [""; 0]);
            pass(1_000);
        }
        // That one has expired by now.
        pass(2_000);
        steps.says(2, b);
        pass(APPLY_RETRY_INTERVAL_MS);
        steps.says(2, b);
        assert_eq!(steps.is_applied(), ["from device 3"]);
    });
}
/// Its source has it, and so has whoever has sent it.
#[test]
fn an_event_is_offered_neither_to_its_source_nor_back() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        let event = made(b, 1, "text");
        steps.gives(3, offer(&event)).unwrap();
        pass(1_000);
        assert_eq!(passing(steps.says(3, c)), [answer(&event, Wish::Want)]);
        steps.gives(3, forward(&event)).unwrap();
        assert!(steps.holds_for_others());
        for _ in 0..3 {
            assert_eq!(passing(steps.says(3, c)), []);
            assert_eq!(passing(steps.says(2, b)), []);
            pass(2_000);
        }
    });
}
/// Whoever passes on an event vouches for its signature and for its own offer, and for nothing else.
#[test]
fn only_a_forged_event_or_a_false_offer_closes_the_link_of_who_passes_it_on() {
    let _alone = alone();
    type Sent = fn(&SignedTextEvent) -> (Offer, Vec<u8>);
    let cases: [(&str, Sent, Result<()>); 9] = [
        (
            "altered text",
            |event| {
                let mut bytes = event.to_wire();
                bytes[158] ^= 1;
                let altered = SignedTextEvent::from_wire(&bytes).unwrap();
                (Offer::of(&altered), bytes)
            },
            Err(Error::Frame),
        ),
        (
            "a longer TTL",
            |event| {
                let mut bytes = event.to_wire();
                bytes[150..154].copy_from_slice(&30_000u32.to_be_bytes());
                let altered = SignedTextEvent::from_wire(&bytes).unwrap();
                (Offer::of(&altered), bytes)
            },
            Err(Error::Frame),
        ),
        (
            "a later time of creation",
            |event| {
                let mut bytes = event.to_wire();
                bytes[149] = bytes[149].wrapping_add(1);
                let altered = SignedTextEvent::from_wire(&bytes).unwrap();
                (Offer::of(&altered), bytes)
            },
            Err(Error::Frame),
        ),
        (
            "a higher clock in the offer",
            |event| {
                let offer = Offer {
                    lamport: 9,
                    ..Offer::of(event)
                };
                (offer, event.to_wire())
            },
            Err(Error::Frame),
        ),
        (
            "a later time of creation in the offer",
            |event| {
                let true_offer = Offer::of(event);
                let created_boot_ms = true_offer.created_boot_ms + 10;
                (
                    Offer {
                        created_boot_ms,
                        ..true_offer
                    },
                    event.to_wire(),
                )
            },
            Err(Error::Frame),
        ),
        (
            "no event",
            |event| (Offer::of(event), vec![7; 300]),
            Err(Error::Frame),
        ),
        (
            "cut off",
            |event| {
                let mut bytes = event.to_wire();
                bytes.pop();
                (Offer::of(event), bytes)
            },
            Err(Error::Frame),
        ),
        // Of the same source, but not what was asked for.
        (
            "another event",
            |event| {
                let other = changed(event, |c| c.lamport += 1);
                (Offer::of(event), other.to_wire())
            },
            Ok(()),
        ),
        (
            "as offered",
            |event| (Offer::of(event), event.to_wire()),
            Ok(()),
        ),
    ];
    Steps::pass_on(|steps, b, c| {
        steps.loses(2);
        for (clock, (what, sent, expected)) in (1..).zip(cases) {
            let event = made(b, clock, "text");
            let (offered, bytes) = sent(&event);
            steps.gives(3, (Kind::Offer, offered.to_wire())).unwrap();
            assert_eq!(passing(steps.says(3, c)).len(), 1, "{what}");
            assert_eq!(steps.gives(3, (Kind::Forward, bytes)), expected, "{what}");
            assert_eq!(steps.link_is_open(3), expected.is_ok(), "{what}");
            assert_eq!(steps.is_applied().len(), usize::from(what == "as offered"));
            if expected.is_err() {
                let input = steps.meet_third_again(c.protocol.own());
                c.input = Box::new(Taken::from(input));
            }
            pass(500);
        }
        // Also if nobody has asked for it.
        let event = made(b, 50, "text");
        let mut bytes = event.to_wire();
        bytes[158] ^= 1;
        steps.gives(3, forward(&event)).unwrap();
        assert_eq!(steps.is_applied(), [""; 0]);
        assert_eq!(steps.gives(3, (Kind::Forward, bytes)), Err(Error::Frame));
        assert!(!steps.link_is_open(3));
    });
}
/// It was right when it was asked for.
#[test]
fn an_event_which_comes_too_late_is_dropped_without_blame() {
    let _alone = alone();
    type Then<'a> = &'a dyn Fn(&mut Steps);
    let cases: [(&str, Then); 5] = [
        ("expired", &|_| pass(7_000)),
        ("the sample is too old", &|_| pass(300_000)),
        ("a local copy is newer", &|steps| {
            steps.session.stated = 1;
            steps.local_copy("newer");
        }),
        ("the source has a new session", &|steps| {
            let peer = process(2).public();
            assert_eq!(steps.session.protocol.admit_member(peer), Ok(true));
            steps.source(2).known = Some((peer, LONG_TTL));
        }),
        ("the source was removed", &|steps| {
            let roster = steps.session.peers.roster.as_mut().unwrap();
            assert!(roster.standing.peers.remove(&members::key(2)));
        }),
    ];
    for (what, then) in cases {
        Steps::pass_on(|steps, b, c| {
            steps.loses(2);
            let event = made(b, 1, "too late");
            steps.gives(3, offer(&event)).unwrap();
            assert_eq!(passing(steps.says(3, c)), [answer(&event, Wish::Want)]);
            then(steps);
            steps.gives(3, forward(&event)).unwrap();
            assert!(steps.link_is_open(3), "{what}");
            steps.says(3, c);
            assert_eq!(steps.is_applied(), [""; 0], "{what}");
            assert!(!steps.holds_for_others(), "{what}");
        });
    }
}
/// At each stage: before the offer, before the question, and before the text.
#[test]
fn nothing_passes_once_the_head_has_moved() {
    let _alone = alone();
    for stage in 0..3 {
        Steps::pass_on(|steps, b, c| {
            steps.loses(2);
            let event = made(b, 1, "of the old head");
            if stage > 0 {
                steps.gives(3, offer(&event)).unwrap();
            }
            if stage > 1 {
                assert_eq!(passing(steps.says(3, c)), [answer(&event, Wish::Want)]);
            }
            // Device 2 has removed device 3.
            steps.remove_third();
            let frame = if stage == 0 {
                offer(&event)
            } else {
                forward(&event)
            };
            steps.gives(3, frame).unwrap();
            assert!(steps.link(3).incoming.try_recv().is_ok(), "was read");
            assert_eq!(passing(steps.says(3, c)), []);
            steps.session.follow(wire::now().unwrap()).unwrap();
            assert!(steps.session.peers.at(&members::key(3)).is_none());
            assert_eq!(steps.is_applied(), [""; 0]);
            assert_eq!(steps.session.protocol.winner_clock(), 0);
        });
    }
}
/// Device 2 makes as many copies as it likes, and device 3 passes on each one.
#[test]
fn a_flood_through_another_member_uses_up_only_the_allowance_of_its_source() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        steps.loses(2);
        let through = |steps: &mut Steps, c: &mut Peer, event: &Event| {
            steps.gives(3, offer(event)).unwrap();
            let asked = passing(steps.says(3, c));
            steps.gives(3, forward(event)).unwrap();
            asked == [answer(event, Wish::Want)]
        };
        for clock in 1..=20 {
            assert!(through(steps, c, &made(b, clock, "flood")));
        }
        assert_eq!(steps.is_applied().len(), 5);
        // The last one waits here, so it is not needed again.
        let held = steps.source(2).held.as_ref().unwrap().event.clone();
        assert_eq!(held.context().lamport, 20);
        steps.gives(3, offer(&held)).unwrap();
        assert_eq!(passing(steps.says(3, c)), [answer(&held, Wish::Have)]);
        // Device 3 itself is not held up, and wins with what it has heard of.
        let event = made(c, 21, "from device 3");
        steps.gives(3, (Kind::Event, event.to_wire())).unwrap();
        assert_eq!(steps.is_applied(), ["from device 3"]);
        pass(500);
        steps.says(3, c);
        assert_eq!(steps.is_applied(), [""; 0], "the held one is older");
        // Whoever passes on events cannot use up that allowance with old ones either.
        pass(2_500);
        let expired = changed(&made(b, 30, "-"), |c| c.created_boot_ms -= 7_100);
        for _ in 0..10 {
            assert!(!through(steps, c, &expired));
        }
        for clock in 31..=35 {
            assert!(through(steps, c, &made(b, clock, "at once")));
        }
        assert_eq!(steps.is_applied().len(), 5);
        assert!(steps.link_is_open(3));
    });
}
/// Device 2 signs two texts with one number. This device has one of them and device 3 the other one.
#[test]
fn two_versions_of_one_event_stay_apart_until_the_next_copy_of_anybody() {
    let _alone = alone();
    type Change = fn(&mut EventContext);
    let versions: [(Change, bool); 3] = [
        (|_| {}, false),
        // It would win, so it is asked for, and refused then.
        (|c| c.lamport += 5, true),
        (|c| c.sequence += 1, false),
    ];
    for (change, asked) in versions {
        Steps::pass_on(|steps, b, c| {
            let one = made(b, 10, "one");
            let other = changed(&one, change);
            steps.gives(2, (Kind::Event, one.to_wire())).unwrap();
            steps.loses(2);
            assert_eq!(passing(steps.says(3, c)), [offer(&one)]);
            steps.gives(3, offer(&other)).unwrap();
            let expected = match asked {
                true => vec![answer(&other, Wish::Want)],
                false => vec![answer(&other, Wish::Have)],
            };
            assert_eq!(passing(steps.says(3, c)), expected);
            for _ in 0..3 {
                steps.gives(3, forward(&other)).unwrap();
                pass(1_000);
                steps.says(3, c);
            }
            assert_eq!(steps.is_applied(), ["one"]);
            assert!(steps.link_is_open(3));
            // The next copy made here wins there as well.
            steps.local_copy("next");
            let next = steps.session.outgoing.as_ref().unwrap().event.context();
            assert!(!asked || next.lamport > other.context().lamport);
            assert!(next.lamport > one.context().lamport);
        });
    }
}
/// Device 2 has signed a number of texts with one number, and device 3 brings them all.
#[test]
fn versions_of_one_event_use_up_the_allowance_of_its_source() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        steps.loses(2);
        let one = made(b, 10, "one");
        steps.session.event(steps.passed_on(), &one).unwrap();
        steps.says(3, c);
        for more in 1..=10 {
            let other = changed(&one, |c| c.lamport += more);
            steps.gives(3, offer(&other)).unwrap();
            assert_eq!(passing(steps.says(3, c)).len(), 1);
            steps.gives(3, forward(&other)).unwrap();
            // One was judged before.
            assert_eq!(steps.remembered(2).held, more > 4, "{more}");
        }
        // The later ones have replaced each other, and half a second allows one more.
        let next = |steps: &mut Steps| {
            let now = wire::now().unwrap();
            steps.source(2).limits.next(&one, steps_ttl(), None) > now
        };
        assert!(next(steps));
        pass(500);
        steps.says(3, c);
        assert!(!steps.remembered(2).held && next(steps));
        assert_eq!(steps.is_applied(), ["one"]);
        assert!(steps.link_is_open(3));
        let at = steps.at(3);
        assert!(steps.session.peers.channels[at].said_flawed);
    });
}
/// A text which this device has said it has can still get lost.
#[test]
fn a_text_which_was_lost_after_all_is_asked_for_again() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        steps.loses(2);
        steps.session.set_idle(true).unwrap();
        let event = made(b, 1, "text");
        steps.gives(3, offer(&event)).unwrap();
        assert_eq!(passing(steps.says(3, c)), [answer(&event, Wish::Want)]);
        steps.gives(3, forward(&event)).unwrap();
        steps.gives(3, offer(&event)).unwrap();
        assert_eq!(passing(steps.says(3, c)), [answer(&event, Wish::Have)]);
        let lost = |steps: &mut Steps| {
            let key = members::key(2);
            steps.session.protocol.drop_pending_from(&key);
        };
        lost(steps);
        assert_eq!(passing(steps.says(3, c)), [answer(&event, Wish::Want)]);
        steps.gives(3, forward(&event)).unwrap();
        assert!(steps.remembered(2).buffered);
        // Not for ever.
        lost(steps);
        pass(2_000);
        assert_eq!(passing(steps.says(3, c)), []);
    });
}
