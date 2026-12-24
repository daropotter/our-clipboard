//! A member which sends more than it may: what the device does for it, and that neither its latest
//! text nor anybody else is lost over it.
use super::flood::event_made;
use super::receipts::{answers, kinds, outcomes};
use super::several::*;
use super::sources::LONG_TTL;
use super::*;
use crate::receipts::SkipReason;
use crate::transport::pilot::group::tests::append;

const APPLIED: DeliveryOutcome = DeliveryOutcome::Applied;
const BUFFERED: DeliveryOutcome = DeliveryOutcome::Buffered;
const OLDER: DeliveryOutcome = DeliveryOutcome::Skipped(SkipReason::Older);
const EXPIRED: DeliveryOutcome = DeliveryOutcome::Skipped(SkipReason::Expired);
const BOTH: [Version; 2] = [Version::First, Version::Second];

/// Old enough to be judged at once. No time passes.
fn made(peer: &Peer, clock: u64, text: &str) -> Arc<SignedTextEvent> {
    Arc::new(event_made(peer, clock, text, wire::now().unwrap() - 300))
}
/// Just above the limit for large texts, and another one for each clock.
fn long(clock: u64) -> String {
    format!("{clock:07}").repeat(142_858)
}
fn large(peer: &Peer, clock: u64) -> Arc<SignedTextEvent> {
    made(peer, clock, &long(clock))
}
impl Steps<'_, '_> {
    fn arrival(&self, link: u8, source: u8) -> Arrival {
        Arrival {
            link: self.session.peers.channels[self.at(link)].id,
            source: DeviceId::from_public_key(&members::key(source)),
        }
    }
    /// From device 3 itself, in a round of its own.
    fn arrives(&mut self, event: &Arc<SignedTextEvent>) {
        self.offer(event);
        let at = self.at(3);
        self.session.receive(at).unwrap();
        self.session.take_stated().unwrap();
    }
    pub(super) fn maintains(&mut self) {
        self.session.next_retry = 0;
        self.session.maintain(wire::now().unwrap()).unwrap();
    }
    fn texts(&self) -> Vec<String> {
        self.applied.try_iter().collect()
    }
    fn held(&self, seed: u8) -> Option<u64> {
        let source = &self.session.peers.channels[self.at(seed)].source;
        let held = source.held.as_ref();
        held.map(|held| held.event.context().lamport)
    }
    /// Device 3 uses up its allowance with the clocks 1 to 5.
    fn burst(&mut self, c: &Peer) {
        for clock in 1..=5 {
            self.arrives(&made(c, clock, &format!("burst {clock}")));
        }
        assert_eq!(self.texts().len(), 5);
    }
    /// Sends the receipts, for which a link may first need some room.
    fn answers_all(&mut self) {
        let until = Instant::now() + WAIT;
        let now = wire::now().unwrap();
        while self.session.peers.channels.iter_mut().any(|channel| {
            let mut waits = false;
            let look = |_| {
                waits = true;
                Ok::<_, ()>(false)
            };
            channel.source.reports.flush(look).unwrap();
            waits && channel.ready()
        }) {
            assert!(Instant::now() < until, "no room");
            self.session.send_receipts(now).unwrap();
            thread::sleep(Duration::from_millis(1));
        }
    }
}

#[test]
fn after_a_burst_only_the_newest_event_is_judged_as_soon_as_the_limit_allows_it() {
    let _alone = alone();
    for version in BOTH {
        let [_, to_c] = Steps::run_as(version, |steps, c| {
            pass(300);
            steps.burst(c);
            // The newest by the order, not the last one to arrive.
            for clock in [6, 7, 20, 18, 19, 8] {
                steps.arrives(&made(c, clock, &format!("waits {clock}")));
                steps.maintains();
            }
            assert_eq!(steps.held(3), Some(20));
            pass(499);
            steps.maintains();
            assert!(steps.texts().is_empty(), "too early");
            pass(1);
            steps.maintains();
            assert_eq!(steps.texts(), ["waits 20"]);
            assert_eq!(steps.held(3), None);
            // Its source did not hear of that yet and sends it again. Nothing passes twice.
            pass(500);
            steps.arrives(&made(c, 21, "the next one"));
            assert_eq!(steps.texts(), ["the next one"]);
            for _ in 0..10 {
                pass(500);
                steps.maintains();
            }
            assert!(steps.texts().is_empty());
            steps.answers_all();
        });
        let told = answers(&to_c);
        match version {
            // Nothing which it could not know. One for which there is no room is not sent later.
            Version::First => {
                let confirmed = kinds(&to_c, Kind::Applied);
                assert!((1..=7).contains(&confirmed) && told.is_empty());
            }
            Version::Second => {
                let mut expected: Vec<_> = (1..=5).map(|clock| (clock, APPLIED)).collect();
                expected.push((20, APPLIED));
                expected.extend([6, 7, 18, 19, 8].map(|clock| (clock, OLDER)));
                expected.push((21, APPLIED));
                assert_eq!(told, expected);
            }
        }
    }
}

/// The receipts are as limited as everything else. The source has replaced these events itself, so
/// it waits for nothing.
#[test]
fn a_flood_gets_a_limited_number_of_receipts_writes_and_commits() {
    let _alone = alone();
    let writes = scenario::count_writes();
    for version in BOTH {
        let [to_b, to_c] = Steps::run_as(version, |steps, c| {
            pass(300);
            let before = writes.load(Ordering::Relaxed);
            // For eleven seconds, one in each round.
            for clock in 1..=1100 {
                steps.arrives(&made(c, 1000 + clock, "flood"));
                steps.maintains();
                steps.session.send(wire::now().unwrap()).unwrap();
                pass(10);
            }
            let commits = writes.load(Ordering::Relaxed) - before;
            // Five and two each second, for admissions and for clocks.
            assert!(commits <= 2 * 27, "{commits} commits");
            assert_eq!(steps.texts().len(), 26);
            pass(500);
            steps.arrives(&made(c, 5000, "the last one"));
            steps.maintains();
            assert_eq!(steps.texts(), ["the last one"]);
            let records = records(&steps.status);
            let limited = records
                .iter()
                .filter(|r| r["event"] == "incoming_copies_limited");
            // It does not say who.
            let expected = serde_json::json!({"version": 1, "event": "incoming_copies_limited"});
            assert_eq!(limited.collect::<Vec<_>>(), [&expected]);
        });
        let receipts = kinds(&to_c, Kind::Receipt) + kinds(&to_c, Kind::Applied);
        assert!(receipts <= 27 * 9, "{receipts} receipts");
        assert_eq!(kinds(&to_b, Kind::Receipt) + kinds(&to_b, Kind::Applied), 0);
    }
}

/// Neither stating a clock nor sending text which is refused takes a commit each.
#[test]
fn clocks_which_come_too_fast_are_kept_in_memory_until_a_local_copy_needs_them() {
    let _alone = alone();
    let writes = scenario::count_writes();
    type Raise = fn(&Peer, u64) -> SignedTextEvent;
    let cases: [(&str, Raise); 3] = [
        ("statements", |c, clock| {
            c.protocol.clock_statement(clock).unwrap()
        }),
        ("too young", |c, clock| {
            event_made(c, clock, "young", wire::now().unwrap() + 1)
        }),
        ("expired", |c, clock| {
            event_made(c, clock, "old", wire::now().unwrap() - u64::from(TTL) - 400)
        }),
    ];
    for ((what, raise), version) in cases.iter().flat_map(|case| BOTH.map(|v| (case, v))) {
        let sent = Steps::run_as(version, |steps, c| {
            pass(u64::from(TTL) + 700);
            let before = writes.load(Ordering::Relaxed);
            for clock in 1..=100 {
                steps.arrives(&Arc::new(raise(c, clock * 10)));
                steps.maintains();
                pass(1);
            }
            assert!(writes.load(Ordering::Relaxed) - before <= 5, "{what}");
            assert!(steps.session.protocol.watermark() < 1000);
            assert_eq!(steps.session.clock(), 1000);
            // A connection which is made now says so.
            steps.session.publish_clock();
            let stated = steps.session.own.watermark.load(Ordering::Relaxed);
            assert_eq!(stated, 1000);
            steps.local_copy("after all of them");
            let copy = steps.session.outgoing.as_ref().unwrap();
            assert_eq!(copy.event.context().lamport, 1001);
            assert_eq!(steps.session.stated, 0);
            pass(400);
            // The link can be busy with a clock request.
            steps.pass_copy();
            // The last one is written without a local copy as well.
            steps.arrives(&Arc::new(raise(c, 2000)));
            pass(500);
            steps.session.take_stated().unwrap();
            assert_eq!(steps.session.protocol.watermark(), 2000, "{what}");
            assert!(steps.texts().is_empty());
        });
        assert!(kinds(&sent[1], Kind::Event) > 0);
        // Seven are judged, and each of them answers for eight others at most.
        assert!(kinds(&sent[1], Kind::Receipt) <= 7 * 9, "{what}");
    }
}
/// The date is set back while a stated clock is only in memory.
#[test]
fn a_clock_in_memory_which_is_not_plausible_any_more_is_never_written() {
    let _alone = alone();
    Steps::run_as(Version::Second, |steps, c| {
        let wall = steps.session.own.wall.clone();
        steps.session.clock_writes = Allowance::default();
        (0..5).for_each(|_| {
            let now = wire::now().unwrap();
            steps.session.clock_writes.take(limit::CLOCKS, now);
        });
        let statement = c.protocol.clock_statement(wall.ceiling()).unwrap();
        steps.arrives(&Arc::new(statement));
        assert_eq!(steps.session.clock(), wall.ceiling());
        wall.set(0);
        let now = wire::now().unwrap();
        steps.session.check_own_clock(now).unwrap();
        pass(10_000);
        steps.session.take_stated().unwrap();
        assert_eq!(steps.session.protocol.watermark(), 0);
        assert!(
            steps
                .session
                .peers
                .channels
                .iter()
                .all(|c| c.link.is_none())
        );
    });
}

/// It has waited here since before the local copy, which its clock says as well.
#[test]
fn a_local_copy_wins_over_an_event_which_waits_and_the_source_learns_it() {
    let _alone = alone();
    let [_, to_c] = Steps::run_as(Version::Second, |steps, c| {
        pass(300);
        steps.burst(c);
        steps.arrives(&made(c, 50, "waits"));
        steps.local_copy("newer");
        let copy = steps.session.outgoing.as_ref().unwrap();
        assert_eq!(copy.event.context().lamport, 51);
        // What only waits does not make this device show its copy early.
        assert!(!copy.published);
        steps.arrives(&made(c, 49, "too late"));
        assert!(!steps.session.outgoing.as_ref().unwrap().published);
        pass(500);
        steps.maintains();
        assert!(steps.texts().is_empty());
        assert_eq!(
            (steps.held(3), steps.session.protocol.winner_clock()),
            (None, 51)
        );
        steps.answers_all();
    });
    assert_eq!(answers(&to_c)[5..], [(50, OLDER), (49, OLDER)]);
}

/// A member which is behind copies too fast as well. It is told the clock like everybody else, and
/// then its next copy wins.
#[test]
fn a_member_over_its_limit_is_still_told_that_it_is_behind() {
    let _alone = alone();
    for version in BOTH {
        Steps::run_ends(members_up_to(3), version, |steps, b, c| {
            pass(300);
            for clock in 1..=5 {
                let event = made(b, clock, "burst");
                steps.session.event(steps.arrival(2, 2), &event).unwrap();
            }
            steps.arrives(&made(c, 100, "of device 3"));
            for clock in 6..=9 {
                let event = made(b, clock, "behind");
                steps.session.event(steps.arrival(2, 2), &event).unwrap();
            }
            let second = steps.at(2);
            assert!(!steps.session.peers.channels[second].source.behind);
            pass(500);
            steps.maintains();
            assert!(steps.session.peers.channels[second].source.behind);
            let winner = steps.session.protocol.winner_clock();
            assert_eq!(winner, 100);
            let mut stated = None;
            steps.while_other(|| stated = Some(b.event().context().lamport));
            assert_eq!(stated, Some(winner));
            assert_eq!(steps.texts().last().unwrap(), "of device 3");
            pass(500);
            let event = made(b, winner + 1, "knows it");
            steps.session.event(steps.arrival(2, 2), &event).unwrap();
            assert_eq!(steps.texts(), ["knows it"]);
        });
    }
}

/// Its source would send all of it twice a second until it is judged.
#[test]
fn a_large_text_which_has_to_wait_is_reported_as_buffered_and_then_applied() {
    let _alone = alone();
    let [_, to_c] = Steps::run_as(Version::Second, |steps, c| {
        pass(300);
        steps.arrives(&large(c, 1));
        steps.arrives(&large(c, 2));
        assert_eq!(steps.texts().len(), 2);
        let third = large(c, 3);
        for _ in 0..6 {
            // Half of the TTL, which is less than 15 seconds here.
            steps.arrives(&third);
            steps.maintains();
            steps.session.send(wire::now().unwrap()).unwrap();
            assert!(steps.texts().is_empty());
            pass(249);
        }
        steps.answers_all();
        pass(6);
        steps.maintains();
        assert_eq!(steps.texts().len(), 1);
        // One of ordinary size passes meanwhile, and takes the place of another large one.
        steps.arrives(&large(c, 4));
        pass(250);
        steps.maintains();
        steps.answers_all();
        steps.arrives(&made(c, 5, "small"));
        assert_eq!((steps.held(3), steps.texts()), (None, vec!["small".into()]));
        // Two large ones, one of which is told to wait before the other one arrives.
        for clock in [6, 7] {
            steps.arrives(&large(c, clock));
            pass(250);
            steps.maintains();
            steps.answers_all();
        }
        assert_eq!(steps.held(3), Some(7));
    });
    // Of two events either can be answered first.
    let mut told = answers(&to_c);
    told.sort_by_key(|(clock, _)| *clock);
    let expected = [
        (1, APPLIED),
        (2, APPLIED),
        (3, BUFFERED),
        (3, APPLIED),
        (4, BUFFERED),
        (4, OLDER),
        (5, APPLIED),
        (6, BUFFERED),
        (6, OLDER),
        (7, BUFFERED),
    ];
    assert_eq!(told, expected);
}
/// The limit is for what is written to the clipboard. Repeating a text, sending one which is too old
/// or is not the newest one, or copying while the receiver is Idle does not hold up the next one.
#[test]
fn only_large_texts_which_are_written_count_as_such() {
    let _alone = alone();
    let [_, to_c] = Steps::run_ends(members_up_to(3), Version::Second, |steps, _, c| {
        pass(u64::from(TTL) + 700);
        let first = large(c, 1);
        for _ in 0..5 {
            steps.arrives(&first);
            pass(500);
        }
        let old = wire::now().unwrap() - u64::from(TTL) - 400;
        for clock in [2, 3] {
            steps.arrives(&Arc::new(event_made(c, clock, &long(clock), old)));
        }
        steps.arrives(&large(c, 4));
        steps.arrives(&large(c, 5));
        assert_eq!(steps.texts(), [1, 4, 5].map(long));
        // Now it is used up, and only for them.
        steps.arrives(&large(c, 6));
        assert_eq!(steps.held(3), Some(6));
        steps.local_copy("newer");
        pass(500);
        steps.maintains();
        assert_eq!((steps.held(3), steps.texts().len()), (None, 0));
        steps.session.set_idle(true).unwrap();
        for clock in [20, 21, 22] {
            pass(500);
            steps.arrives(&large(c, clock));
            assert_eq!(steps.held(3), None);
        }
        steps.session.set_idle(false).unwrap();
        steps.maintains();
        assert_eq!(steps.texts(), [long(22)]);
        steps.answers_all();
    });
    let expected = [
        (1, APPLIED),
        (2, EXPIRED),
        (3, EXPIRED),
        (4, APPLIED),
        (5, APPLIED),
        (6, OLDER),
    ];
    assert_eq!(answers(&to_c)[..6], expected);
}
/// There it would only be sent again and again, see [`Session::large_every_ms`].
#[test]
fn a_pair_has_the_general_limit_and_none_for_large_texts() {
    let (ours, theirs) = pipes();
    let a = Device::start(&Mode::Pair, 1, 2, Some(ours), None);
    let mut b = Peer::meet(&Mode::Pair, 2, theirs, || {});
    b.synchronize();
    a.wait("ready", 1);
    // None of them takes the place of another one.
    for clock in 1..=5 {
        let event = b.copy(&long(clock));
        pass(300);
        wire::send(&mut b.output, Kind::Event, &event.to_wire()).unwrap();
    }
    for clock in 1..=5 {
        assert!(a.receives() == Some(long(clock)), "{clock} was not applied");
    }
    let events: Vec<_> = (1..=40).map(|_| b.copy("one of many")).collect();
    let last = b.copy("the last one");
    pass(300);
    for event in events.iter().chain([&last]) {
        wire::send(&mut b.output, Kind::Event, &event.to_wire()).unwrap();
    }
    let mut applied = 1;
    while a.receives().unwrap() != "the last one" {
        applied += 1;
    }
    assert!(applied < 20, "{applied} were applied");
    a.stop().unwrap();
}

/// Waiting does not renew the TTL.
#[test]
fn an_event_which_expires_while_it_waits_is_never_applied() {
    let _alone = alone();
    let [_, to_c] = Steps::run_as(Version::Second, |steps, c| {
        pass(u64::from(TTL));
        steps.burst(c);
        let nearly = wire::now().unwrap() - u64::from(TTL) + 200;
        steps.arrives(&Arc::new(event_made(c, 6, "expires", nearly)));
        assert_eq!(steps.held(3), Some(6));
        pass(500);
        steps.maintains();
        assert_eq!((steps.held(3), steps.texts().len()), (None, 0));
        steps.answers_all();
        // A large one with a TTL of its own, after the source was told that it waits.
        pass(5000);
        let expiring = |clock| {
            let context = crate::events::EventContext {
                ttl_ms: 1000,
                ..large(c, clock).context()
            };
            let text = "y".repeat(1_000_001);
            let event = SignedTextEvent::sign(context, &text, &process(3).identity);
            Arc::new(event.unwrap())
        };
        for clock in [7, 8, 9] {
            steps.arrives(&expiring(clock));
        }
        assert_eq!(steps.texts().len(), 2);
        for _ in 0..4 {
            assert_eq!(steps.held(3), Some(9));
            pass(250);
            steps.maintains();
            steps.answers_all();
        }
        assert_eq!((steps.held(3), steps.texts().len()), (None, 0));
    });
    let expected = [
        (6, EXPIRED),
        (7, APPLIED),
        (8, APPLIED),
        (9, BUFFERED),
        (9, EXPIRED),
    ];
    assert_eq!(answers(&to_c)[5..], expected);
}

/// It was made 0.7 s ago when it arrives, which is as slow as a connection may be with this TTL.
#[test]
fn the_last_copy_of_a_series_arrives_in_time_with_a_short_ttl_as_well() {
    let _alone = alone();
    const SHORT: u32 = 1000;
    for version in BOTH {
        Steps::run_as(version, |steps, c| {
            pass(2000);
            steps.session.o = Box::leak(Box::new(Config {
                ttl: SHORT,
                ..by_hand()
            }));
            let copy = |clock, text| {
                let context = crate::events::EventContext {
                    ttl_ms: SHORT,
                    created_boot_ms: wire::now().unwrap() - 700,
                    ..made(c, clock, "-").context()
                };
                let event = SignedTextEvent::sign(context, text, &process(3).identity);
                Arc::new(event.unwrap())
            };
            for clock in 1..=6 {
                steps.arrives(&copy(clock, "one of many"));
            }
            pass(250);
            steps.maintains();
            assert_eq!(steps.texts().len(), 6);
            steps.arrives(&copy(7, "the last one"));
            pass(250);
            steps.maintains();
            assert_eq!(steps.texts(), ["the last one"]);
        });
    }
}
/// Its source would leave no room for the clock replies on the way if it had to wait for long.
#[test]
fn a_large_text_waits_less_where_the_source_cannot_be_told() {
    let _alone = alone();
    for (version, every_ms) in [
        (Version::First, limit::LARGE_UNANSWERED_EVERY_MS),
        (Version::Second, limit::LARGE_EVERY_MS),
    ] {
        Steps::run_as(version, |steps, c| {
            let (at, event) = (steps.at(3), made(c, 1, "any"));
            let wait = |steps: &Steps| steps.session.large_every_ms(at, &event, false);
            assert_eq!(wait(steps), Some(every_ms));
            // One which was admitted before is not written again.
            let known = steps.session.large_every_ms(at, &event, true);
            assert_eq!(known, None);
            steps.session.set_idle(true).unwrap();
            assert_eq!(wait(steps), None);
        });
    }
}

/// Each half second one event is buffered here and takes the place of the last one, and many others
/// are answered for.
#[test]
fn a_flood_while_idle_does_not_hide_what_becomes_of_a_buffered_event() {
    let _alone = alone();
    let [_, to_c] = Steps::run_as(Version::Second, |steps, c| {
        pass(300);
        steps.session.set_idle(true).unwrap();
        for clock in 1..=250 {
            steps.arrives(&made(c, clock, "flood"));
            steps.maintains();
            steps.session.send(wire::now().unwrap()).unwrap();
            pass(10);
        }
        steps.answers_all();
    });
    let last: std::collections::BTreeMap<_, _> = answers(&to_c).into_iter().collect();
    let buffered: Vec<_> = last.iter().filter(|(_, told)| **told == BUFFERED).collect();
    assert_eq!(buffered.len(), 1, "{buffered:?}");
    assert_eq!(last.iter().next_back().unwrap().1, &BUFFERED);
}
/// They are outside of every limit, and can be as many as a member likes.
#[test]
fn a_skipped_event_is_logged_once_for_each_connection() {
    let _alone = alone();
    Steps::run_as(Version::Second, |steps, c| {
        let at = steps.at(3);
        let said = |steps: &Steps| {
            let channel = &steps.session.peers.channels[at];
            (channel.said_former, channel.said_ahead)
        };
        assert_eq!(said(steps), (false, false));
        let soon = steps.session.own.wall.ceiling() + (60_000 << 16);
        steps.arrives(&made(c, soon, "soon"));
        assert_eq!(said(steps), (false, true));
        let head = c.protocol.membership();
        steps.session.protocol.rebind_membership([9; 32]).unwrap();
        steps.arrives(&made(c, 1, "of a former head"));
        steps.session.protocol.rebind_membership(head).unwrap();
        assert_eq!(said(steps), (true, true));
        let now = wire::now().unwrap();
        steps.session.disconnected(at, now).unwrap();
        assert_eq!(said(steps), (false, false));
    });
}

#[test]
fn an_event_waits_while_idle_like_all_others() {
    let _alone = alone();
    for ends_first in [false, true] {
        let [_, to_c] = Steps::run_as(Version::Second, |steps, c| {
            pass(300);
            steps.session.set_idle(true).unwrap();
            for clock in 1..=9 {
                steps.arrives(&made(c, clock, &format!("copy {clock}")));
                steps.maintains();
                steps.session.send(wire::now().unwrap()).unwrap();
            }
            let pending = steps.session.protocol.pending_receipt_context();
            assert_eq!(pending.unwrap().event.sequence, 5);
            if ends_first {
                steps.session.set_idle(false).unwrap();
                steps.maintains();
                assert_eq!(steps.texts(), ["copy 5"]);
            }
            pass(500);
            steps.maintains();
            if !ends_first {
                assert!(steps.texts().is_empty());
                let pending = steps.session.protocol.pending_receipt_context();
                assert_eq!(pending.unwrap().event.sequence, 9);
                steps.session.send(wire::now().unwrap()).unwrap();
                steps.session.set_idle(false).unwrap();
                steps.maintains();
            }
            assert_eq!(steps.texts(), ["copy 9"]);
            steps.answers_all();
        });
        let told = answers(&to_c);
        // Whatever was said before, the last word about each one is the truth.
        for clock in 1..=9 {
            let last = told.iter().rfind(|(of, _)| *of == clock).unwrap().1;
            let applied = clock == 9 || (ends_first && clock == 5);
            assert_eq!(last, if applied { APPLIED } else { OLDER }, "{clock}");
        }
    }
}

/// Neither a new connection nor a restart makes a new allowance, and what waited is gone.
#[test]
fn a_member_cannot_renew_its_allowance_by_connecting_again() {
    let _alone = alone();
    for restart in [false, true] {
        Steps::run_as(Version::Second, |steps, c| {
            pass(300);
            steps.burst(c);
            steps.arrives(&made(c, 6, "waits"));
            let theirs = match restart {
                true => process(3).public(),
                false => c.protocol.own(),
            };
            steps.meet_third_again(theirs);
            assert_eq!(steps.held(3), None);
            // The next text is not from before the connection.
            pass(300);
            let context = crate::events::EventContext {
                session: theirs.session,
                ..made(c, 60, "-").context()
            };
            let again = SignedTextEvent::sign(context, "again", &process(3).identity).unwrap();
            steps.arrives(&Arc::new(again));
            steps.maintains();
            assert_eq!((steps.held(3), steps.texts().len()), (Some(60), 0));
            pass(200);
            if restart {
                // Only a sample of its new session says how old it is.
                let at = steps.at(3);
                steps.maintains();
                assert!(steps.session.peers.channels[at].source.estimate.is_none());
                assert!(steps.texts().is_empty());
            } else {
                steps.maintains();
                assert_eq!(steps.texts(), ["again"]);
            }
        });
    }
}
/// The source was told that this device has it, so it has to hear that this is over. It is not older
/// than anything here.
#[test]
fn a_large_text_which_waited_on_a_lost_connection_is_asked_for_again() {
    let _alone = alone();
    let mut again = Vec::new();
    let test = |steps: &mut Steps, _: &mut Peer, c: &mut Peer| {
        pass(5_000);
        (1..=2).for_each(|clock| steps.arrives(&large(c, clock)));
        let third = large(c, 3);
        steps.arrives(&third);
        pass(250);
        steps.maintains();
        steps.answers_all();
        let (at, now) = (steps.at(3), wire::now().unwrap());
        steps.session.disconnected(at, now).unwrap();
        steps.session.send(now).unwrap();
        let mut input = steps.meet_third_again(c.protocol.own());
        steps.answers_all();
        steps.arrives(&third);
        assert_eq!(steps.texts().len(), 2);
        pass(250);
        steps.maintains();
        steps.answers_all();
        // Half of the TTL after the first ones.
        pass(4_500);
        steps.maintains();
        assert_eq!(steps.texts().len(), 1);
        steps.answers_all();
        steps.session.peers.channels[at].link = None;
        again.extend(std::iter::from_fn(|| {
            wire::read_frame(&mut input, Version::Second).ok()
        }));
    };
    let [_, to_c] = Steps::run_for(LONG_TTL, members_up_to(3), Version::Second, test);
    assert_eq!(outcomes(&to_c), [APPLIED, APPLIED, BUFFERED]);
    let again = answers(&again);
    let third: Vec<_> = again.iter().filter(|(clock, _)| *clock == 3).collect();
    let failed = DeliveryOutcome::Failed;
    assert_eq!(third, [&(3, failed), &(3, BUFFERED), &(3, APPLIED)]);
}
#[test]
fn an_event_which_waits_is_gone_with_the_head_and_with_its_source() {
    let _alone = alone();
    let more = next(&members_up_to(3), |head| {
        members::join(head, members::OWNER, 4, false)
    });
    let Mode::Group(more) = more else {
        unreachable!()
    };
    for removed in [false, true] {
        Steps::run_as(Version::Second, |steps, c| {
            pass(300);
            steps.burst(c);
            steps.arrives(&made(c, 6, "waits"));
            if removed {
                steps.remove_third();
            } else {
                append(&steps.member, &more[more.len() - 1..]);
            }
            pass(500);
            // Stored by a connection, and not followed yet.
            steps.maintains();
            assert!(steps.texts().is_empty());
            steps.session.follow(wire::now().unwrap()).unwrap();
            if !removed {
                assert_eq!(steps.held(3), None);
            }
            pass(500);
            steps.maintains();
            assert!(steps.texts().is_empty());
        });
    }
}

/// An honest source repeats a text every half second until it has an answer. That never uses up what
/// its next copies need.
#[test]
fn repetitions_do_not_hold_up_the_next_copy() {
    let _alone = alone();
    for version in BOTH {
        Steps::run_as(version, |steps, c| {
            pass(300);
            let mut clock = 0;
            for _ in 0..4 {
                clock += 1;
                let event = made(c, clock, "repeated");
                for _ in 0..5 {
                    steps.arrives(&event);
                    pass(500);
                }
                assert_eq!(steps.texts(), ["repeated"]);
            }
            for _ in 0..4 {
                clock += 1;
                steps.arrives(&made(c, clock, "at once"));
                assert_eq!(steps.texts(), ["at once"]);
            }
        });
    }
}

/// Real devices. A source holds each copy back for 300 ms and sends only the latest one, which alone
/// keeps it near the limit however fast its user is.
fn the_last_of_many_quick_copies_arrives(mode: Mode) {
    let (ours, theirs) = pipes();
    let a = Device::start(&mode, 1, 2, Some(ours), None);
    let b = Device::start(&mode, 2, 1, Some(theirs), None);
    a.wait("ready", 1);
    b.wait("ready", 1);
    for apart_ms in [0, 320] {
        for _ in 0..18 {
            a.copy("one of many");
            pass(apart_ms);
        }
        a.copy(if apart_ms == 0 { "fast" } else { "steady" });
        b.holds(if apart_ms == 0 { "fast" } else { "steady" });
    }
    b.copy("the other way");
    a.holds("the other way");
    assert_eq!(b.count("incoming_copies_limited"), 0);
    a.stop().unwrap();
    let _ = b.stop();
}
#[test]
fn the_last_of_many_quick_copies_arrives_in_a_pair() {
    the_last_of_many_quick_copies_arrives(Mode::Pair);
}
#[test]
fn the_last_of_many_quick_copies_arrives_in_a_group() {
    the_last_of_many_quick_copies_arrives(group());
}

/// Of the source, whichever link its events come over. Another member has its own.
#[test]
fn a_limit_belongs_to_the_source_and_not_to_the_link() {
    let _alone = alone();
    Steps::run_ends(members_up_to(3), Version::Second, |steps, b, c| {
        pass(300);
        let (direct, passed_on) = (steps.arrival(2, 2), steps.arrival(3, 2));
        let old = made(b, 1, "burst");
        steps.session.event(direct, &old).unwrap();
        for (clock, arrival) in (2..).zip([passed_on, passed_on, direct, passed_on]) {
            let event = made(b, clock, "burst");
            steps.session.event(arrival, &event).unwrap();
        }
        assert_eq!(steps.texts().len(), 5);
        for (clock, arrival) in [(6, direct), (7, passed_on)] {
            let event = made(b, clock, "waits");
            steps.session.event(arrival, &event).unwrap();
        }
        assert_eq!((steps.held(2), steps.held(3)), (Some(7), None));
        // Not signed by its source, so it takes no place and is the fault of the link.
        let context = made(b, 8, "-").context();
        let forged = SignedTextEvent::sign(context, "forged", &process(3).identity).unwrap();
        let forged = steps.session.event(passed_on, &Arc::new(forged));
        assert_eq!((forged, steps.held(2)), (Err(Error::Frame), Some(7)));
        steps.arrives(&made(c, 9, "from device 3"));
        assert_eq!(steps.texts(), ["from device 3"]);
        // Nor does another member use up what is left with old events of the source.
        pass(2500);
        // The next round.
        let third = steps.at(3);
        steps.session.receive(third).unwrap();
        steps.maintains();
        assert_eq!(steps.held(2), None);
        pass(500);
        let last = made(b, 10, "the last one");
        for _ in 0..5 {
            steps.session.event(passed_on, &old).unwrap();
        }
        steps.session.event(passed_on, &last).unwrap();
        assert_eq!(steps.texts(), ["the last one"]);
        for clock in 11..=14 {
            let event = made(b, clock, "at once");
            steps.session.event(direct, &event).unwrap();
        }
        assert_eq!(steps.texts().len(), 4);
        // An event which waits belongs to the link of its source once it came over that as well.
        let waits = made(b, 15, "waits");
        for arrival in [passed_on, direct, passed_on] {
            steps.session.event(arrival, &waits).unwrap();
        }
        steps.link(3).disconnected();
        pass(500);
        steps.maintains();
        assert_eq!(steps.texts(), ["waits"]);
    });
}
/// Several sources can have an event waiting which came over the same link.
#[test]
fn a_round_writes_one_held_event_for_each_link() {
    let _alone = alone();
    Steps::run_ends(members_up_to(3), Version::Second, |steps, b, c| {
        pass(300);
        let sources: [(u8, &Peer); 2] = [(2, b), (3, c)];
        for (clock, (seed, peer)) in (1..).zip(sources) {
            let (event, arrival) = (made(peer, clock, "held"), steps.arrival(3, seed));
            let at = steps.at(seed);
            steps.session.hold(at, arrival, &event).unwrap();
        }
        pass(APPLY_RETRY_INTERVAL_MS);
        for left in [1, 0] {
            let at = steps.at(3);
            steps.session.receive(at).unwrap();
            for _ in 0..2 {
                steps.maintains();
                let held = [steps.held(2), steps.held(3)];
                assert_eq!(held.iter().flatten().count(), left);
            }
        }
    });
}

/// Device 3 is broken: it repeats copies all the time and does not know the order. Devices 1 and 2
/// work as if it was not there, and device 1 does a limited amount of work for it.
#[test]
fn the_others_stay_in_sync_both_ways_while_one_member_floods() {
    let _alone = alone();
    let relay = Harness::new();
    let mode = members_up_to(3);
    let ahead = How {
        stored_clock: 1 << 32,
        ..PATIENT
    };
    let a = start_with(&mode, 1, &relay, ahead);
    let (mut c, _guard) = by_hand_as(3, 1, &mode, &relay);
    let b = start_with(&mode, 2, &relay, PATIENT);
    c.synchronize();
    a.wait_ready_links(2);
    b.wait_ready_links(1);
    a.copy("before the flood");
    b.holds("before the flood");
    // The events of device 3 claim to be 300 ms old, and are to be from this session.
    pass(700);
    let (stop, sent) = (
        Arc::new(AtomicBool::new(false)),
        Arc::<AtomicU64>::default(),
    );
    let (started, before) = (wire::now().unwrap(), a.commits.load(Ordering::Relaxed));
    let of_third = made(&c, 1, "-").context();
    let Peer {
        protocol,
        session,
        mut input,
        output,
        ..
    } = c;
    let output = Arc::new(Mutex::new(output));
    // Its connection lasts for as long as the test takes.
    let (clock, answers) = (scenario::clock(), output.clone());
    thread::spawn(move || {
        clock.enter();
        while let Ok((kind, bytes)) = wire::read_any(&mut input) {
            if kind == Kind::Request {
                let reply = protocol.clock_reply(&bytes, &session).unwrap();
                let _ = wire::send(&mut *answers.lock().unwrap(), Kind::Reply, &reply);
            }
        }
    });
    let flood = {
        let (stop, sent, clock) = (stop.clone(), sent.clone(), scenario::clock());
        thread::spawn(move || {
            clock.enter();
            let identity = process(3).identity;
            while !stop.load(Ordering::Relaxed) {
                let next = sent.fetch_add(1, Ordering::Relaxed) + 1;
                let context = crate::events::EventContext {
                    sequence: next,
                    lamport: next,
                    created_boot_ms: wire::now().unwrap() - 300,
                    ..of_third
                };
                let event = SignedTextEvent::sign(context, "flood", &identity).unwrap();
                let event = event.to_wire();
                wire::send(&mut *output.lock().unwrap(), Kind::Event, &event).unwrap();
                // One for each round of device 1 at most.
                thread::sleep(Duration::from_millis(2));
            }
        })
    };
    let rounds = [("b1", "a1"), ("b2", "a2"), ("b3", "a3"), ("b4", "a4")];
    for (from_b, from_a) in rounds {
        let more = sent.load(Ordering::Relaxed) + 100;
        a.until("no flood", |_| sent.load(Ordering::Relaxed) >= more);
        b.copy(from_b);
        a.holds(from_b);
        a.copy(from_a);
        b.holds(from_a);
    }
    let elapsed = wire::now().unwrap() - started;
    let commits = a.commits.load(Ordering::Relaxed) - before;
    stop.store(true, Ordering::Relaxed);
    let copies = rounds.len() as u64;
    // For device 3, and at most three for each copy of the others.
    let limit = 2 * (6 + elapsed / 500) + 2 * 3 * copies;
    assert!(commits <= limit, "{commits} commits in {elapsed} ms");
    assert_eq!(a.applied.try_iter().count() as u64, copies);
    assert_eq!([a.lost_links(), b.lost_links()], [0, 0]);
    flood.join().unwrap();
    stop_all([a, b]);
}
