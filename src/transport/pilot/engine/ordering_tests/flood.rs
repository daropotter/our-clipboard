//! A member which raises the logical clock of one device all the time, and what that may not do to
//! the links of this device to others.
use super::several::*;
use super::*;

/// An event of the current session of this peer, made without its disk. It is old enough that its
/// age does not stand in the way. The clock is also its sequence, which only has to rise.
pub(super) fn event_at(peer: &Peer, clock: u64, text: &str) -> SignedTextEvent {
    let event = event_made(peer, clock, text, wire::now().unwrap());
    pass(300);
    event
}
/// The same with this time of creation. No time passes.
pub(super) fn event_made(peer: &Peer, clock: u64, text: &str, created: u64) -> SignedTextEvent {
    let context = crate::events::EventContext {
        group: members::group().0,
        membership: peer.protocol.membership(),
        session: peer.protocol.own().session,
        sequence: clock,
        lamport: clock,
        created_unix_ms: 1,
        created_boot_ms: created,
        ttl_ms: steps_ttl(),
    };
    let own = peer.protocol.own().key;
    let seed = (1..=3).find(|seed| members::key(*seed) == own).unwrap();
    SignedTextEvent::sign(context, text, &process(seed).identity).unwrap()
}
impl Peer {
    /// The same session on a new connection to device 1, with this membership.
    fn meet_again(&mut self, mode: &Mode, seed: u8, (mut input, mut output): Streams) {
        let directory = tempfile::tempdir().unwrap();
        let store = mode.store(seed, directory.path()).unwrap();
        let own = self.protocol.own();
        let introduction = Introduction {
            key: own.key,
            session: own.session,
            ttl_ms: steps_ttl(),
            watermark: self.protocol.watermark(),
        };
        let (store, key) = (Mutex::new(store), members::key(1));
        let met = exchange::meet(&store, &key, introduction, &mut input, &mut output);
        let (hello, head) = met.unwrap();
        let watermark = hello.from.watermark;
        self.protocol.observe_watermark(watermark).unwrap();
        if head.0 != self.protocol.membership() {
            self.protocol.rebind_membership(head.0).unwrap();
            self.protocol.admit_member(self.session).unwrap();
        }
        (self.input, self.output) = (input, output);
    }
    /// Read until an event has at least this clock.
    fn event_from(&mut self, clock: u64) -> SignedTextEvent {
        std::iter::repeat_with(|| self.event())
            .find(|event| event.context().lamport >= clock)
            .unwrap()
    }
    /// Read until this text comes.
    fn is_sent(&mut self, text: &str) {
        loop {
            let event = self.event();
            let key = members::key(1);
            if event.verify_with_trusted_key(&key).unwrap().text() == text {
                break;
            }
        }
    }
}
impl Steps<'_, '_> {
    /// Device 3 copies something with a higher clock than all before.
    fn raise(&mut self, c: &Peer) {
        self.raise_to(c, self.session.protocol.watermark() + 10);
    }
    fn raise_to(&mut self, c: &Peer, clock: u64) {
        self.offer(&event_at(c, clock, "flood"));
        let at = self.at(3);
        self.session.receive(at).unwrap();
        assert_eq!(self.session.protocol.winner_clock(), clock);
    }
    /// Device 2 returns with this membership. `meanwhile` runs once the clock for the hello of this
    /// device was read, and before the session takes the connection.
    fn meet_again(&mut self, mode: &Mode, b: &mut Peer, meanwhile: impl FnOnce(&mut Self)) {
        let (at, now) = (self.at(2), wire::now().unwrap());
        self.session.disconnected(at, now).unwrap();
        self.session.publish_clock();
        let hello = Hello {
            peer: self.session.own.peer,
            ttl: steps_ttl(),
            watermark: self.session.own.watermark.load(Ordering::Relaxed),
        };
        meanwhile(self);
        let ((input, output), theirs) = pipes();
        let (version, key) = (b.version, members::key(2));
        let end = (self.member.clone(), key, Contents::History);
        let clock = scenario::clock();
        let link = thread::scope(|scope| {
            scope.spawn(|| {
                clock.enter();
                b.meet_again(mode, 2, theirs);
            });
            Link::open_member(input, output, hello, end, version, None, None)
        });
        let link = link.unwrap().0;
        self.session.adopt(key, link, wire::now().unwrap()).unwrap();
    }
    /// Rounds of the session until `other` is done at the other end.
    pub(super) fn while_other(&mut self, other: impl FnOnce() + Send) {
        let until = Instant::now() + WAIT;
        let clock = scenario::clock();
        thread::scope(|scope| {
            let other = scope.spawn(|| {
                clock.enter();
                other();
            });
            while !other.is_finished() {
                if Instant::now() >= until {
                    // Ends what the other end waits for.
                    for channel in &mut self.session.peers.channels {
                        channel.link = None;
                    }
                    panic!("nothing happens");
                }
                self.round();
            }
        });
    }
    /// It takes a millisecond, for the test as well.
    fn round(&mut self) {
        let now = wire::now().unwrap();
        for at in 0..self.session.peers.channels.len() {
            self.session.receive(at).unwrap();
            self.session.greet(at, now).unwrap();
        }
        self.session.take_stated().unwrap();
        self.session.next_retry = 0;
        self.session.maintain(now).unwrap();
        self.session.send(now).unwrap();
        thread::sleep(Duration::from_millis(1));
        pass(1);
    }
    fn until(&mut self, what: &str, mut done: impl FnMut(&mut Self) -> bool) {
        let until = Instant::now() + WAIT;
        while !done(self) {
            assert!(Instant::now() < until, "{what}");
            self.round();
        }
    }
    /// Receives from device 2 and sends nothing.
    pub(super) fn judges_second(&mut self, mut done: impl FnMut(&mut Self) -> bool) {
        let (at, until) = (self.at(2), Instant::now() + WAIT);
        while !done(self) {
            assert!(Instant::now() < until, "not received");
            self.session.receive(at).unwrap();
            self.session.maintain(wire::now().unwrap()).unwrap();
            thread::sleep(Duration::from_millis(1));
            pass(1);
        }
    }
    fn is_linked(&mut self) -> bool {
        self.link(2).failure().is_none()
    }
    fn second(&mut self) -> &mut Channel {
        let at = self.at(2);
        &mut self.session.peers.channels[at]
    }
    /// Device 2 is told the clock of the copy which wins here.
    fn tells(&mut self, b: &mut Peer) {
        let clock = self.session.protocol.winner_clock();
        let mut told = None;
        self.while_other(|| told = Some(b.event_from(clock)));
        // As an older device does it. This is written to its disk, for which no time passes here.
        let session = b.session;
        b.protocol
            .observe_event_clock(&told.unwrap(), &session)
            .unwrap();
        assert!(b.protocol.watermark() >= clock);
    }
    /// Device 2 copies like the real one, after all which it has heard of, and sends that once.
    fn copy_of_second(&mut self, b: &mut Peer, text: &str) {
        let event = event_at(b, b.protocol.watermark() + 1, text);
        b.protocol
            .observe_watermark(event.context().lamport)
            .unwrap();
        wire::send(&mut b.output, Kind::Event, &event.to_wire()).unwrap();
    }
    fn applies(&mut self, text: &str) {
        self.until(&format!("{text} is not applied"), |steps| {
            steps.applied.try_recv().as_deref() == Ok(text)
        });
    }
}

/// The hello of a new connection is read before the exchange with the other member, so the clock can
/// have been raised again when the connection is there.
#[test]
fn a_clock_raised_during_each_exchange_does_not_keep_two_other_members_apart() {
    let _alone = alone();
    for version in [Version::First, Version::Second] {
        Steps::run_ends(members_up_to(3), version, |steps, b, c| {
            for _ in 0..3 {
                steps.meet_again(&members_up_to(3), b, |steps| steps.raise(c));
                assert!(steps.is_linked(), "the new link was closed at once");
                steps.while_other(|| b.synchronize());
                steps.until("never ready", |steps| steps.second().ready());
            }
            steps.tells(b);
            steps.copy_of_second(b, "from device 2");
            steps.applies("from device 2");
            steps.local_copy("from device 1");
            steps.while_other(|| b.is_sent("from device 1"));
            assert!(steps.is_linked());
        });
    }
}

/// Between two copies of device 2 the clock is raised several times, to the very ceiling as well.
/// Only its first copy is lost: nobody could know that it has to be told.
#[test]
fn a_member_which_was_behind_once_is_told_every_time_and_its_next_copies_win() {
    let _alone = alone();
    for (version, to_the_ceiling) in [
        (Version::First, false),
        (Version::Second, false),
        (Version::Second, true),
    ] {
        Steps::run_ends(members_up_to(3), version, |steps, b, c| {
            steps.raise(c);
            steps.copy_of_second(b, "behind");
            steps.until("not noticed", |steps| steps.second().source.behind);
            for text in ["first", "second", "third"] {
                steps.tells(b);
                for _ in 0..2 {
                    if to_the_ceiling {
                        steps.raise_to(c, steps.session.own.wall.ceiling());
                    } else {
                        steps.raise(c);
                    }
                }
                steps.tells(b);
                steps.copy_of_second(b, text);
                steps.applies(text);
                steps.local_copy("to device 2");
                steps.while_other(|| b.is_sent("to device 2"));
                assert!(steps.is_linked());
            }
        });
    }
}
/// Its copy loses against one of device 3, but by then a copy of this device has replaced that one and
/// was sent to device 2. So device 2 knows the winner, and still cannot see what device 3 does.
#[test]
fn an_own_copy_does_not_hide_that_a_member_was_behind() {
    let _alone = alone();
    for version in [Version::First, Version::Second] {
        Steps::run_ends(members_up_to(3), version, |steps, b, c| {
            steps.raise(c);
            steps.local_copy("replaces it");
            steps.while_other(|| b.is_sent("replaces it"));
            // Made before that one arrived.
            let event = event_at(b, 1, "behind");
            wire::send(&mut b.output, Kind::Event, &event.to_wire()).unwrap();
            steps.judges_second(|steps| steps.second().source.behind);
            steps.raise(c);
            steps.tells(b);
            steps.copy_of_second(b, "the next one");
            steps.applies("the next one");
        });
    }
}
/// Of two copies with the same clock the one of the higher device ID wins. The copies need not have
/// been made at the same time: device 2 has only not heard of the other one.
#[test]
fn a_member_which_loses_only_by_its_device_id_was_behind_as_well() {
    let _alone = alone();
    let id = |seed| DeviceId::from_public_key(&members::key(seed));
    assert!(id(2) < id(3));
    for (version, own_copy) in [
        (Version::First, false),
        (Version::Second, false),
        (Version::First, true),
        (Version::Second, true),
    ] {
        Steps::run_ends(members_up_to(3), version, |steps, b, c| {
            steps.raise(c);
            let clock = steps.session.protocol.winner_clock();
            if own_copy {
                steps.local_copy("replaces it");
                steps.while_other(|| b.is_sent("replaces it"));
            }
            let event = event_at(b, clock, "the same clock");
            wire::send(&mut b.output, Kind::Event, &event.to_wire()).unwrap();
            steps.judges_second(|steps| steps.second().source.copied == clock);
            assert!(steps.second().source.behind);
            // It did not win, so device 3 has missed nothing.
            let third = steps.at(3);
            assert_eq!(steps.session.peers.channels[third].source.others, 0);
            // The next one would lose in the same way.
            let next = steps.session.protocol.winner_clock() + 1;
            b.protocol.observe_watermark(next - 1).unwrap();
            steps.raise_to(c, next);
            steps.tells(b);
            steps.copy_of_second(b, "the next one");
            steps.applies("the next one");
            assert!(steps.is_linked());
        });
    }
}
/// A source does not repeat a copy once it was told that this one is too old. The copy which would
/// have told it the clock stays here, because Idle begins.
#[test]
fn a_member_is_told_the_clock_even_if_it_says_nothing_more() {
    let _alone = alone();
    for version in [Version::First, Version::Second] {
        Steps::run_ends(members_up_to(3), version, |steps, b, c| {
            steps.raise(c);
            steps.local_copy("does not get to device 2");
            // As if its link had no room for so long.
            steps.second().peer_ready = false;
            steps.pass_text();
            assert!(steps.session.outgoing.as_ref().unwrap().published);
            steps.second().peer_ready = true;
            steps.second().last_sent = Some(u64::MAX);
            steps.copy_of_second(b, "behind");
            steps.judges_second(|steps| steps.second().source.behind);
            steps.session.set_idle(true).unwrap();
            assert!(steps.session.outgoing.is_none());
            steps.tells(b);
            steps.session.set_idle(false).unwrap();
            steps.copy_of_second(b, "after that");
            steps.applies("after that");
            assert!(steps.is_linked());
        });
    }
}
fn statements(frames: &[(Kind, Vec<u8>)]) -> usize {
    let events = frames.iter().filter(|(kind, _)| *kind == Kind::Event);
    events
        .filter(|(_, bytes)| {
            Protocol::is_clock_statement(&SignedTextEvent::from_wire(bytes).unwrap())
        })
        .count()
}
#[test]
fn the_clock_is_stated_only_to_who_needs_it_and_not_too_often() {
    let _alone = alone();
    let sent = Steps::run_ends(members_up_to(3), Version::Second, |steps, b, c| {
        let at = |steps: &mut Steps, now, due| {
            let until = Instant::now() + WAIT;
            loop {
                steps.session.state_clock(now).unwrap();
                let stated = steps.second().last_statement == Some(now);
                if stated == due {
                    break;
                }
                // The link can be busy with a clock request.
                assert!(due && Instant::now() < until, "at {now}: {stated}");
                thread::sleep(Duration::from_millis(1));
            }
        };
        steps.raise(c);
        // As far as this device knows, it may have heard of that from device 3.
        at(steps, 10_000, false);
        steps.copy_of_second(b, "behind");
        steps.judges_second(|steps| steps.second().source.behind);
        at(steps, 10_000, true);
        at(steps, 20_000, false);
        steps.raise(c);
        at(steps, 20_000, true);
        for now in [20_000, 20_500, 20_999] {
            steps.raise(c);
            let told = steps.second().told;
            steps.session.state_clock(now).unwrap();
            assert_eq!(steps.second().told, told);
        }
        at(steps, 21_000, true);
        // It says itself that it knows.
        steps.raise(c);
        b.protocol
            .observe_watermark(steps.session.protocol.watermark())
            .unwrap();
        steps.copy_of_second(b, "up to date");
        steps.judges_second(|steps| steps.applied.try_recv().as_deref() == Ok("up to date"));
        at(steps, 30_000, false);
    });
    assert_eq!(sent.map(|frames| statements(&frames)), [3, 0]);
}
/// Device 3 has raised the own clock to the ceiling with a hello or a statement, without a copy. A
/// member whose date is late could not take that over, and does not need it.
#[test]
fn only_the_clock_which_the_next_copy_needs_is_stated() {
    let _alone = alone();
    for version in [Version::First, Version::Second] {
        Steps::run_ends(members_up_to(3), version, |steps, b, c| {
            let highest = steps.session.own.wall.ceiling();
            steps.raise(c);
            let winner = steps.session.protocol.winner_clock();
            let statement = c.protocol.clock_statement(highest).unwrap();
            steps.offer(&statement);
            let third = steps.at(3);
            steps.session.receive(third).unwrap();
            steps.session.take_stated().unwrap();
            assert_eq!(steps.session.protocol.watermark(), highest);
            steps.copy_of_second(b, "behind");
            steps.until("not told", |steps| steps.second().last_statement.is_some());
            assert_eq!(steps.second().source.knows, winner);
            let mut stated = None;
            steps.while_other(|| stated = Some(b.event().context().lamport));
            assert_eq!(stated, Some(winner));
            b.protocol.observe_watermark(winner).unwrap();
            steps.copy_of_second(b, "the next one");
            steps.applies("the next one");
        });
    }
}
/// What the other end makes of it.
#[test]
fn a_stated_clock_is_taken_over_as_from_a_hello_and_is_never_text() {
    let _alone = alone();
    let [_, to_c] = Steps::run_as(Version::Second, |steps, c| {
        let wall = steps.session.own.wall.clone();
        let at = steps.at(3);
        let later = |ms: u64| WallClock::at(wall.unix_ms() + ms).ceiling();
        let state = |steps: &mut Steps, c: &mut Peer, clock| {
            let statement = c.protocol.clock_statement(clock).unwrap();
            assert_eq!(statement.context().lamport, clock);
            steps.offer(&statement);
            steps.session.receive(at)?;
            steps.session.take_stated()
        };
        for (clock, idle) in [(50, false), (60, true)] {
            steps.session.set_idle(idle).unwrap();
            state(steps, c, clock).unwrap();
            assert_eq!(steps.session.protocol.watermark(), clock);
            assert_eq!(steps.session.protocol.winner_clock(), 0);
            assert!(steps.session.protocol.pending_source().is_none());
        }
        steps.session.set_idle(false).unwrap();
        // Allowed in a minute, and then taken over without another word.
        let soon = later(60_000);
        state(steps, c, soon).unwrap();
        assert_eq!(steps.session.protocol.watermark(), 60);
        assert!(steps.session.peers.channels[at].ready());
        wall.set(wall.unix_ms() + 60_000);
        steps.session.greet(at, wire::now().unwrap()).unwrap();
        assert_eq!(steps.session.protocol.watermark(), soon);
        // Nobody speaks for another member.
        let context = c.protocol.clock_statement(soon + 1).unwrap().context();
        let foreign = SignedTextEvent::sign(context, "-", &process(2).identity).unwrap();
        steps.offer(&foreign);
        assert_eq!(steps.session.receive(at), Err(Error::Frame));
        // Far beyond what the date allows: the connection ends, and the next hello is refused for
        // the right reason.
        let far = later(25 * 60 * 1000);
        assert_eq!(state(steps, c, far), Ok(()));
        assert_eq!(steps.session.protocol.watermark(), soon);
        assert!(steps.session.peers.channels[at].announced_beyond);
        assert_eq!(steps.link(3).failure(), Some(Error::Io));
        assert!(steps.applied.try_recv().is_err());
    });
    assert!(to_c.iter().all(|(kind, _)| *kind != Kind::Receipt));
}
/// Device 2 returns with the removal of device 3, which raised the clock once more after the hello.
/// Its last copy still wins, and there is nobody left who could tell the clock.
#[test]
fn the_only_member_left_is_told_the_clock_of_a_removed_one() {
    let _alone = alone();
    let less = next(&members_up_to(3), |head| members::remove(head, 2, 3));
    for version in [Version::First, Version::Second] {
        Steps::run_ends(members_up_to(3), version, |steps, b, c| {
            steps.meet_again(&less, b, |steps| steps.raise(c));
            assert_eq!(steps.session.peers.channels.len(), 1);
            steps.while_other(|| b.synchronize());
            steps.until("never ready", |steps| steps.second().ready());
            steps.tells(b);
            steps.copy_of_second(b, "from device 2");
            steps.applies("from device 2");
        });
    }
}
/// The source of a buffered copy is told so and does not repeat it, nor is it asked to when another
/// copy takes its place.
#[test]
fn a_member_whose_buffered_copy_was_replaced_is_told_the_clock() {
    let _alone = alone();
    Steps::run_ends(members_up_to(3), Version::Second, |steps, b, c| {
        steps.session.set_idle(true).unwrap();
        steps.copy_of_second(b, "buffered");
        steps.judges_second(|steps| steps.session.protocol.pending_source().is_some());
        assert!(!steps.second().source.behind);
        steps.raise(c);
        steps.tells(b);
        assert!(steps.second().source.behind);
    });
}
/// It could lower its clock again after its hello has left. Then its copies say so.
#[test]
fn what_a_member_stated_in_its_hello_does_not_count_against_a_copy_which_is_behind() {
    let _alone = alone();
    Steps::run_ends(members_up_to(3), Version::Second, |steps, b, c| {
        b.protocol.observe_watermark(1000).unwrap();
        steps.meet_again(&members_up_to(3), b, |steps| steps.raise(c));
        let winner = steps.session.protocol.winner_clock();
        assert!(steps.second().told < winner && winner < 1000);
        assert!(!steps.second().source.behind);
        steps.while_other(|| b.synchronize());
        steps.until("never ready", |steps| steps.second().ready());
        let event = event_at(b, winner - 1, "behind");
        wire::send(&mut b.output, Kind::Event, &event.to_wire()).unwrap();
        steps.until("not told", |steps| steps.second().last_statement.is_some());
        assert!(steps.is_linked());
    });
}
/// Each of them can take a disk commit, which clock replies to others have to wait for.
#[test]
fn a_round_writes_one_event_of_each_member_and_all_stated_clocks_at_once() {
    let _alone = alone();
    Steps::run_as(Version::Second, |steps, c| {
        let clock = steps.session.protocol.watermark();
        let (sender, incoming) = std::sync::mpsc::sync_channel(8);
        for more in 1..=4 {
            let event = event_at(c, clock + 10 * more, "flood");
            let frame = (Kind::Event, event.to_wire().into());
            sender.send(Ok(frame)).unwrap();
        }
        steps.link(3).incoming = incoming;
        let at = steps.at(3);
        steps.session.receive(at).unwrap();
        assert_eq!(steps.session.protocol.winner_clock(), clock + 10);
        assert_eq!(steps.link(3).incoming.try_iter().count(), 3);
        // The same one again costs nothing.
        let event = event_at(c, clock + 20, "flood");
        for _ in 0..3 {
            let frame = (Kind::Event, event.to_wire().into());
            sender.send(Ok(frame)).unwrap();
        }
        steps.session.receive(at).unwrap();
        assert!(steps.session.peers.channels[at].wrote);
        assert_eq!(steps.session.protocol.winner_clock(), clock + 20);
        steps.session.receive(at).unwrap();
        assert!(!steps.session.peers.channels[at].wrote);
        assert_eq!(steps.link(3).incoming.try_iter().count(), 0);
        // One which was held is not judged in a round which has written already.
        steps.hold(event_at(c, clock + 30, "held"));
        steps.session.peers.channels[at].wrote = true;
        steps.session.judge_held(at).unwrap();
        assert_eq!(steps.session.protocol.winner_clock(), clock + 20);
        steps.session.receive(at).unwrap();
        steps.session.judge_held(at).unwrap();
        assert_eq!(steps.session.protocol.winner_clock(), clock + 30);
        // Several statements are one write.
        let clock = steps.session.protocol.watermark();
        for more in [20, 30, 10] {
            let statement = c.protocol.clock_statement(clock + more).unwrap();
            let frame = (Kind::Event, statement.to_wire().into());
            sender.send(Ok(frame)).unwrap();
            steps.session.receive(at).unwrap();
            assert_eq!(steps.session.protocol.watermark(), clock);
        }
        steps.session.take_stated().unwrap();
        assert_eq!(steps.session.protocol.watermark(), clock + 30);
    });
}
/// Nobody else has moved the clock there. The wire stays as it was.
#[test]
fn two_devices_which_were_always_alone_never_state_the_clock_outside_of_a_hello() {
    let _alone = alone();
    for mode in [Mode::Pair, group()] {
        let (ours, theirs) = pipes();
        let a = Device::start(&mode, 1, 2, Some(ours), None);
        let mut b = Peer::meet(&mode, 2, theirs, || {});
        b.synchronize();
        a.wait("ready", 1);
        for text in ["one", "two", "three"] {
            a.copy(text);
        }
        let older = b.copy("older");
        b.send(&older);
        for _ in 0..4 {
            assert!(!Protocol::is_clock_statement(&b.event()));
        }
        a.stop().unwrap();
    }
}

/// Device 3, raising the clock of a running device 1 as fast as that takes it: some events are
/// always on their way.
struct Flood {
    stop: Arc<AtomicBool>,
    raised: Arc<AtomicU64>,
    /// Keeps the connection.
    _output: Arc<Mutex<Box<dyn Write + Send>>>,
    thread: Option<thread::JoinHandle<u64>>,
}
impl Flood {
    fn start(peer: Peer, clock: Arc<AtomicU64>) -> Self {
        let (stop, raised) = (
            Arc::new(AtomicBool::new(false)),
            Arc::<AtomicU64>::default(),
        );
        let (ended, count) = (stop.clone(), raised.clone());
        let Peer {
            protocol,
            session,
            mut input,
            output,
            ..
        } = peer;
        let output = Arc::new(Mutex::new(output));
        let (answers, kept) = (output.clone(), output.clone());
        let context = crate::events::EventContext {
            group: members::group().0,
            membership: protocol.membership(),
            session: protocol.own().session,
            sequence: 0,
            lamport: 0,
            created_unix_ms: 1,
            created_boot_ms: 0,
            ttl_ms: 10_000,
        };
        let (reader, writer) = (scenario::clock(), scenario::clock());
        thread::spawn(move || {
            reader.enter();
            while let Ok((kind, bytes)) = wire::read_any(&mut input) {
                if kind == Kind::Request {
                    let reply = protocol.clock_reply(&bytes, &session).unwrap();
                    let mut output = answers.lock().unwrap();
                    let _ = wire::send(&mut *output, Kind::Reply, &reply);
                }
            }
        });
        let thread = thread::spawn(move || {
            writer.enter();
            let identity = process(3).identity;
            let reaches = |event: u64| {
                let until = Instant::now() + WAIT;
                while clock.load(Ordering::Relaxed) < event && Instant::now() < until {
                    thread::sleep(Duration::from_millis(1));
                }
            };
            let mut last = 0;
            while !ended.load(Ordering::Relaxed) {
                let next = last.max(clock.load(Ordering::Relaxed)) + 10;
                last = next;
                let context = crate::events::EventContext {
                    sequence: next,
                    lamport: next,
                    created_boot_ms: wire::now().unwrap() - 300,
                    ..context
                };
                let event = SignedTextEvent::sign(context, "flood", &identity).unwrap();
                wire::send(&mut *output.lock().unwrap(), Kind::Event, &event.to_wire()).unwrap();
                reaches(next.saturating_sub(40));
                count.fetch_add(1, Ordering::Relaxed);
            }
            // None is left on its way.
            reaches(last);
            last
        });
        Self {
            stop,
            raised,
            _output: kept,
            thread: Some(thread),
        }
    }
    fn wait(&self, more: u64) {
        let (from, until) = (self.raised.load(Ordering::Relaxed), Instant::now() + WAIT);
        while self.raised.load(Ordering::Relaxed) < from + more {
            assert!(Instant::now() < until, "the clock is not raised any more");
            thread::sleep(Duration::from_millis(5));
        }
    }
    /// Returns the clock of the last event.
    fn stop(&mut self) -> u64 {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap()
    }
}
impl Device {
    /// How often a link was ready and then was not.
    pub(super) fn lost_links(&self) -> usize {
        let mut ready = std::collections::BTreeSet::new();
        let mut lost = 0;
        for record in self.records() {
            if let (Some(link), Some(state)) =
                (record["link"].as_u64(), record["link_state"].as_str())
            {
                if state == "ready" {
                    ready.insert(link);
                } else if ready.remove(&link) {
                    lost += 1;
                }
            }
        }
        lost
    }
}

/// Real sessions of devices 1 and 2, for much longer than a new connection takes.
#[test]
fn two_members_stay_connected_while_a_third_one_floods_one_of_them() {
    let _alone = alone();
    for first_version_only in [false, true] {
        let relay = Harness::new();
        let mode = members_up_to(3);
        let lasting = How {
            ttl: Some(10_000),
            ..PATIENT
        };
        let older = How {
            first_version_only,
            ..lasting
        };
        let a = start_with(&mode, 1, &relay, lasting);
        let (mut c, _guard) = by_hand_as(3, 1, &mode, &relay);
        let b = start_with(&mode, 2, &relay, older);
        c.synchronize();
        a.wait_ready_links(2);
        b.wait_ready_links(1);
        // Its events claim to be 300 ms old. Before that they would be older than the session, and
        // nobody is told of a clock which only such an event had.
        pass(700);
        let mut flood = Flood::start(c, a.logical_clock.clone());
        flood.wait(2);
        for (from_b, from_a) in [("b1", "a1"), ("b2", "a2"), ("b3", "a3"), ("b4", "a4")] {
            // Against the flood it can win or lose, but it is judged.
            b.copy(from_b);
            flood.wait(3);
            a.copy(from_a);
            b.holds(from_a);
        }
        assert_eq!([a.lost_links(), b.lost_links()], [0, 0]);
        let last = flood.stop();
        b.has_heard_of(last);
        b.copy("after the flood");
        a.holds("after the flood");
        assert_eq!([b.lost_links(), a.count("peer_session_replaced")], [0, 0]);
        stop_all([a, b]);
    }
}
