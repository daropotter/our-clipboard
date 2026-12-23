//! A member which raises the logical clock of one device all the time, and what that may not do to
//! the links of this device to others.
use super::several::*;
use super::*;

/// An event of the current session of this peer, made without its disk. It is old enough that its
/// age does not stand in the way. The clock is also its sequence, which only has to rise.
fn event_at(peer: &Peer, clock: u64, text: &str) -> SignedTextEvent {
    let context = crate::events::EventContext {
        group: members::group().0,
        membership: peer.protocol.membership(),
        session: peer.protocol.own().session,
        sequence: clock,
        lamport: clock,
        created_unix_ms: 1,
        created_boot_ms: wire::now().unwrap(),
        ttl_ms: TTL,
    };
    let own = peer.protocol.own().key;
    let seed = (1..=3).find(|seed| members::key(*seed) == own).unwrap();
    let event = SignedTextEvent::sign(context, text, &process(seed).identity).unwrap();
    thread::sleep(Duration::from_millis(300));
    event
}
impl Peer {
    /// The same session on a new connection to device 1.
    fn meet_again(&mut self, seed: u8, (mut input, mut output): Streams) {
        let directory = tempfile::tempdir().unwrap();
        let store = members_up_to(3).store(seed, directory.path()).unwrap();
        let own = self.protocol.own();
        let introduction = Introduction {
            key: own.key,
            session: own.session,
            ttl_ms: TTL,
            watermark: self.protocol.watermark(),
        };
        let (store, key) = (Mutex::new(store), members::key(1));
        let met = exchange::meet(&store, &key, introduction, &mut input, &mut output);
        let watermark = met.unwrap().0.from.watermark;
        self.protocol.observe_watermark(watermark).unwrap();
        (self.input, self.output) = (input, output);
    }
    /// Read events as an older device would, until the clock is this far.
    fn learn(&mut self, clock: u64) {
        while self.protocol.watermark() < clock {
            let event = self.event();
            let session = self.session;
            self.protocol.observe_event_clock(&event, &session).unwrap();
        }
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
    /// Device 2 returns. `meanwhile` runs when the exchange, and with it the hello of this device,
    /// is over, and before the session takes the connection.
    fn meet_again(&mut self, b: &mut Peer, meanwhile: impl FnOnce(&mut Self)) {
        let (at, now) = (self.at(2), wire::now().unwrap());
        self.session.disconnected(at, now).unwrap();
        self.session.publish_clock();
        let hello = Hello {
            peer: self.session.own.peer,
            ttl: TTL,
            watermark: self.session.own.watermark.load(Ordering::Relaxed),
        };
        let ((input, output), theirs) = pipes();
        let (version, key) = (b.version, members::key(2));
        let end = (self.member.clone(), key);
        let link = thread::scope(|scope| {
            scope.spawn(|| b.meet_again(2, theirs));
            Link::open_member(input, output, hello, end, version, None, None)
        });
        meanwhile(self);
        let link = link.unwrap().0;
        self.session.adopt(key, link, wire::now().unwrap()).unwrap();
    }
    /// Rounds of the session until `other` is done at the other end.
    fn while_other(&mut self, other: impl FnOnce() + Send) {
        let until = Instant::now() + WAIT;
        thread::scope(|scope| {
            let other = scope.spawn(other);
            while !other.is_finished() {
                assert!(Instant::now() < until, "nothing happens");
                self.round();
            }
        });
    }
    fn round(&mut self) {
        let now = wire::now().unwrap();
        for at in 0..self.session.peers.channels.len() {
            self.session.receive(at).unwrap();
            self.session.greet(at, now).unwrap();
        }
        self.session.next_retry = 0;
        self.session.maintain(now).unwrap();
        self.session.send(now).unwrap();
        thread::sleep(Duration::from_millis(1));
    }
    fn until(&mut self, what: &str, mut done: impl FnMut(&mut Self) -> bool) {
        let until = Instant::now() + WAIT;
        while !done(self) {
            assert!(Instant::now() < until, "{what}");
            self.round();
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
        self.while_other(|| b.learn(clock));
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
        Steps::run_ends(version, |steps, b, c| {
            for _ in 0..3 {
                steps.meet_again(b, |steps| steps.raise(c));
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
        Steps::run_ends(version, |steps, b, c| {
            steps.raise(c);
            steps.copy_of_second(b, "behind");
            steps.until("not noticed", |steps| steps.second().behind);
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
/// A source does not repeat a copy once it was told that this one is too old. The copy which would
/// have told it the clock stays here, because Idle begins.
#[test]
fn a_member_is_told_the_clock_even_if_it_says_nothing_more() {
    let _alone = alone();
    for version in [Version::First, Version::Second] {
        Steps::run_ends(version, |steps, b, c| {
            steps.raise(c);
            steps.local_copy("does not get to device 2");
            // As if its link had no room for so long.
            steps.second().peer_ready = false;
            steps.pass_text();
            assert!(steps.session.outgoing.as_ref().unwrap().published);
            steps.second().peer_ready = true;
            steps.second().last_sent = Some(u64::MAX);
            steps.copy_of_second(b, "behind");
            let at = steps.at(2);
            steps.until("not noticed", |steps| {
                steps.session.receive(at).unwrap();
                steps.second().behind
            });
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
    let sent = Steps::run_ends(Version::Second, |steps, b, c| {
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
        let second = steps.at(2);
        while !steps.second().behind {
            steps.session.receive(second).unwrap();
        }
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
        while steps.applied.try_recv().as_deref() != Ok("up to date") {
            steps.session.receive(second).unwrap();
        }
        at(steps, 30_000, false);
    });
    assert_eq!(sent.map(|frames| statements(&frames)), [3, 0]);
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
            c.protocol.observe_watermark(clock).unwrap();
            let statement = c.protocol.clock_statement().unwrap();
            assert_eq!(statement.context().lamport, clock);
            steps.offer(&statement);
            steps.session.receive(at)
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
        let mut context = c.protocol.clock_statement().unwrap().context();
        context.lamport += 1;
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
/// There, nobody else moves the clock. The wire stays as it was.
#[test]
fn two_devices_alone_never_state_the_clock_outside_of_a_hello() {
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

/// Device 3, raising the clock of a running device 1 as fast as that takes it.
struct Flood {
    stop: Arc<AtomicBool>,
    raised: Arc<AtomicU64>,
    thread: thread::JoinHandle<()>,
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
        let answers = output.clone();
        let context = crate::events::EventContext {
            group: members::group().0,
            membership: protocol.membership(),
            session: protocol.own().session,
            sequence: 0,
            lamport: 0,
            created_unix_ms: 1,
            created_boot_ms: 0,
            ttl_ms: TTL,
        };
        thread::spawn(move || {
            while let Ok((kind, bytes)) = wire::read_any(&mut input) {
                if kind == Kind::Request {
                    let reply = protocol.clock_reply(&bytes, &session).unwrap();
                    let mut output = answers.lock().unwrap();
                    let _ = wire::send(&mut *output, Kind::Reply, &reply);
                }
            }
        });
        let thread = thread::spawn(move || {
            let identity = process(3).identity;
            while !ended.load(Ordering::Relaxed) {
                let next = clock.load(Ordering::Relaxed) + 10;
                let context = crate::events::EventContext {
                    sequence: next,
                    lamport: next,
                    created_boot_ms: wire::now().unwrap() - 300,
                    ..context
                };
                let event = SignedTextEvent::sign(context, "flood", &identity).unwrap();
                wire::send(&mut *output.lock().unwrap(), Kind::Event, &event.to_wire()).unwrap();
                while clock.load(Ordering::Relaxed) < next && !ended.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(1));
                }
                count.fetch_add(1, Ordering::Relaxed);
            }
            // Keeps the connection.
            while Arc::strong_count(&ended) > 1 {
                thread::sleep(Duration::from_millis(5));
            }
        });
        Self {
            stop,
            raised,
            thread,
        }
    }
    fn wait(&self, more: u64) {
        let (from, until) = (self.raised.load(Ordering::Relaxed), Instant::now() + WAIT);
        while self.raised.load(Ordering::Relaxed) < from + more {
            assert!(Instant::now() < until, "the clock is not raised any more");
            thread::sleep(Duration::from_millis(5));
        }
    }
    fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        drop(self.stop);
        self.thread.join().unwrap();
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
        let flood = Flood::start(c, a.clock.clone());
        flood.wait(2);
        for (from_b, from_a) in [("b1", "a1"), ("b2", "a2"), ("b3", "a3"), ("b4", "a4")] {
            // Against the flood it can win or lose, but it is judged.
            b.copy(from_b);
            flood.wait(3);
            a.copy(from_a);
            b.holds(from_a);
        }
        assert_eq!([a.lost_links(), b.lost_links()], [0, 0]);
        flood.stop();
        b.hears_the_clock_of(&a);
        b.copy("after the flood");
        a.holds("after the flood");
        assert_eq!([b.lost_links(), a.count("peer_session_replaced")], [0, 0]);
        stop_all([a, b]);
    }
}
