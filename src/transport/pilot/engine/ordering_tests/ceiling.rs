//! What a member can do with its logical clock, and what a wrong date does. Every date here is
//! made up.
use super::several::*;
use super::*;

const SECOND: i64 = 1000;
const DAY: i64 = 24 * 60 * 60 * SECOND;
/// Beyond the ceiling and the margin above it, for the whole duration of a test.
const TOO_FAR_MS: i64 = 25 * 60 * SECOND;

fn wrong_by(wrong_by_ms: i64) -> How {
    How {
        wrong_by_ms,
        ..PATIENT
    }
}
/// The highest clock which a device whose date is off by this much takes over just now.
fn highest(device: &Device, off_ms: i64) -> u64 {
    WallClock::at(device.wall.unix_ms().checked_add_signed(off_ms).unwrap()).ceiling()
}
/// An event of `peer` with exactly this clock.
fn copy_at(peer: &mut Peer, clock: u64, text: &str) -> SignedTextEvent {
    peer.protocol.observe_watermark(clock - 1).unwrap();
    let event = peer.copy(text);
    assert_eq!(event.context().lamport, clock);
    event
}
/// Devices 1 and 2 together, and device 3, which is malicious and connected to device 1 only.
fn attacked(relay: &Harness, how: [How; 2]) -> ([Device; 2], Peer, impl Sized + use<>) {
    let mode = members_up_to(3);
    let devices = [(1, how[0]), (2, how[1])].map(|(seed, how)| start_with(&mode, seed, relay, how));
    devices.iter().for_each(|device| device.wait_ready_links(1));
    let (mut c, guard) = by_hand_as(3, 1, &mode, relay);
    c.synchronize();
    devices[0].wait_ready_links(2);
    (devices, c, guard)
}
fn both_ways([a, b]: [&Device; 2], [from_a, from_b]: [&'static str; 2]) {
    a.copy(from_a);
    b.holds(from_a);
    b.copy(from_b);
    a.holds(from_b);
}
fn refused(device: &Device) -> bool {
    device
        .links()
        .values()
        .any(|state| state == "peer_rejected")
}

/// With a limit relative to the own clock, one such event separated the two for good.
#[test]
fn the_highest_accepted_clock_sent_to_one_member_does_not_separate_it_from_another() {
    let _alone = alone();
    let relay = Harness::new();
    let ([a, b], mut c, _guard) = attacked(&relay, [PATIENT; 2]);
    // Repeated steps lead no further than one.
    for (text, texts) in [
        ("step 1", ["a1", "b1"]),
        ("step 2", ["a2", "b2"]),
        ("step 3", ["a3", "b3"]),
    ] {
        let event = copy_at(&mut c, highest(&a, 0), text);
        c.send(&event);
        a.holds(text);
        both_ways([&a, &b], texts);
    }
    for device in [&a, &b] {
        assert!(!refused(device));
        assert_eq!(device.count("peer_clock_beyond_date"), 0);
        assert_eq!(device.count("own_clock_lowered"), 0);
    }
    stop_all([a, b]);
}
#[test]
fn a_clock_above_the_ceiling_is_refused_on_the_link_of_its_source_only() {
    let _alone = alone();
    let relay = Harness::new();
    let ([a, b], mut c, _guard) = attacked(&relay, [PATIENT; 2]);
    let event = copy_at(&mut c, highest(&a, TOO_FAR_MS), "from the far future");
    c.send(&event);
    a.wait_link("peer_rejected");
    assert_eq!(a.count("peer_clock_beyond_date"), 1);
    both_ways([&a, &b], ["from a", "from b"]);
    assert_eq!(a.links().values().filter(|s| *s == "ready").count(), 1);
    stop_all([a, b]);
}

/// The clock itself, step by step.
#[test]
fn no_event_moves_the_clock_past_the_ceiling() {
    let _alone = alone();
    Steps::run(|steps, c| {
        let wall = steps.session.own.wall.clone();
        for _ in 0..3 {
            let event = copy_at(c, wall.ceiling(), "highest");
            thread::sleep(Duration::from_millis(300));
            steps.offer(&event);
            steps.pass_text();
            assert_eq!(steps.applied.try_recv().as_deref(), Ok("highest"));
            // One tick for the admission, and time has made room for it.
            let clock = steps.session.protocol.watermark();
            assert_eq!(clock, event.context().lamport + 1);
            assert_eq!(wall.reach(clock), Reach::Allowed);
        }
        let clock = steps.session.protocol.watermark();
        let later = |ms: u64| WallClock::at(wall.unix_ms() + ms).ceiling();

        // Allowed in a minute: skipped, and neither taken over nor an offence.
        let soon = copy_at(c, later(60_000), "soon");
        thread::sleep(Duration::from_millis(300));
        steps.offer(&soon);
        steps.pass_text();
        assert!(steps.applied.try_recv().is_err());
        assert_eq!(steps.session.protocol.watermark(), clock);
        let at = steps.at(3);
        assert!(steps.session.peers.channels[at].ready());
        // Its time comes. The source repeats it.
        wall.set(wall.unix_ms() + 60_000);
        steps.session.greet(at, wire::now().unwrap()).unwrap();
        let raised = steps.session.protocol.watermark();
        assert_eq!(raised, soon.context().lamport);
        steps.offer(&soon);
        steps.pass_text();
        assert_eq!(steps.applied.try_recv().as_deref(), Ok("soon"));

        let clock = steps.session.protocol.watermark();
        let far = copy_at(c, later(TOO_FAR_MS as u64), "too far");
        steps.offer(&far);
        assert_eq!(steps.session.receive(at), Err(Error::Frame));
        assert_eq!(steps.session.protocol.watermark(), clock);
        // The highest clock of all, which `copy_at` cannot make.
        let mut context = far.context();
        context.lamport = u64::MAX;
        let last = SignedTextEvent::sign(context, "last", &process(3).identity).unwrap();
        steps.offer(&last);
        assert_eq!(steps.session.receive(at), Err(Error::Frame));
        assert_eq!(steps.session.protocol.watermark(), clock);
    });
}
/// The date is set back while a session runs.
#[test]
fn an_own_clock_is_lowered_only_if_waiting_cannot_make_it_plausible() {
    let _alone = alone();
    Steps::run(|steps, c| {
        let wall = steps.session.own.wall.clone();
        let event = copy_at(c, wall.ceiling(), "highest");
        thread::sleep(Duration::from_millis(300));
        steps.offer(&event);
        steps.pass_text();
        let clock = steps.session.protocol.watermark();
        let set_back = |steps: &mut Steps, by: i64| {
            wall.set(date(-by));
            steps.session.check_own_clock(wire::now().unwrap()).unwrap();
            let linked = steps.session.peers.connected();
            (steps.session.protocol.watermark(), linked)
        };
        assert_eq!(set_back(steps, 60 * SECOND), (clock, true));
        let (lowered, linked) = set_back(steps, DAY);
        assert!(lowered < 10, "{lowered}");
        assert!(!linked, "a peer could not order the next copies");
        // It counts on as usual, and stays when the date is right again.
        steps.session.protocol.sign("next").unwrap();
        assert_eq!(set_back(steps, 0), (lowered + 1, false));
    });
}

/// Nobody's clock is anywhere near a ceiling as long as all members only make copies.
#[test]
fn members_with_wrong_dates_synchronize_as_long_as_nobody_raises_the_clock() {
    let _alone = alone();
    let relay = Harness::new();
    let mode = members_up_to(3);
    let dates = [0, 3650 * DAY, -(TODAY as i64)];
    let devices: Vec<_> = (1..)
        .zip(dates)
        .map(|(seed, off)| start_with(&mode, seed, &relay, wrong_by(off)))
        .collect();
    devices.iter().for_each(|device| device.wait_ready_links(2));
    for (device, text) in devices.iter().zip(["right", "in ten years", "in 1970"]) {
        device.copy(text);
        devices.iter().for_each(|other| other.holds(text));
    }
    stop_all(devices);
}
/// Both a running session and one which starts later wait for their time to come.
#[test]
fn a_slightly_late_clock_delays_text_but_does_not_lose_it() {
    let _alone = alone();
    let relay = Harness::new();
    let ([a, b], mut c, _guard) = attacked(&relay, [PATIENT, wrong_by(-SECOND)]);
    let event = copy_at(&mut c, highest(&a, 0), "highest");
    wire::send(&mut c.output, Kind::Event, &event.to_wire()).unwrap();
    a.holds("highest");
    both_ways([&a, &b], ["from a", "from b"]);
    b.stop().unwrap();
    a.wait_ready_links(1);

    let event = copy_at(&mut c, highest(&a, 0), "highest again");
    c.send(&event);
    a.holds("highest again");
    let b = start_with(&members_up_to(3), 2, &relay, wrong_by(-5 * SECOND));
    b.wait_ready_links(1);
    both_ways([&a, &b], ["from a again", "from b again"]);
    assert!(!refused(&b));
    stop_all([a, b]);
}
/// Device 2 is a day late and refuses device 1, whose clock was raised. It says so, device 1 goes
/// on with the others, and once the date is right nothing else has to be done.
#[test]
fn a_device_which_is_far_behind_recovers_when_its_date_is_corrected() {
    let _alone = alone();
    let relay = Harness::new();
    let mode = members_up_to(3);
    let a = start_with(&mode, 1, &relay, PATIENT);
    let (mut c, _guard) = by_hand_as(3, 1, &mode, &relay);
    c.synchronize();
    a.wait_ready_links(1);
    let event = copy_at(&mut c, highest(&a, 0), "highest");
    c.send(&event);
    a.holds("highest");
    let b = start_with(&mode, 2, &relay, wrong_by(-DAY));
    b.wait_link("peer_rejected");
    b.wait("peer_clock_beyond_date", 1);
    a.wait("own_clock_far_ahead", 1);
    b.wall.set(a.wall.unix_ms());
    b.wait_ready_links(1);
    // Refused several times, said once.
    assert_eq!(b.count("peer_clock_beyond_date"), 1);
    both_ways([&a, &b], ["from a", "from b"]);
    stop_all([a, b]);
}
/// Device 1 is a day early, so the malicious member can raise its clock beyond what the others
/// accept. That separates only device 1, and only until its date is right.
#[test]
fn a_device_which_is_far_ahead_separates_only_itself_and_recovers() {
    let _alone = alone();
    let relay = Harness::new();
    let mode = members_up_to(4);
    let a = start_with(&mode, 1, &relay, wrong_by(DAY));
    let [b, d] = [2, 4].map(|seed| start_with(&mode, seed, &relay, PATIENT));
    for device in [&a, &b, &d] {
        device.wait_ready_links(2);
    }
    let (mut c, _guard) = by_hand_as(3, 1, &mode, &relay);
    c.synchronize();
    a.wait_ready_links(3);
    let event = copy_at(&mut c, highest(&a, 0), "raised");
    c.send(&event);
    a.holds("raised");
    // Older for device 1 than what it has. It connects again to tell its clock, which is refused.
    b.copy("does not reach device 1");
    b.wait_link("peer_rejected");
    b.wait("peer_clock_beyond_date", 1);
    a.wait("own_clock_far_ahead", 1);
    both_ways([&b, &d], ["from b", "from d"]);
    assert_eq!(a.content(), "raised");

    a.wall.set(b.wall.unix_ms());
    a.wait("own_clock_lowered", 1);
    b.wait_ready_links(2);
    both_ways([&a, &b], ["from a", "from b again"]);
    d.holds("from b again");
    stop_all([a, b, d]);
}

/// The limit of earlier versions, which know no ceiling. The old side is only simulated: a peer
/// driven by hand which ends the connection where an earlier version would.
fn accepted_by_old(clock: u64, own: u64) -> bool {
    clock.saturating_sub(own) <= 1 << 32
}
#[test]
fn a_peer_with_the_earlier_limit_is_met_until_a_clock_is_raised() {
    let _alone = alone();
    let relay = Harness::new();
    let mode = members_up_to(3);
    let a = start_with(&mode, 1, &relay, PATIENT);
    let (mut old, guard) = by_hand_as(2, 1, &mode, &relay);
    // Both connect at once. Each attempt of device 1 waits for ten seconds only, and on a slow
    // machine a later one could be given up just when the other end arrives.
    let (mut c, _guard) = by_hand_as(3, 1, &mode, &relay);
    assert!(accepted_by_old(old.protocol.watermark(), 0));
    old.synchronize();
    c.synchronize();
    a.wait_ready_links(2);
    a.copy("from the new version");
    let event = old.event();
    assert!(accepted_by_old(
        event.context().lamport,
        old.protocol.watermark()
    ));
    // Its clock was moved by several steps of its own limit, which is still below the ceiling.
    let event = copy_at(&mut old, 3 << 32, "from the old version");
    old.send(&event);
    a.holds("from the old version");
    drop((old, guard));

    a.wait_ready_links(1);
    let event = copy_at(&mut c, highest(&a, 0), "raised");
    c.send(&event);
    a.holds("raised");
    // The old version closes the connection after the hello: no text passes, and device 1 says
    // what may be the reason.
    let (old, guard) = by_hand_as(2, 1, &mode, &relay);
    assert!(!accepted_by_old(old.protocol.watermark(), 5 << 32));
    drop((old, guard));
    a.wait("own_clock_far_ahead", 1);
    a.stop().unwrap();
}

/// An approved peer could otherwise use up the clock of the pair, which a group then continues.
#[test]
fn a_pair_refuses_a_clock_beyond_the_ceiling_too() {
    let beyond = WallClock::at(date(TOO_FAR_MS)).ceiling();
    let start = || {
        let (ours, theirs) = pipes();
        (Device::start(&Mode::Pair, 1, 2, Some(ours), None), theirs)
    };
    let said = |path: PathBuf| {
        let status = std::fs::read_to_string(path).unwrap();
        status.matches("\"peer_clock_beyond_date\"").count()
    };
    for watermark in [beyond, u64::MAX - 1] {
        let (mut a, (mut input, mut output)) = start();
        Hello::receive(&mut input).unwrap();
        Hello {
            peer: process(2).public(),
            ttl: TTL,
            watermark,
        }
        .send(&mut output)
        .unwrap();
        let ended = a.thread.take().unwrap().join().unwrap();
        assert_eq!(ended, Err(Error::Authentication));
        assert_eq!(said(a.path("status")), 1);
    }
    let (mut a, theirs) = start();
    let mut b = Peer::meet(&Mode::Pair, 2, theirs, || {});
    b.synchronize();
    a.wait("ready", 1);
    let event = copy_at(&mut b, highest(&a, 0), "highest");
    b.send(&event);
    assert_eq!(a.receives().as_deref(), Some("highest"));
    a.copy("from a");
    assert!(b.event().context().lamport > event.context().lamport);
    let event = copy_at(&mut b, beyond, "beyond");
    b.send(&event);
    let ended = a.thread.take().unwrap().join().unwrap();
    assert_eq!(ended, Err(Error::Frame));
    assert_eq!(said(a.path("status")), 1);
    assert!(a.applied.try_recv().is_err());
}

/// Both dates were wrong when the clocks were raised, or the pair is from before the ceiling. If
/// each stated its stored clock, both would be refused before either could lower its own.
#[test]
fn two_devices_which_both_stored_an_implausible_clock_meet_again() {
    let _serial = crate::freshness::STATE_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for mode in [Mode::Pair, group()] {
        let (ours, theirs) = pipes();
        let start = |seed, peer, stored_clock, streams| {
            let how = How {
                stored_clock,
                // Longer than two slow disks need to store a copy.
                ttl: Some(10_000),
                ..PATIENT
            };
            Device::open(how, &mode, seed, peer, Some(streams), None)
        };
        let a = start(1, 2, 1 << 63, ours);
        let b = start(2, 1, WallClock::at(date(DAY)).ceiling(), theirs);
        for device in [&a, &b] {
            device.wait("ready", 1);
            assert_eq!(device.count("own_clock_lowered"), 1);
            assert_eq!(device.count("peer_clock_beyond_date"), 0);
        }
        both_ways([&a, &b], ["from a", "from b"]);
        a.stop().unwrap();
        let _ = b.stop();
    }
}
/// A copy made after the own clock was lowered, before the next hello, can have a clock which the
/// peer has already passed for this device. It would close the link for it.
#[test]
fn a_copy_made_right_after_the_clock_was_lowered_is_not_sent_to_a_peer_met_before() {
    let _alone = alone();
    let sent = Steps::run(|steps, c| {
        let wall = steps.session.own.wall.clone();
        steps.local_copy("ordinary");
        steps.pass_text();
        let event = copy_at(c, wall.ceiling(), "highest");
        thread::sleep(Duration::from_millis(300));
        steps.offer(&event);
        // Without the round which sends: nobody confirms the ordinary copy here, so it would be
        // repeated if the storage took longer than SEND_RETRY_INTERVAL_MS since the last one.
        let at = steps.at(3);
        steps.session.receive(at).unwrap();
        wall.set(date(-DAY));
        let now = wire::now().unwrap();
        steps.session.check_own_clock(now).unwrap();
        steps.local_copy("too early");
        thread::sleep(Duration::from_millis(5));
        // Device 3 is met again in the same session.
        let ((input, output), (their_input, mut their_output)) = pipes();
        let end = (steps.member.clone(), members::key(3));
        let (peer, clock) = (steps.session.own.peer, steps.session.protocol.watermark());
        let session = c.protocol.own();
        let theirs = thread::spawn(move || {
            let directory = tempfile::tempdir().unwrap();
            let store = members_up_to(3).store(3, directory.path()).unwrap();
            let introduction = Introduction {
                key: session.key,
                session: session.session,
                ttl_ms: TTL,
                watermark: 100,
            };
            let mut input = their_input;
            let store = Mutex::new(store);
            let key = members::key(1);
            exchange::meet(&store, &key, introduction, &mut input, &mut their_output).unwrap();
            (input, their_output)
        });
        let hello = Hello {
            peer,
            ttl: TTL,
            watermark: clock,
        };
        let (link, _) =
            Link::open_member(input, output, hello, end, Version::First, None, None).unwrap();
        let (mut their_input, _their_output) = theirs.join().unwrap();
        let (now, key) = (wire::now().unwrap(), members::key(3));
        steps.session.adopt(key, link, now).unwrap();
        let out = steps.session.outgoing.as_ref().unwrap();
        let at = steps.at(3);
        assert!(out.event.context().created_boot_ms < steps.session.peers.channels[at].since);
        assert_eq!(out.event.context().lamport, clock);
        // Not even once text may pass.
        let channel = &mut steps.session.peers.channels[at];
        (channel.calibrated, channel.sent_ready, channel.peer_ready) = (true, true, true);
        steps.pass_text();
        // What is copied now is ordered after the hello.
        steps.local_copy("in time");
        let out = steps.session.outgoing.as_ref().unwrap();
        assert_eq!(out.event.context().lamport, 101);
        assert!(out.event.context().created_boot_ms >= steps.session.peers.channels[at].since);
        steps.pass_text();
        // Closes the link, after what was queued on it.
        steps.session.peers.channels[at].link = None;
        let frames = std::iter::from_fn(|| wire::read_frame(&mut their_input, Version::First).ok());
        let clocks = frames
            .filter(|(kind, _)| *kind == Kind::Event)
            .map(|(_, bytes)| SignedTextEvent::from_wire(&bytes).unwrap())
            .map(|event| event.context().lamport);
        assert_eq!(clocks.collect::<Vec<_>>(), [101]);
    });
    assert_eq!(sent, [["ordinary"], ["ordinary"]]);
}
/// A peer whose clock rises all the time is followed at a distance.
#[test]
fn a_waiting_clock_is_not_put_off_by_a_later_one() {
    let wall = WallClock::at(TODAY);
    let clock = |ms| WallClock::at(TODAY + ms).ceiling();
    let mut channel = Channel::new(0, "test".into(), members::key(2), None, 0);
    for ms in [120_000, 60_000, 180_000] {
        assert_eq!(channel.hear(clock(ms), &wall), None);
    }
    let first = channel.ahead.unwrap().0;
    assert_eq!(channel.due(&wall), None);
    wall.set(TODAY + 90_000);
    assert_eq!(channel.due(&wall), Some(first));
    assert_eq!(channel.hear(clock(240_000), &wall), None);
    wall.set(TODAY + 200_000);
    assert!(channel.due(&wall).is_some());
    assert_eq!(channel.due(&wall), None);
    wall.set(TODAY + 300_000);
    assert!(channel.due(&wall).is_some());
    assert!(channel.ahead.is_none());
}
