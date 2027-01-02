//! More than two members: real session loops with fake clipboards, one connection for each pair
//! of devices through a loopback relay.
use super::*;
use crate::transport::pilot::group::tests::{append, depart};
use crate::wait::Changes;
use std::{collections::BTreeMap, sync::MutexGuard};

/// Each of these tests runs several devices with many threads and timed exchanges. Together they
/// would starve each other, and the rest of the suite, on a small machine.
pub(super) fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    ALONE.lock().unwrap_or_else(|e| e.into_inner())
}
/// Devices 1 to `count`, each added by the founder.
pub(super) fn members_up_to(count: u8) -> Mode {
    (3..=count).fold(group(), |mode, seed| {
        next(&mode, |head| {
            members::join(head, members::OWNER, seed, seed == 3)
        })
    })
}
pub(super) const PATIENT: How = How {
    policy: Policy::Patient,
    sample_lifetime_ms: None,
    wrong_by_ms: 0,
    stored_clock: 0,
    cut_off: None,
    gate: Gate::Off,
    no_clipboard: false,
    extension: None,
    first_version_only: false,
    ttl: None,
    window: None,
    sampled_clipboard: false,
};
pub(super) fn start(mode: &Mode, seed: u8, relay: &Harness) -> Device {
    start_with(mode, seed, relay, How::default())
}
pub(super) fn start_with(mode: &Mode, seed: u8, relay: &Harness, how: How) -> Device {
    let any_other = if seed == 1 { 2 } else { 1 };
    Device::open(how, mode, seed, any_other, None, Some(relay))
}
pub(super) fn start_all(count: u8, relay: &Harness) -> Vec<Device> {
    start_all_with(count, relay, How::default())
}
pub(super) fn start_all_with(count: u8, relay: &Harness, how: How) -> Vec<Device> {
    let mode = members_up_to(count);
    let devices: Vec<_> = (1..=count)
        .map(|seed| start_with(&mode, seed, relay, how))
        .collect();
    for device in &devices {
        device.wait_ready_links(usize::from(count) - 1);
    }
    devices
}
pub(super) fn stop_all(devices: impl IntoIterator<Item = Device>) {
    // Those which are stopped later see their peers leave; none may fail for it.
    for device in devices {
        assert_eq!(device.stop(), Ok(()));
    }
}
pub(super) fn records(status: &std::path::Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(status)
        .unwrap()
        .split_inclusive('\n')
        .filter(|line| line.ends_with('\n'))
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}
impl Device {
    pub(super) fn records(&self) -> Vec<serde_json::Value> {
        records(&self.path("status"))
    }
    /// The latest state of each link which is not closed.
    pub(super) fn links(&self) -> BTreeMap<u64, String> {
        let mut links = BTreeMap::new();
        for record in self.records() {
            // An event of a link has no state.
            if let (Some(link), Some(state)) =
                (record["link"].as_u64(), record["link_state"].as_str())
            {
                links.insert(link, state.to_owned());
            }
        }
        links.retain(|_, state| state != "ended");
        links
    }
    pub(super) fn until(&self, what: &str, done: impl Fn(&Self) -> bool) {
        let until = Instant::now() + WAIT;
        while !done(self) {
            let running = !self.thread.as_ref().unwrap().is_finished();
            assert!(
                running && Instant::now() < until,
                "{what}: {:#?}",
                self.records()
            );
            thread::sleep(Duration::from_millis(5));
        }
    }
    pub(super) fn wait_ready_links(&self, count: usize) {
        self.until(&format!("{count} ready links"), |device| {
            let links = device.links();
            links.values().filter(|state| *state == "ready").count() == count
        });
    }
    pub(super) fn wait_link(&self, state: &str) {
        self.until(state, |device| device.links().values().any(|s| s == state));
    }
    /// How many of how many members had applied a copy, each time one said so.
    pub(super) fn confirmations(&self) -> Vec<(u64, u64)> {
        self.records()
            .iter()
            .filter(|record| record["event"] == "peer_application_confirmed")
            .map(|r| {
                (
                    r["applied"].as_u64().unwrap(),
                    r["expected"].as_u64().unwrap(),
                )
            })
            .collect()
    }
    /// Its next copy is ordered after this clock.
    pub(super) fn has_heard_of(&self, clock: u64) {
        self.until(&format!("the clock {clock}"), |device| {
            device.logical_clock.load(Ordering::Relaxed) >= clock
        });
    }
    pub(super) fn holds(&self, text: &str) {
        self.until(text, |device| device.content() == text);
    }
    pub(super) fn content(&self) -> String {
        self.content.lock().unwrap().clone()
    }
    pub(super) fn count(&self, value: &str) -> usize {
        let records = self.records();
        records.iter().filter(|r| r["event"] == value).count()
    }
}

fn every_copy_reaches_every_member(count: u8) {
    let relay = Harness::new();
    let devices = start_all(count, &relay);
    let texts = ["from 1", "from 2", "from 3", "from 4", "from 5"];
    let others = u64::from(count) - 1;
    for (device, text) in devices.iter().zip(texts) {
        device.copy(text);
        for other in &devices {
            other.holds(text);
        }
        // Each member confirms for itself.
        device.until("all confirmations", |d| {
            d.confirmations().last() == Some(&(others, others))
        });
        let counted: Vec<_> = (1..=others).map(|applied| (applied, others)).collect();
        assert_eq!(device.confirmations(), counted);
    }
    for device in &devices {
        assert_eq!(device.count("local_event_expired"), 0);
        assert_eq!(device.count("local_applied"), devices.len() - 1);
    }
    stop_all(devices);
}
#[test]
fn a_copy_reaches_all_three_members_and_each_confirms_it() {
    let _alone = alone();
    every_copy_reaches_every_member(3);
}
#[test]
fn a_copy_reaches_all_five_members_and_each_confirms_it() {
    let _alone = alone();
    every_copy_reaches_every_member(5);
}

/// Copies made on three devices at about the same time: one of them wins everywhere.
#[test]
fn concurrent_copies_of_three_members_converge_on_one_text() {
    let _alone = alone();
    let relay = Harness::new();
    let devices = start_all(3, &relay);
    let rounds = [
        ([0, 1, 2], 0, ["a1", "b1", "c1"]),
        ([2, 1, 0], 20, ["a2", "b2", "c2"]),
        ([1, 2, 0], 200, ["a3", "b3", "c3"]),
        ([0, 2, 1], 330, ["a4", "b4", "c4"]),
        ([2, 0, 1], 345, ["a5", "b5", "c5"]),
    ];
    for (order, apart_ms, texts) in rounds {
        for at in order {
            devices[at].copy(texts[at]);
            pass(apart_ms);
        }
        let agreed = || {
            let first = devices[0].content();
            (texts.contains(&first.as_str()) && devices.iter().all(|d| d.content() == first))
                .then_some(first)
        };
        let until = Instant::now() + WAIT / 2;
        while agreed().is_none() {
            assert!(Instant::now() < until, "{apart_ms} ms apart: diverged");
            thread::sleep(Duration::from_millis(5));
        }
        // Repeated and late events change nothing any more.
        pass(u64::from(TTL));
        let held: Vec<_> = devices.iter().map(Device::content).collect();
        assert!(agreed().is_some(), "{apart_ms} ms apart: {held:?}");
    }
    // Whoever copies next wins, whatever happened before.
    for (at, text) in [(1, "second"), (0, "first"), (2, "third")] {
        devices[at].copy(text);
        devices.iter().for_each(|device| device.holds(text));
    }
    stop_all(devices);
}

/// Two members work together whether or not the third one is there, and it gets nothing which was
/// copied while it was away.
#[test]
fn an_absent_member_neither_blocks_the_others_nor_receives_old_text() {
    let _alone = alone();
    let relay = Harness::new();
    let mode = members_up_to(3);
    let mut devices = start_all(3, &relay);
    let c = devices.pop().unwrap();
    c.copy("from c");
    devices.iter().for_each(|device| device.holds("from c"));
    c.stop().unwrap();
    let [a, b] = &devices[..] else { unreachable!() };
    a.wait_ready_links(1);
    b.wait_ready_links(1);
    a.copy("without c");
    b.holds("without c");
    a.until("one confirmation", |d| d.confirmations() == [(1, 1)]);
    a.copy("just before c returns");
    b.holds("just before c returns");

    let c = start(&mode, 3, &relay);
    c.wait_ready_links(2);
    a.wait_ready_links(2);
    b.wait_ready_links(2);
    assert_eq!(a.count("peer_session_replaced"), 1);
    pass(u64::from(TTL));
    assert_eq!(c.content(), "", "received text from before its session");
    // Its clock comes from the hello, so its first copy wins at once.
    c.copy("c is back");
    devices.iter().for_each(|device| device.holds("c is back"));
    assert_eq!(devices[0].count("local_event_expired"), 0);
    devices.push(c);
    stop_all(devices);
}

/// Device 2 adds device 4 while devices 1 and 3 keep running. Nobody does anything on those.
#[test]
fn a_new_member_becomes_usable_everywhere_through_the_device_which_added_it() {
    let _alone = alone();
    let relay = Harness::new();
    let mode = members_up_to(3);
    let mut devices = start_all(3, &relay);
    devices.remove(1).stop().unwrap();
    let more = next(&mode, |head| members::join(head, 2, 4, false));
    let (b, d) = (start(&more, 2, &relay), start(&more, 4, &relay));
    devices.extend([b, d]);
    for device in &devices {
        device.wait_ready_links(3);
    }
    for (device, updates) in devices.iter().zip([1, 1, 0, 0]) {
        assert_eq!(device.count("membership_updated"), updates);
    }
    for (device, text) in devices.iter().zip(["from 1", "from 3", "from 2", "from 4"]) {
        device.copy(text);
        devices.iter().for_each(|other| other.holds(text));
    }
    stop_all(devices);
}

/// Device 2 returns with the removal of device 3. Device 1 learns it from device 2 and closes its
/// link to device 3. That one is told why, and like every client it goes on, but shares nothing.
#[test]
fn a_removed_member_loses_its_links_while_the_others_go_on() {
    let _alone = alone();
    let relay = Harness::new();
    let mode = members_up_to(3);
    let mut devices = start_all_with(3, &relay, PATIENT);
    let (removed, b) = (devices.pop().unwrap(), devices.pop().unwrap());
    let a = devices.pop().unwrap();
    b.stop().unwrap();
    let less = next(&mode, |head| members::remove(head, 1, 3));
    let b = start(&less, 2, &relay);
    a.wait("ended", 1);
    a.wait_ready_links(1);
    b.wait_ready_links(1);
    assert_eq!(a.links().len(), 1);
    removed.wait_ready_links(0);
    removed.wait_link("membership_refused");
    removed.copy("from the removed member");
    a.copy("among members");
    b.holds("among members");
    pass(u64::from(TTL));
    assert_eq!(a.content(), "among members");
    assert_eq!(b.content(), "among members");
    assert_eq!(removed.content(), "from the removed member");
    b.copy("still among members");
    a.holds("still among members");
    stop_all([a, b, removed]);
}

/// Device 3 stands on another branch. Only the links to it show the conflict.
#[test]
fn a_fork_with_one_member_leaves_the_other_link_working() {
    let _alone = alone();
    let relay = Harness::new();
    let mode = members_up_to(3);
    let ours = next(&mode, |head| members::join(head, 1, 4, false));
    let ours = next(&ours, |head| members::remove(head, 1, 4));
    let theirs = next(&mode, |head| members::join(head, 3, 5, false));
    let theirs = next(&theirs, |head| members::remove(head, 3, 5));
    let forked = start_with(&theirs, 3, &relay, PATIENT);
    let [a, b] = [1, 2].map(|seed| start_with(&ours, seed, &relay, PATIENT));
    for device in [&a, &b] {
        device.wait_link("membership_conflict");
        device.wait_ready_links(1);
    }
    a.copy("from a");
    b.holds("from a");
    b.copy("from b");
    a.holds("from b");
    forked.wait_link("membership_conflict");
    assert_eq!(forked.content(), "");
    assert_eq!(forked.count("local_applied"), 0);
    // Nobody moved to the other branch, and the working link was never dropped for it.
    for device in [&a, &b, &forked] {
        assert_eq!(device.count("membership_updated"), 0);
    }
    stop_all([a, b, forked]);
}

/// Connects as device 3 to device 1.
fn third_by_hand(mode: &Mode, relay: &Harness) -> (Peer, impl Sized + use<>) {
    by_hand_as(3, 1, mode, relay)
}
/// Connects as device `seed` to device `peer`.
pub(super) fn by_hand_as(
    seed: u8,
    peer: u8,
    mode: &Mode,
    relay: &Harness,
) -> (Peer, impl Sized + use<>) {
    Peer::dial(&mode.end(&process(seed), peer), mode, seed, relay)
}

/// Each of these ends the session of a pair.
#[test]
fn invalid_data_from_one_member_closes_only_its_link() {
    let _alone = alone();
    let relay = Harness::new();
    let mode = members_up_to(3);
    let foreign = |c: &mut Peer| {
        // Signed by another member's key: nobody speaks for somebody else.
        let mut other = Protocol::with_settings(
            process(2),
            c.session,
            Settings {
                group: members::group().0,
                membership: c.protocol.membership(),
                ttl: TTL,
                policy: ClockPolicy::new(100, 20_000, Some(1000), Some(1)).unwrap(),
            },
            None,
        )
        .unwrap();
        other.observe_watermark(1000).unwrap();
        let event = other.sign("in the name of device 2").unwrap();
        wire::send(&mut c.output, Kind::Event, &event.to_wire()).unwrap();
    };
    let malformed = |c: &mut Peer| {
        let mut bytes = c.copy("not what was signed").to_wire();
        *bytes.last_mut().unwrap() ^= 1;
        wire::send(&mut c.output, Kind::Event, &bytes).unwrap();
    };
    let far_ahead = |c: &mut Peer| {
        c.protocol.observe_watermark(u64::MAX / 2).unwrap();
        let event = c.copy("from the far future");
        wire::send(&mut c.output, Kind::Event, &event.to_wire()).unwrap();
    };
    let cases: [&dyn Fn(&mut Peer); 3] = [&malformed, &foreign, &far_ahead];
    for send in cases {
        let a = start_with(&mode, 1, &relay, PATIENT);
        let b = start_with(&mode, 2, &relay, PATIENT);
        a.wait_ready_links(1);
        let (mut c, _guard) = third_by_hand(&mode, &relay);
        c.synchronize();
        a.wait_ready_links(2);
        // Older than the uncertainty of a clock sample.
        pass(300);
        send(&mut c);
        a.wait_link("peer_rejected");
        assert_eq!(a.content(), "");
        a.copy("from a");
        b.holds("from a");
        b.copy("from b");
        a.holds("from b");
        stop_all([a, b]);
    }
}

/// Taking such a clock over would leave no room for the next copies of any member.
#[test]
fn an_absurd_clock_in_the_first_hello_is_refused_and_the_others_are_still_met() {
    let _alone = alone();
    let next_day = WallClock::at(date(24 * 60 * 60 * 1000)).ceiling();
    // Much less is too much for a computer whose date is back at 1970.
    for (clock, wrong_by_ms) in [(u64::MAX, 0), (next_day, 0), (1 << 40, -(TODAY as i64))] {
        let relay = Harness::new();
        let mode = members_up_to(3);
        let how = How {
            wrong_by_ms,
            ..PATIENT
        };
        let a = start_with(&mode, 1, &relay, how);
        let own = process(3);
        let (mut input, mut output, _guard) = outbound::connect_pair(
            &mode.end(&own, 1),
            &relay.url,
            &relay.token,
            relay.outer.clone(),
        )
        .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let introduction = Introduction {
            watermark: clock,
            ..introduction(&own)
        };
        exchange::meet(
            &Mutex::new(mode.store(3, directory.path()).unwrap()),
            &members::key(1),
            introduction,
            &mut input,
            &mut output,
        )
        .unwrap();
        a.wait_link("peer_rejected");
        let b = start_with(&mode, 2, &relay, PATIENT);
        a.wait_ready_links(1);
        a.copy("from a");
        b.holds("from a");
        b.copy("from b");
        a.holds("from b");
        stop_all([a, b]);
    }
}

/// Devices 1 and 2 cannot reach each other, and only device 3 sees the copies of both. It lets
/// device 2 know how far the clock is, so what is copied there later wins at device 3.
#[test]
fn a_member_which_missed_copies_of_another_one_is_brought_up_to_date() {
    let _alone = alone();
    let relay = Harness::new();
    let mode = members_up_to(3);
    let [a, b, c] = [(1, Some(2)), (2, Some(1)), (3, None)].map(|(seed, cut_off)| {
        let how = How {
            cut_off,
            ..How::default()
        };
        start_with(&mode, seed, &relay, how)
    });
    a.wait_ready_links(1);
    b.wait_ready_links(1);
    c.wait_ready_links(2);
    for text in ["a1", "a2", "a3", "a4", "a5"] {
        a.copy(text);
        c.holds(text);
    }
    b.copy("behind");
    // That of "a5".
    b.has_heard_of(5);
    assert_eq!(c.content(), "a5");
    b.copy("up to date");
    c.holds("up to date");
    assert_eq!([b.lost_links(), c.lost_links()], [0, 0]);
    // Device 3 offers it. But the two have not met in this run, so device 1 cannot tell how old the
    // text of device 2 is. See `relayed` for those which have.
    pass(u64::from(TTL));
    assert_eq!(a.content(), "a5", "text of unknown age was applied");
    stop_all([a, b, c]);
}

/// The same, but the member is behind by one copy only, or its first copy has the very same clock as
/// the one it missed. It has the lower device ID, so it loses each time that the clocks are equal.
#[test]
fn a_member_which_missed_one_copy_loses_at_most_its_first_one() {
    let _alone = alone();
    for before in [2, 1] {
        loses_at_most_its_first_copy(before);
    }
}
fn loses_at_most_its_first_copy(before: usize) {
    let relay = Harness::new();
    let mode = members_up_to(3);
    let id = |seed| DeviceId::from_public_key(&members::key(seed));
    let (low, high) = if id(1) < id(2) { (1, 2) } else { (2, 1) };
    let [behind, ahead, c] =
        [(low, Some(high)), (high, Some(low)), (3, None)].map(|(seed, cut_off)| {
            let how = How {
                cut_off,
                ..How::default()
            };
            start_with(&mode, seed, &relay, how)
        });
    behind.wait_ready_links(1);
    ahead.wait_ready_links(1);
    c.wait_ready_links(2);
    let missed = ["missed 1", "missed 2"];
    let copied = |texts: &[&'static str]| {
        for text in texts {
            ahead.copy(text);
            c.holds(text);
        }
    };
    copied(&missed[..before]);
    behind.copy("lost");
    behind.until("the answer", |d| d.count("delivery_progress") == 1);
    copied(&missed[before..]);
    // That of "missed 2".
    behind.has_heard_of(2);
    assert_eq!(c.content(), "missed 2");
    behind.copy("a later copy");
    c.holds("a later copy");
    assert_eq!([behind.lost_links(), c.lost_links()], [0, 0]);
    stop_all([behind, ahead, c]);
}

type Frames = std::sync::mpsc::SyncSender<link::Incoming>;
/// The session of device 1 with devices 2 and 3, run step by step on the test's own thread, so
/// that a test decides what happens between two steps.
pub(super) struct Steps<'a, 'b> {
    pub(super) session: &'a mut Session<'b>,
    pub(super) member: Arc<Member>,
    copies: Sender<&'static str>,
    pub(super) applied: Receiver<String>,
    /// Keeps the replaced ends of `offer` open.
    pub(super) offered: Vec<Frames>,
    /// The status records of the session.
    pub(super) status: std::path::PathBuf,
    /// Keeps the other ends of later links open.
    pub(super) kept: Vec<Box<dyn Write + Send>>,
}
/// What the session sends is taken from the pipe at once, whenever the test looks at it. A pipe has
/// little room, on Windows for a few receipts, and nothing more could be sent once it is full.
pub(super) struct Taken {
    chunks: Receiver<Vec<u8>>,
    left: std::io::Cursor<Vec<u8>>,
}
impl From<Box<dyn Read + Send>> for Taken {
    fn from(mut input: Box<dyn Read + Send>) -> Self {
        let (sender, chunks) = channel();
        thread::spawn(move || {
            let mut chunk = vec![0; 65536];
            while let Ok(read @ 1..) = input.read(&mut chunk) {
                if sender.send(chunk[..read].to_vec()).is_err() {
                    break;
                }
            }
        });
        Self {
            chunks,
            left: Default::default(),
        }
    }
}
impl Read for Taken {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.left.position() == self.left.get_ref().len() as u64 {
            // The link was closed if there is nothing more.
            self.left = std::io::Cursor::new(self.chunks.recv().unwrap_or_default());
        }
        self.left.read(buffer)
    }
}
impl Steps<'_, '_> {
    /// Runs `test` once both links are ready. Returns the texts which devices 2 and 3 were sent.
    pub(super) fn run(test: impl FnOnce(&mut Steps, &mut Peer)) -> [Vec<String>; 2] {
        Self::run_as(Version::First, test).map(|frames| {
            let events = frames.into_iter().filter(|(kind, _)| *kind == Kind::Event);
            events
                .map(|(_, bytes)| {
                    let event = SignedTextEvent::from_wire(&bytes).unwrap();
                    let key = members::key(1);
                    event.verify_with_trusted_key(&key).unwrap().text().into()
                })
                .collect()
        })
    }
    /// The same with links of this version. Returns every frame which devices 2 and 3 were sent.
    pub(super) fn run_as(
        version: Version,
        test: impl FnOnce(&mut Steps, &mut Peer),
    ) -> [Vec<(Kind, Vec<u8>)>; 2] {
        Self::run_in(members_up_to(3), version, test)
    }
    /// The same in this group. Members other than devices 2 and 3 are away.
    pub(super) fn run_in(
        mode: Mode,
        version: Version,
        test: impl FnOnce(&mut Steps, &mut Peer),
    ) -> [Vec<(Kind, Vec<u8>)>; 2] {
        Self::run_ends(mode, version, |steps, _, c| test(steps, c))
    }
    /// The same with both ends, of device 2 and of device 3.
    pub(super) fn run_ends(
        mode: Mode,
        version: Version,
        test: impl FnOnce(&mut Steps, &mut Peer, &mut Peer),
    ) -> [Vec<(Kind, Vec<u8>)>; 2] {
        Self::run_for(TTL, mode, version, test)
    }
    /// The same with this TTL everywhere.
    pub(super) fn run_for(
        ttl: u32,
        mode: Mode,
        version: Version,
        test: impl FnOnce(&mut Steps, &mut Peer, &mut Peer),
    ) -> [Vec<(Kind, Vec<u8>)>; 2] {
        STEPS_TTL.set(ttl);
        // Between two steps passes no time but that which the test lets pass.
        let time = scenario::by_hand();
        let directory = tempfile::tempdir().unwrap();
        let signing = process(1);
        let store = mode.store(1, directory.path()).unwrap();
        let member = Arc::new(Member::new(signing.identity.clone(), store).unwrap());
        let (config, now) = (by_hand(), wire::now().unwrap());
        let own = Own::new(&signing, None, &config, now);
        let mut links = Vec::new();
        let mut ends = Vec::new();
        for seed in [2, 3] {
            let ((input, output), theirs) = pipes();
            let mode = mode.clone();
            let clock = scenario::clock();
            ends.push(thread::spawn(move || {
                clock.enter();
                STEPS_TTL.set(ttl);
                let mut peer = Peer::meet(&mode, seed, theirs, || {});
                peer.version = version;
                peer.synchronize();
                peer
            }));
            let hello = Hello {
                peer: own.peer,
                ttl,
                watermark: 0,
            };
            let end = (member.clone(), members::key(seed), Contents::History);
            let link = Link::open_member(input, output, hello, end, version, None, None);
            links.push(link.unwrap().0);
        }
        let mut roster = Roster::new(member.clone(), None).unwrap();
        let mut channels = Vec::new();
        roster.fill(&mut channels, now);
        let peers = Peers {
            channels,
            roster: Some(roster),
        };
        let mut retry = Retry(Policy::Patient, Default::default());
        let records = directory.path().join("status");
        let mut status = Reporter::new(Some(File::create(&records).unwrap()));
        let (second, first) = (links.pop().unwrap(), links.pop().unwrap());
        let at = peers.at(&first.peer.key).unwrap();
        let (signing, supervision) = ((signing, None), &mut retry);
        let mut session = Session::start(
            peers,
            at,
            first,
            own,
            signing,
            &config,
            supervision,
            &mut status,
        )
        .unwrap();
        session.adopt(second.peer.key, second, now).unwrap();
        let (copies, copied) = channel();
        let (applied_tx, applied) = channel();
        session.clipboard = Some(Box::new(Fake {
            copies: copied,
            taken: channel().0,
            applied: applied_tx,
            content: Default::default(),
            unreported: false,
            follows_baseline: false,
            opened: Default::default(),
            too_large: Default::default(),
            sampled: false,
        }));
        let until = Instant::now() + WAIT;
        let met = [2, 3].map(|seed| session.peers.at(&members::key(seed)).unwrap());
        while !met.iter().all(|at| session.peers.channels[*at].ready()) {
            assert!(Instant::now() < until, "never ready");
            for at in met {
                session.receive(at).unwrap();
                session.greet(at, wire::now().unwrap()).unwrap();
            }
            // Only the quiet period is left. Once this device has said that it is ready, no more time passes while the others
            // take theirs to answer, or a test would begin long after the quiet period on a busy computer.
            let channels = met.map(|at| &session.peers.channels[at]);
            if channels.iter().all(|channel| channel.calibrated)
                && !channels.iter().all(|channel| channel.sent_ready)
            {
                pass(100);
            }
            thread::sleep(Duration::from_millis(1));
        }
        let mut ends = ends.into_iter().map(|end| {
            let mut end = end.join().unwrap();
            end.input = Box::new(Taken::from(end.input));
            end
        });
        let [mut b, mut c] = [ends.next().unwrap(), ends.next().unwrap()];
        let mut steps = Steps {
            session: &mut session,
            member,
            copies,
            applied,
            offered: Vec::new(),
            status: records,
            kept: Vec::new(),
        };
        test(&mut steps, &mut b, &mut c);
        drop(time);
        drop(steps);
        // Closes the links, after what was queued on them.
        drop(session);
        [&mut b, &mut c].map(|peer| std::iter::from_fn(|| peer.read().ok()).collect())
    }
    pub(super) fn at(&self, seed: u8) -> usize {
        self.session.peers.at(&members::key(seed)).unwrap()
    }
    pub(super) fn link(&mut self, seed: u8) -> &mut Link {
        let at = self.at(seed);
        self.session.peers.channels[at].link.as_mut().unwrap()
    }
    /// The event is the next frame of device 3, already received by this device.
    pub(super) fn offer(&mut self, event: &SignedTextEvent) {
        self.offer_frame(Kind::Event, event.to_wire());
    }
    pub(super) fn offer_frame(&mut self, kind: Kind, bytes: Vec<u8>) {
        let (sender, incoming) = std::sync::mpsc::sync_channel(1);
        sender.send(Ok((kind, bytes.into()))).unwrap();
        self.link(3).incoming = incoming;
        self.offered.push(sender);
    }
    /// Signed by device 3 after everything which this device has seen, and old enough that its
    /// age does not stand in the way.
    pub(super) fn text_of_third(&self, c: &mut Peer, text: &str) -> SignedTextEvent {
        let clock = self.session.protocol.watermark();
        c.protocol.observe_watermark(clock).unwrap();
        let event = c.copy(text);
        pass(300);
        event
    }
    /// As if device 3 had sent the event when it was too young, and it can be judged now.
    pub(super) fn hold(&mut self, event: SignedTextEvent) {
        let at = self.at(3);
        let peer = self.session.peers.channels[at].source.known.unwrap().0;
        let protocol = &mut self.session.protocol;
        protocol.observe_event_clock(&event, &peer).unwrap();
        let context = protocol.receipt_context(&event);
        let channel = &mut self.session.peers.channels[at];
        channel.source.held = Some(Held {
            context,
            told: false,
            event: Arc::new(event),
            arrival: Arrival::direct(channel),
            since: wire::now().unwrap(),
            next_check: 0,
            replaced: Vec::new(),
        });
    }
    pub(super) fn local_copy(&mut self, text: &'static str) {
        self.copies.send(text).unwrap();
        self.session.local_copy().unwrap();
    }
    /// What a round of the session does with text, once the regular time to send has come.
    pub(super) fn pass_text(&mut self) {
        let at = self.at(3);
        self.session.receive(at).unwrap();
        let out = self.session.outgoing.as_ref();
        let now = out
            .map_or(0, |out| out.send_after)
            .max(wire::now().unwrap());
        self.session.next_retry = 0;
        self.session.maintain(now).unwrap();
        self.session.send(now).unwrap();
    }
    fn published(&self) -> bool {
        self.session.outgoing.as_ref().unwrap().published
    }
    /// Another connection stores that device 2 has removed device 3.
    pub(super) fn remove_third(&self) {
        let Mode::Group(history) = members_up_to(3) else {
            unreachable!()
        };
        let removal = members::remove(history.last().unwrap(), 2, 3);
        append(&self.member, &[removal]);
    }
}

/// The session has not followed the new head yet, and the link to the removed device is still
/// open with a valid event waiting on it.
#[test]
fn no_text_passes_once_a_removal_is_stored_even_before_the_session_follows_it() {
    let _alone = alone();
    let sent = Steps::run(|steps, c| {
        // Text of both directions passes as long as the head stands.
        let event = steps.text_of_third(c, "from a member");
        steps.offer(&event);
        steps.pass_text();
        assert_eq!(steps.applied.try_recv().as_deref(), Ok("from a member"));
        steps.local_copy("to members");
        steps.pass_text();
        assert!(steps.published());

        steps.remove_third();
        let event = steps.text_of_third(c, "from a removed device");
        steps.offer(&event);
        steps.local_copy("right after the removal");
        steps.pass_text();
        assert!(steps.applied.try_recv().is_err());
        assert!(!steps.published());
        assert!(steps.link(3).incoming.try_recv().is_ok(), "was read");

        steps.session.follow(wire::now().unwrap()).unwrap();
        assert!(steps.session.peers.at(&members::key(3)).is_none());
        assert!(steps.session.outgoing.is_none());
        assert!(steps.applied.try_recv().is_err());
    });
    assert_eq!(sent, [["to members"], ["to members"]]);
}

/// The same if device 2 has removed device 3 on another branch, so that the head stays. The session goes
/// on, but device 2 is met again: only a new connection tells it what is in force here.
#[test]
fn a_removal_on_another_branch_stops_text_at_once_and_renews_the_other_links() {
    let _alone = alone();
    let common = members_up_to(3);
    let ours = next(&common, |head| members::join(head, 1, 4, false));
    let Mode::Group(history) = &common else {
        unreachable!()
    };
    let removal = members::remove(history.last().unwrap(), 2, 3);
    let beside = members::join(history.last().unwrap(), 1, 5, false);
    Steps::run_in(ours, Version::Second, |steps, c| {
        steps.local_copy("to members");
        steps.pass_text();
        let head = steps.session.protocol.membership();
        let sent = steps.session.outgoing.as_ref().unwrap().event.to_wire();
        append(&steps.member, std::slice::from_ref(&removal));
        // Device 4 is away, or could not agree with this one.
        let (now, away) = (wire::now().unwrap(), steps.at(4));
        steps.session.peers.channels[away].next_attempt = now + 300_000;

        let event = steps.text_of_third(c, "from a removed device");
        steps.offer(&event);
        steps.pass_text();
        assert!(steps.applied.try_recv().is_err());
        steps.session.follow(wire::now().unwrap()).unwrap();
        assert!(steps.session.peers.at(&members::key(3)).is_none());
        assert!(steps.applied.try_recv().is_err());

        assert_eq!(steps.session.protocol.membership(), head);
        // The own copy is still there for the others.
        let kept = steps.session.outgoing.as_ref().unwrap().event.to_wire();
        assert!(kept == sent);
        let at = steps.at(2);
        assert!(steps.session.peers.channels[at].link.is_none());
        let away = steps.at(4);
        let next = steps.session.peers.channels[away].next_attempt;
        assert!(next < now + 200_000);
        // Only once for each change, and not for a branch which changes nothing here.
        steps.session.peers.channels[away].next_attempt = now + 300_000;
        steps.session.follow(wire::now().unwrap()).unwrap();
        append(&steps.member, std::slice::from_ref(&beside));
        steps.session.follow(wire::now().unwrap()).unwrap();
        let next = steps.session.peers.channels[away].next_attempt;
        assert_eq!(next, now + 300_000);
    });
}

/// After a rest the session looks for a local copy before anything else. If a connection has stored meanwhile that
/// device 3 is out, the copy does not go to it, whether that was before the session followed the store or after.
#[test]
fn a_copy_made_during_a_rest_does_not_reach_a_device_which_is_out_since() {
    let _alone = alone();
    let common = members_up_to(3);
    // With one more change, so that a removal can also come from another branch.
    let ours = next(&common, |head| members::join(head, 1, 4, false));
    let Mode::Group(history) = &ours else {
        unreachable!()
    };
    let [.., admission, last] = &history[..] else {
        unreachable!()
    };
    let removal = members::remove(last, 2, 3);
    let elsewhere = members::remove(admission, 2, 3);
    for (how, moves) in [("removed", true), ("elsewhere", false), ("left", false)] {
        for followed in [true, false] {
            let sent = Steps::run_in(ours.clone(), Version::Second, |steps, _| {
                let head = steps.session.protocol.membership();
                match how {
                    "removed" => append(&steps.member, std::slice::from_ref(&removal)),
                    "elsewhere" => append(&steps.member, std::slice::from_ref(&elsewhere)),
                    _ => depart(&steps.member, members::leaves(3, admission, last)),
                }
                if followed {
                    steps.session.follow(wire::now().unwrap()).unwrap();
                }
                steps.local_copy("made during the rest");
                if followed {
                    let now = steps.session.outgoing.as_ref().unwrap().send_after;
                    steps.session.send(now).unwrap();
                } else {
                    steps.pass_text();
                    assert!(
                        !steps.published(),
                        "{how}: sent before the change was followed"
                    );
                    steps.session.follow(wire::now().unwrap()).unwrap();
                }
                assert!(steps.session.peers.at(&members::key(3)).is_none());
                assert_eq!(steps.session.protocol.membership() != head, moves);
                // It is still there for the others, unless it was made under another list.
                assert_eq!(
                    steps.session.outgoing.is_some(),
                    followed || !moves,
                    "{how}"
                );
            });
            let was_sent = sent[1].iter().any(|(kind, _)| *kind == Kind::Event);
            assert!(!was_sent, "{how}, followed before: {followed}");
        }
    }
}

/// Another member has said so much that its earlier removal gives way to its new one. Somebody else has signed the same
/// as the earlier one, so that device stays out.
#[test]
fn a_removal_which_replaces_another_one_updates_channels_although_the_count_is_unchanged() {
    use members::rooms::detour;

    let _serial = members::serial();
    let Mode::Group(history) = members_up_to(4) else {
        unreachable!()
    };
    let base = history.last().unwrap();
    let far = |new, gone, count| {
        let mut line = detour(base, 2, new, count);
        line.push(members::remove(line.last().unwrap(), 2, gone));
        line
    };
    // One room has no space for both.
    let (earlier, new) = (far(40, 3, 926), far(41, 4, 170));
    // Two ways on, so the device stays where it is.
    let ways = [50, 51].map(|seed| members::join(base, 1, seed, false));

    let directory = members::profile();
    let mut store = members::create(directory.path(), &history).unwrap();
    store.append(&ways).unwrap();
    store.append(&earlier).unwrap();
    store.append(&[members::remove(base, 1, 3)]).unwrap();
    let before = store.revoked().unwrap().clone();
    let head = store.head().unwrap();
    let trusted = store.trusted_members().unwrap();
    assert!(!trusted.contains(&members::key(3)) && trusted.contains(&members::key(4)));
    let identity = Arc::new(DeviceIdentity::from_test_seed(1));
    let member = Arc::new(Member::new(identity, store).unwrap());
    let mut roster = Roster::new(member.clone(), None).unwrap();
    let mut channels = Vec::new();
    roster.fill(&mut channels, 0);
    let mut peers = Peers {
        channels,
        roster: Some(roster),
    };
    assert!(peers.at(&members::key(4)).is_some());

    append(&member, &new);
    let standing = member.standing().unwrap();
    let store = member.unmoved(&standing).unwrap().unwrap();
    assert_eq!(store.head().unwrap(), head);
    let after = store.revoked().unwrap();
    assert_eq!((before.len(), after.len()), (2, 2));
    assert!(before != *after);
    assert!(!standing.peers.contains(&members::key(3)));
    assert!(!standing.peers.contains(&members::key(4)));
    drop(store);

    let closed = peers.follow(0, &mut Reporter::new(None)).unwrap().unwrap();
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].key, members::key(4));
    assert!(peers.at(&members::key(4)).is_none());
    assert!(peers.at(&members::key(2)).is_some());

    // A peer which still has the earlier one offers it again. That changes nothing, so no link is renewed for it.
    append(&member, &earlier);
    assert!(member.unmoved(&standing).unwrap().is_some());
    assert!(peers.follow(0, &mut Reporter::new(None)).unwrap().is_none());
}

/// The connection may be lost at any time after the session last looked at it.
#[test]
fn a_held_event_is_not_applied_once_its_connection_has_ended() {
    let _alone = alone();
    Steps::run(|steps, c| {
        for ended in [false, true] {
            let event = steps.text_of_third(c, "held");
            steps.hold(event);
            if ended {
                steps.link(3).disconnected();
            }
            steps.pass_text();
            assert_eq!(steps.applied.try_recv().is_err(), ended);
            let at = steps.at(3);
            assert!(steps.session.peers.channels[at].source.held.is_none());
        }
    });
}

/// A round reads the network first, then the local clipboard, and only then judges held text.
#[test]
fn a_local_copy_wins_over_an_event_which_is_still_held() {
    let _alone = alone();
    let sent = Steps::run(|steps, c| {
        let event = steps.text_of_third(c, "held");
        steps.hold(event);
        let at = steps.at(3);
        steps.session.receive(at).unwrap();
        assert!(steps.applied.try_recv().is_err(), "judged too early");
        steps.local_copy("a later local copy");
        steps.pass_text();
        assert!(steps.applied.try_recv().is_err());
        assert!(steps.session.peers.channels[at].source.held.is_none());
    });
    assert!(
        sent.iter()
            .all(|texts| texts.contains(&"a later local copy".into()))
    );
}

/// The event had been accepted before the removal, and only its application was left.
#[test]
fn a_buffered_event_is_not_applied_once_the_removal_of_its_source_is_stored() {
    let _alone = alone();
    Steps::run(|steps, c| {
        for removed in [false, true] {
            steps.session.set_idle(true).unwrap();
            let event = steps.text_of_third(c, "buffered");
            steps.offer(&event);
            steps.pass_text();
            assert!(steps.session.protocol.pending_source().is_some());
            if removed {
                steps.remove_third();
            }
            steps.session.set_idle(false).unwrap();
            steps.pass_text();
            assert_eq!(steps.applied.try_recv().is_err(), removed);
        }
        steps.session.follow(wire::now().unwrap()).unwrap();
        assert!(steps.session.protocol.pending_source().is_none());
    });
}

/// Whoever uses the store may be changing it. Text waits until that is known, and is not lost.
#[test]
fn text_waits_while_a_connection_uses_the_membership_store() {
    let _alone = alone();
    let sent = Steps::run(|steps, c| {
        let event = steps.text_of_third(c, "waits to be applied");
        steps.offer(&event);
        let member = steps.member.clone();
        let standing = member.standing().unwrap();
        let used = member.unmoved(&standing).unwrap().unwrap();
        steps.pass_text();
        assert!(steps.applied.try_recv().is_err());
        drop(used);
        steps.pass_text();
        assert_eq!(
            steps.applied.try_recv().as_deref(),
            Ok("waits to be applied")
        );
        steps.local_copy("waits to be sent");
        let used = member.unmoved(&standing).unwrap().unwrap();
        steps.pass_text();
        assert!(!steps.published());
        drop(used);
        steps.pass_text();
        assert!(steps.published());
    });
    assert_eq!(sent, [["waits to be sent"], ["waits to be sent"]]);
}

#[test]
fn a_member_which_drops_every_connection_before_text_can_pass_is_met_less_and_less_often() {
    let _alone = alone();
    Steps::run(|steps, _| {
        let at = steps.at(3);
        let session = &mut *steps.session;
        let mut delay = |ready| {
            session.peers.channels[at].peer_ready = ready;
            session.disconnected(at, 1000).unwrap();
            session.peers.channels[at].next_attempt - 1000
        };
        // The first one loses a link which was ready.
        let delays = [true, false, false, false, false, false, false].map(&mut delay);
        assert_eq!(delays, [250, 250, 500, 1000, 2000, 4000, 4000]);
    });
}

/// A frame after a pause, or the end of the stream which `output` writes, ends a rest which
/// nothing else would end.
fn ends_the_rest(
    steps: &mut Steps,
    seed: u8,
    mut output: Box<dyn Write + Send>,
    frame: bool,
) -> Box<dyn Write + Send> {
    /// Far longer than anything here may take, unless nothing ends the wait.
    const NEVER: Duration = Duration::from_secs(60);
    const SOON: Duration = Duration::from_secs(20);
    // Nothing is left from before.
    while steps.link(seed).incoming.try_recv().is_ok() {}
    let bell = steps.session.bell.clone();
    bell.wait(Changes::every(NEVER), Duration::ZERO);
    let sender = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        if frame {
            wire::send(&mut output, Kind::Ready, &[1]).unwrap();
            return output;
        }
        // Dropping the old end is what ends the stream.
        drop(output);
        Box::new(std::io::sink())
    });
    let started = Instant::now();
    bell.wait(Changes::every(NEVER), NEVER);
    assert!(
        started.elapsed() < SOON,
        "device {seed}, frame {frame}: nothing ends the rest"
    );
    let taken = steps.link(seed).incoming.recv_timeout(SOON).unwrap();
    assert_eq!(taken.is_ok(), frame);
    sender.join().unwrap()
}

/// Without this a session which rests would not learn of a frame before the rest is over. The link
/// to device 2 is the first of the session, that to device 3 is taken over, and then replaced.
#[test]
fn every_link_of_a_session_ends_its_rest() {
    Steps::run_ends(members_up_to(3), Version::First, |steps, b, c| {
        for (seed, peer) in [(2, b), (3, &mut *c)] {
            let output = std::mem::replace(&mut peer.output, Box::new(std::io::sink()));
            let output = ends_the_rest(steps, seed, output, true);
            ends_the_rest(steps, seed, output, false);
        }
        let _reads = steps.meet_third_again(c.protocol.own());
        let output = steps.kept.pop().unwrap();
        let output = ends_the_rest(steps, 3, output, true);
        ends_the_rest(steps, 3, output, false);
    });
}
