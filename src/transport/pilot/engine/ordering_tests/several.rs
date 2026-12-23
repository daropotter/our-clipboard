//! More than two members: real session loops with fake clipboards, one connection for each pair
//! of devices through a loopback relay.
use super::*;
use std::{collections::BTreeMap, sync::MutexGuard};

/// Each of these tests runs several devices with many threads and timed exchanges. Together they
/// would starve each other, and the rest of the suite, on a small machine.
fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    ALONE.lock().unwrap_or_else(|e| e.into_inner())
}
/// Devices 1 to `count`, each added by the founder.
fn members_up_to(count: u8) -> Mode {
    (3..=count).fold(group(), |mode, seed| {
        next(&mode, |head| {
            members::join(head, members::OWNER, seed, seed == 3)
        })
    })
}
const PATIENT: How = How {
    policy: Policy::Patient,
    sample_lifetime_ms: None,
    cut_off: None,
    gate: Gate::Off,
};
fn start(mode: &Mode, seed: u8, relay: &Harness) -> Device {
    start_with(mode, seed, relay, How::default())
}
fn start_with(mode: &Mode, seed: u8, relay: &Harness, how: How) -> Device {
    let any_other = if seed == 1 { 2 } else { 1 };
    Device::open(how, mode, seed, any_other, None, Some(relay))
}
fn start_all(count: u8, relay: &Harness) -> Vec<Device> {
    let mode = members_up_to(count);
    let devices: Vec<_> = (1..=count).map(|seed| start(&mode, seed, relay)).collect();
    for device in &devices {
        device.wait_ready_links(usize::from(count) - 1);
    }
    devices
}
fn stop_all(devices: impl IntoIterator<Item = Device>) {
    // Those which are stopped later see their peers leave; none may fail for it.
    for device in devices {
        assert_eq!(device.stop(), Ok(()));
    }
}
impl Device {
    fn records(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.path("status"))
            .unwrap()
            .split_inclusive('\n')
            .filter(|line| line.ends_with('\n'))
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
    /// The latest state of each link which is not closed.
    fn links(&self) -> BTreeMap<u64, String> {
        let mut links = BTreeMap::new();
        for record in self.records() {
            if let Some(link) = record["link"].as_u64() {
                links.insert(link, record["link_state"].as_str().unwrap().to_owned());
            }
        }
        links.retain(|_, state| state != "ended");
        links
    }
    fn until(&self, what: &str, done: impl Fn(&Self) -> bool) {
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
    fn wait_ready_links(&self, count: usize) {
        self.until(&format!("{count} ready links"), |device| {
            let links = device.links();
            links.values().filter(|state| *state == "ready").count() == count
        });
    }
    fn wait_link(&self, state: &str) {
        self.until(state, |device| device.links().values().any(|s| s == state));
    }
    /// How many of how many members had applied a copy, each time one said so.
    fn confirmations(&self) -> Vec<(u64, u64)> {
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
    fn holds(&self, text: &str) {
        self.until(text, |device| device.content() == text);
    }
    fn content(&self) -> String {
        self.content.lock().unwrap().clone()
    }
    fn count(&self, value: &str) -> usize {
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
            thread::sleep(Duration::from_millis(apart_ms));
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
        thread::sleep(Duration::from_millis(u64::from(TTL)));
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
    thread::sleep(Duration::from_millis(u64::from(TTL)));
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
/// link to device 3, which still believes to be a member.
#[test]
fn a_removed_member_loses_its_links_while_the_others_go_on() {
    let _alone = alone();
    let relay = Harness::new();
    let mode = members_up_to(3);
    let mut devices = start_all(3, &relay);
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
    removed.copy("from the removed member");
    a.copy("among members");
    b.holds("among members");
    thread::sleep(Duration::from_millis(u64::from(TTL)));
    assert_eq!(a.content(), "among members");
    assert_eq!(b.content(), "among members");
    assert_eq!(removed.content(), "from the removed member");
    b.copy("still among members");
    a.holds("still among members");
    stop_all([a, b]);
    let _ = removed.stop();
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
    let (input, output, guard) = outbound::connect_pair(
        &mode.end(&process(3), 1),
        &relay.url,
        &relay.token,
        relay.outer.clone(),
    )
    .unwrap();
    let streams: Streams = (Box::new(input), Box::new(output));
    (Peer::meet(mode, 3, streams, || {}), guard)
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
        thread::sleep(Duration::from_millis(300));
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
    for clock in [u64::MAX, 1 << 40] {
        let relay = Harness::new();
        let mode = members_up_to(3);
        let a = start_with(&mode, 1, &relay, PATIENT);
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
    c.until("a refreshed link", |c| {
        c.links().values().any(|s| s != "ready")
    });
    c.wait_ready_links(2);
    assert_eq!(c.content(), "a5");
    b.wait_ready_links(1);
    b.copy("up to date");
    c.holds("up to date");
    assert_eq!(
        a.content(),
        "a5",
        "nobody passes on the text of another member"
    );
    stop_all([a, b, c]);
}
