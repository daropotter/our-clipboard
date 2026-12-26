//! Members which are not linked at the moment stay in sync through others: real session loops, one
//! connection for each pair of devices, and single pairs which are cut after they have met.
use super::several::*;
use super::*;

/// The bounds of a retained clock sample are more than four seconds apart.
pub(super) const LASTING: How = How {
    ttl: Some(10_000),
    ..PATIENT
};
/// The two devices have these numbers.
pub(super) fn separate(a: (&Device, u8), b: (&Device, u8), cut: bool) {
    for ((device, _), (_, other)) in [(a, b), (b, a)] {
        let mut cuts = device.cuts.lock().unwrap();
        match cut {
            true => cuts.insert(members::key(other)),
            false => cuts.remove(&members::key(other)),
        };
    }
}
pub(super) fn cut(a: (&Device, u8), b: (&Device, u8)) {
    separate(a, b, true);
}
/// By a retained clock sample a text made right after the quiet period could be from before it.
pub(super) fn pass_first_moments() {
    pass(3_000);
}
fn start_lasting(count: u8, relay: &Harness) -> Vec<Device> {
    let devices = start_all_with(count, relay, LASTING);
    pass_first_moments();
    devices
}

#[test]
fn two_members_which_lost_their_link_stay_in_sync_through_a_third_one() {
    let _alone = alone();
    let relay = Harness::new();
    let devices = start_lasting(3, &relay);
    let [a, b, c] = &devices[..] else {
        unreachable!()
    };
    cut((a, 1), (c, 3));
    a.wait_ready_links(1);
    c.wait_ready_links(1);
    b.wait_ready_links(2);
    for (n, (from, text)) in [(a, "a1"), (c, "c1"), (a, "a2"), (b, "b1"), (c, "c2")]
        .into_iter()
        .enumerate()
    {
        from.copy(text);
        devices.iter().for_each(|device| device.holds(text));
        pass(500);
        let copies = devices.iter().map(|d| d.count("local_applied"));
        assert_eq!(copies.sum::<usize>(), 2 * (n + 1), "applied twice: {text}");
        // Whoever has made it hears of both, one of them through device 2 unless that is the source.
        from.until("both receipts", |d| {
            d.confirmations().last() == Some(&(2, 2))
                && d.deliveries().last() == Some(&[2, 0, 0, 0, 0, 0])
        });
        assert_eq!(from.count("local_event_expired"), 0);
    }
    // Links are neither closed nor made again for that, and later repetitions change nothing.
    let lost = devices.iter().map(Device::lost_links);
    assert_eq!(lost.collect::<Vec<_>>(), [1, 0, 1]);
    pass(3_000);
    assert!(devices.iter().all(|device| device.content() == "c2"));
    // Once the link is back the source sends its text itself.
    separate((a, 1), (c, 3), false);
    a.wait_ready_links(2);
    c.wait_ready_links(2);
    a.copy("linked again");
    devices.iter().for_each(|d| d.holds("linked again"));
    a.until("both confirmed", |a| {
        a.confirmations().last() == Some(&(2, 2))
    });
    stop_all(devices);
}
/// It has copied something, and then its computer is switched off.
#[test]
fn a_member_which_returns_gets_the_text_of_one_which_has_left() {
    let _alone = alone();
    let relay = Harness::new();
    let mut devices = start_lasting(3, &relay);
    {
        let [a, b, c] = &devices[..] else {
            unreachable!()
        };
        // Device 3 is away.
        cut((c, 3), (a, 1));
        cut((c, 3), (b, 2));
        c.wait_ready_links(0);
        a.wait_ready_links(1);
        a.copy("the last word");
        b.holds("the last word");
    }
    devices.remove(0).stop().unwrap();
    let [b, c] = &devices[..] else { unreachable!() };
    assert_eq!(c.content(), "");
    separate((c, 3), (b, 2), false);
    c.holds("the last word");
    c.wait("local_applied", 1);
    // What is copied there is ordered after it.
    c.copy("an answer");
    b.holds("an answer");
    stop_all(devices);
}
/// Its client was started behind a locked screen, so it has never opened its clipboard.
#[test]
fn a_text_buffered_since_the_start_is_applied_without_any_link() {
    let _alone = alone();
    let relay = Harness::new();
    let mode = members_up_to(3);
    let start = |seed| start_with(&mode, seed, &relay, LASTING);
    let (a, c) = (start(1), start(3));
    c.go_idle();
    a.wait_ready_links(1);
    c.wait_ready_links(1);
    pass_first_moments();
    a.copy("text");
    c.wait("peer_buffered_idle", 1);
    cut((&a, 1), (&c, 3));
    c.wait_ready_links(0);
    assert!(!c.opened.load(Ordering::Relaxed));
    c.end_idle();
    c.holds("text");
    stop_all([a, c]);
}
/// Each device has two neighbours. The text comes to the opposite one over both.
#[test]
fn a_text_goes_round_a_cycle_of_four_once() {
    let _alone = alone();
    let relay = Harness::new();
    let devices = start_lasting(4, &relay);
    let [a, b, c, d] = &devices[..] else {
        unreachable!()
    };
    cut((a, 1), (c, 3));
    cut((b, 2), (d, 4));
    devices.iter().for_each(|device| device.wait_ready_links(2));
    let mut applied = 0;
    for (from, text) in [(a, "a"), (b, "b"), (c, "c"), (d, "d"), (a, "again")] {
        from.copy(text);
        applied += 3;
        devices.iter().for_each(|device| device.holds(text));
        pass(1_000);
        let counts = devices.iter().map(|d| d.count("local_applied"));
        assert_eq!(counts.sum::<usize>(), applied, "{text}");
        from.until("three receipts", |d| {
            d.deliveries().last() == Some(&[3, 0, 0, 0, 0, 0])
        });
    }
    // Nothing goes round any more. What is left are the clock probes of four connections.
    let sent = || relay.capture.lock().unwrap().len();
    let before = sent();
    pass(4_000);
    let more = sent() - before;
    assert!(more < 40_000, "{more} bytes in four seconds");
    let lost = devices.iter().map(Device::lost_links);
    assert_eq!(lost.collect::<Vec<_>>(), [1; 4]);
    stop_all(devices);
}
/// Device 3 is in the middle and loses everything which it only held in memory.
#[test]
fn a_chain_of_four_works_and_heals_after_a_restart_in_between() {
    let _alone = alone();
    let relay = Harness::new();
    let mut devices = start_lasting(4, &relay);
    let chain = |devices: &[Device]| {
        for (x, y) in [(0, 2), (0, 3), (1, 3)] {
            cut((&devices[x], x as u8 + 1), (&devices[y], y as u8 + 1));
        }
        for (device, links) in devices.iter().zip([1, 2, 2, 1]) {
            device.wait_ready_links(links);
        }
    };
    chain(&devices);
    for (from, text) in [(0, "there"), (3, "and back")] {
        devices[from].copy(text);
        devices.iter().for_each(|device| device.holds(text));
        // The last one comes through two others.
        devices[from].until("three receipts", |d| {
            d.deliveries().last() == Some(&[3, 0, 0, 0, 0, 0])
        });
    }
    let old = std::mem::replace(
        &mut devices[2],
        start_with(&members_up_to(4), 3, &relay, LASTING),
    );
    old.stop().unwrap();
    // It has to meet the first device as well before it can judge its text, for a moment only.
    separate((&devices[0], 1), (&devices[2], 3), false);
    devices[2].wait_ready_links(3);
    devices[0].wait_ready_links(2);
    chain(&devices);
    pass_first_moments();
    for (from, text) in [(0, "once more"), (3, "and back again")] {
        devices[from].copy(text);
        devices.iter().for_each(|device| device.holds(text));
    }
    pass(1_000);
    assert_eq!(devices[2].count("local_applied"), 2);
    stop_all(devices);
}
/// Device 4 only knows the first version. It works as before, and nothing is passed on to it, or for
/// it.
#[test]
fn an_older_member_neither_passes_on_nor_gets_what_others_pass_on() {
    let _alone = alone();
    let relay = Harness::new();
    let mode = members_up_to(4);
    let devices: Vec<_> = (1..=4)
        .map(|seed| {
            let how = How {
                first_version_only: seed == 4,
                ..LASTING
            };
            start_with(&mode, seed, &relay, how)
        })
        .collect();
    devices.iter().for_each(|device| device.wait_ready_links(3));
    pass_first_moments();
    let [a, b, c, d] = &devices[..] else {
        unreachable!()
    };
    cut((a, 1), (c, 3));
    a.wait_ready_links(2);
    a.copy("from a");
    devices.iter().for_each(|device| device.holds("from a"));
    d.copy("from the older one");
    devices
        .iter()
        .for_each(|device| device.holds("from the older one"));
    // Now only the other two could bring it the text of device 1, and bring that text to device 1.
    cut((a, 1), (d, 4));
    a.wait_ready_links(1);
    a.copy("missed by the older one");
    [b, c]
        .iter()
        .for_each(|device| device.holds("missed by the older one"));
    d.copy("missed by device 1");
    d.copy("missed by device 1 again");
    [b, c]
        .iter()
        .for_each(|device| device.holds("missed by device 1 again"));
    pass(3_000);
    assert_eq!(d.count("local_applied"), 1);
    assert_eq!(a.content(), "missed by the older one");
    let lost = devices.iter().map(Device::lost_links);
    assert_eq!(lost.collect::<Vec<_>>(), [2, 0, 1, 1]);
    stop_all(devices);
}
