use super::super::super::chunks::{Chunk, Room};
use super::super::download::{Download, Progress};
use super::super::transfer::Supply;
use super::*;
use crate::{events::SessionId, identity::DeviceId, transport::offer::Offer};
use std::collections::VecDeque;

/// A connection which only exists in the test and carries one thing after the other.
struct Connection<'a> {
    kbit_per_s: u64,
    /// As the clock probe has measured it before.
    round_trip_ms: u64,
    /// How much longer a piece takes which leaves at this time, whatever else is on its way.
    longer_ms: &'a dyn Fn(f64) -> f64,
    /// How much something else keeps queued for the connection from this time on. It also takes half of
    /// what the connection carries.
    upload: Option<(f64, usize)>,
}
/// What became of a text.
struct Run {
    took_ms: f64,
    /// Of what the connection could carry from the request on.
    share: f64,
    /// The longest time which a message of the sender had to wait behind the text.
    waits_ms: f64,
    /// The same for the first window, which is a guess.
    first_ms: f64,
}
/// Both ends as they are. Nothing here takes real time.
fn run(connection: &Connection, size: usize) -> Run {
    let &Connection {
        kbit_per_s,
        round_trip_ms,
        longer_ms,
        upload,
    } = connection;
    let way = round_trip_ms as f64 / 2.0;
    let bytes_per_ms = kbit_per_s as f64 / 8.0;
    let wire = vec![0; size];
    let offer = Offer {
        source: DeviceId([1; 32]),
        session: SessionId([2; 16]),
        sequence: 3,
        lamport: 4,
        created_boot_ms: 5,
        ttl_ms: 30_000,
        hash: [6; 32],
        size: size as u32,
    };
    let mut download = Download::new(offer);
    let mut flow = Flow::default();
    let fetch = download.request(1, 1, &flow);
    let mut supply = Supply::start(&fetch, &wire, usize::MAX);
    download.asked(1, fetch, 0);
    // What the request gives room for is sent when it arrives.
    let first = Room {
        number: 1,
        until: 0,
        piece: FIRST_PIECE as u32,
    };
    let mut rooms = VecDeque::from([(way, first)]);
    let mut pieces = VecDeque::<(f64, Vec<u8>)>::new();
    // Until when the connection is used by what was sent.
    let (mut used, mut waits, mut first_ms, mut last) = (0f64, 0f64, 0f64, 0f64);
    let mut first_until = 0f64;
    loop {
        // The next thing which happens at one of the ends.
        let arrives = pieces.front().map_or(f64::MAX, |(at, _)| *at);
        if let Some((now, room)) = rooms.pop_front_if(|(at, _)| *at <= arrives) {
            supply.give(room);
            let before = used.max(now);
            while supply.next() < size && supply.has_room() {
                let (piece, end) = supply.piece(&wire);
                if let Some((from, queued)) = upload
                    && now >= from
                {
                    used = used.max(now + queued as f64 / bytes_per_ms);
                    used += piece.len() as f64 / bytes_per_ms;
                }
                used = used.max(now) + piece.len() as f64 / bytes_per_ms;
                supply.sent(end);
                last = last.max(used + way + longer_ms(now));
                pieces.push_back((last, piece));
            }
            if first_ms == 0.0 {
                first_ms = used - before;
                // Until the sender can hear that all of it has arrived.
                first_until = used + 2.0 * way;
            } else if now >= first_until {
                waits = waits.max(used - now);
            }
            continue;
        }
        let (now, piece) = pieces.pop_front().expect("nothing is on its way");
        let piece = Chunk::from_wire(&piece).unwrap();
        let came = download.take(&piece, round_trip_ms, &mut flow, now as u64);
        if came == Ok(Progress::All) {
            return Run {
                took_ms: now,
                share: size as f64 / (now * bytes_per_ms),
                waits_ms: waits,
                first_ms,
            };
        }
        if let Some(room) = download.more_room(&flow) {
            download.gave(room, now as u64);
            rooms.push_back((now + way, room));
        }
    }
}
/// Each text would take ten seconds at full speed, but none is longer than 10 MB. What is missing is
/// the first round trip, and the time until it is known how much the connection holds.
#[test]
fn a_connection_is_used_and_clock_replies_are_in_time_at_every_speed_and_distance() {
    const ROUND_TRIPS_MS: [u64; 5] = [20, 100, 300, 600, 1_000];
    // The least share in percent for each of them.
    let speeds: [(u64, [u32; 5]); 7] = [
        (500, [95, 95, 90, 85, 70]),
        (1_000, [95, 95, 90, 85, 65]),
        (2_000, [95, 95, 90, 80, 55]),
        (4_000, [95, 95, 90, 70, 45]),
        (10_000, [95, 95, 85, 60, 35]),
        (30_000, [95, 90, 65, 40, 15]),
        (100_000, [90, 65, 30, 15, 10]),
    ];
    let (mut table, mut failed) = (String::new(), false);
    for (kbit_per_s, least) in speeds {
        let size = (kbit_per_s as usize * 1_250).min(10_000_000);
        for (round_trip_ms, least) in ROUND_TRIPS_MS.into_iter().zip(least) {
            let connection = Connection {
                kbit_per_s,
                round_trip_ms,
                longer_ms: &|_| 0.0,
                upload: None,
            };
            let run = run(&connection, size);
            assert!(run.waits_ms > 0.0, "nothing was measured");
            // With the longest round trip that is accepted a reply is in time only on an idle one.
            let in_time = |waits: f64| {
                let arrives = round_trip_ms as f64 + waits;
                arrives <= wire::CLOCK_MAX_RTT_MS as f64 || round_trip_ms == wire::CLOCK_MAX_RTT_MS
            };
            // The first window is the known exception, on a slow connection.
            let first = in_time(run.first_ms) || kbit_per_s * (1_000 - round_trip_ms) < 1_100_000;
            let share = 100.0 * run.share >= f64::from(least);
            let good = share && in_time(run.waits_ms) && first;
            failed |= !good;
            table += &format!(
                "{} {kbit_per_s:>7} kbit/s, {round_trip_ms:>4} ms: {:>3.0} % (at least {least}), \
                 a reply waits {:.0} ms at first and {:.0} ms later\n",
                if good { ' ' } else { '!' },
                100.0 * run.share,
                run.first_ms,
                run.waits_ms,
            );
        }
    }
    eprintln!("{table}");
    assert!(!failed, "\n{table}");
}
/// The clock probe was before that. If all of it were taken for a queue, the window would shrink until
/// nothing arrives any more.
#[test]
fn a_longer_way_is_not_taken_for_a_queue() {
    let (mut table, mut failed) = (String::new(), false);
    let never = |_: f64| 0.0;
    let little = |_: f64| 150.0;
    let quarter = |_: f64| 250.0;
    let half = |_: f64| 500.0;
    let whole = |_: f64| 1_000.0;
    let half_later = |now: f64| if now > 2_000.0 { 500.0 } else { 0.0 };
    let whole_later = |now: f64| if now > 2_000.0 { 1_000.0 } else { 0.0 };
    let for_a_while = |now: f64| {
        if (2_000.0..5_000.0).contains(&now) {
            700.0
        } else {
            0.0
        }
    };
    // Between nothing and 250 ms, without any order.
    let jitter = |now: f64| ((now as u64).wrapping_mul(2_654_435_761) >> 7) as f64 % 250.0;
    type Longer<'a> = &'a dyn Fn(f64) -> f64;
    // How long the way becomes at most, and how much of the connection is left for the text.
    let cases: [(&str, Longer, Option<f64>, u64, f64); 10] = [
        ("150 ms from the start", &little, None, 150, 1.0),
        ("250 ms from the start", &quarter, None, 250, 1.0),
        ("500 ms from the start", &half, None, 500, 1.0),
        ("1 s from the start", &whole, None, 1_000, 1.0),
        ("500 ms later", &half_later, None, 500, 1.0),
        ("1 s later", &whole_later, None, 1_000, 1.0),
        ("700 ms for three seconds", &for_a_while, None, 700, 1.0),
        ("jitter", &jitter, None, 250, 0.85),
        ("an upload", &never, Some(0.0), 500, 0.5),
        ("an upload later", &never, Some(1_500.0), 500, 0.5),
    ];
    let speeds = [(2_000, 1_000_000), (5_000, 3_500_000), (20_000, 10_000_000)];
    for (kbit_per_s, size) in speeds {
        for round_trip_ms in [30, 200] {
            for (what, longer_ms, upload, longest, left) in cases {
                // Half a second of queue.
                let queued = kbit_per_s as usize * 500 / 8;
                let took = run(
                    &Connection {
                        kbit_per_s,
                        round_trip_ms,
                        longer_ms,
                        upload: upload.map(|from| (from, queued)),
                    },
                    size,
                );
                // If the clock probe had measured that.
                let known = run(
                    &Connection {
                        kbit_per_s,
                        round_trip_ms: round_trip_ms + longest,
                        longer_ms: &never,
                        upload: None,
                    },
                    size,
                );
                // It takes some rounds to find out.
                let rounds = 4 * (round_trip_ms + longest);
                let most = 1.2 * known.took_ms / left + rounds as f64;
                let good = took.took_ms <= most && took.took_ms < 28_000.0;
                failed |= !good;
                table += &format!(
                    "{} {kbit_per_s:>6} kbit/s, {round_trip_ms:>3} ms, {what}: {:.0} ms, \
                     at most {most:.0}\n",
                    if good { ' ' } else { '!' },
                    took.took_ms,
                );
            }
        }
    }
    eprintln!("{table}");
    assert!(!failed, "\n{table}");
}
/// It is 300 ms longer than the clock probe says, and up to 120 ms more for some of the pieces.
#[test]
fn a_long_and_restless_way_costs_no_more_than_two_seconds() {
    for (kbit_per_s, size) in [(2_000, 3_500_000), (4_000, 7_000_000)] {
        for number in 1..=20_u64 {
            // The same in each run.
            let restless = |now: f64| {
                let x = (now as u64 / 10 + 1000 * number).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                let x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                300.0 + ((x >> 32) % 120) as f64
            };
            let connection = Connection {
                kbit_per_s,
                round_trip_ms: 10,
                longer_ms: &restless,
                upload: None,
            };
            let run = run(&connection, size);
            let lost = run.took_ms - (size as u64 * 8 / kbit_per_s) as f64;
            let what = format!("{kbit_per_s} kbit/s, {number}");
            assert!(lost <= 2_000.0, "{lost} ms: {what}");
            assert!(run.waits_ms <= 580.0, "{} ms: {what}", run.waits_ms);
        }
    }
}
#[test]
fn the_window_follows_the_queue_and_stays_within_its_bounds() {
    let mut flow = Flow::default();
    flow.round(50, 50);
    assert_eq!((flow.window(), flow.is_growing()), (4 * FIRST_WINDOW, true));
    let mut flow = Flow::default();
    flow.round(140, 50);
    assert_eq!((flow.window(), flow.is_growing()), (2 * FIRST_WINDOW, true));
    // As it should be, or almost.
    let before = flow.window();
    for queue in [QUEUE_MS, QUEUE_MS * 5 / 4] {
        flow.round(50 + queue, 50);
        assert_eq!((flow.window(), flow.is_growing()), (before, false));
    }
    assert_eq!(flow.piece(), before * 25 / 300);
    // Too long: as much as would take the round trip and the time which is allowed.
    flow.round(1_000, 50);
    assert_eq!(flow.window(), before / 4);
    // It was a queue.
    flow.round(250, 50);
    assert_eq!((flow.window(), flow.longer_ms), (before / 4, 0));
    // There is room for a little more.
    flow.round(200, 50);
    assert_eq!(flow.window(), before / 4 * 5 / 4);
    for _ in 0..20 {
        // The connection becomes slower and slower.
        flow.round(60_000, 50);
        flow.round(250, 50);
    }
    assert_eq!((flow.window(), flow.piece()), (LEAST_WINDOW, LEAST_PIECE));
    for _ in 0..100 {
        flow.round(0, 1_000);
    }
    assert_eq!((flow.window(), flow.piece()), (MOST_WINDOW, CHUNK_BYTES));
}
/// Nothing else is on its way when the first piece comes.
#[test]
fn the_first_piece_shows_how_long_the_way_is() {
    let mut flow = Flow::default();
    // 100 ms of it for its own bytes, as the other seven eighths of the window need 700 ms.
    flow.begins(500, FIRST_WINDOW / 8);
    flow.round(1_200, 50);
    assert_eq!(flow.longer_ms, 350);
    // What is allowed is judged by that, and not only by the clock probe.
    assert_eq!(flow.window(), FIRST_WINDOW * 600 / 1_200);
    // The next request finds that it is as short as before.
    flow.begins(60, FIRST_WINDOW / 2);
    flow.round(70, 50);
    assert_eq!(flow.longer_ms, 0);
    // Pieces which all come at the same moment say nothing about how long one needs.
    flow.begins(400, 1_000);
    flow.round(400, 50);
    assert_eq!(flow.longer_ms, 350);
}
/// It has become longer since the first piece.
#[test]
fn a_delay_which_a_smaller_window_does_not_change_belongs_to_the_connection() {
    let mut flow = Flow::default();
    flow.round(850, 50);
    let smaller = FIRST_WINDOW * 250 / 850;
    assert_eq!(flow.window(), smaller);
    // One round alone can be an accident, and nothing changes until the next one.
    flow.round(800, 50);
    assert_eq!((flow.window(), flow.longer_ms), (smaller, 0));
    let mut other = flow;
    other.round(300, 50);
    assert_eq!((other.window(), other.longer_ms), (smaller, 0));
    flow.round(800, 50);
    let window = FIRST_WINDOW * 900 / 850;
    assert_eq!((flow.window(), flow.longer_ms), (window, 750));
    // From there on it is judged as usual, and it grows again.
    assert!(flow.is_growing());
    flow.round(800, 50);
    assert!(flow.window() >= 3 * window / 2);
    // It is gone as soon as something comes faster.
    flow.round(100, 50);
    assert_eq!(flow.longer_ms, 50);
}
