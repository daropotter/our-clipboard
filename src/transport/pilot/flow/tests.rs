use super::super::super::chunks::{Chunk, Room};
use super::super::download::{Download, Progress};
use super::super::transfer::Supply;
use super::*;
use crate::{events::SessionId, identity::DeviceId, transport::offer::Offer};
use std::collections::VecDeque;

/// What became of a text over a connection which only exists in the test.
struct Run {
    /// Of what the connection could carry from the request on.
    share: f64,
    /// The longest time which a message of the sender had to wait after the start.
    waits_ms: f64,
}
/// Both ends as they are, and between them a connection of this rate and round trip which carries one
/// thing after the other. Nothing here takes real time.
fn run(kbit_per_s: u64, round_trip_ms: u64, size: usize) -> Run {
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
    let fetch = download.request(1, 1);
    let mut supply = Supply::start(&fetch, &wire);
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
    let (mut used, mut waits) = (0f64, 0f64);
    loop {
        // The next thing which happens at one of the ends.
        let arrives = pieces.front().map_or(f64::MAX, |(at, _)| *at);
        if let Some((now, room)) = rooms.pop_front_if(|(at, _)| *at <= arrives) {
            supply.give(room);
            while supply.next() < size && supply.has_room() {
                let (piece, end) = supply.piece(&wire);
                used = used.max(now) + piece.len() as f64 / bytes_per_ms;
                supply.sent(end);
                pieces.push_back((used + way, piece));
            }
            if now > 5_000.0 {
                waits = waits.max(used - now);
            }
            continue;
        }
        let (now, piece) = pieces.pop_front().expect("nothing is on its way");
        let piece = Chunk::from_wire(&piece).unwrap();
        if download.take(&piece, round_trip_ms, now as u64) == Ok(Progress::All) {
            return Run {
                share: size as f64 / (now * bytes_per_ms),
                waits_ms: waits,
            };
        }
        if let Some(room) = download.more_room() {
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
            let run = run(kbit_per_s, round_trip_ms, size);
            // With the longest round trip that is accepted a reply is in time only on an idle one.
            let in_time = (round_trip_ms as f64 + run.waits_ms) < wire::CLOCK_MAX_RTT_MS as f64;
            let in_time = in_time || round_trip_ms == wire::CLOCK_MAX_RTT_MS;
            failed |= 100.0 * run.share < f64::from(least) || !in_time;
            table += &format!(
                "{kbit_per_s:>7} kbit/s, {round_trip_ms:>4} ms: {:>3.0} % (at least {least}), \
                 a reply waits {:.0} ms\n",
                100.0 * run.share,
                run.waits_ms,
            );
        }
    }
    assert!(!failed, "\n{table}");
}
#[test]
fn the_window_follows_the_queue_and_stays_within_its_bounds() {
    let mut flow = Flow::default();
    flow.round(50, 50);
    assert_eq!((flow.window(), flow.is_growing()), (4 * FIRST_WINDOW, true));
    let mut flow = Flow::default();
    flow.round(140, 50);
    assert_eq!((flow.window(), flow.is_growing()), (2 * FIRST_WINDOW, true));
    // As it should be.
    let before = flow;
    flow.round(50 + QUEUE_MS, 50);
    assert_eq!((flow.window(), flow.is_growing()), (before.window(), false));
    assert_eq!(flow.piece(), before.window() * 25 / 250);
    // Too long: as much as would take the round trip and the time which is allowed.
    flow.round(1_000, 50);
    assert_eq!(flow.window(), before.window() / 4);
    for _ in 0..20 {
        flow.round(60_000, 50);
    }
    assert_eq!((flow.window(), flow.piece()), (LEAST_WINDOW, LEAST_PIECE));
    for _ in 0..100 {
        flow.round(0, 1_000);
    }
    assert_eq!((flow.window(), flow.piece()), (MOST_WINDOW, CHUNK_BYTES));
}
