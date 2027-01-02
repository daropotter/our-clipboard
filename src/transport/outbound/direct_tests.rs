//! The same ends over a plain TCP connection instead of a relay room.
use super::{
    pair::tests::devices,
    tests::{Harness, SOON, patient, reading, send},
    *,
};
use crate::identity::DeviceIdentity;
#[cfg(feature = "clipboard")]
use crate::membership::GroupId;
use std::sync::mpsc;

fn tcp() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dialled = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    (dialled, listener.accept().unwrap().0)
}
/// Each end on a thread of its own.
fn both<T: Send>(a: impl FnOnce() -> T + Send, b: impl FnOnce() -> T) -> (T, T) {
    thread::scope(|scope| {
        let a = scope.spawn(a);
        let b = b();
        (a.join().unwrap(), b)
    })
}
fn direct(a: &ApprovedPair, b: &ApprovedPair) -> (R<RelayParts>, R<RelayParts>) {
    let (x, y) = tcp();
    both(
        move || connect_pair_direct(a, x, None),
        || connect_pair_direct(b, y, None),
    )
}
fn relayed(h: &Harness, a: &ApprovedPair, b: &ApprovedPair) -> (R<RelayParts>, R<RelayParts>) {
    let dial = |end| connect_pair(end, &h.url, &h.token, h.outer.clone());
    both(|| dial(a), || dial(b))
}
type Devices = (Arc<DeviceIdentity>, Arc<DeviceIdentity>);
#[cfg(feature = "clipboard")]
fn members((a, b): &Devices, group: [u8; 32]) -> (ApprovedPair, ApprovedPair) {
    let end = |own: &Arc<DeviceIdentity>, peer: &DeviceIdentity| {
        ApprovedPair::in_group(own.clone(), GroupId(group), peer.public_key()).unwrap()
    };
    (end(a, b), end(b, a))
}
fn approved((a, b): &Devices) -> (ApprovedPair, ApprovedPair) {
    let end = |own: &Arc<DeviceIdentity>, peer: &DeviceIdentity| {
        ApprovedPair::new(own.clone(), peer.public_key()).unwrap()
    };
    (end(a, b), end(b, a))
}
/// Two connected ends, whose readers only the socket can wake.
fn connected() -> (RelayParts, RelayParts) {
    let (a, b) = approved(&devices());
    let (a, b) = direct(&a, &b);
    (patient(a.unwrap()), patient(b.unwrap()))
}
fn control(limit: Duration) -> SetupControl {
    SetupControl {
        until: Instant::now() + limit,
        cancel: Arc::default(),
        finished: Arc::default(),
    }
}

#[cfg(feature = "clipboard")]
#[test]
fn the_same_pairs_and_members_agree_on_the_same_version() {
    let h = Harness::new();
    let devices = devices();
    let pair = approved(&devices);
    let group = members(&devices, [1; 32]);
    let older = ApprovedPair::in_group_up_to(
        1,
        devices.1.clone(),
        GroupId([1; 32]),
        devices.0.public_key(),
    )
    .unwrap();
    for (a, b, version) in [
        (&pair.0, &pair.1, 0),
        (&group.0, &group.1, 3),
        (&group.0, &older, 1),
    ] {
        for (x, y) in [relayed(&h, a, b), direct(a, b)] {
            for (reader, _, _) in [x.unwrap(), y.unwrap()] {
                assert_eq!(group_version(&reader).unwrap(), version);
            }
        }
    }
}

#[test]
fn a_wrong_key_or_protocol_is_refused_as_over_the_relay() {
    let h = Harness::new();
    let ours = devices();
    // Above the key of B and below that of A, so that each end keeps its role.
    let stranger = |above: bool, than: &DeviceIdentity| {
        std::iter::repeat_with(|| devices().0)
            .find(|key| (key.public_key() > than.public_key()) == above)
            .unwrap()
            .public_key()
    };
    let a_refuses = (
        ApprovedPair::new(ours.0.clone(), stranger(true, &ours.0)).unwrap(),
        approved(&ours).1,
    );
    let b_refuses = (
        approved(&ours).0,
        ApprovedPair::new(ours.1.clone(), stranger(false, &ours.1)).unwrap(),
    );
    let other_protocol = (
        approved(&ours).0,
        ApprovedPair::for_upgrade(ours.1.clone(), ours.0.public_key()).unwrap(),
    );
    let room = approved(&ours).0.room;
    let refused = Some(RelayError::PeerAuthentication);
    for ((mut a, mut b), expected) in [
        (a_refuses, (refused, refused)),
        (b_refuses, (None, None)),
        // The server's alert is behind its ServerHello, and only that goes out.
        (other_protocol, (Some(RelayError::Transport), refused)),
    ] {
        let errors = |(a, b): (R<RelayParts>, R<RelayParts>)| (a.err(), b.err());
        let plain = errors(direct(&a, &b));
        // Each of these has a room of its own, so over the relay they are made to meet.
        (a.room, b.room) = (room, room);
        assert_eq!(plain, errors(relayed(&h, &a, &b)));
        // A TLS 1.3 client is done first and learns of a refusal only when it reads.
        match expected {
            (None, None) => assert_eq!(plain, (None, refused)),
            _ => assert_eq!(plain, expected),
        }
    }
}

/// Over TCP the whole flight of a server can arrive in one read, which the messages of a relay
/// never do. The client's alert is then behind its ChangeCipherSpec.
#[test]
fn a_client_sends_its_alert_when_the_server_flight_arrives_at_once() {
    let ours = devices();
    let stranger = devices().0.public_key();
    let a = ApprovedPair::new(ours.0.clone(), stranger).unwrap();
    let (mut a, b) = (a, approved(&ours).1);
    // Keep A the client, whatever the order of the keys.
    if a.side() != Side::A {
        a = std::iter::repeat_with(|| devices().0.public_key())
            .map(|key| ApprovedPair::new(ours.0.clone(), key).unwrap())
            .find(|end| end.side() == Side::A)
            .unwrap();
    }
    let ((x, mut from_a), (mut from_b, y)) = (tcp(), tcp());
    let (mut to_a, mut to_b) = (from_a.try_clone().unwrap(), from_b.try_clone().unwrap());
    thread::spawn(move || {
        let _ = io::copy(&mut from_a, &mut to_b);
        let _ = to_b.shutdown(Shutdown::Write);
    });
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        let mut flight = [0; 16 * 1024];
        let n = from_b.read(&mut flight).unwrap();
        to_a.write_all(&flight[..n]).unwrap();
        let _ = io::copy(&mut from_b, &mut to_a);
    });
    let (a, b) = both(
        || connect_pair_direct(&a, x, None),
        || connect_pair_direct(&b, y, None),
    );
    assert_eq!(a.err(), Some(RelayError::PeerAuthentication));
    assert_eq!(b.err(), Some(RelayError::PeerAuthentication));
}

/// Only the room keeps two groups apart in the handshake, and a direct connection has none.
/// The membership exchange, which comes next, refuses the other group.
#[cfg(feature = "clipboard")]
#[test]
fn a_foreign_group_passes_the_handshake_as_it_does_in_one_room() {
    let h = Harness::new();
    let devices = devices();
    let (ours, _) = members(&devices, [1; 32]);
    let (_, mut foreign) = members(&devices, [2; 32]);
    for (reader, _, _) in <[_; 2]>::from(direct(&ours, &foreign)).map(R::unwrap) {
        assert_eq!(group_version(&reader).unwrap(), 3);
    }
    foreign.room = ours.room;
    for (reader, _, _) in <[_; 2]>::from(relayed(&h, &ours, &foreign)).map(R::unwrap) {
        assert_eq!(group_version(&reader).unwrap(), 3);
    }
}

#[test]
fn some_megabytes_in_both_directions_at_once_arrive_unchanged() {
    let ((ar, mut aw, ag), (br, mut bw, bg)) = connected();
    let pattern = |n: u32| (0..8u32 << 20).map(|i| (i % n) as u8).collect::<Vec<_>>();
    let (from_a, from_b) = (pattern(251), pattern(241));
    let (x, y) = (from_a.clone(), from_b.clone());
    let started = Instant::now();
    let writing = [
        thread::spawn(move || send(&mut aw, &x)),
        thread::spawn(move || send(&mut bw, &y)),
    ];
    // Both writers run into full buffers before anybody reads.
    thread::sleep(Duration::from_millis(500));
    let (at_a, at_b) = (reading(ar, from_b.len()), reading(br, from_a.len()));
    let (at_a, at_b) = (at_a.recv_timeout(SOON), at_b.recv_timeout(SOON));
    let took = started.elapsed();
    drop((ag, bg));
    assert!(at_a.unwrap().1 == from_b);
    assert!(at_b.unwrap().1 == from_a);
    for writer in writing {
        writer.join().unwrap();
    }
    // Neither has waited for a write of the other to give up.
    assert!(took < WRITE_STALL, "{took:?}");
}

#[test]
fn a_write_to_a_peer_which_reads_nothing_gives_up() {
    let ((_ar, mut aw, ag), _b) = connected();
    let (done, ended) = mpsc::sync_channel(1);
    let started = Instant::now();
    thread::spawn(move || {
        let first = aw.write_all(&vec![0; 32 << 20]).map_err(|e| e.kind());
        // Nothing may follow what has not got through.
        let next = aw.write(b"more").map_err(|e| e.kind());
        done.send((first, next))
    });
    let ended = ended.recv_timeout(SOON);
    let took = started.elapsed();
    drop(ag); // Also unblock a regressed implementation before failing.
    let expected = (Err(io::ErrorKind::TimedOut), Err(io::ErrorKind::BrokenPipe));
    assert_eq!(ended.unwrap(), expected);
    assert!(took >= WRITE_STALL);
}

#[test]
fn a_write_goes_out_without_a_flush() {
    let ((_ar, mut aw, _ag), (br, _bw, _bg)) = connected();
    // More than the socket takes while nobody reads.
    let sent = vec![7; 4 << 20];
    let (all, length) = (sent.clone(), sent.len());
    let writer = thread::spawn(move || {
        aw.write_all(&all).unwrap();
        aw
    });
    thread::sleep(Duration::from_millis(100));
    assert!(reading(br, length).recv_timeout(SOON).unwrap().1 == sent);
    writer.join().unwrap();
}

#[test]
fn output_which_was_left_behind_goes_out_before_the_reader_sleeps() {
    let ((ar, _aw, _ag), (br, _bw, _bg)) = connected();
    let taken = ar.0.stream().unwrap().accept(b"left behind").unwrap();
    assert_eq!(taken, 11);
    let _waiting = reading(ar, 1);
    assert_eq!(
        reading(br, 11).recv_timeout(SOON).unwrap().1,
        b"left behind"
    );
}

#[test]
fn dropping_the_lifetime_ends_a_blocked_reader_and_a_blocked_writer() {
    // Not patient: Windows does not wake a reader whose own end was shut down.
    let (a, b) = approved(&devices());
    let (a, b) = direct(&a, &b);
    let ((mut ar, mut aw, ag), (_br, _bw, _bg)) = (a.unwrap(), b.unwrap());
    let (done, ended) = mpsc::sync_channel(2);
    let reader_done = done.clone();
    thread::spawn(move || reader_done.send(ar.read(&mut [0]).map(drop)));
    thread::spawn(move || done.send(aw.write_all(&vec![0; 32 << 20])));
    assert!(ended.recv_timeout(Duration::from_millis(500)).is_err());
    let dropped = Instant::now();
    drop(ag);
    for _ in 0..2 {
        assert!(ended.recv_timeout(SOON).unwrap().is_err());
    }
    // The writer has not just given up by itself.
    assert!(dropped.elapsed() < Duration::from_secs(2));
}

#[test]
fn the_end_of_the_other_end_without_a_farewell_is_an_error() {
    let ((mut ar, _aw, _ag), (br, mut bw, bg)) = connected();
    send(&mut bw, b"last words");
    drop((br, bw, bg));
    let mut heard = [0; 10];
    ar.read_exact(&mut heard).unwrap();
    assert_eq!(&heard, b"last words");
    // Never an orderly end: TLS was not closed.
    let error = ar.read(&mut [0]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn an_other_end_which_closes_at_once_is_a_transport_failure() {
    let (a, b) = approved(&devices());
    for end in [&a, &b] {
        let (socket, other) = tcp();
        drop(other);
        let result = connect_pair_direct(end, socket, None);
        assert_eq!(result.err(), Some(RelayError::Transport));
    }
}

#[test]
fn a_silent_peer_is_left_at_the_deadline_or_when_cancelled_as_at_the_relay() {
    let (a, b) = approved(&devices());
    for cancelled in [false, true] {
        for end in [&a, &b] {
            let attempt = |relayed: bool| {
                let control = control(if cancelled {
                    Duration::from_secs(10)
                } else {
                    Duration::from_secs(1)
                });
                let cancel = control.cancel.clone();
                let canceller = thread::spawn(move || {
                    thread::sleep(Duration::from_millis(500));
                    cancel.store(cancelled, Ordering::Relaxed);
                });
                let (socket, _silent) = tcp();
                let started = Instant::now();
                let result = if relayed {
                    // Nobody else comes into the room.
                    let h = Harness::new();
                    let (url, outer) = (&h.url, h.outer.clone());
                    super::pair::connect_pair_controlled(
                        end,
                        url,
                        &h.token,
                        outer,
                        Some(&control),
                        None,
                    )
                } else {
                    connect_pair_direct(end, socket, Some(&control))
                };
                assert!(started.elapsed() < Duration::from_secs(5));
                canceller.join().unwrap();
                result.err()
            };
            assert_eq!(attempt(false), Some(RelayError::Timeout), "{cancelled}");
            assert_eq!(attempt(true), Some(RelayError::Timeout), "{cancelled}");
        }
    }
}

#[test]
fn a_finished_setup_does_not_expire_a_direct_connection() {
    let (a, b) = approved(&devices());
    let (x, y) = tcp();
    let setup = control(Duration::from_secs(2));
    let (a, b) = both(
        || connect_pair_direct(&a, x, Some(&setup)),
        || connect_pair_direct(&b, y, Some(&setup)),
    );
    let ((_, mut aw, _ag), (br, _, _bg)) = (a.unwrap(), b.unwrap());
    setup.finished.store(true, Ordering::Relaxed);
    thread::sleep(
        setup.until.saturating_duration_since(Instant::now()) + Duration::from_millis(20),
    );
    send(&mut aw, b"after setup");
    assert_eq!(
        reading(br, 11).recv_timeout(SOON).unwrap().1,
        b"after setup"
    );
}
