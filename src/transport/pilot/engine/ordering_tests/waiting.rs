//! A text which was buffered since the client was started behind a locked screen, on a connection of the
//! first version. It needs the link of its source, which is not there when Idle ends.
use super::several::*;
use super::*;

const LONG: u32 = 30_000;

/// The session of an approved pair, step by step like [`Steps`], with the other end.
fn in_a_pair(test: impl FnOnce(&mut Session, &mut Peer)) {
    STEPS_TTL.set(LONG);
    let time = scenario::by_hand();
    let directory = tempfile::tempdir().unwrap();
    let (signing, config, now) = (process(1), by_hand(), wire::now().unwrap());
    let own = Own::new(&signing, None, &config, now);
    let ((input, output), theirs) = pipes();
    let clock = scenario::clock();
    let end = thread::spawn(move || {
        clock.enter();
        STEPS_TTL.set(LONG);
        let mut peer = Peer::meet(&Mode::Pair, 2, theirs, || {});
        peer.synchronize();
        peer
    });
    let hello = Hello {
        peer: own.peer,
        ttl: LONG,
        watermark: 0,
    };
    let (link, _) = Link::open(input, output, hello, None, None, None).unwrap();
    let peers = Peers {
        channels: vec![Channel::new(0, "pair".into(), link.peer.key, None, now)],
        roster: None,
    };
    let mut retry = Retry(Policy::Patient, Default::default());
    let mut status = Reporter::new(Some(File::create(directory.path().join("status")).unwrap()));
    let signing = (signing, None);
    let mut session = Session::start(
        peers,
        0,
        link,
        own,
        signing,
        &config,
        &mut retry,
        &mut status,
    )
    .unwrap();
    let until = Instant::now() + WAIT;
    while !session.peers.channels[0].ready() {
        assert!(Instant::now() < until, "never ready");
        session.receive(0).unwrap();
        session.greet(0, wire::now().unwrap()).unwrap();
        if session.peers.channels[0].calibrated {
            pass(100);
        }
        thread::sleep(Duration::from_millis(1));
    }
    let mut end = end.join().unwrap();
    end.input = Box::new(Taken::from(end.input));
    test(&mut session, &mut end);
    drop(time);
}
/// The clock probe of a ready link, answered at once.
fn sample(session: &mut Session, at: usize, end: &Peer) {
    let now = wire::now().unwrap();
    let peer = end.protocol.own();
    let probe = session.protocol.start_probe(&peer).unwrap();
    let reply = end
        .protocol
        .clock_reply(&probe.request().to_wire(), &session.own.peer);
    let reply = ClockReply::from_wire(&reply.unwrap()).unwrap();
    let estimate = session.protocol.finish_probe(probe, &reply, &peer).unwrap();
    let channel = &mut session.peers.channels[at];
    channel.source.estimate = Some(estimate);
    channel.last_verified_clock = now;
}
/// The source sends its text only once: its own screen is locked after that. The link is back after
/// this time, or never.
fn waits(session: &mut Session, at: usize, end: &mut Peer, back_after: Option<u64>) {
    let (applied_tx, applied) = channel();
    let (_copies, copied) = channel();
    session.clipboard = None;
    session.set_idle(true).unwrap();
    sample(session, at, end);
    let event = end.copy("text");
    pass(4_000);
    let (sender, incoming) = std::sync::mpsc::sync_channel(1);
    let frame = (Kind::Event, event.to_wire().into());
    sender.send(Ok(frame)).unwrap();
    session.peers.channels[at].link.as_mut().unwrap().incoming = incoming;
    session.receive(at).unwrap();
    assert!(session.protocol.pending_source().is_some());
    let arrived = wire::now().unwrap();
    // Not closed, so that the same one can come back.
    let link = session.peers.channels[at].link.take().unwrap();
    session.peers.channels[at].reset(arrived);
    session.set_idle(false).unwrap();
    let ttl = u64::from(LONG);
    for waited in (0..=ttl).step_by(250) {
        session.maintain(wire::now().unwrap()).unwrap();
        let left = session.protocol.pending_source().is_some();
        assert_eq!(left, waited < ttl, "after {waited} ms");
        if Some(waited) == back_after {
            break;
        }
        pass(250);
    }
    let now = wire::now().unwrap();
    let channel = &mut session.peers.channels[at];
    channel.attach(link, now);
    (channel.calibrated, channel.sent_ready, channel.peer_ready) = (true, true, true);
    sample(session, at, end);
    session.clipboard = Some(Box::new(Fake {
        copies: copied,
        taken: channel_of_nobody(),
        applied: applied_tx,
        content: Default::default(),
        unreported: false,
        follows_baseline: false,
        opened: Default::default(),
        too_large: Default::default(),
        sampled: false,
    }));
    pass(APPLY_RETRY_INTERVAL_MS);
    session.maintain(wire::now().unwrap()).unwrap();
    let applied: Vec<_> = applied.try_iter().collect();
    assert_eq!(applied.len(), usize::from(back_after.is_some()));
    assert!(session.protocol.pending_source().is_none());
}
fn channel_of_nobody() -> Sender<()> {
    channel().0
}
/// Longer than a clock sample is used, and within the TTL.
const CASES: [Option<u64>; 2] = [Some(22_000), None];

#[test]
fn a_text_buffered_since_the_start_waits_for_the_link_of_its_source_in_a_pair() {
    let _alone = alone();
    for back_after in CASES {
        in_a_pair(|session, b| waits(session, 0, b, back_after));
    }
}
#[test]
fn a_text_buffered_since_the_start_waits_for_the_link_of_its_source_in_an_older_group() {
    let _alone = alone();
    for back_after in CASES {
        let mode = members_up_to(3);
        Steps::run_for(LONG, mode, Version::First, |steps, b, _| {
            steps.loses(3);
            let at = steps.at(2);
            waits(steps.session, at, b, back_after);
        });
    }
}
