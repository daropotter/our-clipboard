//! Receipts of the second version in running sessions, and groups in which some members are older.
use super::several::*;
use super::*;
use crate::receipts::{Answer, SignedReceipt, SkipReason};
use crate::transport::pilot::group::tests::append;

/// Applied, buffered, skipped, failed, unconfirmed, and the number of later copies.
pub(super) type Counts = [u64; 6];
/// What a device was told about its copies, each time it learned something new.
fn deliveries(records: Vec<serde_json::Value>) -> Vec<Counts> {
    let names = [
        "applied",
        "buffered",
        "skipped",
        "failed",
        "unconfirmed",
        "later_copies",
    ];
    records
        .into_iter()
        .filter(|record| record["event"] == "delivery_progress")
        .map(|record| names.map(|name| record[name].as_u64().unwrap()))
        .collect()
}
impl Device {
    pub(super) fn deliveries(&self) -> Vec<Counts> {
        deliveries(self.records())
    }
    pub(super) fn wait_delivery(&self, counts: Counts) {
        self.until(&format!("{counts:?}"), |d| {
            d.deliveries().last() == Some(&counts)
        });
    }
    /// Its source was told that it holds the text. What was on its way by then still arrives; after
    /// that the text comes no more. The device says each time that it buffers a copy.
    fn is_not_sent_it_again(&self) {
        pass(SEND_RETRY_INTERVAL_MS);
        let sent = self.count("peer_buffered_idle");
        pass(3 * SEND_RETRY_INTERVAL_MS);
        assert_eq!(
            self.count("peer_buffered_idle"),
            sent,
            "the text was repeated"
        );
    }
    pub(super) fn go_idle(&self) {
        std::fs::write(self.path("idle"), []).unwrap();
        self.wait("idle", 1);
    }
    pub(super) fn end_idle(&self) {
        // See `a_copy_dropped_by_idle_does_not_outrank_a_later_peer_copy`.
        std::fs::rename(self.path("idle"), self.path("idle-ended")).unwrap();
    }
}
/// For text which has to outlive several steps of a test, also on a slow machine.
const LASTING: How = How {
    ttl: Some(10_000),
    ..PATIENT
};
const OLD: How = How {
    first_version_only: true,
    ..LASTING
};

#[test]
fn an_idle_member_says_so_and_confirms_when_it_has_applied_the_text() {
    let _alone = alone();
    let relay = Harness::new();
    let devices = start_all_with(3, &relay, LASTING);
    let [a, b, c] = &devices[..] else {
        unreachable!()
    };
    c.go_idle();
    a.copy("while c is idle");
    b.holds("while c is idle");
    a.wait_delivery([1, 1, 0, 0, 0, 0]);
    c.is_not_sent_it_again();
    assert_eq!(c.content(), "");
    assert_eq!(a.confirmations(), [(1, 2)]);
    c.end_idle();
    c.holds("while c is idle");
    a.wait_delivery([2, 0, 0, 0, 0, 0]);
    assert_eq!(a.confirmations(), [(1, 2), (2, 2)]);
    assert_eq!(c.count("local_applied"), 1);
    assert_eq!(b.count("local_applied"), 1);
    assert_eq!(a.count("local_event_expired"), 0);
    stop_all(devices);
}

/// Its text is gone from both devices, but the source still learns the end of the story.
#[test]
fn a_member_which_stays_idle_says_that_the_buffered_text_has_expired() {
    let _alone = alone();
    let relay = Harness::new();
    let devices = start_all(3, &relay);
    let [a, _, c] = &devices[..] else {
        unreachable!()
    };
    c.go_idle();
    a.copy("never applied by c");
    a.wait_delivery([1, 0, 1, 0, 0, 0]);
    // Whichever of the two answered first.
    assert!(a.deliveries().iter().any(|counts| counts[1] == 1));
    a.wait("local_event_expired", 1);
    c.end_idle();
    c.wait_ready_links(2);
    pass(3 * SEND_RETRY_INTERVAL_MS);
    assert_eq!(c.content(), "");
    stop_all(devices);
}

/// Device 2 is older. Every pair of devices works; only what was new does not reach it.
#[test]
fn an_older_member_works_with_newer_ones_as_before() {
    let _alone = alone();
    let relay = Harness::new();
    let mode = members_up_to(3);
    let [a, b, c] = [(1, LASTING), (2, OLD), (3, LASTING)]
        .map(|(seed, how)| start_with(&mode, seed, &relay, how));
    let devices = [&a, &b, &c];
    devices.iter().for_each(|d| d.wait_ready_links(2));
    for (device, text) in devices.iter().zip(["from 1", "from 2", "from 3"]) {
        device.copy(text);
        devices.iter().for_each(|other| other.holds(text));
        device.until("both", |d| d.confirmations().last() == Some(&(2, 2)));
        assert_eq!(device.confirmations(), [(1, 2), (2, 2)]);
    }
    // A newer idle member tells the newer source, and is not sent the text again.
    c.go_idle();
    a.copy("while 3 is idle");
    b.holds("while 3 is idle");
    a.wait_delivery([1, 1, 0, 0, 0, 0]);
    c.is_not_sent_it_again();
    let before = c.count("peer_buffered_idle");
    // The older source cannot be told, and repeats the text as it always did.
    b.copy("from the older one");
    a.holds("from the older one");
    c.until("repetitions", |c| {
        c.count("peer_buffered_idle") >= before + 4
    });
    assert_eq!(b.confirmations().last(), Some(&(1, 2)));
    c.end_idle();
    c.holds("from the older one");
    b.until("both", |b| b.confirmations().last() == Some(&(2, 2)));
    // And an older idle member says nothing before it has applied the text.
    b.go_idle();
    a.copy("while 2 is idle");
    c.holds("while 2 is idle");
    a.wait_delivery([1, 0, 0, 0, 1, 0]);
    b.until("repetitions", |b| b.count("peer_buffered_idle") >= 2);
    assert_eq!(a.deliveries().last(), Some(&[1, 0, 0, 0, 1, 0]));
    b.end_idle();
    b.holds("while 2 is idle");
    a.wait_delivery([2, 0, 0, 0, 0, 0]);
    for device in devices {
        let states = device.links();
        assert!(states.values().all(|state| state == "ready"), "{states:?}");
    }
    // One copy of device 1 was replaced at the idle device 3, so not everybody confirmed it.
    assert_eq!(b.count("local_event_expired"), 0);
    assert_eq!(c.count("local_event_expired"), 0);
    stop_all([a, b, c]);
}

/// The end by hand reads strictly as the first version does. It stays silent about the text, which
/// is then repeated, and gets no frame which it does not know.
#[test]
fn an_older_member_is_never_sent_an_unknown_frame() {
    let _alone = alone();
    let relay = Harness::new();
    let mode = members_up_to(3);
    let a = start_with(&mode, 1, &relay, PATIENT);
    let (mut c, _guard) = by_hand_as(3, 1, &mode, &relay);
    c.synchronize();
    a.wait_ready_links(1);
    let event = c.copy("from the older one");
    c.send(&event);
    a.holds("from the older one");
    a.copy("to the older one");
    let mut kinds = Vec::new();
    while kinds.iter().filter(|kind| **kind == Kind::Event).count() < 3 {
        // Fails on any other frame.
        let (kind, bytes) = c.read().unwrap();
        if kind == Kind::Request {
            let reply = c.protocol.clock_reply(&bytes, &c.session).unwrap();
            wire::send(&mut c.output, Kind::Reply, &reply).unwrap();
        }
        kinds.push(kind);
    }
    assert!(kinds.contains(&Kind::Applied));
    assert_eq!(a.links().len(), 2);
    a.wait_ready_links(1);
    stop_all([a]);
}

pub(super) fn kinds(frames: &[(Kind, Vec<u8>)], kind: Kind) -> usize {
    frames.iter().filter(|(k, _)| *k == kind).count()
}
pub(super) fn outcomes(frames: &[(Kind, Vec<u8>)]) -> Vec<DeliveryOutcome> {
    let answers = answers(frames).into_iter();
    answers.map(|(_, outcome)| outcome).collect()
}
/// With the number of the event which each receipt is about.
pub(super) fn answers(frames: &[(Kind, Vec<u8>)]) -> Vec<(u64, DeliveryOutcome)> {
    let receipts = frames.iter().filter(|(kind, _)| *kind == Kind::Receipt);
    receipts
        .map(|(_, bytes)| {
            let receipt = SignedReceipt::from_wire(bytes).unwrap();
            let receipt = receipt.verify_with_trusted_key(&members::key(1)).unwrap();
            (receipt.context().event.sequence, receipt.outcome())
        })
        .collect()
}
impl Steps<'_, '_> {
    /// What the current copy looks like to a receiver.
    fn context_for(&self, receiver: &SigningPeer) -> ReceiptContext {
        let out = self.session.outgoing.as_ref().unwrap();
        let own = self.session.protocol.receipt_context(&out.event);
        ReceiptContext {
            receiver: receiver.identity.id(),
            receiver_session: receiver.public().session,
            ..own
        }
    }
    /// The next frame of device 3 is this receipt.
    fn take_receipt(&mut self, receipt: Vec<u8>) -> Result<()> {
        self.offer_frame(Kind::Receipt, receipt);
        let at = self.at(3);
        self.session.receive(at)
    }
    pub(super) fn deliveries(&self) -> Vec<Counts> {
        deliveries(records(&self.status))
    }
    /// Device 3 connects again in this session, the same one or that of a restart, and this device takes it over as usual. Returns
    /// what device 3 reads. The link counts as ready, after a clock probe which takes no time.
    pub(super) fn meet_third_again(&mut self, theirs: PublicPeer) -> Box<dyn Read + Send> {
        self.meets(members_up_to(3), 3, theirs)
    }
    /// The same for any device, which knows this membership.
    pub(super) fn meets(
        &mut self,
        mode: Mode,
        seed: u8,
        theirs: PublicPeer,
    ) -> Box<dyn Read + Send> {
        // It copied something before that, not at this very moment.
        pass(1);
        let ((input, output), (their_input, mut their_output)) = pipes();
        let (own, clock) = (self.session.own.peer, self.session.protocol.watermark());
        let ttl = steps_ttl();
        let answers = thread::spawn(move || {
            let directory = tempfile::tempdir().unwrap();
            let store = Mutex::new(mode.store(seed, directory.path()).unwrap());
            let introduction = Introduction {
                key: theirs.key,
                session: theirs.session,
                ttl_ms: ttl,
                watermark: clock,
            };
            let mut input = their_input;
            let key = members::key(1);
            let (all, output) = (Contents::WithRemovals, &mut their_output);
            exchange::meet_with(&store, &key, introduction, all, &mut input, output).unwrap();
            (input, their_output)
        });
        let hello = Hello {
            peer: own,
            ttl,
            watermark: clock,
        };
        let all = Contents::WithRemovals;
        let end = (self.member.clone(), members::key(seed), all);
        let link = Link::open_member(input, output, hello, end, Version::Second, None, None);
        let (link, _) = link.unwrap();
        let (their_input, their_output) = answers.join().unwrap();
        // Closing it would end the link.
        self.kept.push(Box::new(their_output));
        let now = wire::now().unwrap();
        let at = self.at(seed);
        self.session.adopt(members::key(seed), link, now).unwrap();
        let probe = self.session.protocol.start_probe(&theirs).unwrap();
        let reply = ClockReply::sign(probe.request(), &process(seed).identity, now, now);
        let sample = self
            .session
            .protocol
            .finish_probe(probe, &reply.unwrap(), &theirs);
        let channel = &mut self.session.peers.channels[at];
        assert!(!channel.ready());
        // A restarted device is not known well enough yet.
        if channel.source.estimate.is_some() {
            channel.source.estimate = Some(sample.unwrap().retainable());
        }
        (channel.calibrated, channel.sent_ready, channel.peer_ready) = (true, true, true);
        assert!(channel.ready());
        their_input
    }
    pub(super) fn told(&self) -> Option<DeliveryOutcome> {
        let device = DeviceId::from_public_key(&members::key(3));
        let out = self.session.outgoing.as_ref();
        out.and_then(|out| out.tracker.outcome(device))
    }
    /// A link has room for one frame, which can be a clock request. So one round may not be enough.
    fn pass_until(&mut self, done: impl Fn(&mut Self) -> bool) {
        let until = Instant::now() + WAIT;
        while !done(self) {
            assert!(Instant::now() < until, "nothing passes");
            self.pass_text();
            thread::sleep(Duration::from_millis(5));
        }
    }
    /// The current copy is sent to every member which it is still sent to.
    pub(super) fn pass_copy(&mut self) {
        for channel in &mut self.session.peers.channels {
            channel.last_sent = Some(0);
        }
        self.pass_until(|steps| {
            let out = steps.session.outgoing.as_ref().unwrap();
            steps.session.peers.channels.iter().all(|c| {
                let outcome = out.tracker.outcome(c.device);
                c.link.is_none()
                    || outcome.is_some_and(DeliveryOutcome::settled)
                    || c.last_sent != Some(0)
            })
        });
    }
    /// Device 3 is sent every receipt which waits for it.
    fn pass_receipts(&mut self) {
        self.pass_until(|steps| {
            let at = steps.at(3);
            let mut waiting = false;
            let reports = &mut steps.session.peers.channels[at].source.reports;
            let refuse = |_| {
                waiting = true;
                Ok::<_, ()>(false)
            };
            reports.flush(refuse).unwrap();
            !waiting
        });
    }
}
/// The first receipt of device 3 for this event.
pub(super) fn sign(c: &Peer, context: ReceiptContext, outcome: DeliveryOutcome) -> Vec<u8> {
    let receipt = c.protocol.sign_receipt(context, Answer::first(outcome));
    receipt.unwrap().to_wire()
}
/// The receipts of device 3 for this event, one after the other.
pub(super) fn sign_all(
    c: &Peer,
    context: ReceiptContext,
    outcomes: &[DeliveryOutcome],
) -> Vec<Vec<u8>> {
    let mut known = None;
    let receipts = outcomes.iter().map(|outcome| {
        known = Some(Answer::after(known, *outcome).unwrap());
        c.protocol.sign_receipt(context, known.unwrap()).unwrap()
    });
    receipts.map(|receipt| receipt.to_wire()).collect()
}
/// The context of the current copy at the device which is driven by hand.
pub(super) fn at_third(steps: &Steps, c: &Peer) -> ReceiptContext {
    let own = c.protocol.own();
    ReceiptContext {
        receiver: DeviceId::from_public_key(&own.key),
        receiver_session: own.session,
        ..steps.context_for(&process(3))
    }
}

#[test]
fn text_is_repeated_until_the_receipt_says_that_this_is_pointless() {
    let _alone = alone();
    let buffered = DeliveryOutcome::Buffered;
    let skipped = DeliveryOutcome::Skipped;
    for (outcome, again) in [
        (buffered, false),
        (DeliveryOutcome::Applied, false),
        (skipped(SkipReason::Older), false),
        (skipped(SkipReason::NoClipboard), false),
        (skipped(SkipReason::AgeUnknown), true),
        (DeliveryOutcome::Failed, true),
    ] {
        let [to_b, to_c] = Steps::run_as(Version::Second, |steps, c| {
            steps.local_copy("current");
            steps.pass_copy();
            let receipt = sign(c, at_third(steps, c), outcome);
            steps.take_receipt(receipt).unwrap();
            assert_eq!(steps.told(), Some(outcome));
            for _ in 0..3 {
                steps.pass_copy();
            }
        });
        assert_eq!(kinds(&to_c, Kind::Event) > 1, again, "{outcome:?}");
        // The other one has said nothing.
        assert!(kinds(&to_b, Kind::Event) >= 4);
    }
}

/// A buffered text which the source does not send again may not get lost silently.
#[test]
fn a_receiver_says_what_became_of_a_text_after_it_said_buffered() {
    let _alone = alone();
    let older = DeliveryOutcome::Skipped(SkipReason::Older);
    let (buffered, failed) = (DeliveryOutcome::Buffered, DeliveryOutcome::Failed);
    type Then = fn(&mut Steps);
    let cases: [(Then, &[DeliveryOutcome]); 3] = [
        (|_| {}, &[buffered, DeliveryOutcome::Applied]),
        (
            |steps| {
                steps.session.set_idle(false).unwrap();
                steps.local_copy("newer here");
                steps.pass_copy();
            },
            &[buffered, older],
        ),
        // The connection sent something invalid; its text is dropped with it.
        (
            |steps| {
                let key = members::key(3);
                steps.session.protocol.drop_pending_from(&key);
            },
            &[buffered, failed],
        ),
    ];
    for (then, expected) in cases {
        let [to_b, to_c] = Steps::run_as(Version::Second, |steps, c| {
            steps.session.set_idle(true).unwrap();
            let event = steps.text_of_third(c, "buffered");
            for _ in 0..2 {
                // A repetition is not answered again.
                steps.offer(&event);
                let at = steps.at(3);
                steps.session.receive(at).unwrap();
                steps.pass_receipts();
            }
            assert!(steps.applied.try_recv().is_err());
            then(steps);
            steps.session.send_receipts(wire::now().unwrap()).unwrap();
            steps.pass_receipts();
            if steps.session.copies == 0 {
                steps.session.set_idle(false).unwrap();
            }
            steps.pass_text();
            steps.pass_receipts();
        });
        assert_eq!(outcomes(&to_c), expected);
        assert_eq!(outcomes(&to_b), [], "only the source is told");
        assert_eq!(kinds(&to_c, Kind::Applied), 0);
    }
}

/// Idle ends, a local copy takes the place of the buffered text, and Idle returns before anybody was
/// sent that copy. It is retracted, so the text is the newest one again and must be asked for.
#[test]
fn a_retracted_local_copy_does_not_make_a_buffered_text_older() {
    let _alone = alone();
    let [_, to_c] = Steps::run_as(Version::Second, |steps, c| {
        let at = steps.at(3);
        steps.session.set_idle(true).unwrap();
        let event = steps.text_of_third(c, "buffered");
        steps.offer(&event);
        steps.session.receive(at).unwrap();
        steps.pass_receipts();
        steps.session.set_idle(false).unwrap();
        steps.local_copy("retracted");
        assert!(steps.session.protocol.pending_receipt_context().is_none());
        assert!(!steps.session.outgoing.as_ref().unwrap().published);
        steps.session.send_receipts(wire::now().unwrap()).unwrap();
        steps.session.set_idle(true).unwrap();
        steps.session.send_receipts(wire::now().unwrap()).unwrap();
        steps.pass_receipts();
        // Its source sends it again after that.
        steps.offer(&event);
        steps.session.receive(at).unwrap();
        steps.pass_receipts();
        steps.session.set_idle(false).unwrap();
        steps.pass_until(|steps| {
            steps
                .applied
                .try_recv()
                .is_ok_and(|text| text == "buffered")
        });
        steps.pass_receipts();
    });
    let (buffered, failed) = (DeliveryOutcome::Buffered, DeliveryOutcome::Failed);
    assert_eq!(
        outcomes(&to_c),
        [buffered, failed, buffered, DeliveryOutcome::Applied]
    );
}

/// Nobody knows what arrived on a connection which is gone.
#[test]
fn a_receipt_is_sent_again_on_the_next_connection() {
    let _alone = alone();
    let mut again = Vec::new();
    let [_, to_c] = Steps::run_as(Version::Second, |steps, c| {
        let at = steps.at(3);
        steps.session.set_idle(true).unwrap();
        let event = steps.text_of_third(c, "buffered");
        steps.offer(&event);
        steps.session.receive(at).unwrap();
        steps.pass_receipts();
        let mut input = steps.meet_third_again(c.protocol.own());
        steps.pass_receipts();
        // Closes the link, after what was queued on it.
        steps.session.peers.channels[at].link = None;
        again.extend(std::iter::from_fn(|| {
            wire::read_frame(&mut input, Version::Second).ok()
        }));
    });
    let buffered = [DeliveryOutcome::Buffered];
    assert_eq!(outcomes(&to_c), buffered);
    assert_eq!(outcomes(&again), buffered);
}

/// The receiver could not apply the text, then it became Idle and holds the text.
#[test]
fn a_text_buffered_after_a_failure_is_not_sent_again_until_it_is_lost() {
    let _alone = alone();
    let (buffered, failed) = (DeliveryOutcome::Buffered, DeliveryOutcome::Failed);
    let unknown = DeliveryOutcome::Skipped(SkipReason::AgeUnknown);
    let older = DeliveryOutcome::Skipped(SkipReason::Older);
    Steps::run_as(Version::Second, |steps, c| {
        steps.local_copy("current");
        steps.pass_copy();
        let context = at_third(steps, c);
        let history = [failed, buffered, unknown, buffered, failed, older];
        let receipts = sign_all(c, context, &history);
        for (number, outcome) in history.into_iter().enumerate() {
            // Everything before is repeated, too, the latest first.
            for receipt in receipts[..=number].iter().rev() {
                steps.take_receipt(receipt.clone()).unwrap();
                assert_eq!(steps.told(), Some(outcome));
            }
            steps.pass_copy();
            let at = steps.at(3);
            let sent = steps.session.peers.channels[at].last_sent != Some(0);
            assert_eq!(sent, !outcome.settled(), "after {outcome:?}");
        }
        let (skipped, held, broken) = ([0, 0, 1, 0, 1, 0], [0, 1, 0, 0, 1, 0], [0, 0, 0, 1, 1, 0]);
        let expected = [broken, held, skipped, held, broken, skipped];
        assert_eq!(steps.deliveries(), expected);
    });
}

/// It said that it had applied the copy, and its connection is closed after that.
#[test]
fn a_member_whose_link_is_closed_stays_counted() {
    let _alone = alone();
    Steps::run_as(Version::Second, |steps, c| {
        steps.local_copy("replaced");
        steps.pass_copy();
        let earlier = at_third(steps, c);
        steps.local_copy("current");
        steps.pass_copy();
        let applied = DeliveryOutcome::Applied;
        for context in [at_third(steps, c), earlier] {
            steps.take_receipt(sign(c, context, applied)).unwrap();
        }
        let closed = steps.take_receipt(vec![0; RECEIPT]);
        assert_eq!(closed, Err(Error::Frame));
        let (at, now) = (steps.at(3), wire::now().unwrap());
        steps.session.contain(at, now, closed).unwrap();
        let out = steps.session.outgoing.as_ref().unwrap();
        let counts = |tracker: &DeliveryTracker| {
            let counts = tracker.outcomes(2);
            (counts.applied, counts.unconfirmed)
        };
        assert_eq!(counts(&out.tracker), (1, 1));
        // Not waited for either.
        assert_eq!(steps.told(), None);
        assert_eq!(out.tracker.progress().expected, 1);
        // Device 2 answers for the earlier copy.
        let mut second = steps.context_for(&process(2));
        (second.event, second.envelope_hash) = (earlier.event, earlier.envelope_hash);
        second.receiver_session = steps.session.peers.channels[steps.at(2)]
            .source
            .known
            .unwrap()
            .0
            .session;
        let receipt = SignedReceipt::sign(second, Answer::first(applied), &process(2).identity);
        let receipt = receipt.unwrap().verify_with_trusted_key(&members::key(2));
        let (tracker, _) = steps.session.ledger.observe(&receipt.unwrap()).unwrap();
        assert_eq!(counts(tracker), (2, 0));
    });
}

/// The same with a real restart.
#[test]
fn a_member_which_restarts_stays_counted_and_answers_for_later_copies() {
    let _alone = alone();
    let relay = Harness::new();
    let mut devices = start_all_with(3, &relay, LASTING);
    devices[2].go_idle();
    devices[0].copy("applied before the restart");
    devices[1].holds("applied before the restart");
    devices[0].wait_delivery([1, 1, 0, 0, 0, 0]);
    devices.remove(1).stop().unwrap();
    let b = start_with(&members_up_to(3), 2, &relay, LASTING);
    let [a, c] = &devices[..] else { unreachable!() };
    a.wait("peer_session_replaced", 1);
    c.end_idle();
    c.holds("applied before the restart");
    a.wait_delivery([2, 0, 0, 0, 0, 0]);
    assert_eq!(a.confirmations().last(), Some(&(1, 1)));
    b.wait_ready_links(2);
    assert_eq!((b.content().as_str(), b.count("local_applied")), ("", 0));
    let before = a.deliveries().len();
    a.copy("after the restart");
    b.holds("after the restart");
    a.until("the new session", |a| {
        a.deliveries()[before..].last() == Some(&[2, 0, 0, 0, 0, 0])
    });
    devices.push(b);
    stop_all(devices);
}

/// The new session is ready while the copy is still valid. A real one cannot be: its quiet period
/// is as long as the TTL. All rounds are at the last moment of the copy, when a repetition is due.
#[test]
fn a_new_session_is_not_sent_what_was_copied_before_it_was_met() {
    let _alone = alone();
    let mut sent = Vec::new();
    Steps::run_as(Version::Second, |steps, c| {
        steps.local_copy("before the restart");
        steps.pass_copy();
        steps
            .take_receipt(sign(c, at_third(steps, c), DeliveryOutcome::Applied))
            .unwrap();
        let restarted = process(3).public();
        let mut input = steps.meet_third_again(restarted);
        let at = steps.at(3);
        let known = steps.session.peers.channels[at].source.known.unwrap().0;
        assert!(known.session == restarted.session && steps.told().is_none());
        let created = {
            let out = steps.session.outgoing.as_ref().unwrap();
            out.event.context().created_boot_ms
        };
        let last_moment = created + u64::from(TTL) - 1;
        let other = steps.at(2);
        steps.session.peers.channels[other].last_sent = Some(0);
        for _ in 0..10 {
            steps.session.publish(last_moment).unwrap();
            thread::sleep(Duration::from_millis(5));
        }
        // Device 2, which has not answered, was sent it.
        let repeated = steps.session.peers.channels[other].last_sent;
        assert_eq!(repeated, Some(last_moment));
        steps.local_copy("after the restart");
        steps.pass_copy();
        // Closes the link, after what was queued on it.
        steps.session.peers.channels[at].link = None;
        sent.extend(std::iter::from_fn(|| {
            wire::read_frame(&mut input, Version::Second).ok()
        }));
    });
    let events = sent.iter().filter(|(kind, _)| *kind == Kind::Event);
    let mut texts: Vec<String> = events
        .map(|(_, bytes)| {
            let event = SignedTextEvent::from_wire(bytes).unwrap();
            let key = members::key(1);
            event.verify_with_trusted_key(&key).unwrap().text().into()
        })
        .collect();
    texts.dedup();
    assert_eq!(texts, ["after the restart"]);
}

/// Nobody is left who could confirm the copy. It depends on what device 3 had said before.
#[test]
fn a_copy_which_was_confirmed_before_a_restart_does_not_expire_unconfirmed() {
    let _alone = alone();
    for (outcome, unconfirmed) in [
        (DeliveryOutcome::Applied, 0),
        (DeliveryOutcome::Buffered, 1),
    ] {
        Steps::run_as(Version::Second, |steps, c| {
            steps.local_copy("current");
            steps.pass_copy();
            let receipt = sign(c, at_third(steps, c), outcome);
            steps.take_receipt(receipt).unwrap();
            for seed in [2, 3] {
                let at = steps.at(seed);
                steps.session.forget(at, wire::now().unwrap()).unwrap();
            }
            let out = steps.session.outgoing.as_ref().unwrap();
            assert_eq!(out.tracker.progress().expected, 0);
            let created = out.event.context().created_boot_ms;
            steps.session.publish(created + u64::from(TTL)).unwrap();
            assert!(steps.session.outgoing.is_none());
            let expired = records(&steps.status)
                .iter()
                .filter(|record| record["event"] == "local_event_expired")
                .count();
            assert_eq!(expired, unconfirmed, "{outcome:?}");
        });
    }
}

/// Device 3 was removed on a branch which this device does not follow, so its own head stays, and
/// the copies with it. Device 4 is away and has said nothing.
#[test]
fn a_member_removed_on_another_branch_does_not_count_any_more() {
    let _alone = alone();
    let three = members_up_to(3);
    let four = next(&three, |head| members::join(head, 1, 4, false));
    let Mode::Group(history) = three else {
        unreachable!()
    };
    Steps::run_in(four, Version::Second, |steps, c| {
        let applied = DeliveryOutcome::Applied;
        let mut contexts = Vec::new();
        for text in ["replaced", "current"] {
            steps.local_copy(text);
            steps.pass_copy();
            let context = at_third(steps, c);
            steps.take_receipt(sign(c, context, applied)).unwrap();
            contexts.push(context);
        }
        let head = steps.session.protocol.membership();
        append(
            &steps.member,
            &[members::remove(history.last().unwrap(), 2, 3)],
        );
        steps.session.follow(wire::now().unwrap()).unwrap();
        assert!(steps.session.peers.at(&members::key(3)).is_none());
        assert_eq!(steps.session.protocol.membership(), head);
        assert_eq!(steps.session.ledger.len(), 1);
        let at = steps.at(2);
        let second = process(2).identity;
        for context in contexts {
            let context = ReceiptContext {
                receiver: second.id(),
                receiver_session: steps.session.peers.channels[at]
                    .source
                    .known
                    .unwrap()
                    .0
                    .session,
                ..context
            };
            let receipt = SignedReceipt::sign(context, Answer::first(applied), &second).unwrap();
            let receipt = receipt.verify_with_trusted_key(&members::key(2)).unwrap();
            steps.session.confirmed(at, &receipt).unwrap();
        }
        let expected = [
            [1, 0, 0, 0, 2, 0],
            [1, 0, 0, 0, 2, 0],
            [1, 0, 0, 0, 1, 1],
            [1, 0, 0, 0, 1, 0],
        ];
        assert_eq!(steps.deliveries(), expected);
    });
}

/// Several copies were made since, and only the first one is answered.
#[test]
fn an_answer_says_how_many_copies_were_made_after_its_own() {
    let _alone = alone();
    Steps::run_as(Version::Second, |steps, c| {
        steps.local_copy("answered late");
        steps.pass_copy();
        let first = at_third(steps, c);
        steps.local_copy("second");
        steps.pass_copy();
        steps.local_copy("third");
        steps.pass_copy();
        let third = at_third(steps, c);
        for context in [first, third] {
            let receipt = sign(c, context, DeliveryOutcome::Applied);
            steps.take_receipt(receipt).unwrap();
        }
        assert_eq!(steps.deliveries(), [[1, 0, 0, 0, 1, 2], [1, 0, 0, 0, 1, 0]]);
    });
}

#[test]
fn a_receipt_counts_only_for_its_signer_its_event_and_its_session() {
    let _alone = alone();
    Steps::run_as(Version::Second, |steps, c| {
        steps.local_copy("current");
        steps.pass_copy();
        let (applied, buffered) = (DeliveryOutcome::Applied, DeliveryOutcome::Buffered);
        let right = at_third(steps, c);
        // Validly signed, but by a device which is not at the other end.
        let second = process(2);
        let of_second = steps.context_for(&second);
        let receipt =
            SignedReceipt::sign(of_second, Answer::first(applied), &second.identity).unwrap();
        assert_eq!(steps.take_receipt(receipt.to_wire()), Ok(()));
        // About a copy which this device never made, or which another one did.
        let mut unknown = right;
        unknown.event.sequence += 1;
        let mut foreign = right;
        foreign.event.source = second.identity.id();
        let mut session = right;
        session.receiver_session = SessionId([1; 16]);
        let mut head = right;
        head.membership = [1; 32];
        let mut hash = right;
        hash.envelope_hash = [1; 32];
        for wrong in [unknown, foreign, session, head, hash] {
            assert_eq!(steps.take_receipt(sign(c, wrong, applied)), Ok(()));
        }
        assert_eq!(steps.told(), None);
        let out = steps.session.outgoing.as_ref().unwrap();
        assert_eq!(out.tracker.outcomes(2).unconfirmed, 2);

        // Whoever claims to be itself has to sign it, and has to send a receipt at all.
        let mut forged = sign(c, right, applied);
        forged[RECEIPT - 1] ^= 1;
        assert_eq!(steps.take_receipt(forged), Err(Error::Authentication));
        let mut relabelled = sign(c, right, buffered);
        relabelled[205] = 1;
        assert_eq!(steps.take_receipt(relabelled), Err(Error::Authentication));
        let mut malformed = sign(c, right, applied);
        malformed[205] = 9;
        assert_eq!(steps.take_receipt(malformed), Err(Error::Frame));
        assert_eq!(steps.told(), None);

        // Repeated and late ones change nothing.
        let [early, late] = &sign_all(c, right, &[buffered, applied])[..] else {
            unreachable!()
        };
        for (receipt, told) in [
            (early, buffered),
            (early, buffered),
            (late, applied),
            (early, applied),
        ] {
            assert_eq!(steps.take_receipt(receipt.clone()), Ok(()));
            assert_eq!(steps.told(), Some(told));
        }
    });
}
const RECEIPT: usize = crate::receipts::RECEIPT_V2_BYTES;

#[test]
fn late_receipts_count_for_one_more_ttl_and_no_longer() {
    let _alone = alone();
    let [_, to_c] = Steps::run_as(Version::Second, |steps, c| {
        steps.local_copy("current");
        steps.pass_copy();
        let context = at_third(steps, c);
        let created = {
            let out = steps.session.outgoing.as_ref().unwrap();
            out.event.context().created_boot_ms
        };
        let ttl = u64::from(TTL);
        steps.session.publish(created + ttl).unwrap();
        assert!(steps.session.outgoing.is_none(), "the text is still held");
        assert_eq!(steps.session.ledger.len(), 1);
        let buffered = sign(c, context, DeliveryOutcome::Buffered);
        steps.take_receipt(buffered).unwrap();
        assert_eq!(steps.deliveries(), [[0, 1, 0, 0, 1, 0]]);
        steps.session.publish(created + 2 * ttl - 1).unwrap();
        assert_eq!(steps.session.ledger.len(), 1);
        steps.session.publish(created + 2 * ttl).unwrap();
        assert!(steps.session.ledger.is_empty());
        // Unknown by now. Nothing is sent or applied for it.
        let applied = sign(c, context, DeliveryOutcome::Applied);
        assert_eq!(steps.take_receipt(applied), Ok(()));
        assert_eq!(steps.deliveries().len(), 1);
        steps.pass_text();
        assert!(steps.applied.try_recv().is_err());
    });
    assert_eq!(kinds(&to_c, Kind::Event), 1);
}

/// Copies which were replaced stay known up to a limit, however fast they are made.
#[test]
fn receipts_for_replaced_copies_count_within_the_limit() {
    let _alone = alone();
    Steps::run_as(Version::Second, |steps, c| {
        let limit = crate::receipts::MAX_ENDED_EVENTS;
        let mut contexts = Vec::new();
        for copy in 1..=limit + 3 {
            steps.local_copy("one of many");
            // Only these are really sent. Sending also drops what is too old, and on a slow disk
            // so many copies take longer than that.
            if [1, 5].contains(&copy) {
                steps.pass_copy();
                contexts.push(at_third(steps, c));
            } else {
                steps.session.outgoing.as_mut().unwrap().published = true;
            }
            assert!(steps.session.ledger.len() <= limit);
        }
        assert_eq!(steps.session.ledger.len(), limit);
        // The oldest had to go.
        for (context, known) in contexts.into_iter().zip([None, Some(5)]) {
            let receipt = sign(c, context, DeliveryOutcome::Applied);
            let receipt = SignedReceipt::from_wire(&receipt).unwrap();
            let receipt = receipt.verify_with_trusted_key(&members::key(3)).unwrap();
            let ledger = &mut steps.session.ledger;
            assert_eq!(ledger.observe(&receipt).map(|(_, copy)| copy), known);
            assert!(ledger.observe(&receipt).is_none(), "counted twice");
        }
    });
}

/// Neither side carries anything over to the new head: no receipt which waits to be sent, and no
/// copy which one is still on its way for. Device 2 stays a member.
#[test]
fn a_membership_change_ends_what_is_outstanding() {
    let _alone = alone();
    let sent = Steps::run_as(Version::Second, |steps, c| {
        steps.local_copy("replaced");
        steps.pass_copy();
        let earlier = at_third(steps, c);
        steps.local_copy("current");
        steps.pass_copy();
        let current = at_third(steps, c);
        assert_eq!(steps.session.ledger.len(), 1);
        for seed in [2, 3] {
            // Only what waits matters here, not what it is about.
            let own = steps.session.protocol.own();
            let context = ReceiptContext {
                receiver: DeviceId::from_public_key(&own.key),
                receiver_session: own.session,
                ..current
            };
            let answer = Answer::first(DeliveryOutcome::Applied);
            let receipt = steps
                .session
                .protocol
                .sign_receipt(context, answer)
                .unwrap();
            let at = steps.at(seed);
            let reports = &mut steps.session.peers.channels[at].source.reports;
            reports.record(&receipt, u64::MAX);
            assert_eq!(reports.len(), 1);
        }

        steps.remove_third();
        // Stored, but not followed yet: nothing is read or sent any more.
        let receipt = sign(c, earlier, DeliveryOutcome::Applied);
        steps.offer_frame(Kind::Receipt, receipt);
        let at = steps.at(3);
        steps.session.receive(at).unwrap();
        assert!(steps.link(3).incoming.try_recv().is_ok(), "was read");
        steps.session.send(wire::now().unwrap()).unwrap();

        assert!(steps.session.outgoing.is_some());
        steps.session.follow(wire::now().unwrap()).unwrap();
        assert!(steps.session.ledger.is_empty() && steps.session.outgoing.is_none());
        assert!(steps.session.peers.at(&members::key(3)).is_none());
        let at = steps.at(2);
        assert!(steps.session.peers.channels[at].source.reports.is_empty());
        // Device 2 signs under the old head what it could not send before.
        let session = steps.session.peers.channels[at]
            .source
            .known
            .unwrap()
            .0
            .session;
        for context in [earlier, current] {
            let second = process(2).identity;
            let context = ReceiptContext {
                receiver: second.id(),
                receiver_session: session,
                ..context
            };
            let answer = Answer::first(DeliveryOutcome::Applied);
            let receipt = SignedReceipt::sign(context, answer, &second).unwrap();
            let receipt = receipt.verify_with_trusted_key(&members::key(2)).unwrap();
            steps.session.confirmed(at, &receipt).unwrap();
        }
        assert!(steps.deliveries().is_empty());
    });
    for frames in sent {
        assert_eq!(kinds(&frames, Kind::Receipt), 0, "sent for the old head");
    }
}

/// By hand as a member of the second version.
fn third(mode: &Mode, relay: &Harness) -> (Peer, impl Sized + use<>) {
    let end =
        ApprovedPair::in_group_up_to(2, process(3).identity, members::group(), members::key(1));
    let (peer, guard) = Peer::dial(&end.unwrap(), mode, 3, relay);
    assert!(peer.version == Version::Second);
    (peer, guard)
}
#[test]
fn invalid_receipts_close_only_the_link_of_their_sender_and_unknown_frames_none() {
    let _alone = alone();
    let mode = members_up_to(3);
    type Frame = fn(&mut Peer) -> (Kind, Vec<u8>);
    let wrong: [(Frame, bool); 3] = [
        // Not a receipt.
        (|_| (Kind::Receipt, vec![0; RECEIPT]), true),
        // The receipt of the first version does not exist here.
        (
            |_| (Kind::Applied, vec![0; crate::receipts::RECEIPT_BYTES]),
            true,
        ),
        // About nothing that is known.
        (
            |c| {
                let own = c.protocol.own();
                let mut event = c.copy("own").key();
                event.source = DeviceId::from_public_key(&members::key(1));
                let context = ReceiptContext {
                    event,
                    membership: c.protocol.membership(),
                    envelope_hash: [5; 32],
                    receiver: DeviceId::from_public_key(&own.key),
                    receiver_session: own.session,
                };
                (Kind::Receipt, sign(c, context, DeliveryOutcome::Applied))
            },
            false,
        ),
    ];
    for (frame, closes) in wrong {
        let relay = Harness::new();
        let [a, b] = [1, 2].map(|seed| start_with(&mode, seed, &relay, PATIENT));
        a.wait_ready_links(1);
        let (mut c, _guard) = third(&mode, &relay);
        c.synchronize();
        a.wait_ready_links(2);
        // A later version may add frames which this one skips.
        let mut later = b"OCdf\x01\x90\x00\x00\x00\x03abc".to_vec();
        later.extend(b"OCdf\x01\xff\x00\x00\x00\x00");
        c.output.write_all(&later).unwrap();
        let (kind, bytes) = frame(&mut c);
        wire::send(&mut c.output, kind, &bytes).unwrap();
        if closes {
            a.wait_link("peer_rejected");
        } else {
            pass(300);
            a.wait_ready_links(2);
        }
        assert_eq!(a.deliveries(), [] as [Counts; 0]);
        a.copy("from a");
        b.holds("from a");
        b.copy("from b");
        a.holds("from b");
        stop_all([a, b]);
    }
}
