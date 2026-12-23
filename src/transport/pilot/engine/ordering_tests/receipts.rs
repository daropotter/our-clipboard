//! Receipts of the second version in running sessions, and groups in which some members are older.
use super::several::*;
use super::*;
use crate::receipts::{SignedReceipt, SkipReason};

/// Applied, buffered, skipped, failed, unconfirmed, and the number of later copies.
type Counts = [u64; 6];
impl Device {
    /// What this device was told about its copies, each time it learned something new.
    fn deliveries(&self) -> Vec<Counts> {
        let names = [
            "applied",
            "buffered",
            "skipped",
            "failed",
            "unconfirmed",
            "later_copies",
        ];
        let records = self.records().into_iter();
        records
            .filter(|record| record["event"] == "delivery_progress")
            .map(|record| names.map(|name| record[name].as_u64().unwrap()))
            .collect()
    }
    fn wait_delivery(&self, counts: Counts) {
        self.until(&format!("{counts:?}"), |d| {
            d.deliveries().last() == Some(&counts)
        });
    }
    /// Its source was told that it holds the text. What was on its way by then still arrives; after
    /// that the text comes no more. The device says each time that it buffers a copy.
    fn is_not_sent_it_again(&self) {
        thread::sleep(Duration::from_millis(SEND_RETRY_INTERVAL_MS));
        let sent = self.count("peer_buffered_idle");
        thread::sleep(Duration::from_millis(3 * SEND_RETRY_INTERVAL_MS));
        assert_eq!(
            self.count("peer_buffered_idle"),
            sent,
            "the text was repeated"
        );
    }
    fn go_idle(&self) {
        std::fs::write(self.path("idle"), []).unwrap();
        self.wait("idle", 1);
    }
    fn end_idle(&self) {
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
    thread::sleep(Duration::from_millis(3 * SEND_RETRY_INTERVAL_MS));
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

fn kinds(frames: &[(Kind, Vec<u8>)], kind: Kind) -> usize {
    frames.iter().filter(|(k, _)| *k == kind).count()
}
fn outcomes(frames: &[(Kind, Vec<u8>)]) -> Vec<DeliveryOutcome> {
    let receipts = frames.iter().filter(|(kind, _)| *kind == Kind::Receipt);
    receipts
        .map(|(_, bytes)| {
            let receipt = SignedReceipt::from_wire(bytes).unwrap();
            let receipt = receipt.verify_with_trusted_key(&members::key(1)).unwrap();
            receipt.outcome()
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
    fn told(&self) -> Option<DeliveryOutcome> {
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
    fn pass_copy(&mut self) {
        for channel in &mut self.session.peers.channels {
            channel.last_sent = Some(0);
        }
        self.pass_until(|steps| {
            let out = steps.session.outgoing.as_ref().unwrap();
            steps.session.peers.channels.iter().all(|c| {
                let outcome = out.tracker.outcome(c.device);
                outcome.is_some_and(DeliveryOutcome::settled) || c.last_sent != Some(0)
            })
        });
    }
    /// Device 3 is sent every receipt which waits for it.
    fn pass_receipts(&mut self) {
        self.pass_until(|steps| {
            let at = steps.at(3);
            let mut waiting = false;
            let reports = &mut steps.session.peers.channels[at].reports;
            let refuse = |_| {
                waiting = true;
                Ok::<_, ()>(false)
            };
            reports.flush(refuse).unwrap();
            !waiting
        });
    }
}
fn sign(c: &Peer, context: ReceiptContext, outcome: DeliveryOutcome) -> Vec<u8> {
    let receipt = c.protocol.sign_receipt(context, outcome);
    receipt.unwrap().to_wire()
}
/// The context of the current copy at the device which is driven by hand.
fn at_third(steps: &Steps, c: &Peer) -> ReceiptContext {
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
    let cases: [(Then, &[DeliveryOutcome]); 4] = [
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
        (
            |steps| {
                let at = steps.at(3);
                let channel = &mut steps.session.peers.channels[at];
                channel.reports.send_again();
            },
            // Again, as after a reconnection; then the news.
            &[buffered, buffered, DeliveryOutcome::Applied],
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
        [buffered, failed, DeliveryOutcome::Applied]
    );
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
        let receipt = SignedReceipt::sign(of_second, applied, &second.identity).unwrap();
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
        for (outcome, told) in [
            (buffered, buffered),
            (buffered, buffered),
            (applied, applied),
            (buffered, applied),
        ] {
            let receipt = sign(c, right, outcome);
            assert_eq!(steps.take_receipt(receipt), Ok(()));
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
        steps.session.publish(created + 2 * ttl - 1).unwrap();
        assert_eq!(steps.session.ledger.len(), 1);
        steps.session.publish(created + 2 * ttl).unwrap();
        assert!(steps.session.ledger.is_empty());
        // Unknown by now. Nothing is sent or applied for it.
        let applied = sign(c, context, DeliveryOutcome::Applied);
        assert_eq!(steps.take_receipt(applied), Ok(()));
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
        let copies = limit + 3;
        // Only these are really sent: nobody reads the links before the end of the test.
        let sent = [1, 5, copies];
        let mut contexts = Vec::new();
        for copy in 1..=copies {
            steps.local_copy("one of many");
            if sent.contains(&copy) {
                steps.pass_copy();
                contexts.push(at_third(steps, c));
            } else {
                steps.session.outgoing.as_mut().unwrap().published = true;
            }
            assert!(steps.session.ledger.len() <= limit);
        }
        assert_eq!(steps.session.ledger.len(), limit);
        let key = members::key(3);
        // The first two had to go, and the last one is not in the ledger yet.
        for (context, known) in contexts.iter().zip([None, Some(5), None]) {
            let receipt = sign(c, *context, DeliveryOutcome::Applied);
            let receipt = SignedReceipt::from_wire(&receipt).unwrap();
            let receipt = receipt.verify_with_trusted_key(&key).unwrap();
            let ledger = &mut steps.session.ledger;
            assert_eq!(ledger.observe(&receipt).map(|(_, copy)| copy), known);
            assert!(ledger.observe(&receipt).is_none(), "counted twice");
        }
        let last = sign(c, contexts[2], DeliveryOutcome::Applied);
        steps.take_receipt(last).unwrap();
        assert_eq!(steps.told(), Some(DeliveryOutcome::Applied));
        assert_eq!(steps.session.ledger.len(), limit);
    });
}

/// Neither side carries anything over to the new head: not a receipt which waits to be sent, and
/// not the copy which one is still on its way for.
#[test]
fn a_membership_change_ends_what_is_outstanding() {
    let _alone = alone();
    let [_, to_c] = Steps::run_as(Version::Second, |steps, c| {
        steps.local_copy("replaced");
        steps.pass_copy();
        let earlier = at_third(steps, c);
        steps.local_copy("current");
        let current = at_third(steps, c);
        assert_eq!(steps.session.ledger.len(), 1);
        steps.session.set_idle(true).unwrap();
        let event = steps.text_of_third(c, "buffered");
        steps.offer(&event);
        let at = steps.at(3);
        steps.session.receive(at).unwrap();
        steps.pass_receipts();
        assert_eq!(steps.session.peers.channels[at].reports.len(), 1);
        // As after a new connection.
        steps.session.peers.channels[at].reports.send_again();

        steps.remove_third();
        // Stored, but not followed yet: nothing is read or sent any more.
        let receipt = sign(c, earlier, DeliveryOutcome::Applied);
        steps.offer_frame(Kind::Receipt, receipt);
        steps.session.receive(at).unwrap();
        assert!(steps.link(3).incoming.try_recv().is_ok(), "was read");
        steps.session.send(wire::now().unwrap()).unwrap();

        steps.session.follow(wire::now().unwrap()).unwrap();
        assert!(steps.session.ledger.is_empty() && steps.session.outgoing.is_none());
        assert!(steps.session.peers.at(&members::key(3)).is_none());
        let reports = |c: &Channel| c.reports.is_empty();
        assert!(steps.session.peers.channels.iter().all(reports));
        let key = members::key(3);
        for context in [earlier, current] {
            let receipt = sign(c, context, DeliveryOutcome::Applied);
            let receipt = SignedReceipt::from_wire(&receipt).unwrap();
            let receipt = receipt.verify_with_trusted_key(&key).unwrap();
            assert!(steps.session.ledger.observe(&receipt).is_none());
        }
    });
    assert_eq!(kinds(&to_c, Kind::Receipt), 1, "sent for the old head");
}

/// By hand as a member of the second version.
fn third(mode: &Mode, relay: &Harness) -> (Peer, impl Sized + use<>) {
    let end = ApprovedPair::in_group(process(3).identity, members::group(), members::key(1));
    let (input, output, guard) =
        outbound::connect_pair(&end.unwrap(), &relay.url, &relay.token, relay.outer.clone())
            .unwrap();
    assert!(outbound::second_group_version(&input).unwrap());
    let streams: Streams = (Box::new(input), Box::new(output));
    let mut peer = Peer::meet(mode, 3, streams, || {});
    peer.version = Version::Second;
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
        (|_| (Kind::Applied, vec![0; RECEIPT - 1]), true),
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
        let mut later = b"OCdf\x01\x80\x00\x00\x00\x03abc".to_vec();
        later.extend(b"OCdf\x01\xff\x00\x00\x00\x00");
        c.output.write_all(&later).unwrap();
        let (kind, bytes) = frame(&mut c);
        wire::send(&mut c.output, kind, &bytes).unwrap();
        if closes {
            a.wait_link("peer_rejected");
        } else {
            thread::sleep(Duration::from_millis(300));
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
