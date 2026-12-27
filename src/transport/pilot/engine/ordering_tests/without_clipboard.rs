//! A member without a clipboard passes on what others have copied, and says that it applies nothing. Step by
//! step, where device 1 is that member, and in running sessions, where it is device 2.
use super::fetching::*;
use super::idling::*;
use super::passing::*;
use super::pieces::*;
use super::receipts::answers;
use super::returning::*;
use super::several::*;
use super::*;
use crate::transport::{chunks::CHUNK_BYTES, offer::Wish};

const NEVER: DeliveryOutcome = DeliveryOutcome::Skipped(SkipReason::NoClipboard);
const OLDER: DeliveryOutcome = DeliveryOutcome::Skipped(SkipReason::Older);

impl Steps<'_, '_> {
    /// As if the client had been started like that.
    pub(super) fn works_without_clipboard(&mut self) {
        self.session.o = Box::leak(Box::new(Config {
            no_clipboard: true,
            ..by_hand()
        }));
        self.session.clipboard = None;
        self.session.protocol.set_idle(true).unwrap();
        self.session.idle = true;
    }
}
/// What this device has said to a source about its events.
fn answered(said: &[Frame]) -> Vec<(u64, DeliveryOutcome)> {
    answers(said)
}

#[test]
fn a_short_text_is_passed_on_and_its_source_hears_once_that_there_is_no_clipboard() {
    let _alone = alone();
    Steps::pass_on(|steps, b, c| {
        steps.works_without_clipboard();
        let event = made(b, 1, "from device 2");
        steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
        // The only copy is the one which is passed on.
        assert!(steps.holds_for_others() && !steps.remembered(2).buffered);
        let said = steps.says(2, b);
        assert_eq!((answered(&said), passing(said)), (vec![(1, NEVER)], vec![]));
        assert_eq!(passing(steps.says(3, c)), [offer(&event)]);
        steps.gives(3, answer(&event, Wish::Want)).unwrap();
        assert_eq!(passing(steps.says(3, c)), [forward(&event)]);
        let receipt = applied_by(c.protocol.own(), 3, &event);
        steps.gives(3, pass_receipt(&receipt)).unwrap();
        assert_eq!(passed(steps.says(2, b)), [receipt]);
        // An older build of the source could send it again.
        steps.gives(2, (Kind::Event, event.to_wire())).unwrap();
        assert_eq!(answered(&steps.says(2, b)), []);
        assert!(steps.holds_for_others());
        // Nor is anything else said about it once it has expired.
        pass(7_000);
        assert_eq!(answered(&steps.says(2, b)), []);
        assert!(!steps.holds_for_others());
        steps.has_no_clipboard();
    });
}
/// Its text is here, although not for a clipboard.
#[test]
fn a_text_which_is_here_only_for_others_is_not_asked_for_again() {
    let _alone = alone();
    for size in [1_000, 10 * CHUNK_BYTES] {
        Steps::fetches(|steps, ends, away| {
            steps.works_without_clipboard();
            let event = steps.long_by(away, 1, size);
            steps.gives(3, offer(&event)).unwrap();
            if size > CHUNK_BYTES {
                assert_eq!(ends.asked(steps, 3), Some((1, 0)));
                steps.finishes(ends, 3, 1, &event, 0);
            } else {
                assert_eq!(ends.hears(steps, 3), [answer(&event, Wish::Want)]);
                steps.gives(3, forward(&event)).unwrap();
            }
            assert!(steps.holds_for_others() && !steps.remembered(4).buffered);
            same(&ends.hears(steps, 2), &[offer(&event)], "passed on");
            // Whoever has sent it offers it again, or sends it once more without being asked.
            steps.gives(3, offer(&event)).unwrap();
            pass(1_100);
            assert!(ends.asked(steps, 3).is_none());
            steps.gives(3, forward(&event)).unwrap();
            assert!(steps.holds_for_others() && steps.downloads() == 0);
            // If it is lost here, it is needed again, as long as it is valid.
            steps.session.slot = None;
            steps.gives(2, offer(&event)).unwrap();
            let said = ends.hears(steps, 2);
            assert_eq!(said.len(), 1);
            assert!([Kind::Answer, Kind::Fetch].contains(&said[0].0));
            steps.has_no_clipboard();
        });
    }
}
/// One which has to wait is held in memory, but will never be applied.
#[test]
fn a_member_without_a_clipboard_never_says_that_it_has_applied_or_buffered_a_text() {
    let _alone = alone();
    let [_, to_c] = Steps::run_for(LASTING, members_up_to(3), Version::Second, |steps, _, c| {
        pass(5_000);
        steps.works_without_clipboard();
        for clock in 1..=30 {
            steps.arrives(&made(c, clock, "flood"));
            steps.maintains();
            pass(100);
        }
        pass(1_000);
        steps.maintains();
        steps.answers_all();
        steps.has_no_clipboard();
    });
    let said = answers(&to_c);
    // The latest one was judged in the end, and nothing else was said about it.
    let latest: Vec<_> = said.iter().filter(|(clock, _)| *clock == 30).collect();
    assert_eq!(latest, [&(30, NEVER)]);
    let count = |outcome| said.iter().filter(|(_, o)| *o == outcome).count();
    assert!(count(NEVER) >= 5 && count(OLDER) > 0, "{said:?}");
    assert_eq!(count(NEVER) + count(OLDER), said.len(), "{said:?}");
}
#[test]
fn a_member_without_a_clipboard_passes_nothing_on_which_is_not_valid_any_more() {
    let _alone = alone();
    passes_on_only_what_is_valid(|steps| steps.works_without_clipboard());
}
#[test]
fn a_session_without_a_clipboard_cannot_open_one() {
    let without = Config {
        no_clipboard: true,
        ..by_hand()
    };
    // Although there is one.
    let opened = Arc::new(AtomicBool::new(false));
    FAKE.set(Some(Fake {
        copies: channel().1,
        taken: channel().0,
        applied: channel().0,
        content: Default::default(),
        unreported: false,
        follows_baseline: false,
        opened: opened.clone(),
        too_large: Default::default(),
        sampled: false,
    }));
    assert_eq!(open_clipboard(&without).err(), Some(Error::Setup));
    assert!(!opened.load(Ordering::Relaxed));
    assert!(open_clipboard(&by_hand()).is_ok());
    assert!(opened.load(Ordering::Relaxed));
}

#[test]
fn copies_pass_in_both_directions_through_a_member_without_a_clipboard() {
    let _alone = alone();
    let relay = Harness::new();
    let devices = line(&relay, true);
    pass_through(&devices, [1, 0, 1, 0, 0, 0]);
    let [a, b, c] = &devices;
    // Something copied there would be waiting for the session by now.
    b.copies.send("copied on the device in between").unwrap();
    pass(10_000);
    assert_eq!(
        (a.content().as_str(), c.content().as_str()),
        ("back", "back")
    );
    assert!(!b.opened.load(Ordering::Relaxed));
    // Its own state says that it works, and everybody who could apply a copy has done so.
    assert!(b.said("ready") > 0);
    for event in [
        "idle",
        "local_applied",
        "peer_buffered_idle",
        "local_copy_selected",
    ] {
        assert_eq!(b.said(event), 0, "{event}");
    }
    for device in [a, c] {
        assert_eq!(device.count("local_event_expired"), 0);
    }
    stop_all(devices);
}
