//! The session gate in front of the session loop: injected observations on every
//! system, and on a disposable Windows runner its real monitor and clipboard.
use super::*;
use crate::session_watch::State;

fn pair(gate: Gate) -> (Device, Device) {
    let (ours, theirs) = pipes();
    let how = How {
        gate,
        ..How::default()
    };
    let a = Device::open(how, &Mode::Pair, 1, 2, Some(ours), None);
    let b = Device::start(&Mode::Pair, 2, 1, Some(theirs), None);
    (a, b)
}

/// A locked or unobservable session never opens the clipboard. Text waits for
/// its TTL, and resuming applies only what is still alive.
#[test]
fn idle_and_unknown_observations_keep_the_clipboard_closed_and_buffer_until_expiry() {
    for initial in [State::Unknown, State::Idle] {
        let gate: &'static Mutex<State> = Box::leak(Box::new(Mutex::new(initial)));
        let observe = |state| *gate.lock().unwrap() = state;
        let (a, b) = pair(Gate::Injected(gate));
        a.wait("idle", 1);
        b.wait("ready", 1);
        b.copy("copied before the first unlock");
        a.wait("peer_buffered_idle", 1);
        // The other unusable observation changes nothing.
        observe(if initial == State::Idle {
            State::Unknown
        } else {
            State::Idle
        });
        thread::sleep(Duration::from_millis(200));
        assert!(!a.opened.load(Ordering::Relaxed), "{initial:?}");
        assert!(a.applied.try_recv().is_err());

        observe(State::Active);
        assert_eq!(
            a.receives().as_deref(),
            Some("copied before the first unlock")
        );
        assert!(a.opened.load(Ordering::Relaxed));

        observe(State::Unknown);
        a.wait("idle", 2);
        b.copy("expires while locked");
        a.wait("peer_buffered_idle", 2);
        thread::sleep(Duration::from_millis(u64::from(TTL) + 500));
        assert!(a.applied.try_recv().is_err(), "wrote while Idle");
        observe(State::Active);
        thread::sleep(Duration::from_millis(500));
        assert!(a.applied.try_recv().is_err(), "applied expired text");
        b.copy("after the unlock");
        assert_eq!(a.receives().as_deref(), Some("after the unlock"));
        a.stop().unwrap();
        let _ = b.stop();
    }
}

/// The runner session is unlocked and on the console, so the real monitor lets
/// the session use the real clipboard. The other device only has a fake one.
#[cfg(windows)]
#[test]
#[ignore = "replaces the clipboard of a disposable Windows runner"]
fn the_runner_session_syncs_both_ways_through_the_windows_gate() {
    use crate::clipboard::TextClipboard;
    const INCOMING: &str = "Our Clipboard synthetic gate test: incoming";
    const OUTGOING: &str = "Our Clipboard synthetic gate test: outgoing";
    let (a, b) = pair(Gate::System);
    a.wait("ready", 1);
    b.wait("ready", 1);
    b.copy(INCOMING);
    b.wait("peer_application_confirmed", 1);
    let mut clipboard = TextClipboard::new().unwrap();
    assert_eq!(clipboard.get_text().unwrap(), INCOMING);
    clipboard.set_text(OUTGOING).unwrap();
    assert_eq!(b.receives().as_deref(), Some(OUTGOING));
    a.stop().unwrap();
    let _ = b.stop();
}

/// The same session loop while a helper really holds the clipboard, for a
/// received write and for a local copy.
#[cfg(windows)]
#[test]
#[ignore = "replaces and holds the clipboard of a disposable Windows runner"]
fn a_clipboard_held_for_half_a_second_does_not_stop_the_running_session() {
    use crate::{clipboard::TextClipboard, session::windows_tests::hold};
    const INCOMING: &str = "Our Clipboard synthetic held test: incoming";
    const OUTGOING: &str = "Our Clipboard synthetic held test: outgoing";
    let (a, b) = pair(Gate::System);
    a.wait("ready", 1);
    b.wait("ready", 1);
    let mut clipboard = TextClipboard::new().unwrap();

    let helper = hold(Duration::from_millis(500));
    b.copy(INCOMING);
    b.wait("peer_application_confirmed", 1);
    helper.join().unwrap();
    assert!(clipboard.get_text().unwrap() == INCOMING);

    clipboard.set_text(OUTGOING).unwrap();
    let helper = hold(Duration::from_millis(500));
    assert_eq!(b.receives().as_deref(), Some(OUTGOING));
    helper.join().unwrap();
    a.stop().unwrap();
    let _ = b.stop();
}
