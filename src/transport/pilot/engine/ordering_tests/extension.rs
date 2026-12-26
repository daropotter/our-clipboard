//! On GNOME the clipboard is an extension of the desktop. It goes away while the screen is locked, and
//! the session goes on without it.
use super::*;

/// Device 1 needs the extension, device 2 does not.
fn pair(mode: &Mode) -> (Device, Device, impl Fn(Extension) + use<>) {
    let (a, b, becomes) = starting(mode, Extension::There);
    a.wait("ready", 1);
    (a, b, becomes)
}
fn starting(mode: &Mode, first: Extension) -> (Device, Device, impl Fn(Extension) + use<>) {
    let extension: &'static Mutex<Extension> = Box::leak(Box::new(Mutex::new(first)));
    let (ours, theirs) = pipes();
    let how = How {
        extension: Some(extension),
        ..How::default()
    };
    let a = Device::open(how, mode, 1, 2, Some(ours), None);
    let b = Device::start(mode, 2, 1, Some(theirs), None);
    b.wait("ready", 1);
    (a, b, move |now| *extension.lock().unwrap() = now)
}
/// First to device 1. Once it has applied a text it is past its baseline, so its next copy counts.
fn passes_both_ways(a: &Device, b: &Device, texts: [&'static str; 2]) {
    b.copy(texts[0]);
    assert_eq!(a.receives().as_deref(), Some(texts[0]));
    a.copy(texts[1]);
    assert_eq!(b.receives().as_deref(), Some(texts[1]));
}

#[test]
fn a_session_waits_without_a_clipboard_while_the_extension_is_away() {
    for mode in [Mode::Pair, group()] {
        let (a, b, becomes) = pair(&mode);
        passes_both_ways(&a, &b, ["before the lock", "answer before the lock"]);
        assert_eq!(a.said("clipboard_unavailable"), 0);

        becomes(Extension::Away);
        a.wait("clipboard_unavailable", 1);
        a.wait("idle", 1);
        a.copies.send("made while it was away").unwrap();
        b.copy("from the other device");
        a.wait("peer_buffered_idle", 1);
        pass(200);
        assert!(a.applied.try_recv().is_err(), "applied without a clipboard");

        // The same session goes on, and what was copied meanwhile is only its new baseline.
        becomes(Extension::There);
        a.wait("clipboard_available", 1);
        assert_eq!(a.receives().as_deref(), Some("from the other device"));
        passes_both_ways(&a, &b, ["after the unlock", "answer after the unlock"]);
        assert_eq!(a.said("clipboard_unavailable"), 1);
        a.stop().unwrap();
        let _ = b.stop();
    }
}

/// The screen can be locked before the first member is met, or just when the clipboard is opened.
#[test]
fn a_clipboard_which_is_not_there_at_first_is_opened_later() {
    for first in [Extension::Away, Extension::FailsOnce] {
        let (a, b, becomes) = starting(&Mode::Pair, first);
        a.wait("clipboard_unavailable", 1);
        if first == Extension::Away {
            pass(200);
            assert!(!a.opened.load(Ordering::Relaxed));
            becomes(Extension::There);
        }
        a.wait("ready", 1);
        passes_both_ways(&a, &b, ["first", "first answer"]);
        a.stop().unwrap();
        let _ = b.stop();
    }
}

#[test]
fn a_text_which_expires_while_the_extension_is_away_is_not_applied() {
    let (a, b, becomes) = pair(&Mode::Pair);
    becomes(Extension::Away);
    a.wait("idle", 1);
    b.copy("expires");
    a.wait("peer_buffered_idle", 1);
    pass(u64::from(TTL) + 500);
    becomes(Extension::There);
    a.wait("clipboard_available", 1);
    pass(500);
    assert!(a.applied.try_recv().is_err(), "applied expired text");
    passes_both_ways(&a, &b, ["fresh", "fresh answer"]);
    a.stop().unwrap();
    let _ = b.stop();
}

/// The lock turns the extension off before anything else can tell the session.
#[test]
fn a_failed_call_to_the_extension_does_not_end_the_session() {
    let (a, b, becomes) = pair(&Mode::Pair);
    becomes(Extension::FailsOnce);
    a.wait("clipboard_unavailable", 1);
    a.wait("clipboard_available", 1);
    passes_both_ways(&a, &b, ["afterwards", "answer afterwards"]);
    a.stop().unwrap();
    let _ = b.stop();
}

/// Without its desktop a client has nothing to wait for.
#[test]
fn the_end_of_the_desktop_ends_the_session() {
    let (a, b, becomes) = pair(&Mode::Pair);
    becomes(Extension::Gone);
    let until = Instant::now() + WAIT;
    while !a.thread.as_ref().unwrap().is_finished() {
        assert!(Instant::now() < until, "the session goes on");
        pass(10);
    }
    assert_eq!(a.stop(), Err(Error::Worker));
    let _ = b.stop();
}
