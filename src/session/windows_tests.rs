//! A helper really holds the clipboard of a disposable Windows runner.
use super::*;
use clipboard_win::Clipboard;
use std::{ptr::null_mut, sync::mpsc, thread};
use windows_sys::Win32::UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, HWND_MESSAGE};

const COPIED: &str = "Our Clipboard synthetic contention test: copied";
const RECEIVED: &str = "Our Clipboard synthetic contention test: received";

/// Returns once another thread has the clipboard open, which lasts for `duration`.
pub(crate) fn hold(duration: Duration) -> thread::JoinHandle<()> {
    let (held, is_held) = mpsc::channel();
    let helper = thread::spawn(move || {
        let class: Vec<u16> = "STATIC\0".encode_utf16().collect();
        // Opening with a window of its own keeps every other opener out.
        // SAFETY: a terminated name of a system class; the window is message-only,
        // belongs to this thread and is destroyed below.
        let window = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                null_mut(),
                null_mut(),
                std::ptr::null(),
            )
        };
        assert!(!window.is_null(), "no helper window");
        let open = (0..100)
            .find_map(|_| {
                Clipboard::new_for(window.cast())
                    .inspect_err(|_| thread::sleep(Duration::from_millis(5)))
                    .ok()
            })
            .expect("the helper could not open the clipboard");
        held.send(()).unwrap();
        thread::sleep(duration);
        drop(open);
        // SAFETY: created above on this thread.
        unsafe { DestroyWindow(window) };
    });
    is_held.recv().expect("the helper failed");
    helper
}

#[test]
#[ignore = "replaces and holds the clipboard of a disposable Windows runner"]
fn a_held_clipboard_delays_the_session_and_a_stuck_one_stops_it() {
    let mut clipboard = TextClipboard::new().unwrap();
    let mut session = ClipboardSession::new().unwrap();

    // Held for half a second around a copy: delivered afterwards.
    clipboard.set_text(COPIED).unwrap();
    let helper = hold(Duration::from_millis(500));
    let started = Instant::now();
    assert_eq!(session.next_local_text(Duration::from_millis(15)), Ok(None));
    assert!(started.elapsed() < Duration::from_millis(450), "stalled");
    let observed = session.next_local_text(Duration::from_secs(4)).unwrap();
    assert!(observed.as_deref() == Some(COPIED), "copy not delivered");
    helper.join().unwrap();

    // The exact native error is recognised, and a received value does not
    // replace a copy which was not read yet.
    clipboard.set_text(COPIED).unwrap();
    let helper = hold(Duration::from_secs(2));
    assert_eq!(session.next_local_text(Duration::from_millis(15)), Ok(None));
    assert_eq!(
        session.native.tagged.is_own(&session.native.marker),
        Err(BUSY)
    );
    assert_eq!(session.apply_received_text(RECEIVED), Err(UNREAD));
    let observed = session.next_local_text(Duration::from_secs(4)).unwrap();
    assert!(observed.as_deref() == Some(COPIED), "copy not delivered");
    helper.join().unwrap();

    let helper = hold(Duration::from_millis(500));
    assert_eq!(session.apply_received_text(RECEIVED), Err(BUSY));
    helper.join().unwrap();
    session.apply_received_text(RECEIVED).unwrap();
    assert!(clipboard.get_text().unwrap() == RECEIVED);
    assert_eq!(
        session.next_local_text(Duration::from_millis(100)),
        Ok(None)
    );

    // A copy made just before a write is not overwritten.
    clipboard.set_text(COPIED).unwrap();
    assert_eq!(session.apply_received_text(RECEIVED), Err(UNREAD));
    let observed = session.next_local_text(Duration::from_secs(2)).unwrap();
    assert!(observed.as_deref() == Some(COPIED), "copy not delivered");

    clipboard.set_text(COPIED).unwrap();
    let helper = hold(BUSY_LIMIT + Duration::from_secs(4));
    let started = Instant::now();
    let outcome = loop {
        match session.next_local_text(Duration::from_millis(15)) {
            Ok(None) if started.elapsed() < BUSY_LIMIT * 2 => {}
            outcome => break outcome,
        }
    };
    assert!(outcome == Err(HELD), "a stuck clipboard did not stop");
    let waited = started.elapsed();
    assert!(waited >= BUSY_LIMIT && waited < BUSY_LIMIT + Duration::from_secs(2));
    helper.join().unwrap();
}
