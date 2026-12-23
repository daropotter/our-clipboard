#![cfg(feature = "clipboard")]
//! Explicitly opt in only inside a disposable graphical session.
use std::process::Command;

#[cfg(target_os = "linux")]
mod bounds;

const SAMPLE: &str = "Our Clipboard synthetic test\nZażółć gęślą jaźń 🦀\n第二行";

#[test]
#[ignore = "replaces the clipboard; requires a disposable graphical session"]
fn independent_process_reads_unicode_from_clipboard() {
    let mut clipboard =
        our_clipboard::clipboard::TextClipboard::new().expect("clipboard backend unavailable");
    clipboard.set_text(SAMPLE).expect("clipboard write failed");
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "clipboard_reader", "--nocapture"])
        .env("OUR_CLIPBOARD_TEST_READER", "1")
        .output()
        .expect("reader process failed to start");
    assert!(
        child.status.success(),
        "independent clipboard reader failed"
    );
    // Keep the owner alive until the other process has read the selection.
    drop(clipboard);
}

#[test]
#[ignore = "helper for the isolated clipboard integration test"]
fn clipboard_reader() {
    if std::env::var_os("OUR_CLIPBOARD_TEST_READER").is_none() {
        return;
    }
    let observed = our_clipboard::clipboard::TextClipboard::new()
        .expect("clipboard backend unavailable")
        .get_text()
        .expect("clipboard read failed");
    // Avoid assert_eq!, which would expose actual clipboard contents on failure.
    assert!(observed == SAMPLE, "clipboard contents differ (omitted)");
}

#[test]
#[ignore = "replaces the clipboard; requires a disposable graphical session"]
fn invalid_writes_leave_existing_clipboard_unchanged() {
    let mut clipboard =
        our_clipboard::clipboard::TextClipboard::new().expect("clipboard backend unavailable");
    clipboard.set_text(SAMPLE).expect("clipboard write failed");
    let oversized = "x".repeat(our_clipboard::text::MAX_TEXT_BYTES + 1);
    for invalid in ["", "before\0after", oversized.as_str()] {
        assert!(clipboard.set_text(invalid).is_err());
        let observed = clipboard.get_text().expect("clipboard read failed");
        assert!(
            observed == SAMPLE,
            "rejected write changed clipboard (omitted)"
        );
    }
}

#[test]
#[cfg(not(target_os = "linux"))]
#[ignore = "replaces the clipboard; requires a disposable graphical session"]
fn native_reads_accept_the_exact_limit_and_reject_one_more_byte() {
    use our_clipboard::text::{MAX_TEXT_BYTES, TextError};
    let mut clipboard = our_clipboard::clipboard::TextClipboard::new().unwrap();
    // Bypasses this project's write validation, like any other application.
    let mut external = arboard::Clipboard::new().unwrap();
    for text in ["x".repeat(MAX_TEXT_BYTES), "🦀".repeat(MAX_TEXT_BYTES / 4)] {
        external.set_text(text.as_str()).unwrap();
        let observed = clipboard.get_text().expect("exact-limit read failed");
        assert!(observed == text, "contents differ (omitted)");
        external.set_text(text + "x").unwrap();
        let result = clipboard.get_text();
        assert!(result == Err(TextError::TooLarge.message()));
    }
    clipboard.set_text(SAMPLE).unwrap();
}

#[test]
#[ignore = "seeds synthetic text; requires a disposable graphical session"]
fn clipboard_doctor_reports_backend_without_changing_contents() {
    let mut clipboard =
        our_clipboard::clipboard::TextClipboard::new().expect("clipboard backend unavailable");
    clipboard.set_text(SAMPLE).expect("clipboard write failed");
    let executable = std::env::var_os("OUR_CLIPBOARD_TEST_CLI")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_our-clipboard").into());
    let output = Command::new(executable)
        .args(["doctor", "--clipboard"])
        .output()
        .expect("doctor process failed to start");
    assert!(output.status.success(), "clipboard doctor failed");
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(report.contains(clipboard.backend_name()));
    assert!(report.contains("Read/write verification: not performed"));
    assert!(!report.contains(SAMPLE), "doctor exposed clipboard text");
    let observed = clipboard.get_text().expect("clipboard read failed");
    assert!(
        observed == SAMPLE,
        "doctor changed clipboard contents (omitted)"
    );
}

#[test]
#[ignore = "writes synthetic text; requires a disposable graphical session"]
fn native_watch_reports_changes_without_exposing_text() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::sync::mpsc;
    use std::time::Duration;

    let executable = std::env::var_os("OUR_CLIPBOARD_TEST_CLI")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_our-clipboard").into());
    // Seed a baseline before subscription: starting the observer must not emit it.
    let mut clipboard = our_clipboard::clipboard::TextClipboard::new().unwrap();
    clipboard.set_text(SAMPLE).unwrap();
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = ChildGuard(
        Command::new(executable)
            .args(["watch-probe", "--observe-clipboard", "2"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let stdout = child.0.stdout.take().unwrap();
    let (send, receive) = mpsc::sync_channel(4);
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if send.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    let ready = receive
        .recv_timeout(Duration::from_secs(3))
        .expect("watcher did not become ready");
    assert!(ready.starts_with("Watching: "));
    // A conscious copy of identical text must still be a separate native change.
    clipboard.set_text(SAMPLE).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    clipboard.set_text(SAMPLE).unwrap();
    let summary = receive
        .recv_timeout(Duration::from_secs(4))
        .expect("watcher did not finish");
    assert!(
        summary.starts_with("Clipboard notifications: 2."),
        "unexpected notification count"
    );
    assert!(!summary.contains(SAMPLE));
    assert!(child.0.wait().unwrap().success());
    reader.join().unwrap();
}

#[test]
#[ignore = "writes synthetic text; requires a disposable graphical session"]
fn received_writes_are_not_reemitted_but_same_text_local_copies_are() {
    use std::time::Duration;
    let mut external = our_clipboard::clipboard::TextClipboard::new().unwrap();
    external.set_text(SAMPLE).unwrap();
    let mut session = our_clipboard::session::ClipboardSession::new().unwrap();
    assert!(
        session
            .next_local_text(Duration::from_millis(100))
            .unwrap()
            .is_none()
    );
    session.apply_received_text(SAMPLE).unwrap();
    let observed = external.get_text().unwrap();
    assert!(
        observed == SAMPLE,
        "received write did not reach native clipboard"
    );
    assert!(
        session
            .next_local_text(Duration::from_millis(200))
            .unwrap()
            .is_none(),
        "received write echoed as local"
    );
    external.set_text(SAMPLE).unwrap();
    let local = session.next_local_text(Duration::from_secs(2)).unwrap();
    assert!(
        local.as_deref() == Some(SAMPLE),
        "same-text local copy was suppressed"
    );
    session
        .apply_received_text("Synthetic response 🦀")
        .unwrap();
    assert!(
        session
            .next_local_text(Duration::from_millis(200))
            .unwrap()
            .is_none(),
        "response caused a loop"
    );
    assert!(session.apply_received_text("").is_err());
    let observed = external.get_text().unwrap();
    assert!(
        observed == "Synthetic response 🦀",
        "invalid application changed clipboard"
    );
}

#[test]
#[cfg(target_os = "linux")]
#[ignore = "writes synthetic text; requires a disposable graphical session"]
fn a_local_copy_right_after_a_received_write_is_reported_once() {
    use std::time::Duration;
    let mut external = our_clipboard::clipboard::TextClipboard::new().unwrap();
    if external.backend_name() == "GNOME Shell adapter" {
        return; // Its change counter cannot tell a queued notification from a new one.
    }
    let mut session = our_clipboard::session::ClipboardSession::new().unwrap();
    // Both notifications are queued before the session looks at the first one.
    session.apply_received_text("Synthetic response").unwrap();
    external.set_text(SAMPLE).unwrap();
    let local = session.next_local_text(Duration::from_secs(2)).unwrap();
    assert!(
        local.as_deref() == Some(SAMPLE),
        "local copy was not reported"
    );
    assert!(
        session
            .next_local_text(Duration::from_millis(300))
            .unwrap()
            .is_none(),
        "one local copy was reported twice"
    );
}

#[test]
#[cfg(target_os = "linux")]
#[ignore = "requires a disposable graphical session, including GNOME for adapter isolation"]
fn unavailable_display_never_uses_another_gnome_session() {
    let executable = std::env::var_os("OUR_CLIPBOARD_TEST_CLI")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_our-clipboard").into());
    let output = Command::new(executable)
        .args(["doctor", "--clipboard"])
        .env("XDG_SESSION_TYPE", "wayland")
        .env("WAYLAND_DISPLAY", "our-clipboard-nonexistent-socket")
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "adapter escaped into a different session"
    );
    assert!(output.stdout.is_empty());
}

#[test]
#[cfg(target_os = "linux")]
#[ignore = "requires a disposable graphical session; checks GNOME only"]
fn pilot_refuses_a_compositor_without_data_control() {
    if our_clipboard::clipboard::TextClipboard::new()
        .unwrap()
        .backend_name()
        != "GNOME Shell adapter"
    {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let executable = std::env::var_os("OUR_CLIPBOARD_TEST_CLI")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_our-clipboard").into());
    let output = Command::new(executable)
        .args(["pilot", "--replace-clipboard", "--side", "a"])
        .args(["--relay", "wss://relay.invalid/our-clipboard/v1"])
        .args(["--room", &"1".repeat(64)])
        .arg("--offer")
        .arg(directory.path().join("own.offer"))
        .arg("--peer-offer")
        .arg(directory.path().join("peer.offer"))
        .args(["--max-drift-ppm", "1000", "--clock-granularity-ms", "1"])
        .env_remove("OUR_CLIPBOARD_RELAY_TOKEN")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    // The working adapter of this project must not stand in for the protocol.
    assert!(
        error.contains("neither ext-data-control-v1 nor wlr-data-control-unstable-v1"),
        "{error}"
    );
    assert!(!directory.path().join("own.offer").exists());
}
