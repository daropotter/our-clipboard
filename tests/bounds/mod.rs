//! Bounded native reads against independent, deliberately hostile clipboard owners.
//!
//! The owner and the reader are separate processes, so the reader's peak RSS
//! measures only this project's read path. Payloads are synthetic `x` bytes.
use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use our_clipboard::{
    clipboard::TextClipboard,
    session::ClipboardSession,
    text::{MAX_TEXT_BYTES, TextError},
};

mod gnome;
mod wayland;
mod x11;

const HUGE: usize = 200_000_000;
/// The limit, one doubling of its buffer, and generous process overhead.
const RSS_CEILING_KIB: u64 = 80 * 1024;
/// GNOME Shell holds the bytes, a JS string and a D-Bus message of up to 10 MB.
const SHELL_GROWTH_CEILING_KIB: u64 = 120 * 1024;
const GIVE_UP: Duration = Duration::from_secs(6);

/// How the synthetic owner answers a request for text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// X11: one property. Elsewhere: an ordinary complete transfer.
    Whole,
    /// X11 only: ICCCM INCR segments.
    Incremental,
    /// Sends some data, then neither continues nor closes the transfer.
    StallMidTransfer,
    /// Accepts ownership but never answers.
    Silent,
    /// GNOME only: answers Mutter, which keeps a copy of each text, and gives the clipboard up in the
    /// middle of the next answer.
    Once,
    /// Complete transfers of small fixed contents.
    Unicode,
    Nul,
    InvalidUtf8,
}

pub const UNICODE: &str = "\u{feff} Zażółć 🦀\r\n\n\te\u{301} \n";

impl Mode {
    const ALL: [(Self, &'static str); 8] = [
        (Self::Whole, "whole"),
        (Self::Incremental, "incremental"),
        (Self::StallMidTransfer, "stall"),
        (Self::Silent, "silent"),
        (Self::Once, "once"),
        (Self::Unicode, "unicode"),
        (Self::Nul, "nul"),
        (Self::InvalidUtf8, "invalid"),
    ];
    /// Replaces the synthetic `x` payload.
    fn fixed(self) -> Option<&'static [u8]> {
        match self {
            Self::Unicode | Self::Once => Some(UNICODE.as_bytes()),
            Self::Nul => Some(b"before\0after"),
            Self::InvalidUtf8 => Some(b"before\xffafter"),
            _ => None,
        }
    }
    fn name(self) -> &'static str {
        Self::ALL.iter().find(|(mode, _)| *mode == self).unwrap().1
    }
    fn parse(name: &str) -> Self {
        Self::ALL.iter().find(|(_, n)| *n == name).unwrap().0
    }
}

fn ready() {
    println!("OWNER-READY");
}

pub struct Owner(Child);

impl Drop for Owner {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn helper(name: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(["--ignored", "--exact", name, "--nocapture"]);
    command
}

impl Owner {
    pub fn start(mode: Mode, bytes: usize) -> Self {
        let mut child = helper("bounds::bounds_owner")
            .env("OUR_CLIPBOARD_TEST_OWNER", mode.name())
            .env("OUR_CLIPBOARD_TEST_OWNER_BYTES", bytes.to_string())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let owner = Self(child);
        assert!(
            stdout
                .lines()
                .any(|line| line.unwrap().contains("OWNER-READY")),
            "synthetic owner did not take the selection"
        );
        owner
    }
}

struct Report {
    outcome: String,
    peak_kib: u64,
    elapsed: Duration,
}

fn status_kib(pid: &str, field: &str) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix(field)?.split_whitespace().next())
        .unwrap()
        .parse()
        .unwrap()
}

fn read_in_new_process(label: &str) -> Report {
    let output = helper("bounds::bounds_reader")
        .env("OUR_CLIPBOARD_TEST_BOUNDS_READER", "1")
        .output()
        .unwrap();
    assert!(output.status.success(), "bounded reader process failed");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let report = stdout
        .lines()
        .find_map(|line| Some(line.split_once("BOUNDS-REPORT|")?.1))
        .expect("bounded reader printed no report");
    let fields: Vec<_> = report.split('|').collect();
    let report = Report {
        outcome: fields[0].to_owned(),
        peak_kib: fields[1].parse().unwrap(),
        elapsed: Duration::from_millis(fields[2].parse().unwrap()),
    };
    println!(
        "bounds {label}: {} | peak {} KiB | {} ms",
        report.outcome,
        report.peak_kib,
        report.elapsed.as_millis()
    );
    report
}

#[test]
#[ignore = "helper for the isolated bounded-read tests"]
fn bounds_owner() {
    let Ok(mode) = std::env::var("OUR_CLIPBOARD_TEST_OWNER") else {
        return;
    };
    let mode = Mode::parse(&mode);
    let bytes = std::env::var("OUR_CLIPBOARD_TEST_OWNER_BYTES")
        .unwrap()
        .parse()
        .unwrap();
    match TextClipboard::new().unwrap().backend_name() {
        "X11 CLIPBOARD" => x11::serve(mode, bytes),
        "Wayland data-control" => wayland::serve(mode, bytes),
        "GNOME Shell adapter" => gnome::serve(mode, bytes),
        other => panic!("no synthetic owner for {other}"),
    }
}

#[test]
#[ignore = "helper for the isolated bounded-read tests"]
fn bounds_reader() {
    if std::env::var_os("OUR_CLIPBOARD_TEST_BOUNDS_READER").is_none() {
        return;
    }
    let mut clipboard = TextClipboard::new().unwrap();
    let started = Instant::now();
    let result = clipboard.get_text();
    let elapsed = started.elapsed();
    let outcome = match result {
        Ok(text) if text == UNICODE => "accepted unicode".to_owned(),
        Ok(text) => {
            assert!(text.bytes().all(|b| b == b'x'), "contents differ (omitted)");
            format!("accepted {}", text.len())
        }
        Err(message) => message.to_owned(),
    };
    let peak = status_kib("self", "VmHWM:");
    println!("BOUNDS-REPORT|{outcome}|{peak}|{}", elapsed.as_millis());
}

fn is_x11() -> bool {
    TextClipboard::new().unwrap().backend_name() == "X11 CLIPBOARD"
}

/// Peak growth of GNOME Shell, which performs the native read for its adapter.
struct ShellPeak(Option<(String, u64)>);

impl ShellPeak {
    fn start() -> Self {
        Self(gnome::shell_pid().map(|pid| {
            // Reset the peak counter to the current resident size.
            std::fs::write(format!("/proc/{pid}/clear_refs"), "5").unwrap();
            let before = status_kib(&pid, "VmRSS:");
            (pid, before)
        }))
    }
    fn check(self, label: &str) {
        if let Some((pid, before)) = self.0 {
            let growth = status_kib(&pid, "VmHWM:").saturating_sub(before);
            println!("bounds {label}: GNOME Shell peak growth {growth} KiB");
            assert!(
                growth < SHELL_GROWTH_CEILING_KIB,
                "{label}: GNOME Shell read was not bounded"
            );
        }
    }
}

fn check(mode: Mode, bytes: usize, expected: &str) {
    let label = format!("{} {bytes}", mode.name());
    let _owner = Owner::start(mode, bytes);
    let shell = ShellPeak::start();
    let report = read_in_new_process(&label);
    assert!(
        report.outcome == expected,
        "{label}: unexpected outcome: {}",
        report.outcome
    );
    assert!(
        report.peak_kib < RSS_CEILING_KIB,
        "{label}: peak RSS {} KiB",
        report.peak_kib
    );
    assert!(report.elapsed < GIVE_UP, "{label}: read took too long");
    shell.check(&label);
}

fn complete_modes() -> &'static [Mode] {
    if is_x11() {
        &[Mode::Whole, Mode::Incremental]
    } else {
        &[Mode::Whole]
    }
}

#[test]
#[ignore = "replaces the clipboard; requires a disposable graphical session"]
fn exact_limit_from_an_independent_owner_is_accepted() {
    for &mode in complete_modes() {
        check(mode, MAX_TEXT_BYTES, &format!("accepted {MAX_TEXT_BYTES}"));
    }
}

#[test]
#[ignore = "replaces the clipboard; requires a disposable graphical session"]
fn content_from_an_independent_owner_is_preserved_or_rejected() {
    check(Mode::Unicode, 0, "accepted unicode");
    check(Mode::Nul, 0, TextError::ContainsNul.message());
    check(Mode::InvalidUtf8, 0, TextError::InvalidUtf8.message());
}

#[test]
#[ignore = "replaces the clipboard; requires a disposable graphical session"]
fn oversized_selections_are_rejected_within_a_memory_ceiling() {
    for &mode in complete_modes() {
        for bytes in [MAX_TEXT_BYTES + 1, HUGE] {
            check(mode, bytes, TextError::TooLarge.message());
        }
    }
}

#[test]
#[ignore = "replaces the clipboard; requires a disposable graphical session"]
fn stalled_owners_time_out_instead_of_hanging_or_looking_empty() {
    for mode in [Mode::StallMidTransfer, Mode::Silent] {
        check(mode, HUGE, TextError::ReadTimedOut.message());
    }
}

#[test]
#[ignore = "replaces the clipboard; requires a disposable graphical session"]
fn session_survives_oversized_and_stalled_owners() {
    let mut session = ClipboardSession::new().unwrap();
    for (mode, bytes) in [
        (Mode::Whole, MAX_TEXT_BYTES + 1),
        (Mode::StallMidTransfer, HUGE),
        (Mode::Silent, HUGE),
    ] {
        let owner = Owner::start(mode, bytes);
        let observed = session
            .next_local_text(Duration::from_millis(500))
            .unwrap_or_else(|error| panic!("{}: session failed: {error}", mode.name()));
        assert!(observed.is_none(), "unusable selection was emitted");
        drop(owner);
        let mut external = TextClipboard::new().unwrap();
        external
            .set_text("synthetic text after a bad owner")
            .unwrap();
        let observed = session.next_local_text(Duration::from_secs(3)).unwrap();
        assert!(
            observed.as_deref() == Some("synthetic text after a bad owner"),
            "{}: next copy was not observed",
            mode.name()
        );
    }
}
