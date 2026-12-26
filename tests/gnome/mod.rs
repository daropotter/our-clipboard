//! What only GNOME does, against its real Shell and this project's extension. In every other
//! session these tests return at once.
use crate::bounds::{Mode, Owner, UNICODE};
use our_clipboard::{clipboard::TextClipboard, session::ClipboardSession};
use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};
use wayland_client::{
    Connection, Dispatch, QueueHandle,
    protocol::wl_registry::{self, WlRegistry},
};

const LOCAL: &str = "Synthetic local copy";
const REMOTE: &str = "Synthetic received text";
const SOON: Duration = Duration::from_millis(400);

/// The clipboard of another program, on GNOME only.
fn external() -> Option<TextClipboard> {
    let clipboard = TextClipboard::new().unwrap();
    (clipboard.backend_name() == "GNOME Shell adapter").then_some(clipboard)
}
fn observes(session: &mut ClipboardSession, expected: Option<&str>, what: &str) {
    let observed = session.next_local_text(match expected {
        Some(_) => Duration::from_secs(3),
        None => SOON,
    });
    assert!(observed.unwrap().as_deref() == expected, "{what}");
}

#[derive(Default)]
struct Seats(usize);
impl Dispatch<WlRegistry, ()> for Seats {
    fn event(
        seats: &mut Self,
        _: &WlRegistry,
        event: wl_registry::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global { interface, .. } = event {
            seats.0 += usize::from(interface == "wl_seat");
        }
    }
}

/// So the client does not have to refuse several seats, which have separate clipboards elsewhere.
/// Not even a remote desktop, which has input devices and a selection of its own, adds one.
#[test]
#[ignore = "replaces the clipboard; requires a disposable graphical session"]
fn gnome_has_one_seat_and_one_clipboard() {
    let Some(mut external) = external() else {
        return;
    };
    let _remote_desktop = Owner::start(Mode::Unicode, 0);
    assert!(
        external.get_text().unwrap() == UNICODE,
        "a clipboard of its own"
    );
    let connection = Connection::connect_to_env().unwrap();
    let mut queue = connection.new_event_queue();
    connection.display().get_registry(&queue.handle(), ());
    let mut seats = Seats::default();
    queue.roundtrip(&mut seats).unwrap();
    assert_eq!(seats.0, 1);
}

/// Mutter keeps the text of a program which has ended, as a new owner. Sending it again would give
/// an old text a new age.
#[test]
#[ignore = "replaces the clipboard; requires a disposable graphical session"]
fn the_text_of_a_program_which_has_ended_is_no_new_copy() {
    let Some(mut external) = external() else {
        return;
    };
    let mut session = ClipboardSession::new().unwrap();
    let owner = Owner::start(Mode::Unicode, 0);
    observes(&mut session, Some(UNICODE), "the copy was not observed");
    drop(owner);
    observes(&mut session, None, "its text was reported again");
    assert!(external.get_text().unwrap() == UNICODE, "Mutter keeps it");
    external.set_text(UNICODE).unwrap();
    observes(&mut session, Some(UNICODE), "a new copy was not observed");
}

#[test]
#[ignore = "replaces the clipboard; requires a disposable graphical session"]
fn a_received_text_never_replaces_a_copy_which_was_not_read_yet() {
    let Some(mut external) = external() else {
        return;
    };
    let mut session = ClipboardSession::new().unwrap();
    external.set_text(LOCAL).unwrap();
    assert!(session.apply_received_text(REMOTE).is_err());
    assert!(external.get_text().unwrap() == LOCAL, "it was replaced");
    observes(&mut session, Some(LOCAL), "the copy was lost");
    session.apply_received_text(REMOTE).unwrap();
    assert!(external.get_text().unwrap() == REMOTE);
    observes(&mut session, None, "the received text came back");
}

/// Its text is being read when it ends, so only the beginning arrives. What Mutter kept is read instead.
#[test]
#[ignore = "replaces the clipboard; requires a disposable graphical session"]
fn the_copy_of_a_program_which_ends_during_the_read_is_neither_cut_nor_lost() {
    if external().is_none() {
        return;
    }
    let mut session = ClipboardSession::new().unwrap();
    let _owner = Owner::start(Mode::Once, 0);
    observes(&mut session, Some(UNICODE), "the copy was cut or lost");
    observes(&mut session, None, "one copy was reported twice");
}

/// The read which the first copy has caused then returns the text of the second one.
#[test]
#[ignore = "replaces the clipboard; requires a disposable graphical session"]
fn a_copy_which_is_made_during_a_read_is_reported_once() {
    if external().is_none() {
        return;
    }
    let mut session = ClipboardSession::new().unwrap();
    let owner = Owner::start(Mode::StallMidTransfer, 0);
    let copy = std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(700));
        TextClipboard::new().unwrap().set_text(LOCAL).unwrap();
        drop(owner); // The transfer ends with it.
    });
    observes(&mut session, Some(LOCAL), "the newer copy was lost");
    copy.join().unwrap();
    observes(&mut session, None, "one copy was reported twice");
}

fn enable(uuids: &str) {
    let set = ["set", "org.gnome.shell", "enabled-extensions", uuids];
    let status = Command::new("gsettings").args(set).status().unwrap();
    assert!(status.success());
}
fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}
/// The extension of the running Shell is off until this is dropped.
struct TurnedOff;
impl TurnedOff {
    fn new() -> Self {
        enable("[]");
        let off = Self;
        wait_until("the extension stayed", || TextClipboard::new().is_err());
        off
    }
}
impl Drop for TurnedOff {
    fn drop(&mut self) {
        enable("['our-clipboard@daropotter']");
        wait_until("no extension", || TextClipboard::new().is_ok());
    }
}

#[test]
#[ignore = "replaces the clipboard; requires a disposable graphical session"]
fn a_session_goes_on_after_the_extension_was_turned_off() {
    let Some(mut external) = external() else {
        return;
    };
    let mut session = ClipboardSession::new().unwrap();
    session.apply_received_text(REMOTE).unwrap();
    let off = TurnedOff::new();
    assert!(session.next_local_text(SOON).is_err());
    assert!(session.apply_received_text(REMOTE).is_err());
    assert!(session.rebaseline_observer().is_err());
    drop(off);
    // An old adapter never takes the new run of the extension for its own.
    assert!(session.next_local_text(SOON).is_err());
    assert!(external.set_text(LOCAL).is_err());
    external = TextClipboard::new().unwrap();
    assert!(external.get_text().unwrap() == REMOTE);
    external.set_text(LOCAL).unwrap();

    session.rebaseline_observer().unwrap();
    observes(&mut session, None, "an earlier copy was reported");
    session.apply_received_text(REMOTE).unwrap();
    observes(&mut session, None, "the received text came back");
    external.set_text(LOCAL).unwrap();
    observes(&mut session, Some(LOCAL), "a new copy was not observed");
}

/// A session bus of its own, with or without something which claims to be GNOME Shell.
struct Bus {
    daemon: Child,
    address: String,
}
impl Bus {
    fn start() -> Self {
        let mut daemon = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut address = String::new();
        let mut output = BufReader::new(daemon.stdout.take().unwrap());
        output.read_line(&mut address).unwrap();
        Self {
            daemon,
            address: address.trim().into(),
        }
    }
}
impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}
struct FirstVersion;
#[zbus::interface(name = "org.gnome.Shell.Extensions.OurClipboard1")]
impl FirstVersion {
    fn version(&self) -> u32 {
        1
    }
}

/// Every refusal comes before credentials are read and an offer is made.
#[test]
#[ignore = "requires a disposable graphical session; checks GNOME only"]
fn a_pilot_needs_the_extension_and_says_why() {
    if external().is_none() {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let offer = directory.path().join("own.offer");
    let executable = std::env::var_os("OUR_CLIPBOARD_TEST_CLI")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_our-clipboard").into());
    let pilot = |bus: Option<&Bus>| -> Output {
        let mut command = Command::new(&executable);
        command
            .args(["pilot", "--replace-clipboard", "--side", "a"])
            .args(["--relay", "wss://relay.invalid/our-clipboard/v1"])
            .args(["--room", &"1".repeat(64)])
            .arg("--offer")
            .arg(&offer)
            .arg("--peer-offer")
            .arg(directory.path().join("peer.offer"))
            .args(["--max-drift-ppm", "1000", "--clock-granularity-ms", "1"])
            .env_remove("OUR_CLIPBOARD_RELAY_TOKEN");
        if let Some(bus) = bus {
            command.env("DBUS_SESSION_BUS_ADDRESS", &bus.address);
        }
        command.output().unwrap()
    };
    let refused = |output: Output, reason: &str| {
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains(reason), "{error}");
        assert!(!offer.exists());
    };
    // With the extension only the missing token is left to complain about.
    refused(pilot(None), "OUR_CLIPBOARD_RELAY_TOKEN");
    let off = TurnedOff::new();
    refused(pilot(None), "Shell extension does not answer");
    drop(off);

    let bus = Bus::start();
    refused(pilot(Some(&bus)), "neither ext-data-control-v1 nor");
    let _old = zbus::blocking::connection::Builder::address(bus.address.as_str())
        .unwrap()
        .serve_at("/org/gnome/Shell/Extensions/OurClipboard", FirstVersion)
        .unwrap()
        .name("org.gnome.Shell")
        .unwrap()
        .build()
        .unwrap();
    refused(pilot(Some(&bus)), "belongs to another version");
    let probe = Command::new(&executable)
        .args(["watch-probe", "--observe-clipboard", "1"])
        .env("DBUS_SESSION_BUS_ADDRESS", &bus.address)
        .output();
    refused(probe.unwrap(), "belongs to another version");
}
