#![cfg(all(windows, feature = "clipboard", feature = "os-keyring"))]
//! Two real pilot processes over a real loopback relay, each with a real Windows
//! clipboard: side a in the runner's window station, side b in a second one.
//! Opt in only on a disposable runner: it replaces the clipboard, creates a window
//! station (administrator rights) and writes two credentials.
//!
//! Both pilots run behind `--windows-session-idle`. The gate reads the Terminal
//! Services session, which both stations share, not the station or its desktop.
//!
//! Progress is read from `--status-json`. Only labels of the fixed texts are
//! printed, never the texts.
use our_clipboard::{clipboard::TextClipboard, text::TextError};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpStream},
    os::windows::io::AsRawHandle,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_OBJECT_0},
    System::Threading::{
        CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DETACHED_PROCESS, GetExitCodeProcess,
        PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess,
        WaitForSingleObject,
    },
};

#[path = "support/private.rs"]
mod private;
#[path = "support/relay.rs"]
mod relay;
#[path = "support/station.rs"]
mod station;
use station::{DESKTOP, create_station, wide};

/// Every text the scenario puts on a clipboard. Output names the label only.
const TEXTS: [(&str, &str); 4] = [
    (
        "before-a",
        "Our Clipboard synthetic: present before the pilot, side a",
    ),
    (
        "before-b",
        "Our Clipboard synthetic: present before the pilot, side b",
    ),
    (
        "first",
        "Our Clipboard synthetic: first copy 🦀\r\nsecond line",
    ),
    ("second", "Our Clipboard synthetic: second copy żółć\ttab"),
];
const COMMAND_FILE: &str = "clipboard-helper.cmd";
const WAIT: Duration = Duration::from_secs(30);
const TTL: Duration = Duration::from_secs(5);
/// Extra time in which something forbidden could still happen. It is never
/// needed for a step to pass.
const SETTLE: Duration = Duration::from_millis(500);

fn text(label: &str) -> &'static str {
    TEXTS.iter().find(|(name, _)| *name == label).unwrap().1
}

/// The clipboard of the window station this process runs in.
#[test]
#[ignore = "helper of the two-pilot job; does nothing without its command file"]
fn clipboard_helper() {
    let Ok(command) = std::fs::read_to_string(COMMAND_FILE) else {
        return;
    };
    let mut clipboard = TextClipboard::new().expect("clipboard backend unavailable");
    // A running pilot may hold the clipboard for a moment.
    let until = Instant::now() + Duration::from_secs(5);
    let answer = loop {
        let result = match command.strip_prefix("seed ") {
            Some(label) => clipboard
                .set_text(text(label))
                .map(|()| label.to_owned())
                .map_err(|_| ()),
            None => match clipboard.get_text() {
                Ok(found) => Ok(TEXTS
                    .iter()
                    .find(|(_, known)| *known == found)
                    .map_or("other", |(label, _)| label)
                    .to_owned()),
                Err(error) if error == TextError::Empty.message() => Ok("empty".to_owned()),
                Err(_) => Err(()),
            },
        };
        match result {
            Ok(answer) => break answer,
            Err(()) if Instant::now() < until => thread::sleep(Duration::from_millis(20)),
            Err(()) => panic!("clipboard stayed unavailable"),
        }
    };
    println!("helper={answer};");
}

fn collect(input: impl Read + Send + 'static) -> (Arc<Mutex<String>>, thread::JoinHandle<()>) {
    let text = Arc::new(Mutex::new(String::new()));
    let shared = text.clone();
    let reader = thread::spawn(move || {
        let mut input = BufReader::new(input);
        let mut line = String::new();
        while input.read_line(&mut line).is_ok_and(|n| n > 0) {
            shared.lock().unwrap().push_str(&line);
            line.clear();
        }
    });
    (text, reader)
}

/// A process started on a chosen window station, which `std::process` cannot do.
struct Process {
    handle: HANDLE,
    name: String,
    stdin: Option<std::io::PipeWriter>,
    stdout: Arc<Mutex<String>>,
    stderr: Arc<Mutex<String>>,
    readers: Vec<thread::JoinHandle<()>>,
}
impl Process {
    /// `station` None is the station of this process.
    fn spawn(
        name: &str,
        station: Option<&str>,
        executable: &Path,
        arguments: &[&str],
        directory: &Path,
        environment: &[(&str, &OsString)],
    ) -> Self {
        let executable = executable.to_str().unwrap();
        let mut line = String::new();
        for argument in [executable].iter().chain(arguments) {
            assert!(!argument.contains('"') && !argument.ends_with('\\'));
            line.push_str(&format!("\"{argument}\" "));
        }
        let mut variables: BTreeMap<OsString, OsString> = std::env::vars_os()
            .map(|(key, value)| (key.to_ascii_uppercase(), value))
            .collect();
        for (key, value) in environment {
            variables.insert((*key).into(), (*value).clone());
        }
        let mut block = Vec::new();
        for (key, value) in variables {
            use std::os::windows::ffi::OsStrExt;
            block.extend(key.encode_wide());
            block.push(u16::from(b'='));
            block.extend(value.encode_wide());
            block.push(0);
        }
        block.push(0);

        let (input_read, input_write) = std::io::pipe().unwrap();
        let (output_read, output_write) = std::io::pipe().unwrap();
        let (error_read, error_write) = std::io::pipe().unwrap();
        let ends = [
            input_read.as_raw_handle(),
            output_write.as_raw_handle(),
            error_write.as_raw_handle(),
        ];
        for end in ends {
            // SAFETY: an open handle owned by one of the values above.
            let ok = unsafe { SetHandleInformation(end, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
            assert!(ok != 0, "pipe end cannot be inherited");
        }
        let mut desktop = station.map(|station| wide(&format!("{station}\\{DESKTOP}")));
        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            lpDesktop: desktop
                .as_mut()
                .map_or(std::ptr::null_mut(), |name| name.as_mut_ptr()),
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: ends[0],
            hStdOutput: ends[1],
            hStdError: ends[2],
            ..Default::default()
        };
        let application = wide(executable);
        let mut command = wide(&line);
        let directory = wide(directory.to_str().unwrap());
        let mut process = PROCESS_INFORMATION::default();
        // SAFETY: all strings and the environment block are terminated and outlive
        // the call; the inheritable handles are the child's three pipe ends.
        let ok = unsafe {
            CreateProcessW(
                application.as_ptr(),
                command.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                DETACHED_PROCESS | CREATE_UNICODE_ENVIRONMENT,
                block.as_ptr().cast(),
                directory.as_ptr(),
                &startup,
                &mut process,
            )
        };
        assert!(ok != 0, "{name}: process could not be started");
        // The child has its copies; ours must be gone before the next process.
        drop((input_read, output_write, error_write));
        // SAFETY: the thread handle is not needed.
        unsafe { CloseHandle(process.hThread) };
        let (stdout, out) = collect(output_read);
        let (stderr, err) = collect(error_read);
        Self {
            handle: process.hProcess,
            name: name.to_owned(),
            stdin: Some(input_write),
            stdout,
            stderr,
            readers: vec![out, err],
        }
    }

    fn errors(&self) -> String {
        self.stderr.lock().unwrap().clone()
    }

    fn exit_code(&self, timeout: Duration) -> Option<u32> {
        let mut code = 0;
        // SAFETY: the process handle is owned by this value.
        unsafe {
            (WaitForSingleObject(self.handle, timeout.as_millis() as u32) == WAIT_OBJECT_0
                && GetExitCodeProcess(self.handle, &mut code) != 0)
                .then_some(code)
        }
    }

    /// Complete status records so far, as (field, value).
    fn records(&self) -> Vec<(String, String)> {
        let output = self.stdout.lock().unwrap().clone();
        output
            .split_inclusive('\n')
            .filter(|line| line.ends_with('\n'))
            .map(|line| {
                // Every stdout byte must belong to a status record.
                let record: serde_json::Value = serde_json::from_str(line).unwrap();
                assert_eq!(record["version"], 1);
                let field = if record["state"].is_string() {
                    "state"
                } else {
                    "event"
                };
                (field.to_owned(), record[field].as_str().unwrap().to_owned())
            })
            .collect()
    }

    fn count(&self, value: &str) -> usize {
        self.records()
            .iter()
            .filter(|(_, found)| found == value)
            .count()
    }

    fn state(&self) -> String {
        self.records()
            .into_iter()
            .filter(|(field, _)| field == "state")
            .map(|(_, value)| value)
            .next_back()
            .unwrap_or_default()
    }

    fn until(&self, what: &str, check: impl Fn(&Self) -> bool) {
        let started = Instant::now();
        loop {
            let exited = self.exit_code(Duration::ZERO).is_some();
            if check(self) {
                return;
            }
            assert!(
                !exited && started.elapsed() < WAIT,
                "{}: no {what} (exited: {exited}); records: {:?}\nstderr:\n{}",
                self.name,
                self.records(),
                self.errors()
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// The `number`th occurrence of a state or event.
    fn reached(&self, value: &str, number: usize) {
        self.until(&format!("{value} number {number}"), |process| {
            process.count(value) >= number
        });
    }

    fn line(&self, needle: &str) -> String {
        self.until(needle, |process| {
            process
                .errors()
                .split_inclusive('\n')
                .any(|line| line.ends_with('\n') && line.contains(needle))
        });
        let errors = self.errors();
        let line = errors.lines().find(|line| line.contains(needle)).unwrap();
        line.to_owned()
    }

    fn answer(&mut self, text: &str) {
        let mut stdin = self.stdin.take().unwrap();
        writeln!(stdin, "{text}").unwrap();
    }

    /// The process must end by itself, successfully. No synthetic text may
    /// appear in anything it wrote.
    fn finish(&mut self) {
        let code = self.exit_code(WAIT);
        assert_eq!(code, Some(0), "{}:\n{}", self.name, self.errors());
        for reader in self.readers.drain(..) {
            reader.join().unwrap();
        }
        self.assert_no_text();
    }

    fn assert_no_text(&self) {
        let written = self.errors() + &self.stdout.lock().unwrap();
        for (label, known) in TEXTS {
            let first_line = known.lines().next().unwrap();
            assert!(!written.contains(first_line), "{}: {label}", self.name);
        }
    }

    fn kill(&self) {
        // SAFETY: only the process started by this value is terminated.
        unsafe { TerminateProcess(self.handle, 1) };
        assert!(self.exit_code(WAIT).is_some(), "{}: not ended", self.name);
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        if self.exit_code(Duration::ZERO).is_none() {
            // SAFETY: as in `kill`.
            unsafe { TerminateProcess(self.handle, 1) };
        }
        if thread::panicking() {
            // Raw lines: parsing could fail while another assertion unwinds.
            let records = self.stdout.lock().map(|output| output.clone());
            println!(
                "--- {}\n{}{}",
                self.name,
                records.unwrap_or_default(),
                self.errors()
            );
        }
        // SAFETY: the handle is owned and not used afterwards.
        unsafe { CloseHandle(self.handle) };
    }
}
struct Fixture {
    root: PathBuf,
    station: String,
    token: OsString,
    config: OsString,
    cli: PathBuf,
}
impl Fixture {
    fn station_of(&self, side: &str) -> Option<&str> {
        (side == "b").then_some(self.station.as_str())
    }

    fn start(&self, name: &str, side: &str, arguments: &[&str]) -> Process {
        Process::spawn(
            name,
            self.station_of(side),
            &self.cli,
            arguments,
            &self.root,
            &[
                ("OUR_CLIPBOARD_RELAY_TOKEN", &self.token),
                ("OUR_CLIPBOARD_CONFIG_DIR", &self.config),
            ],
        )
    }

    fn helper(&self, side: &str, command: &str) -> String {
        let directory = self.root.join(format!("helper-{side}"));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(COMMAND_FILE), command).unwrap();
        let mut process = Process::spawn(
            &format!("clipboard helper {side}"),
            self.station_of(side),
            &std::env::current_exe().unwrap(),
            &[
                "--ignored",
                "--exact",
                "clipboard_helper",
                "--nocapture",
                "--test-threads=1",
            ],
            &directory,
            &[],
        );
        let code = process.exit_code(WAIT);
        assert_eq!(code, Some(0), "{}:\n{}", process.name, process.errors());
        for reader in process.readers.drain(..) {
            reader.join().unwrap();
        }
        let output = process.stdout.lock().unwrap().clone();
        let answer = output.split_once("helper=").and_then(|(_, rest)| {
            let (answer, _) = rest.split_once(';')?;
            Some(answer.to_owned())
        });
        answer.unwrap_or_else(|| panic!("{}: no answer", process.name))
    }

    fn seed(&self, side: &str, label: &str) {
        assert_eq!(self.helper(side, &format!("seed {label}")), label);
    }

    fn holds(&self, side: &str, label: &str, what: &str) {
        assert_eq!(self.helper(side, "read"), label, "side {side}: {what}");
    }

    /// Sets the Idle marker and waits for the Idle this causes. The session gate
    /// reports Idle too while it starts, so an earlier one does not count.
    fn enter_idle(&self, marker: &str, process: &Process) {
        let before = process.count("idle");
        self.set(marker);
        process.reached("idle", before + 1);
    }

    fn leave_idle(&self, marker: &str, process: &Process) {
        let before = process.count("ready");
        self.clear(marker);
        process.reached("ready", before + 1);
    }

    fn marker(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn set(&self, name: &str) {
        std::fs::write(self.marker(name), []).unwrap();
    }

    fn clear(&self, name: &str) {
        std::fs::remove_file(self.marker(name)).unwrap();
    }
}

fn step(name: &str) {
    println!("two-pilots: {name}");
}

/// A copy on `from` arrives on the other side and is confirmed to the sender.
fn copy(
    f: &Fixture,
    label: &str,
    (from, sender): (&str, &Process),
    (to, receiver): (&str, &Process),
) {
    let applied = receiver.count("local_applied");
    let confirmed = sender.count("peer_application_confirmed");
    f.seed(from, label);
    receiver.reached("local_applied", applied + 1);
    sender.reached("peer_application_confirmed", confirmed + 1);
    f.holds(to, label, "received copy");
}

/// Exact totals for one process: an echo, a replay or a startup text which was
/// sent after all would show up here.
fn totals(process: &Process, selected: usize, applied: usize, confirmed: usize) {
    assert_eq!(
        (
            process.count("local_copy_selected"),
            process.count("local_applied"),
            process.count("peer_application_confirmed"),
        ),
        (selected, applied, confirmed),
        "{}: (selected, applied, confirmed); records: {:?}\n{}",
        process.name,
        process.records(),
        process.errors()
    );
}

/// The gate starts as Unknown until two samples agree.
fn gate_was_active(process: &Process) {
    process.line("System session: Active");
}

struct Credentials([String; 2]);
impl Drop for Credentials {
    fn drop(&mut self) {
        for profile in &self.0 {
            let user = format!("client-v1:{profile}");
            if let Ok(entry) = keyring::Entry::new("org.daropotter.our-clipboard", &user) {
                let _ = entry.delete_credential();
            }
        }
    }
}

#[test]
#[ignore = "replaces clipboards, creates a window station and credentials; disposable runner only"]
fn two_pilots_share_two_windows_clipboards() {
    println!();
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().to_owned();
    let token = "a".repeat(64);
    let station_name = format!("our-clipboard-two-{}", std::process::id());
    let _station = create_station(&station_name)
        .unwrap_or_else(|(step, category)| panic!("second station: {step} {category}"));
    let f = Fixture {
        root: root.clone(),
        station: station_name,
        token: token.clone().into(),
        config: root.join("identities").into(),
        cli: env!("CARGO_BIN_EXE_our-clipboard").into(),
    };

    step("gate-on-the-second-station");
    let mut doctor = f.start("doctor on station b", "b", &["doctor", "--session"]);
    doctor.finish();
    let observed = doctor.stdout.lock().unwrap().clone();
    println!("two-pilots: second station reports: {}", observed.trim());

    let (mut relay, port) = relay::relay(&root, &token);
    let address = format!("wss://127.0.0.1:{port}/our-clipboard/v1");
    let restart_relay = || {
        let mut command = Command::new(&f.cli);
        command
            .current_dir(&root)
            .args(["relay", "--listen", &format!("127.0.0.1:{port}")])
            .args(["--tls-cert", "relay.pem", "--tls-key", "relay.key"])
            .env("OUR_CLIPBOARD_RELAY_TOKEN", &token);
        let relay = relay::Process::spawn(command);
        let until = Instant::now() + WAIT;
        while TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err() {
            assert!(Instant::now() < until, "relay did not listen again");
            thread::sleep(Duration::from_millis(20));
        }
        relay
    };

    let mut nonce = [0; 8];
    getrandom::fill(&mut nonce).unwrap();
    let nonce = u64::from_le_bytes(nonce);
    let credentials = Credentials(["a", "b"].map(|side| format!("two-pilots-{side}-{nonce:x}")));
    let profiles = &credentials.0;
    let fingerprints = [0, 1].map(|i| {
        let mut made = f.start(
            "identity init",
            "a",
            &["identity", "init", "--profile", &profiles[i]],
        );
        made.finish();
        let text = made.stdout.lock().unwrap().clone();
        let at = text.find("ed25519-sha256-v1:").unwrap();
        text[at..].split_whitespace().next().unwrap().to_owned()
    });

    let ttl = TTL.as_millis().to_string();
    let common = [
        "pilot",
        "--replace-clipboard",
        "--status-json",
        "--windows-session-idle",
        "--relay",
        &address,
        "--relay-ca",
        "relay.pem",
        "--ttl-ms",
        &ttl,
        "--seconds",
        "600",
        "--max-drift-ppm",
        "1000",
        "--clock-granularity-ms",
        "1",
    ];
    let room = "1".repeat(64);

    // ---- Fresh signed offers, fingerprints confirmed on both sides.
    step("signed-offers: startup with text already on both clipboards");
    f.seed("a", "before-a");
    f.seed("b", "before-b");
    // Two different texts at once: the stations really have separate clipboards.
    f.holds("a", "before-a", "station isolation");
    f.holds("b", "before-b", "station isolation");
    let pilot = |name: &str, i: usize, extra: &[&str]| {
        let side = ["a", "b"][i];
        let idle = format!("idle-{side}");
        let pause = format!("pause-{side}");
        let mut arguments = common.to_vec();
        arguments.extend(["--identity-profile", &profiles[i]]);
        arguments.extend(["--idle-file", &idle, "--pause-file", &pause]);
        arguments.extend(extra);
        f.start(name, side, &arguments)
    };
    let offers = |name: &str, i: usize| {
        let side = ["a", "b"][i];
        let offer = format!("{side}.offer");
        let received = format!("{side}.received");
        pilot(
            name,
            i,
            &[
                "--room",
                &room,
                "--side",
                side,
                "--offer",
                &offer,
                "--peer-offer",
                &received,
            ],
        )
    };
    let mut a = offers("offers pilot a", 0);
    let mut b = offers("offers pilot b", 1);
    a.line("Own PUBLIC signed offer saved.");
    b.line("Own PUBLIC signed offer saved.");
    for (from, to) in [("a", "b"), ("b", "a")] {
        let part = root.join("transfer.part");
        std::fs::copy(root.join(format!("{from}.offer")), &part).unwrap();
        std::fs::rename(part, root.join(format!("{to}.received"))).unwrap();
    }
    a.answer(&fingerprints[1]);
    b.answer(&fingerprints[0]);
    a.reached("ready", 1);
    b.reached("ready", 1);
    gate_was_active(&a);
    gate_was_active(&b);
    thread::sleep(SETTLE);
    f.holds("a", "before-a", "startup text of the peer");
    f.holds("b", "before-b", "startup text of the peer");
    totals(&a, 0, 0, 0);
    totals(&b, 0, 0, 0);

    step("signed-offers: copies in both directions");
    copy(&f, "first", ("a", &a), ("b", &b));
    copy(&f, "second", ("b", &b), ("a", &a));
    thread::sleep(SETTLE);
    f.set("pause-a");
    a.finish();
    b.finish();
    assert_eq!(
        (a.state().as_str(), b.state().as_str()),
        ("paused", "ended")
    );
    totals(&a, 1, 1, 1);
    totals(&b, 1, 1, 1);
    f.clear("pause-a");

    // ---- Saved peers: the approved device keys and no offers.
    step("saved-peers: approve from the signed offers");
    for (i, profile) in profiles.iter().enumerate() {
        let other = 1 - i;
        let side = ["a", "b"][other];
        let offer = format!("{side}.offer");
        let mut trust = f.start(
            "peer trust",
            "a",
            &[
                "peer",
                "trust",
                "--profile",
                profile,
                "--name",
                "remote",
                "--room",
                &room,
                "--side",
                side,
                "--offer",
                &offer,
            ],
        );
        trust.answer(&fingerprints[other]);
        trust.finish();
    }
    let approved = |name: &str, i: usize| {
        let mut process = pilot(
            name,
            i,
            &["--approved-pair", "--peer-name", "remote", "--reconnect"],
        );
        // Neither a prompt nor an exchanged file.
        process.stdin = None;
        process
    };

    step("approved-pair: startup with side a Idle");
    f.seed("a", "before-a");
    f.seed("b", "before-b");
    f.set("idle-a");
    let mut a = approved("pilot a", 0);
    let b = approved("pilot b", 1);
    a.line("SAVED PEER VERIFIED:");
    b.line("SAVED PEER VERIFIED:");
    a.reached("idle", 1);
    b.reached("ready", 1);
    assert_eq!(a.count("ready"), 0, "an Idle start claimed readiness");
    f.clear("idle-a");
    a.reached("ready", 1);
    gate_was_active(&a);
    gate_was_active(&b);
    thread::sleep(SETTLE);
    f.holds("a", "before-a", "startup text of the peer");
    f.holds("b", "before-b", "startup text of the peer");
    totals(&a, 0, 0, 0);
    totals(&b, 0, 0, 0);

    step("copies in both directions, and the same text copied again");
    copy(&f, "first", ("a", &a), ("b", &b));
    copy(&f, "second", ("b", &b), ("a", &a));
    copy(&f, "second", ("a", &a), ("b", &b));
    // a: 2 selected, 1 applied, 2 confirmed. b: 1, 2, 1.

    step("idle: nothing is read or written, and the buffered text expires");
    f.enter_idle("idle-b", &b);
    f.seed("b", "before-b");
    f.seed("a", "first");
    b.reached("peer_buffered_idle", 1);
    f.holds("b", "before-b", "an Idle pilot wrote the clipboard");
    f.holds("a", "first", "a copy made while Idle was sent");
    a.reached("local_event_expired", 1);
    thread::sleep(SETTLE);
    f.leave_idle("idle-b", &b);
    thread::sleep(SETTLE);
    f.holds("b", "before-b", "an expired buffered text was applied");
    f.holds("a", "first", "a copy made while Idle was replayed");
    totals(&b, 1, 2, 1);
    copy(&f, "second", ("b", &b), ("a", &a));
    // a: 3, 2, 2. b: 2, 2, 2.

    step("idle: a text still valid at resume is applied once");
    f.enter_idle("idle-b", &b);
    f.seed("a", "first");
    b.reached("peer_buffered_idle", 2);
    f.holds("b", "second", "an Idle pilot wrote the clipboard");
    f.clear("idle-b");
    b.reached("local_applied", 3);
    a.reached("peer_application_confirmed", 3);
    f.holds("b", "first", "buffered text");
    // a: 4, 2, 3. b: 2, 3, 2.

    step("reconnect: a copy made while the relay is away is delivered");
    let outage = |relay: &mut relay::Process, a: &Process, b: &Process, number: usize| {
        relay.child.kill().unwrap();
        relay.child.wait().unwrap();
        a.reached("disconnected", number);
        b.reached("disconnected", number);
    };
    let resumed = |a: &Process, b: &Process| {
        for process in [a, b] {
            process.until("ready again", |process| process.state() == "ready");
        }
    };
    outage(&mut relay, &a, &b, 1);
    f.seed("a", "second");
    a.reached("local_copy_selected", 5);
    relay = restart_relay();
    b.reached("local_applied", 4);
    a.reached("peer_application_confirmed", 4);
    f.holds("b", "second", "copy made during the outage");
    resumed(&a, &b);
    // a: 5, 2, 4. b: 2, 4, 2.

    step("reconnect: a copy which expired during the outage is not replayed");
    outage(&mut relay, &a, &b, 2);
    let expired = a.count("local_event_expired");
    f.seed("a", "first");
    a.reached("local_copy_selected", 6);
    a.reached("local_event_expired", expired + 1);
    relay = restart_relay();
    resumed(&a, &b);
    thread::sleep(SETTLE);
    f.holds("b", "second", "expired text was replayed");
    copy(&f, "first", ("a", &a), ("b", &b));
    // a: 7, 2, 5. b: 2, 5, 2.
    totals(&a, 7, 2, 5);
    totals(&b, 2, 5, 2);

    step("saved peers: side b crashes and starts again");
    b.kill();
    a.reached("disconnected", 3);
    let expired = a.count("local_event_expired");
    f.seed("a", "second");
    a.reached("local_copy_selected", 8);
    a.reached("local_event_expired", expired + 1);
    // One more which is still valid when b returns: the new session does not get it.
    f.seed("a", "before-a");
    a.reached("local_copy_selected", 9);
    let mut b = approved("restarted pilot b", 1);
    a.reached("peer_session_replaced", 1);
    b.reached("ready", 1);
    resumed(&a, &b);
    gate_was_active(&b);
    thread::sleep(SETTLE);
    f.holds("b", "first", "text copied before the restart arrived");
    totals(&b, 0, 0, 0);
    copy(&f, "second", ("b", &b), ("a", &a));
    copy(&f, "first", ("a", &a), ("b", &b));
    // a: 10, 3, 6. b (new): 1, 1, 1.

    step("pause: a buffered text is discarded");
    f.enter_idle("idle-a", &a);
    let buffered = a.count("peer_buffered_idle");
    f.seed("b", "before-b");
    a.reached("peer_buffered_idle", buffered + 1);
    f.set("pause-a");
    a.finish();
    assert_eq!(a.state(), "paused");
    f.holds("a", "first", "Pause applied or rewrote the clipboard");

    step("pause: responsive while the relay is away");
    relay.child.kill().unwrap();
    relay.child.wait().unwrap();
    b.until("disconnected", |process| process.state() == "disconnected");
    f.set("pause-b");
    let started = Instant::now();
    b.finish();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "Pause waited for the network"
    );
    assert_eq!(b.state(), "paused");

    step("totals");
    totals(&a, 10, 3, 6);
    totals(&b, 2, 1, 1);
    println!("two-pilots: passed");
}
