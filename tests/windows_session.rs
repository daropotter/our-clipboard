#![cfg(all(windows, feature = "clipboard"))]
//! Probe of the Windows session a disposable runner provides. Opt in only there:
//! it replaces the clipboard and creates a window station (needs administrator rights).
//!
//! Output is limited to `probe.key=value` lines with values from fixed sets.
//! No user, domain or station names, session numbers, raw structures or
//! clipboard text are printed.
use our_clipboard::{clipboard::TextClipboard, session::ClipboardSession, watch::Watcher};
use std::{
    path::Path,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, GENERIC_ALL, GetLastError, HANDLE, WAIT_OBJECT_0,
    },
    System::{
        RemoteDesktop::{
            ProcessIdToSessionId, WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION,
            WTSClientProtocolType, WTSFreeMemory, WTSINFOEXW, WTSQuerySessionInformationW,
            WTSSessionInfoEx,
        },
        StationsAndDesktops::{
            CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW,
            DESKTOP_READOBJECTS, GetProcessWindowStation, GetThreadDesktop,
            GetUserObjectInformationW, HDESK, HWINSTA, OpenInputDesktop, SetProcessWindowStation,
            UOI_FLAGS, UOI_NAME, USEROBJECTFLAGS,
        },
        Threading::{
            CreateProcessW, DETACHED_PROCESS, GetCurrentThreadId, GetExitCodeProcess,
            PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess,
            WaitForSingleObject,
        },
    },
    UI::WindowsAndMessaging::{CWF_CREATE_ONLY, WSF_VISIBLE},
};

const PARENT_TEXT: &str = "Our Clipboard synthetic probe: first station 🦀";
const CHILD_TEXT: &str = "Our Clipboard synthetic probe: second station ż";
const APPLIED_TEXT: &str = "Our Clipboard synthetic probe: applied";
const CONFIG: &str = "station-probe.cfg";
const RESULT: &str = "child-result.txt";
const READY: &str = "child-ready";
const GO: &str = "parent-go";
const DESKTOP: &str = "probe";

fn fact(key: &str, value: &str) {
    println!("probe.{key}={value}");
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn object_name(object: HANDLE) -> Option<String> {
    let mut name = [0u16; 256];
    let mut needed = 0;
    // SAFETY: the buffer and its byte length describe the same writable array.
    let ok = unsafe {
        GetUserObjectInformationW(
            object,
            UOI_NAME,
            name.as_mut_ptr().cast(),
            size_of_val(&name) as u32,
            &mut needed,
        )
    };
    let end = name.iter().position(|&unit| unit == 0)?;
    (ok != 0).then(|| String::from_utf16_lossy(&name[..end]))
}

fn station_kind() -> &'static str {
    let mut flags = USEROBJECTFLAGS::default();
    let mut needed = 0;
    // SAFETY: the station pseudo-handle is owned by the process; the buffer matches UOI_FLAGS.
    let ok = unsafe {
        GetUserObjectInformationW(
            GetProcessWindowStation(),
            UOI_FLAGS,
            (&raw mut flags).cast(),
            size_of::<USEROBJECTFLAGS>() as u32,
            &mut needed,
        )
    };
    match ok {
        0 => "query_failed",
        _ if flags.dwFlags & WSF_VISIBLE as u32 != 0 => "interactive",
        _ => "non_interactive",
    }
}

fn desktop_class(desktop: HDESK) -> &'static str {
    match object_name(desktop) {
        None => "query_failed",
        Some(name) if name.eq_ignore_ascii_case("Default") => "default",
        Some(name) if name.eq_ignore_ascii_case("Winlogon") => "winlogon",
        Some(_) => "other",
    }
}

fn own_session_id() -> Option<u32> {
    let mut session = 0;
    // SAFETY: valid output pointer.
    (unsafe { ProcessIdToSessionId(std::process::id(), &mut session) } != 0).then_some(session)
}

fn input_desktop() -> (&'static str, &'static str) {
    // SAFETY: a successful handle is closed below; the desktop is not switched.
    let desktop = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
    if desktop.is_null() {
        // SAFETY: read immediately after the failed call.
        let error = unsafe { GetLastError() };
        let outcome = if error == ERROR_ACCESS_DENIED {
            "access_denied"
        } else {
            "failed_other"
        };
        return (outcome, "not_available");
    }
    let class = desktop_class(desktop);
    // SAFETY: opened above and not used afterwards.
    unsafe { CloseDesktop(desktop) };
    ("opened", class)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SessionSample {
    session_id: u32,
    state: i32,
    flags: i32,
}

/// Copies the three non-identifying fields; names in the structure are never read out.
fn session_sample() -> Result<SessionSample, &'static str> {
    let mut buffer = null_mut();
    let mut bytes = 0;
    // SAFETY: valid output pointers; a returned buffer is freed on every path below.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut buffer,
            &mut bytes,
        )
    };
    if ok == 0 {
        return Err("call_failed");
    }
    if buffer.is_null() {
        return Err("null_buffer");
    }
    let result = if (bytes as usize) < size_of::<WTSINFOEXW>() {
        Err("short_buffer")
    } else {
        // SAFETY: the returned length covers the whole structure.
        let info = unsafe { buffer.cast::<WTSINFOEXW>().read_unaligned() };
        if info.Level != 1 {
            Err("unexpected_level")
        } else {
            // SAFETY: level 1 selects this union member.
            let level = unsafe { info.Data.WTSInfoExLevel1 };
            Ok(SessionSample {
                session_id: level.SessionId,
                state: level.SessionState,
                flags: level.SessionFlags,
            })
        }
    };
    // SAFETY: allocated by WTSQuerySessionInformationW and not used afterwards.
    unsafe { WTSFreeMemory(buffer.cast()) };
    result
}

fn connect_state(state: i32) -> &'static str {
    [
        "active",
        "connected",
        "connect_query",
        "shadow",
        "disconnected",
        "idle",
        "listen",
        "reset",
        "down",
        "init",
    ]
    .get(state as usize)
    .copied()
    .unwrap_or("unrecognised")
}

fn lock_flags(flags: i32) -> &'static str {
    // Exact comparisons: a bit test would read the unknown value as unlocked.
    match flags {
        0 => "locked",
        1 => "unlocked",
        -1 => "unknown",
        _ => "unrecognised",
    }
}

fn client_protocol() -> &'static str {
    let mut buffer = null_mut();
    let mut bytes = 0;
    // SAFETY: valid output pointers; a returned buffer is freed below.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSClientProtocolType,
            &mut buffer,
            &mut bytes,
        )
    };
    if ok == 0 || buffer.is_null() {
        return "query_failed";
    }
    let value = (bytes as usize >= size_of::<u16>())
        // SAFETY: the returned length covers one u16.
        .then(|| unsafe { buffer.read_unaligned() });
    // SAFETY: allocated by WTSQuerySessionInformationW and not used afterwards.
    unsafe { WTSFreeMemory(buffer.cast()) };
    match value {
        Some(0) => "console",
        Some(1) => "ica",
        Some(2) => "rdp",
        Some(_) => "unrecognised",
        None => "short_buffer",
    }
}

#[test]
#[ignore = "records facts about the session of a disposable Windows runner"]
fn session_facts() {
    println!();
    let station = station_kind();
    fact("station", station);
    // SAFETY: the thread desktop handle is borrowed and must not be closed.
    let thread_desktop = unsafe { GetThreadDesktop(GetCurrentThreadId()) };
    fact("thread_desktop", desktop_class(thread_desktop));
    let session = own_session_id();
    fact(
        "session_id",
        match session {
            None => "query_failed",
            Some(0) => "zero",
            Some(_) => "non_zero",
        },
    );
    let (input, input_class) = input_desktop();
    fact("open_input_desktop", input);
    fact("input_desktop", input_class);
    fact("wts_client_protocol", client_protocol());

    let first = session_sample();
    std::thread::sleep(Duration::from_millis(100));
    let second = session_sample();
    match first {
        Err(category) => fact("wts_session_info", category),
        Ok(sample) => {
            fact("wts_session_info", "ok");
            fact("wts_connect_state", connect_state(sample.state));
            fact("wts_session_flags", lock_flags(sample.flags));
            fact(
                "wts_session_id",
                if Some(sample.session_id) == session {
                    "matches_process"
                } else {
                    "differs_from_process"
                },
            );
        }
    }
    fact(
        "wts_two_reads_100ms",
        if first == second { "same" } else { "different" },
    );

    // Later work relies on these queries. The reported values are observations.
    assert_ne!(station, "query_failed");
    assert!(session.is_some(), "process session id unavailable");
    assert!(first.is_ok(), "session information query failed");
}

fn read_class(clipboard: &mut TextClipboard) -> &'static str {
    match clipboard.get_text() {
        Ok(text) if text == PARENT_TEXT => "first_station_text",
        Ok(text) if text == CHILD_TEXT => "second_station_text",
        Ok(_) => "other_text",
        Err(error) if error == our_clipboard::text::TextError::Empty.message() => "empty",
        Err(_) => "read_failed",
    }
}

fn drain(watcher: &mut Watcher) -> Result<(), &'static str> {
    while watcher.wait(Duration::from_millis(300))? {}
    Ok(())
}

fn notified(watcher: &mut Watcher, timeout: Duration) -> &'static str {
    match watcher.wait(timeout) {
        Ok(true) => "notified",
        Ok(false) => "silent",
        Err(_) => "listener_failed",
    }
}

fn wait_for(path: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while !path.exists() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// The production session adapter: a received write must land and must not echo.
fn session_adapter(clipboard: &mut TextClipboard) -> &'static str {
    let Ok(mut session) = ClipboardSession::new() else {
        return "unavailable";
    };
    if session.apply_received_text(APPLIED_TEXT).is_err() {
        return "apply_failed";
    }
    if !matches!(clipboard.get_text(), Ok(text) if text == APPLIED_TEXT) {
        return "apply_not_visible";
    }
    if !matches!(
        session.next_local_text(Duration::from_millis(300)),
        Ok(None)
    ) {
        return "own_write_echoed";
    }
    if clipboard.set_text(CHILD_TEXT).is_err() {
        return "write_failed";
    }
    match session.next_local_text(Duration::from_secs(2)) {
        Ok(Some(text)) if text == CHILD_TEXT => "works",
        _ => "local_copy_missed",
    }
}

/// Runs inside the second station. Reports through a file: it has no standard handles.
fn child(expected_station: &str) {
    let mut report = String::new();
    let mut note = |key: &str, value: &str| {
        report.push_str(&format!("{key}={value}\n"));
        // Rewritten on every step, so a hang or crash keeps what was learned.
        let _ = std::fs::write(RESULT, &report);
    };
    // SAFETY: the pseudo-handle is borrowed for the duration of the call.
    let station = object_name(unsafe { GetProcessWindowStation() });
    if station.as_deref() != Some(expected_station) {
        note("child_attach", "wrong_station");
        return;
    }
    note("child_attach", "ok");
    note("child_station", station_kind());
    let Ok(mut clipboard) = TextClipboard::new() else {
        note("child_clipboard", "unavailable");
        return;
    };
    note("child_initial_read", read_class(&mut clipboard));
    let mut watcher = Watcher::new().ok();
    note(
        "child_listener_start",
        if watcher.is_some() { "ok" } else { "failed" },
    );
    if clipboard.set_text(CHILD_TEXT).is_err() {
        note("child_clipboard", "write_failed");
        return;
    }
    note("child_clipboard", "ok");
    note("child_read_own", read_class(&mut clipboard));
    if let Some(watcher) = &mut watcher {
        note(
            "child_listener_own_write",
            notified(watcher, Duration::from_secs(2)),
        );
        if drain(watcher).is_err() {
            note("child_listener_drain", "failed");
        }
    }
    if std::fs::write(READY, []).is_err() || !wait_for(Path::new(GO), Duration::from_secs(20)) {
        note("child_handshake", "failed");
        return;
    }
    // The first station has written twice since this station was last changed.
    if let Some(watcher) = &mut watcher {
        note(
            "child_listener_on_first_station_write",
            notified(watcher, Duration::from_secs(1)),
        );
    }
    note(
        "child_read_after_first_station_write",
        read_class(&mut clipboard),
    );
    note("child_session_adapter", session_adapter(&mut clipboard));
    note("child_done", "yes");
}

#[test]
#[ignore = "helper for the window station isolation experiment"]
fn station_child() {
    // Only the parent creates this file, in the temporary directory it starts the child in.
    if let Ok(station) = std::fs::read_to_string(CONFIG) {
        child(&station);
    }
}

struct Station(HWINSTA, HDESK);
impl Drop for Station {
    fn drop(&mut self) {
        // SAFETY: both handles were created by this value and are not the process's current ones.
        unsafe {
            if !self.1.is_null() {
                CloseDesktop(self.1);
            }
            CloseWindowStation(self.0);
        }
    }
}

fn create_station(name: &str) -> Result<Station, (&'static str, &'static str)> {
    let failure = |step| {
        // SAFETY: called immediately after the failed call.
        let error = unsafe { GetLastError() };
        let category = if error == ERROR_ACCESS_DENIED {
            "access_denied"
        } else {
            "failed_other"
        };
        (step, category)
    };
    let station_name = wide(name);
    // SAFETY: terminated name, default security.
    let station = unsafe {
        CreateWindowStationW(station_name.as_ptr(), CWF_CREATE_ONLY, GENERIC_ALL, null())
    };
    if station.is_null() {
        return Err(failure("station_create"));
    }
    let mut owned = Station(station, null_mut());
    // A desktop can only be created in the process's current station.
    // SAFETY: the original station is restored before returning; tests run on one thread.
    let original = unsafe { GetProcessWindowStation() };
    if unsafe { SetProcessWindowStation(station) } == 0 {
        return Err(failure("station_select"));
    }
    let desktop_name = wide(DESKTOP);
    // SAFETY: terminated name, no device or mode, default security.
    owned.1 = unsafe {
        CreateDesktopW(
            desktop_name.as_ptr(),
            null(),
            null(),
            0,
            GENERIC_ALL,
            null(),
        )
    };
    let desktop_failure = owned.1.is_null().then(|| failure("desktop_create"));
    // SAFETY: restores the handle obtained above.
    assert!(
        unsafe { SetProcessWindowStation(original) } != 0,
        "original window station could not be restored"
    );
    match desktop_failure {
        Some(error) => Err(error),
        None => Ok(owned),
    }
}

struct Child(PROCESS_INFORMATION);
impl Child {
    fn spawn(station: &str, directory: &Path) -> Option<Self> {
        let executable = std::env::current_exe().unwrap();
        let executable = executable.to_str()?;
        let application = wide(executable);
        let mut command = wide(&format!(
            "\"{executable}\" --ignored --exact station_child --test-threads=1"
        ));
        let directory = wide(directory.to_str()?);
        let mut desktop = wide(&format!("{station}\\{DESKTOP}"));
        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            lpDesktop: desktop.as_mut_ptr(),
            // Null standard handles: nothing is inherited from the parent's station.
            dwFlags: STARTF_USESTDHANDLES,
            ..Default::default()
        };
        let mut process = PROCESS_INFORMATION::default();
        // SAFETY: all strings are terminated and outlive the call; no handles are inherited.
        let ok = unsafe {
            CreateProcessW(
                application.as_ptr(),
                command.as_mut_ptr(),
                null(),
                null(),
                0,
                DETACHED_PROCESS,
                null(),
                directory.as_ptr(),
                &startup,
                &mut process,
            )
        };
        (ok != 0).then_some(Self(process))
    }

    fn exited(&self, timeout: Duration) -> bool {
        // SAFETY: the process handle is owned by this value.
        unsafe { WaitForSingleObject(self.0.hProcess, timeout.as_millis() as u32) == WAIT_OBJECT_0 }
    }

    fn exit_class(&self) -> &'static str {
        let mut code = 0;
        // SAFETY: owned handle and valid output pointer.
        if unsafe { GetExitCodeProcess(self.0.hProcess, &mut code) } == 0 {
            return "unknown";
        }
        match code {
            0 => "success",
            0xC000_0142 => "dll_init_failed",
            101 => "panicked",
            _ => "failed_other",
        }
    }
}
impl Drop for Child {
    fn drop(&mut self) {
        // SAFETY: only the child started above is terminated; both handles are owned.
        unsafe {
            if !self.exited(Duration::ZERO) {
                TerminateProcess(self.0.hProcess, 1);
            }
            CloseHandle(self.0.hThread);
            CloseHandle(self.0.hProcess);
        }
    }
}

#[test]
#[ignore = "replaces the clipboard and creates a window station; disposable runner only"]
fn two_window_stations_have_separate_clipboards() {
    println!();
    let mut clipboard = TextClipboard::new().expect("clipboard backend unavailable");
    let mut early = Watcher::new().expect("clipboard listener unavailable");
    drain(&mut early).expect("clipboard listener failed");

    let name = format!("our-clipboard-probe-{}", std::process::id());
    let _station = match create_station(&name) {
        Ok(station) => station,
        Err((step, category)) => {
            fact(step, category);
            fact("isolation", "not_tested");
            panic!("the second window station could not be set up");
        }
    };
    fact("station_create", "ok");
    fact("desktop_create", "ok");

    // Creating the desktop switched this process to the new station and back.
    clipboard
        .set_text(PARENT_TEXT)
        .expect("clipboard write failed");
    fact(
        "listener_kept_across_station_switch",
        notified(&mut early, Duration::from_secs(2)),
    );
    drop(early);
    // Observe with a listener registered after the switch.
    let mut watcher = Watcher::new().expect("clipboard listener unavailable");
    drain(&mut watcher).expect("clipboard listener failed");

    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join(CONFIG), &name).unwrap();
    let Some(child) = Child::spawn(&name, directory.path()) else {
        fact("child_start", "failed");
        fact("isolation", "not_tested");
        panic!("no process could be started in the second window station");
    };
    fact("child_start", "ok");

    let ready = directory.path().join(READY);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !ready.exists() && !child.exited(Duration::from_millis(20)) && Instant::now() < deadline {
    }

    let mut first_read = None;
    let mut first_listener = None;
    let mut own_listener = None;
    if ready.exists() {
        // The second station has written by now; this one must be untouched.
        first_listener = Some(notified(&mut watcher, Duration::from_secs(1)));
        first_read = Some(read_class(&mut clipboard));
        // Positive control, and a write the second station must not observe.
        clipboard
            .set_text(PARENT_TEXT)
            .expect("clipboard write failed");
        own_listener = Some(notified(&mut watcher, Duration::from_secs(2)));
        std::fs::write(directory.path().join(GO), []).unwrap();
    }
    if !child.exited(Duration::from_secs(30)) {
        fact("child_exit", "timed_out");
    } else {
        fact("child_exit", child.exit_class());
    }
    drop(child);

    let report = std::fs::read_to_string(directory.path().join(RESULT)).unwrap_or_default();
    for line in report.lines() {
        println!("probe.{line}");
    }
    let observed = |key: &str| {
        report
            .lines()
            .filter_map(|line| line.split_once('='))
            .find_map(|(found, value)| (found == key).then_some(value))
    };
    if let Some(value) = own_listener {
        fact("first_listener_own_write", value);
    }
    if let Some(value) = first_listener {
        fact("first_listener_on_second_station_write", value);
    }
    if let Some(value) = first_read {
        fact("first_read_after_second_station_write", value);
    }

    let complete = observed("child_done") == Some("yes");
    fact("isolation", if complete { "tested" } else { "not_tested" });

    // Everything above is printed first. Observed on the hosted runner and required
    // from now on, because a second production client there depends on it.
    assert!(complete, "the second station did not finish the experiment");
    for (key, expected) in [
        ("child_initial_read", "empty"),
        ("child_read_own", "second_station_text"),
        ("child_listener_own_write", "notified"),
        ("child_listener_on_first_station_write", "silent"),
        (
            "child_read_after_first_station_write",
            "second_station_text",
        ),
        ("child_session_adapter", "works"),
    ] {
        assert_eq!(observed(key), Some(expected), "{key}");
    }
    assert_eq!(first_listener, Some("silent"));
    assert_eq!(first_read, Some("first_station_text"));
    // Without this the silence above would prove nothing.
    assert_eq!(own_listener, Some("notified"));
}
