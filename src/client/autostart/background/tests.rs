use super::*;
use crate::membership::store::tests::serial;
use std::cell::Cell;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
#[cfg(windows)]
use std::os::windows::process::ExitStatusExt;

const CHILD: &str = "OUR_CLIPBOARD_TEST_AUTOSTART_CHILD";
/// Not a test by itself: the client which the next one starts.
#[test]
fn child() {
    if std::env::var_os(CHILD).is_some() {
        println!("written to stdout");
        eprintln!("written to stderr");
        eprint!("no line end");
        std::process::exit(7);
    }
}
#[test]
fn the_output_and_the_end_of_a_client_are_in_the_log() {
    // Its process briefly inherits the locks of other tests. So only this test starts one.
    let _serial = serial();
    let root = profile();
    let mut log = Log::open(root.path(), MAX_LOG).unwrap();
    let client = |log: &mut Log| {
        let mut command = Command::new(std::env::current_exe().unwrap());
        let name = "client::autostart::background::tests::child";
        command.args(["--exact", name, "--nocapture"]);
        command.env(CHILD, "1");
        watch(log, command)
    };
    let ended = supervise(&mut log, client, |_| panic!("started again"));
    assert!(ended.is_err());
    let text = read(&root);
    for line in [
        "written to stdout\n",
        "written to stderr\n",
        "no line end\n",
    ] {
        assert_eq!(text.matches(line).count(), 1, "{text}");
    }
    assert!(text.contains("--- client started\n"), "{text}");
    assert!(text.contains(": 7)\n"), "{text}");
    assert!(text.lines().all(|l| l.as_bytes()[19] == b'Z'), "{text}");
}
fn code(code: u8) -> ExitStatus {
    #[cfg(unix)]
    return ExitStatus::from_raw(i32::from(code) << 8);
    #[cfg(windows)]
    ExitStatus::from_raw(code.into())
}
fn profile() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    crate::private::restrict(root.path()).unwrap();
    root
}
fn read(root: &tempfile::TempDir) -> String {
    std::fs::read_to_string(root.path().join(LOG)).unwrap()
}
fn signals(ended: &str) -> Vec<ExitStatus> {
    #[cfg(unix)]
    let numbers = match ended {
        // `kill`, the end of the session or Ctrl+C.
        "by somebody" => vec![libc::SIGTERM, libc::SIGHUP, libc::SIGINT],
        _ => vec![libc::SIGKILL, libc::SIGSEGV, libc::SIGABRT],
    };
    #[cfg(windows)]
    let numbers = match ended {
        // Ctrl+C or the logout, the Task Manager, and `Stop-Process`.
        "by somebody" => vec![0xC000_013A, 1, u32::MAX],
        // An access violation, and an abort.
        _ => vec![0xC000_0005, 0xC000_0409],
    };
    numbers.into_iter().map(ExitStatus::from_raw).collect()
}
fn starts(root: &tempfile::TempDir) -> usize {
    read(root).matches("--- client started").count()
}
#[test]
fn a_client_which_ends_or_is_ended_is_not_started_again() {
    let ended = signals("by somebody").into_iter().map(|s| (s, false));
    let ends = [(code(0), true), (code(2), false)].into_iter().chain(ended);
    for (status, good) in ends {
        let root = profile();
        let mut log = Log::open(root.path(), MAX_LOG).unwrap();
        let wait = |_| panic!("started again after {status}");
        assert_eq!(supervise(&mut log, |_| Ok(status), wait).is_ok(), good);
        assert_eq!(starts(&root), 1);
    }
}
#[test]
fn a_crash_is_followed_by_few_and_slow_starts() {
    let crashes = [code(101)].into_iter().chain(signals("by itself"));
    for status in crashes {
        let (root, waits) = (profile(), Cell::new(0));
        let mut log = Log::open(root.path(), MAX_LOG).unwrap();
        let wait = |time| {
            assert_eq!(time, Duration::from_secs(60));
            waits.set(waits.get() + 1);
            true
        };
        assert!(supervise(&mut log, |_| Ok(status), wait).is_err());
        assert_eq!((waits.get(), starts(&root)), (3, 4), "{status}");
        assert!(read(&root).contains("too many crashes"));
    }
    // Once the entry is removed, nothing is started again.
    let root = profile();
    let mut log = Log::open(root.path(), MAX_LOG).unwrap();
    assert!(supervise(&mut log, |_| Ok(code(101)), |_| false).is_err());
    assert_eq!(starts(&root), 1);
}
#[test]
fn the_log_is_private_continued_and_bounded() {
    let root = profile();
    std::fs::write(root.path().join(OLD_LOG), "older").unwrap();
    for text in ["first", "second"] {
        Log::open(root.path(), 200).unwrap().line(text);
    }
    assert_eq!(read(&root).lines().count(), 2);
    let path = root.path().join(LOG);
    let meta = path.symlink_metadata().unwrap();
    assert!(crate::private::is_private(&path, &meta));
    let mut log = Log::open(root.path(), 200).unwrap();
    for i in 0..100 {
        log.line(&format!("line {i}"));
        let size = |name: &str| std::fs::metadata(root.path().join(name)).unwrap().len();
        assert!(size(LOG) <= 200 && size(OLD_LOG) <= 200);
    }
    assert!(read(&root).ends_with("line 99\n"));
    let old = std::fs::read_to_string(root.path().join(OLD_LOG)).unwrap();
    assert!(old.contains(" line 9") && !old.contains("older"));
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 2);
}
#[test]
fn every_line_of_the_log_begins_with_the_time() {
    let root = profile();
    // One line without an end, over several files.
    let mut log = Log::open(root.path(), 200).unwrap();
    for _ in 0..30 {
        log.write(b"0123456789");
    }
    drop(log);
    let mut log = Log::open(root.path(), 200).unwrap();
    log.line("next");
    let old = std::fs::read_to_string(root.path().join(OLD_LOG)).unwrap();
    let text = old + "\n" + &read(&root);
    assert!(text.lines().all(|l| l.as_bytes()[19] == b'Z'), "{text}");
    assert_eq!(text.lines().last().unwrap().len(), STAMP + 4, "{text}");
}
#[test]
fn a_line_after_a_failed_write_has_its_own_time() {
    for (before, lost) in [("whole\n", "lo"), ("cut", "st\n")] {
        let root = profile();
        let mut log = Log::open(root.path(), 1000).unwrap();
        log.write(before.as_bytes());
        // As on a full disk.
        let read_only = File::open(root.path().join(LOG)).unwrap();
        let file = std::mem::replace(&mut log.file, read_only);
        log.write(lost.as_bytes());
        log.file = file;
        log.write(b"after\n");
        let text = read(&root);
        let lines: Vec<_> = text.lines().map(|line| &line[STAMP - 1..]).collect();
        assert_eq!(
            lines,
            [&format!(" {}", before.trim_end()), " after"],
            "{text}"
        );
        assert_eq!(log.size, text.len() as u64);
    }
}
#[test]
fn a_new_file_which_cannot_be_made_leaves_the_log_in_its_place() {
    let root = profile();
    std::fs::write(root.path().join(OLD_LOG), "older").unwrap();
    let mut log = Log::open(root.path(), 200).unwrap();
    log.line("before");
    log.turn(|_| Err(std::io::ErrorKind::StorageFull.into()));
    log.line("after");
    let text = read(&root);
    assert!(
        text.ends_with("Z after\n") && text.lines().count() == 1,
        "{text}"
    );
    let old = std::fs::read_to_string(root.path().join(OLD_LOG)).unwrap();
    assert_eq!(old, "older");
}
#[test]
fn one_start_at_a_time_and_only_in_a_private_directory() {
    let root = profile();
    let _serial = serial();
    let _guard = lock(root.path()).unwrap();
    assert!(lock(root.path()).unwrap_err().contains("already runs"));
    assert!(lock(&root.path().join("missing")).is_err());
    std::fs::create_dir(root.path().join(LOG)).unwrap();
    assert!(Log::open(root.path(), 200).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let open = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(root.path(), open).unwrap();
        assert_eq!(lock(root.path()).unwrap_err(), NO_LOG);
    }
}
#[test]
fn times_are_utc_dates() {
    for (seconds, text) in [
        (0, "1970-01-01T00:00:00Z"),
        (951_782_399, "2000-02-28T23:59:59Z"),
        (951_782_400, "2000-02-29T00:00:00Z"),
        (1_772_323_200, "2026-03-01T00:00:00Z"),
        (1_798_291_803, "2026-12-26T13:30:03Z"),
        (4_107_542_400, "2100-03-01T00:00:00Z"),
    ] {
        assert_eq!(timestamp(UNIX_EPOCH + Duration::from_secs(seconds)), text);
    }
}
#[test]
fn exceptions_of_windows_are_crashes_and_ends_by_others_are_not() {
    // Access violation, abort; Ctrl+C and logout, Task Manager, `Stop-Process`, an error of the client.
    for (code, crash) in [
        (0xC000_0005_u32, true),
        (0xC000_0409, true),
        (0xC000_013A, false),
        (1, false),
        (u32::MAX, false),
        (2, false),
    ] {
        assert_eq!(exception(code as i32), crash, "{code:#x}");
    }
}
