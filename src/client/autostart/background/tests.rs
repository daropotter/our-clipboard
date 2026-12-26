use super::*;
use crate::membership::store::tests::serial;
use std::cell::Cell;

const CHILD: &str = "OUR_CLIPBOARD_TEST_AUTOSTART_CHILD";
/// Not a test by itself: the client which the others start.
#[test]
fn child() {
    match std::env::var(CHILD).as_deref() {
        Ok("panic") => std::process::exit(101),
        #[cfg(unix)]
        Ok("killed") => {
            let own = rustix::process::getpid();
            rustix::process::kill_process(own, rustix::process::Signal::KILL).unwrap();
        }
        Ok(code) => {
            println!("written to stdout");
            eprintln!("written to stderr");
            eprint!("no line end");
            std::process::exit(code.parse().unwrap());
        }
        Err(_) => {}
    }
}
/// Its process briefly inherits the locks of other tests, so whoever runs it has to be [`serial`].
fn client(behaviour: &str) -> impl Fn() -> Command {
    move || {
        let mut command = Command::new(std::env::current_exe().unwrap());
        let name = "client::autostart::background::tests::child";
        command
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, behaviour);
        command
    }
}
fn profile() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    crate::private::restrict(root.path()).unwrap();
    root
}
fn read(root: &tempfile::TempDir) -> String {
    std::fs::read_to_string(root.path().join(LOG)).unwrap()
}
#[test]
fn a_client_which_ends_by_itself_is_not_started_again() {
    let _serial = serial();
    for (behaviour, good) in [("0", true), ("2", false)] {
        let root = profile();
        let mut log = Log::open(root.path(), MAX_LOG).unwrap();
        let ended = supervise(&mut log, client(behaviour), |_| panic!("started again"));
        assert_eq!(ended.is_ok(), good);
        let text = read(&root);
        for line in [
            "written to stdout\n",
            "written to stderr\n",
            "no line end\n",
        ] {
            assert_eq!(text.matches(line).count(), 1, "{text}");
        }
        assert_eq!(text.matches("--- client started").count(), 1);
        assert!(text.lines().all(|l| l.as_bytes()[19] == b'Z'), "{text}");
    }
}
#[test]
fn a_crash_is_followed_by_few_and_slow_starts() {
    let _serial = serial();
    for behaviour in ["panic", if cfg!(unix) { "killed" } else { "panic" }] {
        let (root, waits) = (profile(), Cell::new(0));
        let mut log = Log::open(root.path(), MAX_LOG).unwrap();
        let wait = |time| {
            assert_eq!(time, Duration::from_secs(60));
            waits.set(waits.get() + 1);
            true
        };
        assert!(supervise(&mut log, client(behaviour), wait).is_err());
        assert_eq!(waits.get(), 3);
        let text = read(&root);
        assert_eq!(text.matches("--- client started").count(), 4);
        assert!(text.contains("too many crashes"));
    }
    // Once the entry is removed, nothing is started again.
    let root = profile();
    let mut log = Log::open(root.path(), MAX_LOG).unwrap();
    assert!(supervise(&mut log, client("panic"), |_| false).is_err());
    assert_eq!(read(&root).matches("--- client started").count(), 1);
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
fn a_new_file_which_cannot_be_made_leaves_the_log_in_its_place() {
    let root = profile();
    let mut log = Log::open(root.path(), 200).unwrap();
    log.line("before");
    log.turn(|_| Err(std::io::ErrorKind::StorageFull.into()));
    log.line("after");
    let text = read(&root);
    assert!(
        text.ends_with("Z after\n") && text.lines().count() == 1,
        "{text}"
    );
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
    // Access violation, abort; Ctrl+C and logout, Task Manager, an error of the client.
    for (code, crash) in [
        (0xC000_0005_u32, true),
        (0xC000_0409, true),
        (0xC000_013A, false),
        (1, false),
        (2, false),
    ] {
        assert_eq!(exception(code as i32), crash, "{code:#x}");
    }
}
