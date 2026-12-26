use super::*;
use crate::{
    client::control::wire::Status, membership::store::tests::serial, transport::pilot::host::State,
};
use std::os::unix::fs::symlink;

/// Only temporary directories, never a real profile.
fn profile() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    crate::private::restrict(directory.path()).unwrap();
    directory
}
fn open(directory: &Path) -> Result<Endpoint, &'static str> {
    Endpoint::open(directory, Control::default())
}
fn status(directory: &Path) -> Status {
    match call(directory, Request::Status) {
        Ok(Answer::Ok { status }) => status,
        other => panic!("{other:?}"),
    }
}
fn raw(directory: &Path) -> UnixStream {
    let stream = UnixStream::connect(directory.join(SOCKET)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
}
/// What the endpoint sends until it closes the connection.
fn rest(mut stream: &UnixStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    // A connection closed before everything sent on it was read may end with a reset.
    let _ = stream.read_to_end(&mut bytes);
    bytes
}

#[test]
fn a_private_socket_serves_the_status_until_the_client_ends() {
    // Whatever is closed here has to be closed at once, and a process which another test is just
    // starting inherits it for a moment. So do the other tests with this line.
    let _serial = serial();
    let directory = profile();
    let path = directory.path().join(SOCKET);
    assert_eq!(
        call(directory.path(), Request::Status),
        Err(CallError::NotRunning)
    );
    let control = Control::default();
    let endpoint = Endpoint::open(directory.path(), control.clone()).unwrap();
    let metadata = fs::symlink_metadata(&path).unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(status(directory.path()).state, State::Starting);
    control.publish(State::Backoff, Some(250));
    let backoff = status(directory.path());
    assert_eq!(
        (backoff.state, backoff.retry_in_ms, backoff.last_error),
        (State::Backoff, Some(250), Some(State::Backoff))
    );
    drop(endpoint);
    assert!(fs::symlink_metadata(&path).is_err());
    assert_eq!(
        call(directory.path(), Request::Status),
        Err(CallError::NotRunning)
    );
}
#[test]
fn a_profile_has_one_client() {
    let _serial = serial();
    let directory = profile();
    let first = open(directory.path()).unwrap();
    assert_eq!(open(directory.path()).err(), Some(IN_USE));
    assert_eq!(status(directory.path()).state, State::Starting);
    drop(first);
    open(directory.path()).unwrap();
}
#[test]
fn a_served_socket_is_not_taken_over_even_without_the_lock() {
    let directory = profile();
    let path = directory.path().join(SOCKET);
    let other = UnixListener::bind(&path).unwrap();
    assert_eq!(open(directory.path()).err(), Some(IN_USE));
    assert!(other.local_addr().is_ok() && path.symlink_metadata().is_ok());
}
#[test]
fn a_stale_socket_is_replaced() {
    let _serial = serial();
    let directory = profile();
    let path = directory.path().join(SOCKET);
    drop(UnixListener::bind(&path).unwrap());
    let stale = fs::symlink_metadata(&path).unwrap();
    assert_eq!(
        call(directory.path(), Request::Status),
        Err(CallError::NotRunning)
    );
    let _endpoint = open(directory.path()).unwrap();
    // The inode number may be used again, the time of creation not.
    let new = fs::symlink_metadata(&path).unwrap();
    assert!(!same(&stale, &new) || stale.ctime_nsec() != new.ctime_nsec());
    assert_eq!(status(directory.path()).state, State::Starting);
}
#[test]
fn links_and_other_files_at_the_path_are_refused_and_kept() {
    let elsewhere = profile();
    let live = open(elsewhere.path()).unwrap();
    let dead = elsewhere.path().join("dead");
    drop(UnixListener::bind(&dead).unwrap());
    let missing = elsewhere.path().join("missing");
    for target in [&elsewhere.path().join(SOCKET), &dead, &missing] {
        let directory = profile();
        let path = directory.path().join(SOCKET);
        symlink(target, &path).unwrap();
        assert_eq!(open(directory.path()).err(), Some(OCCUPIED));
        assert_eq!(
            call(directory.path(), Request::Status),
            Err(CallError::Failed(OCCUPIED))
        );
        assert_eq!(&fs::read_link(&path).unwrap(), target);
    }
    assert!(dead.symlink_metadata().is_ok() && missing.symlink_metadata().is_err());
    drop(live);
    let directory = profile();
    let path = directory.path().join(SOCKET);
    fs::write(&path, b"kept").unwrap();
    assert_eq!(open(directory.path()).err(), Some(OCCUPIED));
    assert_eq!(fs::read(&path).unwrap(), b"kept");
}
#[test]
fn an_open_or_linked_directory_is_refused() {
    for mode in [0o750, 0o705, 0o770, 0o777] {
        let directory = profile();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(open(directory.path()).err(), Some(DIRECTORY), "{mode:o}");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
        let asked = call(directory.path(), Request::Status);
        assert!(matches!(asked, Err(CallError::Failed(_))), "{mode:o}");
    }
    let directory = profile();
    let parent = profile();
    let link = parent.path().join("profile");
    symlink(directory.path(), &link).unwrap();
    assert_eq!(open(&link).err(), Some(DIRECTORY));
    assert!(matches!(
        call(&link, Request::Status),
        Err(CallError::Failed(_))
    ));
}
#[test]
fn a_path_which_is_too_long_is_told_and_still_has_one_client() {
    let _serial = serial();
    let parent = profile();
    let directory = parent.path().join("p".repeat(100));
    crate::private::create_directory(&directory).unwrap();
    let first = open(&directory).unwrap();
    assert!(!directory.join(SOCKET).exists());
    assert_eq!(open(&directory).err(), Some(IN_USE));
    assert_eq!(
        call(&directory, Request::Status),
        Err(CallError::Failed(TOO_LONG))
    );
    drop(first);
}
#[test]
fn another_user_gets_no_answer() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    assert_eq!(peer_user(&ours).unwrap(), user());
    (&theirs).write_all(&Request::Status.encode()).unwrap();
    let refused = answer(&ours, user() + 1, &Control::default());
    assert_eq!(refused.unwrap_err().kind(), ErrorKind::PermissionDenied);
    drop(ours);
    assert_eq!(rest(&theirs), b"");
}
#[test]
fn wrong_requests_are_refused_and_the_next_one_is_answered() {
    let directory = profile();
    let _endpoint = open(directory.path()).unwrap();
    let mut oversized = vec![b' '; MAX_REQUEST];
    oversized.extend(Request::Status.encode());
    let mut twice = Request::Status.encode();
    twice.extend(Request::Status.encode());
    for (request, reason) in [
        (oversized, "invalid_request"),
        (twice, "invalid_request"),
        (b"\n".to_vec(), "invalid_request"),
        (
            b"{\"version\":1,\"request\":\"erase\"}\n".to_vec(),
            "unknown_request",
        ),
        (
            b"{\"version\":9,\"request\":\"status\"}\n".to_vec(),
            "unsupported_version",
        ),
    ] {
        let mut stream = raw(directory.path());
        stream.write_all(&request).unwrap();
        let answer: serde_json::Value = serde_json::from_slice(&rest(&stream)).unwrap();
        assert_eq!(
            answer,
            serde_json::json!({"version":1,"result":"refused","reason":reason})
        );
    }
    status(directory.path());
}
/// Neither silence nor a byte now and then holds the endpoint longer than its deadline.
#[test]
fn slow_callers_are_cut_off() {
    let directory = profile();
    let _endpoint = open(directory.path()).unwrap();
    let silent = raw(directory.path());
    assert_eq!(rest(&silent), b"");

    let mut trickling = raw(directory.path());
    let started = Instant::now();
    while trickling.write_all(b" ").is_ok() {
        assert!(started.elapsed() < Duration::from_secs(10), "never cut off");
        thread::sleep(Duration::from_millis(20));
    }
    assert!(started.elapsed() >= CONNECTION);
    // Several at once are cut off one after another, and then a proper caller has its turn.
    let _waiting: Vec<_> = (0..4).map(|_| raw(directory.path())).collect();
    status(directory.path());
}
/// A client whose socket cannot be reached still runs, and a command must not say otherwise.
#[test]
fn a_client_which_cannot_be_reached_is_not_reported_as_absent() {
    let _serial = serial();
    let directory = profile();
    let path = directory.path().join(SOCKET);
    let endpoint = open(directory.path()).unwrap();
    fs::remove_file(&path).unwrap();
    let unreachable = |step: &str| {
        let asked = call(directory.path(), Request::Status);
        assert!(matches!(asked, Err(CallError::Failed(_))), "{step}");
    };
    unreachable("no socket");
    drop(UnixListener::bind(&path).unwrap());
    unreachable("nobody listens");
    drop(endpoint);
    assert_eq!(
        call(directory.path(), Request::Status),
        Err(CallError::NotRunning)
    );
    // Nor does a lock which cannot be asked mean that nobody holds it.
    fs::remove_file(directory.path().join(LOCK)).unwrap();
    fs::create_dir(directory.path().join(LOCK)).unwrap();
    unreachable("unusable lock");
}
/// Like a suspended client: the queue fills up, and no call may wait for longer than its limit.
#[test]
fn a_full_queue_neither_blocks_a_caller_nor_means_that_nobody_runs() {
    let directory = profile();
    let _lock = claim(directory.path()).unwrap();
    let path = directory.path().join(SOCKET);
    let listener = UnixListener::bind(&path).unwrap();
    // SAFETY: the descriptor is a bound socket and open. This only shortens its queue.
    assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 1) }, 0);
    let mut waiting = Vec::new();
    while let Ok(stream) = connect(&path) {
        waiting.push(stream);
        assert!(waiting.len() < 100, "the queue has no limit");
    }
    let started = Instant::now();
    let asked = call(directory.path(), Request::Status);
    assert!(matches!(asked, Err(CallError::Failed(_))));
    assert!(started.elapsed() < CALL);
}
/// Commands which look for a client never keep one from starting.
#[test]
fn a_start_outlasts_the_short_locks_of_commands() {
    let _serial = serial();
    let directory = profile();
    drop(open(directory.path()).unwrap());
    let lock = crate::private::open_lock(&directory.path().join(LOCK), false).unwrap();
    lock.try_lock_shared().unwrap();
    let release = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        drop(lock);
    });
    open(directory.path()).unwrap();
    release.join().unwrap();
}
