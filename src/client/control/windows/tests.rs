use super::*;
use crate::{client::control::wire::Status, transport::pilot::host::State};

/// Only temporary private directories, never a real profile.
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
/// A caller which talks to the pipe directly, including malformed and slow requests.
struct Raw {
    handle: OwnedHandle,
    event: WaitEvent,
}
impl Raw {
    fn open(directory: &Path) -> Self {
        let name = pipe_name(directory).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        let handle = loop {
            match open_pipe(&name) {
                Ok(handle) => break handle,
                Err(error)
                    if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                        && Instant::now() < until =>
                {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("pipe not opened: {error}"),
            }
        };
        Self {
            handle,
            event: WaitEvent::new().unwrap(),
        }
    }
    fn write(&self, bytes: &[u8], deadline: Instant) -> io::Result<()> {
        write_all(self.handle.as_raw_handle(), &self.event, bytes, deadline)
    }
    fn read(&self, limit: usize, deadline: Instant) -> io::Result<Vec<u8>> {
        read_line(self.handle.as_raw_handle(), &self.event, limit, deadline)
    }
}

#[test]
fn a_private_pipe_serves_the_status_until_the_client_ends() {
    let directory = profile();
    assert_eq!(
        call(directory.path(), Request::Status),
        Err(CallError::NotRunning)
    );
    let control = Control::default();
    let endpoint = Endpoint::open(directory.path(), control.clone()).unwrap();
    let metadata = fs::symlink_metadata(directory.path().join(LOCK)).unwrap();
    assert!(metadata.is_file());
    assert_eq!(status(directory.path()).state, State::Starting);
    control.publish(State::Backoff, Some(250));
    let backoff = status(directory.path());
    assert_eq!(
        (backoff.state, backoff.retry_in_ms, backoff.last_error),
        (State::Backoff, Some(250), Some(State::Backoff))
    );
    drop(endpoint);
    assert_eq!(
        call(directory.path(), Request::Status),
        Err(CallError::NotRunning)
    );
}
#[test]
fn a_profile_has_one_client() {
    let directory = profile();
    let first = open(directory.path()).unwrap();
    assert_eq!(open(directory.path()).err(), Some(IN_USE));
    assert_eq!(status(directory.path()).state, State::Starting);
    drop(first);
    open(directory.path()).unwrap();
}
#[test]
fn a_served_pipe_is_not_taken_over() {
    let directory = profile();
    let name = pipe_name(directory.path()).unwrap();
    let held = create_pipe(&name).unwrap();
    assert_eq!(open(directory.path()).err(), Some(FAILED));
    drop(held);
    open(directory.path()).unwrap();
}
#[test]
fn an_open_or_missing_directory_is_refused() {
    let opened = tempfile::tempdir().unwrap();
    assert_eq!(open(opened.path()).err(), Some(DIRECTORY));
    assert!(matches!(
        call(opened.path(), Request::Status),
        Err(CallError::Failed(_))
    ));
    let directory = profile();
    let missing = directory.path().join("missing");
    assert_eq!(
        call(&missing, Request::Status),
        Err(CallError::Failed(MISSING))
    );
    assert_eq!(open(&missing).err(), Some(DIRECTORY));
}
#[test]
fn commands_change_the_shared_state() {
    let directory = profile();
    let control = Control::default();
    let _endpoint = Endpoint::open(directory.path(), control.clone()).unwrap();
    let pause = call(directory.path(), Request::Pause).unwrap();
    let Answer::Ok { status } = pause else {
        panic!("pause was refused");
    };
    assert_eq!(status.requested, super::super::wire::Wanted::Pause);
    assert_eq!(control.interruption(), Some(State::Paused));
    let stop = call(directory.path(), Request::Stop).unwrap();
    let Answer::Ok { status } = stop else {
        panic!("stop was refused");
    };
    assert_eq!(status.requested, super::super::wire::Wanted::Stop);
    assert_eq!(control.interruption(), Some(State::Ended));
    let refused = call(directory.path(), Request::Resume).unwrap();
    assert_eq!(
        refused,
        Answer::Refused {
            reason: Reason::Stopping
        }
    );
}
#[test]
fn processes_of_this_user_are_recognized() {
    assert!(crate::private::process_belongs_to_current_user(std::process::id()).unwrap());
    assert!(!crate::private::process_belongs_to_current_user(0).unwrap());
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
        let raw = Raw::open(directory.path());
        let deadline = Instant::now() + Duration::from_secs(10);
        raw.write(&request, deadline).unwrap();
        let answer: serde_json::Value =
            serde_json::from_slice(&raw.read(MAX_ANSWER, deadline).unwrap()).unwrap();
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
    let started = Instant::now();
    let silent = Raw::open(directory.path());
    let read = silent.read(MAX_ANSWER, Instant::now() + Duration::from_secs(10));
    assert!(read.is_err(), "a silent caller was answered");
    assert!(started.elapsed() >= CONNECTION);
    drop(silent);
    status(directory.path());

    let trickling = Raw::open(directory.path());
    let started = Instant::now();
    loop {
        let deadline = Instant::now() + Duration::from_secs(10);
        if trickling.write(b" ", deadline).is_err() {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(10), "never cut off");
        thread::sleep(Duration::from_millis(20));
    }
    assert!(started.elapsed() >= CONNECTION);
    drop(trickling);
    status(directory.path());
}
#[test]
fn a_caller_waits_for_a_busy_pipe_and_is_then_served() {
    let directory = profile();
    let _endpoint = open(directory.path()).unwrap();
    let busy = Raw::open(directory.path());
    let path = directory.path().to_path_buf();
    let started = Instant::now();
    let asking = thread::spawn(move || call(&path, Request::Status));
    thread::sleep(Duration::from_millis(100));
    drop(busy);
    let answer = asking.join().unwrap().unwrap();
    assert!(matches!(answer, Answer::Ok { .. }));
    assert!(
        started.elapsed() >= Duration::from_millis(50),
        "the busy pipe was not waited for"
    );
    assert!(started.elapsed() < CALL);
    status(directory.path());
}
#[test]
fn a_caller_gives_up_on_a_busy_pipe_within_its_deadline() {
    let directory = profile();
    let name = pipe_name(directory.path()).unwrap();
    let _held = create_pipe(&name).unwrap();
    let _client = Raw::open(directory.path());
    let started = Instant::now();
    assert_eq!(
        call(directory.path(), Request::Status),
        Err(CallError::Failed(NO_ANSWER))
    );
    let waited = started.elapsed();
    assert!(waited >= CALL, "{waited:?}");
    assert!(waited < CALL + Duration::from_secs(2), "{waited:?}");
}
/// A client whose pipe cannot be reached still runs, and must not be reported as absent.
#[test]
fn a_client_which_cannot_be_reached_is_not_reported_as_absent() {
    let directory = profile();
    let lock = claim(directory.path()).unwrap();
    assert!(matches!(
        call(directory.path(), Request::Status),
        Err(CallError::Failed(_))
    ));
    drop(lock);
    assert_eq!(
        call(directory.path(), Request::Status),
        Err(CallError::NotRunning)
    );
}
/// Commands which look for a client never keep one from starting.
#[test]
fn a_start_outlasts_the_short_locks_of_commands() {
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
