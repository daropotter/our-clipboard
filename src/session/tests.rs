//! The retry rules with injected native outcomes and a virtual clock, on every system.
use super::*;
use std::collections::VecDeque;

const CALL: Duration = Duration::from_millis(15);
/// What one native attempt may cost while it waits for the clipboard.
const ATTEMPT: Duration = Duration::from_millis(150);
/// As often as the session loop repeats a received write.
const WRITE_RETRY: Duration = Duration::from_millis(250);
const OTHER: &str = "another native failure";

struct Fake {
    now: Instant,
    changes: usize,
    /// Until then every native access is busy.
    held_until: Instant,
    content: &'static str,
    superseded: bool,
    read_error: Option<&'static str>,
    writes: VecDeque<WriteError>,
    written: Vec<String>,
}
impl Fake {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            now,
            changes: 0,
            held_until: now,
            content: "",
            superseded: false,
            read_error: None,
            writes: VecDeque::new(),
            written: Vec::new(),
        }
    }
    fn copy(&mut self, text: &'static str) {
        self.content = text;
        self.changes += 1;
    }
    fn hold(&mut self, duration: Duration) {
        self.held_until = self.now + duration;
    }
    fn attempt(&mut self) -> Result<(), &'static str> {
        if self.now < self.held_until {
            self.now += ATTEMPT;
            return Err(BUSY);
        }
        Ok(())
    }
}
impl Native for Fake {
    fn now(&mut self) -> Instant {
        self.now
    }
    fn pause(&mut self, duration: Duration) {
        self.now += duration;
    }
    fn changed(&mut self, timeout: Duration) -> Result<bool, &'static str> {
        if self.changes == 0 {
            self.now += timeout;
            return Ok(false);
        }
        self.changes -= 1;
        Ok(true)
    }
    fn is_own(&mut self) -> Result<bool, &'static str> {
        self.attempt()?;
        Ok(false)
    }
    fn superseded(&mut self) -> Result<bool, &'static str> {
        Ok(std::mem::take(&mut self.superseded))
    }
    fn read(&mut self) -> Result<String, &'static str> {
        self.attempt()?;
        match self.read_error {
            Some(error) => Err(error),
            None => Ok(self.content.into()),
        }
    }
    fn write(&mut self, text: &str) -> Result<(), WriteError> {
        self.attempt().map_err(|_| WriteError::Busy)?;
        if let Some(error) = self.writes.pop_front() {
            return Err(error);
        }
        self.written.push(text.into());
        Ok(())
    }
}

/// Call as the session loop does until text, an error or `limit` of virtual time.
fn poll(
    fake: &mut Fake,
    retry: &mut Retry,
    limit: Duration,
) -> Result<Option<String>, &'static str> {
    let end = fake.now + limit;
    while fake.now < end {
        let started = fake.now;
        let outcome = observe(fake, retry, CALL);
        assert!(fake.now - started <= CALL + ATTEMPT, "a call stalled");
        if !matches!(outcome, Ok(None)) {
            return outcome;
        }
    }
    Ok(None)
}

/// A round of the session loop which has slept somewhere else gives no time to wait, and may be
/// the only one which looks.
#[test]
fn a_call_without_time_looks_once_and_does_not_wait() {
    let (mut fake, mut retry) = (Fake::new(), Retry::default());
    let started = fake.now;
    assert_eq!(observe(&mut fake, &mut retry, Duration::ZERO), Ok(None));
    fake.copy("copied");
    let outcome = observe(&mut fake, &mut retry, Duration::ZERO);
    assert_eq!(outcome, Ok(Some("copied".into())));
    assert_eq!(observe(&mut fake, &mut retry, Duration::ZERO), Ok(None));
    assert_eq!(fake.now, started);
}

#[test]
fn only_access_denied_means_that_the_clipboard_is_held() {
    assert!(crate::origin::held_by_another(5));
    for code in [0, 6, 8, 32, 1418] {
        assert!(!crate::origin::held_by_another(code), "{code}");
    }
}

#[test]
fn a_copy_held_for_half_a_second_is_read_once_afterwards() {
    let (mut fake, mut retry) = (Fake::new(), Retry::default());
    fake.copy("copied");
    fake.hold(Duration::from_millis(500));
    let outcome = poll(&mut fake, &mut retry, Duration::from_secs(2));
    assert_eq!(outcome, Ok(Some("copied".into())));
    assert_eq!(poll(&mut fake, &mut retry, BUSY_LIMIT), Ok(None));
}

#[test]
fn a_retried_read_returns_only_the_newest_copy() {
    let (mut fake, mut retry) = (Fake::new(), Retry::default());
    fake.copy("older");
    fake.hold(Duration::from_millis(500));
    assert_eq!(observe(&mut fake, &mut retry, CALL), Ok(None));
    fake.copy("newer");
    let outcome = poll(&mut fake, &mut retry, Duration::from_secs(2));
    assert_eq!(outcome, Ok(Some("newer".into())));
    assert_eq!(poll(&mut fake, &mut retry, BUSY_LIMIT), Ok(None));
}

#[test]
fn a_clipboard_held_for_good_stops_after_the_limit() {
    let (mut fake, mut retry) = (Fake::new(), Retry::default());
    let started = fake.now;
    fake.copy("never read");
    fake.hold(Duration::from_secs(3600));
    let outcome = poll(&mut fake, &mut retry, Duration::from_secs(60));
    assert_eq!(outcome, Err(HELD));
    let waited = fake.now - started;
    assert!(waited >= BUSY_LIMIT && waited <= BUSY_LIMIT + 2 * ATTEMPT);
    retry.rebaseline();
    assert_eq!(observe(&mut fake, &mut retry, CALL), Err(HELD));
}

#[test]
fn another_read_error_is_reported_at_once() {
    let (mut fake, mut retry) = (Fake::new(), Retry::default());
    let started = fake.now;
    fake.copy("unreadable");
    fake.read_error = Some(OTHER);
    assert_eq!(observe(&mut fake, &mut retry, CALL), Err(OTHER));
    assert_eq!(fake.now, started);
}

#[test]
fn an_owner_which_does_not_provide_its_text_is_skipped() {
    let (mut fake, mut retry) = (Fake::new(), Retry::default());
    fake.copy("unreadable");
    fake.read_error = Some(crate::text::TextError::NotProvided.message());
    assert_eq!(observe(&mut fake, &mut retry, CALL), Ok(None));
    assert!(!retry.take_too_large());
    fake.read_error = None;
    fake.copy("readable");
    let outcome = observe(&mut fake, &mut retry, CALL);
    assert_eq!(outcome, Ok(Some("readable".into())));
}
#[test]
fn a_too_large_local_copy_is_taken_once_without_being_emitted() {
    let (mut fake, mut retry) = (Fake::new(), Retry::default());
    fake.copy("too large");
    fake.read_error = Some(crate::text::TextError::TooLarge.message());
    assert_eq!(observe(&mut fake, &mut retry, CALL), Ok(None));
    assert!(retry.take_too_large());
    assert!(!retry.take_too_large());
    fake.read_error = Some(crate::text::TextError::Empty.message());
    fake.copy("empty");
    assert_eq!(observe(&mut fake, &mut retry, CALL), Ok(None));
    assert!(!retry.take_too_large());
}

#[test]
fn rebaseline_forgets_a_waiting_read() {
    let (mut fake, mut retry) = (Fake::new(), Retry::default());
    fake.copy("copied before Idle");
    fake.hold(Duration::from_millis(500));
    assert_eq!(observe(&mut fake, &mut retry, CALL), Ok(None));
    retry.rebaseline();
    assert_eq!(poll(&mut fake, &mut retry, BUSY_LIMIT), Ok(None));
}

#[test]
fn a_write_succeeds_once_the_clipboard_is_free() {
    let (mut fake, mut retry) = (Fake::new(), Retry::default());
    fake.hold(Duration::from_millis(500));
    let mut failures = 0;
    while apply(&mut fake, &mut retry, "received").is_err() {
        failures += 1;
        fake.pause(WRITE_RETRY);
    }
    assert!(failures > 0);
    assert_eq!(fake.written, ["received"]);
    assert_eq!(observe(&mut fake, &mut retry, CALL), Ok(None));
}

#[test]
fn writes_refused_as_busy_for_good_stop_the_session() {
    let (mut fake, mut retry) = (Fake::new(), Retry::default());
    let started = fake.now;
    fake.hold(Duration::from_secs(3600));
    while observe(&mut fake, &mut retry, CALL).is_ok() {
        assert!(apply(&mut fake, &mut retry, "received").is_err());
        fake.pause(WRITE_RETRY);
        assert!(fake.now - started < 2 * BUSY_LIMIT);
    }
    assert!(fake.now - started >= BUSY_LIMIT);
    assert_eq!(observe(&mut fake, &mut retry, CALL), Err(HELD));
    assert!(fake.written.is_empty());
}

#[test]
fn separate_short_contentions_do_not_add_up() {
    let (mut fake, mut retry) = (Fake::new(), Retry::default());
    for _ in 0..3 {
        fake.hold(Duration::from_millis(100));
        assert_eq!(apply(&mut fake, &mut retry, "received"), Err(BUSY));
        fake.pause(BUSY_LIMIT);
    }
    assert_eq!(observe(&mut fake, &mut retry, CALL), Ok(None));
}

#[test]
fn only_a_fatal_write_error_stops_the_session() {
    let (mut fake, mut retry) = (Fake::new(), Retry::default());
    fake.writes.push_back(WriteError::Refused(OTHER));
    assert_eq!(apply(&mut fake, &mut retry, "received"), Err(OTHER));
    assert_eq!(observe(&mut fake, &mut retry, CALL), Ok(None));
    fake.writes.push_back(WriteError::Fatal(OTHER));
    assert_eq!(apply(&mut fake, &mut retry, "received"), Err(OTHER));
    assert_eq!(apply(&mut fake, &mut retry, "received"), Err(OTHER));
    assert_eq!(observe(&mut fake, &mut retry, CALL), Err(OTHER));
    assert!(fake.written.is_empty());
}

#[test]
fn a_received_value_never_replaces_an_unread_local_copy() {
    let (mut fake, mut retry) = (Fake::new(), Retry::default());
    fake.copy("local");
    fake.hold(Duration::from_millis(100));
    assert_eq!(observe(&mut fake, &mut retry, CALL), Ok(None));
    fake.pause(Duration::from_millis(100));
    assert_eq!(apply(&mut fake, &mut retry, "older"), Err(UNREAD));
    let outcome = observe(&mut fake, &mut retry, CALL);
    assert_eq!(outcome, Ok(Some("local".into())));
    // A change which the write itself notices has to be read first as well.
    fake.copy("copied during the write");
    fake.writes.push_back(WriteError::Unread);
    assert_eq!(apply(&mut fake, &mut retry, "older"), Err(UNREAD));
    fake.changes = 0;
    assert_eq!(apply(&mut fake, &mut retry, "older"), Err(UNREAD));
    let outcome = observe(&mut fake, &mut retry, CALL);
    assert_eq!(outcome, Ok(Some("copied during the write".into())));
    assert!(fake.written.is_empty());
}

#[test]
fn a_copy_already_replaced_is_left_to_its_own_notification() {
    let (mut fake, mut retry) = (Fake::new(), Retry::default());
    fake.copy("replaced");
    fake.copy("latest");
    fake.superseded = true;
    let outcome = poll(&mut fake, &mut retry, CALL * 3);
    assert_eq!(outcome, Ok(Some("latest".into())));
    assert_eq!(poll(&mut fake, &mut retry, CALL * 3), Ok(None));
}
