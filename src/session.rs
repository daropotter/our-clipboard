//! Local change/application prototype. No network, clipboard history, or content logging.
use crate::{
    clipboard::TextClipboard,
    origin::{BUSY, TaggedClipboard, UNREAD},
    wait::Changes,
    watch::Watcher,
};
use std::time::{Duration, Instant};

const STALLED: &str = crate::text::TextError::ReadTimedOut.message();
/// Longest another program may keep the clipboard from a session before it stops.
const BUSY_LIMIT: Duration = Duration::from_secs(5);
/// Busy writes further apart than this are not one long contention.
const BUSY_GAP: Duration = Duration::from_secs(1);
const BUSY_PAUSE: Duration = Duration::from_millis(10);
const HELD: &str = "Another program held the clipboard open for too long.";

/// What a synchronizing session needs from the native clipboard. Tests replace it,
/// so that ordering can be checked without touching a real clipboard.
pub(crate) trait NativeSession {
    fn rebaseline_observer(&mut self) -> Result<(), &'static str>;
    fn apply_received_text(&mut self, text: &str) -> Result<(), &'static str>;
    fn next_local_text(&mut self, timeout: Duration) -> Result<Option<String>, &'static str>;
    /// How to learn that a call of [`Self::next_local_text`] may find something.
    fn changes(&self) -> Changes<'_> {
        Changes::every(Duration::from_millis(15))
    }
    /// Whether the latest local copy was above the text limit and was not sent.
    fn take_too_large(&mut self) -> bool {
        false
    }
}
/// What GNOME's extension looks like from outside: `gnome::Follower`, or a test.
pub(crate) trait Presence {
    /// False at least once after each time the extension went away. An error is final.
    fn usable(&mut self) -> std::result::Result<bool, &'static str>;
    /// A call to the extension has failed.
    fn lost(&mut self) -> std::result::Result<(), &'static str>;
}
impl NativeSession for ClipboardSession {
    fn rebaseline_observer(&mut self) -> Result<(), &'static str> {
        ClipboardSession::rebaseline_observer(self)
    }
    fn apply_received_text(&mut self, text: &str) -> Result<(), &'static str> {
        ClipboardSession::apply_received_text(self, text)
    }
    fn next_local_text(&mut self, timeout: Duration) -> Result<Option<String>, &'static str> {
        ClipboardSession::next_local_text(self, timeout)
    }
    fn take_too_large(&mut self) -> bool {
        ClipboardSession::take_too_large(self)
    }
    fn changes(&self) -> Changes<'_> {
        self.native.watcher.changes()
    }
}

/// Intentionally has no Debug implementation: it owns clipboard resources and a marker.
pub struct ClipboardSession {
    native: Adapters,
    retry: Retry,
    data_control_only: bool,
}

struct Adapters {
    clipboard: TextClipboard,
    tagged: TaggedClipboard,
    watcher: Watcher,
    marker: [u8; 32],
}

/// The native calls under the retry rules. Tests inject failures here.
trait Native {
    fn now(&mut self) -> Instant;
    fn pause(&mut self, duration: Duration);
    fn changed(&mut self, timeout: Duration) -> Result<bool, &'static str>;
    fn is_own(&mut self) -> Result<bool, &'static str>;
    /// Whether a later change, still to be reported, has replaced the last one.
    fn superseded(&mut self) -> Result<bool, &'static str>;
    fn read(&mut self) -> Result<String, &'static str>;
    fn write(&mut self, text: &str) -> Result<(), WriteError>;
}

#[derive(Clone, Copy)]
// Each system constructs only its own kinds.
#[cfg_attr(not(test), allow(dead_code))]
enum WriteError {
    /// Nothing was touched; another program has the clipboard open.
    Busy,
    /// Nothing was touched; a local copy has to be read first.
    Unread,
    /// Not transient: the session stops.
    Fatal(&'static str),
    /// Left to the caller, which keeps the text while it is alive.
    Refused(&'static str),
}

/// What outlives one call while the clipboard is unavailable. Nothing here holds
/// text: a later read takes what the clipboard holds then.
#[derive(Default)]
struct Retry {
    /// A change was noticed and its content is not dealt with yet.
    unread: bool,
    read_busy_since: Option<Instant>,
    /// First and latest busy write of one contention.
    write_busy: Option<(Instant, Instant)>,
    failed: Option<&'static str>,
    /// A local copy was above the text limit. For the next caller to take.
    too_large: bool,
}

impl Retry {
    /// Drop what was waiting. A decision to stop stays.
    fn rebaseline(&mut self) {
        *self = Self {
            failed: self.failed,
            ..Self::default()
        };
    }
    fn take_too_large(&mut self) -> bool {
        std::mem::take(&mut self.too_large)
    }
}

#[cfg(target_os = "linux")]
impl Adapters {
    /// All of them for one run of GNOME's extension, which none of them outlives.
    fn gnome(marker: [u8; 32]) -> Result<Self, &'static str> {
        let adapter = crate::gnome::Adapter::new()?;
        Ok(Self {
            clipboard: TextClipboard::new_gnome(adapter.clone()),
            tagged: TaggedClipboard::Gnome(adapter.clone()),
            watcher: Watcher::new_gnome(adapter)?,
            marker,
        })
    }
}

impl Native for Adapters {
    fn now(&mut self) -> Instant {
        Instant::now()
    }
    fn pause(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
    fn changed(&mut self, timeout: Duration) -> Result<bool, &'static str> {
        self.watcher.wait(timeout)
    }
    fn is_own(&mut self) -> Result<bool, &'static str> {
        // TARGETS/marker queries can race a new native selection owner. Retry the
        // observation rather than treating an inconclusive marker as a local copy.
        let mut error = "Clipboard marker inspection failed.";
        for attempt in 0..3 {
            match self.tagged.is_own(&self.marker) {
                Ok(own) => return Ok(own),
                // Asking a stalled owner again would only multiply the wait.
                Err(e) if e == STALLED || e == BUSY => return Err(e),
                Err(e) => error = e,
            }
            if attempt < 2 {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        Err(error)
    }
    fn superseded(&mut self) -> Result<bool, &'static str> {
        self.watcher.superseded()
    }
    fn read(&mut self) -> Result<String, &'static str> {
        self.clipboard.get_text()
    }
    #[cfg(not(windows))]
    fn write(&mut self, text: &str) -> Result<(), WriteError> {
        #[cfg(target_os = "linux")]
        if let Some(outcome) = self.watcher.apply(text, &self.marker) {
            return outcome.map_err(|error| match error {
                UNREAD => WriteError::Unread,
                other => WriteError::Refused(other),
            });
        }
        self.tagged
            .apply(text, &self.marker)
            .map_err(WriteError::Refused)
    }
    #[cfg(windows)]
    fn write(&mut self, text: &str) -> Result<(), WriteError> {
        let watcher = &mut self.watcher;
        self.tagged
            .apply_unless_changed(text, &self.marker, || watcher.wait(Duration::ZERO))
            .map_err(|error| match error {
                BUSY => WriteError::Busy,
                UNREAD => WriteError::Unread,
                other => WriteError::Fatal(other),
            })
    }
}

/// The current selection, if it is new local text. `BUSY` asks to be called again.
fn current(native: &mut impl Native, retry: &mut Retry) -> Result<Option<String>, &'static str> {
    // A stalled owner makes this one selection unusable, not the session.
    // Never emit text whose origin could not be checked.
    match native.is_own() {
        Ok(false) => {}
        Ok(true) | Err(STALLED) => return Ok(None),
        Err(message) => return Err(message),
    }
    let text = match native.read() {
        Ok(text) => text,
        Err(message)
            if [
                crate::text::TextError::Empty,
                crate::text::TextError::ContainsNul,
                crate::text::TextError::TooLarge,
                crate::text::TextError::InvalidUtf8,
                crate::text::TextError::ReadTimedOut,
                crate::text::TextError::NotProvided,
            ]
            .iter()
            .any(|error| error.message() == message) =>
        {
            if message == crate::text::TextError::TooLarge.message() {
                retry.too_large = true;
            }
            return Ok(None);
        }
        Err(message) => return Err(message),
    };
    // Applying received data can race a queued notification. Check after reading too.
    match native.is_own() {
        // The text may belong to a later owner, whose own notification is still
        // queued. Returning it for both would publish one local copy twice.
        Ok(false) if native.superseded()? => Ok(None),
        Ok(false) => Ok(Some(text)),
        Ok(true) | Err(STALLED) => Ok(None),
        Err(message) => Err(message),
    }
}

/// Returns within `timeout` plus one native attempt, also while the clipboard is busy.
fn observe(
    native: &mut impl Native,
    retry: &mut Retry,
    timeout: Duration,
) -> Result<Option<String>, &'static str> {
    if let Some(error) = retry.failed {
        return Err(error);
    }
    let deadline = native.now() + timeout;
    let mut remaining = timeout;
    loop {
        if retry.unread {
            // One read covers every change seen so far.
            for _ in 0..64 {
                if !native.changed(Duration::ZERO)? {
                    break;
                }
            }
        } else if native.changed(remaining)? {
            retry.unread = true;
        } else {
            break;
        }
        match current(native, retry) {
            Err(BUSY) => {
                let now = native.now();
                if now - *retry.read_busy_since.get_or_insert(now) >= BUSY_LIMIT {
                    retry.failed = Some(HELD);
                    return Err(HELD);
                }
                native.pause(BUSY_PAUSE.min(deadline.saturating_duration_since(now)));
            }
            outcome => {
                retry.unread = false;
                retry.read_busy_since = None;
                if let Some(text) = outcome? {
                    return Ok(Some(text));
                }
            }
        }
        // Also a caller which gives no time at all has looked once.
        match deadline.checked_duration_since(native.now()) {
            Some(left) if !timeout.is_zero() => remaining = left,
            _ => break,
        }
    }
    Ok(None)
}

/// One attempt. The caller repeats it while the received text is still alive,
/// so this never waits and never keeps the text.
fn apply(native: &mut impl Native, retry: &mut Retry, text: &str) -> Result<(), &'static str> {
    crate::text::validate(text).map_err(|error| error.message())?;
    if let Some(error) = retry.failed {
        return Err(error);
    }
    if retry.unread {
        return Err(UNREAD);
    }
    let started = native.now();
    let outcome = native.write(text);
    if !matches!(outcome, Err(WriteError::Busy)) {
        retry.write_busy = None;
    }
    match outcome {
        Ok(()) => Ok(()),
        Err(WriteError::Busy) => {
            let since = match retry.write_busy {
                Some((since, last)) if started - last <= BUSY_GAP => since,
                _ => started,
            };
            let now = native.now();
            retry.write_busy = Some((since, now));
            if now - since >= BUSY_LIMIT {
                // Reported by the next observation, which ends the session.
                retry.failed = Some(HELD);
            }
            Err(BUSY)
        }
        Err(WriteError::Unread) => {
            retry.unread = true;
            Err(UNREAD)
        }
        Err(WriteError::Fatal(error)) => {
            retry.failed = Some(error);
            Err(error)
        }
        Err(WriteError::Refused(error)) => Err(error),
    }
}

fn observer(data_control_only: bool) -> Result<Watcher, &'static str> {
    #[cfg(target_os = "linux")]
    if data_control_only {
        return Watcher::new_data_control();
    }
    let _ = data_control_only;
    Watcher::new()
}

fn new_marker() -> Result<[u8; 32], &'static str> {
    let mut marker = [0; 32];
    getrandom::fill(&mut marker).map_err(|_| "Could not create a clipboard session marker.")?;
    Ok(marker)
}

impl ClipboardSession {
    pub fn new() -> Result<Self, &'static str> {
        Self::with_clipboard(TextClipboard::new()?, false)
    }

    /// The clipboard of this session for a pilot or client. A Wayland session needs
    /// data-control, or the extension of GNOME where that was selected; XWayland replaces neither.
    pub(crate) fn for_pilot(gnome: bool) -> Result<Self, &'static str> {
        #[cfg(target_os = "linux")]
        if gnome {
            return Ok(Self {
                native: Adapters::gnome(new_marker()?)?,
                retry: Retry::default(),
                data_control_only: false,
            });
        } else if crate::clipboard::wayland_selected() {
            return Self::with_clipboard(TextClipboard::new_data_control()?, true);
        }
        let _ = gnome;
        Self::new()
    }

    /// The native interface which reports changes, for diagnostics.
    pub(crate) fn observer_name(&self) -> &'static str {
        self.native.watcher.backend_name()
    }

    fn with_clipboard(
        clipboard: TextClipboard,
        data_control_only: bool,
    ) -> Result<Self, &'static str> {
        let tagged = TaggedClipboard::new(clipboard.backend_name())?;
        let watcher = observer(data_control_only)?;
        let marker = new_marker()?;
        Ok(Self {
            native: Adapters {
                clipboard,
                tagged,
                watcher,
                marker,
            },
            retry: Retry::default(),
            data_control_only,
        })
    }

    /// Rebaseline notifications after Idle without reading text or releasing ownership.
    /// Changes made while paused become the baseline, never new local publications.
    /// GNOME's extension may have been away meanwhile, so everything is opened again there.
    pub fn rebaseline_observer(&mut self) -> Result<(), &'static str> {
        #[cfg(target_os = "linux")]
        if matches!(self.native.tagged, TaggedClipboard::Gnome(_)) {
            self.native = Adapters::gnome(self.native.marker)?;
            self.retry.rebaseline();
            return Ok(());
        }
        self.native.watcher = observer(self.data_control_only)?;
        self.retry.rebaseline();
        Ok(())
    }

    /// Apply a received value with a local marker, never by comparing text hashes.
    ///
    /// On Windows this fails without touching the clipboard while another program
    /// holds it open or a newer local copy is unread; call again while the value
    /// is still current. Any other native failure, or contention for longer than
    /// five seconds, makes the next [`Self::next_local_text`] fail.
    pub fn apply_received_text(&mut self, text: &str) -> Result<(), &'static str> {
        apply(&mut self.native, &mut self.retry, text)
    }

    /// Return only a new local text observation. Startup contents are not read or emitted.
    ///
    /// While another program holds the Windows clipboard open this returns
    /// `Ok(None)` and a later call reads it; after five seconds it fails.
    pub fn next_local_text(&mut self, timeout: Duration) -> Result<Option<String>, &'static str> {
        observe(&mut self.native, &mut self.retry, timeout)
    }

    /// Whether the latest local copy was above the text limit and was not sent. Taken once.
    pub(crate) fn take_too_large(&mut self) -> bool {
        self.retry.take_too_large()
    }
}

#[cfg(test)]
mod tests;
#[cfg(all(test, windows))]
pub(crate) mod windows_tests;
