//! Local change/application prototype. No network, clipboard history, or content logging.
use crate::{clipboard::TextClipboard, origin::TaggedClipboard, watch::Watcher};
use std::time::{Duration, Instant};

const STALLED: &str = crate::text::TextError::ReadTimedOut.message();

/// What a synchronizing session needs from the native clipboard. Tests replace it,
/// so that ordering can be checked without touching a real clipboard.
pub(crate) trait NativeSession {
    fn rebaseline_observer(&mut self) -> Result<(), &'static str>;
    fn apply_received_text(&mut self, text: &str) -> Result<(), &'static str>;
    fn next_local_text(&mut self, timeout: Duration) -> Result<Option<String>, &'static str>;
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
}

/// Intentionally has no Debug implementation: it owns clipboard resources and a marker.
pub struct ClipboardSession {
    clipboard: TextClipboard,
    tagged: TaggedClipboard,
    watcher: Watcher,
    marker: [u8; 32],
    data_control_only: bool,
}

impl ClipboardSession {
    pub fn new() -> Result<Self, &'static str> {
        Self::with_clipboard(TextClipboard::new()?, false)
    }

    /// Experimental pilot requires the data-control backend, never GNOME/XWayland.
    pub(crate) fn new_data_control() -> Result<Self, &'static str> {
        Self::with_clipboard(TextClipboard::new_data_control()?, true)
    }

    fn with_clipboard(
        clipboard: TextClipboard,
        data_control_only: bool,
    ) -> Result<Self, &'static str> {
        let tagged = TaggedClipboard::new(clipboard.backend_name())?;
        let watcher = if data_control_only {
            Watcher::new_data_control()?
        } else {
            Watcher::new()?
        };
        let mut marker = [0; 32];
        getrandom::fill(&mut marker).map_err(|_| "Could not create a clipboard session marker.")?;
        Ok(Self {
            clipboard,
            tagged,
            watcher,
            marker,
            data_control_only,
        })
    }

    /// Rebaseline notifications after Idle without reading text or releasing ownership.
    /// Changes made while paused become the baseline, never new local publications.
    pub fn rebaseline_observer(&mut self) -> Result<(), &'static str> {
        self.watcher = if self.data_control_only {
            Watcher::new_data_control()?
        } else {
            Watcher::new()?
        };
        Ok(())
    }

    /// Apply a received value with a local marker, never by comparing text hashes.
    pub fn apply_received_text(&mut self, text: &str) -> Result<(), &'static str> {
        crate::text::validate(text).map_err(|error| error.message())?;
        self.tagged.apply(text, &self.marker)
    }

    fn is_own(&mut self) -> Result<bool, &'static str> {
        // TARGETS/marker queries can race a new native selection owner. Retry the
        // observation rather than treating an inconclusive marker as a local copy.
        let mut error = "Clipboard marker inspection failed.";
        for attempt in 0..3 {
            match self.tagged.is_own(&self.marker) {
                Ok(own) => return Ok(own),
                // Asking a stalled owner again would only multiply the wait.
                Err(e) if e == STALLED => return Err(e),
                Err(e) => error = e,
            }
            if attempt < 2 {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        Err(error)
    }

    /// Return only a new local text observation. Startup contents are not read or emitted.
    pub fn next_local_text(&mut self, timeout: Duration) -> Result<Option<String>, &'static str> {
        let deadline = Instant::now() + timeout;
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            if !self.watcher.wait(remaining)? {
                break;
            }
            // A stalled owner makes this one selection unusable, not the session.
            // Never emit text whose origin could not be checked.
            match self.is_own() {
                Ok(false) => {}
                Ok(true) | Err(STALLED) => continue,
                Err(message) => return Err(message),
            }
            let text = match self.clipboard.get_text() {
                Ok(text) => text,
                Err(message)
                    if [
                        crate::text::TextError::Empty,
                        crate::text::TextError::ContainsNul,
                        crate::text::TextError::TooLarge,
                        crate::text::TextError::InvalidUtf8,
                        crate::text::TextError::ReadTimedOut,
                    ]
                    .iter()
                    .any(|error| error.message() == message) =>
                {
                    continue;
                }
                Err(message) => return Err(message),
            };
            // Applying received data can race a queued notification. Check after reading too.
            match self.is_own() {
                // The text may belong to a later owner, whose own notification is still
                // queued. Returning it for both would publish one local copy twice.
                Ok(false) if self.watcher.superseded()? => {}
                Ok(false) => return Ok(Some(text)),
                Ok(true) | Err(STALLED) => {}
                Err(message) => return Err(message),
            }
        }
        Ok(None)
    }
}
