//! What the session protocol needs from a clipboard, without depending on one.
//! The clipboard implementation and tests implement this trait; the protocol only sees it.
use crate::wait::Changes;
use std::time::Duration;

/// What a synchronizing session needs from the native clipboard. Tests replace it,
/// so that ordering can be checked without touching a real clipboard.
#[cfg_attr(not(feature = "clipboard"), allow(dead_code))]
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
