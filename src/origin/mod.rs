//! Local clipboard write markers, not network identities or authorization tokens.
pub const FORMAT: &str = "application/x-our-clipboard-origin-v1";
pub const FAILED: &str = "Could not apply or inspect the local clipboard origin marker.";
/// The one failure worth repeating: another program holds the clipboard open.
pub const BUSY: &str = crate::text::TextError::Busy.message();
/// A received write was withheld, because it would replace a local copy not yet read.
pub const UNREAD: &str = "A newer local copy has not been read yet.";

/// `OpenClipboard` reports `ERROR_ACCESS_DENIED` while somebody else has the
/// clipboard open. Every other code is a failure of its own.
#[cfg(any(windows, test))]
pub(crate) const fn held_by_another(open_error: i32) -> bool {
    open_error == 5
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::TaggedClipboard;
#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub use windows::TaggedClipboard;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::TaggedClipboard;
