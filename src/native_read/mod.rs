//! Native text reads that apply the size limit before large allocations.
//!
//! `arboard` still owns clipboard writes; its reads materialise the complete
//! selection first and report a stalled X11 owner as an empty clipboard.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "windows", test))]
mod utf16;
#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "linux")]
pub(crate) mod x11;

#[cfg(target_os = "macos")]
pub(crate) use macos::read_text;
#[cfg(target_os = "windows")]
pub(crate) use windows::read_text;
#[cfg(target_os = "linux")]
pub(crate) use x11::read_text;
