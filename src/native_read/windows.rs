//! Windows clipboard text, copied in a bounded slice before conversion.
//!
//! `GetClipboardData` itself cannot be bounded or cancelled: Windows makes the
//! complete value available to this process, and a delayed-rendering owner is
//! asked for it synchronously. Only allocations made after that call are capped.
use super::utf16;
use crate::text::{MAX_TEXT_BYTES, TextError};
use clipboard_win::{Clipboard, formats::CF_UNICODETEXT, raw};
use std::time::Duration;

pub(crate) fn read_text() -> Result<String, TextError> {
    let _open = open()?;
    if !clipboard_win::is_format_avail(CF_UNICODETEXT) {
        return Err(TextError::Empty);
    }
    let size = raw::size(CF_UNICODETEXT)
        .ok_or(TextError::ReadFailed)?
        .get();
    // The allocation may be larger than the text, so its size alone does not
    // reject it. One unit over the limit is enough to recognise oversized text.
    let mut bytes = vec![0; size.min((MAX_TEXT_BYTES + 1) * 2)];
    let copied = raw::get(CF_UNICODETEXT, &mut bytes).map_err(|_| TextError::ReadFailed)?;
    let units: Vec<u16> = bytes[..copied]
        .as_chunks()
        .0
        .iter()
        .map(|unit| u16::from_ne_bytes(*unit))
        .collect();
    drop(bytes);
    utf16::decode(&units, MAX_TEXT_BYTES)
}

/// Another process may hold the clipboard briefly.
fn open() -> Result<Clipboard, TextError> {
    for _ in 0..5 {
        if let Ok(clipboard) = Clipboard::new() {
            return Ok(clipboard);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Clipboard::new().map_err(|error| {
        if crate::origin::held_by_another(error.raw_code()) {
            TextError::Busy
        } else {
            TextError::ReadFailed
        }
    })
}
