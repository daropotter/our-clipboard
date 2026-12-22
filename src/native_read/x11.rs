//! X11 CLIPBOARD reads with a byte cap and one fixed deadline per operation.
//!
//! The X server holds the owner's property. Only bounded slices are requested
//! from it, after its reported total size has been compared with the limit.
use crate::text::{CappedBytes, MAX_TEXT_BYTES, TextError, finish_text};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::{
    os::fd::AsFd,
    time::{Duration, Instant},
};
use x11rb::{
    connection::Connection,
    protocol::{
        Event,
        xproto::{
            Atom, AtomEnum, ConnectionExt as _, CreateWindowAux, EventMask, Property, WindowClass,
        },
    },
    rust_connection::RustConnection,
};

/// Covers every conversion attempt and all INCR segments of one text read.
const TEXT_TIMEOUT: Duration = Duration::from_secs(4);
/// Covers the TARGETS query and the marker conversion together.
const MARKER_TIMEOUT: Duration = Duration::from_secs(1);
/// Offered target atoms; far more than any real owner advertises.
const MAX_TARGETS_BYTES: usize = 64 * 1024;
/// GetProperty counts 32-bit units: at most 256 KiB per reply.
const SLICE_WORDS: u32 = 64 * 1024;

pub(crate) fn read_text() -> Result<String, TextError> {
    let deadline = Instant::now() + TEXT_TIMEOUT;
    let reader = Reader::connect()?;
    for name in [
        "UTF8_STRING",
        "text/plain;charset=utf-8",
        "text/plain;charset=UTF-8",
        "STRING",
        "TEXT",
        "text/plain",
    ] {
        let target = reader.atom(name)?;
        let Some(value) = reader.convert(target, MAX_TEXT_BYTES, deadline)? else {
            continue;
        };
        if value.type_ != target {
            return Err(TextError::ReadFailed);
        }
        return if name == "STRING" {
            latin1_text(&value.bytes)
        } else {
            finish_text(value.bytes)
        };
    }
    Err(TextError::Empty)
}

/// Read a small private format, only if the owner advertises it.
/// `None` means that it is absent or cannot be a value of at most `limit` bytes.
pub(crate) fn read_marker(format: &str, limit: usize) -> Result<Option<Vec<u8>>, TextError> {
    let deadline = Instant::now() + MARKER_TIMEOUT;
    let reader = Reader::connect()?;
    let format = reader.atom(format)?;
    let targets = match reader.convert(reader.atom("TARGETS")?, MAX_TARGETS_BYTES, deadline) {
        Ok(Some(targets)) => targets.bytes,
        Ok(None) | Err(TextError::TooLarge) => return Ok(None),
        Err(error) => return Err(error),
    };
    // X11 delivers 32-bit property items in this client's native byte order.
    if !targets.as_chunks().0.contains(&format.to_ne_bytes()) {
        return Ok(None);
    }
    match reader.convert(format, limit, deadline) {
        Ok(value) => Ok(value.map(|value| value.bytes)),
        Err(TextError::TooLarge) => Ok(None),
        Err(error) => Err(error),
    }
}

/// STRING is ISO Latin-1: check the UTF-8 size before converting.
fn latin1_text(bytes: &[u8]) -> Result<String, TextError> {
    if bytes.len() + bytes.iter().filter(|byte| !byte.is_ascii()).count() > MAX_TEXT_BYTES {
        return Err(TextError::TooLarge);
    }
    finish_text(
        bytes
            .iter()
            .map(|&byte| char::from(byte))
            .collect::<String>()
            .into_bytes(),
    )
}

struct Value {
    type_: Atom,
    bytes: Vec<u8>,
}

/// One connection per read: dropping it destroys the window and any property
/// left by an abandoned transfer, and no late event can reach another read.
struct Reader {
    connection: RustConnection,
    window: u32,
    clipboard: Atom,
    incr: Atom,
    property: Atom,
}

impl Reader {
    fn connect() -> Result<Self, TextError> {
        let (connection, screen) = x11rb::connect(None).map_err(failed)?;
        let window = connection.generate_id().map_err(failed)?;
        connection
            .create_window(
                0,
                window,
                connection.setup().roots[screen].root,
                0,
                0,
                1,
                1,
                0,
                WindowClass::INPUT_ONLY,
                x11rb::COPY_FROM_PARENT,
                &CreateWindowAux::new().event_mask(EventMask::PROPERTY_CHANGE),
            )
            .map_err(failed)?
            .check()
            .map_err(failed)?;
        let mut reader = Self {
            connection,
            window,
            clipboard: 0,
            incr: 0,
            property: 0,
        };
        reader.clipboard = reader.atom("CLIPBOARD")?;
        reader.incr = reader.atom("INCR")?;
        reader.property = reader.atom("OUR_CLIPBOARD_READ")?;
        Ok(reader)
    }

    fn atom(&self, name: &str) -> Result<Atom, TextError> {
        Ok(self
            .connection
            .intern_atom(false, name.as_bytes())
            .map_err(failed)?
            .reply()
            .map_err(failed)?
            .atom)
    }

    /// `None` means that there is no owner or that it refused this target.
    fn convert(
        &self,
        target: Atom,
        limit: usize,
        deadline: Instant,
    ) -> Result<Option<Value>, TextError> {
        self.connection
            .convert_selection(
                self.window,
                self.clipboard,
                target,
                self.property,
                x11rb::CURRENT_TIME,
            )
            .map_err(failed)?;
        self.connection.flush().map_err(failed)?;
        loop {
            if let Event::SelectionNotify(event) = self.next_event(deadline)?
                && event.selection == self.clipboard
            {
                if event.property == x11rb::NONE || event.target != target {
                    return Ok(None);
                }
                break;
            }
        }
        let mut bytes = CappedBytes::new(limit);
        let type_ = self
            .take_property(&mut bytes, deadline)?
            .ok_or(TextError::ReadFailed)?;
        if type_ != self.incr {
            return Ok(Some(Value {
                type_,
                bytes: bytes.into_inner(),
            }));
        }
        // INCR carries a lower bound of the size. Taking the property asked the
        // owner for the first segment; taking a zero-length one ends the transfer.
        let minimum = bytes
            .into_inner()
            .first_chunk()
            .map_or(0, |bytes| u32::from_ne_bytes(*bytes));
        let mut bytes = CappedBytes::new(limit);
        bytes.check_additional(minimum as usize)?;
        let mut transfer_type = None;
        loop {
            match self.next_event(deadline)? {
                Event::PropertyNotify(event)
                    if event.atom == self.property && event.state == Property::NEW_VALUE => {}
                _ => continue,
            }
            let before = bytes.len();
            // A notification for a value that was already taken is not the end.
            let Some(type_) = self.take_property(&mut bytes, deadline)? else {
                continue;
            };
            if bytes.len() == before {
                return Ok(Some(Value {
                    type_: transfer_type.unwrap_or(type_),
                    bytes: bytes.into_inner(),
                }));
            }
            if *transfer_type.get_or_insert(type_) != type_ {
                return Err(TextError::ReadFailed);
            }
        }
    }

    /// Append the property in bounded slices, delete it and return its type.
    fn take_property(
        &self,
        bytes: &mut CappedBytes,
        deadline: Instant,
    ) -> Result<Option<Atom>, TextError> {
        let mut offset = 0;
        loop {
            remaining(deadline)?;
            // The server deletes the property only with its last slice.
            let reply = self
                .connection
                .get_property(
                    true,
                    self.window,
                    self.property,
                    AtomEnum::ANY,
                    offset,
                    SLICE_WORDS,
                )
                .map_err(failed)?
                .reply()
                .map_err(failed)?;
            if reply.type_ == x11rb::NONE {
                // It must not disappear between two slices.
                return if offset == 0 {
                    Ok(None)
                } else {
                    Err(TextError::ReadFailed)
                };
            }
            bytes.check_additional(reply.value.len().saturating_add(reply.bytes_after as usize))?;
            bytes.push(&reply.value)?;
            if reply.bytes_after == 0 {
                return Ok(Some(reply.type_));
            }
            offset += SLICE_WORDS;
        }
    }

    fn next_event(&self, deadline: Instant) -> Result<Event, TextError> {
        loop {
            // Checked before every event: unrelated ones do not extend the wait.
            let timeout = Timespec::try_from(remaining(deadline)?).map_err(failed)?;
            match self.connection.poll_for_event().map_err(failed)? {
                Some(Event::Error(_)) => return Err(TextError::ReadFailed),
                Some(event) => return Ok(event),
                None => {}
            }
            let stream = self.connection.stream().as_fd();
            match poll(&mut [PollFd::new(&stream, PollFlags::IN)], Some(&timeout)) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(_) => return Err(TextError::ReadFailed),
            }
        }
    }
}

fn remaining(deadline: Instant) -> Result<Duration, TextError> {
    deadline
        .checked_duration_since(Instant::now())
        .ok_or(TextError::ReadTimedOut)
}

/// Backend error details are never reported.
fn failed<E>(_: E) -> TextError {
    TextError::ReadFailed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latin1_is_converted_and_limited_by_its_utf8_size() {
        assert!(latin1_text(b"caf\xe9\n").unwrap() == "café\n");
        assert_eq!(latin1_text(b"").unwrap_err(), TextError::Empty);
        assert_eq!(latin1_text(b"a\0b").unwrap_err(), TextError::ContainsNul);
        let exact = vec![0xe9; MAX_TEXT_BYTES / 2];
        assert_eq!(latin1_text(&exact).unwrap().len(), MAX_TEXT_BYTES);
        let over = vec![0xe9; MAX_TEXT_BYTES / 2 + 1];
        assert_eq!(latin1_text(&over).unwrap_err(), TextError::TooLarge);
    }
}
