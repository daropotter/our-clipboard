use super::{FAILED, FORMAT};
use crate::text::TextError;
use clipboard_rs::{Clipboard, ClipboardContent, ClipboardContext};

pub enum TaggedClipboard {
    X11(ClipboardContext),
    Wayland,
    Gnome(crate::gnome::Adapter),
}

impl TaggedClipboard {
    pub fn new(backend: &str) -> Result<Self, &'static str> {
        if backend == "GNOME Shell adapter" {
            return crate::gnome::Adapter::new().map(Self::Gnome);
        }
        if backend == "Wayland data-control" {
            Ok(Self::Wayland)
        } else {
            ClipboardContext::new().map(Self::X11).map_err(|_| FAILED)
        }
    }

    pub fn apply(&mut self, text: &str, marker: &[u8; 32]) -> Result<(), &'static str> {
        match self {
            // Its observer does that; see `Watcher::apply`.
            Self::Gnome(_) => Err(FAILED),
            Self::X11(context) => context
                .set(vec![
                    ClipboardContent::Other(FORMAT.into(), marker.to_vec()),
                    ClipboardContent::Text(text.into()),
                ])
                .map_err(|_| FAILED),
            Self::Wayland => {
                use wl_clipboard_rs::copy::{MimeSource, MimeType, Options, Source};
                Options::new()
                    .copy_multi(vec![
                        MimeSource {
                            source: Source::Bytes(marker.to_vec().into()),
                            mime_type: MimeType::Specific(FORMAT.into()),
                        },
                        MimeSource {
                            source: Source::Bytes(text.as_bytes().into()),
                            mime_type: MimeType::Text,
                        },
                    ])
                    .map_err(|_| FAILED)
            }
        }
    }

    pub fn is_own(&mut self, marker: &[u8; 32]) -> Result<bool, &'static str> {
        match self {
            Self::Gnome(adapter) => adapter.is_own(marker),
            Self::X11(_) => crate::native_read::x11::read_marker(FORMAT, marker.len())
                .map(|observed| observed.as_deref() == Some(marker.as_slice()))
                .map_err(inspection_error),
            Self::Wayland => {
                use wl_clipboard_rs::paste::{ClipboardType, Error, MimeType, Seat, get_contents};
                let (pipe, _) = match get_contents(
                    ClipboardType::Regular,
                    Seat::Unspecified,
                    MimeType::Specific(FORMAT),
                ) {
                    Ok(result) => result,
                    Err(Error::ClipboardEmpty | Error::NoMimeType) => return Ok(false),
                    Err(_) => return Err(FAILED),
                };
                let observed = match crate::text::read_bytes_bounded_fd(
                    pipe,
                    32,
                    std::time::Duration::from_secs(1),
                ) {
                    Ok(bytes) => bytes,
                    Err(TextError::TooLarge) => return Ok(false),
                    Err(error) => return Err(inspection_error(error)),
                };
                Ok(observed.as_slice() == marker)
            }
        }
    }
}

/// A stalled owner is reported separately: its selection cannot be used, but the
/// clipboard connection still works.
fn inspection_error(error: TextError) -> &'static str {
    match error {
        TextError::ReadTimedOut => error.message(),
        _ => FAILED,
    }
}
