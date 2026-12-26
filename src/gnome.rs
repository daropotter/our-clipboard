//! Versioned local GNOME Shell extension adapter; no public network endpoint.
use crate::origin::UNREAD;
use std::time::{Duration, Instant};
use zbus::blocking::{Connection, Proxy};
const DEST: &str = "org.gnome.Shell";
const PATH: &str = "/org/gnome/Shell/Extensions/OurClipboard";
const INTERFACE: &str = "org.gnome.Shell.Extensions.OurClipboard1";
/// What `Version` of the extension answers. Both sides come from one release.
const VERSION: u32 = 2;
const READ_FAILED: &str = "GNOME clipboard read failed or changed during transfer.";
const FAILED: &str = "GNOME offers no clipboard protocol, and the Our Clipboard GNOME Shell extension does not answer. Install and enable it as described in gnome/README.md, and unlock the screen; XWayland fallback is disabled.";
pub(crate) const OTHER_VERSION: &str = "The running Our Clipboard GNOME Shell extension belongs to another version of this program. Install the one of this version, then log out and back in.";
const NOT_PROVIDED: &str = crate::text::TextError::NotProvided.message();
const RESTARTED: &str = "GNOME clipboard adapter restarted; create a new session.";
const SHELL_GONE: &str = "GNOME Shell or the session bus is gone; the clipboard went with it.";

#[derive(Clone)]
pub struct Adapter {
    connection: Connection,
    generation: String,
}
fn session_bus() -> Result<Connection, &'static str> {
    zbus::blocking::connection::Builder::session()
        .map_err(|_| FAILED)?
        .method_timeout(Duration::from_secs(2))
        .build()
        .map_err(|_| FAILED)
}
/// Whether GNOME Shell runs in the session of this bus. It may have no extension.
fn shell_runs(connection: &Connection) -> bool {
    connection
        .call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "NameHasOwner",
            &(DEST,),
        )
        .and_then(|reply| reply.body().deserialize())
        .unwrap_or(false)
}
/// None where GNOME Shell does not run. Otherwise whether its extension can be used, or why not.
/// Asks for no clipboard data.
pub(crate) fn check() -> Option<Result<(), &'static str>> {
    let connection = session_bus().ok()?;
    shell_runs(&connection).then(|| Adapter::open(&connection).map(|_| ()))
}
impl Adapter {
    pub fn new() -> Result<Self, &'static str> {
        Self::open(&session_bus()?)
    }
    fn open(connection: &Connection) -> Result<Self, &'static str> {
        let mut adapter = Self {
            connection: connection.clone(),
            generation: String::new(),
        };
        let version: u32 = adapter.proxy()?.call("Version", &()).map_err(|_| FAILED)?;
        if version != VERSION {
            return Err(OTHER_VERSION);
        }
        let socket: String = adapter.proxy()?.call("Socket", &()).map_err(|_| FAILED)?;
        let requested = std::path::PathBuf::from(
            std::env::var_os("WAYLAND_DISPLAY").unwrap_or_else(|| "wayland-0".into()),
        );
        let requested = if requested.is_absolute() {
            requested
        } else {
            std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").ok_or(FAILED)?)
                .join(requested)
        };
        if requested.canonicalize().map_err(|_| FAILED)?
            != std::path::Path::new(&socket)
                .canonicalize()
                .map_err(|_| FAILED)?
        {
            return Err("GNOME clipboard adapter belongs to another Wayland session.");
        }
        let (_, _, generation): (u64, String, String) =
            adapter.proxy()?.call("GetState", &()).map_err(|_| FAILED)?;
        adapter.generation = generation;
        Ok(adapter)
    }
    fn proxy(&self) -> Result<Proxy<'_>, &'static str> {
        Proxy::new(&self.connection, DEST, PATH, INTERFACE).map_err(|_| FAILED)
    }
    pub fn state(&self) -> Result<(u64, String), &'static str> {
        let (revision, marker, generation): (u64, String, String) =
            self.proxy()?.call("GetState", &()).map_err(|_| FAILED)?;
        if generation != self.generation {
            return Err(RESTARTED);
        }
        Ok((revision, marker))
    }
    /// The extension fails a read during which the owner changed, so the text is that of one owner.
    pub fn get_text(&self) -> Result<String, &'static str> {
        let mut result = self.read();
        for _ in 0..2 {
            if result != Err(NOT_PROVIDED) {
                break;
            }
            result = self.read();
        }
        let text = result?;
        crate::text::validate(&text).map_err(|error| error.message())?;
        Ok(text)
    }
    fn read(&self) -> Result<String, &'static str> {
        let (text, _, _, generation): (String, u64, String, String) = self
            .proxy()?
            .call("GetText", &())
            .map_err(|error| known(&error, read_error).unwrap_or(READ_FAILED))?;
        if generation != self.generation {
            return Err(RESTARTED);
        }
        Ok(text)
    }
    pub fn set_text(&self, text: &str) -> Result<(), &'static str> {
        self.state()?;
        self.proxy()?
            .call("SetText", &(text,))
            .map_err(|_| "GNOME clipboard write failed.")
    }
    /// Replaces the copy of this revision and returns that of the new one. If there is a newer copy,
    /// nothing is written.
    pub fn apply(&self, text: &str, marker: &[u8; 32], revision: u64) -> Result<u64, &'static str> {
        self.state()?;
        self.proxy()?
            .call("ApplyText", &(text, encode_marker(marker), revision))
            .map_err(|error| {
                known(&error, |name| (name == ".Changed").then_some(UNREAD))
                    .unwrap_or("GNOME clipboard application failed.")
            })
    }
    pub fn is_own(&self, marker: &[u8; 32]) -> Result<bool, &'static str> {
        Ok(self.state()?.1 == encode_marker(marker))
    }
}
/// Follows the extension for a session which outlives it. GNOME turns extensions off while the
/// screen is locked, and for a moment whenever one which was enabled earlier is turned off.
pub(crate) struct Follower {
    connection: Connection,
    adapter: Option<Adapter>,
    next: Instant,
}
impl Follower {
    const INTERVAL: Duration = Duration::from_millis(250);
    pub fn new() -> Result<Self, &'static str> {
        Ok(Self {
            connection: session_bus()?,
            adapter: None,
            next: Instant::now(),
        })
    }
}
impl crate::session::Presence for Follower {
    /// Adapters which were opened before the extension went away are useless afterwards, however
    /// short that was.
    fn usable(&mut self) -> Result<bool, &'static str> {
        let now = Instant::now();
        if now >= self.next {
            self.next = now + Self::INTERVAL;
            match &self.adapter {
                Some(adapter) if adapter.state().is_err() => self.lost()?,
                Some(_) => {}
                None => match Adapter::open(&self.connection) {
                    Ok(adapter) => self.adapter = Some(adapter),
                    Err(OTHER_VERSION) => return Err(OTHER_VERSION),
                    Err(_) => self.lost()?,
                },
            }
        }
        Ok(self.adapter.is_some())
    }
    fn lost(&mut self) -> Result<(), &'static str> {
        self.adapter = None;
        match shell_runs(&self.connection) {
            true => Ok(()),
            false => Err(SHELL_GONE),
        }
    }
}
/// What an error of this interface means. Its text is never shown.
fn known(
    error: &zbus::Error,
    meaning: impl Fn(&str) -> Option<&'static str>,
) -> Option<&'static str> {
    match error {
        zbus::Error::MethodError(name, _, _) => meaning(name.as_str().strip_prefix(INTERFACE)?),
        _ => None,
    }
}
fn read_error(name: &str) -> Option<&'static str> {
    use crate::text::TextError;
    Some(match name {
        ".Changed" | ".Failed" => NOT_PROVIDED,
        ".TooLarge" => TextError::TooLarge.message(),
        ".TimedOut" => TextError::ReadTimedOut.message(),
        ".ContainsNul" => TextError::ContainsNul.message(),
        ".InvalidUtf8" => TextError::InvalidUtf8.message(),
        _ => return None,
    })
}
fn encode_marker(marker: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut encoded = String::with_capacity(64);
    for byte in marker {
        write!(encoded, "{byte:02x}").expect("writing to String cannot fail");
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_errors_of_this_interface_are_distinguished() {
        use crate::text::TextError;
        let error = |name: &str| {
            let call = zbus::Message::method_call("/", "Test").unwrap();
            let reply = call.build(&()).unwrap();
            zbus::Error::MethodError(name.to_owned().try_into().unwrap(), None, reply)
        };
        let named = |name: &str| known(&error(name), read_error);
        for (suffix, expected) in [
            (".Changed", TextError::NotProvided),
            (".Failed", TextError::NotProvided),
            (".TooLarge", TextError::TooLarge),
            (".TimedOut", TextError::ReadTimedOut),
            (".ContainsNul", TextError::ContainsNul),
            (".InvalidUtf8", TextError::InvalidUtf8),
        ] {
            let name = format!("{INTERFACE}{suffix}");
            assert_eq!(named(&name), Some(expected.message()));
            assert_eq!(named(&format!("org.example{suffix}")), None);
        }
        assert_eq!(named(&format!("{INTERFACE}.Other")), None);
    }
}
