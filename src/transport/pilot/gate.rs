//! The opt-in system session gate: logind on Linux, the session registry on
//! macOS, Terminal Services on Windows. The session engine only asks whether it
//! has to stay Idle, so every system behaves the same way.
use super::status::Event;
use super::{Error, Result};
use crate::{session::Presence, session_watch::State};

type Source = Box<dyn FnMut() -> State>;

pub(super) struct SessionGate {
    source: Source,
    reported: Option<State>,
}
impl SessionGate {
    /// None when no gate was requested.
    pub fn open(requested: bool) -> Option<Self> {
        requested.then(|| Self {
            source: source(),
            reported: None,
        })
    }
    /// True unless the session is confirmed Active. Prints changes, never
    /// anything which identifies the user or the session.
    pub fn idle(&mut self, role: &str) -> bool {
        let state = (self.source)();
        if self.reported != Some(state) {
            eprintln!("[{role}] System session: {state:?}; unknown state keeps Idle.");
            self.reported = Some(state);
        }
        state != State::Active
    }
}

/// On GNOME the clipboard is an extension of the desktop, which goes away while the screen is locked
/// or when the user turns it off. The session is Idle until it is back.
pub(super) struct ExtensionGate {
    presence: Box<dyn Presence>,
    away: bool,
}
impl ExtensionGate {
    /// None where the clipboard is not that of GNOME.
    pub fn open(requested: bool) -> Result<Option<Self>> {
        if !requested {
            return Ok(None);
        }
        let presence = presence().map_err(|message| {
            eprintln!("{message}");
            Error::Worker
        })?;
        Ok(Some(Self {
            presence,
            // It answered when the launch options were checked.
            away: false,
        }))
    }
    pub fn away(&self) -> bool {
        self.away
    }
    /// What to report, if that has changed.
    pub fn observe(&mut self, role: &str) -> Result<Option<Event>> {
        let usable = self.presence.usable();
        self.follow(usable, role)
    }
    /// A native call has failed.
    pub fn lost(&mut self, role: &str) -> Result<Option<Event>> {
        let lost = self.presence.lost();
        self.follow(lost.map(|()| false), role)
    }
    fn follow(
        &mut self,
        usable: std::result::Result<bool, &'static str>,
        role: &str,
    ) -> Result<Option<Event>> {
        let away = !usable.map_err(|message| {
            eprintln!("[{role}] {message}");
            Error::Worker
        })?;
        if away == std::mem::replace(&mut self.away, away) {
            return Ok(None);
        }
        Ok(Some(if away {
            eprintln!(
                "[{role}] GNOME EXTENSION UNAVAILABLE: the screen is locked, or the extension was turned off. Idle until it is back."
            );
            Event::ClipboardUnavailable
        } else {
            eprintln!("[{role}] GNOME EXTENSION AVAILABLE.");
            Event::ClipboardAvailable
        }))
    }
}
fn presence() -> std::result::Result<Box<dyn Presence>, &'static str> {
    #[cfg(test)]
    if let Some(injected) = injected::presence() {
        return Ok(injected);
    }
    #[cfg(target_os = "linux")]
    return Ok(Box::new(crate::gnome::Follower::new()?));
    #[cfg(not(target_os = "linux"))]
    Err("GNOME runs only on Linux.")
}

/// The monitor of this system, sampling until it is dropped.
fn source() -> Source {
    #[cfg(test)]
    if let Some(injected) = injected::get() {
        return injected;
    }
    native()
}
#[cfg(target_os = "linux")]
fn native() -> Source {
    let monitor = crate::logind::Monitor::new();
    Box::new(move || monitor.observe().state)
}
#[cfg(target_os = "macos")]
fn native() -> Source {
    let monitor = crate::macos_session::Monitor::new();
    Box::new(move || monitor.observe().state)
}
#[cfg(windows)]
fn native() -> Source {
    let monitor = crate::windows_session::Monitor::new();
    Box::new(move || monitor.observe().state)
}
/// No option can ask for a gate here; one which did would never leave Idle.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn native() -> Source {
    Box::new(|| State::Unknown)
}

/// Observations chosen by a test, for the session on its thread.
#[cfg(test)]
pub(super) mod injected {
    use super::{Presence, Source, State};
    use std::{cell::Cell, sync::Mutex};

    /// GNOME's extension in a test.
    #[derive(Clone, Copy, PartialEq)]
    pub enum Extension {
        There,
        Away,
        /// It looks as if it were there, but the next call to it fails.
        FailsOnce,
        /// The desktop has ended.
        Gone,
    }
    impl Presence for &'static Mutex<Extension> {
        fn usable(&mut self) -> Result<bool, &'static str> {
            match *self.lock().unwrap() {
                Extension::There | Extension::FailsOnce => Ok(true),
                Extension::Away => Ok(false),
                Extension::Gone => Err("The desktop has ended."),
            }
        }
        fn lost(&mut self) -> Result<(), &'static str> {
            self.usable().map(|_| ())
        }
    }

    thread_local! {
        static STATE: Cell<Option<&'static Mutex<State>>> = const { Cell::new(None) };
        static EXTENSION: Cell<Option<&'static Mutex<Extension>>> = const { Cell::new(None) };
    }
    pub fn set(state: &'static Mutex<State>) {
        STATE.set(Some(state));
    }
    pub fn set_extension(extension: &'static Mutex<Extension>) {
        EXTENSION.set(Some(extension));
    }
    /// A call of the clipboard in the test on this thread.
    pub fn call() -> Result<(), &'static str> {
        let Some(extension) = EXTENSION.get() else {
            return Ok(());
        };
        let mut extension = extension.lock().unwrap();
        if *extension == Extension::There {
            return Ok(());
        }
        if *extension == Extension::FailsOnce {
            *extension = Extension::There;
        }
        Err("The extension did not answer.")
    }
    pub(super) fn presence() -> Option<Box<dyn Presence>> {
        Some(Box::new(EXTENSION.get()?))
    }
    pub(super) fn get() -> Option<Source> {
        let state = STATE.get()?;
        Some(Box::new(move || *state.lock().unwrap()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_confirmed_active_session_leaves_idle() {
        assert!(SessionGate::open(false).is_none());
        let state: &'static std::sync::Mutex<State> =
            Box::leak(Box::new(std::sync::Mutex::new(State::Unknown)));
        injected::set(state);
        let mut gate = SessionGate::open(true).unwrap();
        for (observed, idle) in [
            (State::Unknown, true),
            (State::Idle, true),
            (State::Active, false),
            (State::Unknown, true),
        ] {
            *state.lock().unwrap() = observed;
            assert_eq!(gate.idle("test"), idle, "{observed:?}");
        }
    }
}
