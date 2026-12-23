//! The opt-in system session gate: logind on Linux/X11, the session registry on
//! macOS, Terminal Services on Windows. The session engine only asks whether it
//! has to stay Idle, so every system behaves the same way.
use crate::session_watch::State;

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
    use super::{Source, State};
    use std::{cell::Cell, sync::Mutex};

    thread_local! {
        static STATE: Cell<Option<&'static Mutex<State>>> = const { Cell::new(None) };
    }
    pub fn set(state: &'static Mutex<State>) {
        STATE.set(Some(state));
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
