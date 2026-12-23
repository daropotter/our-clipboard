//! Opt-in X11 and Wayland session gate. Unknown/stale logind observations never enable clipboard work.
use crate::freshness::{BootClock, SystemBootClock};
pub(crate) use crate::session_watch::State;
use crate::session_watch::{Observed, Reason, SAMPLE_MS, Snapshot};
use std::{
    collections::HashMap,
    io::Read as _,
    os::unix::net::UnixStream,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use zbus::{
    blocking::{Connection, Proxy},
    zvariant::{OwnedObjectPath, OwnedValue},
};
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";
const PATH: &str = "/org/freedesktop/login1";
const NO_SESSION: &str = "org.freedesktop.login1.NoSessionForPID";
/// The session type which the selected clipboard belongs to.
#[derive(Clone, Copy)]
enum Desktop {
    X11,
    Wayland,
}
impl Desktop {
    fn selected() -> Self {
        if crate::clipboard::wayland_selected() {
            Self::Wayland
        } else {
            Self::X11
        }
    }
    fn kind(self) -> &'static str {
        match self {
            Self::X11 => "x11",
            Self::Wayland => "wayland",
        }
    }
}
fn state(
    desktop: Desktop,
    properties: &HashMap<String, OwnedValue>,
    manager: &HashMap<String, OwnedValue>,
) -> Option<State> {
    let (uid, _): (u32, OwnedObjectPath) =
        properties.get("User")?.try_clone().ok()?.try_into().ok()?;
    if uid != rustix::process::geteuid().as_raw() {
        return None;
    }
    let kind = <&str>::try_from(properties.get("Type")?).ok()?;
    let class = <&str>::try_from(properties.get("Class")?).ok()?;
    let active = bool::try_from(properties.get("Active")?).ok()?;
    let locked = bool::try_from(properties.get("LockedHint")?).ok()?;
    let remote = bool::try_from(properties.get("Remote")?).ok()?;
    let sleeping = bool::try_from(manager.get("PreparingForSleep")?).ok()?;
    Some(
        if kind == desktop.kind() && class == "user" && active && !locked && !remote && !sleeping {
            State::Active
        } else {
            State::Idle
        },
    )
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Read {
    Session,
    Manager,
}
/// One observation from separate, non-atomic property reads. The session is read on
/// both sides of the manager: if at most one change happened in between, one of the
/// two pairs is entirely before or after it, so two unusable states cannot combine
/// into Active. Two or more changes inside one observation can still go unnoticed.
fn observe(
    desktop: Desktop,
    mut read: impl FnMut(Read) -> Result<HashMap<String, OwnedValue>, Reason>,
) -> Result<State, Reason> {
    let before = read(Read::Session)?;
    let manager = read(Read::Manager)?;
    let after = read(Read::Session)?;
    match (
        state(desktop, &before, &manager),
        state(desktop, &after, &manager),
    ) {
        (Some(State::Active), Some(State::Active)) => Ok(State::Active),
        (Some(_), Some(_)) => Ok(State::Idle),
        _ => Err(Reason::Unverified),
    }
}
/// The display server whose session was taken, kept to notice when it goes away.
enum Display {
    X11(Box<x11rb::rust_connection::RustConnection>),
    Wayland(UnixStream),
}
impl Display {
    fn alive(&self) -> bool {
        match self {
            Self::X11(display) => {
                use x11rb::connection::Connection as _;
                display.poll_for_event().is_ok()
            }
            // Nothing was asked, so a living compositor sends nothing.
            Self::Wayland(stream) => (&mut &*stream)
                .read(&mut [0; 1])
                .is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock),
        }
    }
}
/// Connect to the compositor which the clipboard uses, without sending anything.
fn compositor() -> Option<UnixStream> {
    let name = std::env::var_os("WAYLAND_DISPLAY")
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "wayland-0".into());
    let mut path = PathBuf::from(name);
    if !path.is_absolute() {
        path = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?).join(path);
    }
    let stream = UnixStream::connect(path.is_absolute().then_some(path)?).ok()?;
    stream.set_nonblocking(true).ok()?;
    Some(stream)
}
/// Whether a session can be the one of a compositor which has none of its own.
/// None when that cannot be told.
fn hosts_compositor(session: &HashMap<String, OwnedValue>) -> Option<bool> {
    let text = |name: &str| <&str>::try_from(session.get(name)?).ok();
    Some(
        text("Type")? == Desktop::Wayland.kind()
            && text("Class")? == "user"
            && text("State")? != "closing"
            && !bool::try_from(session.get("Remote")?).ok()?,
    )
}
/// The only element, if there is exactly one.
fn only<T>(candidates: impl IntoIterator<Item = T>) -> Option<T> {
    let mut candidates = candidates.into_iter();
    candidates.next().filter(|_| candidates.next().is_none())
}
fn properties(
    connection: &Connection,
    owner: &str,
    path: &str,
    interface: &str,
) -> zbus::Result<HashMap<String, OwnedValue>> {
    connection
        .call_method(
            Some(owner),
            path,
            Some("org.freedesktop.DBus.Properties"),
            "GetAll",
            &(interface,),
        )?
        .body()
        .deserialize()
}
/// The session of the selected compositor, by the kernel's word on who listens there.
fn compositor_session(
    connection: &Connection,
    owner: &str,
    manager: &Proxy,
) -> Option<(OwnedObjectPath, UnixStream)> {
    let stream = compositor()?;
    let peer = rustix::net::sockopt::socket_peercred(&stream).ok()?;
    let user = rustix::process::geteuid();
    if peer.uid != user {
        return None;
    }
    let pid = u32::try_from(peer.pid.as_raw_pid()).ok()?;
    let found: zbus::Result<OwnedObjectPath> = manager.call("GetSessionByPID", &(pid,));
    match found {
        Ok(session) => return Some((session, stream)),
        Err(zbus::Error::MethodError(name, ..)) if name.as_str() == NO_SESSION => {}
        Err(_) => return None,
    }
    // Plasma starts KWin from the user manager, outside any session, and KWin then takes
    // the user's graphical session from logind. Accept that only while there is no choice:
    // one local Wayland session of this user on a seat.
    type Listed = (String, u32, String, String, OwnedObjectPath);
    let listed: Vec<Listed> = manager.call("ListSessions", &()).ok()?;
    let mut candidates = Vec::new();
    for (_, uid, _, seat, path) in listed {
        if uid == user.as_raw()
            && !seat.is_empty()
            && hosts_compositor(&properties(connection, owner, path.as_str(), SESSION).ok()?)?
        {
            candidates.push(path);
        }
    }
    Some((only(candidates)?, stream))
}
struct Source {
    connection: Connection,
    owner: String,
    session: OwnedObjectPath,
    display: Option<Display>,
    desktop: Desktop,
}
impl Source {
    fn new(desktop: Desktop) -> Option<Self> {
        let connection = zbus::blocking::connection::Builder::system()
            .ok()?
            .method_timeout(Duration::from_millis(200))
            .build()
            .ok()?;
        let bus = Proxy::new(
            &connection,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
        )
        .ok()?;
        let owner: String = bus
            .call("GetNameOwner", &("org.freedesktop.login1",))
            .ok()?;
        let manager = Proxy::new(&connection, owner.as_str(), PATH, MANAGER).ok()?;
        let direct: zbus::Result<OwnedObjectPath> =
            manager.call("GetSessionByPID", &(std::process::id(),));
        let (session, display) = match direct {
            Ok(path) => (path, None),
            Err(_) if matches!(desktop, Desktop::Wayland) => {
                let (path, stream) = compositor_session(&connection, &owner, &manager)?;
                (path, Some(Display::Wayland(stream)))
            }
            Err(_) => {
                // User-manager/terminal children may have no logind session. Bind
                // to the actual local X11 socket peer, not XDG_SESSION_ID or a
                // guessed user's Display property. TCP/remote X11 has no Unix
                // peer credential and therefore cannot take this fallback.
                let (display, _) = x11rb::connect(None).ok()?;
                if rustix::net::sockopt::socket_domain(display.stream()).ok()?
                    != rustix::net::AddressFamily::UNIX
                {
                    return None;
                }
                let peer = rustix::net::sockopt::socket_peercred(display.stream()).ok()?;
                let pid = u32::try_from(peer.pid.as_raw_pid()).ok()?;
                let path = manager.call("GetSessionByPID", &(pid,)).ok()?;
                (path, Some(Display::X11(Box::new(display))))
            }
        };
        drop(manager);
        drop(bus);
        Some(Self {
            connection,
            owner,
            session,
            display,
            desktop,
        })
    }
    fn properties(&self, path: &str, interface: &str) -> zbus::Result<HashMap<String, OwnedValue>> {
        properties(&self.connection, &self.owner, path, interface)
    }
    /// The pinned owner disappeared, or the bus can no longer say it exists.
    fn lost(&self) -> Reason {
        let has_owner = self
            .connection
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "NameHasOwner",
                &(self.owner.as_str(),),
            )
            .and_then(|reply| reply.body().deserialize::<bool>());
        if matches!(has_owner, Ok(true)) {
            Reason::QueryFailed
        } else {
            Reason::BindingLost
        }
    }
    fn sample(&self) -> Result<State, Reason> {
        if self
            .display
            .as_ref()
            .is_some_and(|display| !display.alive())
        {
            return Err(Reason::BindingLost);
        }
        observe(self.desktop, |read| {
            match read {
                Read::Session => self.properties(self.session.as_str(), SESSION),
                Read::Manager => self.properties(PATH, MANAGER),
            }
            .map_err(|_| self.lost())
        })
    }
}
pub(crate) struct Monitor {
    snapshot: Arc<Mutex<Snapshot>>,
    stop: Arc<AtomicBool>,
}
impl Monitor {
    pub fn new() -> Self {
        let snapshot = Arc::new(Mutex::new(Snapshot::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let (output, done) = (snapshot.clone(), stop.clone());
        thread::spawn(move || {
            // Pin one unique service owner and session path for this pilot. A service
            // replacement/disconnect needs a fresh pilot; it cannot silently unlock.
            let Some(source) = Source::new(Desktop::selected()) else {
                if let Ok(mut output) = output.lock() {
                    output.failure = Some(Reason::SourceUnavailable);
                }
                return;
            };
            while !done.load(Ordering::Relaxed) {
                let at = SystemBootClock.now_ms().ok();
                let observed = source.sample();
                if let Ok(mut output) = output.lock() {
                    if let Ok(now) = SystemBootClock.now_ms() {
                        output.record(observed.ok().zip(at), now);
                        output.failure = match observed {
                            Err(reason) => Some(reason),
                            Ok(_) => output.sample.is_none().then_some(Reason::Stale),
                        };
                    } else {
                        *output = Snapshot::default();
                    }
                }
                thread::sleep(Duration::from_millis(SAMPLE_MS));
            }
        });
        Self { snapshot, stop }
    }
    pub fn state(&self) -> State {
        self.observe().state
    }
    pub(crate) fn observe(&self) -> Observed {
        let unknown = Observed::unknown(Reason::QueryFailed);
        let Ok(now) = SystemBootClock.now_ms() else {
            return unknown;
        };
        self.snapshot
            .lock()
            .map(|s| s.observed(now))
            .unwrap_or(unknown)
    }
}
impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}
/// Observe the same confirmed cache as the pilot without reading clipboard data.
pub(crate) fn probe() -> State {
    let monitor = Monitor::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    loop {
        let state = monitor.state();
        if state != State::Unknown || std::time::Instant::now() >= deadline {
            return state;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn properties() -> (HashMap<String, OwnedValue>, HashMap<String, OwnedValue>) {
        use zbus::zvariant::Str;
        let mut s = HashMap::new();
        s.insert(
            "User".into(),
            OwnedValue::try_from(zbus::zvariant::Value::from((
                rustix::process::geteuid().as_raw(),
                OwnedObjectPath::try_from("/org/freedesktop/login1/user/test").unwrap(),
            )))
            .unwrap(),
        );
        s.insert("Type".into(), Str::from("x11").into());
        s.insert("Class".into(), Str::from("user").into());
        for (name, value) in [("Active", true), ("LockedHint", false), ("Remote", false)] {
            s.insert(name.into(), value.into());
        }
        let m = HashMap::from([("PreparingForSleep".into(), false.into())]);
        (s, m)
    }
    #[test]
    fn only_complete_local_unlocked_x11_state_is_active() {
        let (mut s, mut m) = properties();
        assert_eq!(state(Desktop::X11, &s, &m), Some(State::Active));
        for (key, value) in [("Active", false), ("LockedHint", true), ("Remote", true)] {
            let (mut altered, m) = properties();
            altered.insert(key.into(), value.into());
            assert_eq!(state(Desktop::X11, &altered, &m), Some(State::Idle));
        }
        m.insert("PreparingForSleep".into(), true.into());
        assert_eq!(state(Desktop::X11, &s, &m), Some(State::Idle));
        s.remove("LockedHint");
        assert_eq!(state(Desktop::X11, &s, &m), None);
    }
    #[test]
    fn absent_wrong_typed_and_unsupported_session_properties_never_activate() {
        use zbus::zvariant::Str;
        for key in ["User", "Type", "Class", "Active", "LockedHint", "Remote"] {
            let (mut s, m) = properties();
            s.remove(key);
            assert_eq!(state(Desktop::X11, &s, &m), None);
        }
        let (s, mut m) = properties();
        m.clear();
        assert_eq!(state(Desktop::X11, &s, &m), None);
        let (mut s, m) = properties();
        s.insert("Active".into(), Str::from("false").into());
        assert_eq!(state(Desktop::X11, &s, &m), None);
        for (key, value) in [("Type", "wayland"), ("Class", "greeter")] {
            let (mut s, m) = properties();
            s.insert(key.into(), Str::from(value).into());
            assert_eq!(state(Desktop::X11, &s, &m), Some(State::Idle));
        }
    }
    #[test]
    fn a_session_is_active_only_for_the_clipboard_of_its_own_type() {
        use zbus::zvariant::Str;
        for (kind, desktop, expected) in [
            ("x11", Desktop::X11, State::Active),
            ("wayland", Desktop::Wayland, State::Active),
            ("x11", Desktop::Wayland, State::Idle),
            ("wayland", Desktop::X11, State::Idle),
            ("tty", Desktop::Wayland, State::Idle),
            ("unspecified", Desktop::Wayland, State::Idle),
        ] {
            let (mut s, m) = properties();
            s.insert("Type".into(), Str::from(kind).into());
            assert_eq!(state(desktop, &s, &m), Some(expected), "{kind}");
        }
        for (key, value) in [("Active", false), ("LockedHint", true), ("Remote", true)] {
            let (mut s, m) = properties();
            s.insert("Type".into(), Str::from("wayland").into());
            s.insert(key.into(), value.into());
            assert_eq!(state(Desktop::Wayland, &s, &m), Some(State::Idle), "{key}");
        }
    }
    #[test]
    fn a_compositor_without_a_session_needs_one_unambiguous_session() {
        use zbus::zvariant::Str;
        let session = || {
            let (mut s, _) = properties();
            s.insert("Type".into(), Str::from("wayland").into());
            s.insert("State".into(), Str::from("active").into());
            s
        };
        assert_eq!(hosts_compositor(&session()), Some(true));
        for (key, value) in [("Type", "x11"), ("Class", "greeter"), ("State", "closing")] {
            let mut s = session();
            s.insert(key.into(), Str::from(value).into());
            assert_eq!(hosts_compositor(&s), Some(false), "{key}");
        }
        let mut remote = session();
        remote.insert("Remote".into(), true.into());
        assert_eq!(hosts_compositor(&remote), Some(false));
        for key in ["Type", "Class", "State", "Remote"] {
            let mut s = session();
            s.remove(key);
            assert_eq!(hosts_compositor(&s), None, "{key}");
        }
        assert_eq!(only([1]), Some(1));
        assert_eq!(only([1, 2]), None);
        assert_eq!(only::<u8>([]), None);
    }
    #[test]
    fn another_users_session_is_never_accepted() {
        let (mut s, m) = properties();
        s.insert(
            "User".into(),
            OwnedValue::try_from(zbus::zvariant::Value::from((
                rustix::process::geteuid().as_raw().wrapping_add(1),
                OwnedObjectPath::try_from("/org/freedesktop/login1/user/other").unwrap(),
            )))
            .unwrap(),
        );
        assert_eq!(state(Desktop::X11, &s, &m), None);
    }
    /// Session/manager facts which can change while a session is observed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Truth {
        active: bool,
        locked: bool,
        remote: bool,
        sleeping: bool,
    }
    const SLEEPING: Truth = Truth {
        active: true,
        locked: false,
        remote: false,
        sleeping: true,
    };
    const LOCKED: Truth = Truth {
        active: true,
        locked: true,
        remote: false,
        sleeping: false,
    };
    fn truths() -> impl Iterator<Item = Truth> {
        (0..16u8).map(|bits| Truth {
            active: bits & 1 != 0,
            locked: bits & 2 != 0,
            remote: bits & 4 != 0,
            sleeping: bits & 8 != 0,
        })
    }
    fn usable(truth: Truth) -> bool {
        truth.active && !truth.locked && !truth.remote && !truth.sleeping
    }
    /// Run one observation with a scripted truth for each read, in call order.
    fn observe_reads(script: impl Fn(usize) -> Truth) -> State {
        let mut calls = 0;
        observe(Desktop::X11, |read| {
            let truth = script(calls);
            calls += 1;
            let (mut s, mut m) = properties();
            s.insert("Active".into(), truth.active.into());
            s.insert("LockedHint".into(), truth.locked.into());
            s.insert("Remote".into(), truth.remote.into());
            m.insert("PreparingForSleep".into(), truth.sleeping.into());
            Ok(match read {
                Read::Session => s,
                Read::Manager => m,
            })
        })
        .unwrap()
    }
    #[test]
    fn one_change_between_unusable_states_is_never_observed_as_active() {
        for old in truths().filter(|t| !usable(*t)) {
            for new in truths().filter(|t| !usable(*t)) {
                // The change lands before, inside or after each read. Inside a read,
                // any subset of its properties may already have the new value.
                for changing in 0..4 {
                    for mask in 0..16u8 {
                        let mixed = Truth {
                            active: if mask & 1 != 0 {
                                new.active
                            } else {
                                old.active
                            },
                            locked: if mask & 2 != 0 {
                                new.locked
                            } else {
                                old.locked
                            },
                            remote: if mask & 4 != 0 {
                                new.remote
                            } else {
                                old.remote
                            },
                            sleeping: if mask & 8 != 0 {
                                new.sleeping
                            } else {
                                old.sleeping
                            },
                        };
                        let observed = observe_reads(|call| match call.cmp(&changing) {
                            std::cmp::Ordering::Less => old,
                            std::cmp::Ordering::Equal => mixed,
                            std::cmp::Ordering::Greater => new,
                        });
                        assert_eq!(
                            observed,
                            State::Idle,
                            "{old:?} -> {new:?} at read {changing}, mask {mask}"
                        );
                    }
                }
            }
        }
    }
    #[test]
    fn two_changes_inside_one_observation_are_a_known_limit() {
        // Not a desired property: polling cannot see sleeping -> locked -> sleeping
        // when each read lands on its harmless side. One such observation stays
        // unconfirmed; an unbroken run of them would be reported as Active.
        let flapping = || observe_reads(|call| if call == 1 { LOCKED } else { SLEEPING });
        let mut snapshot = Snapshot::default();
        snapshot.record(Some((State::Idle, 100)), 100);
        snapshot.record(Some((flapping(), 175)), 175);
        assert_eq!(snapshot.state(175), State::Unknown);
        snapshot.record(Some((observe_reads(|_| LOCKED), 250)), 250);
        assert_eq!(snapshot.state(250), State::Idle);
        snapshot.record(Some((flapping(), 325)), 325);
        snapshot.record(Some((flapping(), 400)), 400);
        assert_eq!(snapshot.state(400), State::Active);
    }
    #[test]
    fn a_failed_read_at_any_position_fails_the_observation() {
        for failing in 0..3 {
            let mut calls = 0;
            let observed = observe(Desktop::X11, |read| {
                calls += 1;
                if calls == failing + 1 {
                    return Err(Reason::QueryFailed);
                }
                let (s, m) = properties();
                Ok(if read == Read::Session { s } else { m })
            });
            assert_eq!(observed, Err(Reason::QueryFailed));
        }
    }
    #[test]
    #[ignore = "Reads actual login1/local X11 state without clipboard access"]
    fn live_local_session_binding_is_available() {
        let source = Source::new(Desktop::selected())
            .expect("No unambiguous local logind/X11 binding available");
        assert!(
            source.sample().is_ok(),
            "Local session properties were incomplete or foreign"
        );
    }
    #[test]
    fn one_active_sample_between_idle_observations_cannot_unlock() {
        let mut snapshot = Snapshot::default();
        snapshot.record(Some((State::Idle, 100)), 100);
        snapshot.record(Some((State::Active, 175)), 175);
        assert_eq!(snapshot.state(175), State::Unknown);
        snapshot.record(Some((State::Idle, 250)), 250);
        assert_eq!(snapshot.state(250), State::Idle);
    }
    #[test]
    fn active_confirmation_takes_time_but_idle_is_immediate() {
        let mut snapshot = Snapshot::default();
        snapshot.record(Some((State::Active, 100)), 100);
        assert_eq!(snapshot.state(100), State::Unknown);
        snapshot.record(Some((State::Active, 174)), 174);
        assert_eq!(snapshot.state(174), State::Unknown);
        snapshot.record(Some((State::Active, 175)), 175);
        assert_eq!(snapshot.state(175), State::Active);
        snapshot.record(Some((State::Idle, 176)), 176);
        assert_eq!(snapshot.state(176), State::Idle);
    }
    #[test]
    fn missing_or_unknown_observations_require_new_active_confirmation() {
        for observation in [None, Some((State::Unknown, 200)), Some((State::Idle, 200))] {
            let mut snapshot = Snapshot::default();
            snapshot.record(Some((State::Active, 100)), 100);
            snapshot.record(Some((State::Active, 175)), 175);
            assert_eq!(snapshot.state(175), State::Active);
            snapshot.record(observation, 200);
            assert_ne!(snapshot.state(200), State::Active);
            snapshot.record(Some((State::Active, 275)), 275);
            assert_eq!(snapshot.state(275), State::Unknown);
            snapshot.record(Some((State::Active, 350)), 350);
            assert_eq!(snapshot.state(350), State::Active);
        }
    }
    #[test]
    fn stale_late_future_or_regressed_samples_cannot_bridge_active_confirmation() {
        for (observation, now) in [
            ((State::Active, 500), 500), // A gap longer than the cache lifetime.
            ((State::Active, 150), 250), // Query start moved backwards.
            ((State::Active, 500), 801), // Query completed too late.
            ((State::Active, 900), 850), // Completion clock moved backwards.
            ((State::Active, 350), 500), // Start gap is fresh, completion gap is stale.
        ] {
            let mut snapshot = Snapshot::default();
            snapshot.record(Some((State::Active, 100)), 100);
            snapshot.record(Some((State::Active, 175)), 175);
            snapshot.record(Some(observation), now);
            assert_ne!(snapshot.state(now), State::Active);
            snapshot.record(Some((State::Active, 1000)), 1000);
            assert_eq!(snapshot.state(1000), State::Unknown);
            snapshot.record(Some((State::Active, 1075)), 1075);
            assert_eq!(snapshot.state(1075), State::Active);
        }
    }
    #[test]
    fn unknown_reasons_distinguish_confirmation_staleness_and_failures() {
        let mut s = Snapshot::default();
        assert_eq!(s.observed(0), Observed::unknown(Reason::Starting));
        s.record(Some((State::Active, 25)), 25);
        assert_eq!(s.observed(25), Observed::unknown(Reason::Confirming));
        s.record(Some((State::Active, 100)), 100);
        assert_eq!(s.observed(100), Observed::known(State::Active));
        assert_eq!(s.observed(401), Observed::unknown(Reason::Stale));
        s.record(None, 400);
        s.failure = Some(Reason::BindingLost);
        assert_eq!(s.observed(400), Observed::unknown(Reason::BindingLost));
    }
    #[test]
    fn missing_stale_or_backward_clock_samples_are_unknown() {
        assert_eq!(Snapshot::default().state(100), State::Unknown);
        let mut s = Snapshot::default();
        s.record(Some((State::Active, 25)), 25);
        s.record(Some((State::Active, 100)), 100);
        assert_eq!(s.state(100), State::Active);
        assert_eq!(s.state(401), State::Unknown);
        assert_eq!(s.state(99), State::Unknown);
    }
}
