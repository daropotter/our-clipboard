//! Opt-in X11 session gate. Unknown/stale logind observations never enable clipboard work.
use crate::freshness::{BootClock, SystemBootClock};
pub(crate) use crate::session_watch::State;
use crate::session_watch::{Observed, Reason};
use std::{
    collections::HashMap,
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
const SAMPLE_MS: u64 = 75;
const MAX_AGE_MS: u64 = 300;
const ACTIVE_CONFIRM_MS: u64 = SAMPLE_MS;
#[derive(Default)]
struct Snapshot {
    sample: Option<(State, u64)>,
    active_since: Option<u64>,
    /// Diagnostic only: why there is no sample. Never affects gating.
    failure: Option<Reason>,
}
impl Snapshot {
    fn record(&mut self, observation: Option<(State, u64)>, now: u64) {
        // The old cache must still be fresh when the new query completes. A
        // slow query cannot bridge a stale interval using its earlier start time.
        if self
            .sample
            .is_none_or(|(_, at)| now < at || now - at > MAX_AGE_MS)
        {
            self.active_since = None;
        }
        let Some((observed, at)) = observation.filter(|(_, at)| {
            now >= *at
                && now - *at <= MAX_AGE_MS
                && self.sample.is_none_or(|(_, previous)| *at >= previous)
        }) else {
            *self = Self::default();
            return;
        };
        let reported = if observed == State::Active {
            let since = *self.active_since.get_or_insert(at);
            if at.saturating_sub(since) >= ACTIVE_CONFIRM_MS {
                State::Active
            } else {
                State::Unknown
            }
        } else {
            self.active_since = None;
            observed
        };
        self.sample = Some((reported, at));
    }
    fn state(&self, now: u64) -> State {
        match self.sample {
            Some((state, at)) if now >= at && now - at <= MAX_AGE_MS => state,
            _ => State::Unknown,
        }
    }
    fn observed(&self, now: u64) -> Observed {
        match (self.state(now), self.sample) {
            // A fresh Unknown sample only comes from Active awaiting confirmation.
            (State::Unknown, Some((_, at))) if now >= at && now - at <= MAX_AGE_MS => {
                Observed::unknown(Reason::Confirming)
            }
            (State::Unknown, Some(_)) => Observed::unknown(Reason::Stale),
            (State::Unknown, None) => Observed::unknown(self.failure.unwrap_or(Reason::Starting)),
            (state, _) => Observed::known(state),
        }
    }
}
fn state(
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
        if kind == "x11" && class == "user" && active && !locked && !remote && !sleeping {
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
    mut read: impl FnMut(Read) -> Result<HashMap<String, OwnedValue>, Reason>,
) -> Result<State, Reason> {
    let before = read(Read::Session)?;
    let manager = read(Read::Manager)?;
    let after = read(Read::Session)?;
    match (state(&before, &manager), state(&after, &manager)) {
        (Some(State::Active), Some(State::Active)) => Ok(State::Active),
        (Some(_), Some(_)) => Ok(State::Idle),
        _ => Err(Reason::Unverified),
    }
}
struct Source {
    connection: Connection,
    owner: String,
    session: OwnedObjectPath,
    display: Option<x11rb::rust_connection::RustConnection>,
}
impl Source {
    fn new() -> Option<Self> {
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
                (path, Some(display))
            }
        };
        drop(manager);
        drop(bus);
        Some(Self {
            connection,
            owner,
            session,
            display,
        })
    }
    fn properties(&self, path: &str, interface: &str) -> zbus::Result<HashMap<String, OwnedValue>> {
        self.connection
            .call_method(
                Some(self.owner.as_str()),
                path,
                Some("org.freedesktop.DBus.Properties"),
                "GetAll",
                &(interface,),
            )?
            .body()
            .deserialize()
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
        if let Some(display) = &self.display {
            use x11rb::connection::Connection as _;
            display.poll_for_event().map_err(|_| Reason::BindingLost)?;
        }
        observe(|read| {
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
            let Some(source) = Source::new() else {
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
        assert_eq!(state(&s, &m), Some(State::Active));
        for (key, value) in [("Active", false), ("LockedHint", true), ("Remote", true)] {
            let (mut altered, m) = properties();
            altered.insert(key.into(), value.into());
            assert_eq!(state(&altered, &m), Some(State::Idle));
        }
        m.insert("PreparingForSleep".into(), true.into());
        assert_eq!(state(&s, &m), Some(State::Idle));
        s.remove("LockedHint");
        assert_eq!(state(&s, &m), None);
    }
    #[test]
    fn absent_wrong_typed_and_unsupported_session_properties_never_activate() {
        use zbus::zvariant::Str;
        for key in ["User", "Type", "Class", "Active", "LockedHint", "Remote"] {
            let (mut s, m) = properties();
            s.remove(key);
            assert_eq!(state(&s, &m), None);
        }
        let (s, mut m) = properties();
        m.clear();
        assert_eq!(state(&s, &m), None);
        let (mut s, m) = properties();
        s.insert("Active".into(), Str::from("false").into());
        assert_eq!(state(&s, &m), None);
        for (key, value) in [("Type", "wayland"), ("Class", "greeter")] {
            let (mut s, m) = properties();
            s.insert(key.into(), Str::from(value).into());
            assert_eq!(state(&s, &m), Some(State::Idle));
        }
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
        assert_eq!(state(&s, &m), None);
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
        observe(|read| {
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
            let observed = observe(|read| {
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
        let source = Source::new().expect("No unambiguous local logind/X11 binding available");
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
