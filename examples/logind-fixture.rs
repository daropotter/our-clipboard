//! Test-only login1 service for private container D-Bus instances. Never run on a system bus.
//!
//! `logind-fixture STATE READY` re-reads a mutable state file for every property.
//! Optional files next to it: `.pid`, the only process inside the session; `.type`, the
//! session type (default `x11`); `.other`, the state of a second session on the seat.
//! `logind-fixture --script SCRIPT READY` answers an exact sequence of property reads:
//! `{"repeat_from": N, "calls": [{"read": "session", "state": "sleep", ...}]}`. After the
//! last call the script continues at `repeat_from`. Optional call fields: `mix` (property
//! name to the state supplying its value), `delay_ms` before replying, and `fail`
//! (`"error"`, or `"exit"` to drop the bus name without replying). Reads arriving in
//! another order end the fixture. Served calls are appended to `SCRIPT.served`.
#[cfg(target_os = "linux")]
mod fixture {
    use std::{
        collections::HashMap,
        io::Write,
        path::{Path, PathBuf},
        thread,
        time::Duration,
    };
    use zbus::{
        fdo,
        zvariant::{OwnedObjectPath, OwnedValue, Str, Value},
    };
    const SESSION: &str = "/org/freedesktop/login1/session/test";
    const OTHER: &str = "/org/freedesktop/login1/session/other";
    #[derive(Debug, zbus::DBusError)]
    #[zbus(prefix = "org.freedesktop.login1")]
    enum LoginError {
        #[zbus(error)]
        ZBus(zbus::Error),
        NoSessionForPID(String),
    }
    fn session_type(state: &Path) -> String {
        std::fs::read_to_string(state.with_extension("type")).unwrap_or_else(|_| "x11".into())
    }
    #[derive(Clone)]
    struct State(PathBuf);
    impl State {
        fn read(&self) -> String {
            std::fs::read_to_string(&self.0).unwrap_or_else(|_| "unknown".into())
        }
    }
    fn session_pid(state: &Path) -> Option<u32> {
        std::fs::read_to_string(state.with_extension("pid"))
            .ok()?
            .parse()
            .ok()
    }
    struct Manager(State);
    #[zbus::interface(name = "org.freedesktop.login1.Manager")]
    impl Manager {
        #[zbus(name = "GetSessionByPID")]
        fn get_session_by_pid(&self, pid: u32) -> Result<OwnedObjectPath, LoginError> {
            // Zero would mean the caller; the client has to name a process.
            if pid == 0 || session_pid(&self.0.0) != Some(pid) {
                return Err(LoginError::NoSessionForPID(
                    "No session for this PID".into(),
                ));
            }
            Ok(SESSION.try_into().unwrap())
        }
        fn list_sessions(&self) -> Vec<(String, u32, String, String, OwnedObjectPath)> {
            let uid = rustix::process::geteuid().as_raw();
            let mut paths = vec![SESSION];
            if self.0.0.with_extension("other").exists() {
                paths.push(OTHER);
            }
            paths
                .into_iter()
                .map(|path| {
                    let id = path.rsplit('/').next().unwrap().to_owned();
                    let path = path.try_into().unwrap();
                    (id, uid, "tester".to_owned(), "seat0".to_owned(), path)
                })
                .collect()
        }
        #[zbus(property)]
        fn preparing_for_sleep(&self) -> bool {
            self.0.read() == "sleep"
        }
    }
    struct Session(State);
    #[zbus::interface(name = "org.freedesktop.login1.Session")]
    impl Session {
        #[zbus(property)]
        fn user(&self) -> fdo::Result<(u32, OwnedObjectPath)> {
            let state = self.0.read();
            if state == "missing-user" {
                return Err(fdo::Error::Failed("Test user unavailable".into()));
            }
            let uid = rustix::process::geteuid().as_raw();
            Ok((
                if state == "foreign-user" {
                    uid.wrapping_add(1)
                } else {
                    uid
                },
                "/org/freedesktop/login1/user/test".try_into().unwrap(),
            ))
        }
        #[zbus(property, name = "Type")]
        fn kind(&self) -> String {
            match self.0.read().as_str() {
                state @ ("x11" | "wayland" | "tty") => state.into(),
                _ => session_type(&self.0.0),
            }
        }
        #[zbus(property)]
        fn state(&self) -> String {
            match self.0.read().as_str() {
                "closing" => "closing",
                "inactive" => "online",
                _ => "active",
            }
            .into()
        }
        #[zbus(property)]
        fn class(&self) -> &str {
            if self.0.read() == "greeter" {
                "greeter"
            } else {
                "user"
            }
        }
        #[zbus(property)]
        fn active(&self) -> bool {
            self.0.read() != "inactive"
        }
        #[zbus(property)]
        fn remote(&self) -> bool {
            self.0.read() == "remote"
        }
        #[zbus(property)]
        fn locked_hint(&self) -> fdo::Result<bool> {
            match self.0.read().as_str() {
                "unknown" => Err(fdo::Error::Failed("Test state unavailable".into())),
                "locked" => Ok(true),
                _ => Ok(false),
            }
        }
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Script {
        calls: Vec<Call>,
        repeat_from: usize,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Call {
        read: Interface,
        state: String,
        #[serde(default)]
        mix: HashMap<String, String>,
        #[serde(default)]
        delay_ms: u64,
        fail: Option<Fail>,
    }
    #[derive(Debug, Clone, Copy, PartialEq, serde::Deserialize)]
    #[serde(rename_all = "lowercase")]
    enum Interface {
        Session,
        Manager,
    }
    #[derive(Clone, Copy, PartialEq, serde::Deserialize)]
    #[serde(rename_all = "lowercase")]
    enum Fail {
        Error,
        Exit,
    }
    impl Call {
        fn state(&self, property: &str) -> &str {
            self.mix.get(property).unwrap_or(&self.state)
        }
        fn properties(&self, kind: &str) -> zbus::Result<HashMap<&'static str, OwnedValue>> {
            let is = |property: &str, state: &str| self.state(property) == state;
            let mut properties = match self.read {
                Interface::Manager => {
                    HashMap::from([("PreparingForSleep", is("PreparingForSleep", "sleep").into())])
                }
                Interface::Session => HashMap::from([
                    (
                        "User",
                        OwnedValue::try_from(Value::from((
                            rustix::process::geteuid().as_raw(),
                            OwnedObjectPath::try_from("/org/freedesktop/login1/user/test")?,
                        )))?,
                    ),
                    ("Type", Str::from(kind.to_owned()).into()),
                    ("Class", Str::from("user").into()),
                    ("Active", (!is("Active", "inactive")).into()),
                    ("Remote", is("Remote", "remote").into()),
                    ("LockedHint", is("LockedHint", "locked").into()),
                ]),
            };
            if is("LockedHint", "unknown") {
                properties.remove("LockedHint");
            }
            Ok(properties)
        }
    }
    /// Single-threaded, so replies leave in exactly the scripted order.
    fn scripted(path: &Path, ready: &Path) -> Result<(), Box<dyn std::error::Error>> {
        let script: Script = serde_json::from_slice(&std::fs::read(path)?)?;
        let known = |state: &String| {
            ["active", "locked", "inactive", "sleep", "remote", "unknown"].contains(&state.as_str())
        };
        if script.repeat_from >= script.calls.len()
            || !script
                .calls
                .iter()
                .all(|c| known(&c.state) && c.mix.values().all(known))
        {
            return Err("Invalid script".into());
        }
        let mut served = std::fs::File::create(path.with_extension("served"))?;
        let connection = zbus::blocking::connection::Builder::system()?.build()?;
        let messages = zbus::blocking::MessageIterator::from(&connection);
        connection.request_name("org.freedesktop.login1")?;
        std::fs::write(ready, [])?;
        let mut next = 0;
        for message in messages {
            let message = message?;
            let header = message.header();
            if header.message_type() != zbus::message::Type::MethodCall {
                continue;
            }
            let member = header.member().map(|m| m.as_str());
            if member == Some("GetSessionByPID") {
                let pid: u32 = message.body().deserialize()?;
                if session_pid(path) == Some(pid) {
                    connection.reply(&header, &OwnedObjectPath::try_from(SESSION)?)?;
                } else {
                    connection.reply_dbus_error(
                        &header,
                        fdo::Error::Failed("No session for this PID".into()),
                    )?;
                }
                continue;
            }
            let body = message.body();
            let read = match (member, body.deserialize::<&str>()?) {
                (Some("GetAll"), "org.freedesktop.login1.Session") => Interface::Session,
                (Some("GetAll"), "org.freedesktop.login1.Manager") => Interface::Manager,
                _ => return Err("Unexpected call".into()),
            };
            let call = &script.calls[next];
            if call.read != read {
                return Err("Unexpected read order".into());
            }
            writeln!(served, "{next}")?;
            next += 1;
            if next == script.calls.len() {
                next = script.repeat_from;
            }
            thread::sleep(Duration::from_millis(call.delay_ms));
            match call.fail {
                Some(Fail::Exit) => return Ok(()),
                Some(Fail::Error) => connection.reply_dbus_error(
                    &header,
                    fdo::Error::Failed("Test read unavailable".into()),
                )?,
                None => connection.reply(&header, &call.properties(&session_type(path))?)?,
            }
        }
        Ok(())
    }
    pub fn run() -> Result<(), Box<dyn std::error::Error>> {
        let args: Vec<_> = std::env::args_os().collect();
        if args.len() == 4 && args[1] == "--script" {
            return scripted(Path::new(&args[2]), Path::new(&args[3]));
        }
        if args.len() != 3 {
            return Err("Expected state and readiness paths".into());
        }
        let state = State(args[1].clone().into());
        let other = State(state.0.with_extension("other"));
        let _connection = zbus::blocking::connection::Builder::system()?
            .serve_at("/org/freedesktop/login1", Manager(state.clone()))?
            .serve_at(SESSION, Session(state))?
            .serve_at(OTHER, Session(other))?
            .name("org.freedesktop.login1")?
            .build()?;
        std::fs::write(&args[2], [])?;
        loop {
            thread::sleep(Duration::from_secs(1));
        }
    }
}
#[cfg(target_os = "linux")]
fn main() {
    if fixture::run().is_err() {
        eprintln!("Private login1 fixture failed; details omitted.");
        std::process::exit(2);
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Private login1 fixture requires Linux.");
}
