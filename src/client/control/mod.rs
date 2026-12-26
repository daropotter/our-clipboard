//! The local control channel of a running client: other programs of the same user ask it for its
//! status, pause and resume it, or stop it.
//!
//! **Pause** ends the session: the connections close and buffered text is dropped, as after a
//! Pause marker. Unlike with a marker the process stays, holding only the profile's control lock
//! and this socket. **Resume** begins a new session, with a new quiet period and nothing from
//! before. A client is never paused at its start. Commands are only noted here; the session asks
//! for them at each turn of its loop, where it also looks for the marker.
//!
//! **Endpoint.** On Linux and macOS `client run` owns one Unix domain socket, `control.sock` in
//! the directory of its identity profile. It is never TCP, never an abstract name and never
//! outside that directory. On Windows it owns one named pipe in the local pipe namespace, derived
//! from that directory, with an owner-only descriptor and remote clients rejected. `control.lock`
//! in the profile directory is held for the whole run, so a profile has one client at a time.
//! A command line, a later GUI and a later login service are all just callers of this endpoint.
//!
//! **Protocol.** One request and one answer per connection, each a single JSON line of bounded
//! size ([`wire`]). Neither carries clipboard text, keys, names, addresses or credentials; the
//! status holds only what the status records in `docs/PILOT-STATUS.md` say.
//!
//! **Isolation.** The endpoint has its own thread and serves one caller at a time within a fixed
//! deadline. It shares nothing with the session but [`Control`], whose lock is never held
//! during input or output, so no caller can make the session wait.
//!
//! **Threat model.**
//! - Other local users are kept out twice: directory 0700 and socket 0600 on Unix, or an
//!   owner-only descriptor and process-token checks on a Windows named pipe, and the kernel's
//!   record of who connected. Callers check the owner of the other end too.
//! - Programs of the same user are out of scope. They could already read the clipboard; here they
//!   learn the status and can pause or stop the client.
//! - A stale Unix socket is removed only under the lock, if it is ours and refuses connections.
//!   A Windows named pipe disappears with the process; one created by somebody else stops the
//!   start and is never taken over.
//! - On Unix links are not followed: a symlink, or anything else which is not our socket, at the
//!   path is refused and left alone. Only this user can change entries of the checked directory,
//!   and it is checked again after binding in case one of its parents was exchanged. On Windows
//!   the profile directory must be a real private directory of this user, not a reparse point.
//! - The superuser is not kept out by the file system, but is refused like any other user on
//!   Unix; on Windows another user is refused by the pipe descriptor and its process token.
//!
mod command;
#[cfg(any(target_os = "linux", target_os = "macos"))]
// Without a credential store there is no profile to run, and so no endpoint outside the tests.
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
pub(super) mod endpoint;
mod notice;
#[cfg(windows)]
// Without a credential store there is no profile to run, and so no endpoint outside the tests.
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
pub(super) mod windows;
mod wire;

pub use command::run as command;
pub(crate) use notice::Notice;

use crate::transport::pilot::host::State;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use wire::{LinkStatus, Reason, Request, Status, Wanted};

/// How often a paused client looks for its Pause marker.
const MARKER_POLL: Duration = Duration::from_millis(100);

/// What the session and the endpoint share.
#[derive(Clone)]
pub(crate) struct Control(Arc<(Mutex<Shared>, Condvar)>);
struct Shared {
    wanted: Wanted,
    /// The running session has to end. Resume does not take it back, so that a quick Pause and
    /// Resume still ends the session.
    interrupted: bool,
    /// No session is left, and none of what it held.
    parked: bool,
    state: State,
    retry_in_ms: Option<u64>,
    links: BTreeMap<usize, (State, Option<u64>)>,
    last_error: Option<State>,
    /// Why something does not work, for the client as a whole, which includes the connection of a
    /// pair, and for the links of a group.
    notices: BTreeSet<Notice>,
    link_notices: BTreeMap<usize, BTreeSet<Notice>>,
    pair_ready: bool,
}
impl Default for Control {
    fn default() -> Self {
        let shared = Shared {
            wanted: Wanted::Run,
            interrupted: false,
            parked: false,
            state: State::Starting,
            retry_in_ms: None,
            links: BTreeMap::new(),
            last_error: None,
            notices: BTreeSet::new(),
            link_notices: BTreeMap::new(),
            pair_ready: false,
        };
        Self(Arc::new((Mutex::new(shared), Condvar::new())))
    }
}
impl Control {
    /// Every change is complete before the lock is released, so a poisoned one is still usable.
    fn shared(&self) -> MutexGuard<'_, Shared> {
        self.0.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// The state of the client, as in a status record.
    pub fn publish(&self, state: State, retry_in_ms: Option<u64>) {
        let mut shared = self.shared();
        (shared.state, shared.retry_in_ms) = (state, retry_in_ms);
        if !connected(state) {
            shared.notices.retain(|n| !n.ends_with_connection());
            shared.pair_ready = false;
        }
        shared.note(state);
    }
    /// The state of one link of a group, counted from 1. An ended link is not listed any more.
    pub fn publish_link(&self, link: usize, state: State, retry_in_ms: Option<u64>) {
        let mut shared = self.shared();
        if state == State::Ended {
            shared.links.remove(&link);
            shared.link_notices.remove(&link);
        } else {
            let before = shared.links.insert(link, (state, retry_in_ms));
            if let Some(notices) = shared.link_notices.get_mut(&link)
                && !connected(state)
            {
                notices.retain(|n| !n.ends_with_connection());
            }
            // Only the change: an event of a ready link can name a reason as well.
            if state == State::Ready && before.is_none_or(|(before, _)| before != State::Ready) {
                if let Some(notices) = shared.link_notices.get_mut(&link) {
                    notices.retain(|n| !n.ends_when_ready());
                }
                shared.notices.retain(|n| !n.ends_when_ready());
            }
        }
        shared.note(state);
    }
    /// Whether the connection of a pair is ready, also while the client is Idle.
    pub fn pair_ready(&self, ready: bool) {
        let mut shared = self.shared();
        if ready && !shared.pair_ready {
            shared.notices.retain(|n| !n.ends_when_ready());
        }
        shared.pair_ready = ready;
    }
    /// An event has named a reason, for a link of a group or for the client as a whole.
    pub fn notice(&self, link: Option<usize>, notice: Notice) {
        let mut shared = self.shared();
        match link {
            Some(link) => shared.link_notices.entry(link).or_default().insert(notice),
            None => shared.notices.insert(notice),
        };
    }
    /// The condition of this reason, which is about the client as a whole, has ended.
    pub fn settled(&self, notice: Notice) {
        self.shared().notices.remove(&notice);
    }
    /// The answer to `status`, as a caller gets it.
    #[cfg(test)]
    pub fn answer(&self) -> serde_json::Value {
        serde_json::to_value(self.shared().status()).unwrap()
    }
    /// The state in which a command ends the running session, if one does.
    pub fn interruption(&self) -> Option<State> {
        let shared = self.shared();
        shared.interrupted.then_some(match shared.wanted {
            Wanted::Stop => State::Ended,
            Wanted::Run | Wanted::Pause => State::Paused,
        })
    }
    /// After a command has ended the session: wait for what comes next. True if a new session is
    /// wanted, false after Stop or once `marker` says that the client has to end.
    pub fn next_session(
        &self,
        marker: impl Fn() -> Result<bool, &'static str>,
    ) -> Result<bool, &'static str> {
        loop {
            if marker()? {
                return Ok(false);
            }
            let mut shared = self.shared();
            match shared.wanted {
                Wanted::Stop => return Ok(false),
                Wanted::Run => {
                    (shared.interrupted, shared.parked) = (false, false);
                    shared.forget_session();
                    (shared.state, shared.retry_in_ms) = (State::Starting, None);
                    return Ok(true);
                }
                Wanted::Pause => {
                    (shared.state, shared.retry_in_ms) = (State::Paused, None);
                    shared.forget_session();
                    shared.parked = true;
                    let waited = self.0.1.wait_timeout(shared, MARKER_POLL);
                    drop(waited.unwrap_or_else(PoisonError::into_inner));
                }
            }
        }
    }
    /// Never waits for the session. The answer tells the state at this moment.
    fn command(&self, request: Request) -> Result<Status, Reason> {
        let mut shared = self.shared();
        let wanted = match request {
            Request::Status => return Ok(shared.status()),
            _ if shared.wanted == Wanted::Stop && request != Request::Stop => {
                return Err(Reason::Stopping);
            }
            Request::Pause => Wanted::Pause,
            Request::Resume => Wanted::Run,
            Request::Stop => Wanted::Stop,
        };
        shared.wanted = wanted;
        shared.interrupted |= wanted != Wanted::Run;
        self.0.1.notify_all();
        Ok(shared.status())
    }
}
/// A state in which there is an authenticated connection, for a pair or a link.
fn connected(state: State) -> bool {
    matches!(state, State::Synchronizing | State::Ready | State::Idle)
}
fn names(notices: &BTreeSet<Notice>) -> Vec<String> {
    notices.iter().map(|n| n.name().into()).collect()
}
impl Shared {
    fn forget_session(&mut self) {
        self.links.clear();
        self.link_notices.clear();
        self.notices.clear();
        self.pair_ready = false;
    }
    fn status(&self) -> Status {
        let shared = self;
        Status {
            state: shared.state,
            requested: shared.wanted,
            pending: shared.interrupted && !(shared.parked && shared.wanted == Wanted::Pause),
            retry_in_ms: shared.retry_in_ms,
            links: shared
                .links
                .iter()
                .map(|(link, (link_state, retry_in_ms))| LinkStatus {
                    link: *link,
                    link_state: *link_state,
                    retry_in_ms: *retry_in_ms,
                    reasons: shared.link_notices.get(link).map(names).unwrap_or_default(),
                })
                .collect(),
            last_error: shared.last_error,
            reasons: names(&shared.notices),
        }
    }
    /// Remember the kind of a failure after the client has recovered from it.
    fn note(&mut self, state: State) {
        if matches!(
            state,
            State::Backoff
                | State::RelayAccessDenied
                | State::PeerRejected
                | State::MembershipConflict
                | State::MembershipRefused
                | State::Failed
        ) {
            self.last_error = Some(state);
        }
    }
}

/// Status, or another request by its name, to the client which runs with this profile directory.
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(super) fn ask(directory: &std::path::Path, request: &str) -> Option<serde_json::Value> {
    let line = format!(r#"{{"version":1,"request":"{request}"}}"#);
    match endpoint::call(directory, Request::decode(line.as_bytes()).unwrap()) {
        Ok(wire::Answer::Ok { status }) => serde_json::to_value(status).ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
