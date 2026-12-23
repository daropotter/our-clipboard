//! The local control channel of a running client: other programs of the same user ask it for its
//! status.
//!
//! **Endpoint.** `client run` owns one Unix domain socket, `control.sock` in the directory of its
//! identity profile. It is never TCP, never an abstract name and never outside that directory.
//! `control.lock` beside it is held for the whole run, so a profile has one client at a time and
//! a socket found while holding the lock is left over from a dead one. A command line, a later
//! GUI and a later login service are all just callers of this socket.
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
//! - Other local users are kept out twice: directory 0700 and socket 0600, both owned by this
//!   user, and the kernel's record of who connected. Callers check the owner of the other end too.
//! - Programs of the same user are out of scope. They could already read the clipboard; here they
//!   learn the status.
//! - A stale socket is removed only under the lock, if it is ours and refuses connections.
//! - Links are not followed: a symlink, or anything else which is not our socket, at the path is
//!   refused and left alone. Only this user can change entries of the checked directory, and it
//!   is checked again after binding in case one of its parents was exchanged.
//! - The superuser is not kept out by the file system, but is refused like any other user.
//!
//! Windows has no endpoint yet; it would be a named pipe with the same protocol.
mod command;
#[cfg(any(target_os = "linux", target_os = "macos"))]
// Without a credential store there is no profile to run, and so no endpoint outside the tests.
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
pub(super) mod endpoint;
mod wire;

pub use command::run as command;

use crate::transport::pilot::host::State;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};
use wire::{LinkStatus, Status};

/// What the session and the endpoint share.
#[derive(Clone)]
pub(crate) struct Control(Arc<Mutex<Shared>>);
struct Shared {
    state: State,
    retry_in_ms: Option<u64>,
    links: BTreeMap<usize, (State, Option<u64>)>,
    last_error: Option<State>,
}
impl Default for Control {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(Shared {
            state: State::Starting,
            retry_in_ms: None,
            links: BTreeMap::new(),
            last_error: None,
        })))
    }
}
impl Control {
    /// Every change is complete before the lock is released, so a poisoned one is still usable.
    fn shared(&self) -> MutexGuard<'_, Shared> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// The state of the client, as in a status record.
    pub fn publish(&self, state: State, retry_in_ms: Option<u64>) {
        let mut shared = self.shared();
        (shared.state, shared.retry_in_ms) = (state, retry_in_ms);
        shared.note(state);
    }
    /// The state of one link of a group, counted from 1. An ended link is not listed any more.
    pub fn publish_link(&self, link: usize, state: State, retry_in_ms: Option<u64>) {
        let mut shared = self.shared();
        if state == State::Ended {
            shared.links.remove(&link);
        } else {
            shared.links.insert(link, (state, retry_in_ms));
        }
        shared.note(state);
    }
    fn status(&self) -> Status {
        let shared = self.shared();
        Status {
            state: shared.state,
            retry_in_ms: shared.retry_in_ms,
            links: shared
                .links
                .iter()
                .map(|(link, (link_state, retry_in_ms))| LinkStatus {
                    link: *link,
                    link_state: *link_state,
                    retry_in_ms: *retry_in_ms,
                })
                .collect(),
            last_error: shared.last_error,
        }
    }
}
impl Shared {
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

/// The status of the client which runs with this profile directory, as JSON.
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(super) fn ask(directory: &std::path::Path) -> Option<serde_json::Value> {
    match endpoint::call(directory, wire::Request::Status) {
        Ok(wire::Answer::Ok { status }) => serde_json::to_value(status).ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
