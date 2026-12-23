//! When the client tries again. Pure state: the caller supplies the jitter and
//! keeps the time.
use crate::transport::pilot::host::{Failure, LinkId, State, Supervision};

/// First delay after a transport failure (relay unreachable, connection lost,
/// relay capacity, or a dead entry which still holds this side of the room).
pub(super) const TRANSIENT_FIRST_MS: u64 = 250;
/// Longest delay after a transport failure. Kept well below the time the peer
/// waits in the room, so two clients in backoff still meet.
pub(super) const TRANSIENT_CAP_MS: u64 = 15_000;
/// First delay after a refusal: relay credential or TLS, peer key, protocol, membership.
/// Repeating quickly cannot help and would hammer the relay.
pub(super) const REFUSED_FIRST_MS: u64 = 30_000;
/// Longest delay after a refusal, so a corrected relay is noticed.
pub(super) const REFUSED_CAP_MS: u64 = 300_000;
/// Up to this fraction of a delay is taken off at random.
const JITTER_DIVISOR: u64 = 4;

/// Doubling delay with jitter; `failures` counts earlier failures of this kind.
fn delay(first: u64, cap: u64, failures: u32, jitter: u32) -> u64 {
    let full = first.saturating_mul(1u64 << failures.min(16)).min(cap);
    full - u64::from(jitter) % (full / JITTER_DIVISOR + 1)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Attempting,
    Waiting(State, Option<u64>),
}

/// The policy of one link.
pub(super) struct Backoff {
    /// Diagnostic prefix only.
    role: String,
    /// The relay token was read from the credential store.
    stored_token: bool,
    transient: u32,
    refused: u32,
    phase: Phase,
}
impl Backoff {
    pub fn new(role: impl Into<String>) -> Self {
        Self {
            role: role.into(),
            stored_token: false,
            transient: 0,
            refused: 0,
            phase: Phase::Waiting(State::Disconnected, None),
        }
    }
    pub fn stored_token(mut self, stored: bool) -> Self {
        self.stored_token = stored;
        self
    }
}
impl Supervision for Backoff {
    fn attempting(&mut self, _: LinkId) {
        self.phase = Phase::Attempting;
    }
    fn failed(&mut self, _: LinkId, failure: Failure, joined: bool, jitter: u32) -> Option<u64> {
        let (state, reason) = match failure {
            // The whole wait passed inside the room: nothing is wrong, the peer is away.
            Failure::Timeout if joined => {
                (self.transient, self.refused) = (0, 0);
                self.phase = Phase::Waiting(State::WaitingForPeer, None);
                return Some(delay(TRANSIENT_FIRST_MS, TRANSIENT_CAP_MS, 0, jitter));
            }
            Failure::Transport | Failure::Capacity | Failure::Timeout => {
                (State::Backoff, "relay or transport unavailable")
            }
            Failure::AccessDenied => (
                State::RelayAccessDenied,
                "relay TLS or access credential refused",
            ),
            Failure::PeerRejected => (
                State::PeerRejected,
                "the other end did not authenticate as the approved peer",
            ),
            Failure::ClockBeyondDate => (
                State::PeerRejected,
                "the other end's logical clock is beyond this computer's date and time; check them on both computers",
            ),
            Failure::Protocol => (
                State::PeerRejected,
                "invalid protocol data; check that both sides run the same revision",
            ),
            Failure::MembershipConflict => (
                State::MembershipConflict,
                "the devices' group memberships conflict; no text is shared",
            ),
            Failure::MembershipRefused => (
                State::MembershipRefused,
                "group membership was not agreed; no text is shared",
            ),
            Failure::Local => return None,
        };
        let delay = if state == State::Backoff {
            let failures = self.transient;
            self.transient = failures.saturating_add(1);
            delay(TRANSIENT_FIRST_MS, TRANSIENT_CAP_MS, failures, jitter)
        } else {
            let failures = self.refused;
            self.refused = failures.saturating_add(1);
            delay(REFUSED_FIRST_MS, REFUSED_CAP_MS, failures, jitter)
        };
        let role = &self.role;
        eprintln!("[{role}] RETRY: {reason}; next attempt in {delay} ms.");
        if state == State::RelayAccessDenied && self.stored_token && self.refused == 1 {
            eprintln!(
                "[{role}] HINT: the relay token comes from the credential store; if it is wrong or outdated, run `our-clipboard client relay set` and restart the client."
            );
        }
        self.phase = Phase::Waiting(state, Some(delay));
        Some(delay)
    }
    fn connected(&mut self, _: LinkId) {
        (self.transient, self.refused) = (0, 0);
        self.phase = Phase::Waiting(State::Disconnected, None);
    }
    fn status(&self, _: LinkId, joined: bool) -> (State, Option<u64>) {
        match self.phase {
            Phase::Attempting if joined => (State::WaitingForPeer, None),
            Phase::Attempting => (State::Connecting, None),
            Phase::Waiting(state, retry) => (state, retry),
        }
    }
}

#[cfg(test)]
mod tests;
