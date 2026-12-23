//! The links of a group client: each member is retried on its own, and one state describes the
//! client while none of them is connected.
use super::backoff::Backoff;
use crate::transport::pilot::host::{Failure, LinkId, State, Supervision};

/// Which state speaks for all links while none is connected: first what only a person can
/// change, then the wait for a peer, and last what passes on its own.
const PRIORITY: [State; 8] = [
    State::RelayAccessDenied,
    State::MembershipConflict,
    State::MembershipRefused,
    State::PeerRejected,
    State::WaitingForPeer,
    State::Backoff,
    State::Connecting,
    State::Disconnected,
];
fn rank(state: State) -> usize {
    PRIORITY
        .iter()
        .position(|s| *s == state)
        .unwrap_or(PRIORITY.len())
}

/// One backoff per link, so that a refused or absent member never delays another one.
pub(super) struct Links {
    stored_token: bool,
    links: Vec<Backoff>,
}
impl Links {
    pub fn new(stored_token: bool) -> Self {
        Self {
            stored_token,
            links: Vec::new(),
        }
    }
    /// Links are numbered in the order in which they appear.
    fn link(&mut self, id: LinkId) -> &mut Backoff {
        while self.links.len() <= id {
            let number = self.links.len() + 1;
            // All links use the same token, so one of them gives the hint about it.
            self.links.push(
                Backoff::new(format!("link {number}"))
                    .stored_token(self.stored_token && number == 1),
            );
        }
        &mut self.links[id]
    }
}
impl Supervision for Links {
    fn attempting(&mut self, id: LinkId) {
        self.link(id).attempting(id);
    }
    fn failed(&mut self, id: LinkId, failure: Failure, joined: bool, jitter: u32) -> Option<u64> {
        self.link(id).failed(id, failure, joined, jitter)
    }
    fn connected(&mut self, id: LinkId) {
        self.link(id).connected(id);
    }
    fn status(&self, id: LinkId, joined: bool) -> (State, Option<u64>) {
        self.links
            .get(id)
            .map_or((State::Connecting, None), |link| link.status(id, joined))
    }
    fn overall(&self, links: &[(LinkId, bool)]) -> (State, Option<u64>) {
        links
            .iter()
            .map(|(id, joined)| self.status(*id, *joined))
            .min_by_key(|(state, _)| rank(*state))
            .unwrap_or((State::Disconnected, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_link_does_not_slow_down_another_one() {
        let mut links = Links::new(false);
        assert_eq!(
            links.failed(0, Failure::MembershipConflict, true, 0),
            Some(30_000)
        );
        assert_eq!(links.failed(1, Failure::Transport, false, 0), Some(250));
        assert_eq!(
            links.failed(0, Failure::MembershipConflict, true, 0),
            Some(60_000)
        );
        assert_eq!(links.failed(1, Failure::Transport, false, 0), Some(500));
        links.connected(1);
        assert_eq!(links.failed(1, Failure::Transport, false, 0), Some(250));
        assert_eq!(
            links.failed(0, Failure::MembershipConflict, true, 0),
            Some(120_000)
        );
    }
    #[test]
    fn a_failure_of_this_device_ends_every_link() {
        assert_eq!(Links::new(false).failed(2, Failure::Local, false, 0), None);
    }
    #[test]
    fn what_needs_a_person_speaks_for_all_links() {
        let mut links = Links::new(false);
        let all = [(0, false), (1, true), (2, false)];
        for id in 0..3 {
            links.attempting(id);
        }
        assert_eq!(links.overall(&all), (State::WaitingForPeer, None));
        links.failed(0, Failure::Transport, false, 0);
        assert_eq!(links.overall(&all), (State::WaitingForPeer, None));
        assert_eq!(links.status(0, false), (State::Backoff, Some(250)));
        links.failed(2, Failure::MembershipRefused, true, 0);
        assert_eq!(
            links.overall(&all),
            (State::MembershipRefused, Some(30_000))
        );
        links.failed(1, Failure::AccessDenied, false, 0);
        assert_eq!(
            links.overall(&all),
            (State::RelayAccessDenied, Some(30_000))
        );
        // Every link counts for itself in the status of that link.
        assert_eq!(links.status(0, false), (State::Backoff, Some(250)));
        assert_eq!(links.overall(&[]), (State::Disconnected, None));
    }
}
