//! Content-free, opt-in JSON Lines on the pilot's preserved stdout descriptor.
use super::link::LinkId;
use super::*;
use crate::{
    client::control::{Control, Notice},
    receipts::{DeliveryProgress, OutcomeCounts},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum State {
    Starting,
    WaitingForPeerOffer,
    Connecting,
    /// Client only: inside the relay room, the approved peer has not arrived.
    WaitingForPeer,
    /// Client only: relay TLS or access credential refused.
    RelayAccessDenied,
    /// Client only: what reached the room did not authenticate as the approved peer.
    PeerRejected,
    /// Client in group mode only: the devices' group memberships have forked.
    MembershipConflict,
    /// Client in group mode only: one of the devices is not a member, or its membership state
    /// was not accepted.
    MembershipRefused,
    /// Client only: the relay or transport failed.
    Backoff,
    Synchronizing,
    Disconnected,
    Idle,
    Ready,
    Paused,
    Ended,
    Failed,
}
impl State {
    pub(super) fn session(
        connected: bool,
        synchronized: bool,
        idle: bool,
        clipboard: bool,
    ) -> Self {
        if !connected {
            Self::Disconnected
        } else if idle {
            Self::Idle
        } else if synchronized && clipboard {
            Self::Ready
        } else {
            Self::Synchronizing
        }
    }
}
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Event {
    LocalCopySelected,
    /// A new local copy was above the text limit and was not sent.
    LocalCopyTooLarge,
    LocalApplied,
    PeerBufferedIdle,
    PeerApplicationConfirmed,
    /// Client in group mode only: a member said something new about a local copy.
    DeliveryProgress,
    LocalEventExpired,
    PeerSessionReplaced,
    /// Client in group mode only: the session moved to a newer membership state.
    MembershipUpdated,
    /// Clock replies keep taking longer than accepted, so nothing can be sent or applied.
    ClockRoundTripTooLong,
    /// The link is ready, but slower than the TTL of its texts allows.
    TtlTooShortForLink,
    /// The peer's logical clock is above what this computer's date and time allow.
    PeerClockBeyondDate,
    /// A peer has probably refused this device, whose logical clock is far ahead of its own.
    OwnClockFarAhead,
    /// This device's logical clock was above what its date and time allow, and was lowered.
    OwnClockLowered,
    /// Copies of a member have arrived for a while faster than they are taken. Not which member.
    IncomingCopiesLimited,
    /// GNOME only: the extension of this project went away, so the client is Idle.
    ClipboardUnavailable,
    ClipboardAvailable,
}
impl Event {
    /// What `client status` keeps of the events which say why something does not work.
    fn notice(self) -> Option<Notice> {
        match self {
            Self::ClockRoundTripTooLong => Some(Notice::ClockRoundTripTooLong),
            Self::TtlTooShortForLink => Some(Notice::TtlTooShortForLink),
            Self::PeerClockBeyondDate => Some(Notice::PeerClockBeyondDate),
            Self::OwnClockFarAhead => Some(Notice::OwnClockFarAhead),
            Self::OwnClockLowered => Some(Notice::OwnClockLowered),
            Self::ClipboardUnavailable => Some(Notice::ClipboardUnavailable),
            _ => None,
        }
    }
}
#[derive(Serialize)]
#[serde(untagged)]
enum Record {
    State {
        version: u8,
        state: State,
        #[serde(skip_serializing_if = "Option::is_none")]
        retry_in_ms: Option<u64>,
    },
    /// One link of a group session, counted from 1. Its own field name keeps it apart from the
    /// state of the client.
    Link {
        version: u8,
        link: usize,
        link_state: State,
        #[serde(skip_serializing_if = "Option::is_none")]
        retry_in_ms: Option<u64>,
    },
    Event {
        version: u8,
        event: Event,
    },
    /// An event of one link of a group, counted from 1.
    LinkEvent {
        version: u8,
        link: usize,
        event: Event,
    },
    /// In a group each member confirms for itself.
    Confirmed {
        version: u8,
        event: Event,
        applied: usize,
        expected: usize,
    },
    /// What all other members have said about one local copy.
    Delivery {
        version: u8,
        event: Event,
        applied: usize,
        buffered: usize,
        skipped: usize,
        failed: usize,
        unconfirmed: usize,
        /// How many copies were made here after it.
        later_copies: u64,
    },
}
/// At most one content-free notice about a local copy above the text limit in this interval.
pub(super) const TOO_LARGE_NOTICE_INTERVAL_MS: u64 = 60_000;
/// Limits how often a too-large local copy asks the UI for a notification.
#[derive(Default)]
pub(super) struct TooLargeNotice {
    last: Option<u64>,
}
impl TooLargeNotice {
    pub fn due(&mut self, now: u64) -> bool {
        if self
            .last
            .is_some_and(|last| now.saturating_sub(last) < TOO_LARGE_NOTICE_INTERVAL_MS)
        {
            return false;
        }
        self.last = Some(now);
        true
    }
}
pub(super) struct Reporter<W: Write = File> {
    output: Option<W>,
    last_state: Option<State>,
    last_retry: Option<u64>,
    links: BTreeMap<LinkId, (State, Option<u64>)>,
    /// Client only: told the same states, also where no output was asked for.
    control: Option<Control>,
}
impl<W: Write> Reporter<W> {
    pub(super) fn new(output: Option<W>) -> Self {
        Self {
            output,
            last_state: None,
            last_retry: None,
            links: BTreeMap::new(),
            control: None,
        }
    }
    pub(super) fn with_control(mut self, control: &Control) -> Self {
        self.control = Some(control.clone());
        self
    }
    fn write(&mut self, record: Record) -> Result<()> {
        if let Some(output) = &mut self.output {
            serde_json::to_writer(&mut *output, &record).map_err(|_| Error::Io)?;
            output.write_all(b"\n").map_err(|_| Error::Io)?;
            output.flush().map_err(|_| Error::Io)?;
        }
        Ok(())
    }
    pub(super) fn state(&mut self, state: State) -> Result<()> {
        self.retrying(state, None)
    }
    /// A state which announces the delay before the next attempt.
    pub(super) fn retrying(&mut self, state: State, retry_in_ms: Option<u64>) -> Result<()> {
        if self.last_state != Some(state) || self.last_retry != retry_in_ms {
            // First, because a stalled consumer of the output can hold up the write.
            if let Some(control) = &self.control {
                control.publish(state, retry_in_ms);
            }
            self.write(Record::State {
                version: 1,
                state,
                retry_in_ms,
            })?;
            self.last_state = Some(state);
            self.last_retry = retry_in_ms;
        }
        Ok(())
    }
    pub(super) fn link(
        &mut self,
        link: LinkId,
        state: State,
        retry_in_ms: Option<u64>,
    ) -> Result<()> {
        if self.links.get(&link) == Some(&(state, retry_in_ms)) {
            return Ok(());
        }
        if let Some(control) = &self.control {
            control.publish_link(link + 1, state, retry_in_ms);
        }
        self.write(Record::Link {
            version: 1,
            link: link + 1,
            link_state: state,
            retry_in_ms,
        })?;
        self.links.insert(link, (state, retry_in_ms));
        Ok(())
    }
    /// For the control socket only: whether the connection of a pair is ready, which its states
    /// do not say while it is Idle. A group says it for each link.
    pub(super) fn pair_ready(&mut self, ready: bool) {
        if let Some(control) = &self.control {
            control.pair_ready(ready);
        }
    }
    fn keep(&self, link: Option<usize>, event: Event) {
        if let (Some(control), Some(notice)) = (&self.control, event.notice()) {
            control.notice(link, notice);
        }
        if let (Some(control), Event::ClipboardAvailable) = (&self.control, event) {
            control.settled(Notice::ClipboardUnavailable);
        }
    }
    pub(super) fn event(&mut self, event: Event) -> Result<()> {
        self.keep(None, event);
        self.write(Record::Event { version: 1, event })
    }
    /// A group says which link an event is about.
    pub(super) fn link_event(&mut self, group: bool, link: LinkId, event: Event) -> Result<()> {
        if !group {
            return self.event(event);
        }
        self.keep(Some(link + 1), event);
        self.write(Record::LinkEvent {
            version: 1,
            link: link + 1,
            event,
        })
    }
    /// A peer has applied the current local copy; a group says how many of its members have.
    pub(super) fn confirmed(&mut self, progress: Option<DeliveryProgress>) -> Result<()> {
        let event = Event::PeerApplicationConfirmed;
        match progress {
            None => self.event(event),
            Some(DeliveryProgress { applied, expected }) => self.write(Record::Confirmed {
                version: 1,
                event,
                applied,
                expected,
            }),
        }
    }
    /// Counts over all other members of the group, for the local copy before `later_copies` others.
    pub(super) fn delivery(&mut self, counts: OutcomeCounts, later_copies: u64) -> Result<()> {
        self.write(Record::Delivery {
            version: 1,
            event: Event::DeliveryProgress,
            applied: counts.applied,
            buffered: counts.buffered,
            skipped: counts.skipped,
            failed: counts.failed,
            unconfirmed: counts.unconfirmed,
            later_copies,
        })
    }
    pub(super) fn finish(&mut self, success: bool) -> Result<()> {
        if !success {
            self.state(State::Failed)
        } else if self.last_state == Some(State::Paused) {
            Ok(())
        } else {
            self.state(State::Ended)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn readiness_requires_transport_handshake_active_mode_and_native_session() {
        assert_eq!(
            State::session(false, true, false, true),
            State::Disconnected
        );
        assert_eq!(
            State::session(true, false, false, true),
            State::Synchronizing
        );
        assert_eq!(
            State::session(true, true, false, false),
            State::Synchronizing
        );
        assert_eq!(State::session(true, true, true, true), State::Idle);
        assert_eq!(State::session(true, true, false, true), State::Ready);
    }
    #[test]
    fn events_which_name_a_reason_are_kept_for_client_status() {
        let control = Control::default();
        let mut reporter = Reporter::new(None::<Vec<u8>>).with_control(&control);
        reporter.event(Event::LocalApplied).unwrap();
        reporter.event(Event::OwnClockLowered).unwrap();
        for event in [Event::TtlTooShortForLink, Event::PeerClockBeyondDate] {
            reporter.link_event(true, 1, event).unwrap();
        }
        reporter
            .link_event(false, 0, Event::OwnClockFarAhead)
            .unwrap();
        reporter.link(1, State::Synchronizing, None).unwrap();
        let status = control.answer();
        assert_eq!(
            status["reasons"],
            serde_json::json!(["own_clock_far_ahead", "own_clock_lowered"])
        );
        assert_eq!(
            status["links"][0]["reasons"],
            serde_json::json!(["ttl_too_short_for_link", "peer_clock_beyond_date"])
        );
        // The names are those of the event records.
        for event in [
            Event::ClockRoundTripTooLong,
            Event::TtlTooShortForLink,
            Event::PeerClockBeyondDate,
            Event::OwnClockFarAhead,
            Event::OwnClockLowered,
            Event::ClipboardUnavailable,
        ] {
            let name = serde_json::json!(event);
            assert_eq!(name, event.notice().unwrap().name());
        }
    }
    #[test]
    fn too_large_copies_are_noted_at_most_once_a_minute() {
        let mut notice = TooLargeNotice::default();
        assert!(notice.due(1_000));
        assert!(!notice.due(1_000));
        assert!(!notice.due(1_000 + TOO_LARGE_NOTICE_INTERVAL_MS - 1));
        assert!(notice.due(1_000 + TOO_LARGE_NOTICE_INTERVAL_MS));
        assert!(!notice.due(1_001 + TOO_LARGE_NOTICE_INTERVAL_MS));
        let mut earlier = TooLargeNotice::default();
        assert!(earlier.due(500));
        assert!(!earlier.due(400), "a clock which went back did not flood");
    }
    #[test]
    fn a_missing_clipboard_is_a_reason_until_it_is_available_again() {
        let control = Control::default();
        let mut reporter = Reporter::new(None::<Vec<u8>>).with_control(&control);
        reporter.event(Event::OwnClockLowered).unwrap();
        reporter.event(Event::ClipboardUnavailable).unwrap();
        reporter.pair_ready(true);
        assert_eq!(
            control.answer()["reasons"],
            serde_json::json!(["clipboard_unavailable"])
        );
        reporter.event(Event::TtlTooShortForLink).unwrap();
        reporter.event(Event::ClipboardAvailable).unwrap();
        assert_eq!(
            control.answer()["reasons"],
            serde_json::json!(["ttl_too_short_for_link"])
        );
    }
    #[test]
    fn state_changes_are_deduplicated_and_events_remain_distinct() {
        let mut reporter = Reporter::new(Some(Vec::new()));
        reporter.state(State::Starting).unwrap();
        reporter.state(State::Starting).unwrap();
        reporter.state(State::Ready).unwrap();
        reporter.event(Event::LocalApplied).unwrap();
        reporter.event(Event::PeerApplicationConfirmed).unwrap();
        reporter.finish(true).unwrap();
        let records: Vec<serde_json::Value> = String::from_utf8(reporter.output.unwrap())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(
            records,
            [
                serde_json::json!({"version":1,"state":"starting"}),
                serde_json::json!({"version":1,"state":"ready"}),
                serde_json::json!({"version":1,"event":"local_applied"}),
                serde_json::json!({"version":1,"event":"peer_application_confirmed"}),
                serde_json::json!({"version":1,"state":"ended"}),
            ]
        );
    }
    #[test]
    fn a_group_reports_each_link_and_each_confirmation() {
        let mut reporter = Reporter::new(Some(Vec::new()));
        for _ in 0..2 {
            reporter.link(0, State::Ready, None).unwrap();
            reporter
                .link(1, State::MembershipConflict, Some(30_000))
                .unwrap();
        }
        reporter.confirmed(None).unwrap();
        let progress = DeliveryProgress {
            expected: 2,
            applied: 1,
        };
        reporter.confirmed(Some(progress)).unwrap();
        let counts = OutcomeCounts {
            applied: 1,
            buffered: 1,
            unconfirmed: 2,
            ..OutcomeCounts::default()
        };
        reporter.delivery(counts, 3).unwrap();
        for group in [false, true] {
            let slow = Event::ClockRoundTripTooLong;
            reporter.link_event(group, 1, slow).unwrap();
        }
        let output = String::from_utf8(reporter.output.unwrap()).unwrap();
        let lines: Vec<_> = output.lines().collect();
        assert_eq!(
            lines,
            [
                r#"{"version":1,"link":1,"link_state":"ready"}"#,
                r#"{"version":1,"link":2,"link_state":"membership_conflict","retry_in_ms":30000}"#,
                r#"{"version":1,"event":"peer_application_confirmed"}"#,
                r#"{"version":1,"event":"peer_application_confirmed","applied":1,"expected":2}"#,
                r#"{"version":1,"event":"delivery_progress","applied":1,"buffered":1,"skipped":0,"failed":0,"unconfirmed":2,"later_copies":3}"#,
                r#"{"version":1,"event":"clock_round_trip_too_long"}"#,
                r#"{"version":1,"link":2,"event":"clock_round_trip_too_long"}"#,
            ]
        );
    }
    #[test]
    fn pause_is_terminal_and_output_errors_are_not_success() {
        let mut reporter = Reporter::new(Some(Vec::new()));
        reporter.state(State::Paused).unwrap();
        reporter.finish(true).unwrap();
        assert_eq!(reporter.last_state, Some(State::Paused));
        reporter.finish(false).unwrap();
        assert_eq!(reporter.last_state, Some(State::Failed));
        let mut broken = Reporter::new(Some(std::io::Cursor::new([0u8; 0])));
        assert_eq!(broken.state(State::Starting), Err(Error::Io));
        assert_eq!(broken.last_state, None);
    }
}
