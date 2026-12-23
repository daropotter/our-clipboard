//! When the session asks for a clock sample. Acceptance is decided elsewhere:
//! nothing here changes which replies are trusted. The caller supplies the time.
use super::super::peer_protocol as wire;
use crate::freshness::{ClockProbe, ClockReply};

/// An unanswered probe is abandoned and repeated after this long. A later reply would be rejected.
pub(super) const PROBE_TIMEOUT_MS: u64 = wire::CLOCK_MAX_RTT_MS;
/// Regular refresh of a calibrated session.
const PROBE_INTERVAL_MS: u64 = 5000;
/// Wait after a rejected sample while there is no usable calibration, without
/// which nothing can be sent or applied. A new probe follows a reply, so this
/// is at most four probes a second in each direction.
const RECALIBRATE_DELAY_MS: u64 = 250;
/// So many late replies in a row are the connection and not a single delay.
const LATE_REPLIES_TO_REPORT: u32 = 3;

pub(super) struct ProbeSchedule {
    pending: Option<(ClockProbe, u64)>,
    next_at: u64,
    /// End of the accepted sample's lifetime; zero without calibration.
    valid_until: u64,
    /// Late replies since the last accepted one, and whether they were reported.
    late: u32,
    reported: bool,
}
impl ProbeSchedule {
    pub fn new(now: u64) -> Self {
        Self {
            pending: None,
            next_at: now,
            valid_until: 0,
            late: 0,
            reported: false,
        }
    }
    /// The transport was lost or replaced: the calibration no longer counts.
    pub fn reset(&mut self, now: u64) {
        *self = Self::new(now);
    }
    /// Whether to send a probe now. Abandons one that timed out.
    pub fn due(&mut self, now: u64) -> bool {
        if self
            .pending
            .as_ref()
            .is_some_and(|(_, at)| now.saturating_sub(*at) > PROBE_TIMEOUT_MS)
        {
            self.pending = None;
            self.next_at = now;
        }
        self.pending.is_none() && now >= self.next_at
    }
    pub fn sent(&mut self, probe: ClockProbe, now: u64) {
        self.pending = Some((probe, now));
        self.next_at = now + PROBE_INTERVAL_MS;
    }
    /// The outstanding probe, if this reply answers it. A late reply to an abandoned probe leaves
    /// it outstanding: else each reply would use up the next probe, and a link which was slow once
    /// would never calibrate again.
    pub fn take(&mut self, reply: &ClockReply) -> Option<ClockProbe> {
        self.pending
            .take_if(|(probe, _)| probe.is_answered_by(reply))
            .map(|(probe, _)| probe)
    }
    /// A reply took longer than is accepted. True once if that keeps the session uncalibrated.
    pub fn late(&mut self, now: u64) -> bool {
        self.late = self.late.saturating_add(1);
        let report =
            !self.reported && self.late >= LATE_REPLIES_TO_REPORT && now >= self.valid_until;
        self.reported |= report;
        report
    }
    pub fn accepted(&mut self, now: u64) {
        self.late = 0;
        self.reported = false;
        self.valid_until = now + wire::CLOCK_SAMPLE_LIFETIME_MS;
    }
    /// Keep the regular time unless there is, or by then will be, no calibration.
    pub fn rejected(&mut self, now: u64) {
        let soonest = (now + RECALIBRATE_DELAY_MS).max(self.valid_until);
        self.next_at = self.next_at.min(soonest);
    }
}

#[cfg(test)]
mod tests;
