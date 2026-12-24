//! When the session asks for a clock sample. Acceptance is decided elsewhere:
//! nothing here changes which replies are trusted. The caller supplies the time.
use super::super::peer_protocol as wire;
use crate::freshness::{ClockProbe, ClockReply};
use std::collections::VecDeque;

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
/// How many abandoned probes are remembered, about one for each second of delay.
const ABANDONED_PROBES: usize = 32;

pub(super) struct ProbeSchedule {
    pending: Option<(ClockProbe, u64)>,
    /// Unanswered in time, the oldest first.
    abandoned: VecDeque<ClockProbe>,
    next_at: u64,
    /// End of the accepted sample's lifetime; zero without calibration.
    valid_until: u64,
    /// Late replies since the last accepted one, and whether they were reported.
    late: u32,
    reported: bool,
    /// The latest probe was not answered in time.
    failed: bool,
}
impl ProbeSchedule {
    pub fn new(now: u64) -> Self {
        Self {
            pending: None,
            abandoned: VecDeque::new(),
            next_at: now,
            valid_until: 0,
            late: 0,
            reported: false,
            failed: false,
        }
    }
    /// The transport was lost or replaced: the calibration no longer counts.
    pub fn reset(&mut self, now: u64) {
        *self = Self::new(now);
    }
    /// Whether to send a probe now. Abandons one that timed out.
    pub fn due(&mut self, now: u64) -> bool {
        let timed_out =
            |(_, at): &mut (ClockProbe, u64)| now.saturating_sub(*at) > PROBE_TIMEOUT_MS;
        if let Some((probe, _)) = self.pending.take_if(timed_out) {
            if self.abandoned.len() == ABANDONED_PROBES {
                self.abandoned.pop_front();
            }
            self.abandoned.push_back(probe);
            self.next_at = now;
            self.failed = true;
        }
        self.pending.is_none() && now >= self.next_at
    }
    pub fn sent(&mut self, probe: ClockProbe, now: u64) {
        self.pending = Some((probe, now));
        self.next_at = now + PROBE_INTERVAL_MS;
    }
    /// The probe which this reply answers, if there is one. That of a late reply was abandoned and
    /// can only be rejected; the outstanding one stays. Else each reply would use up the next
    /// probe, and a link which was slow once would never calibrate again.
    pub fn take(&mut self, reply: &ClockReply) -> Option<ClockProbe> {
        let answered = |probe: &ClockProbe| probe.is_answered_by(reply);
        if let Some((probe, _)) = self.pending.take_if(|(probe, _)| answered(probe)) {
            return Some(probe);
        }
        let at = self.abandoned.iter().position(answered)?;
        self.abandoned.remove(at)
    }
    /// A reply took longer than is accepted. True once if that keeps the session uncalibrated.
    pub fn late(&mut self, now: u64) -> bool {
        self.late = self.late.saturating_add(1);
        let report =
            !self.reported && self.late >= LATE_REPLIES_TO_REPORT && now >= self.valid_until;
        self.reported |= report;
        report
    }
    /// A probe is on its way after one which took too long. On a slow connection a long text can be the
    /// reason, so none is sent meanwhile. A connection which is fast enough never has to wait for that.
    pub fn needs_quiet(&self) -> bool {
        self.failed && self.pending.is_some()
    }
    pub fn accepted(&mut self, now: u64) {
        self.late = 0;
        self.reported = false;
        self.failed = false;
        self.valid_until = now + wire::CLOCK_SAMPLE_LIFETIME_MS;
    }
    /// Keep the regular time unless there is, or by then will be, no calibration. A probe which
    /// is still outstanding decides that itself.
    pub fn rejected(&mut self, now: u64) {
        self.failed = true;
        if self.pending.is_some() {
            return;
        }
        let soonest = (now + RECALIBRATE_DELAY_MS).max(self.valid_until);
        self.next_at = self.next_at.min(soonest);
    }
}

#[cfg(test)]
mod tests;
