//! When the session asks for a clock sample. Acceptance is decided elsewhere:
//! nothing here changes which replies are trusted. The caller supplies the time.
use super::super::peer_protocol as wire;
use crate::freshness::ClockProbe;

/// An unanswered probe is abandoned and repeated after this long.
pub(super) const PROBE_TIMEOUT_MS: u64 = 1000;
/// Regular refresh of a calibrated session.
const PROBE_INTERVAL_MS: u64 = 5000;
/// Wait after a rejected sample while there is no usable calibration, without
/// which nothing can be sent or applied. A new probe follows a reply, so this
/// is at most four probes a second in each direction.
const RECALIBRATE_DELAY_MS: u64 = 250;

pub(super) struct ProbeSchedule {
    pending: Option<(ClockProbe, u64)>,
    next_at: u64,
    /// End of the accepted sample's lifetime; zero without calibration.
    valid_until: u64,
}
impl ProbeSchedule {
    pub fn new(now: u64) -> Self {
        Self {
            pending: None,
            next_at: now,
            valid_until: 0,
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
    /// The probe a reply answers, if one is outstanding.
    pub fn take(&mut self) -> Option<ClockProbe> {
        self.pending.take().map(|(probe, _)| probe)
    }
    pub fn accepted(&mut self, now: u64) {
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
