//! Conservative age intervals over authenticated suspend-aware boot clocks, not UTC subtraction.
use crate::{
    events::{
        EventError, ReplayDecision, ReplayGuard, SessionBinding, SessionId, VerifiedTextEvent,
    },
    identity::{DeviceId, DeviceIdentity},
};
mod admission;
mod buffer;
mod ceiling;
mod delivery;
pub use buffer::{BufferError, BufferedDelivery, PendingEvent};
pub use ceiling::{Reach, WallClock};
mod durable;
pub use delivery::{DeliveryDecision, DeliveryError, DeliveryReceiver};
#[cfg(feature = "clipboard")]
#[cfg_attr(not(feature = "os-keyring"), allow(unused_imports))]
pub(crate) use durable::lock_runtime;
pub use durable::{DurableAdmission, StateError, probe as durable_probe};
pub(crate) use durable::{connect, lock_file, private_directory};
mod peer_state;
pub use peer_state::{ADMISSION_CAPACITY, PeerState, PeerStateStatus, pair_group};
pub(crate) use peer_state::{create_private, sync};
mod exchange;
mod native_clock;
pub use admission::{Admission, AdmissionDecision, AdmissionError, LamportClock};
pub use exchange::{ClockBinding, ClockProbe, ClockReply, ClockRequest};
#[cfg(all(test, feature = "clipboard"))]
pub(crate) use native_clock::scenario;
pub use native_clock::{BootClock, SessionClock, SystemBootClock};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockError {
    Unavailable,
    Entropy,
    Encoding,
    WrongContext,
    Unauthenticated,
    ClockRegressed,
    InvalidSample,
    /// The reply is genuine, but took longer than the policy accepts.
    RoundTripTooLong,
    InvalidPolicy,
    StaleCalibration,
}
impl ClockError {
    pub fn message(self) -> &'static str {
        match self {
            Self::Unavailable => {
                "A suspend-aware boot clock is unavailable; no wall-clock fallback is used."
            }
            Self::Entropy => "Could not create an authenticated clock challenge.",
            Self::Encoding => "Clock metadata encoding is invalid or unsupported.",
            Self::WrongContext => {
                "Clock metadata does not match the expected group, source or receiver session."
            }
            Self::Unauthenticated => "Clock reply does not match the trusted source key.",
            Self::ClockRegressed => {
                "Boot clock moved backwards; establish a new authenticated session."
            }
            Self::InvalidSample => "Clock sample is inconsistent.",
            Self::RoundTripTooLong => "Clock sample exceeds the round-trip limit.",
            Self::InvalidPolicy => {
                "Explicit usable clock drift, granularity and lifetime bounds are required."
            }
            Self::StaleCalibration => {
                "Clock calibration is too old; obtain a new authenticated sample."
            }
        }
    }
}
/// How long a sample may still be used once there are no newer ones from its source.
const RETAINED_SAMPLE_AGE_MS: u64 = 300_000;
/// What is added to each bound of an age then. The connection may have ended because one of the two
/// computers was suspended, and this allows each of both clocks an error of one second for that. It is
/// an assumption and not measured. More than one suspension of the same computer is not covered.
///
/// Nor is a text which was made before a suspension and is judged by a sample from after it, whoever
/// brings the text: the new sample is right and does not show that the clock went wrong in between. Such
/// a text can be applied up to that error, about a second, after its TTL. To allow for it in each text
/// from before a connection would delay what was copied while the network was gone for a moment, and
/// lose it with a short TTL.
const SUSPENSION_ERROR_MS: u64 = 2_000;
#[derive(Clone, Copy)]
pub struct ClockPolicy {
    max_rtt_ms: u64,
    max_sample_age_ms: u64,
    max_relative_drift_ppm: u32,
    granularity_ms: u64,
    /// Zero while the connection to the source stands and brings samples.
    suspension_error_ms: u64,
}
impl ClockPolicy {
    pub fn new(
        max_rtt_ms: u64,
        max_sample_age_ms: u64,
        drift: Option<u32>,
        granularity: Option<u64>,
    ) -> Result<Self, ClockError> {
        let (Some(max_relative_drift_ppm), Some(granularity_ms)) = (drift, granularity) else {
            return Err(ClockError::InvalidPolicy);
        };
        if max_rtt_ms == 0 || max_sample_age_ms == 0 || max_relative_drift_ppm >= 1_000_000 {
            return Err(ClockError::InvalidPolicy);
        }
        Ok(Self {
            max_rtt_ms,
            max_sample_age_ms,
            max_relative_drift_ppm,
            granularity_ms,
            suspension_error_ms: 0,
        })
    }
    fn retained(self) -> Self {
        Self {
            max_sample_age_ms: RETAINED_SAMPLE_AGE_MS,
            suspension_error_ms: SUSPENSION_ERROR_MS,
            ..self
        }
    }
    /// What drift over this time, rounded clock readings and a suspension can add to each bound of
    /// an age.
    fn margin(&self, horizon_ms: u128) -> Result<i128, ClockError> {
        let drift = u128::from(self.max_relative_drift_ppm);
        let growth = (horizon_ms * drift).div_ceil(1_000_000 - drift);
        let growth = i128::try_from(growth).map_err(|_| ClockError::InvalidPolicy)?;
        Ok(growth + 2 * i128::from(self.granularity_ms) + i128::from(self.suspension_error_ms))
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiverBinding {
    pub group: [u8; 32],
    pub membership: [u8; 32],
    pub receiver: DeviceId,
    pub session: SessionId,
}
/// Keep this running session across accidental reconnects; recreate for restart/manual rejoin.
#[derive(Clone)]
pub struct ReceiverSession {
    binding: ReceiverBinding,
    ready_ms: u64,
    accept_after_ms: u64,
    max_ttl_ms: u32,
}
impl ReceiverSession {
    pub fn after_authenticated_handshake(
        binding: ReceiverBinding,
        ready_ms: u64,
        max_ttl_ms: u32,
    ) -> Result<Self, ClockError> {
        if max_ttl_ms == 0 {
            return Err(ClockError::InvalidPolicy);
        }
        let accept_after_ms = ready_ms
            .checked_add(u64::from(max_ttl_ms))
            .ok_or(ClockError::InvalidPolicy)?;
        Ok(Self {
            binding,
            ready_ms,
            accept_after_ms,
            max_ttl_ms,
        })
    }
}
/// What an event says about its age. It is worth no more than whoever has told it.
#[derive(Debug, Clone, Copy)]
pub struct AgeClaim {
    pub source: SessionBinding,
    pub created_boot_ms: u64,
    pub ttl_ms: u32,
}
impl AgeClaim {
    fn of(event: &VerifiedTextEvent<'_>) -> Self {
        let context = event.context();
        Self {
            source: SessionBinding {
                group: context.group,
                membership: context.membership,
                source: event.source(),
                session: context.session,
            },
            created_boot_ms: context.created_boot_ms,
            ttl_ms: context.ttl_ms,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    Fresh,
    Muted,
    BeforeSession,
    Future,
    /// Inside its TTL for certain, but by this sample it could still come from the future. Unlike
    /// `Uncertain`, waiting settles this.
    TooYoung,
    Expired,
    Uncertain,
}
/// One authenticated measurement: how far the source clock was ahead of the local one.
#[derive(Clone, Copy)]
struct Sample {
    sampled_at_ms: u64,
    source_sent_ms: u64,
    /// As measured. The accepted maximum only decides whether a sample is used at all.
    rtt_ms: u64,
    offset_lower: i128,
    offset_upper: i128,
}
impl Sample {
    fn elapsed(&self, now_ms: u64) -> Result<u64, ClockError> {
        now_ms
            .checked_sub(self.sampled_at_ms)
            .ok_or(ClockError::ClockRegressed)
    }
    fn usable(&self, policy: &ClockPolicy, now_ms: u64) -> bool {
        self.elapsed(now_ms)
            .is_ok_and(|elapsed| elapsed <= policy.max_sample_age_ms)
    }
    /// The least and the greatest possible age of something created at this source time.
    fn age(
        &self,
        policy: &ClockPolicy,
        created_ms: u64,
        now_ms: u64,
    ) -> Result<(i128, i128), ClockError> {
        let distance = created_ms.abs_diff(self.source_sent_ms);
        let horizon =
            u128::from(self.elapsed(now_ms)?) + u128::from(self.rtt_ms) + u128::from(distance);
        let margin = policy.margin(horizon)?;
        let nominal = i128::from(now_ms) - i128::from(created_ms);
        Ok((
            nominal + self.offset_lower - margin,
            nominal + self.offset_upper + margin,
        ))
    }
    /// How wide that range is for something created about now.
    fn uncertainty(&self, policy: &ClockPolicy, now_ms: u64) -> Result<i128, ClockError> {
        let horizon = 2 * u128::from(self.elapsed(now_ms)?) + u128::from(self.rtt_ms);
        Ok(self.offset_upper - self.offset_lower + 2 * policy.margin(horizon)?)
    }
}
/// Bounds stay anchored to the original authenticated measurement and never renew with forwarding.
#[derive(Clone, Copy)]
pub struct ClockEstimate {
    binding: ClockBinding,
    policy: ClockPolicy,
    /// Decides how long this estimate may be used.
    latest: Sample,
    /// The narrowest one at the time of the latest. Used within its own lifetime.
    best: Sample,
    /// Whether the latest sample is used for longer than its usual lifetime if there is no newer one.
    retainable: bool,
}
impl ClockEstimate {
    fn new(binding: ClockBinding, policy: ClockPolicy, sample: Sample) -> Self {
        Self {
            binding,
            policy,
            latest: sample,
            best: sample,
            retainable: false,
        }
    }
    /// Text of this source can also come from others, so its samples are used for longer than usual
    /// once there are no newer ones: see [`Self::retain`].
    #[cfg_attr(not(feature = "clipboard"), allow(dead_code))]
    pub(crate) fn retainable(mut self) -> Self {
        self.retainable = true;
        self
    }
    /// The connection to the source has ended, so there will be no newer sample for a while. This one
    /// may be used for longer, counted from when it was taken, and with wider bounds. That a text is
    /// judged with it says nothing about who has brought the text: nobody else can say how old it is.
    /// The same happens by itself as soon as the latest sample is too old, since a source which says
    /// nothing any more is noticed only later.
    #[cfg_attr(not(feature = "clipboard"), allow(dead_code))]
    pub(crate) fn retain(&mut self) {
        if self.retainable {
            self.policy = self.policy.retained();
        }
    }
    /// What holds for the samples now.
    fn policy(&self, now_ms: u64) -> ClockPolicy {
        match self.retainable && !self.latest.usable(&self.policy, now_ms) {
            true => self.policy.retained(),
            false => self.policy,
        }
    }
    /// Keep a narrower sample of the previous estimate beside this newer one, so that a single
    /// slow reply does not widen a good calibration. Not one from before a connection was lost, which
    /// would need the wider bounds.
    #[cfg_attr(not(feature = "clipboard"), allow(dead_code))]
    pub(crate) fn keeping_best_of(mut self, previous: Option<&Self>) -> Self {
        let now = self.latest.sampled_at_ms;
        for sample in previous
            .filter(|previous| previous.binding == self.binding)
            .filter(|previous| previous.policy.suspension_error_ms == 0)
            .into_iter()
            .flat_map(|previous| [previous.latest, previous.best])
            .filter(|sample| sample.usable(&self.policy, now))
        {
            let width = |sample: &Sample| sample.uncertainty(&self.policy, now);
            if let (Ok(kept), Ok(best)) = (width(&sample), width(&self.best))
                && kept < best
            {
                self.best = sample;
            }
        }
        self
    }
    /// The greatest possible age, by the best usable sample, of something which is created about
    /// now, sent after `holdback_ms` and as long on its way as the sample was. However the round
    /// trip divides between the directions, it counts in full: one part as real age and the
    /// other as uncertainty.
    #[cfg_attr(not(feature = "clipboard"), allow(dead_code))]
    pub(crate) fn age_on_arrival_ms(
        &self,
        holdback_ms: u64,
        now_ms: u64,
    ) -> Result<u64, ClockError> {
        let age = |sample: &Sample| -> Result<i128, ClockError> {
            let horizon = 2 * u128::from(sample.elapsed(now_ms)?)
                + u128::from(sample.rtt_ms)
                + u128::from(holdback_ms);
            // Of the granularity in the width, half belongs to the other bound.
            let bounds = sample.offset_upper - sample.offset_lower;
            let other = 2 * i128::from(self.policy.granularity_ms);
            Ok(i128::from(holdback_ms) + bounds - other + self.policy.margin(horizon)?)
        };
        let mut least = age(&self.latest)?;
        if self.best.usable(&self.policy, now_ms) {
            least = least.min(age(&self.best)?);
        }
        u64::try_from(least).map_err(|_| ClockError::InvalidPolicy)
    }
    /// How long the exchange of a sample took, the faster one if there are two.
    #[cfg_attr(not(feature = "clipboard"), allow(dead_code))]
    pub(crate) fn round_trip_ms(&self) -> u64 {
        self.latest.rtt_ms.min(self.best.rtt_ms)
    }
    /// How long something with this claim surely stays within its TTL, whatever else is wrong with it.
    #[cfg_attr(not(feature = "clipboard"), allow(dead_code))]
    pub(crate) fn left_ms(
        &self,
        claim: &AgeClaim,
        receiver: &ReceiverSession,
        now_ms: u64,
    ) -> Result<u64, ClockError> {
        let (_, age_max) = self.age(claim.created_boot_ms, now_ms)?;
        let ttl = i128::from(claim.ttl_ms.min(receiver.max_ttl_ms));
        Ok(u64::try_from(ttl - age_max.max(0)).unwrap_or(0))
    }
    /// How far apart the bounds are for the age of something created about now.
    #[cfg_attr(not(feature = "clipboard"), allow(dead_code))]
    pub(crate) fn uncertainty_ms(&self, now_ms: u64) -> Result<u64, ClockError> {
        let mut width = self.latest.uncertainty(&self.policy, now_ms)?;
        if self.best.usable(&self.policy, now_ms) {
            width = width.min(self.best.uncertainty(&self.policy, now_ms)?);
        }
        u64::try_from(width).map_err(|_| ClockError::InvalidPolicy)
    }
    /// Every sample bounds the true age, so the narrowest one may be used alone.
    fn age(&self, created_ms: u64, now_ms: u64) -> Result<(i128, i128), ClockError> {
        let policy = self.policy(now_ms);
        let latest = self.latest.age(&policy, created_ms, now_ms)?;
        if !self.best.usable(&policy, now_ms) {
            return Ok(latest);
        }
        let best = self.best.age(&policy, created_ms, now_ms)?;
        // Samples which exclude each other show that a clock broke its bounds since the older one.
        let agree = best.0 <= latest.1 && latest.0 <= best.1;
        Ok(if agree && best.1 - best.0 < latest.1 - latest.0 {
            best
        } else {
            latest
        })
    }
    pub fn assess(
        &self,
        event: &VerifiedTextEvent<'_>,
        receiver: &ReceiverSession,
        now_ms: u64,
    ) -> Result<Freshness, ClockError> {
        self.assess_claim(&AgeClaim::of(event), receiver, now_ms)
    }
    /// The same for what somebody says about an event. Nothing may be applied for it.
    pub fn assess_claim(
        &self,
        claim: &AgeClaim,
        receiver: &ReceiverSession,
        now_ms: u64,
    ) -> Result<Freshness, ClockError> {
        let binding = self.binding;
        let local = receiver.binding;
        if claim.source.group != binding.group
            || claim.source.membership != binding.membership
            || claim.source.session != binding.source_session
            || claim.source.source != binding.source
            || local.group != binding.group
            || local.membership != binding.membership
            || local.receiver != binding.receiver
            || local.session != binding.receiver_session
        {
            return Err(ClockError::WrongContext);
        }
        self.latest.elapsed(now_ms)?;
        if now_ms < receiver.ready_ms {
            return Err(ClockError::ClockRegressed);
        }
        if now_ms < receiver.accept_after_ms {
            return Ok(Freshness::Muted);
        }
        let policy = self.policy(now_ms);
        if !self.latest.usable(&policy, now_ms) {
            return Err(ClockError::StaleCalibration);
        }
        let (age_min, age_max) = self.age(claim.created_boot_ms, now_ms)?;
        let earliest = i128::from(now_ms) - age_max;
        let latest = i128::from(now_ms) - age_min;
        if latest < i128::from(receiver.accept_after_ms) {
            return Ok(Freshness::BeforeSession);
        }
        if earliest < i128::from(receiver.accept_after_ms) {
            return Ok(Freshness::Uncertain);
        }
        if age_max < 0 {
            return Ok(Freshness::Future);
        }
        let ttl = i128::from(claim.ttl_ms.min(receiver.max_ttl_ms));
        if age_min >= ttl {
            return Ok(Freshness::Expired);
        }
        if age_max >= ttl {
            return Ok(Freshness::Uncertain);
        }
        if age_min < 0 {
            return Ok(Freshness::TooYoung);
        }
        Ok(Freshness::Fresh)
    }
}

pub fn probe() -> Result<String, ClockError> {
    let _native = SystemBootClock.now_ms()?;
    let source = DeviceIdentity::generate().map_err(|_| ClockError::Entropy)?;
    let receiver = DeviceIdentity::generate().map_err(|_| ClockError::Entropy)?;
    let binding = ClockBinding {
        group: [1; 32],
        membership: [2; 32],
        source: source.id(),
        source_session: SessionId::random().map_err(|_| ClockError::Entropy)?,
        receiver: receiver.id(),
        receiver_session: SessionId::random().map_err(|_| ClockError::Entropy)?,
    };
    let pending = ClockProbe::start(binding, 40_000)?;
    let reply = ClockReply::sign(pending.request(), &source, 50_000, 50_000)?;
    let estimate = pending.finish(
        &reply,
        &source.public_key(),
        40_000,
        ClockPolicy::new(2_000, 120_000, Some(0), Some(0))?,
    )?;
    let session = ReceiverSession::after_authenticated_handshake(
        ReceiverBinding {
            group: binding.group,
            membership: binding.membership,
            receiver: receiver.id(),
            session: binding.receiver_session,
        },
        0,
        30_000,
    )?;
    let event = crate::events::SignedTextEvent::sign(
        crate::events::EventContext {
            group: binding.group,
            membership: binding.membership,
            session: binding.source_session,
            sequence: 1,
            lamport: 1,
            created_unix_ms: 1_700_000_000_000,
            created_boot_ms: 60_000,
            ttl_ms: 30_000,
        },
        "Synthetic freshness probe",
        &source,
    )
    .map_err(|_| ClockError::InvalidSample)?;
    let verified = event
        .verify_with_trusted_key(&source.public_key())
        .map_err(|_| ClockError::Unauthenticated)?;
    if estimate.assess(&verified, &session, 50_100)? != Freshness::Fresh
        || estimate.assess(&verified, &session, 90_000)? != Freshness::Expired
    {
        return Err(ClockError::InvalidSample);
    }
    Ok("Suspend-aware boot clock available. Synthetic authenticated clock bounds, fresh/expired decisions and UTC-independent age checks passed.".into())
}
#[cfg(test)]
mod tests;

// Crash helpers briefly inherit open file locks during fork, before exec closes them.
#[cfg(test)]
pub(crate) static STATE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
