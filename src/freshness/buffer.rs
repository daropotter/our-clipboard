//! One latest signed envelope in memory; original bytes/TTL survive retry, never restart.
use super::*;
use crate::events::{EventKey, SignedTextEvent, TEXT_EVENT_WIRE_OVERHEAD};
use zeroize::Zeroizing;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferError {
    Closed,
    Idle,
    Capacity,
    Verification(EventError),
    Delivery(DeliveryError),
    Clock(ClockError),
}
/// Identifies a buffered event without its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingEvent {
    pub key: EventKey,
    pub membership: [u8; 32],
    pub hash: [u8; 32],
}
struct Pending {
    hash: [u8; 32],
    sequence: u64,
    wire: Zeroizing<Vec<u8>>,
    key: [u8; 32],
    binding: SessionBinding,
    /// When it was buffered first. It was made before that.
    arrived_ms: u64,
}
/// Serialized session owner. Caller drives maintenance even while Idle/disconnected.
/// No clipboard reads occur here. Stop/rebaseline the native observer separately on Idle exit.
pub struct BufferedDelivery {
    delivery: DeliveryReceiver,
    pending: Option<Pending>,
    limit: usize,
    idle: bool,
    closed: bool,
}
impl BufferedDelivery {
    pub fn new(delivery: DeliveryReceiver, max_wire_bytes: usize) -> Result<Self, BufferError> {
        // Text must contain at least one UTF-8 byte in addition to header/signature.
        if !(TEXT_EVENT_WIRE_OVERHEAD + 1..=crate::text::MAX_TEXT_BYTES + TEXT_EVENT_WIRE_OVERHEAD)
            .contains(&max_wire_bytes)
        {
            return Err(BufferError::Capacity);
        }
        Ok(Self {
            delivery,
            pending: None,
            limit: max_wire_bytes,
            idle: false,
            closed: false,
        })
    }
    fn healthy(&self) -> Result<(), BufferError> {
        if self.closed {
            Err(BufferError::Closed)
        } else {
            Ok(())
        }
    }
    pub fn set_idle(&mut self, idle: bool) -> Result<(), BufferError> {
        self.healthy()?;
        self.idle = idle;
        Ok(())
    }
    pub fn is_idle(&self) -> bool {
        self.idle
    }
    pub fn close(&mut self) {
        self.pending = None;
        self.closed = true;
    }
    #[cfg_attr(not(feature = "clipboard"), allow(dead_code))]
    pub(crate) fn pending_event(&self) -> Result<Option<SignedTextEvent>, BufferError> {
        self.pending
            .as_ref()
            .map(|p| SignedTextEvent::from_wire(&p.wire).map_err(BufferError::Verification))
            .transpose()
    }
    pub fn pending_source(&self) -> Option<SessionBinding> {
        self.pending.as_ref().map(|p| p.binding)
    }
    pub fn pending_id(&self) -> Option<PendingEvent> {
        self.pending.as_ref().map(|p| PendingEvent {
            key: EventKey {
                group: p.binding.group,
                source: p.binding.source,
                session: p.binding.session,
                sequence: p.sequence,
            },
            membership: p.binding.membership,
            hash: p.hash,
        })
    }
    /// Envelope hash of the event which currently wins here.
    pub fn winner_hash(&self) -> Option<[u8; 32]> {
        self.delivery.winner_hash()
    }
    /// The place of that event in the order, which no event may have which would win.
    pub fn winner_order(&self) -> Option<(u64, DeviceId)> {
        self.delivery.winner_order()
    }
    pub fn receiver(&self) -> &ReceiverSession {
        self.delivery.receiver()
    }
    /// Whether the text of this event is buffered or was the last one to be applied.
    pub fn has_text(&self, hash: &[u8; 32]) -> bool {
        self.pending.as_ref().is_some_and(|p| p.hash == *hash) || self.delivery.has_applied(hash)
    }
    /// See [`ReplayGuard::seen`].
    pub fn seen(&self, event: &EventKey, hash: &[u8; 32]) -> ReplayDecision {
        self.delivery.seen(event, hash)
    }
    pub fn activate_authenticated_source(
        &mut self,
        binding: SessionBinding,
    ) -> Result<(), BufferError> {
        self.healthy()?;
        self.delivery
            .activate_authenticated_source(binding)
            .map_err(|e| BufferError::Delivery(DeliveryError::State(e)))?;
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.binding.source == binding.source && p.binding != binding)
        {
            self.pending = None;
        }
        Ok(())
    }
    /// The group's membership has moved on; allowed while Idle. A buffered event was signed under
    /// the old one, or by a device which is no longer a member, so it is dropped in every case.
    pub fn rebind_membership(
        &mut self,
        membership: [u8; 32],
        sources: &[SessionBinding],
    ) -> Result<(), BufferError> {
        self.healthy()?;
        self.pending = None;
        self.delivery
            .rebind_membership(membership, sources)
            .map_err(|e| BufferError::Delivery(DeliveryError::State(e)))
    }
    /// Forget a buffered event of a source which may no longer be trusted.
    #[cfg_attr(not(feature = "clipboard"), allow(dead_code))]
    pub(crate) fn drop_pending_from(&mut self, source: DeviceId) {
        if self.pending_source().is_some_and(|p| p.source == source) {
            self.pending = None;
        }
    }
    /// Ordering metadata only, so this is allowed while Idle.
    pub fn observe_watermark(&mut self, watermark: u64) -> Result<(), BufferError> {
        self.healthy()?;
        self.delivery
            .observe_watermark(watermark)
            .map_err(|e| BufferError::Delivery(DeliveryError::State(e)))
    }
    /// See [`Admission::forget_beyond`]. A buffered event may hold a place which is forgotten, so
    /// it is dropped.
    pub fn forget_beyond(&mut self, ceiling: u64) -> Result<(), BufferError> {
        self.healthy()?;
        self.pending = None;
        self.delivery
            .forget_beyond(ceiling)
            .map_err(|e| BufferError::Delivery(DeliveryError::State(e)))
    }
    /// See [`DurableAdmission::retract_unpublished`]. Allowed while Idle, which is
    /// one reason to drop an unsent event.
    pub fn retract_unpublished(&mut self) -> Result<(), BufferError> {
        self.healthy()?;
        self.delivery
            .retract_unpublished()
            .map_err(|e| BufferError::Delivery(DeliveryError::State(e)))
    }
    pub fn clock(&self) -> u64 {
        self.delivery.clock()
    }
    /// See [`Admission::winner_clock`].
    pub fn winner_clock(&self) -> u64 {
        self.delivery.winner_clock()
    }
    pub fn reserve_publication(&mut self) -> Result<(u64, u64), BufferError> {
        self.healthy()?;
        if self.idle {
            return Err(BufferError::Idle);
        }
        self.delivery
            .reserve_publication()
            .map_err(|e| BufferError::Delivery(DeliveryError::State(e)))
    }
    pub fn record_local_event(&mut self, event: &VerifiedTextEvent<'_>) -> Result<(), BufferError> {
        self.healthy()?;
        if self.idle {
            return Err(BufferError::Idle);
        }
        self.delivery
            .record_local_event(event)
            .map_err(|e| BufferError::Delivery(DeliveryError::State(e)))?;
        self.pending = None;
        Ok(())
    }
    pub fn receive<C: BootClock>(
        &mut self,
        event: &SignedTextEvent,
        key: &[u8; 32],
        estimate: &ClockEstimate,
        clock: &C,
        apply: impl FnMut(&str) -> Result<(), ()>,
    ) -> Result<DeliveryDecision, BufferError> {
        self.healthy()?;
        let verified = event
            .verify_with_trusted_key(key)
            .map_err(BufferError::Verification)?;
        if verified.text().len() + TEXT_EVENT_WIRE_OVERHEAD > self.limit {
            return Err(BufferError::Capacity);
        }
        let now = clock.now_ms().map_err(BufferError::Clock)?;
        let hash = event.envelope_hash();
        let known = self.pending.as_ref().filter(|p| p.hash == hash);
        let arrived_ms = known.map_or(now, |p| p.arrived_ms);
        let decision = if self.idle {
            self.delivery.defer(&verified, estimate, clock)
        } else {
            self.delivery.receive(&verified, estimate, clock, apply)
        };
        match decision {
            Ok(DeliveryDecision::BufferedIdle { .. }) | Err(DeliveryError::ApplyFailed) => {
                let c = verified.context();
                self.pending = Some(Pending {
                    hash: verified.envelope_hash(),
                    sequence: c.sequence,
                    wire: Zeroizing::new(event.to_wire()),
                    key: *key,
                    binding: SessionBinding {
                        group: c.group,
                        membership: c.membership,
                        source: verified.source(),
                        session: c.session,
                    },
                    arrived_ms,
                });
            }
            Ok(DeliveryDecision::Applied { .. } | DeliveryDecision::AlreadyApplied { .. }) => {
                self.pending = None
            }
            // Only a wider sample than the one it was buffered with can say this. It passes.
            Ok(DeliveryDecision::Skipped(Freshness::TooYoung)) => {}
            _ => {
                if self
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.hash == verified.envelope_hash())
                {
                    self.pending = None;
                }
            }
        }
        decision.map_err(BufferError::Delivery)
    }
    /// Drop a candidate which is not and will not become fresh, without touching the native clipboard or emitting an ACK.
    /// Returns why a candidate was dropped; clock errors are returned after release.
    pub fn maintain<C: BootClock>(
        &mut self,
        estimate: &ClockEstimate,
        clock: &C,
    ) -> Result<Option<Freshness>, BufferError> {
        self.healthy()?;
        if let Some(p) = &self.pending {
            let event = SignedTextEvent::from_wire(&p.wire).map_err(BufferError::Verification)?;
            let verified = event
                .verify_with_trusted_key(&p.key)
                .map_err(BufferError::Verification)?;
            let result = clock
                .now_ms()
                .and_then(|now| self.delivery.assess(&verified, estimate, now));
            if !matches!(result, Ok(Freshness::Fresh | Freshness::TooYoung)) {
                self.pending = None;
            }
            let freshness = result.map_err(BufferError::Clock)?;
            return Ok(self.pending.is_none().then_some(freshness));
        }
        Ok(None)
    }
    /// The same while the candidate can only be judged once there is a new sample: it is dropped if it
    /// has expired for certain, by this sample or because its TTL has passed since it arrived. That the
    /// sample is too old by now says nothing about it.
    pub fn expire<C: BootClock>(
        &mut self,
        estimate: &ClockEstimate,
        clock: &C,
    ) -> Result<bool, BufferError> {
        self.healthy()?;
        let Some(p) = &self.pending else {
            return Ok(false);
        };
        let event = SignedTextEvent::from_wire(&p.wire).map_err(BufferError::Verification)?;
        let verified = event
            .verify_with_trusted_key(&p.key)
            .map_err(BufferError::Verification)?;
        let now = clock.now_ms().map_err(BufferError::Clock)?;
        // The source could have signed any TTL.
        let ttl = event.context().ttl_ms.min(self.receiver().max_ttl_ms);
        let ttl = u64::from(ttl);
        let expired = now.saturating_sub(p.arrived_ms) >= ttl
            || self.delivery.assess(&verified, estimate, now) == Ok(Freshness::Expired);
        if expired {
            self.pending = None;
        }
        Ok(expired)
    }
    /// Use a current authenticated estimate for pending_source(); this does not start a new session.
    pub fn retry_pending<C: BootClock>(
        &mut self,
        estimate: &ClockEstimate,
        clock: &C,
        apply: impl FnMut(&str) -> Result<(), ()>,
    ) -> Result<Option<DeliveryDecision>, BufferError> {
        self.maintain(estimate, clock)?;
        if self.idle {
            return Ok(None);
        }
        let Some(pending) = self.pending.take() else {
            return Ok(None);
        };
        let event = SignedTextEvent::from_wire(&pending.wire).map_err(BufferError::Verification)?;
        let decision = self.receive(&event, &pending.key, estimate, clock, apply)?;
        if decision == DeliveryDecision::Skipped(Freshness::TooYoung) {
            self.pending = Some(pending);
        }
        Ok(Some(decision))
    }
}
#[cfg(test)]
mod tests;
