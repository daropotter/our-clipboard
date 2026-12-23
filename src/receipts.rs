//! End-to-end receipts. Membership and expected receivers come from authenticated state.
//!
//! Version 1 says only that an event was applied. Version 2 has the same bindings and names one
//! [`DeliveryOutcome`]. Both are signed by the receiver, for itself alone. A receipt carries no text and
//! changes nothing about the event: neither its TTL nor whether it may be applied.
use crate::{
    events::{EventKey, SessionId, VerifiedTextEvent},
    freshness::{DeliveryDecision, Freshness},
    identity::{DeviceId, DeviceIdentity},
};
const MAGIC: &[u8; 5] = b"OCAR\x01";
const DOMAIN: &[u8] = b"our-clipboard/application-receipt/v1\0";
pub const RECEIPT_BYTES: usize = 270;
const MAGIC_V2: &[u8; 5] = b"OCAR\x02";
const DOMAIN_V2: &[u8] = b"our-clipboard/application-receipt/v2\0";
pub const RECEIPT_V2_BYTES: usize = 271;
const MAX_TARGETS: usize = 1024;
mod ledger;
pub use ledger::{DeliveryLedger, MAX_ENDED_EVENTS, MAX_REPORTED_EVENTS, ReceiptOutbox};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptError {
    Encoding,
    NotApplied,
    WrongContext,
    Signature,
    Capacity,
    DuplicateTarget,
    UnknownTarget,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptContext {
    pub event: EventKey,
    pub membership: [u8; 32],
    pub envelope_hash: [u8; 32],
    pub receiver: DeviceId,
    pub receiver_session: SessionId,
}
impl ReceiptContext {
    /// Everything after the magic, up to the outcome.
    fn extend(&self, bytes: &mut Vec<u8>) {
        bytes.extend(self.event.group);
        bytes.extend(self.membership);
        bytes.extend(self.event.source.0);
        bytes.extend(self.event.session.0);
        bytes.extend(self.event.sequence.to_be_bytes());
        bytes.extend(self.envelope_hash);
        bytes.extend(self.receiver.0);
        bytes.extend(self.receiver_session.0);
    }
    fn read(r: &mut Reader<'_>) -> Result<Self, ReceiptError> {
        let group = r.take()?;
        let membership = r.take()?;
        let source = DeviceId(r.take()?);
        let session = SessionId(r.take()?);
        let sequence = u64::from_be_bytes(r.take()?);
        if sequence == 0 {
            return Err(ReceiptError::Encoding);
        }
        Ok(Self {
            event: EventKey {
                group,
                source,
                session,
                sequence,
            },
            membership,
            envelope_hash: r.take()?,
            receiver: DeviceId(r.take()?),
            receiver_session: SessionId(r.take()?),
        })
    }
}
/// Why a receiver did not and will not apply an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// Another event or a local copy there is ordered after it.
    Older = 1,
    Expired = 2,
    /// Without a usable clock sample. The only reason which a repetition can overcome.
    AgeUnknown = 3,
    /// It was made before the receiver's session.
    BeforeSession = 4,
    /// The receiver works without a clipboard.
    NoClipboard = 5,
}
/// What became of one event at one receiver, as that receiver says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryOutcome {
    /// Written to the clipboard.
    Applied,
    Skipped(SkipReason),
    /// It should have been applied, but something went wrong at the receiver.
    Failed,
    /// Held in memory while the receiver is Idle. Not applied.
    Buffered,
}
impl DeliveryOutcome {
    /// Only a higher rank replaces an outcome, so late and repeated receipts change nothing.
    fn rank(self) -> u8 {
        match self {
            Self::Buffered => 1,
            Self::Skipped(_) | Self::Failed => 2,
            Self::Applied => 3,
        }
    }
    fn replaces(self, known: Option<Self>) -> bool {
        known.is_none_or(|known| known.rank() < self.rank())
    }
    /// Whether it is pointless to send the text again. The receiver of a buffered event says so if
    /// it loses the text.
    pub fn settled(self) -> bool {
        !matches!(self, Self::Failed | Self::Skipped(SkipReason::AgeUnknown))
    }
    /// The outcome of a delivery, where None stands for a failed write. A decision which is only
    /// put off has none.
    pub fn of(decision: Option<DeliveryDecision>) -> Option<Self> {
        Some(match decision {
            None => Self::Failed,
            Some(DeliveryDecision::Applied { .. } | DeliveryDecision::AlreadyApplied { .. }) => {
                Self::Applied
            }
            Some(DeliveryDecision::BufferedIdle { .. }) => Self::Buffered,
            Some(DeliveryDecision::OlderCandidate | DeliveryDecision::RetiredSequence) => {
                Self::Skipped(SkipReason::Older)
            }
            Some(DeliveryDecision::Skipped(freshness)) => Self::Skipped(match freshness {
                Freshness::Expired => SkipReason::Expired,
                Freshness::BeforeSession => SkipReason::BeforeSession,
                Freshness::Uncertain | Freshness::Future => SkipReason::AgeUnknown,
                Freshness::TooYoung | Freshness::Muted | Freshness::Fresh => return None,
            }),
        })
    }
    fn code(self) -> [u8; 2] {
        match self {
            Self::Applied => [1, 0],
            Self::Buffered => [2, 0],
            Self::Skipped(reason) => [3, reason as u8],
            Self::Failed => [4, 0],
        }
    }
    fn from_code(code: [u8; 2]) -> Result<Self, ReceiptError> {
        Ok(match code {
            [1, 0] => Self::Applied,
            [2, 0] => Self::Buffered,
            [3, reason] => Self::Skipped(match reason {
                1 => SkipReason::Older,
                2 => SkipReason::Expired,
                3 => SkipReason::AgeUnknown,
                4 => SkipReason::BeforeSession,
                5 => SkipReason::NoClipboard,
                _ => return Err(ReceiptError::Encoding),
            }),
            [4, 0] => Self::Failed,
            _ => return Err(ReceiptError::Encoding),
        })
    }
}
/// Immutable, domain-separated receiver signature. No text or private keys.
pub struct SignedApplicationReceipt {
    context: ReceiptContext,
    signature: [u8; 64],
}
impl SignedApplicationReceipt {
    /// The decision must come from actual completed application; the signer remains responsible
    /// for truthful reporting. A signature cannot prove an honest OS or an honest receiver.
    pub fn sign_applied(
        event: &VerifiedTextEvent<'_>,
        decision: DeliveryDecision,
        receiver: &DeviceIdentity,
        session: SessionId,
    ) -> Result<Self, ReceiptError> {
        let hash = match decision {
            DeliveryDecision::Applied { envelope_hash }
            | DeliveryDecision::AlreadyApplied { envelope_hash } => envelope_hash,
            _ => return Err(ReceiptError::NotApplied),
        };
        if hash != event.envelope_hash() {
            return Err(ReceiptError::WrongContext);
        }
        let context = ReceiptContext {
            event: event.key(),
            membership: event.context().membership,
            envelope_hash: hash,
            receiver: receiver.id(),
            receiver_session: session,
        };
        let mut receipt = Self {
            context,
            signature: [0; 64],
        };
        receipt.signature = receiver.sign(&receipt.signing_bytes());
        Ok(receipt)
    }
    pub fn context(&self) -> ReceiptContext {
        self.context
    }
    fn unsigned(&self) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        self.context.extend(&mut bytes);
        bytes.push(1);
        bytes
    }
    fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = DOMAIN.to_vec();
        bytes.extend(self.unsigned());
        bytes
    }
    pub fn to_wire(&self) -> Vec<u8> {
        let mut bytes = self.unsigned();
        bytes.extend(self.signature);
        bytes
    }
    pub fn from_wire(bytes: &[u8]) -> Result<Self, ReceiptError> {
        if bytes.len() != RECEIPT_BYTES || &bytes[..5] != MAGIC {
            return Err(ReceiptError::Encoding);
        }
        let mut r = Reader { bytes, offset: 5 };
        let context = ReceiptContext::read(&mut r)?;
        if r.take::<1>()? != [1] {
            return Err(ReceiptError::Encoding);
        }
        Ok(Self {
            context,
            signature: r.take()?,
        })
    }
    pub fn verify_with_trusted_key(&self, key: &[u8; 32]) -> Result<VerifiedReceipt, ReceiptError> {
        let outcome = DeliveryOutcome::Applied;
        verify(
            key,
            self.context,
            outcome,
            &self.signing_bytes(),
            &self.signature,
        )
    }
}
fn verify(
    key: &[u8; 32],
    context: ReceiptContext,
    outcome: DeliveryOutcome,
    signed: &[u8],
    signature: &[u8; 64],
) -> Result<VerifiedReceipt, ReceiptError> {
    if DeviceId::from_public_key(key) != context.receiver {
        return Err(ReceiptError::WrongContext);
    }
    DeviceIdentity::verify(key, signed, signature).map_err(|_| ReceiptError::Signature)?;
    Ok(VerifiedReceipt { context, outcome })
}
/// Version 2: the same bindings and an outcome. Wire: magic and version, context, outcome, reason,
/// signature.
pub struct SignedReceipt {
    context: ReceiptContext,
    outcome: DeliveryOutcome,
    signature: [u8; 64],
}
impl SignedReceipt {
    /// As for [`SignedApplicationReceipt::sign_applied`], the signer is responsible for the truth
    /// of it. The context must be that of an event whose signature was verified.
    pub fn sign(
        context: ReceiptContext,
        outcome: DeliveryOutcome,
        receiver: &DeviceIdentity,
    ) -> Result<Self, ReceiptError> {
        if context.receiver != receiver.id() {
            return Err(ReceiptError::WrongContext);
        }
        let mut receipt = Self {
            context,
            outcome,
            signature: [0; 64],
        };
        receipt.signature = receiver.sign(&receipt.signing_bytes());
        Ok(receipt)
    }
    pub fn context(&self) -> ReceiptContext {
        self.context
    }
    fn unsigned(&self) -> Vec<u8> {
        let mut bytes = MAGIC_V2.to_vec();
        self.context.extend(&mut bytes);
        bytes.extend(self.outcome.code());
        bytes
    }
    fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = DOMAIN_V2.to_vec();
        bytes.extend(self.unsigned());
        bytes
    }
    pub fn to_wire(&self) -> Vec<u8> {
        let mut bytes = self.unsigned();
        bytes.extend(self.signature);
        bytes
    }
    /// Every value has one encoding; an unknown outcome or reason is refused.
    pub fn from_wire(bytes: &[u8]) -> Result<Self, ReceiptError> {
        if bytes.len() != RECEIPT_V2_BYTES || &bytes[..5] != MAGIC_V2 {
            return Err(ReceiptError::Encoding);
        }
        let mut r = Reader { bytes, offset: 5 };
        Ok(Self {
            context: ReceiptContext::read(&mut r)?,
            outcome: DeliveryOutcome::from_code(r.take()?)?,
            signature: r.take()?,
        })
    }
    pub fn verify_with_trusted_key(&self, key: &[u8; 32]) -> Result<VerifiedReceipt, ReceiptError> {
        verify(
            key,
            self.context,
            self.outcome,
            &self.signing_bytes(),
            &self.signature,
        )
    }
}
struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], ReceiptError> {
        let end = self.offset.checked_add(N).ok_or(ReceiptError::Encoding)?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or(ReceiptError::Encoding)?
            .try_into()
            .map_err(|_| ReceiptError::Encoding)?;
        self.offset = end;
        Ok(value)
    }
}
/// Only signature verification can construct this, from a receipt of either version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedReceipt {
    context: ReceiptContext,
    outcome: DeliveryOutcome,
}
impl VerifiedReceipt {
    pub fn context(&self) -> ReceiptContext {
        self.context
    }
    pub fn outcome(&self) -> DeliveryOutcome {
        self.outcome
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedReceiver {
    pub device: DeviceId,
    pub session: SessionId,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptDecision {
    New,
    Duplicate,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryProgress {
    pub expected: usize,
    pub applied: usize,
}
impl DeliveryProgress {
    /// Nobody expected is not everybody confirmed.
    pub fn complete(self) -> bool {
        self.expected > 0 && self.expected == self.applied
    }
}
/// How many members said what about one event. Nobody is named.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutcomeCounts {
    pub applied: usize,
    pub buffered: usize,
    pub skipped: usize,
    pub failed: usize,
    /// They said nothing yet, whether or not they were sent the event.
    pub unconfirmed: usize,
}
/// One bounded event's recipient ledger, populated only from authenticated membership/readiness.
/// No timeout marks a target applied, offline or Idle. Missing ACKs stay unconfirmed.
/// Receipts are partial: each target confirms for itself alone.
/// Late receipts can be recorded after text TTL expires; forwarding never changes signed bytes.
pub struct DeliveryTracker {
    event: EventKey,
    membership: [u8; 32],
    hash: [u8; 32],
    /// The highest outcome which each receiver has signed.
    targets: Vec<(ExpectedReceiver, Option<DeliveryOutcome>)>,
}
impl DeliveryTracker {
    pub fn new(
        event: &VerifiedTextEvent<'_>,
        targets: &[ExpectedReceiver],
    ) -> Result<Self, ReceiptError> {
        if targets.is_empty() || targets.len() > MAX_TARGETS {
            return Err(ReceiptError::Capacity);
        }
        let mut tracker = Self::without_targets(event);
        for target in targets {
            if tracker
                .targets
                .iter()
                .any(|(t, _)| t.device == target.device)
            {
                return Err(ReceiptError::DuplicateTarget);
            }
            tracker.expect(*target)?;
        }
        Ok(tracker)
    }
    /// For a group, whose members are expected one by one as each becomes ready.
    pub fn without_targets(event: &VerifiedTextEvent<'_>) -> Self {
        Self {
            event: event.key(),
            membership: event.context().membership,
            hash: event.envelope_hash(),
            targets: Vec::new(),
        }
    }
    /// Count on one more receiver. Repeating it changes nothing, but a device never has two
    /// sessions here: withdraw the old one first.
    pub fn expect(&mut self, target: ExpectedReceiver) -> Result<(), ReceiptError> {
        match self.targets.iter().find(|(t, _)| t.device == target.device) {
            Some((known, _)) if *known == target => Ok(()),
            Some(_) => Err(ReceiptError::DuplicateTarget),
            None if self.targets.len() >= MAX_TARGETS => Err(ReceiptError::Capacity),
            None => {
                self.targets.push((target, None));
                Ok(())
            }
        }
    }
    /// Stop counting on a receiver whose session has ended or which is no longer a member.
    pub fn withdraw(&mut self, device: DeviceId) {
        self.targets.retain(|(t, _)| t.device != device);
    }
    pub fn observe(&mut self, receipt: &VerifiedReceipt) -> Result<ReceiptDecision, ReceiptError> {
        let c = receipt.context();
        if c.event != self.event || c.membership != self.membership || c.envelope_hash != self.hash
        {
            return Err(ReceiptError::WrongContext);
        }
        let (target, known) = self
            .targets
            .iter_mut()
            .find(|(t, _)| t.device == c.receiver)
            .ok_or(ReceiptError::UnknownTarget)?;
        if target.session != c.receiver_session {
            return Err(ReceiptError::WrongContext);
        }
        if !receipt.outcome().replaces(*known) {
            return Ok(ReceiptDecision::Duplicate);
        }
        *known = Some(receipt.outcome());
        Ok(ReceiptDecision::New)
    }
    pub fn progress(&self) -> DeliveryProgress {
        DeliveryProgress {
            expected: self.targets.len(),
            applied: self.outcomes(0).applied,
        }
    }
    /// The last word of the receiver; None if it is not expected or said nothing yet.
    pub fn outcome(&self, device: DeviceId) -> Option<DeliveryOutcome> {
        let target = self.targets.iter().find(|(t, _)| t.device == device);
        target.and_then(|(_, outcome)| *outcome)
    }
    pub fn is_applied(&self, device: DeviceId) -> Option<bool> {
        self.targets
            .iter()
            .find(|(t, _)| t.device == device)
            .map(|(_, outcome)| *outcome == Some(DeliveryOutcome::Applied))
    }
    /// Counts over this many members, whether or not each is expected.
    pub fn outcomes(&self, members: usize) -> OutcomeCounts {
        let mut counts = OutcomeCounts::default();
        let mut said = 0;
        for outcome in self.targets.iter().filter_map(|(_, outcome)| *outcome) {
            said += 1;
            match outcome {
                DeliveryOutcome::Applied => counts.applied += 1,
                DeliveryOutcome::Buffered => counts.buffered += 1,
                DeliveryOutcome::Skipped(_) => counts.skipped += 1,
                DeliveryOutcome::Failed => counts.failed += 1,
            }
        }
        counts.unconfirmed = members.saturating_sub(said);
        counts
    }
}
#[cfg(test)]
mod tests;
