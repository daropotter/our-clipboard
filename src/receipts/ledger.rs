//! What is remembered about receipts once the text itself is out of use. Memory only, bounded, and
//! without text: identifiers, hashes and outcomes.
use super::*;
use std::collections::VecDeque;

/// How many own events the source remembers after it stopped sending them. The oldest goes first.
/// Only local copies add one, so no peer can fill this.
pub const MAX_ENDED_EVENTS: usize = 16;
/// How many events of one source a receiver remembers its own receipts for. The oldest goes first, but
/// one which was reported as buffered only if all are,
/// and each source has its own, so it can only push out receipts for itself.
pub const MAX_REPORTED_EVENTS: usize = 16;

struct Ended {
    tracker: DeliveryTracker,
    copy: u64,
    until: u64,
}
/// Own events which are not sent any more. Their late receipts still count for a while.
#[derive(Default)]
pub struct DeliveryLedger(VecDeque<Ended>);
impl DeliveryLedger {
    /// `copy` is the caller's number of the event, returned with its receipts.
    pub fn add(&mut self, tracker: DeliveryTracker, copy: u64, until: u64) {
        if self.0.len() >= MAX_ENDED_EVENTS {
            self.0.pop_front();
        }
        self.0.push_back(Ended {
            tracker,
            copy,
            until,
        });
    }
    pub fn prune(&mut self, now: u64) {
        self.0.retain(|event| now < event.until);
    }
    pub fn clear(&mut self) {
        self.0.clear();
    }
    /// See [`DeliveryTracker::withdraw`].
    pub fn withdraw(&mut self, device: DeviceId) {
        for event in &mut self.0 {
            event.tracker.withdraw(device);
        }
    }
    /// See [`DeliveryTracker::forget`].
    pub fn forget(&mut self, device: DeviceId) {
        for event in &mut self.0 {
            event.tracker.forget(device);
        }
    }
    /// See [`DeliveryTracker::reached`].
    pub fn reached(&mut self, receipt: &VerifiedReceipt) {
        for event in &mut self.0 {
            event.tracker.reached(receipt);
        }
    }
    /// The event which the receipt says something new about. None also for an unknown event.
    pub fn observe(&mut self, receipt: &VerifiedReceipt) -> Option<(&DeliveryTracker, u64)> {
        self.0.iter_mut().find_map(|event| {
            let new = event.tracker.observe(receipt) == Ok(ReceiptDecision::New);
            new.then_some((&event.tracker, event.copy))
        })
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

struct Reported {
    context: ReceiptContext,
    answer: Answer,
    wire: Vec<u8>,
    sent: bool,
    /// The links to other members which were sent it, to pass it on to the source.
    passed: Vec<usize>,
    until: u64,
}
/// The latest own receipt for each recent event of one source. Each is sent once
/// per connection, however often the source repeats the event.
#[derive(Default)]
pub struct ReceiptOutbox(VecDeque<Reported>);
impl ReceiptOutbox {
    fn find(&self, hash: &[u8; 32]) -> Option<&Reported> {
        self.0.iter().find(|r| r.context.envelope_hash == *hash)
    }
    /// The answer to sign if this outcome tells the source more than the last one.
    pub fn next(&self, hash: &[u8; 32], outcome: DeliveryOutcome) -> Option<Answer> {
        Answer::after(self.find(hash).map(|known| known.answer), outcome)
    }
    /// Keeps the receipt with that answer to be sent. `until` counts from the first receipt for the
    /// event; a later one does not renew it.
    pub fn record(&mut self, receipt: &SignedReceipt, until: u64) {
        let hash = receipt.context.envelope_hash;
        if !receipt
            .answer
            .replaces(self.find(&hash).map(|known| known.answer))
        {
            return;
        }
        let known = |r: &&mut Reported| r.context.envelope_hash == hash;
        if let Some(known) = self.0.iter_mut().find(known) {
            known.answer = receipt.answer;
            known.wire = receipt.to_wire();
            known.sent = false;
            known.passed.clear();
            return;
        }
        if self.0.len() >= MAX_REPORTED_EVENTS {
            // The source has to hear what becomes of a buffered event, which nothing else reminds of.
            let buffered = |r: &Reported| r.answer.outcome == DeliveryOutcome::Buffered;
            let settled = self.0.iter().position(|r| !buffered(r));
            self.0.remove(settled.unwrap_or(0));
        }
        self.0.push_back(Reported {
            context: receipt.context,
            answer: receipt.answer,
            wire: receipt.to_wire(),
            sent: false,
            passed: Vec::new(),
            until,
        });
    }
    /// Events which the source believes to be buffered here.
    pub fn buffered(&self) -> impl Iterator<Item = ReceiptContext> + '_ {
        let buffered = self
            .0
            .iter()
            .filter(|r| r.answer.outcome == DeliveryOutcome::Buffered);
        buffered.map(|r| r.context)
    }
    /// Hands over what was not sent yet, oldest first, until `send` has no room.
    pub fn flush<E>(&mut self, mut send: impl FnMut(Vec<u8>) -> Result<bool, E>) -> Result<(), E> {
        for receipt in self.0.iter_mut().filter(|receipt| !receipt.sent) {
            receipt.sent = send(receipt.wire.clone())?;
            if !receipt.sent {
                break;
            }
        }
        Ok(())
    }
    /// The source cannot be reached. Hands over one receipt which the link to another member was not
    /// sent, whether or not the source was sent it before: nobody knows what has arrived there. None if
    /// there is none, and else whether `send` had room.
    pub fn pass<E>(
        &mut self,
        link: usize,
        send: impl FnOnce(Vec<u8>) -> Result<bool, E>,
    ) -> Result<Option<bool>, E> {
        let mut waiting = self.0.iter_mut().filter(|r| !r.passed.contains(&link));
        let Some(receipt) = waiting.next() else {
            return Ok(None);
        };
        let sent = send(receipt.wire.clone())?;
        if sent {
            receipt.passed.push(link);
        }
        Ok(Some(sent))
    }
    /// The connection was replaced, and nobody knows what arrived on the old one.
    pub fn send_again(&mut self) {
        for receipt in &mut self.0 {
            receipt.sent = false;
        }
    }
    /// The same for a link to another member.
    pub fn pass_again(&mut self, link: usize) {
        for receipt in &mut self.0 {
            receipt.passed.retain(|passed| *passed != link);
        }
    }
    pub fn prune(&mut self, now: u64) {
        self.0.retain(|receipt| now < receipt.until);
    }
    pub fn clear(&mut self) {
        self.0.clear();
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
