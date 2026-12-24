//! Receipts which other members have signed for the events of a third one, on their way to that source.
//! Memory only. Whoever passes on a receipt has checked its signature, and changes no byte of it.
use super::*;

/// How many events of one source are remembered for each receiver. The oldest goes first, and each
/// receiver has its own, so it can only push out what it has signed itself. How many of them are
/// taken in some time is limited by the caller.
pub const MAX_PASSED_EVENTS: usize = 4;

struct Passed {
    sequence: u64,
    hash: [u8; 32],
    answer: Answer,
    wire: Vec<u8>,
    /// The links which have brought it or were sent it.
    had: Vec<usize>,
    until: u64,
}
struct Receiver {
    device: DeviceId,
    /// Nothing about this event or an earlier one is taken any more. Otherwise two members could go
    /// on for ever to send each other again what they have already forgotten.
    done: u64,
    latest: Vec<Passed>,
}
/// Those about the events of one source in its current session. The caller has checked who may sign.
#[derive(Default)]
pub struct PassedReceipts {
    receivers: Vec<Receiver>,
    /// Whose receipt each link was sent last.
    served: Vec<(usize, DeviceId)>,
}
impl PassedReceipts {
    /// Whether there is no use in looking at the signature: this one is here already, or says nothing which
    /// is still of interest. If it is here, `link` has it as well.
    pub fn knows(
        &mut self,
        context: &ReceiptContext,
        answer: Answer,
        wire: &[u8],
        link: usize,
    ) -> bool {
        let mut receivers = self.receivers.iter_mut();
        let Some(receiver) = receivers.find(|r| r.device == context.receiver) else {
            return false;
        };
        let same = |known: &&mut Passed| {
            known.sequence == context.event.sequence && known.hash == context.envelope_hash
        };
        let Some(known) = receiver.latest.iter_mut().find(same) else {
            return context.event.sequence <= receiver.done;
        };
        if known.wire == wire && !known.had.contains(&link) {
            known.had.push(link);
        }
        !answer.replaces(Some(known.answer))
    }
    /// `link` has brought it. `until` counts from the first receipt of this receiver for the event; a
    /// later one does not renew it.
    pub fn take(&mut self, receipt: &VerifiedReceipt, wire: Vec<u8>, link: usize, until: u64) {
        let context = receipt.context;
        let (sequence, hash) = (context.event.sequence, context.envelope_hash);
        let same = |receiver: &Receiver| receiver.device == context.receiver;
        let at = self.receivers.iter().position(same).unwrap_or_else(|| {
            self.receivers.push(Receiver {
                device: context.receiver,
                done: 0,
                latest: Vec::new(),
            });
            self.receivers.len() - 1
        });
        let receiver = &mut self.receivers[at];
        let same = |known: &&mut Passed| known.sequence == sequence && known.hash == hash;
        if let Some(known) = receiver.latest.iter_mut().find(same) {
            if receipt.answer.replaces(Some(known.answer)) {
                (known.answer, known.wire) = (receipt.answer, wire);
                known.had = vec![link];
            }
            return;
        }
        if sequence <= receiver.done {
            return;
        }
        receiver.latest.push(Passed {
            sequence,
            hash,
            answer: receipt.answer,
            wire,
            had: vec![link],
            until,
        });
        if receiver.latest.len() > MAX_PASSED_EVENTS {
            let sequences = receiver.latest.iter().map(|passed| passed.sequence);
            let oldest = sequences.min().unwrap_or_default();
            receiver.end(|passed| passed.sequence == oldest);
        }
    }
    /// Hands over one receipt which this link has not had. `reader` is at its other end and needs none of
    /// its own. The receivers take turns, so that nobody keeps back the receipts of others by signing
    /// many. None if there is none, and else whether `send` had room.
    pub fn pass<E>(
        &mut self,
        link: usize,
        reader: DeviceId,
        send: impl FnOnce(Vec<u8>) -> Result<bool, E>,
    ) -> Result<Option<bool>, E> {
        let last = self.served.iter().position(|(served, _)| *served == link);
        let after = last.and_then(|last| {
            let device = self.served[last].1;
            self.receivers.iter().position(|r| r.device == device)
        });
        let first = after.map_or(0, |after| after + 1);
        let (before, rest) = self.receivers.split_at_mut(first);
        let mut waiting = (rest.iter_mut().chain(before))
            .filter(|receiver| receiver.device != reader)
            .filter_map(|receiver| {
                let mut latest = receiver.latest.iter_mut();
                let passed = latest.find(|passed| !passed.had.contains(&link))?;
                Some((receiver.device, passed))
            });
        let Some((device, passed)) = waiting.next() else {
            return Ok(None);
        };
        let sent = send(passed.wire.clone())?;
        if sent {
            passed.had.push(link);
            match last {
                Some(last) => self.served[last].1 = device,
                None => self.served.push((link, device)),
            }
        }
        Ok(Some(sent))
    }
    /// The connection was replaced, and nobody knows what arrived on the old one.
    pub fn send_again(&mut self, link: usize) {
        self.served.retain(|(served, _)| *served != link);
        for passed in self
            .receivers
            .iter_mut()
            .flat_map(|receiver| &mut receiver.latest)
        {
            passed.had.retain(|had| *had != link);
        }
    }
    pub fn prune(&mut self, now: u64) {
        for receiver in &mut self.receivers {
            receiver.end(|passed| now >= passed.until);
        }
    }
    /// The device is not a member any more.
    pub fn forget(&mut self, device: DeviceId) {
        self.receivers.retain(|receiver| receiver.device != device);
    }
    pub fn clear(&mut self) {
        self.receivers.clear();
        self.served.clear();
    }
    pub fn len(&self) -> usize {
        self.receivers
            .iter()
            .map(|receiver| receiver.latest.len())
            .sum()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
impl Receiver {
    fn end(&mut self, ended: impl Fn(&Passed) -> bool) {
        let done = &mut self.done;
        self.latest.retain(|passed| {
            let ended = ended(passed);
            if ended {
                *done = (*done).max(passed.sequence);
            }
            !ended
        });
    }
}
