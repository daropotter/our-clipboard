//! Retry until the approved peer is met for the first time.
use crate::transport::pilot::host::{Contact, Dialing, Failure, Host, State, Supervision};
use std::time::Duration;

/// How often a Pause marker or command and a pending attempt are looked at.
const POLL: Duration = Duration::from_millis(50);

pub(super) trait Dialer {
    type Attempt;
    type Link;
    fn paused(&self) -> Result<bool, &'static str>;
    fn report(&mut self, state: State, retry_in_ms: Option<u64>) -> Result<(), &'static str>;
    fn dial(&mut self) -> Self::Attempt;
    fn joined(&self, attempt: &Self::Attempt) -> bool;
    fn outcome(&mut self, attempt: &Self::Attempt) -> Option<Result<Self::Link, Failure>>;
    fn sleep(&mut self, duration: Duration);
    fn jitter(&mut self) -> Result<u32, &'static str>;
    /// Milliseconds on a clock which includes suspended time.
    fn now(&mut self) -> Result<u64, &'static str>;
}

/// Returns None when a Pause marker or a command ends the wait.
pub(super) fn first<D: Dialer>(
    dialer: &mut D,
    supervision: &mut dyn Supervision,
) -> Result<Option<D::Link>, &'static str> {
    loop {
        if dialer.paused()? {
            return Ok(None);
        }
        supervision.attempting(0);
        let attempt = dialer.dial();
        let (failure, joined) = loop {
            let joined = dialer.joined(&attempt);
            if let Some(outcome) = dialer.outcome(&attempt) {
                match outcome {
                    Ok(link) => return Ok(Some(link)),
                    // Read again: the join may precede the outcome by less than one poll.
                    Err(failure) => break (failure, dialer.joined(&attempt)),
                }
            }
            let (state, retry) = supervision.status(0, joined);
            dialer.report(state, retry)?;
            dialer.sleep(POLL);
            if dialer.paused()? {
                return Ok(None);
            }
        };
        let jitter = dialer.jitter()?;
        let Some(delay) = supervision.failed(0, failure, joined, jitter) else {
            return Err("Client stopped: local transport setup failed.");
        };
        let (state, retry) = supervision.status(0, joined);
        dialer.report(state, retry)?;
        let until = dialer.now()?.saturating_add(delay);
        while dialer.now()? < until {
            dialer.sleep(POLL);
            if dialer.paused()? {
                return Ok(None);
            }
        }
    }
}

impl Dialer for Host {
    type Attempt = Option<Dialing>;
    type Link = Contact;
    fn paused(&self) -> Result<bool, &'static str> {
        Host::interruption(self).map(|state| state.is_some())
    }
    fn report(&mut self, state: State, retry_in_ms: Option<u64>) -> Result<(), &'static str> {
        Host::report(self, state, retry_in_ms)
    }
    fn dial(&mut self) -> Option<Dialing> {
        Host::dial(self)
    }
    fn joined(&self, attempt: &Option<Dialing>) -> bool {
        attempt.as_ref().is_some_and(Dialing::joined)
    }
    fn outcome(&mut self, attempt: &Option<Dialing>) -> Option<Result<Contact, Failure>> {
        let outcome = match attempt {
            Some(attempt) => attempt.outcome()?,
            // Only a pair is met this way.
            None => Err(Failure::Local),
        };
        Some(outcome.map_err(|failure| match self.explain(failure) {
            Ok(()) => failure,
            Err(_) => Failure::Local,
        }))
    }
    fn sleep(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
    fn jitter(&mut self) -> Result<u32, &'static str> {
        getrandom::u32().map_err(|_| "System randomness unavailable.")
    }
    fn now(&mut self) -> Result<u64, &'static str> {
        use crate::freshness::{BootClock, SystemBootClock};
        SystemBootClock
            .now_ms()
            .map_err(|_| "System clock unavailable.")
    }
}
