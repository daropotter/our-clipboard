//! One peer as the running session sees it: its transport, if there is one, the attempts to get a
//! new one, and everything which is known about this peer alone. A pair has one channel; a group
//! has one for each other member. What they share stays with the session.
use super::engine::Config;
use super::link::{self, Attempt, Failure, Link, LinkId, Reconnector, Supervision};
use super::probe::ProbeSchedule;
use super::*;
use crate::{
    events::SignedTextEvent,
    freshness::{ClockEstimate, Reach, WallClock},
    identity::DeviceId,
    receipts::ReceiptOutbox,
};
use std::sync::atomic::{AtomicU64, Ordering};

/// What every hello of this session says, and until when the session runs.
pub(super) struct Own {
    pub peer: PublicPeer,
    pub ttl: u32,
    /// The Lamport clock, shared with attempts, which send their hello from another thread.
    pub watermark: Arc<AtomicU64>,
    pub end: u64,
    /// Only for the plausibility of Lamport clocks, never for the age of text.
    pub wall: WallClock,
}
/// Text of the peer whose age is not certain yet.
pub(super) struct Held {
    pub event: Arc<SignedTextEvent>,
    /// It was created before this, so its TTL has passed at the latest one TTL later.
    pub since: u64,
    pub next_check: u64,
}
/// What became of an attempt.
pub(super) enum Outcome {
    Pending,
    Met(Link),
    /// It failed and is repeated after the delay which the policy gave.
    Failed(Failure),
}
pub(super) struct Channel {
    /// Identifies this link to the retry policy and in the status, from 0 on.
    pub id: LinkId,
    /// Diagnostic prefix only.
    pub name: String,
    pub key: [u8; 32],
    pub device: DeviceId,
    /// None if this peer cannot be met again after a disconnection.
    pub relay: Option<Arc<Reconnector>>,
    /// Ends the attempts of a peer which is no longer to be met.
    pub cancel: Option<link::Cancel>,
    pub link: Option<Link>,
    pub attempt: Option<Attempt>,
    /// Whether the latest attempt reached the relay room.
    pub joined: bool,
    pub next_attempt: u64,
    /// How many connections in a row were lost before text could pass on them.
    pub unready_drops: u32,
    /// The peer's session, with its TTL, once it was met in this run.
    pub known: Option<(PublicPeer, u32)>,
    /// Nothing which was copied before this may be sent to the peer.
    pub since: u64,
    pub probes: ProbeSchedule,
    pub estimate: Option<ClockEstimate>,
    pub last_verified_clock: u64,
    pub calibrated: bool,
    pub sent_ready: bool,
    pub peer_ready: bool,
    /// When the current publication was last sent to the peer.
    pub last_sent: Option<u64>,
    /// The peer was told this Lamport clock of ours.
    pub told: u64,
    /// The peer's next copy is ordered after this: it was told this clock, or has made a copy at it.
    /// Its hello does not count, since it can lower its clock after that.
    pub knows: u64,
    /// The clocks of its own latest copy, and of the latest one of any other member which won here.
    pub copied: u64,
    pub others: u64,
    /// The peer was found not to know the order, which goes on without it. It is told from then on.
    pub behind: bool,
    /// When it was last told outside of a hello.
    pub last_statement: Option<u64>,
    /// The peer's clock of its last hello.
    pub heard: u64,
    /// Its clock, while that is only [`Reach::Soon`]: the first value which has to wait, and the
    /// highest. Each is taken over as soon as the time allows it, so that a peer whose clock keeps
    /// rising is followed at a distance and not never.
    pub ahead: Option<(u64, u64)>,
    /// The own clock was lowered since the last connection.
    pub lowered: bool,
    /// Whether it was said that the peer's clock is above the ceiling.
    pub announced_beyond: bool,
    /// Whether it was said that the peer may refuse the own clock.
    pub announced_own_lead: bool,
    /// Its latest event, if that is too young to be judged. At most one.
    pub held: Option<Held>,
    /// An event of the peer has moved the clock in this round, which is a disk commit.
    pub wrote: bool,
    /// Whether it was said that the TTL is too short for this link.
    pub announced_short_ttl: bool,
    /// Of the latest connection. It belongs to the peer's software, so it is constant for its session.
    pub version: wire::Version,
    /// What this device has said and has yet to say about events of the peer, on a connection of
    /// the second version.
    pub reports: ReceiptOutbox,
    pub resumed: bool,
    pub announced_resume: bool,
}
impl Channel {
    pub fn new(
        id: LinkId,
        name: String,
        key: [u8; 32],
        relay: Option<Arc<Reconnector>>,
        now: u64,
    ) -> Self {
        Self {
            id,
            name,
            key,
            device: DeviceId::from_public_key(&key),
            relay,
            cancel: None,
            link: None,
            attempt: None,
            joined: false,
            next_attempt: 0,
            unready_drops: 0,
            known: None,
            since: now,
            probes: ProbeSchedule::new(now),
            estimate: None,
            last_verified_clock: now,
            calibrated: false,
            sent_ready: false,
            peer_ready: false,
            last_sent: None,
            told: 0,
            knows: 0,
            copied: 0,
            others: 0,
            behind: false,
            last_statement: None,
            heard: 0,
            ahead: None,
            lowered: false,
            announced_beyond: false,
            announced_own_lead: false,
            held: None,
            wrote: false,
            announced_short_ttl: false,
            version: wire::Version::First,
            reports: ReceiptOutbox::default(),
            resumed: false,
            announced_resume: false,
        }
    }
    /// Text may pass in both directions.
    pub fn ready(&self) -> bool {
        self.link.is_some() && self.calibrated && self.sent_ready && self.peer_ready
    }
    pub fn queue(&self, kind: Kind, bytes: Vec<u8>) -> Result<bool> {
        match &self.link {
            Some(link) => link.queue(kind, bytes),
            None => Ok(false),
        }
    }
    /// Send an own event, if the peer is ready for it.
    pub fn publish(&mut self, event: &SignedTextEvent) -> Result<bool> {
        let context = event.context();
        if !self.ready() || context.created_boot_ms < self.since {
            return Ok(false);
        }
        if !self.queue(Kind::Event, event.to_wire())? {
            return Ok(false);
        }
        self.tell(context.lamport);
        Ok(true)
    }
    /// The peer is told this clock, which it takes over.
    pub fn tell(&mut self, clock: u64) {
        self.told = self.told.max(clock);
        self.knows = self.knows.max(clock);
    }
    /// Send the receipts which the peer has not been sent on this connection.
    pub fn send_receipts(&mut self) -> Result<()> {
        if !self.ready() || self.version != wire::Version::Second {
            return Ok(());
        }
        let link = &self.link;
        self.reports.flush(|receipt| match link {
            Some(link) => link.queue(Kind::Receipt, receipt),
            None => Ok(false),
        })
    }
    /// The peer states its clock. Returns it if it may be taken over now.
    pub fn hear(&mut self, clock: u64, wall: &WallClock) -> Option<u64> {
        if wall.reach(clock) == Reach::Allowed {
            return Some(clock);
        }
        let (first, highest) = self.ahead.unwrap_or((clock, clock));
        self.ahead = Some((first.min(clock), highest.max(clock)));
        None
    }
    /// A clock which had to wait, once its time has come.
    pub fn due(&mut self, wall: &WallClock) -> Option<u64> {
        let (first, highest) = self.ahead?;
        if wall.reach(first) != Reach::Allowed {
            return None;
        }
        self.ahead = (first < highest).then_some((highest, highest));
        Some(first)
    }
    /// The transport is gone or new: everything measured or said on the last one is void. The
    /// clock estimate of the peer's session stays valid for its own lifetime.
    pub fn reset(&mut self, now: u64) {
        self.link = None;
        self.held = None;
        self.ahead = None;
        self.announced_short_ttl = false;
        self.joined = false;
        self.probes.reset(now);
        self.calibrated = false;
        self.sent_ready = false;
        self.peer_ready = false;
        self.next_attempt = now + link::delay_ms(0, 0);
    }
    pub fn attach(&mut self, link: Link, now: u64) {
        self.reset(now);
        self.known = Some((link.peer, link.ttl));
        self.told = link.told;
        self.heard = link.watermark;
        self.knows = link.told;
        self.announced_beyond = false;
        self.last_verified_clock = now;
        self.version = link.version;
        self.reports.send_again();
        self.link = Some(link);
    }
    /// Without a transport: look at the running attempt, or start one when it is due.
    pub fn dial(
        &mut self,
        own: &Own,
        now: u64,
        supervision: &mut dyn Supervision,
    ) -> Result<Outcome> {
        let mut outcome = Outcome::Pending;
        if self.link.is_some() {
            return Ok(outcome);
        }
        if let Some(pending) = &self.attempt {
            self.joined = pending.joined.load(Ordering::Relaxed);
            let finished = match pending.result.try_recv() {
                Ok(finished) => finished,
                Err(mpsc::TryRecvError::Disconnected) => Err(Failure::Transport),
                Err(mpsc::TryRecvError::Empty) => return Ok(outcome),
            };
            self.attempt = None;
            match finished.and_then(|link| link.check_date(&own.wall)) {
                Ok(link) => return Ok(Outcome::Met(link)),
                Err(failure) => {
                    self.retry(failure, now, supervision)?;
                    outcome = Outcome::Failed(failure);
                }
            }
        }
        if now >= self.next_attempt
            && let Some(relay) = &self.relay
        {
            if self.known.is_some() {
                eprintln!(
                    "[{}] RECONNECTING: checking the pinned peer on a new transport.",
                    self.name
                );
            }
            supervision.attempting(self.id);
            self.joined = false;
            self.attempt = Some(relay.spawn(
                own.peer,
                own.ttl,
                own.watermark.clone(),
                match self.known {
                    Some((peer, _)) => relay.tls.resume_expectation(peer),
                    None => ExpectedPeer {
                        key: self.key,
                        session: None,
                    },
                },
                self.known,
                Duration::from_millis(own.end.saturating_sub(now)),
            ));
        }
        Ok(outcome)
    }
    /// Plan the next attempt after a failure, unless it ends the session.
    pub fn retry(
        &mut self,
        failure: Failure,
        now: u64,
        supervision: &mut dyn Supervision,
    ) -> Result<()> {
        let jitter = getrandom::u32().map_err(|_| Error::Setup)?;
        let delay = supervision
            .failed(self.id, failure, self.joined, jitter)
            .ok_or(failure.error())?;
        self.next_attempt = now + delay;
        Ok(())
    }
    /// How long without a verified clock reply means that the transport is dead.
    pub fn check_clock(&self, o: &Config, now: u64) {
        if o.reconnect
            && link::clock_stalled(now, self.last_verified_clock)
            && let Some(link) = &self.link
        {
            link.disconnected();
        }
    }
}
