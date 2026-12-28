//! One application session: hello, admission, buffering, application receipts,
//! Idle/Pause and reconnect, with one peer or with every other member of a group. The runner supplies the streams, settings and status
//! output; nothing here parses arguments or establishes the first connection.
use super::super::chunks::{self, Fetch, Room};
use super::super::peer_protocol::{Flaw, Protocol, Refused, Retried, Settings, Version};
use super::channel::{self, Channel, Outcome, Own};
use super::download::Download;
use super::gate::{ExtensionGate, SessionGate};
use super::group::Roster;
use super::limit::{self, Allowance};
use super::link::{self, Failure, Link, Reconnector, Supervision};
use super::relay_slot::Slot;
use super::source::{Arrival, Held};
use super::status::{Event as StatusEvent, Reporter, State as StatusState, TooLargeNotice};
use super::turns::Turns;
use super::*;
use crate::{
    client::control::Control,
    events::{ReplayDecision, SignedTextEvent},
    freshness::{
        ClockError, ClockEstimate, ClockPolicy, ClockReply, DeliveryDecision, Freshness, Reach,
        WallClock, pair_group,
    },
    identity::DeviceId,
    receipts::{
        DeliveryLedger, DeliveryOutcome, DeliveryTracker, ReceiptContext, ReceiptDecision,
        SignedReceipt, SkipReason, VerifiedReceipt,
    },
    session::{ClipboardSession, NativeSession},
    wait::{Bell, Changes},
};
use std::{
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
};
mod fetching;
mod passing;
// Bound network work per iteration so native observation/retries remain serviceable.
const MAX_FRAMES_PER_TICK: usize = 8;
const NATIVE_POLL_MS: u64 = 15;
/// While a text passes in pieces, since each round moves only one of them on a connection.
const BUSY_POLL_MS: u64 = 3;
/// The loop goes on at its short intervals for this long after a frame or a change of the
/// clipboard, for what takes more than one round, as a message which finds no room at once.
const AWAKE_MS: u64 = 100;
/// The longest the loop sleeps while nothing happens. Markers, commands, lost connections and
/// everything which is timed in seconds are noticed this late at most.
const REST: Duration = Duration::from_millis(100);
// Lets the receiver be certain of the age at once on an ordinary link, without renewing TTL. The
// reply of its clock probe took the same way as the event, so only a sample which was much slower
// than the event can still make it wait; see Session::hold.
const BASE_SEND_HOLDBACK_MS: u64 = 250;
// assess() includes elapsed sample age AND distance from the source sample.
// Two 20-second lifetimes give 40_000 MILLISECONDS, not a 40 ms RTT assumption.
const DRIFT_HORIZON_MS: u64 = 2 * wire::CLOCK_SAMPLE_LIFETIME_MS;
const GRANULARITY_MARGIN_MULTIPLIER: u64 = 8;
const APPLY_RETRY_INTERVAL_MS: u64 = 250;
const SEND_RETRY_INTERVAL_MS: u64 = 500;
/// How many events of a source are answered for at once which a newer one has replaced before they
/// were judged. It bounds how many receipts one judged event can cause, and leaves room for others
/// among the [`crate::receipts::MAX_REPORTED_EVENTS`].
const MAX_REPLACED: usize = 8;
/// How often a peer is told the clock at most. One from before [`limit::CLOCKS`] writes each new value
/// to its disk.
const CLOCK_STATEMENT_INTERVAL_MS: u64 = 1000;
/// Every refusal of a clock, also by versions with a limit relative to their own clock, means a
/// larger lead than this.
const SUSPICIOUS_LEAD: u64 = 1 << 32;
const FIRST_CONTACT_POLL: Duration = Duration::from_millis(50);
/// How long after a copy was made it is sent.
fn send_holdback_ms(o: &Config) -> u64 {
    let drift = u64::from(o.drift);
    BASE_SEND_HOLDBACK_MS
        + (DRIFT_HORIZON_MS * drift).div_ceil(1_000_000 - drift)
        + GRANULARITY_MARGIN_MULTIPLIER * o.granularity
}
/// What one session needs from the launch options.
pub(super) struct Config {
    /// Diagnostic prefix only.
    pub role: &'static str,
    /// None runs until Pause, an error or process exit.
    pub seconds: Option<u64>,
    pub ttl: u32,
    pub drift: u32,
    pub granularity: u64,
    pub reconnect: bool,
    pub idle_file: Option<String>,
    pub pause_file: Option<String>,
    /// Client only: commands of the user which end the session like a Pause marker.
    pub control: Option<Control>,
    /// Stay Idle unless the system session is confirmed Active.
    pub session_idle: bool,
    /// Group only: never open a clipboard. The session is like one which is Idle for its whole life, but
    /// says that it will not apply anything, and keeps a text only to pass it on.
    pub no_clipboard: bool,
    /// The clipboard is that of GNOME, whose extension can go away and come back.
    pub gnome: bool,
    /// See [`Own::wall`].
    pub wall: WallClock,
}
impl Config {
    /// The final state of a session which has to end now.
    pub fn interruption(&self) -> Result<Option<StatusState>> {
        if idle_requested(self.pause_file.as_deref())? {
            return Ok(Some(StatusState::Paused));
        }
        Ok(self.control.as_ref().and_then(Control::interruption))
    }
}
/// Apply the hello of a replacement transport. A new peer session retires the old
/// one: neither its clock estimate nor a publication made towards it survives, so
/// nothing copied before this point is sent to the restarted peer. With `others`, the
/// publication goes on to them. The clock of the hello is for [`Session::hear`].
fn resume_peer(
    protocol: &mut Protocol,
    link: &Link,
    estimate: &mut Option<ClockEstimate>,
    outgoing: &mut Option<Outgoing>,
    others: bool,
) -> Result<bool> {
    let replaced = match link.context {
        Some(_) => protocol.admit_member(link.peer)?,
        None => protocol.replace_peer_session(link.peer)?,
    };
    if replaced {
        *estimate = None;
        let device = DeviceId::from_public_key(&link.peer.key);
        withdraw(protocol, outgoing, device, others)?;
    }
    Ok(replaced)
}
/// The current publication is not for this device any more.
fn withdraw(
    protocol: &mut Protocol,
    outgoing: &mut Option<Outgoing>,
    device: DeviceId,
    others: bool,
) -> Result<()> {
    if !others {
        return discard(protocol, outgoing);
    }
    if let Some(out) = outgoing {
        out.tracker.withdraw(device);
    }
    Ok(())
}
struct Outgoing {
    event: SignedTextEvent,
    tracker: DeliveryTracker,
    send_after: u64,
    /// Handed to a transport, so a peer can learn its place in the order.
    published: bool,
    /// Its number among the copies of this session.
    copy: u64,
    /// This device has become Idle since. Nothing is published any more, but a long copy which was
    /// offered before is still sent to who asks for it, until its TTL.
    idle_since: bool,
}
/// Drop the current publication. One which never left takes no place in the order:
/// no peer can know about it, and its next copy would be ranked as older.
fn discard(protocol: &mut Protocol, outgoing: &mut Option<Outgoing>) -> Result<()> {
    if outgoing.take().is_some_and(|out| !out.published) {
        protocol.retract_unpublished()?;
    }
    Ok(())
}
/// Signed mode: the identity, the peer its offer or approval bound and, for a named peer, the
/// durable admission state.
pub(super) struct Enrollment {
    pub signing: SigningPeer,
    pub peer: ExpectedPeer,
    pub durable: Option<PeerState>,
    /// Held for the whole run, so that a group and an approved pair never share a profile's
    /// clipboard.
    pub runtime: Option<File>,
}
/// How long an accepted clock sample may be used.
fn sample_lifetime_ms() -> u64 {
    #[cfg(test)]
    if let Some(short) = ordering_tests::sample_lifetime_ms() {
        return short;
    }
    wire::CLOCK_SAMPLE_LIFETIME_MS
}
/// What events, receipts and clock probes are bound to. A pair has no membership revisions, so
/// its context is fixed and follows from the two keys.
fn settings(
    own: PublicPeer,
    peer: PublicPeer,
    context: Option<link::Context>,
    o: &Config,
) -> Result<Settings> {
    if own.key == peer.key {
        return Err(Error::Authentication);
    }
    let pair_membership = ring::digest::digest(
        &ring::digest::SHA256,
        b"our-clipboard/ssh-pilot-two-active-peers/v1\0",
    )
    .as_ref()
    .try_into()
    .map_err(|_| Error::Setup)?;
    let context = context.unwrap_or(link::Context {
        group: pair_group(own.key, peer.key),
        membership: pair_membership,
        removal_generation: 0,
    });
    Ok(Settings {
        group: context.group,
        membership: context.membership,
        ttl: o.ttl,
        policy: ClockPolicy::new(
            wire::CLOCK_MAX_RTT_MS,
            sample_lifetime_ms(),
            Some(o.drift),
            Some(o.granularity),
        )
        .map_err(|_| Error::Setup)?,
    })
}
pub(super) fn idle_requested(path: Option<&str>) -> Result<bool> {
    match path {
        None => Ok(false),
        // Follow neither file contents nor symlinks: any existing entry pauses.
        Some(path) => {
            let parent = Path::new(path)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            if !std::fs::metadata(parent)
                .map_err(|_| Error::Worker)?
                .is_dir()
            {
                return Err(Error::Worker);
            }
            match std::fs::symlink_metadata(path) {
                Ok(_) => Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
                // Windows refuses to open a file which is being deleted, and std's second look,
                // by name, then finds nothing: ERROR_ACCESS_DENIED. The entry was there.
                #[cfg(windows)]
                Err(e) if e.raw_os_error() == Some(5) => Ok(true),
                Err(_) => Err(Error::Worker),
            }
        }
    }
}
fn open_clipboard(o: &Config) -> Result<Box<dyn NativeSession>> {
    if o.no_clipboard {
        return Err(Error::Setup);
    }
    #[cfg(test)]
    if let Some(fake) = ordering_tests::fake_clipboard() {
        return Ok(fake);
    }
    // Not even a test which fails halfway touches the clipboard of the computer it runs on. Only
    // one for a disposable Windows runner does, which has to ask for it.
    #[cfg(test)]
    if !ordering_tests::uses_system_clipboard() {
        eprintln!("[{}] This test has no clipboard.", o.role);
        return Err(Error::Worker);
    }
    let session = ClipboardSession::for_pilot(o.gnome).map_err(|message| {
        eprintln!("[{}] {message}", o.role);
        Error::Worker
    })?;
    eprintln!(
        "[{}] Clipboard changes come from {}.",
        o.role,
        session.observer_name()
    );
    Ok(Box::new(session))
}
pub(super) fn session(
    input: impl Read + Send + 'static,
    output: impl Write + Send + 'static,
    o: &Config,
    guard: Option<outbound::RelayLifetime>,
    reconnect: Option<Arc<Reconnector>>,
    enrollment: Option<Enrollment>,
    status: &mut Reporter,
) -> Result<()> {
    let (signing, expected, mut durable, _runtime) = match enrollment {
        Some(e) => (e.signing, Some(e.peer), e.durable, e.runtime),
        None => (SigningPeer::new()?, None, None, None),
    };
    check_stored_clock(durable.as_mut(), o, status)?;
    let own = signing.public();
    // Nothing was published under this session yet; only durable state has a clock.
    let hello = Hello {
        peer: own,
        ttl: o.ttl,
        watermark: durable.as_ref().map_or(0, PeerState::watermark),
    };
    let (initial, _) = Link::open(input, output, hello, expected, guard, None)?;
    run_linked(
        initial,
        signing,
        durable,
        o,
        reconnect,
        &mut link::PilotRetry::default(),
        status,
    )
}
/// The session of a pair from its first authenticated link on. The new-session quiet period
/// starts here.
pub(super) fn run_linked(
    initial: Link,
    signing: SigningPeer,
    durable: Option<PeerState>,
    o: &Config,
    reconnect: Option<Arc<Reconnector>>,
    supervision: &mut dyn Supervision,
    status: &mut Reporter,
) -> Result<()> {
    let now = wire::now()?;
    let own = Own::new(&signing, durable.as_ref(), o, now);
    let initial = match initial.check_date(&own.wall) {
        Ok(initial) => initial,
        Err(failure) => {
            say_beyond_date(o.role, None, status)?;
            return Err(failure.error());
        }
    };
    let channel = Channel::new(0, o.role.into(), initial.peer.key, reconnect, now);
    let peers = Peers {
        channels: vec![channel],
        roster: None,
    };
    let durable = (signing, durable);
    Session::start(peers, 0, initial, own, durable, o, supervision, status)?.run()
}
/// The session of a group. It waits until any other member is met; the quiet period starts then,
/// and once for all members.
pub(super) fn run_group(
    mut roster: Roster,
    signing: SigningPeer,
    durable: Option<PeerState>,
    o: &Config,
    supervision: &mut dyn Supervision,
    status: &mut Reporter,
) -> Result<()> {
    let now = wire::now()?;
    let own = Own::new(&signing, durable.as_ref(), o, now);
    let mut channels = Vec::new();
    roster.fill(&mut channels, now);
    let peers = Peers {
        channels,
        roster: Some(roster),
    };
    run_peers(peers, own, (signing, durable), o, supervision, status)
}
fn run_peers(
    peers: Peers,
    own: Own,
    mut durable: (SigningPeer, Option<PeerState>),
    o: &Config,
    supervision: &mut dyn Supervision,
    status: &mut Reporter,
) -> Result<()> {
    match peers.first_contact(&own, durable.1.as_mut(), o, supervision, status)? {
        Some((peers, at, first)) => {
            Session::start(peers, at, first, own, durable, o, supervision, status)?.run()
        }
        None => Ok(()),
    }
}
impl Own {
    fn new(signing: &SigningPeer, durable: Option<&PeerState>, o: &Config, now: u64) -> Self {
        Self {
            peer: signing.public(),
            ttl: o.ttl,
            // Nothing was published under this session yet; only durable state has a clock.
            watermark: Arc::new(AtomicU64::new(durable.map_or(0, PeerState::watermark))),
            end: o.seconds.map_or(u64::MAX, |seconds| now + seconds * 1000),
            wall: o.wall.clone(),
        }
    }
}
/// The channels, and for a group the membership which decides about them.
struct Peers {
    channels: Vec<Channel>,
    roster: Option<Roster>,
}
impl Peers {
    fn connected(&self) -> bool {
        self.channels.iter().any(|channel| channel.link.is_some())
    }
    fn first_contact(
        mut self,
        own: &Own,
        mut durable: Option<&mut PeerState>,
        o: &Config,
        supervision: &mut dyn Supervision,
        status: &mut Reporter,
    ) -> Result<Option<(Self, usize, Link)>> {
        loop {
            let now = wire::now()?;
            if let Some(state) = o.interruption()? {
                status.state(state)?;
                eprintln!("PAUSED: client stopped before meeting another member.");
                return Ok(None);
            }
            if now >= own.end {
                return Ok(None);
            }
            // Also the date can change while nobody is met.
            check_stored_clock(durable.as_deref_mut(), o, status)?;
            if let Some(durable) = &durable {
                own.watermark.store(durable.watermark(), Ordering::Relaxed);
            }
            self.follow(now, status)?;
            self.dismiss(now);
            for at in 0..self.channels.len() {
                let link = match self.channels[at].dial(own, now, supervision)? {
                    Outcome::Met(link) => *link,
                    Outcome::Failed(Failure::ClockBeyondDate) => {
                        self.beyond_date(at, status)?;
                        continue;
                    }
                    _ => continue,
                };
                // As for each later link: the exchange may have changed who the peers are, and
                // another connection may have moved the head since.
                self.follow(now, status)?;
                match self.at(&link.peer.key) {
                    Some(at) if self.current(&link) => return Ok(Some((self, at, link))),
                    Some(at) => self.channels[at].next_attempt = now + link::delay_ms(0, 0),
                    None => {}
                }
                break;
            }
            self.report_links(supervision, status)?;
            let (state, retry_in_ms) = self.overall(supervision);
            status.retrying(state, retry_in_ms)?;
            thread::sleep(FIRST_CONTACT_POLL);
        }
    }
    fn at(&self, key: &[u8; 32]) -> Option<usize> {
        self.channels.iter().position(|channel| channel.key == *key)
    }
    /// Where this link is now, for an event which arrived on it.
    fn link(&self, id: link::LinkId) -> Option<usize> {
        self.channels.iter().position(|c| c.id == id)
    }
    /// Where the source of an event is now, if it is trusted at the head which is followed.
    fn source(&self, device: DeviceId) -> Option<usize> {
        let trusted = |key| (self.roster.as_ref()).is_none_or(|r| r.standing.peers.contains(key));
        let mut channels = self.channels.iter();
        channels.position(|c| c.device == device && trusted(&c.key))
    }
    /// Whether this link was agreed on at the head which is followed now, with a device which is
    /// trusted there and was told of every removal in force. A pair has no membership.
    fn current(&self, link: &Link) -> bool {
        self.roster.as_ref().is_none_or(|roster| {
            let standing = (roster.standing.head, roster.standing.removal_generation);
            link.context
                .is_some_and(|context| (context.membership, context.removal_generation) == standing)
                && roster.standing.peers.contains(&link.peer.key)
        })
    }
    /// Follow the membership store, which connections change from their own threads. The channels
    /// of devices which are no longer trusted are closed and returned, new members get one. None if
    /// nothing was stored which changes whom this device follows or trusts. Whether the head has moved is for the session to compare.
    fn follow(&mut self, now: u64, status: &mut Reporter) -> Result<Option<Vec<Channel>>> {
        let Some(roster) = &mut self.roster else {
            return Ok(None);
        };
        let Some(standing) = roster.member.moved(&roster.standing)? else {
            return Ok(None);
        };
        let known = &roster.standing;
        let same =
            (standing.head, standing.removal_generation) == (known.head, known.removal_generation);
        roster.follow(standing)?;
        if same {
            return Ok(None);
        }
        let outdated = roster.outdated(&self.channels);
        let nobody = roster.standing.peers.is_empty();
        let mut closed = Vec::new();
        for key in outdated {
            let Some(at) = self.channels.iter().position(|c| c.key == key) else {
                continue;
            };
            if !nobody {
                let mut channel = self.channels.remove(at);
                channel.reset(now);
                status.link(channel.id, StatusState::Ended, None)?;
                eprintln!(
                    "[{}] CLOSED: the device is no longer a trusted member.",
                    channel.name
                );
                closed.push(channel);
                continue;
            }
            // Kept, so that each attempt shows why nobody may be met.
            let (id, name) = (self.channels[at].id, self.channels[at].name.clone());
            let mut kept = Channel::new(id, name, key, None, now);
            kept.source.known = self.channels[at].source.known;
            roster.renew(&mut kept);
            closed.push(std::mem::replace(&mut self.channels[at], kept));
        }
        roster.fill(&mut self.channels, now);
        Ok(Some(closed))
    }
    fn dismiss(&mut self, now: u64) {
        if let Some(roster) = &mut self.roster {
            roster.dismiss(now);
        }
    }
    /// Say once per connection, or once for all refused ones in a row, why nothing passes.
    fn beyond_date(&mut self, at: usize, status: &mut Reporter) -> Result<()> {
        let channel = &mut self.channels[at];
        if std::mem::replace(&mut channel.announced_beyond, true) {
            return Ok(());
        }
        let link = self.roster.is_some().then_some(channel.id);
        say_beyond_date(&channel.name, link, status)
    }
    fn overall(&self, supervision: &dyn Supervision) -> (StatusState, Option<u64>) {
        let links: Vec<_> = self.channels.iter().map(|c| (c.id, c.joined)).collect();
        supervision.overall(&links)
    }
    /// Which links work, for a group: one state could not say it.
    fn report_links(&self, supervision: &dyn Supervision, status: &mut Reporter) -> Result<()> {
        if self.roster.is_none() {
            return Ok(());
        }
        for channel in &self.channels {
            let (state, retry_in_ms) = match &channel.link {
                Some(_) if channel.ready() => (StatusState::Ready, None),
                Some(_) => (StatusState::Synchronizing, None),
                None => supervision.status(channel.id, channel.joined),
            };
            status.link(channel.id, state, retry_in_ms)?;
        }
        Ok(())
    }
}
/// One local session: one identity, sequence, Lamport clock, admission and clipboard, whatever
/// the number of peers. Everything runs on one thread, so peers cannot race each other here.
struct Session<'a> {
    o: &'a Config,
    role: &'static str,
    own: Own,
    protocol: Protocol,
    peers: Peers,
    supervision: &'a mut dyn Supervision,
    status: &'a mut Reporter,
    outgoing: Option<Outgoing>,
    /// Group only: the event which wins here, to be passed on. It is of another member, or an own one which
    /// is too long for one frame.
    slot: Option<Slot>,
    /// Group only: long texts of others which come here in pieces. At most one for each connection.
    downloads: Vec<Download>,
    /// Group only: who had its turn to send them.
    turns: Turns,
    /// Group only: earlier copies, for receipts which are still on their way.
    ledger: DeliveryLedger,
    copies: u64,
    /// The highest clock which a member has told, if it is not written to the disk yet. See
    /// [`Self::note_clock`].
    stated: u64,
    clock_writes: Allowance,
    clipboard: Option<Box<dyn NativeSession>>,
    /// GNOME only. While the extension is away the session is Idle.
    extension: Option<ExtensionGate>,
    too_large: TooLargeNotice,
    idle: bool,
    next_retry: u64,
    announced_sync: bool,
    /// Rung by the threads which read, while the loop may be asleep.
    bell: Bell,
    awake_until: u64,
}
impl<'a> Session<'a> {
    #[allow(clippy::too_many_arguments)]
    fn start(
        mut peers: Peers,
        at: usize,
        first: Link,
        own: Own,
        (signing, durable): (SigningPeer, Option<PeerState>),
        o: &'a Config,
        supervision: &'a mut dyn Supervision,
        status: &'a mut Reporter,
    ) -> Result<Self> {
        let now = wire::now()?;
        let settings = settings(own.peer, first.peer, first.context, o)?;
        let mut protocol = Protocol::without_peers(signing, settings, durable)?;
        let admitted = protocol.admit_member(first.peer).map(|_| ());
        let stated = first.watermark;
        let channel = &mut peers.channels[at];
        let bell = Bell::new().map_err(|_| Error::Setup)?;
        let _ = first.bell.set(bell.clone());
        channel.attach(first, now);
        channel.since = now;
        if peers.roster.is_some() {
            verified(&channel.name);
        }
        supervision.connected(channel.id);
        if o.no_clipboard {
            // It never ends. Nothing can be published or applied like this either.
            protocol.set_idle(true)?;
            eprintln!(
                "[{}] NO CLIPBOARD: this device only passes on what other members copy.",
                o.role
            );
        }
        eprintln!(
            "[{}] Authenticated pilot connected. Waiting through the new-session quiet period; startup contents are ignored.",
            channel.name
        );
        status.state(StatusState::Synchronizing)?;
        let mut session = Self {
            o,
            role: o.role,
            own,
            protocol,
            peers,
            supervision,
            status,
            outgoing: None,
            slot: None,
            downloads: Vec::new(),
            turns: Turns::default(),
            ledger: DeliveryLedger::default(),
            copies: 0,
            stated: 0,
            clock_writes: Allowance::default(),
            clipboard: None,
            extension: ExtensionGate::open(o.gnome && !o.no_clipboard)?,
            too_large: TooLargeNotice::default(),
            idle: o.no_clipboard,
            next_retry: now,
            announced_sync: false,
            bell,
            awake_until: now + AWAKE_MS,
        };
        let admitted = admitted.and_then(|()| session.hear(at, stated));
        session.publish_clock();
        // Other members can still be met.
        session.contain(at, now, admitted)?;
        Ok(session)
    }
    fn run(mut self) -> Result<()> {
        let (o, role) = (self.o, self.role);
        let mut gate = SessionGate::open(o.session_idle);
        let mut rested = false;
        while wire::now()? < self.own.end {
            let now = wire::now()?;
            if let Some(state) = o.interruption()? {
                self.protocol.close();
                self.status.state(state)?;
                eprintln!(
                    "[{role}] PAUSED: session ended and pending text discarded; a restart begins a new session."
                );
                return Ok(());
            }
            self.check_own_clock(now)?;
            if !self.connections(now)? {
                eprintln!("[{role}] Pilot peer disconnected; session ended, no replay on restart.");
                return Ok(());
            }
            let marker_idle = idle_requested(o.idle_file.as_deref()).inspect_err(|_| {
                eprintln!(
                    "[{role}] Idle marker unavailable; stopping before further clipboard access."
                );
            })?;
            let system_idle = gate.as_mut().is_some_and(|gate| gate.idle(role));
            let away = self.extension_away()?;
            self.set_idle(marker_idle || system_idle || away || o.no_clipboard)?;
            // Admissions, local copies and peer watermarks all move the clock.
            self.publish_clock();
            // Publish control changes before processing any resulting clipboard application.
            self.report()?;
            // A frame ends a rest, and a copy does not where nothing tells of it: it can be older
            // than the last sample. Unseen, the text of a peer would overwrite it.
            if std::mem::take(&mut rested) && !self.idle && self.clipboard.is_some() {
                self.local_copy()?;
            }
            for at in 0..self.peers.channels.len() {
                let result = self.receive(at);
                self.contain(at, now, result)?;
                let result = self.greet(at, now);
                self.contain(at, now, result)?;
            }
            self.take_stated()?;
            let ready = self.peers.channels.iter().any(Channel::ready);
            // A text which was buffered since the start does not need a link any more.
            let usable = ready || self.has_usable_text();
            if !self.idle && self.clipboard.is_none() && usable {
                match open_clipboard(o) {
                    Ok(clipboard) => {
                        self.clipboard = Some(clipboard);
                        eprintln!(
                            "[{role}] READY: copy new text now. Pilot changes the peer clipboard; contents are never logged."
                        );
                    }
                    Err(error) => self.clipboard_failed(error)?,
                }
            }
            self.report()?;
            if !self.idle && self.clipboard.is_some() {
                // Poll native local changes before retrying remote state, preserving local-copy order.
                self.local_copy()?;
                self.maintain(now)?;
            } else {
                self.maintain(now)?;
            }
            let now = wire::now()?;
            if now >= self.own.end {
                break;
            }
            self.send(now)?;
            rested = self.rest()?;
        }
        eprintln!("[{role}] Pilot duration ended; temporary session buffers discarded.");
        Ok(())
    }
    /// Whether nothing is under way which the next round has to take further.
    fn quiet(&self, now: u64) -> bool {
        now >= self.awake_until
            && !self.is_busy()
            // Also a link which is not ready yet goes on by itself. One which is missing waits.
            && (self.peers.channels.iter()).all(|c| c.link.is_none() || c.ready())
            && self.outgoing.as_ref().is_none_or(|out| out.published)
            && self.protocol.pending_source().is_none()
    }
    fn stay_awake(&mut self) -> Result<()> {
        self.awake_until = wire::now()? + AWAKE_MS;
        Ok(())
    }
    /// The pause between two rounds. While the clipboard is open and in use, the wait for its
    /// next change is the pause of a round which is not quiet. True after a rest of a quiet round,
    /// which can be long enough for a change to go unseen.
    fn rest(&mut self) -> Result<bool> {
        let watched = self.clipboard.as_ref().filter(|_| !self.idle);
        if !self.quiet(wire::now()?) {
            if watched.is_none() {
                thread::sleep(Duration::from_millis(5));
            }
            return Ok(false);
        }
        // While Idle a change is not taken, so it may not end the wait either.
        let changes = watched.map_or(Changes::every(REST), |session| session.changes());
        if self.bell.wait(changes, REST) {
            self.stay_awake()?;
        }
        Ok(true)
    }
    /// Whether a text is buffered which can be applied without the link of its source.
    fn has_usable_text(&self) -> bool {
        let source = self.protocol.pending_source();
        let at = source.and_then(|source| self.peers.source(source));
        at.is_some_and(|at| self.peers.channels[at].version == Version::Second)
    }
    /// What to say about a text which is here and not on the clipboard.
    fn outcome_of_kept(&self) -> DeliveryOutcome {
        match self.o.no_clipboard {
            true => DeliveryOutcome::Skipped(SkipReason::NoClipboard),
            false => DeliveryOutcome::Buffered,
        }
    }
    /// The next local copy is ordered after this.
    fn clock(&self) -> u64 {
        self.protocol.watermark().max(self.stated)
    }
    /// For the hellos of later connections.
    fn publish_clock(&self) {
        self.own.watermark.store(self.clock(), Ordering::Relaxed);
    }
    /// A peer states its clock, in its hello or in an event which it has signed. Taken over now, or
    /// later if this computer's time does not allow it yet. What is [`Reach::Beyond`] has been
    /// refused before.
    fn hear(&mut self, at: usize, clock: u64) -> Result<()> {
        match self.peers.channels[at].hear(clock, &self.own.wall) {
            Some(clock) => self.protocol.observe_watermark(clock),
            None => self.peers.beyond_date(at, self.status),
        }
    }
    /// Peers can never raise the own clock this far. The date of this computer was set back, or a
    /// stored clock is from a time when its date was wrong; or its date is wrong only now. Each
    /// time the way out is the same: continue from a plausible clock, and learn from the next
    /// hellos how far those of the others are. As long as the date is wrong those are refused.
    fn check_own_clock(&mut self, now: u64) -> Result<()> {
        if self.own.wall.reach(self.clock()) != Reach::Beyond {
            return Ok(());
        }
        self.stated = 0;
        discard(&mut self.protocol, &mut self.outgoing)?;
        self.protocol.forget_beyond(self.own.wall.ceiling())?;
        self.publish_clock();
        for channel in &mut self.peers.channels {
            channel.lowered = true;
            channel.source.clock_lowered();
            if channel.link.is_some() {
                channel.reset(now);
                self.supervision.connected(channel.id);
            }
        }
        say_lowered(self.role, self.status)
    }
    fn report(&mut self) -> Result<()> {
        self.peers.report_links(self.supervision, self.status)?;
        if self.peers.connected() {
            let ready = self.peers.channels.iter().any(Channel::ready);
            if self.peers.roster.is_none() {
                self.status.pair_ready(ready);
            }
            // Without a clipboard there is nothing else to wait for.
            let without = self.o.no_clipboard;
            self.status.state(StatusState::session(
                true,
                ready,
                self.idle && !without,
                self.clipboard.is_some() || without,
            ))
        } else {
            let (state, retry_in_ms) = self.peers.overall(self.supervision);
            self.status.retrying(state, retry_in_ms)
        }
    }
    /// Notice lost transports and changed membership, and get new transports. False if no peer
    /// can ever be met again.
    fn connections(&mut self, now: u64) -> Result<bool> {
        self.follow(now)?;
        self.peers.dismiss(now);
        #[cfg(test)]
        ordering_tests::cut_links(&mut self.peers.channels, now);
        for at in 0..self.peers.channels.len() {
            let channel = &self.peers.channels[at];
            channel.check_clock(self.o, now);
            match channel.link.as_ref().and_then(Link::failure) {
                None => {}
                Some(Error::Io) => self.disconnected(at, now)?,
                Some(error) => self.contain(at, now, Err(error))?,
            }
        }
        let gone = |channel: &Channel| channel.link.is_none() && channel.relay.is_none();
        if self.peers.channels.iter().all(gone) {
            return Ok(false);
        }
        // By key: a new link can bring a membership which changes the channels.
        let keys: Vec<_> = self.peers.channels.iter().map(|c| c.key).collect();
        for key in keys {
            let Some(at) = self.peers.at(&key) else {
                continue;
            };
            match self.peers.channels[at].dial(&self.own, now, &mut *self.supervision)? {
                Outcome::Pending => {}
                Outcome::Met(link) => self.adopt(key, *link, now)?,
                Outcome::Failed(failure) if failure.of_membership() => {
                    // The peer may be removed or on another branch.
                    self.forget(at, now)?;
                }
                Outcome::Failed(Failure::ClockBeyondDate) => {
                    self.peers.beyond_date(at, self.status)?;
                }
                Outcome::Failed(_) => {}
            }
        }
        Ok(true)
    }
    fn disconnected(&mut self, at: usize, now: u64) -> Result<()> {
        let group = self.peers.roster.is_some();
        let channel = &mut self.peers.channels[at];
        // The peer cannot say why it left. No peer refuses a smaller lead.
        if !channel.ready()
            && channel.told.saturating_sub(channel.heard) > SUSPICIOUS_LEAD
            && !std::mem::replace(&mut channel.announced_own_lead, true)
        {
            self.status
                .link_event(group, channel.id, StatusEvent::OwnClockFarAhead)?;
            eprintln!(
                "[{}] CLOCK: the other computer has closed the connection, maybe because this device's logical clock is too far ahead for it. Check this computer's date and time and those of the other one, and use the same version on both.",
                channel.name
            );
        }
        // Meeting a member costs both devices more than failing to reach it.
        channel.unready_drops = if group && !channel.ready() {
            channel.unready_drops.saturating_add(1)
        } else {
            0
        };
        channel.reset(now);
        channel.next_attempt = now + link::delay_ms(channel.unready_drops.saturating_sub(1), 0);
        self.supervision.connected(channel.id);
        let name = channel.name.clone();
        if !self.peers.connected() {
            self.status.state(StatusState::Disconnected)?;
        }
        if self.peers.channels[at].relay.is_some() {
            eprintln!(
                "[{name}] DISCONNECTED: retaining the existing session; original TTL keeps running."
            );
        }
        Ok(())
    }
    /// What an invalid message does. A pair has only this peer, so its session ends. In a group
    /// only the connection to this peer ends, and it is retried as slowly as a refused one. A
    /// failure of this device always ends the session.
    fn contain(&mut self, at: usize, now: u64, result: Result<()>) -> Result<()> {
        let failure = match result {
            Ok(()) => return Ok(()),
            Err(Error::Frame) if self.peers.roster.is_some() => Failure::Protocol,
            Err(Error::Authentication) if self.peers.roster.is_some() => Failure::PeerRejected,
            Err(error) => return Err(error),
        };
        let channel = &mut self.peers.channels[at];
        eprintln!(
            "[{}] CLOSED: invalid data from this member; other links go on.",
            channel.name
        );
        channel.reset(now);
        channel.retry(failure, now, self.supervision)?;
        self.forget(at, now)
    }
    /// Text of this peer which was not applied yet is dropped, and what it has not confirmed is not sent
    /// to it any more, even if it is met again. That is about the peer at the other end of this link. Text
    /// which it has signed, and which is still valid, may be fetched from another member.
    fn forget(&mut self, at: usize, now: u64) -> Result<()> {
        let channel = &mut self.peers.channels[at];
        channel.since = now;
        channel.source.held = None;
        let (key, device) = (channel.key, channel.device);
        self.protocol.drop_pending_from(&key);
        self.withdraw(device)
    }
    /// Stop sending the current copy, whose text goes with it. Members may still say for one more
    /// TTL what became of it. For a pair that ends at once.
    fn retire(&mut self) -> Result<()> {
        if self.peers.roster.is_some()
            && let Some(out) = self.outgoing.take_if(|out| out.published)
        {
            let context = out.event.context();
            let until = context.created_boot_ms + 2 * u64::from(context.ttl_ms);
            self.ledger.add(out.tracker, out.copy, until);
        }
        discard(&mut self.protocol, &mut self.outgoing)
    }
    /// Expect nothing more from the current session or connection of this device. What it has said
    /// about the copies stays counted.
    fn withdraw(&mut self, device: DeviceId) -> Result<()> {
        self.ledger.withdraw(device);
        let others = self.peers.channels.iter().any(|c| c.device != device);
        withdraw(&mut self.protocol, &mut self.outgoing, device, others)
    }
    /// Move the session to the membership which the store has now. Text which was signed or
    /// buffered under the old head is dropped. Every connection was made at the old head, so all
    /// are made again; this is also how the other members learn of the new one.
    fn follow(&mut self, now: u64) -> Result<()> {
        let Some(closed) = self.peers.follow(now, self.status)? else {
            return Ok(());
        };
        for channel in closed {
            self.protocol.drop_pending_from(&channel.key);
            self.withdraw(channel.device)?;
            // The head can stay the same: the device may have been removed on another branch.
            self.ledger.forget(channel.device);
            if let Some(out) = &mut self.outgoing {
                out.tracker.forget(channel.device);
            }
            for other in &mut self.peers.channels {
                other.source.forget(channel.device);
            }
        }
        let Some(roster) = &self.peers.roster else {
            return Ok(());
        };
        let head = roster.standing.head;
        if head == self.protocol.membership() {
            // A removal on another branch has taken effect. The session goes on, but the members which
            // may not have heard of it are met again, since they are told only then.
            // One which was refused before may agree now.
            for at in 0..self.peers.channels.len() {
                let link = self.peers.channels[at].link.as_ref();
                if link.is_some_and(|link| !self.peers.current(link)) {
                    self.peers.channels[at].reset(now);
                    self.supervision.connected(self.peers.channels[at].id);
                }
                let next = &mut self.peers.channels[at].next_attempt;
                *next = (*next).min(now + link::delay_ms(0, 0));
            }
            return Ok(());
        }
        discard(&mut self.protocol, &mut self.outgoing)?;
        self.slot = None;
        self.downloads.clear();
        self.turns = Turns::default();
        // Receipts are bound to the head as well, in both directions.
        self.ledger.clear();
        self.protocol.rebind_membership(head)?;
        for channel in &mut self.peers.channels {
            channel.source.head_moved();
            if channel.link.is_some() {
                channel.reset(now);
                self.supervision.connected(channel.id);
            }
            // Also those which were refused under the old head and wait for a long time.
            channel.next_attempt = channel.next_attempt.min(now + link::delay_ms(0, 0));
        }
        self.status.event(StatusEvent::MembershipUpdated)?;
        eprintln!(
            "[{}] GROUP MEMBERSHIP UPDATED: the session continues; unconfirmed text is not resent.",
            self.role
        );
        Ok(())
    }
    /// Take over a new transport before anything is read from it.
    fn adopt(&mut self, key: [u8; 32], link: Link, now: u64) -> Result<()> {
        let alone = !self.peers.connected();
        // The exchange on this very connection may have changed the membership.
        self.follow(now)?;
        let Some(at) = self.peers.at(&key) else {
            return Ok(());
        };
        if !self.peers.current(&link) {
            // Another connection has moved the head since, or is moving it just now.
            self.peers.channels[at].next_attempt = now + link::delay_ms(0, 0);
            return Ok(());
        }
        if alone {
            self.status.state(StatusState::Synchronizing)?;
        }
        let others = self.peers.channels.len() > 1;
        let channel = &mut self.peers.channels[at];
        let known = channel.source.known.is_some();
        let replaced = resume_peer(
            &mut self.protocol,
            &link,
            &mut channel.source.estimate,
            &mut self.outgoing,
            others,
        );
        let replaced = match replaced {
            Ok(replaced) => replaced,
            Err(error) => return self.contain(at, now, Err(error)),
        };
        let (device, name) = (channel.device, channel.name.clone());
        let stated = link.watermark;
        let _ = link.bell.set(self.bell.clone());
        channel.attach(link, now);
        channel.resumed = known;
        channel.announced_resume = false;
        let id = channel.id;
        for other in &mut self.peers.channels {
            other.source.reports.pass_again(id);
            other.source.passed.send_again(id);
        }
        self.supervision.connected(id);
        let heard = self.hear(at, stated);
        self.contain(at, now, heard)?;
        let channel = &mut self.peers.channels[at];
        if std::mem::take(&mut channel.lowered) || replaced || !known {
            // A session which this one has not met before gets only what is copied from now on.
            // So does each one after the own clock was lowered: an earlier copy can have a lower
            // clock than what the peer has seen of this device, which would refuse it as invalid.
            channel.since = now;
            self.withdraw(device)?;
        }
        if replaced {
            self.peers.channels[at].source.restarted();
            self.status.event(StatusEvent::PeerSessionReplaced)?;
            eprintln!(
                "[{name}] PEER SESSION REPLACED: the approved peer restarted; its old session is retired and unconfirmed text is not resent."
            );
        } else if known {
            eprintln!(
                "[{name}] Transport restored; recalibrating the existing authenticated session."
            );
        } else {
            verified(&name);
        }
        if stated < self.protocol.winner_clock() {
            self.notice_behind(at, false);
        }
        Ok(())
    }
    /// Copies travel only over the link of their source. A member whose link to that source is
    /// down does not see how far the clock has moved, and its next copies would lose against an
    /// older one here. Copies made at the same time can look the same; to tell the peer is then
    /// only not needed. A pair has no other source. In a group that source may have been removed
    /// since, but its copy still wins. After a copy of the peer has `lost`, a later own copy may have
    /// told it the clock already. It has still missed the one of the other member, and will miss
    /// the next one. That holds for the same clock as well, where the device ID decides: whoever
    /// had heard of the other copy would have made its own after it.
    fn notice_behind(&mut self, at: usize, lost: bool) {
        let group = self.peers.roster.is_some();
        let channel = &mut self.peers.channels[at];
        let source = &mut channel.source;
        let missed = lost && source.copied <= source.others;
        if group && !source.behind && (missed || source.knows < self.protocol.winner_clock()) {
            eprintln!(
                "[{}] CLOCK: this member does not know the latest order; telling it from now on.",
                channel.name
            );
            source.behind = true;
        }
    }
    /// Tell those members the clock while they are connected, without text. The connection is never
    /// closed for that: how fast the clock moves is up to any other member, which could otherwise
    /// keep the two apart. An own copy which is about to leave says it as well.
    fn state_clock(&mut self, now: u64) -> Result<()> {
        let winner = self.protocol.winner_clock();
        let leaving = self.outgoing.as_ref().and_then(|out| {
            let context = out.event.context();
            (context.lamport >= winner && now < out.send_after + CLOCK_STATEMENT_INTERVAL_MS)
                .then_some(context.created_boot_ms)
        });
        for at in 0..self.peers.channels.len() {
            let channel = &self.peers.channels[at];
            let lately = channel
                .last_statement
                .is_some_and(|last| now.saturating_sub(last) < CLOCK_STATEMENT_INTERVAL_MS);
            if !channel.source.behind
                || lately
                || !channel.ready()
                || channel.source.knows >= winner
                || leaving.is_some_and(|created| created >= channel.since)
            {
                continue;
            }
            // Enough for its next copy to win. The own clock can be higher, and so high that a
            // peer whose date is late has to wait for it or refuses it.
            let statement = self.protocol.clock_statement(winner)?;
            let channel = &mut self.peers.channels[at];
            match channel.queue(Kind::Event, statement.to_wire()) {
                Ok(true) => {
                    channel.tell(statement.context().lamport);
                    channel.last_statement = Some(now);
                }
                Ok(false) => {}
                Err(error) => self.contain(at, now, Err(error))?,
            }
        }
        Ok(())
    }
    /// The clock of an event which is not judged now, because this end is not ready for it. Every
    /// event from the current session of its source moves the clock, whatever becomes of it.
    /// Otherwise a later local copy could rank below what the source already holds. That never makes
    /// the event acceptable: replay and winner stay as they are. The caller has judged the clock by
    /// [`WallClock::reach`]. `source` is the member whose event it is, whatever link it came on:
    /// nobody speaks for another one.
    fn note_clock(&mut self, event: &SignedTextEvent, source: &PublicPeer) {
        let lamport = event.context().lamport;
        if lamport > self.clock() && self.protocol.is_from(event, source) {
            self.stated = lamport;
        }
    }
    /// Write what others have told about the clock to the disk, all of it together. How often they
    /// do that is up to them, so there is a limit. Beyond it the value waits in memory: only a local
    /// copy needs it, which writes it first.
    fn take_stated(&mut self) -> Result<()> {
        let now = wire::now()?;
        if self.stated > self.protocol.watermark() {
            if !self.clock_writes.has(limit::CLOCKS, now) {
                return Ok(());
            }
            self.clock_writes.take(limit::CLOCKS, now);
        }
        self.write_stated()
    }
    fn write_stated(&mut self) -> Result<()> {
        let stated = std::mem::take(&mut self.stated);
        if stated <= self.protocol.watermark() {
            return Ok(());
        }
        self.protocol.observe_watermark(stated)
    }
    fn set_idle(&mut self, requested: bool) -> Result<()> {
        if requested == self.idle {
            return Ok(());
        }
        if !requested
            && let Some(session) = &mut self.clipboard
            && session.rebaseline_observer().is_err()
        {
            return self.clipboard_failed(Error::Worker);
        }
        self.protocol.set_idle(requested)?;
        self.idle = requested;
        // Never publish a retained local copy after a pause; already queued frames
        // cannot be recalled. Fresh native changes are required after resuming. A long copy takes its
        // time, so one which has begun to go out goes on like a frame which was queued.
        self.check_slot();
        let slot = self.slot.as_ref();
        let own = slot.is_some_and(|slot| self.protocol.is_own(slot.offer.source));
        match &mut self.outgoing {
            Some(out) if own && out.published => out.idle_since = true,
            _ => self.retire()?,
        }
        eprintln!(
            "[{}] {}",
            self.role,
            if requested {
                "IDLE: local observation, new sends and clipboard writes paused."
            } else {
                "ACTIVE: observer rebaselined; only new local copies are published."
            }
        );
        Ok(())
    }
    /// Whether GNOME's extension is away. It says so once each time.
    fn extension_away(&mut self) -> Result<bool> {
        let Some(gate) = &mut self.extension else {
            return Ok(false);
        };
        if let Some(event) = gate.observe(self.role)? {
            self.status.event(event)?;
        }
        Ok(gate.away())
    }
    /// A native call has failed. This ends the session, but not if it can go on later: when the screen
    /// of GNOME is locked, its extension goes away before anything else tells so.
    fn clipboard_failed(&mut self, error: Error) -> Result<()> {
        let Some(gate) = &mut self.extension else {
            return Err(error);
        };
        if let Some(event) = gate.lost(self.role)? {
            self.status.event(event)?;
        }
        self.set_idle(true)
    }
    /// Everything which applies or sends text goes through here. Connections move the membership
    /// from their own threads, at any time after the session last followed it. So the store is
    /// held meanwhile: a change is either stored before, and then nothing passes until the session
    /// has followed it, or it waits until this text has passed. A store which is being used just
    /// now may be changing. The text then stays where it is until the next round.
    fn at_head(&mut self, pass: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        let Some(roster) = &self.peers.roster else {
            return pass(self);
        };
        let member = roster.member.clone();
        let Some(_held) = member.unmoved(&roster.standing)? else {
            return Ok(());
        };
        pass(self)
    }
    fn receive(&mut self, at: usize) -> Result<()> {
        self.at_head(|session| session.frames(at))
    }
    /// Reader/writer queues each hold one bounded frame; backpressure never blocks the event loop.
    /// No more than one event which is admitted for each round and link, since that is written to
    /// the disk: a member which sends them all the time may not hold up the clock replies of the
    /// others until those are too late to be used. Repeated events cost nothing and do not count.
    fn frames(&mut self, at: usize) -> Result<()> {
        self.peers.channels[at].wrote = false;
        let budget = (MAX_FRAMES_PER_TICK / self.peers.channels.len()).max(1);
        for _ in 0..budget {
            let Some(link) = &self.peers.channels[at].link else {
                break;
            };
            match link.incoming.try_recv() {
                Ok(Ok((kind, bytes))) => {
                    self.stay_awake()?;
                    let clock = self.protocol.watermark();
                    self.frame(at, kind, &bytes)?;
                    if self.protocol.watermark() != clock {
                        self.peers.channels[at].wrote = true;
                        break;
                    }
                }
                Ok(Err(error @ (Error::Frame | Error::Authentication))) => return Err(error),
                Ok(Err(_)) | Err(mpsc::TryRecvError::Disconnected) => {
                    link.disconnected();
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
            }
        }
        Ok(())
    }
    /// One message of a peer. It is only ever checked against that peer's key and session, except
    /// for an event, which is judged by those of its source.
    fn frame(&mut self, at: usize, kind: Kind, bytes: &[u8]) -> Result<()> {
        let group = self.peers.roster.is_some();
        let channel = &mut self.peers.channels[at];
        let Some((peer, _)) = channel.source.known else {
            return Err(Error::Setup);
        };
        match kind {
            Kind::Request => {
                channel.reply = Some(self.protocol.clock_reply(bytes, &peer)?);
                channel.send_reply()?;
            }
            Kind::Reply => {
                let result = match ClockReply::from_wire(bytes) {
                    Ok(reply) => match channel.probes.take(&reply) {
                        Some(probe) => self.protocol.finish_probe(probe, &reply, &peer),
                        // It answers nothing which was asked, so it says nothing about the link.
                        None => return Ok(()),
                    },
                    Err(error) => Err(error),
                };
                let now = wire::now()?;
                match result {
                    Ok(estimate) => {
                        let source = &mut channel.source;
                        let estimate = match channel.version {
                            Version::First => estimate,
                            Version::Second => estimate.retainable(),
                        };
                        source.estimate = Some(estimate.keeping_best_of(source.estimate.as_ref()));
                        channel.calibrated = true;
                        channel.last_verified_clock = now;
                        channel.probes.accepted(now);
                    }
                    Err(error) => {
                        channel.probes.rejected(now);
                        if error != ClockError::RoundTripTooLong {
                            eprintln!(
                                "[{}] Pilot clock sample rejected; no unsafe age fallback.",
                                channel.name
                            );
                        } else if channel.probes.late(now) {
                            eprintln!(
                                "[{}] CLOCK: replies take longer than {} ms through the relay, too long to judge the age of text; nothing is sent or applied. Still trying.",
                                channel.name,
                                wire::CLOCK_MAX_RTT_MS
                            );
                            let slow = StatusEvent::ClockRoundTripTooLong;
                            self.status.link_event(group, channel.id, slow)?;
                        }
                    }
                }
            }
            Kind::Ready => {
                if bytes != [1] {
                    return Err(Error::Frame);
                }
                channel.peer_ready = true;
            }
            Kind::Event => {
                let event = SignedTextEvent::from_wire(bytes).map_err(|_| Error::Frame)?;
                let arrival = Arrival::direct(channel);
                return self.event(arrival, &Arc::new(event));
            }
            Kind::Applied => {
                if let Some(receipt) = self.protocol.read_applied(bytes, &peer) {
                    self.confirmed(at, &receipt)?;
                }
            }
            Kind::Offer => return self.offered(at, bytes),
            Kind::Answer => return self.offer_answered(at, bytes),
            Kind::Forward => return self.passed_on(at, bytes),
            Kind::PassedReceipt => return self.passed_receipt(at, bytes),
            Kind::Abilities => channel.exchange.is_able(chunks::abilities(bytes)?),
            Kind::Fetch => channel.exchange.requested(Fetch::from_wire(bytes)?),
            Kind::Room => channel.exchange.has_room(Room::from_wire(bytes)?),
            Kind::Chunk => return self.piece(at, bytes),
            Kind::Ignored => {}
            Kind::Receipt => {
                if let Some(receipt) = self.protocol.read_receipt(bytes, &peer)? {
                    self.confirmed_by(at, &receipt)?;
                }
            }
            Kind::Retry | Kind::Rejected => return Err(Error::Frame),
        }
        Ok(())
    }
    /// A member says what became of a copy of this device, on its own link or through another one. `at`
    /// is where that member is. A receipt for a copy which is not known
    /// any more, or which says nothing new, changes nothing.
    fn confirmed(&mut self, at: usize, receipt: &VerifiedReceipt) -> Result<()> {
        let group = self.peers.roster.is_some();
        let members = self.peers.channels.len();
        let name = &self.peers.channels[at].name;
        let current = self.outgoing.as_mut().map(|out| {
            let decision = out.tracker.observe(receipt);
            (decision, &out.tracker)
        });
        let (counts, later_copies) = match current {
            Some((Ok(ReceiptDecision::New), tracker)) => {
                if receipt.outcome() == DeliveryOutcome::Applied {
                    self.status.confirmed(group.then_some(tracker.progress()))?;
                    eprintln!("[{name}] Peer confirmed application.");
                }
                (tracker.outcomes(members), 0)
            }
            Some((Ok(ReceiptDecision::Duplicate), _)) => return Ok(()),
            _ => match self.ledger.observe(receipt) {
                Some((tracker, copy)) => {
                    if receipt.outcome() == DeliveryOutcome::Applied {
                        eprintln!(
                            "[{name}] Peer confirmed application of a copy which is no longer sent."
                        );
                    }
                    (tracker.outcomes(members), self.copies - copy)
                }
                None => return Ok(()),
            },
        };
        if receipt.outcome() != DeliveryOutcome::Applied {
            eprintln!(
                "[{name}] Peer did not apply the copy: {:?}.",
                receipt.outcome()
            );
        }
        if group {
            self.status.delivery(counts, later_copies)?;
        }
        if self.outgoing.as_ref().is_some_and(|out| {
            let mut channels = self.peers.channels.iter();
            channels.all(|c| out.tracker.is_applied(c.device) == Some(true))
        }) {
            self.outgoing = None;
        }
        Ok(())
    }
    /// Tell the source of an event what became of it, once that is news. If there is no room now,
    /// [`Self::send_receipts`] does it. On a connection of the first version there is no such
    /// receipt.
    fn acknowledge(
        &mut self,
        at: usize,
        context: ReceiptContext,
        outcome: DeliveryOutcome,
    ) -> Result<()> {
        // Its next copy may not be ordered after the winner either.
        if outcome == DeliveryOutcome::Skipped(SkipReason::Older) {
            self.notice_behind(at, true);
        }
        self.answer(at, context, outcome)
    }
    fn answer(
        &mut self,
        at: usize,
        context: ReceiptContext,
        outcome: DeliveryOutcome,
    ) -> Result<()> {
        let channel = &mut self.peers.channels[at];
        let known = channel.source.known;
        let Some((_, ttl)) = known.filter(|_| channel.version == Version::Second) else {
            return Ok(());
        };
        let reports = &mut channel.source.reports;
        if let Some(answer) = reports.next(&context.envelope_hash, outcome) {
            let receipt = self.protocol.sign_receipt(context, answer)?;
            // Not older than its TTL now, and its source listens for one more.
            let until = wire::now()? + 2 * u64::from(ttl);
            reports.record(&receipt, until);
            channel.send_receipts()?;
        }
        Ok(())
    }
    /// A source which was told that its text is buffered here does not send it again. So it has to
    /// learn when that text is gone, however that happened. While the newest local copy can still be
    /// retracted, it is not known yet which of the two is the older one.
    fn send_receipts(&mut self, now: u64) -> Result<()> {
        let undecided = self.outgoing.as_ref().is_some_and(|out| !out.published);
        let pending = self
            .protocol
            .pending_receipt_context()
            .map(|context| context.envelope_hash);
        for at in 0..self.peers.channels.len() {
            let source = &mut self.peers.channels[at].source;
            source.reports.prune(now);
            let held = source.held.as_ref().map(|held| held.context.envelope_hash);
            let here =
                |context: &ReceiptContext| [pending, held].contains(&Some(context.envelope_hash));
            let lost: Vec<_> = (source.reports.buffered())
                .filter(|context| !undecided && !here(context))
                .collect();
            let result = lost.into_iter().try_for_each(|context| {
                let outcome = self.protocol.outcome_of_lost(&context);
                self.acknowledge(at, context, outcome)
            });
            let result = result.and_then(|()| self.peers.channels[at].send_receipts());
            self.contain(at, now, result)?;
        }
        Ok(())
    }
    /// An event which is too young to be judged. Its source repeats an event only while it is
    /// connected and not Idle.
    fn hold(&mut self, at: usize, arrival: Arrival, event: &Arc<SignedTextEvent>) -> Result<()> {
        let channel = &self.peers.channels[at];
        if channel.source.held.is_none() {
            eprintln!(
                "[{}] Peer event held until its age is certain.",
                channel.name
            );
        }
        let next_check = wire::now()? + APPLY_RETRY_INTERVAL_MS;
        let context = self.protocol.receipt_context(event);
        self.put_off(at, arrival, event, context, next_check)
            .map(|_| ())
    }
    /// Keep the newest event of this source which cannot be judged now, for whatever reason. An
    /// older one is never judged any more. That is what its receipt says, once the newer one was
    /// judged. False if this one waits already.
    fn put_off(
        &mut self,
        at: usize,
        arrival: Arrival,
        event: &Arc<SignedTextEvent>,
        context: ReceiptContext,
        next_check: u64,
    ) -> Result<bool> {
        let lamport = event.context().lamport;
        let slot = &mut self.peers.channels[at].source.held;
        if let Some(held) = slot
            && held.event.context().lamport >= lamport
        {
            let another = held.event.context().lamport > lamport;
            let direct = self.peers.channels[at].id == arrival.link;
            if another {
                self.replaced(at, context);
            } else if direct && let Some(held) = &mut self.peers.channels[at].source.held {
                // It does not end with a link of somebody else any more.
                held.arrival = arrival;
            }
            return Ok(another);
        }
        let mut older = slot.replace(Held {
            event: event.clone(),
            arrival,
            context,
            since: wire::now()?,
            next_check,
            told: false,
            replaced: Vec::new(),
        });
        let Some(older) = &mut older else {
            return Ok(true);
        };
        if let Some(held) = slot {
            std::mem::swap(&mut held.replaced, &mut older.replaced);
        }
        if older.told {
            // It may not be left at what was said before.
            let older = (older.context, DeliveryOutcome::Skipped(SkipReason::Older));
            let told = self.answer(at, older.0, older.1);
            let on = self.peers.link(arrival.link).unwrap_or(at);
            self.answered(on, at, told)?;
        } else {
            self.replaced(at, older.context);
        }
        Ok(true)
    }
    /// This event gives way to the held one of the same source.
    fn replaced(&mut self, at: usize, event: ReceiptContext) {
        // It could have been applied before, and seem too young by a later clock sample.
        let judged = self.protocol.seen(&event) == ReplayDecision::Duplicate;
        if let Some(held) = &mut self.peers.channels[at].source.held
            && !judged
            && !held.replaced.contains(&event)
        {
            if held.replaced.len() == MAX_REPLACED {
                held.replaced.remove(0);
            }
            held.replaced.push(event);
        }
    }
    /// What was held is this event which was judged now, or an older one. Answer for all which were
    /// given up for this one. That says nothing about the order of others, so the source is not
    /// [behind](Self::notice_behind) for it.
    fn give_up(&mut self, at: usize, held: Held, judged: &ReceiptContext) -> Result<()> {
        let waited = (held.context != *judged).then_some(held.context);
        let waited = waited.filter(|w| self.protocol.seen(w) != ReplayDecision::Duplicate);
        let older = DeliveryOutcome::Skipped(SkipReason::Older);
        let mut given_up = held.replaced.into_iter().chain(waited);
        given_up.try_for_each(|context| self.answer(at, context, older))
    }
    /// How long the limit for large texts makes this event wait, if it holds for it. It is for what is
    /// written to the clipboard: not for an event which is only buffered, was admitted before or has
    /// lost already.
    ///
    /// The source goes on sending a text all the time until it has an answer, which leaves no room for
    /// its clock replies. The first version has none for a text which waits. So the wait is short
    /// there, and an approved pair, which has only that version, has no such limit: there is no
    /// other member whose connections the peer could disturb.
    fn large_every_ms(&self, from: usize, lamport: u64, known: bool) -> Option<u64> {
        let wins = lamport >= self.protocol.winner_clock();
        let holds = self.peers.roster.is_some() && !self.idle && !known && wins;
        holds.then_some(match self.peers.channels[from].version {
            Version::First => limit::LARGE_UNANSWERED_EVERY_MS,
            Version::Second => limit::LARGE_EVERY_MS,
        })
    }
    /// Treat the held event of this source like one which arrives now, once its age can be certain
    /// and its source is within its limit: every check is made again. The connection which brought
    /// it may have ended since the start of this round, and the event ends with it.
    fn judge_held(&mut self, at: usize) -> Result<()> {
        let now = wire::now()?;
        let Some(held) = &self.peers.channels[at].source.held else {
            return Ok(());
        };
        let known = self.protocol.seen(&held.context) != ReplayDecision::New;
        let large = self.large_every_ms(at, held.event.context().lamport, known);
        let ttl = self.o.ttl;
        let arrival = held.arrival;
        let link = self.peers.link(arrival.link);
        let open =
            |channel: &&Channel| channel.link.as_ref().is_some_and(|l| l.failure().is_none());
        let on = link.map(|link| &self.peers.channels[link]).filter(open);
        let wrote = on.map(|channel| channel.wrote);
        let source = &mut self.peers.channels[at].source;
        let (Some(link), Some(wrote), Some(held)) = (link, wrote, &mut source.held) else {
            source.held = None;
            return Ok(());
        };
        let waited = now.saturating_sub(held.since);
        if waited >= u64::from(held.event.context().ttl_ms) {
            let (told, context) = (held.told, held.context);
            source.held = None;
            if told {
                let expired = DeliveryOutcome::Skipped(SkipReason::Expired);
                let answered = self.answer(at, context, expired);
                return self.answered(link, at, answered);
            }
            return Ok(());
        }
        if now < held.next_check || wrote {
            return Ok(());
        }
        let next = source.limits.next(&held.event, ttl, large);
        if next > now {
            // Its source would send the text again and again meanwhile. Not said about each one
            // which arrives, since they can be many.
            if !held.told
                && waited >= APPLY_RETRY_INTERVAL_MS
                && next - now > SEND_RETRY_INTERVAL_MS
            {
                held.told = true;
                let context = held.context;
                let answered = self.answer(at, context, self.outcome_of_kept());
                return self.answered(link, at, answered);
            }
            return Ok(());
        }
        held.next_check = now + APPLY_RETRY_INTERVAL_MS;
        let event = held.event.clone();
        let clock = self.protocol.watermark();
        let result = self.event(arrival, &event);
        // Events of several sources can have arrived on the same link.
        if self.protocol.watermark() != clock
            && let Some(link) = self.peers.link(arrival.link)
        {
            self.peers.channels[link].wrote = true;
        }
        result
    }
    /// An error is the fault of the link which the event arrived on, and closes it. See
    /// [`Flaw::blames_sender`]: if only the source is at fault, the event is dropped.
    fn event(&mut self, arrival: Arrival, event: &Arc<SignedTextEvent>) -> Result<()> {
        let at = self.peers.link(arrival.link).ok_or(Error::Setup)?;
        let channel = &self.peers.channels[at];
        let direct = arrival == Arrival::direct(channel);
        let flaw = match self.judge(at, direct, arrival, event) {
            Ok(()) => return Ok(()),
            Err(Refused::Flaw(flaw)) if !flaw.blames_sender(direct) => flaw,
            Err(refused) => return Err(refused.into()),
        };
        if flaw == Flaw::Contradiction {
            // Its source has signed this clock, and another member may hold the event. What is copied
            // here next has to win there.
            self.stated = self.stated.max(event.context().lamport);
        }
        let channel = &mut self.peers.channels[at];
        if !std::mem::replace(&mut channel.said_flawed, true) {
            eprintln!(
                "[{}] Event of another member dropped: {flaw:?}. The link goes on.",
                channel.name
            );
        }
        if let Some(from) = self.peers.source(arrival.source) {
            let source = &mut self.peers.channels[from].source;
            (source.held).take_if(|held| Arc::ptr_eq(&held.event, event));
            if flaw == Flaw::Contradiction {
                // It was judged like every other one, and its source can sign as many as it likes.
                source.limits.take(event, self.o.ttl, None, wire::now()?);
            }
        }
        Ok(())
    }
    /// Judge an event by the key, session and clock of its source. `at` is the link it arrived on,
    /// and `direct` says that it is that of the source.
    fn judge(
        &mut self,
        at: usize,
        direct: bool,
        arrival: Arrival,
        event: &Arc<SignedTextEvent>,
    ) -> std::result::Result<(), Refused> {
        let name = self.peers.channels[at].name.clone();
        let from = self.peers.source(arrival.source);
        if !direct {
            // Whoever passes on an event has checked its signature, or should have. So do that before
            // anything else: what this device knows or lacks at the moment may not hide a forgery.
            let key = self.peers.channels[from.ok_or(Flaw::UntrustedSource)?].key;
            if self.protocol.flaw(event, &key, None) == Some(Flaw::Forged) {
                return Err(Flaw::Forged.into());
            }
        }
        if self.protocol.is_former(event) {
            if !std::mem::replace(&mut self.peers.channels[at].said_former, true) {
                eprintln!("[{name}] Peer events skipped: signed under an earlier membership.");
            }
            return Ok(());
        }
        let from = from.ok_or(Flaw::UntrustedSource)?;
        let channel = &self.peers.channels[from];
        let (key, known) = (channel.key, channel.source.known);
        let Some((peer, _)) = &known else {
            let flaw = self.protocol.flaw(event, &key, None);
            return Err(flaw.unwrap_or(Flaw::NotCurrent).into());
        };
        let flaw = |protocol: &Protocol| protocol.flaw(event, &key, Some(peer.session));
        let lamport = event.context().lamport;
        let reach = self.own.wall.reach(lamport);
        if reach != Reach::Allowed {
            if let Some(flaw) = flaw(&self.protocol) {
                return Err(flaw.into());
            }
            if reach == Reach::Beyond {
                if direct {
                    self.peers.beyond_date(at, self.status)?;
                }
                if !direct || !Protocol::is_clock_statement(event) {
                    return Err(Flaw::BeyondDate.into());
                }
                // Its hello says the same. That is refused as well, but not as invalid data.
                if let Some(link) = &self.peers.channels[at].link {
                    link.disconnected();
                }
                return Ok(());
            }
            // The peer repeats the event, and its clock is taken over when it is due.
            if !std::mem::replace(&mut self.peers.channels[at].said_ahead, true) {
                eprintln!("[{name}] Peer events skipped: their logical clock is not allowed yet.");
            }
            if direct {
                self.peers.beyond_date(at, self.status)?;
            }
            // Another peer has taken this clock over as well, but it is not the one who has set it.
            if let Some(clock) = self.peers.channels[at].hear(lamport, &self.own.wall) {
                self.stated = self.stated.max(clock);
            }
            return Ok(());
        }
        if Protocol::is_clock_statement(event) {
            if let Some(flaw) = flaw(&self.protocol) {
                return Err(flaw.into());
            }
            self.stated = self.stated.max(lamport);
            return Ok(());
        }
        if !self.peers.channels[at].ready() {
            self.note_clock(event, peer);
            return Ok(());
        }
        let (now, context) = (wire::now()?, self.protocol.receipt_context(event));
        let known = self.protocol.seen(&context) != ReplayDecision::New;
        let large = self.large_every_ms(from, lamport, known);
        let source = &self.peers.channels[from].source;
        let newer = |held: &Held| held.event.context().lamport > lamport;
        let newer = source.held.as_ref().is_some_and(newer);
        let allowed = source.limits.next(event, self.o.ttl, large) <= now;
        // Somebody else may only repeat what is still needed here.
        let lost = self.protocol.lost(&context) && !self.passes_on_only(&context.envelope_hash);
        let repeated = known && !direct && !lost;
        if !allowed || newer || repeated {
            // It may only take the place of another one if it is from the source.
            if let Some(flaw) = flaw(&self.protocol) {
                return Err(flaw.into());
            }
            // One which was admitted before has had its turn. If its source still needs an answer, it
            // repeats the event. Anybody else could use up the allowance of the source with it. Only a
            // text which was lost here waits as well.
            if !known || (!direct && !repeated) {
                self.stated = self.stated.max(lamport);
                if self.put_off(from, arrival, event, context, now)? && !allowed {
                    self.limited(from, now)?;
                }
            }
            return Ok(());
        }
        // The event is about to be ordered against a local copy which no peer may have seen.
        // Show it now, so that it cannot be retracted after outranking the event. Its regular
        // send follows.
        self.show_local_copy()?;
        let unseen = |out: &Outgoing| !out.published && out.event.context().lamport >= lamport;
        if self.outgoing.as_ref().is_some_and(unseen) {
            if !direct || self.is_in_pieces(from, event) {
                // Only its source repeats an event as often as it takes, and only one in a single frame.
                self.stated = self.stated.max(lamport);
                let next_check = now + APPLY_RETRY_INTERVAL_MS;
                self.put_off(from, arrival, event, context, next_check)?;
                return Ok(());
            }
            // Not possible just now. The peer repeats the event.
            self.note_clock(event, peer);
            return Ok(());
        }
        let Some(estimate) = &self.peers.channels[from].source.estimate else {
            self.note_clock(event, peer);
            return Ok(());
        };
        let result = if self.idle {
            self.protocol.receive_idle(event, peer, estimate)
        } else if let Some(session) = &mut self.clipboard {
            self.protocol
                .receive_live(event, peer, estimate, session.as_mut())
        } else {
            // Startup needs a ready transport; the peer repeats it.
            self.note_clock(event, peer);
            return Ok(());
        };
        let result = result.inspect_err(|error| {
            // The caller says it for an event of somebody else.
            if direct || matches!(error, Refused::Failed(_)) {
                eprintln!("[{name}] Receive admission failed.");
            }
        })?;
        if result == Some(DeliveryDecision::Skipped(Freshness::TooYoung)) {
            self.stated = self.stated.max(lamport);
            return Ok(self.hold(from, arrival, event)?);
        }
        if self.protocol.is_winner(event) {
            let refused = matches!(result, Some(DeliveryDecision::Skipped(_)));
            if !refused {
                self.keep_for_others(from, event);
            }
            for (i, channel) in self.peers.channels.iter_mut().enumerate() {
                if i != from {
                    channel.source.others = channel.source.others.max(lamport);
                }
            }
        }
        let source = &mut self.peers.channels[from].source;
        // Whatever became of it: each one can cost a commit, a write and a receipt. A large one counts
        // as such only if its text was used.
        let written = matches!(result, None | Some(DeliveryDecision::Applied { .. }));
        source
            .limits
            .take(event, self.o.ttl, large.filter(|_| written), now);
        source.knows = source.knows.max(lamport);
        source.copied = source.copied.max(lamport);
        let passer = &mut self.peers.channels[at].source;
        // Whoever passes on an event has seen its clock as well.
        passer.knows = passer.knows.max(lamport);
        let source = &mut self.peers.channels[from].source;
        let held = source
            .held
            .take_if(|held| held.event.context().lamport <= lamport);
        let mut outcome = DeliveryOutcome::of(result);
        if self.o.no_clipboard && outcome == Some(DeliveryOutcome::Buffered) {
            // What is passed on has a place of its own.
            self.protocol.drop_pending_from(&key);
            outcome = Some(self.outcome_of_kept());
        }
        if let Some(outcome) = outcome {
            if self.peers.channels[from].version == Version::Second {
                let told = self
                    .acknowledge(from, context, outcome)
                    .and_then(|()| held.map_or(Ok(()), |held| self.give_up(from, held, &context)));
                self.answered(at, from, told)?;
            } else if outcome == DeliveryOutcome::Skipped(SkipReason::Older) {
                self.notice_behind(from, true);
            }
        }
        match result {
            Some(
                d @ (DeliveryDecision::Applied { .. } | DeliveryDecision::AlreadyApplied { .. }),
            ) => {
                if self.peers.channels[from].version == Version::First {
                    let receipt = self.protocol.receipt_bytes(event, peer, d)?;
                    let told = self.peers.channels[from].queue(Kind::Applied, receipt);
                    self.answered(at, from, told.map(|_| ()))?;
                }
                if matches!(d, DeliveryDecision::Applied { .. }) {
                    self.status.event(StatusEvent::LocalApplied)?;
                    eprintln!("[{name}] Applied peer event.");
                }
            }
            None => {
                eprintln!("[{name}] Peer write failed; latest event retained for bounded retry.")
            }
            Some(DeliveryDecision::BufferedIdle { .. }) if self.o.no_clipboard => {
                eprintln!("[{name}] Peer event kept only to be passed on; there is no clipboard.");
            }
            Some(DeliveryDecision::BufferedIdle { .. }) => {
                self.status.event(StatusEvent::PeerBufferedIdle)?;
                eprintln!("[{name}] Peer event buffered while Idle; no application receipt sent.");
            }
            // Neither remaining decision carries a hash.
            Some(d) => {
                eprintln!(
                    "[{name}] Peer event skipped by age/order/session checks: {d:?}; its Lamport {lamport}, own clock {}.",
                    self.protocol.watermark()
                );
            }
        }
        // Also if it was refused by age. An admitted one has already moved the clock beyond its own.
        self.stated = self.stated.max(lamport);
        Ok(())
    }
    /// An event of this source had to wait because there were too many. One or a few are nothing
    /// which the user would have to know.
    fn limited(&mut self, at: usize, now: u64) -> Result<()> {
        let channel = &mut self.peers.channels[at];
        if channel.source.limits.exceeded(now) {
            eprintln!(
                "[{}] LIMIT: copies keep arriving faster than this device takes them; only the latest one of each moment is used.",
                channel.name
            );
            self.status.event(StatusEvent::IncomingCopiesLimited)?;
        }
        Ok(())
    }
    /// The source was told something on its own link. If that one is broken, it is not the fault of
    /// the link `at` which the event arrived on.
    fn answered(&mut self, at: usize, from: usize, told: Result<()>) -> Result<()> {
        if at == from {
            return told;
        }
        self.contain(from, wire::now()?, told)
    }
    /// Send a local copy which has not left yet to every ready peer, before its regular time. A long one is
    /// only offered, which shows its place in the order as well.
    fn show_local_copy(&mut self) -> Result<()> {
        if self.outgoing.as_ref().is_none_or(|out| out.published) {
            return Ok(());
        }
        let now = wire::now()?;
        for at in 0..self.peers.channels.len() {
            let Some(out) = &mut self.outgoing else {
                break;
            };
            let channel = &mut self.peers.channels[at];
            // A broken link is noticed where it is read.
            if channel.takes_in_pieces(&out.event) {
                let _ = self.offer_slot(at, true, now);
            } else if channel.publish(&out.event).unwrap_or(false) {
                out.published = true;
                // It may confirm before the regular send, and does so only once.
                expect(&mut out.tracker, channel)?;
            }
        }
        Ok(())
    }
    /// Clock probes, and the word that this end is ready.
    fn greet(&mut self, at: usize, now: u64) -> Result<()> {
        let channel = &mut self.peers.channels[at];
        if let Some(clock) = channel.due(&self.own.wall) {
            self.stated = self.stated.max(clock);
            if !channel.sent_ready {
                // It was the clock of the hello. See [`Self::adopt`] on copies made before it.
                channel.since = now;
                let device = channel.device;
                self.withdraw(device)?;
            }
            self.take_stated()?;
        }
        let channel = &mut self.peers.channels[at];
        let known = channel.source.known;
        let Some((peer, _)) = known.filter(|_| channel.link.is_some()) else {
            return Ok(());
        };
        channel.send_reply()?;
        if channel.probes.due(now) {
            let probe = self.protocol.start_probe(&peer)?;
            if channel.queue(Kind::Request, probe.request().to_wire())? {
                channel.probes.sent(probe, now);
            }
        }
        // Before the peer hears that this end is ready, so that it knows from the start how to send a
        // long text.
        if !channel.said_abilities && channel.version == Version::Second {
            let abilities = chunks::CHUNKS.to_be_bytes().to_vec();
            channel.said_abilities = channel.queue(Kind::Abilities, abilities)?;
        }
        // While the clock of its hello has to wait, own copies could be ordered before what the
        // peer has seen of this device.
        if !channel.sent_ready
            && channel.ahead.is_none()
            && (channel.said_abilities || channel.version == Version::First)
            && channel.calibrated
            && let Some(estimate) = &channel.source.estimate
            && self.protocol.ready(estimate)?
        {
            channel.sent_ready = channel.queue(Kind::Ready, vec![1])?;
        }
        if channel.ready() {
            channel.announced_own_lead = false;
        }
        if channel.ready() && !self.announced_sync {
            eprintln!(
                "[{}] SYNCHRONIZED: clock calibrated and both endpoints past the quiet period.",
                channel.name
            );
            self.announced_sync = true;
        }
        // Said and not enforced: a link this near to its limit may still pass some texts.
        if channel.ready()
            && !channel.announced_short_ttl
            && let (Some(estimate), Some((_, ttl))) =
                (&channel.source.estimate, channel.source.known)
            && estimate
                .age_on_arrival_ms(send_holdback_ms(self.o), now)
                .is_ok_and(|age| age >= u64::from(ttl.min(self.o.ttl)))
        {
            eprintln!(
                "[{}] TTL: this connection is so slow that a received text can no longer be told from an expired one, so none is applied. Use a longer TTL on both computers.",
                channel.name
            );
            channel.announced_short_ttl = true;
            let (group, slow) = (self.peers.roster.is_some(), StatusEvent::TtlTooShortForLink);
            self.status.link_event(group, channel.id, slow)?;
        }
        if channel.resumed && channel.ready() && !channel.announced_resume {
            eprintln!(
                "[{}] RECONNECTED: existing session ready; original TTL unchanged.",
                channel.name
            );
            channel.announced_resume = true;
        }
        Ok(())
    }
    fn local_copy(&mut self) -> Result<()> {
        let (o, role) = (self.o, self.role);
        // A quiet round does not wait here, but in [`Self::rest`], which a frame ends as well.
        let wait = if self.is_busy() {
            BUSY_POLL_MS
        } else if self.quiet(wire::now()?) {
            0
        } else {
            NATIVE_POLL_MS
        };
        let Some(session) = &mut self.clipboard else {
            return Ok(());
        };
        let copy = session.next_local_text(Duration::from_millis(wait));
        let too_large = session.take_too_large();
        let Ok(copy) = copy else {
            if self.extension.is_none() {
                eprintln!("[{role}] Native clipboard observation failed.");
            }
            return self.clipboard_failed(Error::Worker);
        };
        if too_large && self.too_large.due(wire::now()?) {
            self.status.event(StatusEvent::LocalCopyTooLarge)?;
            eprintln!("[{role}] Local copy exceeds 10,000,000 UTF-8 bytes; not sent.");
        }
        let Some(text) = copy else {
            return Ok(());
        };
        self.stay_awake()?;
        self.status.event(StatusEvent::LocalCopySelected)?;
        eprintln!("[{role}] New local copy selected.");
        self.retire()?;
        self.copies += 1;
        self.write_stated()?;
        let event = self.protocol.sign(&text)?;
        self.protocol.record_local(&event).inspect_err(|_e| {
            eprintln!("[{role}] Local order commit failed.");
        })?;
        self.publish_clock();
        let mut tracker = self.protocol.receipts(&event)?;
        for channel in &mut self.peers.channels {
            channel.last_sent = None;
            // Members which are away now are counted if they return in time to get the copy.
            if channel.ready() {
                expect(&mut tracker, channel)?;
            }
        }
        let send_after = event.context().created_boot_ms + send_holdback_ms(o);
        let group = self.peers.roster.is_some();
        if group && channel::is_long(&event) {
            self.slot = Some(Slot::of(&event));
        }
        self.outgoing = Some(Outgoing {
            event,
            tracker,
            send_after,
            published: false,
            copy: self.copies,
            idle_since: false,
        });
        Ok(())
    }
    fn maintain(&mut self, now: u64) -> Result<()> {
        self.at_head(|session| {
            session.pending(now)?;
            for at in 0..session.peers.channels.len() {
                let held = session.peers.channels[at].source.held.as_ref();
                let link = held.and_then(|held| session.peers.link(held.arrival.link));
                let result = session.judge_held(at);
                session.contain(link.unwrap_or(at), now, result)?;
            }
            Ok(())
        })
    }
    /// Apply a buffered event once that is possible, or drop it once it is too old. Its age can
    /// only be judged with the clock of the device it came from. It was valid when it arrived, so
    /// whatever is found wrong now does not concern another link than that of its source. That link
    /// need not be there if it is of the second version: the source may be gone, and another member
    /// may have brought the text. What the clock samples still say decides.
    fn pending(&mut self, now: u64) -> Result<()> {
        if now < self.next_retry {
            return Ok(());
        }
        self.next_retry = now + APPLY_RETRY_INTERVAL_MS;
        let source = self.protocol.pending_source();
        let Some(at) = source.and_then(|source| self.peers.source(source)) else {
            return Ok(());
        };
        let channel = &self.peers.channels[at];
        let source = &channel.source;
        let (Some(estimate), Some((peer, _))) = (&source.estimate, source.known) else {
            return Ok(());
        };
        let Some(context) = self.protocol.pending_receipt_context() else {
            return Ok(());
        };
        let session = match &mut self.clipboard {
            Some(session)
                if !self.idle && (channel.ready() || channel.version == Version::Second) =>
            {
                session
            }
            _ => {
                // Not Idle any more and still without a clipboard: it is opened once a link is ready,
                // which brings a new sample.
                let dropped = match !self.idle && self.clipboard.is_none() {
                    true => self.protocol.expire(estimate),
                    false => self.protocol.maintain(estimate),
                };
                let result = match dropped {
                    Ok(Some(outcome)) => self.acknowledge(at, context, outcome),
                    Ok(None) => Ok(()),
                    Err(error) => Err(error),
                };
                return self.contain(at, now, result);
            }
        };
        let result = self
            .protocol
            .retry(&peer, estimate, session.as_mut())
            .inspect_err(|_e| {
                eprintln!("[{}] Pending-event maintenance failed.", channel.name);
            });
        let result = result.and_then(|retried| self.retried(at, &peer, context, retried));
        self.contain(at, now, result)
    }
    /// A buffered event was tried again.
    fn retried(
        &mut self,
        at: usize,
        peer: &PublicPeer,
        context: ReceiptContext,
        retried: Retried,
    ) -> Result<()> {
        let outcome = match &retried {
            Retried::Nothing => None,
            Retried::Dropped(outcome) => Some(*outcome),
            Retried::Tried(_, decision) => DeliveryOutcome::of(*decision),
        };
        if let Retried::Tried(event, Some(decision)) = &retried
            && outcome == Some(DeliveryOutcome::Applied)
        {
            let channel = &self.peers.channels[at];
            if channel.version == Version::First {
                let receipt = self.protocol.receipt_bytes(event, peer, *decision)?;
                channel.queue(Kind::Applied, receipt)?;
            }
            if matches!(decision, DeliveryDecision::Applied { .. }) {
                self.status.event(StatusEvent::LocalApplied)?;
            }
            eprintln!("[{}] Applied pending peer event.", channel.name);
        }
        match outcome {
            Some(outcome) => self.acknowledge(at, context, outcome),
            None => Ok(()),
        }
    }
    fn send(&mut self, now: u64) -> Result<()> {
        self.at_head(|session| {
            session.send_receipts(now)?;
            session.state_clock(now)?;
            session.publish(now)?;
            session.pass_on(now)?;
            session.pass_receipts(now)
        })
    }
    /// Send the current publication to every member which is ready, until its receipt says that
    /// this is pointless.
    fn publish(&mut self, now: u64) -> Result<()> {
        self.ledger.prune(now);
        let ttl = u64::from(self.o.ttl);
        if self
            .outgoing
            .as_ref()
            .is_some_and(|out| now.saturating_sub(out.event.context().created_boot_ms) >= ttl)
        {
            let confirmed = self
                .outgoing
                .as_ref()
                .is_some_and(|out| out.tracker.confirmed());
            self.retire()?;
            // Members which were away the whole time do not count.
            if !confirmed {
                self.status.event(StatusEvent::LocalEventExpired)?;
                eprintln!(
                    "[{}] Latest local event expired without a confirmed peer application.",
                    self.role
                );
            }
        }
        for at in 0..self.peers.channels.len() {
            let due = |out: &&mut Outgoing| now >= out.send_after && !out.idle_since;
            let Some(out) = self.outgoing.as_mut().filter(due) else {
                break;
            };
            let channel = &mut self.peers.channels[at];
            if channel.takes_in_pieces(&out.event) {
                // See [`Self::offer_slot`].
                continue;
            }
            let outcome = out.tracker.outcome(channel.device);
            if outcome.is_some_and(DeliveryOutcome::settled)
                || channel
                    .last_sent
                    .is_some_and(|last| now.saturating_sub(last) < SEND_RETRY_INTERVAL_MS)
            {
                continue;
            }
            match channel.publish(&out.event) {
                Ok(true) => {
                    out.published = true;
                    channel.last_sent = Some(now);
                    expect(&mut out.tracker, channel)?;
                }
                Ok(false) => {}
                Err(error) => self.contain(at, now, Err(error))?,
            }
        }
        Ok(())
    }
}
fn say_lowered(name: &str, status: &mut Reporter) -> Result<()> {
    eprintln!(
        "[{name}] LOGICAL CLOCK LOWERED: it was beyond what this computer's date and time allow, so the date is wrong now or was wrong before. Check it. Connections are made again; unconfirmed text is not resent."
    );
    status.event(StatusEvent::OwnClockLowered)
}
/// Before a hello states the stored clock. Later on, [`Session::check_own_clock`] does the same.
pub(super) fn check_stored_clock(
    durable: Option<&mut PeerState>,
    o: &Config,
    status: &mut Reporter,
) -> Result<()> {
    let Some(durable) = durable else {
        return Ok(());
    };
    let lowered = durable.check_date(&o.wall).map_err(|error| {
        eprintln!("{}", wire::state_message(error));
        Error::Worker
    })?;
    if lowered {
        say_lowered(o.role, status)?;
    }
    Ok(())
}
/// `link` only in a group.
pub(super) fn say_beyond_date(
    name: &str,
    link: Option<link::LinkId>,
    status: &mut Reporter,
) -> Result<()> {
    eprintln!(
        "[{name}] CLOCK: the logical clock of the other device is beyond what this computer's date and time allow, so its text is not accepted. Check the date and time on both computers."
    );
    let event = StatusEvent::PeerClockBeyondDate;
    status.link_event(link.is_some(), link.unwrap_or(0), event)
}
fn verified(name: &str) {
    eprintln!(
        "[{name}] GROUP MEMBER VERIFIED: inner TLS was authenticated by a current member's device key, and both devices have the same group membership."
    );
}
/// Count on a receipt of the peer's current session.
fn expect(tracker: &mut DeliveryTracker, channel: &Channel) -> Result<()> {
    match channel.source.known {
        Some((peer, _)) => tracker.expect(peer.into()).map_err(|_| Error::Worker),
        None => Ok(()),
    }
}
#[cfg(test)]
mod ordering_tests;
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        freshness::{
            Freshness,
            scenario::{self, pass},
        },
        identity::DeviceIdentity,
    };
    use std::time::Instant;

    /// The same device in a new process: stable key, fresh application session.
    fn process(seed: u8) -> SigningPeer {
        SigningPeer::with_identity(DeviceIdentity::from_test_seed(seed)).unwrap()
    }
    /// Both clock probes travel through memory: no socket or clipboard is involved.
    fn estimate(receiver: &Protocol, source: &Protocol) -> ClockEstimate {
        let (own, peer) = (receiver.own(), source.own());
        let probe = receiver.start_probe(&peer).unwrap();
        let reply = source.clock_reply(&probe.request().to_wire(), &own);
        let reply = ClockReply::from_wire(&reply.unwrap()).unwrap();
        receiver.finish_probe(probe, &reply, &peer).unwrap()
    }
    fn publish(from: &mut Protocol) -> SignedTextEvent {
        let event = from.sign("synthetic copy").unwrap();
        from.record_local(&event).unwrap();
        event
    }
    fn outgoing(from: &mut Protocol) -> Option<Outgoing> {
        let event = publish(from);
        let tracker = from.tracker(&event).unwrap();
        Some(Outgoing {
            event,
            tracker,
            send_after: 0,
            published: true,
            copy: 1,
            idle_since: false,
        })
    }
    /// A replacement transport on which the peer only said hello.
    fn link(own: PublicPeer, peer: PublicPeer, watermark: u64) -> Link {
        let hello = |peer, watermark| Hello {
            peer,
            ttl: wire::TTL,
            watermark,
        };
        let mut input = Vec::new();
        hello(peer, watermark).send(&mut input).unwrap();
        let expected = ExpectedPeer {
            key: peer.key,
            session: None,
        };
        Link::open(
            std::io::Cursor::new(input),
            Vec::new(),
            hello(own, 0),
            Some(expected),
            None,
            None,
        )
        .unwrap()
        .0
    }
    /// Sessions which exist by now accept what is copied after this.
    fn pass_quiet_period() {
        pass(u64::from(wire::TTL) + 100);
    }
    fn delivered(to: &mut Protocol, from: &Protocol, event: &SignedTextEvent) -> DeliveryDecision {
        // Age the sample beyond clock granularity and probe uncertainty.
        pass(100);
        let estimate = estimate(to, from);
        to.receive_idle(event, &from.own(), &estimate)
            .unwrap()
            .unwrap()
    }

    /// Above the accepted round trip.
    const LATE: Duration = Duration::from_millis(wire::CLOCK_MAX_RTT_MS + 150);
    /// The real session loop against an in-memory peer that answers some clock
    /// probes too late. The Idle marker keeps every native clipboard out of the
    /// test. Returns when each reply left and whether the session calibrated.
    fn late_replies(late: fn(usize) -> bool) -> (Vec<Instant>, bool) {
        let directory = tempfile::tempdir().unwrap();
        let idle = directory.path().join("idle");
        let pause = directory.path().join("pause");
        std::fs::write(&idle, []).unwrap();
        // Shared with the peer thread, which needs the same settings as the session.
        let config = Arc::new(Config {
            role: "test",
            seconds: Some(30),
            ttl: 300,
            drift: 1000,
            granularity: 1,
            reconnect: false,
            idle_file: Some(idle.to_str().unwrap().into()),
            pause_file: Some(pause.to_str().unwrap().into()),
            control: None,
            session_idle: false,
            no_clipboard: false,
            gnome: false,
            wall: WallClock::at(1_800_000_000_000),
        });
        let (input, mut to_engine) = std::io::pipe().unwrap();
        let (mut from_engine, output) = std::io::pipe().unwrap();
        let shared = config.clone();
        let peer = thread::spawn(move || {
            let hello = Hello::receive(&mut from_engine).unwrap();
            let own = process(2);
            Hello {
                peer: own.public(),
                ttl: 300,
                watermark: 0,
            }
            .send(&mut to_engine)
            .unwrap();
            let settings = settings(own.public(), hello.peer, None, &shared).unwrap();
            let protocol = Protocol::with_settings(own, hello.peer, settings, None).unwrap();
            let mut replies = Vec::new();
            // Only a calibrated session declares itself ready. One which stops probing before
            // that ends by itself, and reading fails.
            let ready = loop {
                if replies.len() == 4 {
                    break false;
                }
                match wire::read_any(&mut from_engine).unwrap() {
                    (Kind::Request, bytes) => {
                        let reply = protocol.clock_reply(&bytes, &hello.peer).unwrap();
                        if late(replies.len()) {
                            thread::sleep(LATE);
                        }
                        replies.push(Instant::now());
                        wire::send(&mut to_engine, Kind::Reply, &reply).unwrap();
                    }
                    (Kind::Ready, _) => break true,
                    _ => panic!("unexpected frame"),
                }
            };
            std::fs::write(pause, []).unwrap();
            (replies, ready)
        });
        let mut status = Reporter::new(None);
        session(input, output, &config, None, None, None, &mut status).unwrap();
        peer.join().unwrap()
    }

    #[test]
    fn a_rejected_first_sample_is_probed_again_long_before_the_regular_interval() {
        let (replies, ready) = late_replies(|n| n == 0);
        assert!(ready, "never calibrated");
        let wait = replies[1] - replies[0];
        assert!(wait < Duration::from_secs(2), "probed again after {wait:?}");
    }

    #[test]
    fn a_session_whose_every_sample_is_late_never_becomes_ready() {
        let (replies, ready) = late_replies(|_| true);
        assert!(!ready, "accepted a late sample");
        for pair in replies.windows(2) {
            assert!(pair[1] - pair[0] >= LATE);
        }
        assert_eq!(replies.len(), 4);
    }

    #[test]
    fn a_replaced_peer_session_leaves_nothing_to_apply_or_resend() {
        let _time = scenario::by_hand();
        let (a, b) = (process(1), process(2));
        let (a_public, b_public) = (a.public(), b.public());
        let mut a = Protocol::new(a, b_public).unwrap();
        let mut b = Protocol::new(b, a_public).unwrap();
        pass_quiet_period();
        // A's copy is still unconfirmed and well within its TTL.
        let mut unconfirmed = outgoing(&mut a);
        // B's second event is waiting in A's Idle buffer.
        b.observe_watermark(a.watermark()).unwrap();
        publish(&mut b);
        let old = publish(&mut b);
        a.set_idle(true).unwrap();
        assert!(matches!(
            delivered(&mut a, &b, &old),
            DeliveryDecision::BufferedIdle { .. }
        ));
        assert_eq!(a.pending_session(), Some(b_public.session));
        let mut kept = Some(estimate(&a, &b));
        let clock = a.watermark();

        // The same session on a new transport changes nothing.
        let same = link(a_public, b_public, b.watermark());
        assert_eq!(
            resume_peer(&mut a, &same, &mut kept, &mut unconfirmed, false),
            Ok(false)
        );
        assert!(kept.is_some() && unconfirmed.is_some());
        assert_eq!(a.pending_session(), Some(b_public.session));

        // B restarts, having lost its own clock.
        let restarted = process(2);
        let restarted_public = restarted.public();
        let mut b = Protocol::new(restarted, a_public).unwrap();
        let next = link(a_public, restarted_public, 0);
        assert_eq!(
            resume_peer(&mut a, &next, &mut kept, &mut unconfirmed, false),
            Ok(true)
        );
        assert!(kept.is_none() && unconfirmed.is_none());
        assert_eq!(a.pending_session(), None);
        assert_eq!(a.watermark(), clock, "Lamport clock was not kept");
        // Late or duplicated frames of the retired session are refused.
        let current = estimate(&a, &b);
        assert_eq!(
            a.receive_idle(&old, &restarted_public, &current)
                .map_err(Error::from),
            Err(Error::Frame)
        );
        a.set_idle(false).unwrap();
        a.maintain(&current).unwrap();
        assert_eq!(a.pending_session(), None);
        a.set_idle(true).unwrap();
        // The source's Lamport watermark still orders the new session.
        let behind = publish(&mut b);
        pass(100);
        assert_eq!(
            a.receive_idle(&behind, &restarted_public, &current)
                .map_err(Error::from),
            Err(Error::Frame)
        );
        // Its sequence restarts: 2 is new again once the clock has caught up.
        b.observe_watermark(a.watermark()).unwrap();
        let fresh = publish(&mut b);
        assert_eq!(fresh.context().sequence, old.context().sequence);
        assert!(matches!(
            delivered(&mut a, &b, &fresh),
            DeliveryDecision::BufferedIdle { .. }
        ));
        assert_eq!(a.pending_session(), Some(restarted_public.session));
    }

    /// This version recognizes it before that. Earlier ones judge it by its age, as here.
    #[test]
    fn a_clock_statement_is_refused_by_age_and_only_raises_the_clock() {
        let _time = scenario::by_hand();
        let (a, b) = (process(1), process(2));
        let (a_public, b_public) = (a.public(), b.public());
        let mut a = Protocol::new(a, b_public).unwrap();
        let mut b = Protocol::new(b, a_public).unwrap();
        pass_quiet_period();
        a.set_idle(true).unwrap();
        for clock in [100, 200] {
            b.observe_watermark(clock).unwrap();
            let statement = b.clock_statement(clock).unwrap();
            let statement = SignedTextEvent::from_wire(&statement.to_wire()).unwrap();
            assert!(matches!(
                delivered(&mut a, &b, &statement),
                DeliveryDecision::Skipped(Freshness::BeforeSession | Freshness::Expired)
            ));
            a.observe_event_clock(&statement, &b_public).unwrap();
            assert_eq!((a.watermark(), a.winner_clock()), (clock, 0));
        }
        // Its own events are not affected.
        let event = publish(&mut b);
        assert!(!Protocol::is_clock_statement(&event));
        assert!(matches!(
            delivered(&mut a, &b, &event),
            DeliveryDecision::BufferedIdle { .. }
        ));
    }

    #[test]
    fn a_restarted_peer_never_accepts_text_copied_before_its_session() {
        let _time = scenario::by_hand();
        let (a, b) = (process(1), process(2));
        let (a_public, b_public) = (a.public(), b.public());
        let mut a = Protocol::new(a, b_public).unwrap();
        pass_quiet_period();
        let backlog = publish(&mut a);
        let restarted = process(2);
        let restarted_public = restarted.public();
        let mut b = Protocol::new(restarted, a_public).unwrap();
        a.replace_peer_session(restarted_public).unwrap();
        pass_quiet_period();
        b.set_idle(true).unwrap();
        assert_eq!(
            delivered(&mut b, &a, &backlog),
            DeliveryDecision::Skipped(Freshness::BeforeSession)
        );
    }

    #[test]
    fn only_a_limited_number_of_retired_sessions_is_remembered_for_each_peer() {
        let (a, first, other) = (process(1), process(2).public(), process(3).public());
        let mut a = Protocol::new(a, first).unwrap();
        a.admit_member(other).unwrap();
        a.replace_peer_session(process(3).public()).unwrap();
        let second = process(2).public();
        a.replace_peer_session(second).unwrap();
        for _ in 0..64 {
            a.replace_peer_session(process(2).public()).unwrap();
        }
        assert_eq!(a.replace_peer_session(second), Err(Error::Authentication));
        // Another device's list is its own.
        assert_eq!(a.replace_peer_session(other), Err(Error::Authentication));
        assert_eq!(a.replace_peer_session(first), Ok(true));
    }

    #[test]
    fn neither_a_retired_session_nor_another_key_can_replace_the_peer() {
        let (a, b) = (process(1), process(2));
        let (a_public, b_public) = (a.public(), b.public());
        let mut a = Protocol::new(a, b_public).unwrap();
        let restarted = process(2).public();
        let stranger = process(3).public();
        assert_eq!(a.replace_peer_session(b_public), Ok(false));
        assert_eq!(a.replace_peer_session(stranger), Err(Error::Authentication));
        assert_eq!(a.replace_peer_session(restarted), Ok(true));
        assert_eq!(a.replace_peer_session(restarted), Ok(false));
        for refused in [b_public, stranger, a_public] {
            assert_eq!(a.replace_peer_session(refused), Err(Error::Authentication));
        }
    }
}
