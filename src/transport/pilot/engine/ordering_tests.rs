//! Which copy wins after a restart, an outage or Idle: the real session loop over
//! a loopback relay or memory pipes, with a clipboard that only exists in the test.
use super::super::gate::injected::{self, Extension};
use super::super::source::Source;
use super::super::{group::Member, outbound::tests::Harness};
use super::*;
use crate::wait::Changes;
use crate::{
    events::SessionId,
    freshness::{
        ReceiverBinding, ReceiverSession,
        scenario::{self, pass},
    },
    identity::DeviceIdentity,
    membership::{
        Revision,
        exchange::{self, Contents, ExchangeError, Introduction},
        store::{MembershipStore, tests as members},
    },
};
use link::{Attempt, Context, Failure, LinkId, Relay};
use std::{
    cell::{Cell, RefCell},
    path::PathBuf,
    sync::mpsc::{Receiver, Sender, channel},
};

mod asking;
mod ceiling;
mod direct;
mod extension;
mod fetching;
mod flood;
mod gated;
mod idling;
mod limits;
mod offering;
mod passing;
mod pieces;
mod receipts;
mod relayed;
mod returning;
mod schedules;
mod several;
mod sources;
mod stopping;
mod too_large;
mod turns;
mod uncertain;
mod waiting;
mod without_clipboard;

const WAIT: Duration = Duration::from_secs(20);
/// Long enough that a busy test machine still delivers within it.
const TTL: u32 = 3000;

/// What the right clocks show when a test starts. The real date is never used.
const TODAY: u64 = 1_800_000_000_000;
/// What a clock which is wrong by this much shows now. A device which starts later in a test is
/// not further behind for it.
fn date(wrong_by_ms: i64) -> u64 {
    let now = RIGHT.with(WallClock::unix_ms);
    now.checked_add_signed(wrong_by_ms).unwrap()
}

thread_local! {
    /// The right date and time in the test on this thread.
    static RIGHT: WallClock = WallClock::at(TODAY);
    static FAKE: RefCell<Option<Fake>> = const { RefCell::new(None) };
    static SAMPLE_LIFETIME_MS: Cell<Option<u64>> = const { Cell::new(None) };
    static CUTS: RefCell<Cuts> = RefCell::default();
    static STEPS_TTL: Cell<u32> = const { Cell::new(TTL) };
    /// See [`Gate::System`].
    #[cfg(windows)]
    static SYSTEM_CLIPBOARD: Cell<bool> = const { Cell::new(false) };
}
/// The members which a device cannot reach at the moment.
type Cuts = Arc<Mutex<std::collections::BTreeSet<[u8; 32]>>>;
pub(super) fn cut_links(channels: &mut [Channel], now: u64) {
    CUTS.with_borrow(|cuts| {
        let cuts = cuts.lock().unwrap();
        for channel in channels.iter_mut().filter(|c| cuts.contains(&c.key)) {
            channel.attempt = None;
            channel.next_attempt = now + 500;
            if let Some(link) = &channel.link {
                link.disconnected();
            }
        }
    });
}
/// That of the ends which the test on this thread drives itself.
fn steps_ttl() -> u32 {
    STEPS_TTL.get()
}
/// A shorter clock sample lifetime for the session on this thread.
pub(super) fn sample_lifetime_ms() -> Option<u64> {
    SAMPLE_LIFETIME_MS.get()
}
/// The clipboard installed for the session on this thread, if a test did so.
pub(super) fn fake_clipboard() -> Option<Box<dyn NativeSession>> {
    injected::call().ok()?;
    FAKE.with_borrow_mut(Option::take).map(|fake| {
        fake.opened.store(true, Ordering::Relaxed);
        Box::new(fake) as Box<dyn NativeSession>
    })
}
/// Whether the session on this thread is one with [`Gate::System`]. Never on other systems.
pub(super) fn uses_system_clipboard() -> bool {
    #[cfg(windows)]
    return SYSTEM_CLIPBOARD.get();
    #[cfg(not(windows))]
    false
}
struct Fake {
    copies: Receiver<&'static str>,
    /// Told once the session has dealt with a copy and asks for the next one.
    taken: Sender<()>,
    applied: Sender<String>,
    /// What the clipboard holds: the latest of its copies and applied texts.
    content: Arc<Mutex<String>>,
    unreported: bool,
    /// Copies which wait at a new baseline are never reported, as with a real clipboard.
    follows_baseline: bool,
    opened: Arc<AtomicBool>,
    /// The next local clipboard read is above the text limit.
    too_large: Arc<AtomicBool>,
    /// As where nothing tells of a change: a copy does not end a rest of the session, and a text
    /// which is applied before that copy was looked at overwrites it, so that it is never seen.
    sampled: bool,
}
impl NativeSession for Fake {
    fn rebaseline_observer(&mut self) -> std::result::Result<(), &'static str> {
        injected::call()?;
        if self.follows_baseline {
            while self.copies.try_recv().is_ok() {}
        }
        Ok(())
    }
    fn apply_received_text(&mut self, text: &str) -> std::result::Result<(), &'static str> {
        injected::call()?;
        if self.sampled {
            while self.copies.try_recv().is_ok() {}
        }
        *self.content.lock().unwrap() = text.into();
        self.applied.send(text.into()).map_err(|_| "test ended")
    }
    fn next_local_text(
        &mut self,
        timeout: Duration,
    ) -> std::result::Result<Option<String>, &'static str> {
        injected::call()?;
        if std::mem::take(&mut self.unreported) {
            let _ = self.taken.send(());
        }
        let copy = self.copies.recv_timeout(timeout).ok();
        self.unreported = copy.is_some();
        if let Some(text) = copy {
            *self.content.lock().unwrap() = text.into();
        }
        Ok(copy.map(String::from))
    }
    fn take_too_large(&mut self) -> bool {
        self.too_large.swap(false, Ordering::Relaxed)
    }
    fn changes(&self) -> Changes<'_> {
        let sample = if self.sampled { 60_000 } else { 15 };
        Changes::every(Duration::from_millis(sample))
    }
}

fn process(seed: u8) -> SigningPeer {
    SigningPeer::with_identity(DeviceIdentity::from_test_seed(seed)).unwrap()
}

/// What connects the two devices.
#[derive(Clone)]
enum Mode {
    Pair,
    /// The membership history of the device's own group store.
    Group(Vec<Revision>),
}
/// Devices 1 and 2 as the members of one group.
fn group() -> Mode {
    let first = members::genesis();
    let second = members::join(&first, members::OWNER, 2, true);
    Mode::Group(vec![first, second])
}
/// Every scenario has to hold for an approved pair and for the members of a group.
macro_rules! in_pair_and_group {
    ($($scenario:ident)*) => {
        mod pair {
            $(#[test] fn $scenario() { super::$scenario(super::Mode::Pair) })*
        }
        mod group {
            $(#[test] fn $scenario() { super::$scenario(super::group()) })*
        }
    };
}
in_pair_and_group! {
    a_restarted_peer_wins_over_copies_made_after_the_hello_it_received
    a_restarted_peer_wins_over_copies_made_in_its_quiet_period
    a_copy_dropped_by_idle_does_not_outrank_a_later_peer_copy
    a_local_copy_is_ordered_after_a_peer_event_refused_by_age
    an_expired_clock_sample_skips_peer_text_without_ending_the_session
    simultaneous_copies_converge_on_one_text
    an_event_faster_than_the_clock_sample_is_held_and_applied_once
}
impl Mode {
    /// Always a new store, as if the device had been given this history before it started.
    fn store(&self, seed: u8, directory: &Path) -> Option<MembershipStore> {
        let Self::Group(history) = self else {
            return None;
        };
        crate::private::restrict(directory).unwrap();
        let key = members::key(seed);
        Some(MembershipStore::initialize(directory, key, members::group(), history).unwrap())
    }
    /// The connection of `own` to `peer`, for tests which make it themselves. In a group these are
    /// ends of the first version, which know nothing of the second one.
    fn end(&self, own: &SigningPeer, peer: u8) -> ApprovedPair {
        let (identity, key) = (own.identity.clone(), members::key(peer));
        match self {
            Self::Pair => ApprovedPair::new(identity, key),
            Self::Group(_) => ApprovedPair::in_group_up_to(1, identity, members::group(), key),
        }
        .unwrap()
    }
}
/// The state of a device whose last session ended with this clock.
fn stored(mode: &Mode, profile: &Path, seed: u8, peer: u8, clock: u64) -> PeerState {
    crate::private::restrict(profile).unwrap();
    let (own, peer) = (members::key(seed), members::key(peer));
    let acquire = || match mode {
        Mode::Pair => PeerState::acquire(profile, own, peer).unwrap(),
        Mode::Group(_) => PeerState::acquire_group(profile, own, members::group().0).unwrap(),
    };
    let binding = ReceiverBinding {
        group: match mode {
            Mode::Pair => pair_group(own, peer),
            Mode::Group(_) => members::group().0,
        },
        membership: [0; 32],
        receiver: DeviceId::from_public_key(&own),
        session: SessionId::random().unwrap(),
    };
    let session = ReceiverSession::after_authenticated_handshake(binding, 0, 1).unwrap();
    let mut state = acquire().open(session).unwrap();
    state.observe_watermark(clock).unwrap();
    drop(state);
    acquire()
}
type Streams = (Box<dyn Read + Send>, Box<dyn Write + Send>);
/// Two connected ends in memory. Dropping one end disconnects the other.
fn pipes() -> (Streams, Streams) {
    let (a_in, b_out) = std::io::pipe().unwrap();
    let (b_in, a_out) = std::io::pipe().unwrap();
    (
        (Box::new(a_in), Box::new(a_out)),
        (Box::new(b_in), Box::new(b_out)),
    )
}

/// Tries a lost link again at once. Every other failure ends the session, as in a pilot, or only
/// ends its link for the rest of the test.
#[derive(Clone, Copy, Default, PartialEq)]
enum Policy {
    #[default]
    Pilot,
    Patient,
}
/// What differs from an ordinary run.
#[derive(Clone, Copy, Default)]
struct How {
    policy: Policy,
    sample_lifetime_ms: Option<u64>,
    /// How far the date of this computer is off, in milliseconds.
    wrong_by_ms: i64,
    /// The logical clock which an earlier run has left on disk, if not zero.
    stored_clock: u64,
    /// A group member which this device cannot reach.
    cut_off: Option<u8>,
    gate: Gate,
    no_clipboard: bool,
    /// Whether GNOME's extension is there, chosen by the test, if this device needs it.
    extension: Option<&'static Mutex<Extension>>,
    /// Whether this is a device from before the second version of the group protocol.
    first_version_only: bool,
    /// Instead of [`TTL`], also for the quiet period.
    ttl: Option<u32>,
    /// Instead of [`RECONNECT_WINDOW`], which real time uses up while a device writes to a slow disk.
    window: Option<Duration>,
    /// See [`Fake::sampled`].
    sampled_clipboard: bool,
}
/// The device writes copies to its disk between the two hellos of a new connection, and the peer comes
/// back only once. So the attempt may not end because that takes long.
const COPIES_WHILE_MEETING: How = How {
    policy: Policy::Pilot,
    sample_lifetime_ms: None,
    wrong_by_ms: 0,
    stored_clock: 0,
    cut_off: None,
    gate: Gate::Off,
    no_clipboard: false,
    extension: None,
    first_version_only: false,
    ttl: None,
    window: Some(Duration::from_secs(60)),
    sampled_clipboard: false,
};
/// The system session gate of the device.
#[derive(Clone, Copy, Default)]
enum Gate {
    #[default]
    Off,
    /// What the gate observes, chosen by the test.
    Injected(&'static Mutex<crate::session_watch::State>),
    /// The monitor of this system, in front of its real clipboard.
    #[cfg(windows)]
    System,
}
struct Retry(Policy, std::collections::BTreeMap<LinkId, StatusState>);
impl Supervision for Retry {
    fn attempting(&mut self, _: LinkId) {}
    fn failed(&mut self, link: LinkId, failure: Failure, _: bool, _: u32) -> Option<u64> {
        let state = match failure {
            Failure::Transport | Failure::Capacity | Failure::Timeout => return Some(250),
            _ if self.0 == Policy::Pilot => return None,
            Failure::MembershipConflict => StatusState::MembershipConflict,
            Failure::MembershipRefused => StatusState::MembershipRefused,
            // Soon enough to see that a corrected date is all it takes.
            Failure::ClockBeyondDate => {
                self.1.insert(link, StatusState::PeerRejected);
                return Some(500);
            }
            _ => StatusState::PeerRejected,
        };
        self.1.insert(link, state);
        Some(60_000)
    }
    fn connected(&mut self, link: LinkId) {
        self.1.remove(&link);
    }
    fn status(&self, link: LinkId, _: bool) -> (StatusState, Option<u64>) {
        let state = self.1.get(&link).copied();
        (state.unwrap_or(StatusState::Disconnected), None)
    }
}
/// One computer: a real session on its own thread with a fake clipboard.
struct Device {
    directory: tempfile::TempDir,
    copies: Sender<&'static str>,
    taken: Receiver<()>,
    applied: Receiver<String>,
    content: Arc<Mutex<String>>,
    /// Whether the session has opened its clipboard.
    opened: Arc<AtomicBool>,
    /// The next local clipboard read is above the text limit.
    too_large: Arc<AtomicBool>,
    /// The date and time of this computer.
    wall: WallClock,
    /// The logical clock of a group session, as its next hello would state it.
    logical_clock: Arc<AtomicU64>,
    /// How often its session has written its admission state.
    commits: Arc<AtomicU64>,
    cuts: Cuts,
    thread: Option<thread::JoinHandle<Result<()>>>,
}
impl Device {
    /// Runs over `streams`, or meets the peer at the relay; reconnects there.
    fn start(
        mode: &Mode,
        seed: u8,
        peer: u8,
        streams: Option<Streams>,
        relay: Option<&Harness>,
    ) -> Self {
        Self::open(How::default(), mode, seed, peer, streams, relay)
    }
    fn open(
        how: How,
        mode: &Mode,
        seed: u8,
        peer: u8,
        streams: Option<Streams>,
        relay: Option<&Harness>,
    ) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);
        let config = Config {
            role: "test",
            seconds: Some(60),
            ttl: how.ttl.unwrap_or(TTL),
            drift: 1000,
            granularity: 1,
            reconnect: relay.is_some(),
            idle_file: Some(path("idle").to_str().unwrap().into()),
            pause_file: Some(path("pause").to_str().unwrap().into()),
            control: None,
            session_idle: !matches!(how.gate, Gate::Off),
            no_clipboard: how.no_clipboard,
            gnome: how.extension.is_some(),
            wall: WallClock::at(date(how.wrong_by_ms)),
        };
        let wall = config.wall.clone();
        let status = File::create(path("status")).unwrap();
        let signing = process(seed);
        let member = mode.store(seed, directory.path()).map(|store| {
            let mut member = Member::new(signing.identity.clone(), store).unwrap();
            member.first_version_only = how.first_version_only;
            Arc::new(member)
        });
        let relay = relay.map(|relay| Relay {
            url: relay.url.clone(),
            token: relay.token.clone(),
            outer: relay.outer.clone(),
            window: how.window.unwrap_or(RECONNECT_WINDOW),
            tcp_wait: RECONNECT_TCP_WAIT,
        });
        let approved = mode.end(&signing, peer);
        let durable = (how.stored_clock != 0)
            .then(|| stored(mode, directory.path(), seed, peer, how.stored_clock));
        let enrollment = Enrollment {
            signing,
            peer: ExpectedPeer {
                key: DeviceIdentity::from_test_seed(peer).public_key(),
                session: None,
            },
            durable,
            runtime: None,
        };
        let (copies, copied) = channel();
        let (taken_tx, taken) = channel();
        let (applied_tx, applied) = channel();
        let content = Arc::new(Mutex::new(String::new()));
        let held = content.clone();
        let opened = Arc::new(AtomicBool::new(false));
        let too_large = Arc::new(AtomicBool::new(false));
        let logical_clock = Arc::new(AtomicU64::new(0));
        let shown = logical_clock.clone();
        let fake = Fake {
            copies: copied,
            taken: taken_tx,
            applied: applied_tx,
            content: held,
            unreported: false,
            follows_baseline: how.extension.is_some(),
            opened: opened.clone(),
            too_large: too_large.clone(),
            sampled: how.sampled_clipboard,
        };
        let clock = scenario::clock();
        let (counted, commits) = channel();
        let cuts = Cuts::default();
        let shared_cuts = cuts.clone();
        let thread = thread::spawn(move || {
            clock.enter();
            CUTS.set(shared_cuts);
            counted.send(scenario::count_writes()).unwrap();
            if let Some(extension) = how.extension {
                injected::set_extension(extension);
            }
            match how.gate {
                Gate::Off => FAKE.set(Some(fake)),
                Gate::Injected(state) => {
                    super::super::gate::injected::set(state);
                    FAKE.set(Some(fake));
                }
                #[cfg(windows)]
                Gate::System => SYSTEM_CLIPBOARD.set(true),
            }
            SAMPLE_LIFETIME_MS.set(how.sample_lifetime_ms);
            let mut status = Reporter::new(Some(status));
            if let Some(member) = member {
                let streams = streams.map(|streams| (peer, streams)).into_iter().collect();
                let roster = Roster::new(member, relay).unwrap();
                let own = (enrollment.signing, enrollment.durable);
                return Self::run_member(roster, streams, &config, own, how, shown, &mut status);
            }
            let reconnect = relay.map(|relay| {
                Arc::new(Reconnector {
                    tls: PeerTls::Approved(approved),
                    relay,
                    cancel: Arc::new(AtomicBool::new(false)),
                })
            });
            let _cancel = reconnect.as_ref().map(|r| r.cancel_on_drop());
            let ((input, output), guard) = match streams {
                Some(streams) => (streams, None),
                None => {
                    let (input, output, guard) = reconnect
                        .as_ref()
                        .unwrap()
                        .initial()
                        .map_err(|_| Error::Io)?;
                    let streams: Streams = (Box::new(input), Box::new(output));
                    (streams, Some(guard))
                }
            };
            session(
                input,
                output,
                &config,
                guard,
                reconnect,
                Some(enrollment),
                &mut status,
            )
        });
        Self {
            directory,
            copies,
            taken,
            applied,
            content,
            opened,
            wall,
            logical_clock,
            commits: commits.recv().unwrap(),
            cuts,
            too_large,
            thread: Some(thread),
        }
    }
    /// The session of a group as the client runs it. `streams` replace the first attempts to
    /// reach these peers.
    fn run_member(
        mut roster: Roster,
        streams: Vec<(u8, Streams)>,
        config: &Config,
        (signing, durable): (SigningPeer, Option<PeerState>),
        how: How,
        shown: Arc<AtomicU64>,
        status: &mut Reporter,
    ) -> Result<()> {
        let member = roster.member.clone();
        let mut own = Own::new(&signing, durable.as_ref(), config, wire::now()?);
        shown.store(own.watermark.load(Ordering::Relaxed), Ordering::Relaxed);
        own.watermark = shown;
        let mut channels = Vec::new();
        roster.fill(&mut channels, wire::now()?);
        for (peer, (input, output)) in streams {
            let key = members::key(peer);
            let hello = Hello {
                peer: own.peer,
                ttl: config.ttl,
                watermark: 0,
            };
            let (sender, result) = std::sync::mpsc::sync_channel(1);
            let member = member.clone();
            thread::spawn(move || {
                let end = (member, key, Contents::History);
                let link = Link::open_member(input, output, hello, end, Version::First, None, None);
                _ = sender.send(link.map(|(link, _)| link));
            });
            let channel = channels.iter_mut().find(|c| c.key == key).unwrap();
            channel.attempt = Some(Attempt {
                result,
                joined: Arc::new(AtomicBool::new(true)),
            });
        }
        for channel in &mut channels {
            if how.cut_off.map(members::key) == Some(channel.key) {
                channel.relay = None;
            }
        }
        let peers = Peers {
            channels,
            roster: Some(roster),
        };
        run_peers(
            peers,
            own,
            (signing, durable),
            config,
            &mut Retry(how.policy, Default::default()),
            status,
        )
    }
    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }
    /// Wait until the content-free status stream has `value` `times` times.
    fn wait(&self, value: &str, times: usize) {
        let until = Instant::now() + WAIT;
        let value = format!("\"{value}\"");
        loop {
            let status = std::fs::read_to_string(self.path("status")).unwrap();
            if status.matches(&value).count() >= times {
                return;
            }
            let running = !self.thread.as_ref().unwrap().is_finished();
            assert!(running && Instant::now() < until, "no {value}: {status}");
            thread::sleep(Duration::from_millis(5));
        }
    }
    /// How often the status stream has `value`. A connection can be `disconnected` before the first one.
    fn said(&self, value: &str) -> usize {
        let status = std::fs::read_to_string(self.path("status")).unwrap();
        status.matches(&format!("\"{value}\"")).count()
    }
    /// The user copies text; returns once the session has dealt with it.
    fn copy(&self, text: &'static str) {
        self.copies.send(text).unwrap();
        self.taken.recv_timeout(WAIT).unwrap();
    }
    /// The next local clipboard read is above the text limit.
    fn too_large_copy(&self) {
        self.too_large.store(true, Ordering::Relaxed);
    }
    /// What the session next writes to this clipboard.
    fn receives(&self) -> Option<String> {
        self.applied.recv_timeout(WAIT / 2).ok()
    }
    /// End the process with everything it only held in memory.
    fn stop(mut self) -> Result<()> {
        std::fs::write(self.path("pause"), []).unwrap();
        self.thread.take().unwrap().join().unwrap()
    }
}
#[test]
fn a_session_without_a_test_clipboard_gets_none() {
    assert!(fake_clipboard().is_none());
    assert_eq!(open_clipboard(&by_hand()).err(), Some(Error::Worker));
}

/// The settings of an end which a test drives itself.
fn by_hand() -> Config {
    Config {
        role: "by hand",
        seconds: None,
        ttl: steps_ttl(),
        drift: 1000,
        granularity: 1,
        reconnect: false,
        idle_file: None,
        pause_file: None,
        control: None,
        session_idle: false,
        no_clipboard: false,
        gnome: false,
        wall: WallClock::at(date(0)),
    }
}
fn introduction(own: &SigningPeer) -> Introduction {
    let own = own.public();
    Introduction {
        key: own.key,
        session: own.session,
        ttl_ms: steps_ttl(),
        watermark: 0,
    }
}
/// The other end driven by hand, to fix the order of messages.
struct Peer {
    protocol: Protocol,
    /// The session at the other end.
    session: PublicPeer,
    input: Box<dyn Read + Send>,
    output: Box<dyn Write + Send>,
    /// How long each clock reply is on its way.
    reply_delay_ms: u64,
    version: Version,
}
impl Peer {
    /// `before_hello` runs once the session's hello has arrived and before this
    /// end answers it, so the session cannot have adopted the transport yet.
    fn meet(mode: &Mode, seed: u8, streams: Streams, before_hello: impl FnOnce()) -> Self {
        Self::try_meet(mode, seed, streams, before_hello).unwrap()
    }
    fn try_meet(
        mode: &Mode,
        seed: u8,
        (mut input, mut output): Streams,
        before_hello: impl FnOnce(),
    ) -> std::result::Result<Self, ExchangeError> {
        let own = process(seed);
        let directory = tempfile::tempdir().unwrap();
        let (hello, context) = match mode.store(seed, directory.path()) {
            None => {
                let hello = Hello::receive(&mut input).unwrap();
                before_hello();
                Hello {
                    peer: own.public(),
                    ttl: steps_ttl(),
                    watermark: 0,
                }
                .send(&mut output)
                .unwrap();
                (hello, None)
            }
            Some(store) => {
                let mut first = [0; exchange::HELLO_BYTES];
                let read = input.read_exact(&mut first);
                read.map_err(|_| ExchangeError::Transport)?;
                before_hello();
                let peer = if seed == 1 { 2 } else { 1 };
                let (hello, head) = exchange::meet(
                    &Mutex::new(store),
                    &members::key(peer),
                    introduction(&own),
                    &mut first.chain(&mut input),
                    &mut output,
                )?;
                let context = Context {
                    group: members::group().0,
                    membership: head.0,
                    removal_generation: 0,
                };
                let hello = Hello {
                    peer: PublicPeer {
                        key: hello.from.key,
                        session: hello.from.session,
                    },
                    ttl: hello.from.ttl_ms,
                    watermark: hello.from.watermark,
                };
                (hello, Some(context))
            }
        };
        let settings = settings(own.public(), hello.peer, context, &by_hand()).unwrap();
        let mut protocol = Protocol::with_settings(own, hello.peer, settings, None).unwrap();
        protocol.observe_watermark(hello.watermark).unwrap();
        Ok(Self {
            protocol,
            session: hello.peer,
            input,
            output,
            reply_delay_ms: 0,
            version: Version::First,
        })
    }
    /// Meet a device of this group at the relay. As between two real devices that can take more
    /// than one attempt: one of the device's ends after [`RECONNECT_WINDOW`], and the relay finds
    /// out only when somebody joins who then has nobody at the other end. On a slow machine a test
    /// gets here just then.
    fn dial(
        end: &ApprovedPair,
        mode: &Mode,
        seed: u8,
        relay: &Harness,
    ) -> (Self, outbound::RelayLifetime) {
        let until = Instant::now() + WAIT;
        loop {
            let (url, outer) = (&relay.url, relay.outer.clone());
            match outbound::connect_pair(end, url, &relay.token, outer) {
                Ok((input, output, guard)) => {
                    let version = outbound::group_version(&input).unwrap();
                    // This end exchanges only histories.
                    assert!(version < 3);
                    let streams: Streams = (Box::new(input), Box::new(output));
                    match Self::try_meet(mode, seed, streams, || {}) {
                        Ok(mut peer) => {
                            if version == 2 {
                                peer.version = Version::Second;
                            }
                            return (peer, guard);
                        }
                        Err(error) => assert_eq!(error, ExchangeError::Transport),
                    }
                }
                Err(error) => assert_eq!(error, outbound::RelayError::Transport),
            }
            assert!(Instant::now() < until, "never met");
            thread::sleep(Duration::from_millis(20));
        }
    }
    /// Answer the session until it says it is ready, then say so as well.
    fn synchronize(&mut self) {
        self.await_ready();
        self.synchronize_after_ready();
    }
    /// An unknown frame is an error, as for the real device.
    fn read(&mut self) -> Result<(Kind, Vec<u8>)> {
        wire::read_frame(&mut self.input, self.version)
    }
    fn synchronize_after_ready(&mut self) {
        self.protocol.wait_ready().unwrap();
        wire::send(&mut self.output, Kind::Ready, &[1]).unwrap();
    }
    fn await_ready(&mut self) {
        loop {
            match self.read().unwrap() {
                (Kind::Request, bytes) => {
                    let reply = self.protocol.clock_reply(&bytes, &self.session).unwrap();
                    pass(self.reply_delay_ms);
                    wire::send(&mut self.output, Kind::Reply, &reply).unwrap();
                }
                (Kind::Ready, _) => break,
                (Kind::Abilities, _) if self.version == Version::Second => {}
                _ => panic!("unexpected frame"),
            }
        }
    }
    fn send(&mut self, event: &SignedTextEvent) {
        // Repeated like the session does: the first may still be of uncertain age.
        for _ in 0..3 {
            pass(200);
            // A session which already ended reports its own error at the join.
            let _ = wire::send(&mut self.output, Kind::Event, &event.to_wire());
        }
    }
    /// The next event which the session sends, answering its clock probes until then.
    fn event(&mut self) -> SignedTextEvent {
        loop {
            match self.read().unwrap() {
                (Kind::Event, bytes) => break SignedTextEvent::from_wire(&bytes).unwrap(),
                (Kind::Request, bytes) => {
                    let reply = self.protocol.clock_reply(&bytes, &self.session).unwrap();
                    wire::send(&mut self.output, Kind::Reply, &reply).unwrap();
                }
                _ => {}
            }
        }
    }
    fn copy(&mut self, text: &str) -> SignedTextEvent {
        let event = self.protocol.sign(text).unwrap();
        self.protocol.record_local(&event).unwrap();
        event
    }
}

/// The source may be gone before it could repeat the event, so it is sent only once here.
fn an_event_faster_than_the_clock_sample_is_held_and_applied_once(mode: Mode) {
    let (ours, theirs) = pipes();
    let a = Device::start(&mode, 1, 2, Some(ours), None);
    let mut b = Peer::meet(&mode, 2, theirs, || {});
    b.reply_delay_ms = 800;
    b.synchronize();
    a.wait("ready", 1);
    // An older one is replaced, not applied later.
    for text in ["replaced", "held"] {
        let event = b.copy(text);
        wire::send(&mut b.output, Kind::Event, &event.to_wire()).unwrap();
    }
    let sent = wire::now().unwrap();
    assert_eq!(a.receives().as_deref(), Some("held"));
    // By its sample the event could come from the future for this long.
    let waited = wire::now().unwrap() - sent;
    assert!(waited >= 700, "judged after {waited} ms");
    pass(600);
    assert!(a.applied.try_recv().is_err(), "applied again");
    // A held event ends with the connection, as any text which was not applied yet.
    let event = b.copy("lost");
    wire::send(&mut b.output, Kind::Event, &event.to_wire()).unwrap();
    drop(b);
    assert_eq!(a.receives(), None);
    a.stop().unwrap();
}

/// The peer learns this clock from the hello alone. Copies selected after that
/// hello, but before the restarted peer is accepted, are never sent to it.
fn a_restarted_peer_wins_over_copies_made_after_the_hello_it_received(mode: Mode) {
    let relay = Harness::new();
    let (ours, theirs) = pipes();
    let a = Device::open(COPIES_WHILE_MEETING, &mode, 1, 2, Some(ours), Some(&relay));
    let mut b = Peer::meet(&mode, 2, theirs, || {});
    b.synchronize();
    a.wait("ready", 1);
    let before = a.said("disconnected");
    drop(b);
    a.wait("disconnected", before + 1);
    let own = process(2);
    let (input, output, _guard) = outbound::connect_pair(
        &mode.end(&own, 1),
        &relay.url,
        &relay.token,
        relay.outer.clone(),
    )
    .unwrap();
    let mut b = Peer::meet(&mode, 2, (Box::new(input), Box::new(output)), || {
        a.copy("one lost copy");
        a.copy("another lost copy");
    });
    a.wait("peer_session_replaced", 1);
    b.synchronize();
    a.wait("ready", 2);
    let fresh = b.copy("fresh after the restart");
    b.send(&fresh);
    assert_eq!(a.receives().as_deref(), Some("fresh after the restart"));
    a.stop().unwrap();
}

/// A copy made while the restarted peer is still in its quiet period is refused
/// there as older than its session, but must not outrank what it copies later.
fn a_restarted_peer_wins_over_copies_made_in_its_quiet_period(mode: Mode) {
    for (survivor, restarted) in [(1, 2), (2, 1)] {
        let relay = Harness::new();
        let (ours, theirs) = pipes();
        let a = Device::start(&mode, survivor, restarted, Some(ours), Some(&relay));
        let mut first = Peer::meet(&mode, restarted, theirs, || {});
        first.synchronize();
        a.wait("ready", 1);
        let before = a.said("disconnected");
        drop(first);
        a.wait("disconnected", before + 1);
        let b = Device::start(&mode, restarted, survivor, None, Some(&relay));
        a.wait("peer_session_replaced", 1);
        // Late enough that they are still valid, and sent, when the quiet period ends.
        pass(u64::from(TTL) / 2);
        a.copy("one early copy");
        a.copy("another early copy");
        b.wait("ready", 1);
        a.wait("ready", 2);
        // Longer than the TTL: nothing is in flight in either direction.
        pass(u64::from(TTL) + 500);
        b.copy("fresh from the restarted side");
        assert_eq!(
            a.receives().as_deref(),
            Some("fresh from the restarted side")
        );
        a.copy("fresh from the survivor");
        assert_eq!(b.receives().as_deref(), Some("fresh from the survivor"));
        a.stop().unwrap();
        let _ = b.stop();
    }
}

/// Idle drops a selected copy before it is sent. The peer cannot know about it.
fn a_copy_dropped_by_idle_does_not_outrank_a_later_peer_copy(mode: Mode) {
    let (ours, theirs) = pipes();
    let a = Device::start(&mode, 1, 2, Some(ours), None);
    let b = Device::start(&mode, 2, 1, Some(theirs), None);
    a.wait("ready", 1);
    b.wait("ready", 1);
    b.copy("first");
    assert_eq!(a.receives().as_deref(), Some("first"));
    b.wait("peer_application_confirmed", 1);
    a.copy("never sent");
    std::fs::write(a.path("idle"), []).unwrap();
    a.wait("idle", 1);
    b.copy("copied during idle");
    a.wait("peer_buffered_idle", 1);
    // Not deleted: on Windows a deletion in progress is an error to the polling
    // engine, which then stops by design.
    std::fs::rename(a.path("idle"), a.path("idle-ended")).unwrap();
    assert_eq!(a.receives().as_deref(), Some("copied during idle"));
    a.stop().unwrap();
    let _ = b.stop();
}

/// An event which is refused by age still shows how far its source's clock is.
fn a_local_copy_is_ordered_after_a_peer_event_refused_by_age(mode: Mode) {
    let (ours, theirs) = pipes();
    let a = Device::start(&mode, 1, 2, Some(ours), None);
    let mut b = Peer::meet(&mode, 2, theirs, || {});
    b.synchronize();
    a.wait("ready", 1);
    b.copy("superseded");
    let expired = b.protocol.sign_expired("too old").unwrap();
    b.send(&expired);
    a.copy("newer");
    let event = loop {
        if let (Kind::Event, bytes) = wire::read_any(&mut b.input).unwrap() {
            break SignedTextEvent::from_wire(&bytes).unwrap();
        }
    };
    assert!(event.context().lamport > expired.context().lamport);
    a.stop().unwrap();
}

/// Late or lost clock replies let the last sample expire on a working connection.
/// Ages are then unknown: text is not applied, but the session must survive.
fn an_expired_clock_sample_skips_peer_text_without_ending_the_session(mode: Mode) {
    const SAMPLE_LIFETIME_MS: u64 = TTL as u64 + 2500;
    let ended = [true, false].map(|idle| {
        let (ours, theirs) = pipes();
        // Outlives the quiet period by enough for a slow machine to buffer the first event, but
        // not that event. The peer answers no further probe.
        let a = Device::open(
            How {
                sample_lifetime_ms: Some(SAMPLE_LIFETIME_MS),
                ..How::default()
            },
            &mode,
            1,
            2,
            Some(ours),
            None,
        );
        let mut b = Peer::meet(&mode, 2, theirs, || {});
        b.synchronize();
        a.wait("ready", 1);
        if idle {
            std::fs::write(a.path("idle"), []).unwrap();
            a.wait("idle", 1);
            let buffered = b.copy("buffered until the sample expires");
            b.send(&buffered);
            a.wait("peer_buffered_idle", 1);
        }
        // The last sample was taken before this end was ready, on a slow machine only just before.
        pass(SAMPLE_LIFETIME_MS + 100);
        let event = b.copy("arrives after the sample expired");
        b.send(&event);
        pass(300);
        assert!(a.applied.try_recv().is_err(), "applied text of unknown age");
        a.stop()
    });
    assert_eq!(ended, [Ok(()), Ok(())], "[buffered, arriving]");
}

/// Copies made on both sides at once: one wins everywhere, whichever that is.
/// Once the first has been delivered, the later one wins.
fn simultaneous_copies_converge_on_one_text(mode: Mode) {
    let (ours, theirs) = pipes();
    let a = Device::start(&mode, 1, 2, Some(ours), None);
    let b = Device::start(&mode, 2, 1, Some(theirs), None);
    a.wait("ready", 1);
    b.wait("ready", 1);
    let content = |device: &Device| device.content.lock().unwrap().clone();
    let rounds = [
        (0, "a1", "b1"),
        (200, "a2", "b2"),
        (330, "a3", "b3"),
        (340, "a4", "b4"),
        (350, "a5", "b5"),
    ];
    for (apart_ms, from_a, from_b) in rounds {
        a.copy(from_a);
        pass(apart_ms);
        b.copy(from_b);
        let until = Instant::now() + WAIT / 2;
        while content(&a) != content(&b) {
            assert!(Instant::now() < until, "{apart_ms} ms apart: diverged");
            thread::sleep(Duration::from_millis(5));
        }
        let agreed = content(&a);
        assert!([from_a, from_b].contains(&agreed.as_str()));
        // Longer than the send retry: a repeated event changes nothing.
        pass(SEND_RETRY_INTERVAL_MS + 200);
        assert_eq!([content(&a), content(&b)], [agreed.clone(), agreed]);
    }
    a.copy("first");
    b.holds("first");
    b.copy("second");
    assert!(std::iter::from_fn(|| a.receives()).any(|text| text == "second"));
    a.stop().unwrap();
    let _ = b.stop();
}

fn next(head: &Mode, more: impl Fn(&Revision) -> Revision) -> Mode {
    let Mode::Group(history) = head else {
        unreachable!("only a group has a history");
    };
    let mut history = history.clone();
    history.push(more(history.last().unwrap()));
    Mode::Group(history)
}
/// A later state with the same two members: a third device joined and was removed.
fn later() -> Mode {
    let joined = next(&group(), |head| members::join(head, 1, 3, false));
    next(&joined, |head| members::remove(head, 2, 3))
}

/// Whichever side is behind, it stands at the later state before any text passes.
#[test]
fn a_member_which_is_behind_is_updated_and_then_synchronizes() {
    for (at_a, at_b) in [(group(), later()), (later(), group())] {
        let (ours, theirs) = pipes();
        let a = Device::start(&at_a, 1, 2, Some(ours), None);
        let b = Device::start(&at_b, 2, 1, Some(theirs), None);
        a.wait("ready", 1);
        b.wait("ready", 1);
        a.copy("from a");
        assert_eq!(b.receives().as_deref(), Some("from a"));
        b.copy("from b");
        assert!(std::iter::from_fn(|| a.receives()).any(|text| text == "from b"));
        a.stop().unwrap();
        let _ = b.stop();
    }
}

#[test]
fn members_on_two_branches_never_start_a_session() {
    let left = next(&group(), |head| members::join(head, 1, 3, false));
    let left = next(&left, |head| members::remove(head, 1, 3));
    let (ours, theirs) = pipes();
    let a = Device::start(&left, 1, 2, Some(ours), None);
    let b = Device::start(&later(), 2, 1, Some(theirs), None);
    for device in [a, b] {
        // Fails if the session has already ended, which is just as good.
        let _ = device.copies.send("must not leave");
        let (applied, path) = (device.applied, device.directory);
        let ended = device.thread.unwrap().join().unwrap();
        assert_eq!(ended, Err(Error::Authentication));
        assert!(applied.try_recv().is_err());
        let status = std::fs::read_to_string(path.path().join("status")).unwrap();
        for state in ["synchronizing", "ready"] {
            assert!(!status.contains(state), "a session was reported: {status}");
        }
    }
}

/// A peer which is ahead sends text instead of the revisions this device lacks.
#[test]
fn text_sent_before_the_update_ends_the_connection_unread() {
    let ((ours, theirs), newer) = (pipes(), later());
    let a = Device::start(&group(), 1, 2, Some(ours), None);
    let (mut input, mut output) = theirs;
    let own = process(2);
    // What a peer at the later state would sign, from a connection of its own.
    let directory = tempfile::tempdir().unwrap();
    let store = newer.store(2, directory.path()).unwrap();
    let context = Context {
        group: members::group().0,
        membership: store.head().unwrap().0,
        removal_generation: 0,
    };
    let peer = process(1).public();
    let settings = Settings {
        group: context.group,
        membership: context.membership,
        ttl: TTL,
        policy: ClockPolicy::new(100, 20_000, Some(1000), Some(1)).unwrap(),
    };
    let text = Protocol::with_settings(process(2), peer, settings, None)
        .unwrap()
        .sign("too early")
        .unwrap();
    let mut first = [0; exchange::HELLO_BYTES];
    input.read_exact(&mut first).unwrap();
    let mut hello = first;
    hello[42..74].copy_from_slice(&context.membership);
    hello[74..82].copy_from_slice(&3u64.to_be_bytes());
    hello[82..114].copy_from_slice(&own.public().key);
    hello[114..130].copy_from_slice(&own.public().session.0);
    output.write_all(&hello).unwrap();
    // The device may refuse the first bytes and close before the rest is written. Its own result
    // tells how it ended.
    let _ = wire::send(&mut output, Kind::Event, &text.to_wire());
    let ended = a.thread.unwrap().join().unwrap();
    assert_eq!(ended, Err(Error::Frame));
    assert!(a.applied.try_recv().is_err());
}

/// The peer returns, first with the same and then with a later membership state. The session goes
/// on without a new quiet period, keeps its place in the order, and never sends or applies text
/// from the earlier state.
#[test]
fn a_new_head_moves_the_running_session_and_keeps_its_order() {
    let relay = Harness::new();
    let (ours, theirs) = pipes();
    let a = Device::open(
        COPIES_WHILE_MEETING,
        &group(),
        1,
        2,
        Some(ours),
        Some(&relay),
    );
    let mut b = Peer::meet(&group(), 2, theirs, || {});
    b.synchronize();
    a.wait("ready", 1);
    a.copy("sent before the change");
    let sent = b.event();
    std::fs::write(a.path("idle"), []).unwrap();
    a.wait("idle", 1);
    b.protocol
        .observe_watermark(sent.context().lamport)
        .unwrap();
    let buffered = b.copy("buffered under the old head");
    b.send(&buffered);
    a.wait("peer_buffered_idle", 1);
    // Idle ends only without a transport, so that the event cannot be applied before the change.
    let before = a.said("disconnected");
    drop(b);
    a.wait("disconnected", before + 1);
    std::fs::rename(a.path("idle"), a.path("idle-ended")).unwrap();

    let own = process(2);
    let (input, output, _guard) = outbound::connect_pair(
        &group().end(&own, 1),
        &relay.url,
        &relay.token,
        relay.outer.clone(),
    )
    .unwrap();
    let streams: Streams = (Box::new(input), Box::new(output));
    let mut b = Peer::meet(&later(), 2, streams, || a.copy("copied under the old head"));
    a.wait("membership_updated", 1);
    let updated = wire::now().unwrap();
    b.await_ready();
    let waited = wire::now().unwrap() - updated;
    assert!(waited < u64::from(TTL), "a new quiet period: {waited} ms");
    b.synchronize_after_ready();
    a.wait("ready", 2);
    // Its first event under the new head is ordered after everything before it.
    a.copy("copied under the new head");
    let event = b.event();
    assert_ne!(event.context().membership, sent.context().membership);
    assert_eq!(event.context().session, sent.context().session);
    assert!(event.context().sequence > sent.context().sequence);
    assert!(event.context().lamport > buffered.context().lamport);
    // An event under the old head is dropped, and the session goes on.
    b.send(&buffered);
    b.protocol
        .observe_watermark(event.context().lamport)
        .unwrap();
    let fresh = b.copy("fresh");
    b.send(&fresh);
    assert_eq!(a.receives().as_deref(), Some("fresh"));
    a.stop().unwrap();
}

/// A frame ends the rest of a session, also one which the sample of its clipboard has not come to
/// yet. The text which the frame brings may not be applied before the clipboard was looked at.
#[test]
fn a_copy_made_during_a_rest_is_seen_before_a_text_of_the_peer_is_applied() {
    let mode = Mode::Pair;
    let (ours, theirs) = pipes();
    let how = How {
        sampled_clipboard: true,
        ..Default::default()
    };
    let a = Device::open(how, &mode, 1, 2, Some(ours), None);
    let mut b = Peer::meet(&mode, 2, theirs, || {});
    b.synchronize();
    a.wait("ready", 1);
    for round in 1..=5u64 {
        // Ahead of every copy made here, so that the text of the peer is applied.
        b.protocol.observe_watermark(100 * round).unwrap();
        let event = b.copy("from the peer");
        // Old enough to be judged at once, and long enough for the session to fall asleep.
        pass(300);
        a.copies.send("local").unwrap();
        wire::send(&mut b.output, Kind::Event, &event.to_wire()).unwrap();
        a.wait("local_copy_selected", round as usize);
        assert_eq!(a.receives().as_deref(), Some("from the peer"));
    }
    a.stop().unwrap();
}
