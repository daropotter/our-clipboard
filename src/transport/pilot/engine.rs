//! One application session: hello, admission, buffering, application receipts,
//! Idle/Pause and reconnect. The runner supplies the streams, settings and status
//! output; nothing here parses arguments or establishes the first connection.
use super::super::peer_protocol::{Protocol, Settings};
use super::link::{self, Attempt, Link, Reconnector, Supervision};
use super::probe::ProbeSchedule;
use super::status::{Event as StatusEvent, Reporter, State as StatusState};
use super::*;
use crate::{
    events::SignedTextEvent,
    freshness::{ClockEstimate, ClockPolicy, DeliveryDecision, pair_group},
    receipts::DeliveryTracker,
    session::{ClipboardSession, NativeSession},
};
use std::{
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
};
// Bound network work per iteration so native observation/retries remain serviceable.
const MAX_FRAMES_PER_TICK: usize = 8;
const NATIVE_POLL_MS: u64 = 15;
// RTT uncertainty (at most 100 ms) plus scheduling slack, without renewing TTL.
const BASE_SEND_HOLDBACK_MS: u64 = 250;
// assess() includes elapsed sample age AND distance from the source sample.
// Two 20-second lifetimes give 40_000 MILLISECONDS, not a 40 ms RTT assumption.
const DRIFT_HORIZON_MS: u64 = 2 * wire::CLOCK_SAMPLE_LIFETIME_MS;
const GRANULARITY_MARGIN_MULTIPLIER: u64 = 8;
const APPLY_RETRY_INTERVAL_MS: u64 = 250;
const SEND_RETRY_INTERVAL_MS: u64 = 500;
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
    pub experimental_wayland: bool,
    pub idle_file: Option<String>,
    pub pause_file: Option<String>,
    #[cfg(target_os = "linux")]
    pub logind_idle: bool,
    #[cfg(target_os = "macos")]
    pub macos_session_idle: bool,
}
fn queue(link: &Option<Link>, kind: Kind, bytes: Vec<u8>) -> Result<bool> {
    match link {
        Some(link) => link.queue(kind, bytes),
        None => Ok(false),
    }
}
/// Apply the hello of a replacement transport. A new peer session retires the old
/// one: neither its clock estimate nor a publication made towards it survives, so
/// nothing copied before this point is sent to the restarted peer.
fn resume_peer(
    protocol: &mut Protocol,
    link: &Link,
    estimate: &mut Option<ClockEstimate>,
    outgoing: &mut Option<Outgoing>,
) -> Result<bool> {
    let replaced = match link.context {
        Some(_) => protocol.admit_member(link.peer)?,
        None => protocol.replace_peer_session(link.peer)?,
    };
    if replaced {
        *estimate = None;
        discard(protocol, outgoing)?;
    }
    protocol.observe_watermark(link.watermark)?;
    Ok(replaced)
}
/// Move the session to the membership head which a replacement transport agreed on, before
/// anything is read from it. Text which was signed or buffered under the old head is dropped.
fn rebind(
    protocol: &mut Protocol,
    link: &Link,
    estimate: &mut Option<ClockEstimate>,
    outgoing: &mut Option<Outgoing>,
) -> Result<bool> {
    let Some(context) = link.context else {
        return Ok(false);
    };
    if context.membership == protocol.membership() {
        return Ok(false);
    }
    *estimate = None;
    discard(protocol, outgoing)?;
    protocol.rebind_membership(context.membership)?;
    Ok(true)
}
struct Outgoing {
    event: SignedTextEvent,
    tracker: DeliveryTracker,
    send_after: u64,
    last_sent: Option<u64>,
    /// Handed to a transport, so the peer can learn its place in the order.
    published: bool,
}
/// Drop the current publication. One which never left takes no place in the order:
/// the peer cannot know about it, and its next copy would be ranked as older.
fn discard(protocol: &mut Protocol, outgoing: &mut Option<Outgoing>) -> Result<()> {
    if outgoing.take().is_some_and(|out| !out.published) {
        protocol.retract_unpublished()?;
    }
    Ok(())
}
/// Signed mode: the identity, the peer its offer, approval or group bound and, for a named peer
/// or a group, the durable admission state.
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
                Err(_) => Err(Error::Worker),
            }
        }
    }
}
fn open_clipboard(o: &Config) -> Result<Box<dyn NativeSession>> {
    #[cfg(test)]
    if let Some(fake) = ordering_tests::fake_clipboard() {
        return Ok(fake);
    }
    Ok(Box::new(if o.experimental_wayland {
        ClipboardSession::new_data_control().map_err(|_| {
            eprintln!("[{}] Native Wayland data-control session unavailable; no GNOME or XWayland pilot fallback.", o.role);
            Error::Worker
        })?
    } else {
        ClipboardSession::new().map_err(|_| Error::Worker)?
    }))
}
fn report(
    status: &mut Reporter,
    supervision: &dyn Supervision,
    joined: bool,
    connected: bool,
    synchronized: bool,
    idle: bool,
    clipboard: bool,
) -> Result<()> {
    if connected {
        status.state(StatusState::session(true, synchronized, idle, clipboard))
    } else {
        let (state, retry_in_ms) = supervision.status(joined);
        status.retrying(state, retry_in_ms)
    }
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
    let (signing, expected, durable, _runtime) = match enrollment {
        Some(e) => (e.signing, Some(e.peer), e.durable, e.runtime),
        None => (SigningPeer::new()?, None, None, None),
    };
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
/// The session from its first authenticated link on. The new-session quiet period starts here.
pub(super) fn run_linked(
    initial: Link,
    signing: SigningPeer,
    durable: Option<PeerState>,
    o: &Config,
    reconnect: Option<Arc<Reconnector>>,
    supervision: &mut dyn Supervision,
    status: &mut Reporter,
) -> Result<()> {
    let role = o.role;
    let own = signing.public();
    let (mut peer, mut peer_ttl) = (initial.peer, initial.ttl);
    let settings = settings(own, peer, initial.context, o)?;
    let mut protocol = Protocol::with_settings(signing, peer, settings, durable)?;
    protocol.observe_watermark(initial.watermark)?;
    let mut link = Some(initial);
    // Shared with reconnect attempts, which send their hello from another thread.
    let watermark = Arc::new(AtomicU64::new(protocol.watermark()));
    let mut attempt: Option<Attempt> = None;
    // Whether the latest attempt reached the relay room.
    let mut joined = false;
    supervision.connected();
    let mut next_attempt = 0u64;
    let mut calibrated = false;
    let mut resumed = false;
    let mut announced_resume = false;
    let mut announced_sync = false;
    let started = wire::now()?;
    let end = o
        .seconds
        .map_or(u64::MAX, |seconds| started + seconds * 1000);
    let mut probes = ProbeSchedule::new(started);
    let mut last_verified_clock = started;
    let mut estimate: Option<ClockEstimate> = None;
    let mut peer_ready = false;
    let mut sent_ready = false;
    let mut clipboard: Option<Box<dyn NativeSession>> = None;
    let mut outgoing: Option<Outgoing> = None;
    let mut next_retry = started;
    let mut idle = false;
    #[cfg(target_os = "linux")]
    let lock_monitor = o.logind_idle.then(crate::logind::Monitor::new);
    #[cfg(target_os = "macos")]
    let lock_monitor = o
        .macos_session_idle
        .then(crate::macos_session::Monitor::new);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let mut last_system_state = None;
    eprintln!(
        "[{role}] Authenticated pilot connected. Waiting through the new-session quiet period; startup contents are ignored."
    );
    status.state(StatusState::Synchronizing)?;
    while wire::now()? < end {
        let now = wire::now()?;
        if idle_requested(o.pause_file.as_deref())? {
            protocol.close();
            status.state(StatusState::Paused)?;
            eprintln!(
                "[{role}] PAUSED: session ended and pending text discarded; a restart begins a new session."
            );
            return Ok(());
        }
        if o.reconnect
            && link::clock_stalled(now, last_verified_clock)
            && let Some(link) = &link
        {
            link.disconnected();
        }
        if let Some(error) = link.as_ref().and_then(Link::failure) {
            if error != Error::Io {
                return Err(error);
            }
            link = None;
            joined = false;
            status.state(StatusState::Disconnected)?;
            if reconnect.is_none() {
                eprintln!("[{role}] Pilot peer disconnected; session ended, no replay on restart.");
                return Ok(());
            }
            probes.reset(now);
            sent_ready = false;
            peer_ready = false;
            calibrated = false;
            next_attempt = now + link::delay_ms(0, 0);
            supervision.connected();
            eprintln!(
                "[{role}] DISCONNECTED: retaining the existing session; original TTL keeps running."
            );
        }
        if link.is_none()
            && let Some(config) = &reconnect
        {
            if let Some(pending) = &attempt {
                joined = pending.joined.load(Ordering::Relaxed);
                let outcome = match pending.result.try_recv() {
                    Ok(outcome) => Some(outcome),
                    Err(mpsc::TryRecvError::Disconnected) => Some(Err(link::Failure::Transport)),
                    Err(mpsc::TryRecvError::Empty) => None,
                };
                match outcome {
                    Some(Ok(next)) => {
                        status.state(StatusState::Synchronizing)?;
                        if rebind(&mut protocol, &next, &mut estimate, &mut outgoing)? {
                            status.event(StatusEvent::MembershipUpdated)?;
                            eprintln!(
                                "[{role}] GROUP MEMBERSHIP UPDATED: the session continues; unconfirmed text is not resent."
                            );
                        }
                        let replaced =
                            resume_peer(&mut protocol, &next, &mut estimate, &mut outgoing)?;
                        (peer, peer_ttl) = (next.peer, next.ttl);
                        link = Some(next);
                        attempt = None;
                        probes.reset(now);
                        sent_ready = false;
                        peer_ready = false;
                        calibrated = false;
                        last_verified_clock = now;
                        resumed = true;
                        announced_resume = false;
                        supervision.connected();
                        if replaced {
                            status.event(StatusEvent::PeerSessionReplaced)?;
                            eprintln!(
                                "[{role}] PEER SESSION REPLACED: the approved peer restarted; its old session is retired and unconfirmed text is not resent."
                            );
                        } else {
                            eprintln!(
                                "[{role}] Transport restored; recalibrating the existing authenticated session."
                            );
                        }
                    }
                    Some(Err(failure)) => {
                        attempt = None;
                        if failure.of_membership() {
                            // The peer may be removed or on another branch.
                            discard(&mut protocol, &mut outgoing)?;
                            protocol.drop_pending_from(&peer.key);
                        }
                        let jitter = getrandom::u32().map_err(|_| Error::Setup)?;
                        let delay = supervision
                            .failed(failure, joined, jitter)
                            .ok_or(failure.error())?;
                        next_attempt = now + delay;
                    }
                    None => {}
                }
            }
            if link.is_none() && attempt.is_none() && now >= next_attempt {
                eprintln!("[{role}] RECONNECTING: checking the pinned peer on a new transport.");
                supervision.attempting();
                joined = false;
                attempt = Some(config.spawn(
                    own,
                    o.ttl,
                    watermark.clone(),
                    config.tls.resume_expectation(peer),
                    Some((peer, peer_ttl)),
                    Duration::from_millis(end.saturating_sub(now)),
                ));
            }
        }
        let marker_idle = idle_requested(o.idle_file.as_deref()).inspect_err(|_| {
            eprintln!(
                "[{role}] Idle marker unavailable; stopping before further clipboard access."
            );
        })?;
        #[cfg(target_os = "linux")]
        let system_idle = if let Some(monitor) = &lock_monitor {
            let state = monitor.state();
            if last_system_state != Some(state) {
                eprintln!("[{role}] System session: {state:?}; unknown state keeps Idle.");
                last_system_state = Some(state);
            }
            state != crate::logind::State::Active
        } else {
            false
        };
        #[cfg(target_os = "macos")]
        let system_idle = if let Some(monitor) = &lock_monitor {
            let state = monitor.state();
            if last_system_state != Some(state) {
                eprintln!("[{role}] System session: {state:?}; unknown state keeps Idle.");
                last_system_state = Some(state);
            }
            state != crate::macos_session::State::Active
        } else {
            false
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let system_idle = false;
        let requested = marker_idle || system_idle;
        if requested != idle {
            if !requested && let Some(session) = &mut clipboard {
                session.rebaseline_observer().map_err(|_| Error::Worker)?;
            }
            protocol.set_idle(requested)?;
            idle = requested;
            // Never publish a retained local copy after a pause; already queued frames
            // cannot be recalled. Fresh native changes are required after resuming.
            discard(&mut protocol, &mut outgoing)?;
            if idle {
                eprintln!(
                    "[{role}] IDLE: local observation, new sends and clipboard writes paused."
                );
            } else {
                eprintln!(
                    "[{role}] ACTIVE: observer rebaselined; only new local copies are published."
                );
            }
        }
        // Admissions, local copies and peer watermarks all move the clock.
        watermark.store(protocol.watermark(), Ordering::Relaxed);
        // Publish control changes before processing any resulting clipboard application.
        report(
            status,
            supervision,
            joined,
            link.is_some(),
            calibrated && sent_ready && peer_ready,
            idle,
            clipboard.is_some(),
        )?;
        // Reader/writer queues each hold one bounded frame; backpressure never blocks the event loop.
        for _ in 0..MAX_FRAMES_PER_TICK {
            let Some(current) = &link else {
                break;
            };
            match current.incoming.try_recv() {
                Ok(Ok((kind, bytes))) => match kind {
                    Kind::Request => {
                        let reply = protocol.clock_reply(&bytes, &peer)?;
                        queue(&link, Kind::Reply, reply)?;
                    }
                    Kind::Reply => {
                        if let Some(probe) = probes.take() {
                            match protocol.finish_probe(probe, &bytes, &peer) {
                                Ok(e) => {
                                    estimate = Some(e);
                                    calibrated = true;
                                    last_verified_clock = wire::now()?;
                                    probes.accepted(last_verified_clock);
                                }
                                Err(_) => {
                                    eprintln!(
                                        "[{role}] Pilot clock sample rejected; no unsafe age fallback."
                                    );
                                    probes.rejected(wire::now()?);
                                }
                            }
                        }
                    }
                    Kind::Ready => {
                        if bytes != [1] {
                            return Err(Error::Frame);
                        }
                        peer_ready = true;
                    }
                    Kind::Event => {
                        let event = SignedTextEvent::from_wire(&bytes).map_err(|_| Error::Frame)?;
                        if protocol.is_former(&event) {
                            eprintln!(
                                "[{role}] Peer event skipped: signed under an earlier membership."
                            );
                            continue;
                        }
                        if let Some(estimate) = &estimate
                            && sent_ready
                            && peer_ready
                        {
                            // The event is about to be ordered against a local copy which
                            // the peer may not have seen. Show it now, so that it cannot be
                            // retracted after outranking the event. Its regular send follows.
                            if let Some(out) = &mut outgoing
                                && !out.published
                            {
                                out.published = queue(&link, Kind::Event, out.event.to_wire())?;
                            }
                            let result = if idle {
                                protocol.receive_idle(&event, &peer, estimate)
                            } else if let Some(session) = &mut clipboard {
                                protocol.receive_live(&event, &peer, estimate, session.as_mut())
                            } else {
                                // Startup needs a ready transport; the peer repeats it.
                                protocol.observe_event_clock(&event, &peer)?;
                                continue;
                            };
                            match result.inspect_err(|_e| {
                                eprintln!("[{role}] Receive admission failed.");
                            })? {
                                Some(
                                    d @ (DeliveryDecision::Applied { .. }
                                    | DeliveryDecision::AlreadyApplied { .. }),
                                ) => {
                                    queue(
                                        &link,
                                        Kind::Applied,
                                        protocol.receipt_bytes(&event, &peer, d)?,
                                    )?;
                                    if matches!(d, DeliveryDecision::Applied { .. }) {
                                        status.event(StatusEvent::LocalApplied)?;
                                        eprintln!("[{role}] Applied peer event.");
                                    }
                                }
                                None => eprintln!(
                                    "[{role}] Peer write failed; latest event retained for bounded retry."
                                ),
                                Some(DeliveryDecision::BufferedIdle { .. }) => {
                                    status.event(StatusEvent::PeerBufferedIdle)?;
                                    eprintln!(
                                        "[{role}] Peer event buffered while Idle; no application receipt sent."
                                    );
                                }
                                // Neither remaining decision carries a hash.
                                Some(d) => eprintln!(
                                    "[{role}] Peer event skipped by age/order/session checks: {d:?}; its Lamport {}, own clock {}.",
                                    event.context().lamport,
                                    protocol.watermark()
                                ),
                            }
                        }
                        protocol.observe_event_clock(&event, &peer)?;
                    }
                    Kind::Applied => {
                        if let Some(out) = &mut outgoing
                            && protocol
                                .observe_receipt(&bytes, &peer, &mut out.tracker)
                                .is_ok()
                            && out.tracker.progress().complete()
                        {
                            status.event(StatusEvent::PeerApplicationConfirmed)?;
                            eprintln!("[{role}] Peer confirmed application.");
                            outgoing = None;
                        }
                    }
                    Kind::Retry | Kind::Rejected => return Err(Error::Frame),
                },
                Ok(Err(Error::Frame)) => return Err(Error::Frame),
                Ok(Err(Error::Authentication)) => return Err(Error::Authentication),
                Ok(Err(_)) | Err(mpsc::TryRecvError::Disconnected) => {
                    current.disconnected();
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
            }
        }
        if link.is_some() && probes.due(now) {
            let probe = protocol.start_probe(&peer)?;
            if queue(&link, Kind::Request, probe.request().to_wire())? {
                probes.sent(probe, now);
            }
        }
        if !sent_ready && calibrated && protocol.ready()? {
            sent_ready = queue(&link, Kind::Ready, vec![1])?;
        }
        let transport_ready = link.is_some() && calibrated && sent_ready && peer_ready;
        if transport_ready && !announced_sync {
            eprintln!(
                "[{role}] SYNCHRONIZED: clock calibrated and both endpoints past the quiet period."
            );
            announced_sync = true;
        }
        if resumed && transport_ready && !announced_resume {
            eprintln!("[{role}] RECONNECTED: existing session ready; original TTL unchanged.");
            announced_resume = true;
        }
        if !idle && clipboard.is_none() && transport_ready {
            clipboard = Some(open_clipboard(o)?);
            if o.experimental_wayland {
                eprintln!("[{role}] Experimental native Wayland data-control session initialized.");
            }
            eprintln!(
                "[{role}] READY: copy new text now. Pilot changes the peer clipboard; contents are never logged."
            );
        }
        report(
            status,
            supervision,
            joined,
            link.is_some(),
            transport_ready,
            idle,
            clipboard.is_some(),
        )?;
        if !idle && let Some(session) = &mut clipboard {
            // Poll native local changes before retrying remote state, preserving local-copy order.
            if let Some(text) = session
                .next_local_text(Duration::from_millis(NATIVE_POLL_MS))
                .map_err(|_| {
                    eprintln!("[{role}] Native clipboard observation failed.");
                    Error::Worker
                })?
            {
                status.event(StatusEvent::LocalCopySelected)?;
                eprintln!("[{role}] New local copy selected.");
                discard(&mut protocol, &mut outgoing)?;
                let event = protocol.sign(&text)?;
                protocol.record_local(&event).inspect_err(|_e| {
                    eprintln!("[{role}] Local order commit failed.");
                })?;
                watermark.store(protocol.watermark(), Ordering::Relaxed);
                let tracker = protocol.tracker(&event)?;
                let send_after = event.context().created_boot_ms
                    + BASE_SEND_HOLDBACK_MS
                    + (DRIFT_HORIZON_MS * u64::from(o.drift))
                        .div_ceil(1_000_000 - u64::from(o.drift))
                    + GRANULARITY_MARGIN_MULTIPLIER * o.granularity;
                outgoing = Some(Outgoing {
                    event,
                    tracker,
                    send_after,
                    last_sent: None,
                    published: false,
                });
            }
            if now >= next_retry {
                if transport_ready
                    && let Some(estimate) = &estimate
                    && let Some((event, decision)) = protocol
                        .retry(&peer, estimate, session.as_mut())
                        .inspect_err(|_e| {
                            eprintln!("[{role}] Pending-event maintenance failed.");
                        })?
                    && matches!(
                        decision,
                        DeliveryDecision::Applied { .. } | DeliveryDecision::AlreadyApplied { .. }
                    )
                {
                    queue(
                        &link,
                        Kind::Applied,
                        protocol.receipt_bytes(&event, &peer, decision)?,
                    )?;
                    if matches!(decision, DeliveryDecision::Applied { .. }) {
                        status.event(StatusEvent::LocalApplied)?;
                    }
                    eprintln!("[{role}] Applied pending peer event.");
                }
                if !transport_ready && let Some(estimate) = &estimate {
                    protocol.maintain(estimate)?;
                }
                next_retry = now + APPLY_RETRY_INTERVAL_MS;
            }
        } else {
            if idle && now >= next_retry {
                if let Some(estimate) = &estimate {
                    protocol.maintain(estimate)?;
                }
                next_retry = now + APPLY_RETRY_INTERVAL_MS;
            }
            thread::sleep(Duration::from_millis(5));
        }
        let now = wire::now()?;
        if now >= end {
            break;
        }
        if outgoing.as_ref().is_some_and(|out| {
            now.saturating_sub(out.event.context().created_boot_ms) >= u64::from(o.ttl)
        }) {
            discard(&mut protocol, &mut outgoing)?;
            status.event(StatusEvent::LocalEventExpired)?;
            eprintln!("[{role}] Latest local event expired without a confirmed peer application.");
        }
        if transport_ready
            && let Some(out) = &mut outgoing
            && now >= out.send_after
            && out
                .last_sent
                .is_none_or(|last| now.saturating_sub(last) >= SEND_RETRY_INTERVAL_MS)
            && queue(&link, Kind::Event, out.event.to_wire())?
        {
            out.last_sent = Some(now);
            out.published = true;
        }
    }
    eprintln!("[{role}] Pilot duration ended; temporary session buffers discarded.");
    Ok(())
}
#[cfg(test)]
mod ordering_tests;
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{freshness::Freshness, identity::DeviceIdentity};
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
        receiver
            .finish_probe(probe, &reply.unwrap(), &peer)
            .unwrap()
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
            last_sent: None,
            published: true,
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
    fn delivered(to: &mut Protocol, from: &Protocol, event: &SignedTextEvent) -> DeliveryDecision {
        // Age the sample beyond clock granularity and probe uncertainty.
        thread::sleep(Duration::from_millis(100));
        let estimate = estimate(to, from);
        to.receive_idle(event, &from.own(), &estimate)
            .unwrap()
            .unwrap()
    }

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
            experimental_wayland: false,
            idle_file: Some(idle.to_str().unwrap().into()),
            pause_file: Some(pause.to_str().unwrap().into()),
            #[cfg(target_os = "linux")]
            logind_idle: false,
            #[cfg(target_os = "macos")]
            macos_session_idle: false,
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
            let started = Instant::now();
            let mut replies = Vec::new();
            // Only a calibrated session declares itself ready.
            let ready = loop {
                if started.elapsed() >= Duration::from_secs(2) {
                    break false;
                }
                match wire::read_any(&mut from_engine).unwrap() {
                    (Kind::Request, bytes) => {
                        let reply = protocol.clock_reply(&bytes, &hello.peer).unwrap();
                        if late(replies.len()) {
                            // Above the unchanged round-trip bound.
                            thread::sleep(Duration::from_millis(150));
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
        // Each rejection costs at least the reply delay plus the short delay.
        for pair in replies.windows(2) {
            assert!(pair[1] - pair[0] >= Duration::from_millis(400));
        }
        assert!(replies.len() >= 3, "stopped probing: {}", replies.len());
    }

    #[test]
    fn a_replaced_peer_session_leaves_nothing_to_apply_or_resend() {
        let (a, b) = (process(1), process(2));
        let (a_public, b_public) = (a.public(), b.public());
        let mut a = Protocol::new(a, b_public).unwrap();
        let mut b = Protocol::new(b, a_public).unwrap();
        a.wait_ready().unwrap();
        b.wait_ready().unwrap();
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
            resume_peer(&mut a, &same, &mut kept, &mut unconfirmed),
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
            resume_peer(&mut a, &next, &mut kept, &mut unconfirmed),
            Ok(true)
        );
        assert!(kept.is_none() && unconfirmed.is_none());
        assert_eq!(a.pending_session(), None);
        assert_eq!(a.watermark(), clock, "Lamport clock was not kept");
        // Late or duplicated frames of the retired session are refused.
        let current = estimate(&a, &b);
        assert_eq!(
            a.receive_idle(&old, &restarted_public, &current),
            Err(Error::Frame)
        );
        a.set_idle(false).unwrap();
        a.maintain(&current).unwrap();
        assert_eq!(a.pending_session(), None);
        a.set_idle(true).unwrap();
        // The source's Lamport watermark still orders the new session.
        let behind = publish(&mut b);
        thread::sleep(Duration::from_millis(100));
        assert_eq!(
            a.receive_idle(&behind, &restarted_public, &current),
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

    #[test]
    fn a_restarted_peer_never_accepts_text_copied_before_its_session() {
        let (a, b) = (process(1), process(2));
        let (a_public, b_public) = (a.public(), b.public());
        let mut a = Protocol::new(a, b_public).unwrap();
        a.wait_ready().unwrap();
        let backlog = publish(&mut a);
        let restarted = process(2);
        let restarted_public = restarted.public();
        let mut b = Protocol::new(restarted, a_public).unwrap();
        a.replace_peer_session(restarted_public).unwrap();
        b.wait_ready().unwrap();
        b.set_idle(true).unwrap();
        assert_eq!(
            delivered(&mut b, &a, &backlog),
            DeliveryDecision::Skipped(Freshness::BeforeSession)
        );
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
