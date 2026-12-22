//! One application session: hello, admission, buffering, application receipts,
//! Idle/Pause and reconnect. The runner supplies the streams, settings and status
//! output; nothing here parses arguments or establishes the first connection.
use super::super::peer_protocol::{Protocol, Settings};
use super::link::{self, AttemptError, Link, Reconnector};
use super::status::{Event as StatusEvent, Reporter, State as StatusState};
use super::*;
use crate::{
    events::SignedTextEvent,
    freshness::{ClockEstimate, ClockPolicy, ClockProbe, DeliveryDecision, pair_group},
    receipts::DeliveryTracker,
    session::ClipboardSession,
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
pub(super) const PROBE_TIMEOUT_MS: u64 = 1000;
const PROBE_INTERVAL_MS: u64 = 5000;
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
    pub seconds: u64,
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
struct Outgoing {
    event: SignedTextEvent,
    tracker: DeliveryTracker,
    send_after: u64,
    last_sent: Option<u64>,
}
/// Signed mode: the identity, the peer its offer or approval bound and, for a named peer,
/// the durable admission state.
pub(super) struct Enrollment {
    pub signing: SigningPeer,
    pub peer: ExpectedPeer,
    pub durable: Option<PeerState>,
}
fn settings(own: PublicPeer, peer: PublicPeer, o: &Config) -> Result<Settings> {
    if own.key == peer.key {
        return Err(Error::Authentication);
    }
    let membership = ring::digest::digest(
        &ring::digest::SHA256,
        b"our-clipboard/ssh-pilot-two-active-peers/v1\0",
    )
    .as_ref()
    .try_into()
    .map_err(|_| Error::Setup)?;
    Ok(Settings {
        group: pair_group(own.key, peer.key),
        membership,
        ttl: o.ttl,
        policy: ClockPolicy::new(
            wire::CLOCK_MAX_RTT_MS,
            wire::CLOCK_SAMPLE_LIFETIME_MS,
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
pub(super) fn session(
    input: impl Read + Send + 'static,
    output: impl Write + Send + 'static,
    o: &Config,
    guard: Option<outbound::RelayLifetime>,
    reconnect: Option<Arc<Reconnector>>,
    enrollment: Option<Enrollment>,
    status: &mut Reporter,
) -> Result<()> {
    let role = o.role;
    let (signing, expected, durable) = match enrollment {
        Some(e) => (e.signing, Some(e.peer), e.durable),
        None => (SigningPeer::new()?, None, None),
    };
    let own = signing.public();
    // Nothing was published under this session yet; only durable state has a clock.
    let hello = Hello {
        peer: own,
        ttl: o.ttl,
        watermark: durable.as_ref().map_or(0, PeerState::watermark),
    };
    let (initial, hello) = Link::open(input, output, hello, expected, guard, None)?;
    let (peer, peer_ttl) = (hello.peer, hello.ttl);
    let mut protocol = Protocol::with_settings(signing, peer, settings(own, peer, o)?, durable)?;
    protocol.observe_watermark(initial.watermark)?;
    let mut link = Some(initial);
    // Shared with reconnect attempts, which send their hello from another thread.
    let watermark = Arc::new(AtomicU64::new(protocol.watermark()));
    let mut attempt: Option<mpsc::Receiver<std::result::Result<Link, AttemptError>>> = None;
    let mut failures = 0u32;
    let mut next_attempt = 0u64;
    let mut calibrated = false;
    let mut resumed = false;
    let mut announced_resume = false;
    let started = wire::now()?;
    let end = started + o.seconds * 1000;
    let mut next_probe = started;
    let mut last_verified_clock = started;
    let mut pending_probe: Option<(ClockProbe, u64)> = None;
    let mut estimate: Option<ClockEstimate> = None;
    let mut peer_ready = false;
    let mut sent_ready = false;
    let mut clipboard: Option<ClipboardSession> = None;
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
            status.state(StatusState::Disconnected)?;
            if reconnect.is_none() {
                eprintln!("[{role}] Pilot peer disconnected; session ended, no replay on restart.");
                return Ok(());
            }
            pending_probe = None;
            sent_ready = false;
            peer_ready = false;
            calibrated = false;
            next_probe = now;
            next_attempt = now + link::delay_ms(0, 0);
            failures = 0;
            eprintln!(
                "[{role}] DISCONNECTED: retaining the existing session; original TTL keeps running."
            );
        }
        if link.is_none()
            && let Some(config) = &reconnect
        {
            if let Some(receiver) = &attempt {
                match receiver.try_recv() {
                    Ok(Ok(next)) => {
                        status.state(StatusState::Synchronizing)?;
                        protocol.observe_watermark(next.watermark)?;
                        link = Some(next);
                        attempt = None;
                        pending_probe = None;
                        next_probe = now;
                        sent_ready = false;
                        peer_ready = false;
                        calibrated = false;
                        last_verified_clock = now;
                        resumed = true;
                        announced_resume = false;
                        failures = 0;
                        eprintln!(
                            "[{role}] Transport restored; recalibrating the existing authenticated session."
                        );
                    }
                    Ok(Err(AttemptError::Terminal(error))) => return Err(error),
                    Ok(Err(AttemptError::Retry)) | Err(mpsc::TryRecvError::Disconnected) => {
                        attempt = None;
                        let mut jitter = [0];
                        getrandom::fill(&mut jitter).map_err(|_| Error::Setup)?;
                        next_attempt = now + link::delay_ms(failures, jitter[0]);
                        failures = failures.saturating_add(1);
                    }
                    Err(mpsc::TryRecvError::Empty) => {}
                }
            }
            if link.is_none() && attempt.is_none() && now >= next_attempt {
                eprintln!("[{role}] RECONNECTING: checking the pinned peer on a new transport.");
                attempt = Some(config.spawn(
                    own,
                    o.ttl,
                    watermark.clone(),
                    peer,
                    peer_ttl,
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
            outgoing = None;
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
        status.state(StatusState::session(
            link.is_some(),
            calibrated && sent_ready && peer_ready,
            idle,
            clipboard.is_some(),
        ))?;
        // Reader/writer queues each hold one bounded frame; backpressure never blocks the event loop.
        for _ in 0..MAX_FRAMES_PER_TICK {
            let Some(current) = &link else {
                break;
            };
            match current.incoming.try_recv() {
                Ok(Ok((kind, bytes))) => match kind {
                    Kind::Request => {
                        let reply = protocol.clock_reply(&bytes)?;
                        queue(&link, Kind::Reply, reply)?;
                    }
                    Kind::Reply => {
                        if let Some((probe, _)) = pending_probe.take() {
                            match protocol.finish_probe(probe, &bytes) {
                                Ok(e) => {
                                    estimate = Some(e);
                                    calibrated = true;
                                    last_verified_clock = wire::now()?;
                                }
                                Err(_) => eprintln!(
                                    "[{role}] Pilot clock sample rejected; no unsafe age fallback."
                                ),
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
                        if let Some(estimate) = &estimate
                            && sent_ready
                            && peer_ready
                        {
                            let result = if idle {
                                protocol.receive_idle(&event, estimate)
                            } else if let Some(session) = &mut clipboard {
                                protocol.receive_live(&event, estimate, session)
                            } else {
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
                                        protocol.receipt_bytes(&event, d)?,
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
                                Some(_) => eprintln!(
                                    "[{role}] Peer event skipped by age/order/session checks."
                                ),
                            }
                        }
                    }
                    Kind::Applied => {
                        if let Some(out) = &mut outgoing
                            && protocol.observe_receipt(&bytes, &mut out.tracker).is_ok()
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
        if pending_probe
            .as_ref()
            .is_some_and(|(_, at)| now.saturating_sub(*at) > PROBE_TIMEOUT_MS)
        {
            pending_probe = None;
            next_probe = now;
        }
        if link.is_some() && now >= next_probe && pending_probe.is_none() {
            let probe = protocol.start_probe()?;
            if queue(&link, Kind::Request, probe.request().to_wire())? {
                pending_probe = Some((probe, now));
                next_probe = now + PROBE_INTERVAL_MS;
            }
        }
        if !sent_ready && calibrated && protocol.ready()? {
            sent_ready = queue(&link, Kind::Ready, vec![1])?;
        }
        let transport_ready = link.is_some() && calibrated && sent_ready && peer_ready;
        if resumed && transport_ready && !announced_resume {
            eprintln!("[{role}] RECONNECTED: existing session ready; original TTL unchanged.");
            announced_resume = true;
        }
        if !idle && clipboard.is_none() && transport_ready {
            clipboard = Some(if o.experimental_wayland {
                ClipboardSession::new_data_control().map_err(|_| {
                    eprintln!("[{role}] Native Wayland data-control session unavailable; no GNOME or XWayland pilot fallback.");
                    Error::Worker
                })?
            } else {
                ClipboardSession::new().map_err(|_| Error::Worker)?
            });
            if o.experimental_wayland {
                eprintln!("[{role}] Experimental native Wayland data-control session initialized.");
            }
            eprintln!(
                "[{role}] READY: copy new text now. Pilot changes the peer clipboard; contents are never logged."
            );
        }
        status.state(StatusState::session(
            link.is_some(),
            transport_ready,
            idle,
            clipboard.is_some(),
        ))?;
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
                });
            }
            if now >= next_retry {
                if transport_ready
                    && let Some(estimate) = &estimate
                    && let Some((event, decision)) =
                        protocol.retry(estimate, session).inspect_err(|_e| {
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
                        protocol.receipt_bytes(&event, decision)?,
                    )?;
                    if matches!(decision, DeliveryDecision::Applied { .. }) {
                        status.event(StatusEvent::LocalApplied)?;
                    }
                    eprintln!("[{role}] Applied pending peer event.");
                }
                if !transport_ready && let Some(estimate) = &estimate {
                    protocol.maintain_disconnected(estimate)?;
                }
                next_retry = now + APPLY_RETRY_INTERVAL_MS;
            }
        } else {
            if idle && now >= next_retry {
                if let Some(estimate) = &estimate {
                    if o.reconnect && !transport_ready {
                        protocol.maintain_disconnected(estimate)?;
                    } else {
                        protocol.maintain_idle(estimate)?;
                    }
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
            outgoing = None;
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
        }
    }
    eprintln!("[{role}] Pilot duration ended; temporary session buffers discarded.");
    Ok(())
}
