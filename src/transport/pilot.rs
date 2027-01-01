//! Supervised two-machine pilot over pinned WSS or pretrusted SSH.
mod channel;
mod config;
mod controls;
mod dismissal;
mod download;
mod engine;
mod flow;
mod gate;
mod group;
pub(crate) mod host;
mod limit;
mod link;
mod no_clipboard;
mod preflight;
mod probe;
mod relay_slot;
mod source;
mod status;
mod transfer;
mod turns;
pub(crate) mod unattended;
mod writer;
use super::outbound::{
    self, AccessToken, ApprovedPair, PublicOffer, RelayIdentity, Room, Side, SignedRelayOffer,
};
use super::peer_protocol::{self as wire, ExpectedPeer, Hello, Kind, PublicPeer, SigningPeer};
use super::*;
use crate::freshness::{PeerState, WallClock};
use engine::{Enrollment, idle_requested, session};
use link::{PeerTls, Reconnector, Relay};
use probe::PROBE_TIMEOUT_MS;
use status::{Reporter, State as StatusState};
use std::{
    fs::{File, OpenOptions},
    io::{BufRead, BufReader},
    path::Path,
};
use std::{
    io::IsTerminal,
    process::{Child, Command, Stdio},
    sync::{atomic::AtomicBool, mpsc},
};
// A continuing pilot retries, so it prefers prompt cancellation to a slow connect.
const RECONNECT_WINDOW: Duration = Duration::from_secs(10);
const RECONNECT_TCP_WAIT: Duration = Duration::from_millis(200);
const CLIENT_ONLY: &str = "Group sessions are experimental and run only with `our-clipboard client run`; see docs/CLIENT.md.";
const NOT_ANOTHER_DEVICE: &str = "An approved pair requires two different device keys.";
struct Options {
    stdio: bool,
    status_json: bool,
    /// Accepted for existing launch files; a Wayland session needs no option.
    experimental_wayland: bool,
    host: Option<String>,
    program: Option<String>,
    relay: Option<String>,
    room: Option<Room>,
    side: Option<Side>,
    offer: Option<String>,
    peer_offer: Option<String>,
    relay_ca: Option<String>,
    idle_file: Option<String>,
    pause_file: Option<String>,
    logind_idle: bool,
    macos_session_idle: bool,
    windows_session_idle: bool,
    reconnect: bool,
    identity_profile: Option<String>,
    peer_name: Option<String>,
    /// Inner TLS uses the two approved device keys; no offers, room or side.
    approved_pair: bool,
    /// The peer is the other member of the profile's group. Accepted from the client only.
    group: bool,
    /// Never open the clipboard, and only pass on what other members copy. Groups only.
    no_clipboard: bool,
    /// Not an option: see `backend_options`.
    gnome: bool,
    seconds: u64,
    ttl: u32,
    drift: u32,
    granularity: u64,
}
fn options(args: &[String]) -> std::result::Result<Options, &'static str> {
    let mut o = Options {
        stdio: false,
        status_json: false,
        experimental_wayland: false,
        host: None,
        program: None,
        relay: None,
        room: None,
        side: None,
        offer: None,
        peer_offer: None,
        relay_ca: None,
        idle_file: None,
        pause_file: None,
        logind_idle: false,
        macos_session_idle: false,
        windows_session_idle: false,
        reconnect: false,
        identity_profile: None,
        peer_name: None,
        approved_pair: false,
        group: false,
        no_clipboard: false,
        gnome: false,
        seconds: 300,
        ttl: 30_000,
        drift: 0,
        granularity: 0,
    };
    let mut consent = false;
    let mut drift = false;
    let mut gran = false;
    let mut seen = std::collections::HashSet::new();
    let mut i = 0;
    while i < args.len() {
        let name = args[i].as_str();
        if !seen.insert(name) {
            return Err("Duplicate pilot option.");
        }
        i += 1;
        if name == "--replace-clipboard" {
            consent = true;
            continue;
        }
        if name == "--experimental-wayland" {
            o.experimental_wayland = true;
            continue;
        }
        if name == "--status-json" {
            o.status_json = true;
            continue;
        }
        if name == "--approved-pair" {
            o.approved_pair = true;
            continue;
        }
        if name == "--group" {
            o.group = true;
            continue;
        }
        if name == no_clipboard::OPTION {
            o.no_clipboard = true;
            continue;
        }
        if name == "--reconnect" {
            o.reconnect = true;
            continue;
        }
        if name == "--macos-session-idle" {
            o.macos_session_idle = true;
            continue;
        }
        if name == "--windows-session-idle" {
            o.windows_session_idle = true;
            continue;
        }
        if name == "--logind-idle" {
            o.logind_idle = true;
            continue;
        }
        if name == "--stdio" {
            o.stdio = true;
            continue;
        }
        let v = args.get(i).ok_or("Missing pilot option value.")?;
        i += 1;
        match name {
            "--relay" => {
                if !v.starts_with("wss://") {
                    return Err("Relay requires a wss:// URL.");
                }
                o.relay = Some(v.clone())
            }
            "--room" => {
                o.room =
                    Some(Room::parse(v).map_err(
                        |_| "Room must be a nonzero 64-character hexadecimal routing ID.",
                    )?)
            }
            "--side" => {
                o.side = Some(match v.as_str() {
                    "a" => Side::A,
                    "b" => Side::B,
                    _ => return Err("Relay side must be a or b."),
                })
            }
            "--identity-profile" => o.identity_profile = Some(v.clone()),
            "--peer-name" => o.peer_name = Some(v.clone()),
            "--offer" => o.offer = Some(v.clone()),
            "--peer-offer" => o.peer_offer = Some(v.clone()),
            "--relay-ca" => o.relay_ca = Some(v.clone()),
            "--pause-file" => {
                if v.is_empty() {
                    return Err("Pause marker path must not be empty.");
                }
                o.pause_file = Some(v.clone());
            }
            "--idle-file" => {
                if v.is_empty() {
                    return Err("Idle marker path must not be empty.");
                }
                o.idle_file = Some(v.clone());
            }
            "--ssh" => {
                if v.is_empty()
                    || v.starts_with('-')
                    || v.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err("Invalid SSH destination.");
                }
                o.host = Some(v.clone())
            }
            "--remote-program" => {
                if !v.starts_with('/') || v.len() > 4096 || v.chars().any(char::is_control) {
                    return Err("Remote program must be an absolute path.");
                }
                o.program = Some(v.clone())
            }
            "--seconds" => {
                o.seconds = v
                    .parse()
                    .ok()
                    .filter(|n| (1..=3600).contains(n))
                    .ok_or("Pilot duration must be 1-3600 seconds.")?
            }
            "--ttl-ms" => {
                o.ttl = v
                    .parse()
                    .ok()
                    .filter(|n| (1000..=30_000).contains(n))
                    .ok_or("Pilot TTL must be 1000-30000 ms.")?
            }
            "--max-drift-ppm" => {
                o.drift = v
                    .parse()
                    .ok()
                    .filter(|n| (1..=10_000).contains(n))
                    .ok_or("Pilot relative drift bound must be 1-10000 ppm.")?;
                drift = true
            }
            "--clock-granularity-ms" => {
                o.granularity = v
                    .parse()
                    .ok()
                    .filter(|n| (1..=10).contains(n))
                    .ok_or("Pilot granularity bound must be 1-10 ms.")?;
                gran = true
            }
            _ => return Err("Unknown pilot option."),
        }
    }
    no_clipboard::check(&o, consent)?;
    if !consent && !o.no_clipboard {
        return Err("Pilot requires --replace-clipboard consent on both endpoints.");
    }
    if !drift || !gran {
        return Err(
            "Pilot requires explicit --max-drift-ppm and --clock-granularity-ms assumptions.",
        );
    }
    if o.relay.is_some() {
        if o.stdio || o.host.is_some() || o.program.is_some() {
            return Err("Do not mix relay and SSH/stdio options.");
        }
        if o.group {
            if o.approved_pair
                || o.peer_name.is_some()
                || o.room.is_some()
                || o.side.is_some()
                || o.offer.is_some()
                || o.peer_offer.is_some()
            {
                return Err(
                    "A group session takes its peer from the group; remove approved-pair, peer name, room, side and offer options.",
                );
            }
            if o.identity_profile.is_none() {
                return Err("--group requires --identity-profile.");
            }
        } else if o.approved_pair {
            if o.room.is_some() || o.side.is_some() || o.offer.is_some() || o.peer_offer.is_some() {
                return Err(
                    "An approved-pair session derives room and side and uses no offers; remove those options.",
                );
            }
            if o.identity_profile.is_none() || o.peer_name.is_none() {
                return Err("--approved-pair requires --identity-profile and --peer-name.");
            }
        } else if o.room.is_none()
            || o.side.is_none()
            || o.offer.is_none()
            || o.peer_offer.is_none()
        {
            return Err("Relay pilot requires --room, --side, --offer and --peer-offer.");
        }
        if o.peer_name.is_some() && o.identity_profile.is_none() {
            return Err(
                "--peer-name requires --identity-profile; no unsigned or automatic enrollment fallback.",
            );
        }
        #[cfg(feature = "os-keyring")]
        if let Some(name) = &o.peer_name {
            crate::identity::validate_peer_name(name).map_err(|e| e.message())?;
        }
        if !o.approved_pair && !o.group && o.offer == o.peer_offer {
            return Err("Own and peer public offer paths must differ.");
        }
    } else {
        if o.status_json {
            return Err(
                "--status-json requires relay mode; SSH/stdio stdout is reserved for protocol frames.",
            );
        }
        if o.room.is_some()
            || o.side.is_some()
            || o.offer.is_some()
            || o.peer_offer.is_some()
            || o.relay_ca.is_some()
            || o.idle_file.is_some()
            || o.pause_file.is_some()
            || o.experimental_wayland
            || o.logind_idle
            || o.macos_session_idle
            || o.windows_session_idle
            || o.reconnect
            || o.identity_profile.is_some()
            || o.peer_name.is_some()
            || o.approved_pair
            || o.group
        {
            return Err("Relay options require --relay.");
        }
        if o.stdio {
            if o.host.is_some() || o.program.is_some() {
                return Err("Use either internal --stdio or --ssh with --remote-program.");
            }
        } else if o.host.is_none() || o.program.is_none() {
            return Err("Pilot requires --relay or --ssh with --remote-program.");
        }
    }
    if o.seconds * 1000 <= u64::from(o.ttl) + 1000 {
        return Err("Pilot duration must exceed its quiet period by at least one second.");
    }
    Ok(o)
}
fn session_config(o: &Options) -> engine::Config {
    let role = if o.group {
        "group"
    } else if o.relay.is_some() {
        if o.side == Some(Side::A) { "a" } else { "b" }
    } else if o.stdio {
        "remote"
    } else {
        "local"
    };
    engine::Config {
        role,
        seconds: Some(o.seconds),
        ttl: o.ttl,
        drift: o.drift,
        granularity: o.granularity,
        reconnect: o.reconnect,
        idle_file: o.idle_file.clone(),
        pause_file: o.pause_file.clone(),
        control: None,
        // `platform_options` has refused the gates of the other systems.
        session_idle: o.logind_idle || o.macos_session_idle || o.windows_session_idle,
        no_clipboard: o.no_clipboard,
        gnome: o.gnome,
        wall: WallClock::default(),
    }
}
fn quoted(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
fn ssh(o: &Options) -> std::result::Result<Child, &'static str> {
    let command = format!(
        "{} pilot --replace-clipboard --stdio --seconds {} --ttl-ms {} --max-drift-ppm {} --clock-granularity-ms {}",
        quoted(o.program.as_ref().unwrap()),
        o.seconds,
        o.ttl,
        o.drift,
        o.granularity
    );
    Command::new("ssh")
        .args([
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "ServerAliveInterval=5",
            "-o",
            "ServerAliveCountMax=2",
            "--",
            o.host.as_ref().unwrap(),
            &command,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(
            |_| "Could not launch SSH. Configure key authentication and trusted known_hosts first.",
        )
}
struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn save_offer(path: &Path, offer: &PublicOffer) -> std::result::Result<(), &'static str> {
    save_offer_bytes(path, &offer.to_wire())
}
fn save_offer_bytes(path: &Path, bytes: &[u8]) -> std::result::Result<(), &'static str> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(
            |_| "Public offer path must be new and writable; existing files are never replaced.",
        )?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| "Could not save public offer.")
}
fn wait_offer(path: &Path) -> std::result::Result<PublicOffer, &'static str> {
    PublicOffer::from_wire(&wait_offer_bytes(path, 32_777)?)
        .map_err(|_| "Peer public offer is invalid or oversized.")
}
/// Longest another program may keep the offer file to itself, as one copying it can.
const OFFER_BUSY_LIMIT: Duration = Duration::from_secs(5);
/// Windows `ERROR_SHARING_VIOLATION` and `ERROR_LOCK_VIOLATION` only.
fn offer_in_use(error: &std::io::Error) -> bool {
    cfg!(windows) && matches!(error.raw_os_error(), Some(32 | 33))
}
fn wait_offer_bytes(path: &Path, limit: usize) -> std::result::Result<Vec<u8>, &'static str> {
    const UNAVAILABLE: &str = "Peer public offer unavailable or wait expired.";
    let until = Instant::now() + Duration::from_secs(300);
    let mut in_use_since = None;
    loop {
        let error = match File::open(path) {
            Ok(file) => {
                if !file
                    .metadata()
                    .map_err(|_| "Could not inspect peer offer.")?
                    .is_file()
                {
                    return Err("Peer offer must be a regular file.");
                }
                let mut bytes = Vec::new();
                match file.take((limit + 1) as u64).read_to_end(&mut bytes) {
                    Ok(_) if bytes.len() > limit => {
                        return Err("Peer public offer is invalid or oversized.");
                    }
                    Ok(_) => return Ok(bytes),
                    Err(error) if offer_in_use(&error) => error,
                    Err(_) => return Err("Could not read peer offer."),
                }
            }
            Err(error) => error,
        };
        if offer_in_use(&error) {
            if in_use_since.get_or_insert_with(Instant::now).elapsed() >= OFFER_BUSY_LIMIT {
                return Err(UNAVAILABLE);
            }
        } else if error.kind() == std::io::ErrorKind::NotFound {
            in_use_since = None;
        } else {
            return Err(UNAVAILABLE);
        }
        if Instant::now() >= until {
            return Err(UNAVAILABLE);
        }
        thread::sleep(Duration::from_millis(100));
    }
}
// Expected fingerprint plus CRLF and one overflow byte; bounded in either mode.
fn confirm_peer(input: &mut impl BufRead, expected: &str) -> std::result::Result<(), &'static str> {
    let max_input = (expected.len() + 2 + 1) as u64;
    let mut text = String::new();
    input
        .take(max_input)
        .read_line(&mut text)
        .map_err(|_| "Could not read fingerprint confirmation.")?;
    if text.len() as u64 >= max_input || text.trim() != expected {
        return Err(
            "Peer fingerprint confirmation failed; no network pairing or clipboard access occurred.",
        );
    }
    Ok(())
}
// Error carries only enum variants, never backend messages, text or keys.
fn relay_session_error(error: Error) -> &'static str {
    match error {
        Error::Setup => {
            "Relay pilot stopped (Setup): check clipboard backend, local state and clock assumptions."
        }
        Error::Io => {
            "Relay pilot stopped (Io): transport or clipboard operation failed; check connectivity and desktop access."
        }
        Error::Authentication => {
            "Relay pilot stopped (Authentication): peer identity or signed session verification failed."
        }
        Error::Frame => {
            "Relay pilot stopped (Frame): invalid protocol frame, receipt or clock calibration."
        }
        Error::Worker => "Relay pilot stopped (Worker): a protocol worker failed.",
    }
}
fn persistent_signing(profile: &str) -> std::result::Result<SigningPeer, &'static str> {
    #[cfg(feature = "os-keyring")]
    {
        let identity = crate::identity::open_existing(profile).map_err(|e| e.message())?;
        SigningPeer::with_identity(identity)
            .map_err(|_| "Could not create a fresh application session.")
    }
    #[cfg(not(feature = "os-keyring"))]
    {
        let _ = profile;
        Err("--identity-profile requires the os-keyring feature; no ephemeral fallback.")
    }
}
fn named_peer(
    profile: &str,
    name: &str,
    owner: &crate::identity::DeviceIdentity,
) -> std::result::Result<[u8; 32], &'static str> {
    #[cfg(feature = "os-keyring")]
    {
        crate::identity::load_peer(profile, name, owner).map_err(|e| e.message())
    }
    #[cfg(not(feature = "os-keyring"))]
    {
        let _ = (profile, name, owner);
        Err("Named peers require the os-keyring feature; no automatic enrollment fallback.")
    }
}
/// Refuses to run beside a session of the other kind on the same profile: both would write the
/// same clipboard, each with an order of its own.
fn runtime_lock(profile: &str, group: bool) -> std::result::Result<File, &'static str> {
    #[cfg(feature = "os-keyring")]
    {
        use crate::freshness::StateError;
        let directory = crate::identity::profile_directory(profile).map_err(|e| e.message())?;
        crate::freshness::lock_runtime(&directory, group).map_err(|error| match error {
            StateError::Busy if group => "Another clipboard session already uses this profile.",
            StateError::Busy => "A group session already uses this profile.",
            _ => "The identity profile's session lock is unusable; nothing was started.",
        })
    }
    #[cfg(not(feature = "os-keyring"))]
    {
        let _ = (profile, group);
        Err("--identity-profile requires the os-keyring feature; no ephemeral fallback.")
    }
}
type GroupProfile = (Arc<group::Member>, SigningPeer, PeerState, File);
/// The other members of the profile's group, from the membership this device holds. Nothing is
/// asked, and there is no fallback to an approval. The file is the profile's runtime lock.
fn group_member(o: &Options) -> std::result::Result<GroupProfile, &'static str> {
    #[cfg(feature = "os-keyring")]
    {
        use crate::membership::{pending::LocalGroup, store::StoreError};
        let profile = o.identity_profile.as_deref().unwrap();
        let signing = persistent_signing(profile)?;
        let own = signing.public().key;
        let directory = crate::identity::profile_directory(profile).map_err(|e| e.message())?;
        let runtime = runtime_lock(profile, true)?;
        // Not the store itself: this also finishes a leave which was interrupted.
        let store = match LocalGroup::open(&directory, own) {
            Ok(LocalGroup::Member(store)) => store,
            Ok(_) => return Err(StoreError::NotInitialized.message()),
            Err(error) => return Err(error.message()),
        };
        let member = group::Member::new(signing.identity.clone(), store)?;
        let group = member.group();
        let members = member
            .standing()
            .map_err(|_| "The group membership could not be read.")?
            .peers;
        crate::membership::upgrade::continue_clock(
            &directory,
            own,
            group,
            members,
            WallClock::default().ceiling(),
        )
        .map_err(wire::state_message)?;
        let durable =
            PeerState::acquire_group(&directory, own, group.0).map_err(wire::state_message)?;
        eprintln!(
            "EXPERIMENTAL group session; own device: {}\nGroup: {}",
            signing.identity.id().fingerprint(),
            group.fingerprint(),
        );
        Ok((Arc::new(member), signing, durable, runtime))
    }
    #[cfg(not(feature = "os-keyring"))]
    {
        let _ = o;
        Err("Group sessions require the os-keyring feature.")
    }
}
/// Named peers keep counters and watermarks across restarts. Fails before an
/// offer is published if the state is lost, unusable or already in use.
fn durable_state(
    profile: &str,
    owner: [u8; 32],
    peer: [u8; 32],
) -> std::result::Result<PeerState, &'static str> {
    #[cfg(feature = "os-keyring")]
    {
        let directory = crate::identity::profile_directory(profile).map_err(|e| e.message())?;
        PeerState::acquire(&directory, owner, peer).map_err(wire::state_message)
    }
    #[cfg(not(feature = "os-keyring"))]
    {
        let _ = (profile, owner, peer);
        Err("Named peers require the os-keyring feature; no automatic enrollment fallback.")
    }
}
fn relay_pilot(o: &mut Options, status: &mut Reporter) -> std::result::Result<(), &'static str> {
    let token = AccessToken::from_env().map_err(|e| e.message())?;
    let outer =
        outbound::relay_roots(o.relay_ca.as_deref().map(Path::new)).map_err(|e| e.message())?;
    let (tls, enrollment) = if o.approved_pair {
        approved_pair(o)?
    } else {
        exchange_offers(o, status)?
    };
    status
        .state(StatusState::Connecting)
        .map_err(|_| "Pilot status output failed.")?;
    let config = Arc::new(Reconnector {
        tls,
        relay: Relay {
            url: o.relay.as_ref().unwrap().clone(),
            token,
            outer,
            window: RECONNECT_WINDOW,
            tcp_wait: RECONNECT_TCP_WAIT,
        },
        cancel: Arc::new(AtomicBool::new(false)),
    });
    let _cancel = config.cancel_on_drop();
    let (reader, writer, guard) = config.initial().map_err(|e| e.message())?;
    if o.approved_pair {
        eprintln!("SAVED PEER VERIFIED: inner TLS was authenticated by the approved device key.");
    }
    session(
        reader,
        writer,
        &session_config(o),
        Some(guard),
        o.reconnect.then_some(config),
        enrollment,
        status,
    )
    .map_err(relay_session_error)
}
/// Everything follows from the local identity and the saved approval. Nothing is
/// published, and no part of a failure falls back to offers or a prompt.
fn approved_pair(
    o: &mut Options,
) -> std::result::Result<(PeerTls, Option<Enrollment>), &'static str> {
    let (profile, name) = (
        o.identity_profile.as_deref().unwrap(),
        o.peer_name.as_deref().unwrap(),
    );
    let signing = persistent_signing(profile)?;
    let runtime = runtime_lock(profile, false)?;
    let key = named_peer(profile, name, &signing.identity)?;
    let pair = ApprovedPair::new(signing.identity.clone(), key).map_err(|_| NOT_ANOTHER_DEVICE)?;
    let durable = durable_state(profile, signing.public().key, key)?;
    o.side = Some(pair.side());
    eprintln!(
        "Approved pair selected; own device: {}\nApproved peer to meet: {}",
        signing.identity.id().fingerprint(),
        crate::identity::DeviceId::from_public_key(&key).fingerprint()
    );
    let enrollment = Enrollment {
        signing,
        peer: ExpectedPeer { key, session: None },
        durable: Some(durable),
        runtime: Some(runtime),
    };
    Ok((PeerTls::Approved(pair), Some(enrollment)))
}
fn exchange_offers(
    o: &Options,
    status: &mut Reporter,
) -> std::result::Result<(PeerTls, Option<Enrollment>), &'static str> {
    let identity = RelayIdentity::generate().map_err(|e| e.message())?;
    let offer = identity.public_offer();
    let (peer, enrollment) = if let Some(profile) = &o.identity_profile {
        let signing = persistent_signing(profile)?;
        let runtime = runtime_lock(profile, false)?;
        let pinned = o
            .peer_name
            .as_deref()
            .map(|name| named_peer(profile, name, &signing.identity))
            .transpose()?;
        let public = signing.public();
        let durable = pinned
            .map(|peer| durable_state(profile, public.key, peer))
            .transpose()?;
        let own = SignedRelayOffer::new(
            &signing.identity,
            public.session,
            o.room.unwrap(),
            o.side.unwrap(),
            &offer,
        )
        .map_err(|_| "Could not sign public transport offer.")?;
        save_offer_bytes(Path::new(o.offer.as_ref().unwrap()), own.to_wire())?;
        status
            .state(StatusState::WaitingForPeerOffer)
            .map_err(|_| "Pilot status output failed.")?;
        eprintln!(
            "Own PUBLIC signed offer saved. Device fingerprint: {}",
            own.device_id().fingerprint()
        );
        if pinned.is_some() {
            eprintln!(
                "Exchange fresh signed public offers; the selected local peer approval will be checked."
            );
        } else {
            eprintln!(
                "Exchange fresh signed public offers; compare device fingerprints independently on BOTH computers."
            );
        }
        let bytes = wait_offer_bytes(
            Path::new(o.peer_offer.as_ref().unwrap()),
            SignedRelayOffer::MAX_WIRE_BYTES,
        )?;
        let side = if o.side == Some(Side::A) {
            Side::B
        } else {
            Side::A
        };
        let peer = SignedRelayOffer::from_wire(&bytes, o.room.unwrap(), side)
            .map_err(|_| "Peer signed offer invalid: signature, room, role or format mismatch; no legacy fallback.")?;
        let fingerprint = peer.device_id().fingerprint();
        eprintln!("Received PUBLIC peer device: {fingerprint}");
        if let Some(expected) = pinned {
            if peer.public_key() != expected {
                return Err(
                    "Saved peer key differs from the signed offer; connection blocked. Trust was not replaced.",
                );
            }
            eprintln!(
                "SAVED PEER VERIFIED: device key matches the explicitly selected local approval."
            );
        } else {
            eprintln!(
                "Compare with the other computer's OWN DEVICE fingerprint through an independent trusted channel, then type that full fingerprint and press Enter:"
            );
            confirm_peer(&mut BufReader::new(std::io::stdin().lock()), &fingerprint)?;
        }
        let expected = ExpectedPeer {
            key: peer.public_key(),
            session: Some(peer.session()),
        };
        let enrollment = Enrollment {
            signing,
            peer: expected,
            durable,
            runtime: Some(runtime),
        };
        (peer.into_transport_offer(), Some(enrollment))
    } else {
        save_offer(Path::new(o.offer.as_ref().unwrap()), &offer)?;
        status
            .state(StatusState::WaitingForPeerOffer)
            .map_err(|_| "Pilot status output failed.")?;
        eprintln!(
            "Own PUBLIC offer saved. Fingerprint: {}",
            offer.fingerprint()
        );
        eprintln!(
            "Transfer only this public offer by your chosen channel; waiting up to five minutes for the peer offer."
        );
        let peer = wait_offer(Path::new(o.peer_offer.as_ref().unwrap()))?;
        eprintln!("Received PUBLIC peer offer: {}", peer.fingerprint());
        eprintln!(
            "Compare with the other computer's OWN fingerprint through an independent trusted channel, then type that full fingerprint and press Enter:"
        );
        confirm_peer(
            &mut BufReader::new(std::io::stdin().lock()),
            &peer.fingerprint(),
        )?;
        (peer, None)
    };
    let tls = PeerTls::Offers {
        identity,
        peer,
        room: o.room.unwrap(),
        side: o.side.unwrap(),
    };
    Ok((tls, enrollment))
}
// clipboard-rs emits unstructured stdout diagnostics on X11 ownership changes.
// A pilot exclusively owns this process: preserve its binary output pipe, then
// suppress dependency stdout so diagnostics can never corrupt protocol frames.
#[cfg(unix)]
fn protocol_stdout() -> std::result::Result<std::fs::File, &'static str> {
    // The descriptor is dynamically allocated at or above 3, not fixed to fd 3.
    // The clipboard backend is an in-process library, so it has no Child stdout to pipe.
    let output = rustix::io::fcntl_dupfd_cloexec(std::io::stdout(), 3)
        .map_err(|_| "Could not isolate pilot output.")?;
    let sink = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .map_err(|_| "Could not isolate pilot output.")?;
    rustix::stdio::dup2_stdout(&sink).map_err(|_| "Could not isolate pilot output.")?;
    Ok(output.into())
}
// The same isolation through the standard handle: keep the original pipe for
// status records and point this process's stdout at the null device.
#[cfg(windows)]
fn protocol_stdout() -> std::result::Result<std::fs::File, &'static str> {
    use std::os::windows::io::{AsHandle, AsRawHandle, IntoRawHandle};
    use windows_sys::Win32::System::Console::{STD_OUTPUT_HANDLE, SetStdHandle};
    let output = std::io::stdout()
        .as_handle()
        .try_clone_to_owned()
        .map_err(|_| "Could not isolate pilot output.")?;
    let sink = OpenOptions::new()
        .write(true)
        .open("NUL")
        .map_err(|_| "Could not isolate pilot output.")?;
    // SAFETY: the handle is open and writable, and stays open while it is the
    // standard output: it is released from its owner below and never closed.
    if unsafe { SetStdHandle(STD_OUTPUT_HANDLE, sink.as_raw_handle()) } == 0 {
        return Err("Could not isolate pilot output.");
    }
    let _ = sink.into_raw_handle();
    Ok(output.into())
}
#[cfg(not(any(unix, windows)))]
fn protocol_stdout() -> std::result::Result<std::fs::File, &'static str> {
    Err("The pilot supports Linux, macOS and Windows endpoints only.")
}
fn platform_options(o: &Options) -> std::result::Result<(), &'static str> {
    #[cfg(windows)]
    {
        if o.relay.is_none() {
            return Err(
                "SSH/stdio pilot modes require Linux or macOS endpoints; on Windows use --relay.",
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    if o.experimental_wayland {
        return Err("--experimental-wayland is a deprecated Linux option; remove it.");
    }
    #[cfg(not(target_os = "macos"))]
    if o.macos_session_idle {
        return Err("--macos-session-idle requires macOS; no fallback is enabled.");
    }
    #[cfg(not(windows))]
    if o.windows_session_idle {
        return Err("--windows-session-idle requires Windows; no fallback is enabled.");
    }
    #[cfg(not(target_os = "linux"))]
    if o.logind_idle {
        return Err("--logind-idle requires Linux with systemd-logind; no fallback is enabled.");
    }
    let _ = o;
    Ok(())
}
// Which clipboard this session has and whether it can be used; never its contents. True if it is
// that of GNOME, through the extension which the user has installed and enabled for this.
fn backend_options(o: &Options) -> std::result::Result<bool, &'static str> {
    #[cfg(target_os = "linux")]
    {
        if o.experimental_wayland {
            eprintln!(
                "DEPRECATED: --experimental-wayland / \"experimental_wayland\" has no effect; the desktop session selects its clipboard. Remove it."
            );
        }
        if crate::clipboard::wayland_selected() {
            if o.relay.is_none() {
                return Err("SSH/stdio pilot modes do not support Wayland; use --relay.");
            }
            return crate::watch::needs_gnome();
        }
    }
    let _ = o;
    Ok(false)
}
pub fn run(args: &[String]) -> std::result::Result<String, &'static str> {
    if matches!(args,[arg] if arg=="--help"||arg=="-h") {
        return Ok("Usage: our-clipboard pilot --config FILE --replace-clipboard\n       our-clipboard pilot config-check --file FILE\n       our-clipboard pilot preflight --file FILE\n       our-clipboard pilot pause --file FILE\n       our-clipboard pilot controls --file FILE\nOr: our-clipboard pilot --replace-clipboard --relay wss://HOST/our-clipboard/v1 --room HEX --side a|b --offer FILE --peer-offer FILE --max-drift-ppm N --clock-granularity-ms N\nOr: our-clipboard pilot --replace-clipboard --approved-pair --relay wss://HOST/our-clipboard/v1 --identity-profile PROFILE --peer-name NAME --max-drift-ppm N --clock-granularity-ms N\nOr: our-clipboard pilot --replace-clipboard --ssh USER@HOST --remote-program /absolute/binary --max-drift-ppm N --clock-granularity-ms N [--seconds 300] [--ttl-ms 30000]\n\nIn a Linux Wayland session, relay mode uses the compositor's data-control protocol, or on GNOME this project's Shell extension if you have enabled it (no XWayland fallback); see docs/WAYLAND-PILOT.md. Optional --status-json emits versioned content-free JSON Lines on stdout in relay mode; human diagnostics remain on stderr. See docs/PILOT-STATUS.md. Optional --identity-profile PROFILE uses an explicitly initialized system-store identity to sign fresh offers; BOTH sides must use signed mode and confirm device fingerprints. Optional --peer-name NAME selects an existing local peer approval and verifies the signed offer without a prompt; requires --identity-profile. Missing/corrupt/changed trust stops, never enrolls or replaces. Optional --approved-pair, with both of these and instead of --room/--side/--offer/--peer-offer, authenticates the inner TLS session directly with the two approved device keys, without any offer exchange or fallback; BOTH sides must select it. Optional --reconnect retries transport loss within the same live authenticated session, without renewing TTL. Relay mode requires OUR_CLIPBOARD_RELAY_TOKEN and independent public-offer fingerprint confirmation, with no SSH or listener on either client. Optional --macos-session-idle observes the macOS caller/console state (experimental registry schema; unknown/stale means Idle). Optional --logind-idle observes the Linux logind session, X11 or Wayland (unknown/stale means Idle). Optional --windows-session-idle observes the lock state of the own Windows session (experimental; unknown/stale means Idle). Optional --idle-file FILE pauses while the marker exists; metadata errors stop the pilot. This injects Idle state, not automatic screen-lock detection. Optional --pause-file FILE ends the session and discards pending text when present; resuming requires fresh pilots (and offers, if used). SSH mode requires an existing trusted SSH connection. Wait for both READY statuses. Linux/macOS supervised testing; see docs/OUTBOUND-PILOT.md (relay) or docs/PILOT.md (SSH). Windows supports only the relay pilot and detects a lock only with --windows-session-idle; see docs/WINDOWS-PILOT.md.".into());
    }
    if let Some(result) = controls::command(args) {
        return result;
    }
    if let Some(result) = preflight::command(args) {
        return result;
    }
    if let Some(result) = config::check_command(args) {
        return result;
    }
    let expanded = config::expand(args)?;
    let mut o = options(expanded.as_deref().unwrap_or(args))?;
    if o.group {
        return Err(CLIENT_ONLY);
    }
    platform_options(&o)?;
    if idle_requested(o.pause_file.as_deref())
        .map_err(|_| "Pause marker unavailable; pilot not started.")?
    {
        if o.status_json {
            let mut status = Reporter::new(Some(protocol_stdout()?));
            status
                .state(StatusState::Paused)
                .map_err(|_| "Pilot status output failed.")?;
            return Ok(String::new());
        }
        return Ok(
            "PAUSED: pilot not started; remove the marker before creating a fresh session.".into(),
        );
    }
    o.gnome = backend_options(&o)?;

    if o.stdio && (std::io::stdin().is_terminal() || std::io::stdout().is_terminal()) {
        return Err("Internal pilot --stdio requires a pipe, never a terminal.");
    }
    let output = protocol_stdout()?;
    if o.relay.is_some() {
        #[cfg(windows)]
        if !o.windows_session_idle {
            eprintln!(
                "WINDOWS: screen lock and session changes are NOT detected without --windows-session-idle. Supervise this pilot and end it before leaving the computer."
            );
        }
        let mut status = Reporter::new(if o.status_json { Some(output) } else { None });
        status
            .state(StatusState::Starting)
            .map_err(|_| "Pilot status output failed.")?;
        let result = relay_pilot(&mut o, &mut status);
        status
            .finish(result.is_ok())
            .map_err(|_| "Pilot status output failed.")?;
        result?;
        return Ok(String::new());
    }
    let mut status = Reporter::new(None);
    let result = if o.stdio {
        let config = session_config(&o);
        session(
            std::io::stdin(),
            output,
            &config,
            None,
            None,
            None,
            &mut status,
        )
    } else {
        drop(output);
        let mut child = ChildGuard(ssh(&o)?);
        let input = child.0.stdout.take().ok_or("SSH output unavailable.")?;
        let output = child.0.stdin.take().ok_or("SSH input unavailable.")?;
        session(
            input,
            output,
            &session_config(&o),
            None,
            None,
            None,
            &mut status,
        )
    };
    result.map_err(|_|"Pilot stopped: transport, clock or clipboard operation failed; content and keys are omitted.")?;
    Ok(String::new())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn consent_explicit_bounds_and_role_are_required() {
        for args in [
            vec![],
            vec!["--replace-clipboard", "--stdio"],
            vec![
                "--replace-clipboard",
                "--ssh",
                "-ProxyCommand=evil",
                "--remote-program",
                "/bin/true",
                "--max-drift-ppm",
                "1000",
                "--clock-granularity-ms",
                "1",
            ],
        ] {
            assert!(options(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>()).is_err());
        }
    }
    #[test]
    fn remote_paths_are_shell_quoted() {
        assert_eq!(quoted("/a b/it's"), "'/a b/it'\\''s'");
    }
}

#[cfg(test)]
mod relay_tests {
    use super::*;
    #[test]
    fn idle_marker_is_content_free_and_errors_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("paused");
        let name = path.to_str().unwrap();
        assert_eq!(idle_requested(None), Ok(false));
        assert_eq!(
            idle_requested(dir.path().join("missing/marker").to_str()),
            Err(Error::Worker)
        );
        assert_eq!(idle_requested(Some(name)), Ok(false));
        std::fs::write(&path, []).unwrap();
        assert_eq!(idle_requested(Some(name)), Ok(true));
        let invalid = path.join("child");
        assert_eq!(idle_requested(invalid.to_str()), Err(Error::Worker));
        #[cfg(unix)]
        {
            let link = dir.path().join("dangling");
            std::os::unix::fs::symlink(dir.path().join("missing"), &link).unwrap();
            assert_eq!(idle_requested(link.to_str()), Ok(true));
        }
    }
    #[cfg(windows)]
    #[test]
    fn idle_marker_removed_while_polled_is_no_error() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("paused");
        let name = path.to_str().unwrap();
        let done = AtomicBool::new(false);
        let (mut present, mut absent, mut errors) = (0u64, 0u64, 0u64);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let end = Instant::now() + Duration::from_secs(3);
                while Instant::now() < end {
                    // Either may fail while the previous entry is going away.
                    let _ = std::fs::write(&path, []);
                    let _ = std::fs::remove_file(&path);
                }
                done.store(true, Ordering::Relaxed);
            });
            while !done.load(Ordering::Relaxed) {
                match idle_requested(Some(name)) {
                    Ok(true) => present += 1,
                    Ok(false) => absent += 1,
                    Err(_) => errors += 1,
                }
            }
        });
        assert_eq!(errors, 0, "present {present}, absent {absent}");
        // The entry did come and go under the polls.
        assert!(
            present > 0 && absent > 0,
            "present {present}, absent {absent}"
        );
    }
    #[test]
    fn relay_requires_complete_role_and_never_mixes_with_ssh() {
        let base = [
            "--replace-clipboard",
            "--relay",
            "wss://relay.example/our-clipboard/v1",
            "--room",
            &"1".repeat(64),
            "--side",
            "a",
            "--offer",
            "own.offer",
            "--peer-offer",
            "peer.offer",
            "--max-drift-ppm",
            "1000",
            "--clock-granularity-ms",
            "1",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
        assert!(options(&base).is_ok());
        let mut structured = base.clone();
        structured.push("--status-json".into());
        assert!(options(&structured).is_ok_and(|o| o.status_json));
        structured.push("--status-json".into());
        assert!(options(&structured).is_err());
        let mut native_wayland = base.clone();
        native_wayland.push("--experimental-wayland".into());
        assert!(options(&native_wayland).is_ok_and(|o| o.experimental_wayland));
        let mut signed = base.clone();
        signed.extend(["--identity-profile".into(), "workstation".into()]);
        assert!(
            options(&signed).is_ok_and(|o| o.identity_profile.as_deref() == Some("workstation"))
        );
        let mut named = signed.clone();
        named.extend(["--peer-name".into(), "remote".into()]);
        assert!(options(&named).is_ok());
        let mut mixed_pair = named.clone();
        mixed_pair.push("--approved-pair".into());
        assert!(options(&mixed_pair).is_err());
        // The same named run without --room, --side and both offers.
        let mut pair = mixed_pair.clone();
        pair.drain(3..11);
        assert!(options(&pair).is_ok_and(|o| o.approved_pair));
        for option in [
            "--replace-clipboard",
            "--relay",
            "--identity-profile",
            "--peer-name",
        ] {
            let mut incomplete = pair.clone();
            let at = incomplete.iter().position(|s| s == option).unwrap();
            let values = if option == "--replace-clipboard" {
                1
            } else {
                2
            };
            incomplete.drain(at..at + values);
            assert!(options(&incomplete).is_err(), "accepted without {option}");
        }
        // A group names no peer, and is refused by the pilot itself.
        let mut grouped = pair.clone();
        grouped.retain(|s| s != "--approved-pair" && s != "--peer-name" && s != "remote");
        grouped.push("--group".into());
        assert!(options(&grouped).is_ok_and(|o| o.group && !o.approved_pair));
        assert_eq!(run(&grouped).unwrap_err(), CLIENT_ONLY);
        for extra in [
            &["--approved-pair"][..],
            &["--peer-name", "remote"],
            &["--side", "a"],
            &["--offer", "own.offer"],
        ] {
            let mut mixed = grouped.clone();
            mixed.extend(extra.iter().map(|s| s.to_string()));
            assert!(options(&mixed).is_err(), "accepted {extra:?}");
        }
        grouped.retain(|s| s != "--identity-profile" && s != "workstation");
        assert!(options(&grouped).is_err());
        let mut missing_identity = base.clone();
        missing_identity.extend(["--peer-name".into(), "remote".into()]);
        assert!(options(&missing_identity).is_err());
        let mut ssh_named = [
            "--replace-clipboard",
            "--ssh",
            "user@example",
            "--remote-program",
            "/bin/true",
            "--max-drift-ppm",
            "1000",
            "--clock-granularity-ms",
            "1",
        ]
        .map(str::to_string)
        .to_vec();
        assert!(options(&ssh_named).is_ok());
        let mut structured_ssh = ssh_named.clone();
        structured_ssh.push("--status-json".into());
        assert!(options(&structured_ssh).is_err());
        let mut wayland_ssh = ssh_named.clone();
        wayland_ssh.push("--experimental-wayland".into());
        assert!(options(&wayland_ssh).is_err());
        let mut ssh_pair = ssh_named.clone();
        ssh_pair.push("--approved-pair".into());
        assert!(options(&ssh_pair).is_err());
        ssh_named.extend(["--peer-name".into(), "remote".into()]);
        assert!(options(&ssh_named).is_err());
        let ssh_signed = [
            "--replace-clipboard",
            "--stdio",
            "--identity-profile",
            "workstation",
            "--max-drift-ppm",
            "1000",
            "--clock-granularity-ms",
            "1",
        ]
        .map(str::to_string);
        assert!(options(&ssh_signed).is_err());
        let mut mixed = base.clone();
        mixed.extend(["--stdio".into()]);
        assert!(options(&mixed).is_err());
        let mut same = base.clone();
        same[10] = "own.offer".into();
        assert!(options(&same).is_err());
        let mut plaintext = base;
        plaintext[2] = "ws://relay.example/our-clipboard/v1".into();
        assert!(options(&plaintext).is_err());
    }
    #[test]
    fn independent_fingerprint_confirmation_is_exact_and_bounded() {
        let expected = RelayIdentity::generate()
            .unwrap()
            .public_offer()
            .fingerprint();
        assert!(
            confirm_peer(
                &mut std::io::Cursor::new(format!("{expected}\n")),
                &expected
            )
            .is_ok()
        );
        assert!(
            confirm_peer(
                &mut std::io::Cursor::new(format!("{expected}\r\n")),
                &expected
            )
            .is_ok()
        );
        for wrong in [
            "yes".to_string(),
            "0".repeat(1000),
            String::new(),
            format!("{expected}{}junk", " ".repeat(100)),
        ] {
            assert!(confirm_peer(&mut std::io::Cursor::new(wrong), &expected).is_err());
        }
    }
    #[test]
    fn relay_errors_preserve_the_safe_protocol_variant() {
        for (error, name) in [
            (Error::Setup, "Setup"),
            (Error::Io, "Io"),
            (Error::Authentication, "Authentication"),
            (Error::Frame, "Frame"),
            (Error::Worker, "Worker"),
        ] {
            assert!(relay_session_error(error).contains(&format!("({name})")));
        }
    }
    #[test]
    fn device_fingerprint_confirmation_accepts_full_width_and_rejects_truncation() {
        let expected = crate::identity::DeviceIdentity::generate()
            .unwrap()
            .id()
            .fingerprint();
        for ending in ["\n", "\r\n"] {
            assert!(
                confirm_peer(
                    &mut std::io::Cursor::new(format!("{expected}{ending}")),
                    &expected
                )
                .is_ok()
            );
        }
        for text in [
            expected[..expected.len() - 1].to_owned(),
            format!("{expected}x"),
            format!("{expected}   "),
        ] {
            assert!(confirm_peer(&mut std::io::Cursor::new(text), &expected).is_err());
        }
    }
    #[test]
    fn public_offer_output_never_replaces_existing_files() {
        let directory = tempfile::tempdir().unwrap();
        let offer = RelayIdentity::generate().unwrap().public_offer();
        let path = directory.path().join("public.offer");
        save_offer(&path, &offer).unwrap();
        assert!(save_offer(&path, &offer).is_err());
        assert_eq!(
            wait_offer(&path).unwrap().fingerprint(),
            offer.fingerprint()
        );
    }

    #[cfg(windows)]
    #[test]
    fn an_offer_file_held_for_a_moment_is_read_afterwards_and_not_for_ever() {
        use std::os::windows::fs::OpenOptionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("offer");
        std::fs::write(&path, b"synthetic offer").unwrap();
        let exclusive = || {
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&path)
                .unwrap()
        };
        let held = exclusive();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            drop(held);
        });
        assert_eq!(wait_offer_bytes(&path, 100).unwrap(), b"synthetic offer");
        release.join().unwrap();
        let held = exclusive();
        let started = Instant::now();
        assert!(wait_offer_bytes(&path, 100).is_err());
        assert!(started.elapsed() >= OFFER_BUSY_LIMIT);
        assert!(started.elapsed() < OFFER_BUSY_LIMIT * 3);
        drop(held);
    }
}
