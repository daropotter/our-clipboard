//! What a long-running runner needs from the pilot: saved trust and relay
//! settings, cancellable first-contact attempts and the same session engine.
//! No protocol type leaves this module.
use super::link::{Attempt, Link, Relay};
pub(crate) use super::link::{Failure, LinkId, Supervision};
pub(crate) use super::status::State;
use super::*;
use crate::client::control::Control;

/// Options from a launch file, without clipboard consent.
pub(crate) fn launch_options(path: &Path) -> std::result::Result<Vec<String>, &'static str> {
    config::load(path)
}
/// The original stdout, for the status records of all sessions of one client. The process has it
/// only until the first of them, see [`protocol_stdout`].
#[derive(Default)]
pub(crate) struct Output(Option<File>);
impl Output {
    fn isolated(&mut self) -> std::result::Result<File, &'static str> {
        let output = match self.0.take() {
            Some(output) => output,
            None => protocol_stdout()?,
        };
        self.0.insert(output).try_clone().map_err(|_| OUTPUT)
    }
}
/// The first authenticated link to the approved peer.
pub(crate) struct Contact(Link);
/// A first-contact attempt on its own thread.
pub(crate) struct Dialing(Attempt, WallClock);
impl Dialing {
    pub fn joined(&self) -> bool {
        self.0.joined.load(std::sync::atomic::Ordering::Relaxed)
    }
    pub fn outcome(&self) -> Option<std::result::Result<Contact, Failure>> {
        match self.0.result.try_recv() {
            Ok(outcome) => Some(
                outcome
                    .and_then(|link| link.check_date(&self.1))
                    .map(Contact),
            ),
            Err(mpsc::TryRecvError::Disconnected) => Some(Err(Failure::Transport)),
            Err(mpsc::TryRecvError::Empty) => None,
        }
    }
}

/// Whom a run connects to.
enum Peers {
    /// One approved peer. Dropping this cancels outstanding network setup.
    Pair(Arc<Reconnector>, ExpectedPeer, link::Cancel),
    /// Every other member of a group.
    Group(group::Roster),
}
/// The status records of a run which is over.
pub(crate) struct Finished(Reporter);
impl Finished {
    /// Stop ended the client. A run which was paused has not said so yet; otherwise this changes
    /// nothing.
    pub fn stopped(&mut self) -> std::result::Result<(), &'static str> {
        self.0.state(StatusState::Ended).map_err(|_| OUTPUT)
    }
}
/// A run which has not met its peer or peers yet.
pub(crate) struct Host {
    session: engine::Config,
    signing: SigningPeer,
    durable: Option<PeerState>,
    peers: Peers,
    /// See [`Enrollment::runtime`].
    _runtime: Option<File>,
    status: Reporter,
    stored_token: bool,
    announced_beyond: bool,
}
const TOKEN_VARIABLE: &str = "OUR_CLIPBOARD_RELAY_TOKEN";
impl Host {
    /// `args` are pilot options for an approved pair or a group, consent included;
    /// `remembered_consent` means that consent is the saved one, still unverified.
    /// Returns None when a Pause marker prevents the run.
    pub fn open(
        args: &[String],
        window: Duration,
        tcp_wait: Duration,
        remembered_consent: bool,
        control: &Control,
        output: &mut Output,
    ) -> std::result::Result<Option<Self>, &'static str> {
        let mut o = options(args)?;
        if !o.approved_pair && !o.group {
            return Err("The client needs an approved pair or a group.");
        }
        platform_options(&o)?;
        // Nobody watches a client which keeps running, so where its gate has
        // been built for it, it is not left optional. It protects the clipboard and nothing else.
        if cfg!(windows) && no_clipboard::needs_gate(&o) {
            return Err(NEEDS_GATE);
        }
        if pause_marker(o.pause_file.as_deref())? {
            if o.status_json {
                Reporter::new(Some(output.isolated()?))
                    .state(StatusState::Paused)
                    .map_err(|_| OUTPUT)?;
            }
            return Ok(None);
        }
        if !o.no_clipboard {
            o.gnome = backend_options(&o)?;
        }
        let output = output.isolated()?;
        let mut status = Reporter::new(o.status_json.then_some(output)).with_control(control);
        status.state(StatusState::Starting).map_err(|_| OUTPUT)?;
        let loaded = (|| {
            let profile = o.identity_profile.clone().unwrap_or_default();
            let url = o.relay.clone().unwrap_or_default();
            // The environment overrides the store, and without saved settings
            // the store is not asked.
            let from_environment = || AccessToken::from_env().map_err(|e| e.message());
            let environment = if std::env::var_os(TOKEN_VARIABLE).is_some()
                || !crate::client::has_saved_relay(&profile)
            {
                Some(from_environment()?)
            } else {
                None
            };
            let outer = outbound::relay_roots(o.relay_ca.as_deref().map(Path::new))
                .map_err(|e| e.message())?;
            let (selected, signing, durable, runtime) = if o.group {
                let (member, signing, durable, runtime) = group_member(&o)?;
                (Err(member), signing, Some(durable), Some(runtime))
            } else {
                let (tls, enrollment) = approved_pair(&mut o)?;
                let Enrollment {
                    signing,
                    peer,
                    durable,
                    runtime,
                } = enrollment.ok_or("The client needs an approved pair or a group.")?;
                (Ok((tls, peer)), signing, durable, runtime)
            };
            let owner = signing.public().key;
            if remembered_consent {
                crate::client::verify_consent(&profile, &owner)?;
                eprintln!(
                    "Clipboard replacement: using the consent remembered for this profile (`client consent revoke` withdraws it)."
                );
            }
            let (token, stored) = match environment {
                Some(token) => (token, false),
                None => match crate::client::stored_token(&profile, &owner, &url)? {
                    Some(token) => {
                        eprintln!("Relay token: read from the credential store.");
                        (token, true)
                    }
                    None => (from_environment()?, false),
                },
            };
            let relay = Relay {
                url,
                token,
                outer,
                window,
                tcp_wait,
            };
            let peers = match selected {
                Ok((tls, peer)) => Peers::pair(tls, relay, peer),
                Err(member) => Peers::Group(
                    group::Roster::new(member, Some(relay))
                        .map_err(|_| "The group membership could not be read.")?,
                ),
            };
            Ok::<_, &'static str>((stored, peers, signing, durable, runtime))
        })();
        let (stored_token, peers, signing, durable, _runtime) = match loaded {
            Ok(loaded) => loaded,
            Err(message) => {
                status.finish(false).map_err(|_| OUTPUT)?;
                return Err(message);
            }
        };
        let mut session = session_config(&o);
        session.seconds = None;
        session.control = Some(control.clone());
        Ok(Some(Self {
            session,
            signing,
            durable,
            peers,
            _runtime,
            status,
            stored_token,
            announced_beyond: false,
        }))
    }
    pub fn stored_token(&self) -> bool {
        self.stored_token
    }
    pub fn is_group(&self) -> bool {
        matches!(self.peers, Peers::Group(_))
    }
    pub fn role(&self) -> &'static str {
        self.session.role
    }
    /// The final state, once a Pause marker or a command has to end this run.
    pub fn interruption(&self) -> std::result::Result<Option<State>, &'static str> {
        self.session.interruption().map_err(|_| MARKER)
    }
    pub fn report(
        &mut self,
        state: State,
        retry_in_ms: Option<u64>,
    ) -> std::result::Result<(), &'static str> {
        self.status.retrying(state, retry_in_ms).map_err(|_| OUTPUT)
    }
    /// Terminal status record after a failure or Pause.
    pub fn finish(&mut self, success: bool) -> std::result::Result<(), &'static str> {
        self.status.finish(success).map_err(|_| OUTPUT)
    }
    /// None for a group, whose session makes all connections itself.
    pub fn dial(&mut self) -> Option<Dialing> {
        engine::check_stored_clock(self.durable.as_mut(), &self.session, &mut self.status).ok()?;
        let Peers::Pair(relay, peer, _) = &self.peers else {
            return None;
        };
        let watermark = self.durable.as_ref().map_or(0, PeerState::watermark);
        let attempt = relay.spawn(
            self.signing.public(),
            self.session.ttl,
            Arc::new(std::sync::atomic::AtomicU64::new(watermark)),
            *peer,
            None,
            relay.relay.window,
        );
        Some(Dialing(attempt, self.session.wall.clone()))
    }
    /// An attempt has failed. The status also names a reason which its states cannot.
    pub fn explain(&mut self, failure: Failure) -> std::result::Result<(), &'static str> {
        if failure == Failure::ClockBeyondDate && !self.announced_beyond {
            self.announced_beyond = true;
            engine::say_beyond_date(self.session.role, None, &mut self.status)
                .map_err(|_| OUTPUT)?;
        }
        Ok(())
    }
    /// End a run which never got as far as a session.
    pub fn finished(self) -> Finished {
        Finished(self.status)
    }
    /// Run the session until Pause or a failure which the policy does not retry. A pair needs its
    /// first contact; a group makes its own.
    pub fn run(
        mut self,
        contact: Option<Contact>,
        supervision: &mut dyn Supervision,
    ) -> std::result::Result<Finished, &'static str> {
        let (signing, durable, status) = (self.signing, self.durable, &mut self.status);
        let store = match &self.peers {
            Peers::Group(roster) => roster.member.closed(),
            Peers::Pair(..) => std::sync::Weak::new(),
        };
        let result = match (self.peers, contact) {
            (Peers::Group(roster), None) => {
                engine::run_group(roster, signing, durable, &self.session, supervision, status)
            }
            (Peers::Pair(relay, _, _cancel), Some(Contact(link))) => {
                eprintln!(
                    "SAVED PEER VERIFIED: inner TLS was authenticated by the approved device key."
                );
                engine::run_linked(
                    link,
                    signing,
                    durable,
                    &self.session,
                    Some(relay),
                    supervision,
                    status,
                )
            }
            _ => Err(Error::Setup),
        };
        self.status.finish(result.is_ok()).map_err(|_| OUTPUT)?;
        // Cancelled attempts end on their own threads, within their own limits, and until then hold
        // the membership store. The next session of this client has to open it.
        let paused = || {
            let control = self.session.control.as_ref();
            control.and_then(Control::interruption) == Some(State::Paused)
                && pause_marker(self.session.pause_file.as_deref()) == Ok(false)
        };
        while result.is_ok() && store.strong_count() > 0 && paused() {
            thread::sleep(Duration::from_millis(10));
        }
        result.map_err(client_error)?;
        Ok(Finished(self.status))
    }
}
impl Peers {
    fn pair(tls: PeerTls, relay: Relay, peer: ExpectedPeer) -> Self {
        let relay = Arc::new(Reconnector {
            tls,
            relay,
            cancel: Arc::new(AtomicBool::new(false)),
        });
        let cancel = relay.cancel_on_drop();
        Self::Pair(relay, peer, cancel)
    }
}
/// A host with a test identity and no credential store. The Idle marker must
/// exist, so that no native clipboard is ever opened.
#[cfg(test)]
pub(crate) struct TestHost<'a> {
    pub url: &'a str,
    pub token: &'a str,
    pub relay_ca: &'a Path,
    pub seed: u8,
    pub peer_seed: u8,
    pub window: Duration,
    pub idle_file: &'a Path,
    pub pause_file: &'a Path,
    /// Must exist; the sessions of one client append to it.
    pub status: &'a Path,
    pub control: &'a Control,
    /// The device's group, instead of an approval of `peer_seed`.
    pub store: Option<crate::membership::store::MembershipStore>,
}
#[cfg(test)]
impl TestHost<'_> {
    pub fn open(self) -> Host {
        use crate::identity::DeviceIdentity;
        assert!(self.idle_file.exists(), "the test would open a clipboard");
        let signing =
            SigningPeer::with_identity(DeviceIdentity::from_test_seed(self.seed)).unwrap();
        let identity = signing.identity.clone();
        let relay = Relay {
            url: self.url.into(),
            token: AccessToken::from_bytes_for_test(self.token.as_bytes()),
            outer: outbound::relay_roots(Some(self.relay_ca)).unwrap(),
            window: self.window,
            tcp_wait: Duration::from_secs(5),
        };
        let (role, peers) = match self.store {
            Some(store) => {
                let member = Arc::new(group::Member::new(identity, store).unwrap());
                let roster = group::Roster::new(member, Some(relay)).unwrap();
                ("group", Peers::Group(roster))
            }
            None => {
                let key = DeviceIdentity::from_test_seed(self.peer_seed).public_key();
                let pair = ApprovedPair::new(identity, key).unwrap();
                let role = if pair.side() == Side::A { "a" } else { "b" };
                let peer = ExpectedPeer { key, session: None };
                (role, Peers::pair(PeerTls::Approved(pair), relay, peer))
            }
        };
        let pause = self.pause_file.to_str().unwrap().to_owned();
        let session = engine::Config {
            role,
            seconds: None,
            ttl: 1000,
            drift: 1000,
            granularity: 1,
            reconnect: true,
            idle_file: Some(self.idle_file.to_str().unwrap().into()),
            pause_file: Some(pause),
            control: Some(self.control.clone()),
            session_idle: false,
            no_clipboard: false,
            gnome: false,
            wall: WallClock::at(1_800_000_000_000),
        };
        Host {
            session,
            signing,
            durable: None,
            peers,
            _runtime: None,
            status: Reporter::new(Some(
                File::options().append(true).open(self.status).unwrap(),
            ))
            .with_control(self.control),
            stored_token: false,
            announced_beyond: false,
        }
    }
}
const MARKER: &str = "Pause marker unavailable; client stopped.";
const OUTPUT: &str = "Client status output failed.";
const NEEDS_GATE: &str = "On Windows the client needs --windows-session-idle (launch file: \"windows_session_idle\": true), so that it stays Idle while the computer is locked. See docs/WINDOWS-PILOT.md.";
pub(crate) fn pause_marker(path: Option<&str>) -> std::result::Result<bool, &'static str> {
    idle_requested(path).map_err(|_| MARKER)
}
// Enum variants only, never backend messages, text or keys.
fn client_error(error: Error) -> &'static str {
    match error {
        Error::Setup => {
            "Client stopped (Setup): check clipboard backend, local state and clock assumptions."
        }
        Error::Io => {
            "Client stopped (Io): clipboard or status operation failed; check desktop access."
        }
        Error::Authentication => {
            "Client stopped (Authentication): peer identity or signed session verification failed."
        }
        Error::Frame => {
            "Client stopped (Frame): invalid protocol frame, receipt or clock calibration."
        }
        Error::Worker => "Client stopped (Worker): a protocol or clipboard worker failed.",
    }
}
