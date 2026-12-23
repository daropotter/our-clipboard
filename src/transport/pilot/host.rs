//! What a long-running runner needs from the pilot: saved trust and relay
//! settings, cancellable first-contact attempts and the same session engine.
//! No protocol type leaves this module.
use super::link::{Attempt, Link, Relay};
pub(crate) use super::link::{Failure, LinkId, Supervision};
pub(crate) use super::status::State;
use super::*;

/// Options from a launch file, without clipboard consent.
pub(crate) fn launch_options(path: &Path) -> std::result::Result<Vec<String>, &'static str> {
    config::load(path)
}
/// The first authenticated link to the approved peer.
pub(crate) struct Contact(Link);
/// A first-contact attempt on its own thread.
pub(crate) struct Dialing(Attempt);
impl Dialing {
    pub fn joined(&self) -> bool {
        self.0.joined.load(std::sync::atomic::Ordering::Relaxed)
    }
    pub fn outcome(&self) -> Option<std::result::Result<Contact, Failure>> {
        match self.0.result.try_recv() {
            Ok(outcome) => Some(outcome.map(Contact)),
            Err(mpsc::TryRecvError::Disconnected) => Some(Err(Failure::Transport)),
            Err(mpsc::TryRecvError::Empty) => None,
        }
    }
}

/// An approved-pair run which has not met its peer yet. Dropping it cancels
/// outstanding network setup.
pub(crate) struct Host {
    session: engine::Config,
    enrollment: Enrollment,
    relay: Arc<Reconnector>,
    _cancel: link::Cancel,
    status: Reporter,
    pause_file: Option<String>,
    stored_token: bool,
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
    ) -> std::result::Result<Option<Self>, &'static str> {
        let mut o = options(args)?;
        if !o.approved_pair && !o.group {
            return Err("The client needs an approved pair or a group.");
        }
        platform_options(&o)?;
        if paused(o.pause_file.as_deref())? {
            if o.status_json {
                Reporter::new(Some(protocol_stdout()?))
                    .state(StatusState::Paused)
                    .map_err(|_| OUTPUT)?;
            }
            return Ok(None);
        }
        backend_options(&o)?;
        let output = protocol_stdout()?;
        let mut status = Reporter::new(o.status_json.then_some(output));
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
            let (tls, enrollment) = if o.group {
                group_member(&mut o)?
            } else {
                approved_pair(&mut o)?
            };
            let enrollment = enrollment.ok_or("The client needs an approved pair or a group.")?;
            let owner = enrollment.signing.public().key;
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
            Ok::<_, &'static str>((token, stored, outer, tls, enrollment))
        })();
        let (token, stored_token, outer, tls, enrollment) = match loaded {
            Ok(loaded) => loaded,
            Err(message) => {
                status.finish(false).map_err(|_| OUTPUT)?;
                return Err(message);
            }
        };
        let relay = Arc::new(Reconnector {
            tls,
            relay: Relay {
                url: o.relay.clone().unwrap_or_default(),
                token,
                outer,
                window,
                tcp_wait,
            },
            cancel: Arc::new(AtomicBool::new(false)),
        });
        let mut session = session_config(&o);
        session.seconds = None;
        Ok(Some(Self {
            session,
            _cancel: relay.cancel_on_drop(),
            relay,
            enrollment,
            status,
            pause_file: o.pause_file,
            stored_token,
        }))
    }
    pub fn stored_token(&self) -> bool {
        self.stored_token
    }
    pub fn role(&self) -> &'static str {
        self.session.role
    }
    pub fn paused(&self) -> std::result::Result<bool, &'static str> {
        paused(self.pause_file.as_deref())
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
    pub fn dial(&self) -> Dialing {
        let window = self.relay.relay.window;
        Dialing(
            self.relay.spawn(
                self.enrollment.signing.public(),
                self.session.ttl,
                Arc::new(std::sync::atomic::AtomicU64::new(
                    self.enrollment
                        .durable
                        .as_ref()
                        .map_or(0, PeerState::watermark),
                )),
                self.enrollment.peer,
                None,
                window,
            ),
        )
    }
    /// Run the session until Pause or a failure which the policy does not retry.
    pub fn run(
        mut self,
        contact: Contact,
        supervision: &mut dyn Supervision,
    ) -> std::result::Result<(), &'static str> {
        eprintln!(
            "{}",
            if matches!(self.relay.tls, PeerTls::Group(_)) {
                "GROUP MEMBER VERIFIED: inner TLS was authenticated by a current member's device key, and both devices have the same group membership."
            } else {
                "SAVED PEER VERIFIED: inner TLS was authenticated by the approved device key."
            }
        );
        let result = engine::run_linked(
            contact.0,
            self.enrollment.signing,
            self.enrollment.durable,
            &self.session,
            Some(self.relay),
            supervision,
            &mut self.status,
        );
        self.status.finish(result.is_ok()).map_err(|_| OUTPUT)?;
        result.map_err(client_error)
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
    pub status: &'a Path,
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
        let key = DeviceIdentity::from_test_seed(self.peer_seed).public_key();
        let identity = signing.identity.clone();
        let (side, tls) = match self.store {
            Some(store) => {
                let member = group::Member::new(identity, store).unwrap();
                assert_eq!(member.peer(), key);
                let side = member.pair().unwrap().side();
                (side, PeerTls::Group(Arc::new(member)))
            }
            None => {
                let pair = ApprovedPair::new(identity, key).unwrap();
                (pair.side(), PeerTls::Approved(pair))
            }
        };
        let pause = self.pause_file.to_str().unwrap().to_owned();
        let session = engine::Config {
            role: if side == Side::A { "a" } else { "b" },
            seconds: None,
            ttl: 1000,
            drift: 1000,
            granularity: 1,
            reconnect: true,
            experimental_wayland: false,
            idle_file: Some(self.idle_file.to_str().unwrap().into()),
            pause_file: Some(pause.clone()),
            #[cfg(target_os = "linux")]
            logind_idle: false,
            #[cfg(target_os = "macos")]
            macos_session_idle: false,
        };
        let relay = Arc::new(Reconnector {
            tls,
            relay: Relay {
                url: self.url.into(),
                token: AccessToken::from_bytes_for_test(self.token.as_bytes()),
                outer: outbound::relay_roots(Some(self.relay_ca)).unwrap(),
                window: self.window,
                tcp_wait: Duration::from_secs(5),
            },
            cancel: Arc::new(AtomicBool::new(false)),
        });
        Host {
            session,
            _cancel: relay.cancel_on_drop(),
            relay,
            enrollment: Enrollment {
                signing,
                peer: ExpectedPeer { key, session: None },
                durable: None,
                runtime: None,
            },
            status: Reporter::new(Some(File::create(self.status).unwrap())),
            pause_file: Some(pause),
            stored_token: false,
        }
    }
}
const OUTPUT: &str = "Client status output failed.";
fn paused(path: Option<&str>) -> std::result::Result<bool, &'static str> {
    idle_requested(path).map_err(|_| "Pause marker unavailable; client stopped.")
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
