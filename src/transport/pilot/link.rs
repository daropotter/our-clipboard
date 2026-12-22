//! One disposable transport generation; application protocol state stays in the owner loop.
use super::*;
use outbound::{RelayError, RelayLifetime, RelayParts};
use std::sync::{
    atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    mpsc::{Receiver, SyncSender, TrySendError},
};
fn code(error: Error) -> u8 {
    match error {
        Error::Io => 1,
        Error::Authentication => 2,
        _ => 3,
    }
}
pub(super) struct Link {
    pub incoming: Receiver<Result<(Kind, Vec<u8>)>>,
    writer: SyncSender<(Kind, Vec<u8>)>,
    fault: Arc<AtomicU8>,
    _guard: Option<RelayLifetime>,
    /// Peer's Lamport clock from this transport generation's hello.
    pub watermark: u64,
    /// Peer session and TTL from the same hello.
    pub peer: PublicPeer,
    pub ttl: u32,
}
impl Link {
    pub fn open(
        input: impl Read + Send + 'static,
        mut output: impl Write + Send + 'static,
        own: Hello,
        expected: Option<ExpectedPeer>,
        guard: Option<RelayLifetime>,
        control: Option<&outbound::SetupControl>,
    ) -> Result<(Self, Hello)> {
        own.send(&mut output)?;
        let (hello_tx, hello_rx) = mpsc::sync_channel(1);
        let (incoming_tx, incoming) = mpsc::sync_channel(1);
        let fault = Arc::new(AtomicU8::new(0));
        let failed = fault.clone();
        thread::spawn(move || {
            let mut input = input;
            let peer = Hello::receive(&mut input);
            let valid = peer.is_ok();
            if hello_tx.send(peer).is_err() || !valid {
                return;
            }
            loop {
                let frame = wire::read_any(&mut input);
                let stop = frame.is_err();
                if let Err(error) = frame.as_ref() {
                    failed.fetch_max(code(*error), Ordering::Relaxed);
                }
                if incoming_tx.send(frame).is_err() || stop {
                    break;
                }
            }
        });
        let until = control.map_or(Instant::now() + Duration::from_secs(15), |c| {
            c.until.min(Instant::now() + Duration::from_secs(15))
        });
        let hello = loop {
            if control.is_some_and(|c| c.cancel.load(Ordering::Relaxed)) || Instant::now() >= until
            {
                return Err(Error::Io);
            }
            match hello_rx.recv_timeout(Duration::from_millis(25)) {
                Ok(hello) => break hello?,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(Error::Io),
            }
        };
        if expected.is_some_and(|e| !same_peer(e, hello.peer)) {
            return Err(Error::Authentication);
        }
        let (writer, write_rx) = mpsc::sync_channel::<(Kind, Vec<u8>)>(1);
        let failed = fault.clone();
        thread::spawn(move || {
            while let Ok((kind, bytes)) = write_rx.recv() {
                if let Err(error) = wire::send(&mut output, kind, &bytes) {
                    failed.fetch_max(code(error), Ordering::Relaxed);
                    break;
                }
            }
        });
        Ok((
            Self {
                incoming,
                writer,
                fault,
                _guard: guard,
                watermark: hello.watermark,
                peer: hello.peer,
                ttl: hello.ttl,
            },
            hello,
        ))
    }
    pub fn failure(&self) -> Option<Error> {
        match self.fault.load(Ordering::Relaxed) {
            0 => None,
            1 => Some(Error::Io),
            2 => Some(Error::Authentication),
            _ => Some(Error::Frame),
        }
    }
    pub fn disconnected(&self) {
        self.fault.fetch_max(1, Ordering::Relaxed);
    }
    pub fn queue(&self, kind: Kind, bytes: Vec<u8>) -> Result<bool> {
        if let Some(error) = self.failure() {
            return if error == Error::Io {
                Ok(false)
            } else {
                Err(error)
            };
        }
        match self.writer.try_send((kind, bytes)) {
            Ok(()) => Ok(true),
            Err(TrySendError::Full(_)) => Ok(false),
            Err(TrySendError::Disconnected(_)) => {
                self.fault.fetch_max(1, Ordering::Relaxed);
                Ok(false)
            }
        }
    }
}
fn same_peer(expected: ExpectedPeer, actual: PublicPeer) -> bool {
    expected.key == actual.key && expected.session.is_none_or(|s| s == actual.session)
}
/// The TTL is immutable for a session; only the watermark may move on reconnect.
/// A new session, where one is accepted at all, states its own TTL.
fn check_resumed(current: (PublicPeer, u32), hello: &Hello) -> Result<()> {
    if current.0.session != hello.peer.session || current.1 == hello.ttl {
        Ok(())
    } else {
        Err(Error::Frame)
    }
}
/// How the inner TLS session authenticates the peer; never changes in a run.
pub(super) enum PeerTls {
    Offers {
        identity: RelayIdentity,
        peer: PublicOffer,
        room: Room,
        side: Side,
    },
    Approved(ApprovedPair),
}
impl PeerTls {
    /// What a replacement transport must present. Offers bind one peer session.
    /// An approval binds the device key only, so a restarted peer may return.
    fn resume_expectation(&self, peer: PublicPeer) -> ExpectedPeer {
        match self {
            Self::Offers { .. } => peer.into(),
            Self::Approved(_) => ExpectedPeer {
                key: peer.key,
                session: None,
            },
        }
    }
}
pub(super) struct Reconnector {
    pub tls: PeerTls,
    pub url: String,
    pub token: Arc<AccessToken>,
    pub outer: Arc<ClientConfig>,
    pub cancel: Arc<AtomicBool>,
}
pub(super) struct Cancel(Arc<AtomicBool>);
impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}
pub(super) enum AttemptError {
    Retry,
    Terminal(Error),
}
impl Reconnector {
    fn connect(
        &self,
        control: Option<&outbound::SetupControl>,
    ) -> std::result::Result<RelayParts, RelayError> {
        let outer = self.outer.clone();
        match &self.tls {
            PeerTls::Offers {
                identity,
                peer,
                room,
                side,
            } => outbound::connect_controlled(
                identity,
                outbound::RelayOptions {
                    url: &self.url,
                    room: *room,
                    side: *side,
                    token: &self.token,
                    peer,
                    outer,
                },
                control,
            ),
            PeerTls::Approved(pair) => {
                outbound::connect_pair_controlled(pair, &self.url, &self.token, outer, control)
            }
        }
    }
    pub fn initial(&self) -> std::result::Result<RelayParts, RelayError> {
        self.connect(None)
    }
    pub fn cancel_on_drop(&self) -> Cancel {
        Cancel(self.cancel.clone())
    }
    pub fn spawn(
        self: &Arc<Self>,
        own: PublicPeer,
        ttl: u32,
        watermark: Arc<AtomicU64>,
        peer: PublicPeer,
        peer_ttl: u32,
        budget: Duration,
    ) -> Receiver<std::result::Result<Link, AttemptError>> {
        let (tx, rx) = mpsc::sync_channel(1);
        let config = self.clone();
        let expected = self.tls.resume_expectation(peer);
        thread::spawn(move || {
            let result = (|| {
                let control = outbound::SetupControl {
                    until: Instant::now() + budget.min(Duration::from_secs(10)),
                    cancel: config.cancel.clone(),
                    finished: Arc::new(AtomicBool::new(false)),
                };
                let (input, output, guard) =
                    config.connect(Some(&control)).map_err(attempt_error)?;
                // Read the clock after pairing: copies can be selected while waiting.
                let own = Hello {
                    peer: own,
                    ttl,
                    watermark: watermark.load(Ordering::Relaxed),
                };
                Link::open(
                    input,
                    output,
                    own,
                    Some(expected),
                    Some(guard),
                    Some(&control),
                )
                .and_then(|(link, hello)| {
                    check_resumed((peer, peer_ttl), &hello)?;
                    control.finished.store(true, Ordering::Relaxed);
                    Ok(link)
                })
                .map_err(|e| {
                    if e == Error::Io {
                        AttemptError::Retry
                    } else {
                        AttemptError::Terminal(e)
                    }
                })
            })();
            let _ = tx.send(result);
        });
        rx
    }
}
fn attempt_error(error: RelayError) -> AttemptError {
    match error {
        RelayError::Transport | RelayError::Timeout | RelayError::Capacity => AttemptError::Retry,
        RelayError::Authentication | RelayError::PeerAuthentication => {
            AttemptError::Terminal(Error::Authentication)
        }
        RelayError::Configuration => AttemptError::Terminal(Error::Setup),
        RelayError::Protocol => AttemptError::Terminal(Error::Frame),
    }
}
pub(super) fn clock_stalled(now: u64, last: u64) -> bool {
    now < last || now - last > wire::CLOCK_SAMPLE_LIFETIME_MS + PROBE_TIMEOUT_MS
}
pub(super) fn delay_ms(failures: u32, jitter: u8) -> u64 {
    (250u64.saturating_mul(1u64 << failures.min(4)) + u64::from(jitter)).min(4000)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_same_public_key_and_session_can_resume() {
        let a = SigningPeer::new().unwrap().public();
        let b = SigningPeer::new().unwrap().public();
        assert!(same_peer(a.into(), a));
        assert!(!same_peer(a.into(), b));
        assert!(!same_peer(
            a.into(),
            PublicPeer {
                key: a.key,
                session: b.session
            }
        ));
        assert!(!same_peer(
            a.into(),
            PublicPeer {
                key: b.key,
                session: a.session
            }
        ));
    }
    #[test]
    fn first_contact_of_an_approved_pair_still_pins_the_hello_key() {
        let peer = SigningPeer::new().unwrap().public();
        let expected = ExpectedPeer {
            key: peer.key,
            session: None,
        };
        assert!(same_peer(expected, peer));
        assert!(!same_peer(expected, SigningPeer::new().unwrap().public()));
    }
    #[test]
    fn silent_connection_loss_cannot_keep_a_stale_clock_link_alive_forever() {
        let limit = wire::CLOCK_SAMPLE_LIFETIME_MS + PROBE_TIMEOUT_MS;
        assert!(!clock_stalled(100, 100));
        assert!(!clock_stalled(100 + limit, 100));
        assert!(clock_stalled(101 + limit, 100));
        assert!(clock_stalled(99, 100));
    }
    #[test]
    fn changed_session_hello_is_rejected_before_any_frame_dispatch() {
        let own = SigningPeer::new().unwrap().public();
        let expected = SigningPeer::new().unwrap().public();
        let changed = PublicPeer {
            key: expected.key,
            session: own.session,
        };
        let mut hello = Vec::new();
        hello_for(changed, 9).send(&mut hello).unwrap();
        assert!(matches!(
            Link::open(
                std::io::Cursor::new(hello),
                Vec::new(),
                hello_for(own, 0),
                Some(expected.into()),
                None,
                None
            ),
            Err(Error::Authentication)
        ));
    }
    fn hello_for(peer: PublicPeer, watermark: u64) -> Hello {
        Hello {
            peer,
            ttl: 2000,
            watermark,
        }
    }
    #[test]
    fn only_an_approval_lets_a_new_peer_session_resume() {
        let identity = |seed| Arc::new(crate::identity::DeviceIdentity::from_test_seed(seed));
        let key = identity(2).public_key();
        let peer = PublicPeer {
            key,
            session: SigningPeer::new().unwrap().public().session,
        };
        let restarted = PublicPeer {
            key,
            session: SigningPeer::new().unwrap().public().session,
        };
        let stranger = SigningPeer::new().unwrap().public();
        let approved = PeerTls::Approved(ApprovedPair::new(identity(1), key).unwrap());
        assert!(same_peer(approved.resume_expectation(peer), restarted));
        assert!(!same_peer(approved.resume_expectation(peer), stranger));
        let offers = PeerTls::Offers {
            identity: RelayIdentity::generate().unwrap(),
            peer: RelayIdentity::generate().unwrap().public_offer(),
            room: Room::parse(&"1".repeat(64)).unwrap(),
            side: Side::A,
        };
        assert!(same_peer(offers.resume_expectation(peer), peer));
        assert!(!same_peer(offers.resume_expectation(peer), restarted));
    }
    #[test]
    fn resume_accepts_a_moved_watermark_but_not_a_changed_ttl() {
        let own = SigningPeer::new().unwrap().public();
        let peer = SigningPeer::new().unwrap().public();
        let mut bytes = Vec::new();
        hello_for(peer, 9).send(&mut bytes).unwrap();
        let (link, hello) = Link::open(
            std::io::Cursor::new(bytes),
            Vec::new(),
            hello_for(own, 0),
            Some(peer.into()),
            None,
            None,
        )
        .unwrap();
        assert_eq!(link.watermark, 9);
        assert_eq!(check_resumed((peer, 2000), &hello), Ok(()));
        assert_eq!(check_resumed((peer, 3000), &hello), Err(Error::Frame));
        // A different session has no earlier TTL to keep.
        assert_eq!(check_resumed((own, 3000), &hello), Ok(()));
    }
    #[test]
    fn retry_never_masks_auth_or_protocol_errors_and_backoff_is_bounded() {
        for error in [
            RelayError::Authentication,
            RelayError::PeerAuthentication,
            RelayError::Configuration,
            RelayError::Protocol,
        ] {
            assert!(matches!(attempt_error(error), AttemptError::Terminal(_)));
        }
        for error in [
            RelayError::Transport,
            RelayError::Timeout,
            RelayError::Capacity,
        ] {
            assert!(matches!(attempt_error(error), AttemptError::Retry));
        }
        assert_eq!(delay_ms(0, 0), 250);
        assert_eq!(delay_ms(1, 0), 500);
        assert_eq!(delay_ms(100, 255), 4000);
    }
}
