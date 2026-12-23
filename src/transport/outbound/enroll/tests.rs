use super::{
    super::{
        pair::{
            ApprovedPair, UPGRADE_ALPN as UPGRADE, connect_pair,
            tests::{certified, device, devices, run, started},
        },
        tests::Harness,
    },
    *,
};
use crate::pairing::pake::{Confirmed, Displayer, PairingCode, PairingContext, Typer};
use rustls::{Connection, sign::CertifiedKey};
use std::thread::JoinHandle;

type Opened = Result<EnrollmentChannel, EnrollError>;
const LIMITS: (Duration, Duration) = (Duration::from_secs(10), Duration::from_secs(10));

fn dial_within(
    h: &Harness,
    identity: &Arc<DeviceIdentity>,
    number: ConnectionNumber,
    cancel: &Arc<AtomicBool>,
    limits: (Duration, Duration),
) -> JoinHandle<Opened> {
    let (url, token, outer) = (h.url.clone(), h.token.clone(), h.outer.clone());
    let (identity, cancel) = (identity.clone(), cancel.clone());
    thread::spawn(move || {
        let relay = EnrollmentRelay {
            url: &url,
            token: &token,
            outer,
        };
        connect_within(identity, number, relay, cancel, limits)
    })
}
fn dial(
    h: &Harness,
    identity: &Arc<DeviceIdentity>,
    number: ConnectionNumber,
) -> JoinHandle<Opened> {
    dial_within(h, identity, number, &Arc::default(), LIMITS)
}
/// The other half of a shown number, as typed by the user.
fn typed(number: &ConnectionNumber) -> ConnectionNumber {
    ConnectionNumber::parse(&number.text()).unwrap()
}
fn numbers() -> (ConnectionNumber, ConnectionNumber) {
    let shown = ConnectionNumber::generate().unwrap();
    (typed(&shown), shown)
}
fn opened(channel: JoinHandle<Opened>) -> EnrollmentChannel {
    channel.join().unwrap().unwrap_or_else(|e| panic!("{e:?}"))
}
fn error(channel: JoinHandle<Opened>) -> EnrollError {
    channel.join().unwrap().err().expect("no channel")
}
/// `a` typed the connection number, `b` showed it.
fn meet(
    h: &Harness,
    a: &Arc<DeviceIdentity>,
    b: &Arc<DeviceIdentity>,
    limits: (Duration, Duration),
) -> (EnrollmentChannel, EnrollmentChannel) {
    let (typed, shown) = numbers();
    let cancel = Arc::default();
    let left = dial_within(h, a, typed, &cancel, limits);
    let right = dial_within(h, b, shown, &cancel, limits);
    (opened(left), opened(right))
}
fn exchange(a: &mut EnrollmentChannel, b: &mut EnrollmentChannel) {
    for message in [vec![7], SAMPLE.as_bytes().to_vec(), vec![9; MAX_MESSAGE]] {
        a.send(&message).unwrap();
        assert_eq!(b.receive().unwrap(), message);
        b.send(&message).unwrap();
        assert_eq!(a.receive().unwrap(), message);
    }
}
/// What each device would do with the values of its own channel: the code is typed at side A.
fn confirm(typer: &EnrollmentChannel, displayer: &EnrollmentChannel) -> [Option<Confirmed>; 2] {
    let context = |typer_key, displayer_key, channel: &EnrollmentChannel| PairingContext {
        typer_key,
        displayer_key,
        protocol_version: 1,
        hello_hash: [1; 32],
        channel_binding: channel.channel_binding(),
        request_id: [2; 16],
        attempt: 1,
    };
    let code = PairingCode::from_digits(b"493027").unwrap();
    let at_typer = context(typer.own_key(), typer.unverified_peer_key(), typer);
    let at_displayer = context(
        displayer.unverified_peer_key(),
        displayer.own_key(),
        displayer,
    );
    let (state, share) = Typer::start(&code, at_typer).unwrap();
    let (displayer, reply) = Displayer::respond(&code, at_displayer, &share).unwrap();
    let (state, tag) = state.finish(&reply).unwrap();
    match displayer.confirm(&tag) {
        Ok((confirmed, tag)) => [state.confirm(&tag).ok(), Some(confirmed)],
        Err(_) => [None, None],
    }
}

#[test]
fn two_strangers_with_the_same_number_share_keys_and_binding() {
    let h = Harness::new();
    let (low, high) = devices();
    let mut bindings = Vec::new();
    // The number decides the role, not the order of the keys as in an approved pair.
    for (a, b) in [(&low, &high), (&high, &low)] {
        let (mut left, mut right) = meet(&h, a, b, LIMITS);
        assert!(left.side() == Side::A && right.side() == Side::B);
        assert_eq!(left.own_key(), a.public_key());
        assert_eq!(right.own_key(), b.public_key());
        assert_eq!(left.unverified_peer_key(), b.public_key());
        assert_eq!(right.unverified_peer_key(), a.public_key());
        assert_eq!(left.channel_binding(), right.channel_binding());
        exchange(&mut left, &mut right);
        let [typer, displayer] = confirm(&left, &right);
        assert!(typer.is_some() && typer == displayer);
        bindings.push(left.channel_binding());
    }
    assert_ne!(bindings[0], bindings[1]);
    assert!(!bindings.contains(&[0; 32]));
    let seen = h.capture.lock().unwrap();
    assert!(!seen.is_empty());
    assert!(!seen.windows(SAMPLE.len()).any(|w| w == SAMPLE.as_bytes()));
    for secret in [low.public_key(), high.public_key(), bindings[0]] {
        assert!(!seen.windows(32).any(|w| w == secret));
    }
}
#[test]
fn someone_in_between_gives_the_two_devices_different_bindings() {
    // The attacker controls the relay, so each device reaches a room of the attacker's own.
    let (at_a, at_b) = (Harness::new(), Harness::new());
    let (a, b, attacker) = (device(), device(), device());
    let (number, shown) = numbers();
    let (relay_a, relay_b) = (Arc::default(), Arc::default());
    let (to_a, to_b) = (typed(&number).into_shown(), typed(&number));
    let to_a = dial_within(&at_a, &attacker, to_a, &relay_a, LIMITS);
    let to_b = dial_within(&at_b, &attacker, to_b, &relay_b, LIMITS);
    let (a, b) = (dial(&at_a, &a, number), dial(&at_b, &b, shown));
    let (mut a, mut b, mut to_a, mut to_b) = (opened(a), opened(b), opened(to_a), opened(to_b));
    // Both legs work, and the attacker can pass on messages.
    a.send(b"hello").unwrap();
    to_b.send(&to_a.receive().unwrap()).unwrap();
    assert_eq!(b.receive().unwrap(), b"hello");
    assert_eq!(a.channel_binding(), to_a.channel_binding());
    assert_eq!(b.channel_binding(), to_b.channel_binding());
    // But nothing makes the two ends agree, so the right code confirms nothing.
    assert_ne!(a.channel_binding(), b.channel_binding());
    assert_eq!(a.unverified_peer_key(), attacker.public_key());
    assert_eq!(b.unverified_peer_key(), attacker.public_key());
    assert_eq!(confirm(&a, &b), [None, None]);
    // Were the keys equal to the honest ones, the binding alone would still reveal it.
    (a.peer_key, b.peer_key) = (b.own_key, a.own_key);
    assert_eq!(confirm(&a, &b), [None, None]);
    b.binding = a.binding;
    assert!(confirm(&a, &b).iter().all(Option::is_some));
}
#[test]
fn different_numbers_never_meet() {
    let h = Harness::new();
    let limits = (Duration::from_millis(700), LIMITS.1);
    let (a, b) = (device(), device());
    let ((left, _), (_, right)) = (numbers(), numbers());
    let left = dial_within(&h, &a, left, &Arc::default(), limits);
    let right = dial_within(&h, &b, right, &Arc::default(), limits);
    assert_eq!(error(left), EnrollError::Timeout);
    assert_eq!(error(right), EnrollError::Timeout);
}
#[test]
fn a_third_device_cannot_join_or_disturb() {
    let h = Harness::new();
    let (a, b, third) = (device(), device(), device());
    let (number, shown) = numbers();
    let (again, late) = (typed(&number), typed(&number));
    let left = dial(&h, &a, number);
    thread::sleep(Duration::from_millis(300));
    // The same side is refused while the first device waits.
    assert_eq!(error(dial(&h, &third, again)), EnrollError::Transport);
    let right = dial(&h, &b, shown);
    let (mut left, mut right) = (opened(left), opened(right));
    assert_eq!(left.unverified_peer_key(), b.public_key());
    // Later it only finds an empty room.
    let limits = (Duration::from_millis(500), LIMITS.1);
    let late = dial_within(&h, &third, late, &Arc::default(), limits);
    assert_eq!(error(late), EnrollError::Timeout);
    exchange(&mut left, &mut right);
}
#[test]
fn an_expired_channel_is_closed_for_good() {
    let h = Harness::new();
    let life = Duration::from_millis(800);
    let (mut a, mut b) = meet(&h, &device(), &device(), (LIMITS.0, life));
    // Arrives in time, but is read too late.
    b.send(b"early").unwrap();
    thread::sleep(life);
    let start = Instant::now();
    for _ in 0..2 {
        assert_eq!(a.receive(), Err(EnrollError::Timeout));
        assert_eq!(a.send(b"late"), Err(EnrollError::Timeout));
        assert_eq!(b.send(b"late"), Err(EnrollError::Timeout));
    }
    assert!(start.elapsed() < Duration::from_secs(1));
}
#[test]
fn a_silent_partner_cannot_hold_a_read_beyond_the_deadline() {
    let h = Harness::new();
    let life = Duration::from_millis(800);
    let (mut a, _b) = meet(&h, &device(), &device(), (LIMITS.0, life));
    let start = Instant::now();
    assert_eq!(a.receive(), Err(EnrollError::Timeout));
    assert!(start.elapsed() < Duration::from_secs(3));
}
#[test]
fn cancelling_ends_the_wait_and_an_open_channel() {
    let h = Harness::new();
    let cancel: Arc<AtomicBool> = Arc::default();
    let (number, _) = numbers();
    let waiting = dial_within(&h, &device(), number, &cancel, LIMITS);
    thread::sleep(Duration::from_millis(200));
    cancel.store(true, Ordering::Relaxed);
    let start = Instant::now();
    assert_eq!(error(waiting), EnrollError::Cancelled);
    let (mut a, mut b) = meet(&h, &device(), &device(), LIMITS);
    let cancel = a.cancel.clone();
    let reader = thread::spawn(move || (a.receive(), a.receive()));
    thread::sleep(Duration::from_millis(100));
    cancel.store(true, Ordering::Relaxed);
    let cancelled = Err(EnrollError::Cancelled);
    assert_eq!(reader.join().unwrap(), (cancelled.clone(), cancelled));
    assert!(b.receive().is_err());
    assert!(start.elapsed() < Duration::from_secs(5));
}
#[test]
fn message_sizes_are_enforced_in_both_directions() {
    let h = Harness::new();
    for length in [0, MAX_MESSAGE as u16 + 1, u16::MAX] {
        let (mut a, mut b) = meet(&h, &device(), &device(), LIMITS);
        for wrong in [vec![], vec![1; MAX_MESSAGE + 1]] {
            assert_eq!(a.send(&wrong), Err(EnrollError::InvalidMessage));
        }
        // A refused own message leaves the channel usable; a bad received one ends it.
        a.send(b"fine").unwrap();
        assert_eq!(b.receive().unwrap(), b"fine");
        a.stream.write_all(&length.to_be_bytes()).unwrap();
        a.stream.flush().unwrap();
        a.send(b"after").unwrap();
        for _ in 0..2 {
            assert_eq!(b.receive(), Err(EnrollError::InvalidMessage));
        }
    }
}
#[test]
fn only_a_verified_partner_may_send_more_and_stay_longer() {
    let h = Harness::new();
    let limits = (LIMITS.0, Duration::from_secs(3));
    let (mut a, mut b) = meet(&h, &device(), &device(), limits);
    let large = vec![7; MAX_AUTHENTICATED_MESSAGE];
    let (key_a, key_b) = (a.own_key(), b.own_key());
    assert_eq!(a.authenticated(key_a), Err(EnrollError::PeerSetup));
    assert_eq!(a.send(&large), Err(EnrollError::InvalidMessage));
    a.authenticated(key_b).unwrap();
    b.authenticated(key_a).unwrap();
    a.send(&large).unwrap();
    assert_eq!(b.receive().unwrap(), large);
    let larger = vec![7; MAX_AUTHENTICATED_MESSAGE + 1];
    assert_eq!(a.send(&larger), Err(EnrollError::InvalidMessage));
    thread::sleep(limits.1 + Duration::from_millis(200));
    exchange(&mut a, &mut b);
    // What has ended cannot be extended.
    let (mut a, b) = meet(&h, &device(), &device(), (LIMITS.0, Duration::ZERO));
    assert_eq!(a.authenticated(b.own_key()), Err(EnrollError::Timeout));
}
#[test]
fn a_message_in_pieces_is_kept_between_short_waits() {
    let h = Harness::new();
    let (mut a, mut b) = meet(&h, &device(), &device(), LIMITS);
    let wait = Duration::from_millis(50);
    assert_eq!(b.receive_within(wait), Ok(None));
    // Every split of a frame, followed at once by a second message.
    let frame = [0, 5, b'h', b'e', b'l', b'l', b'o'];
    for split in 1..frame.len() {
        a.stream.write_all(&frame[..split]).unwrap();
        a.stream.flush().unwrap();
        assert_eq!(b.receive_within(wait), Ok(None));
        a.stream.write_all(&frame[split..]).unwrap();
        a.send(b"next").unwrap();
        assert_eq!(b.receive().unwrap(), b"hello");
        assert_eq!(b.receive().unwrap(), b"next");
    }
}
#[test]
fn a_lost_partner_is_a_transport_failure() {
    let h = Harness::new();
    let (mut a, b) = meet(&h, &device(), &device(), LIMITS);
    drop(b);
    assert_eq!(a.receive(), Err(EnrollError::Transport));
}
#[test]
fn relay_trust_is_checked_before_the_room_is_revealed() {
    let (h, other) = (Harness::new(), Harness::new());
    let attempt = |url: &str, token, outer: &Arc<ClientConfig>| {
        let relay = EnrollmentRelay {
            url,
            token,
            outer: outer.clone(),
        };
        connect(device(), numbers().0, relay, Arc::default()).err()
    };
    for (token, outer) in [(&other.token, &h.outer), (&h.token, &other.outer)] {
        assert_eq!(
            attempt(&h.url, token, outer),
            Some(EnrollError::RelayAuthentication)
        );
    }
    let plain = h.url.replacen("wss:", "ws:", 1);
    assert_eq!(
        attempt(&plain, &h.token, &h.outer),
        Some(EnrollError::Configuration)
    );
}

fn end(
    own: CertifiedKey,
    identity: &DeviceIdentity,
    side: Side,
    protocols: &[&[u8]],
) -> Connection {
    let rule = AnyOtherDevice {
        own: identity.public_key(),
    };
    started(
        Config::raw_key(own, rule, side, protocols)
            .unwrap()
            .handshake()
            .unwrap(),
    )
}
#[test]
fn a_device_never_meets_itself() {
    let own = device();
    let mut a = end(certified(&own), &own, Side::A, ALPN);
    let mut b = end(certified(&own), &own, Side::B, ALPN);
    let (at_a, at_b, _) = run(&mut a, &mut b);
    assert_eq!(at_a, Err(refuse_key()));
    assert!(at_b.is_err());
    let h = Harness::new();
    let (number, shown) = numbers();
    let (left, right) = (dial(&h, &own, number), dial(&h, &own, shown));
    assert_eq!(error(left), EnrollError::PeerSetup);
    assert!(right.join().unwrap().is_err());
}
#[test]
fn a_key_without_its_signature_is_refused_in_either_role() {
    let (honest, victim, thief) = (device(), device(), device());
    let mut stolen = certified(&victim);
    stolen.key = certified(&thief).key;
    for side in [Side::A, Side::B] {
        let other = if side == Side::A { Side::B } else { Side::A };
        let mut x = end(certified(&honest), &honest, side, ALPN);
        let mut y = end(stolen.clone(), &thief, other, ALPN);
        let (at_x, _, _) = run(&mut x, &mut y);
        assert_eq!(
            at_x,
            Err(rustls::CertificateError::BadSignature.into()),
            "the honest end itself must notice"
        );
    }
}
#[test]
fn only_one_canonical_usable_key_is_accepted() {
    let (own, peer) = (device(), device());
    let rule = AnyOtherDevice {
        own: own.public_key(),
    };
    let accepted = |bytes: &[u8]| rule.accept(&bytes.to_vec().into()).is_ok();
    let good = spki(&peer.public_key()).as_ref().to_vec();
    assert!(accepted(&good));
    for end in 0..good.len() {
        assert!(!accepted(&good[..end]));
        assert!(!accepted(&good[end + 1..]));
    }
    // Every byte before the key is fixed.
    for i in 0..good.len() - 32 {
        let mut bytes = good.clone();
        bytes[i] ^= 1;
        assert!(!accepted(&bytes));
    }
    assert!(!accepted(&[good.as_slice(), &[0]].concat()));
    assert!(!accepted(spki(&own.public_key()).as_ref()));
    for mut key in SMALL_ORDER {
        assert!(!accepted(spki(&key).as_ref()));
        key[31] |= 0x80;
        assert!(!accepted(spki(&key).as_ref()));
    }
    // Why: anybody can sign anything for such a key.
    let mut signature = [0; 64];
    signature[0] = 1;
    assert!(DeviceIdentity::verify(&SMALL_ORDER[1], b"anything", &signature).is_ok());
}
#[test]
fn extra_certificates_are_refused() {
    let (a, b) = (device(), device());
    let mut chain = certified(&b);
    chain.cert.push(chain.cert[0].clone());
    let mut x = end(certified(&a), &a, Side::A, ALPN);
    let mut y = end(chain, &b, Side::B, ALPN);
    assert_eq!(run(&mut x, &mut y).0, Err(refuse_key()));
}
/// Even in the same room and with the right keys, the two modes refuse each other.
#[test]
fn approved_pair_and_enrollment_never_share_a_connection() {
    let (a, b) = devices();
    for enrolling in [Side::A, Side::B] {
        let (own, peer, side) = match enrolling {
            Side::A => (&a, &b, Side::B),
            Side::B => (&b, &a, Side::A),
        };
        let mut x = end(certified(own), own, enrolling, ALPN);
        let pair = ApprovedPair::new(peer.clone(), own.public_key()).unwrap();
        assert!(pair.side() == side);
        let mut y = started(pair.handshake().unwrap());
        let (at_x, at_y, _) = run(&mut x, &mut y);
        assert!(at_x.is_err() && at_y.is_err());
        // The same keys do connect when both ends enroll.
        let mut y = end(certified(peer), peer, side, ALPN);
        let mut x = end(certified(own), own, enrolling, ALPN);
        let (at_x, at_y, _) = run(&mut x, &mut y);
        assert_eq!((at_x, at_y), (Ok(()), Ok(())));
    }
}
#[test]
fn a_missing_inner_protocol_is_refused_through_the_relay() {
    let h = Harness::new();
    let (a, b) = (device(), device());
    let (number, shown) = numbers();
    let rule = AnyOtherDevice {
        own: a.public_key(),
    };
    let Config::Client(mut config) = Config::raw_key(certified(&a), rule, Side::A, ALPN).unwrap()
    else {
        unreachable!("side A is the client")
    };
    Arc::make_mut(&mut config).alpn_protocols.clear();
    let right = dial(&h, &b, shown);
    let left = connect_inner(
        (&h.url, &h.token, h.outer.clone()),
        number.room(),
        Handshake::A(client_connection(config).unwrap()),
        ALPN,
        None,
    );
    assert!(left.is_err());
    assert_eq!(error(right), EnrollError::PeerSetup);
}
#[test]
fn a_number_never_leads_to_a_pair_room() {
    let h = Harness::new();
    let (a, b) = devices();
    let pair = ApprovedPair::new(b.clone(), a.public_key()).unwrap();
    let (url, token, outer) = (h.url.clone(), h.token.clone(), h.outer.clone());
    let approved = thread::spawn(move || connect_pair(&pair, &url, &token, outer).is_ok());
    // An enrollment runs beside a waiting approved pair without touching it.
    let (mut left, mut right) = meet(&h, &a, &b, LIMITS);
    exchange(&mut left, &mut right);
    let pair = ApprovedPair::new(a, b.public_key()).unwrap();
    assert!(connect_pair(&pair, &h.url, &h.token, h.outer.clone()).is_ok());
    assert!(approved.join().unwrap());
}

/// What a user sees.
#[cfg(feature = "os-keyring")]
#[derive(Clone, Default)]
struct Screen(Arc<Mutex<Vec<u8>>>);
#[cfg(feature = "os-keyring")]
impl Screen {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
    fn wait_for(&self, text: &str, times: usize) -> String {
        let until = Instant::now() + Duration::from_secs(20);
        while self.text().matches(text).count() < times {
            assert!(Instant::now() < until, "no {text:?}");
            thread::sleep(Duration::from_millis(5));
        }
        self.text()
    }
}
#[cfg(feature = "os-keyring")]
impl Write for Screen {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Everything the commands do with an open channel: two users, the relay and real time.
#[cfg(feature = "os-keyring")]
#[test]
fn a_device_joins_a_group_over_the_relay_and_the_code_is_shown_once() {
    use crate::{
        freshness::STATE_TEST_LOCK,
        membership::{
            change::{JoinOffer, MANAGES_MEMBERS, found},
            pending::LocalGroup,
            store::MembershipStore,
        },
        pairing::{
            cli::{Terminal, change_group, drive},
            commit::Outcome,
            hello::Plan,
            limits::{Limiter, Policy, SystemClock},
            session::Role,
        },
    };
    use std::sync::mpsc;
    use zeroize::Zeroizing;

    let _serial = STATE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let h = Harness::new();
    let (joining, starting) = (device(), device());
    let limits = (LIMITS.0, CHANNEL_LIFETIME);
    let (typer, displayer) = meet(&h, &joining, &starting, limits);
    let user = |mut channel: EnrollmentChannel, role, identity: Arc<DeviceIdentity>| {
        let (screen, notes) = (Screen::default(), Screen::default());
        let (keys, lines) = mpsc::channel();
        let mut terminal = Terminal::new(screen.clone(), notes.clone(), lines);
        let dialogue = thread::spawn(move || {
            let profile = tempfile::tempdir().unwrap();
            crate::private::restrict(profile.path()).unwrap();
            let (path, own) = (profile.path(), identity.public_key());
            let mut limiter = Limiter::open(path, Policy::DEFAULT, SystemClock).unwrap();
            let (plan, local) = if role == Role::Displayer {
                let genesis = found(&identity, "Home", "desk").unwrap();
                let group = genesis.body().group_id().unwrap();
                let store = MembershipStore::initialize(path, own, group, &[genesis]).unwrap();
                let offer = JoinOffer::new(&store, own, MANAGES_MEMBERS).unwrap();
                (
                    Plan::Add(offer.clone()),
                    (LocalGroup::Member(store), Some(offer)),
                )
            } else {
                let label = "laptop".into();
                (Plan::Join { label }, (LocalGroup::None, None))
            };
            let met = drive(&mut channel, &mut limiter, role, plan, &mut terminal);
            let met = met.expect("the right code");
            let peer = met.peer_key();
            let device = (&*identity, path);
            let outcome = change_group(&mut channel, device, local, met, &mut terminal);
            let LocalGroup::Member(store) = LocalGroup::open(path, own).unwrap() else {
                panic!("not a member: {outcome:?}")
            };
            (peer, outcome.unwrap(), store.head().unwrap())
        });
        let enter = move |text: &str| {
            let line = Zeroizing::new(format!("{text}\n").into_bytes());
            keys.send(Some(line)).unwrap();
        };
        (screen, notes, enter, dialogue)
    };
    let (t_screen, t_notes, t_enter, t_dialogue) = user(typer, Role::Typer, joining.clone());
    let (d_screen, d_notes, d_enter, d_dialogue) =
        user(displayer, Role::Displayer, starting.clone());
    for (notes, enter) in [(&t_notes, &t_enter as &dyn Fn(&str)), (&d_notes, &d_enter)] {
        notes.wait_for("yes or no", 1);
        enter("yes");
    }
    t_notes.wait_for("six-digit", 1);
    let shown = d_screen.wait_for("\n", 1);
    let code = shown.trim().rsplit(' ').next().unwrap().to_owned();
    assert_eq!(shown, format!("Pairing code: {code}\n"));
    let wrong = format!("{:06}", (code.parse::<u32>().unwrap() + 1) % 1_000_000);
    t_enter(&wrong);
    for notes in [&t_notes, &d_notes] {
        notes.wait_for("Tries left: 2", 1);
    }
    t_notes.wait_for("six-digit", 2);
    t_enter(&code);
    let list = |notes: &Screen| {
        let text = notes.wait_for("yes or no", 2);
        let from = text.rfind("Members: 2").expect("the exact list");
        text[from..].to_owned()
    };
    for (notes, enter) in [(&t_notes, &t_enter as &dyn Fn(&str)), (&d_notes, &d_enter)] {
        let list = list(notes);
        for name in ["\"desk\"", "\"laptop\""] {
            assert!(list.contains(name));
        }
        for device in [&joining, &starting] {
            assert!(list.contains(&device.id().fingerprint()));
        }
        enter("yes");
    }
    let at_t = t_dialogue.join().unwrap();
    let at_d = d_dialogue.join().unwrap();
    assert_eq!(at_t.0, starting.public_key());
    assert_eq!(at_d.0, joining.public_key());
    assert_eq!(at_t.1, Outcome::Joined);
    assert_eq!(at_d.1, Outcome::Added { confirmed: true });
    assert_eq!(at_t.2, at_d.2, "the same head");

    assert_eq!(d_screen.text(), shown);
    assert_eq!(t_screen.text(), "");
    let relayed = h.capture.lock().unwrap();
    for hidden in [&b"laptop"[..], b"desk", &starting.public_key()] {
        assert!(!relayed.windows(hidden.len()).any(|w| w == hidden));
    }
    for seen in [
        t_notes.text().as_bytes(),
        d_notes.text().as_bytes(),
        &relayed,
    ] {
        assert!(!seen.is_empty());
        for digits in [&code, &wrong] {
            assert!(!seen.windows(6).any(|w| w == digits.as_bytes()));
        }
    }
}

fn dial_approved(
    h: &Harness,
    identity: &Arc<DeviceIdentity>,
    peer: &DeviceIdentity,
    cancel: &Arc<AtomicBool>,
) -> JoinHandle<Opened> {
    let (url, token, outer) = (h.url.clone(), h.token.clone(), h.outer.clone());
    let (identity, cancel, peer) = (identity.clone(), cancel.clone(), peer.public_key());
    thread::spawn(move || {
        let relay = EnrollmentRelay {
            url: &url,
            token: &token,
            outer,
        };
        connect_approved(identity, peer, relay, cancel)
    })
}
#[test]
fn approved_devices_meet_without_a_number_and_beside_their_own_session() {
    let h = Harness::new();
    let (a, b) = devices();
    let pair = ApprovedPair::new(b.clone(), a.public_key()).unwrap();
    let (url, token, outer) = (h.url.clone(), h.token.clone(), h.outer.clone());
    let session = thread::spawn(move || connect_pair(&pair, &url, &token, outer).is_ok());
    let cancel = Arc::default();
    let left = dial_approved(&h, &a, &b, &cancel);
    let right = dial_approved(&h, &b, &a, &cancel);
    let (mut left, mut right) = (opened(left), opened(right));
    assert!(left.side() == Side::A && right.side() == Side::B);
    assert_eq!(left.unverified_peer_key(), b.public_key());
    assert_eq!(right.unverified_peer_key(), a.public_key());
    exchange(&mut left, &mut right);
    let pair = ApprovedPair::new(a, b.public_key()).unwrap();
    assert!(connect_pair(&pair, &h.url, &h.token, h.outer.clone()).is_ok());
    assert!(session.join().unwrap());
}
#[test]
fn an_approval_on_one_side_only_leads_nowhere() {
    let h = Harness::new();
    let (a, b, other) = (device(), device(), device());
    let cancel: Arc<AtomicBool> = Arc::default();
    // `b` has approved somebody else.
    let left = dial_approved(&h, &a, &b, &cancel);
    let right = dial_approved(&h, &b, &other, &cancel);
    thread::sleep(Duration::from_millis(700));
    assert!(!left.is_finished() && !right.is_finished());
    cancel.store(true, Ordering::Relaxed);
    assert_eq!(error(left), EnrollError::Cancelled);
    assert_eq!(error(right), EnrollError::Cancelled);
}
/// Even if a relay brings the wrong ends together.
#[test]
fn an_upgrade_accepts_only_the_approved_key_and_its_own_protocol() {
    let (a, b) = devices();
    let to = |own: &Arc<DeviceIdentity>, peer: &DeviceIdentity| {
        ApprovedPair::for_upgrade(own.clone(), peer.public_key()).unwrap()
    };
    let meet = |x: Handshake, y: Handshake| {
        let (at_x, at_y, _) = run(&mut started(x), &mut started(y));
        (at_x.is_ok(), at_y.is_ok())
    };
    let good = meet(
        to(&a, &b).handshake().unwrap(),
        to(&b, &a).handshake().unwrap(),
    );
    assert_eq!(good, (true, true));
    // An end which accepts everybody, but holds another key than the approved one.
    let stranger = device();
    for side in [Side::A, Side::B] {
        let (own, peer) = if side == Side::A { (&b, &a) } else { (&a, &b) };
        for (key, protocol) in [(&stranger, UPGRADE), (peer, ALPN)] {
            let rule = AnyOtherDevice {
                own: key.public_key(),
            };
            let open = Config::raw_key(certified(key), rule, side, protocol).unwrap();
            let honest = to(own, peer).handshake().unwrap();
            let (_, at_honest) = meet(open.handshake().unwrap(), honest);
            assert!(!at_honest);
        }
        let pair = ApprovedPair::new(peer.clone(), own.public_key()).unwrap();
        let ends = meet(
            pair.handshake().unwrap(),
            to(own, peer).handshake().unwrap(),
        );
        assert_eq!(ends, (false, false));
        assert!(pair.room != to(own, peer).room);
    }
}
#[test]
fn an_attempt_which_still_holds_the_place_is_outlasted() {
    let h = Harness::new();
    let (a, b) = devices();
    let (stale, cancel): (Arc<AtomicBool>, Arc<AtomicBool>) = Default::default();
    let earlier = dial_approved(&h, &a, &b, &stale);
    thread::sleep(Duration::from_millis(400));
    let left = dial_approved(&h, &a, &b, &cancel);
    thread::sleep(Duration::from_millis(400));
    assert!(!left.is_finished());
    stale.store(true, Ordering::Relaxed);
    assert_eq!(error(earlier), EnrollError::Cancelled);
    let right = dial_approved(&h, &b, &a, &cancel);
    exchange(&mut opened(left), &mut opened(right));
}
#[test]
fn waiting_for_an_unreachable_relay_can_be_cancelled() {
    let (a, b) = devices();
    let mut h = Harness::new();
    // A port which nobody listens on.
    let free = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    h.url = format!(
        "wss://localhost:{}/our-clipboard/v1",
        free.local_addr().unwrap().port()
    );
    drop(free);
    let cancel: Arc<AtomicBool> = Arc::default();
    let waiting = dial_approved(&h, &a, &b, &cancel);
    thread::sleep(Duration::from_millis(300));
    assert!(!waiting.is_finished());
    cancel.store(true, Ordering::Relaxed);
    let start = Instant::now();
    assert_eq!(error(waiting), EnrollError::Cancelled);
    assert!(start.elapsed() < Duration::from_secs(5));
}
/// `peer upgrade` on both computers, from the open channel on: two users and no code.
#[cfg(feature = "os-keyring")]
#[test]
fn an_approved_pair_becomes_a_group_over_the_relay() {
    use crate::{
        freshness::STATE_TEST_LOCK,
        membership::{
            change::{JoinOffer, MANAGES_MEMBERS, found},
            pending::LocalGroup,
            store::MembershipStore,
            upgrade::upgrade,
        },
        pairing::{cli::Terminal, commit::Outcome, hello::Plan},
    };
    use std::sync::mpsc;
    use zeroize::Zeroizing;

    let _serial = STATE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let h = Harness::new();
    let (member, new) = (device(), device());
    let user = |founder: bool, own: &Arc<DeviceIdentity>, peer: &Arc<DeviceIdentity>| {
        let channel = dial_approved(&h, own, peer, &Arc::default());
        let (notes, identity, peer) = (Screen::default(), own.clone(), peer.public_key());
        let (keys, lines) = mpsc::channel();
        let screen = Screen::default();
        let mut terminal = Terminal::new(screen.clone(), notes.clone(), lines);
        let dialogue = thread::spawn(move || {
            let profile = tempfile::tempdir().unwrap();
            crate::private::restrict(profile.path()).unwrap();
            let (path, own) = (profile.path(), identity.public_key());
            let local = if founder {
                let genesis = found(&identity, "Home", "desk").unwrap();
                let group = genesis.body().group_id().unwrap();
                let store = MembershipStore::initialize(path, own, group, &[genesis]).unwrap();
                let offer = JoinOffer::new(&store, own, MANAGES_MEMBERS).unwrap();
                (LocalGroup::Member(store), Plan::Add(offer))
            } else {
                let label = "laptop".into();
                (LocalGroup::None, Plan::Join { label })
            };
            let mut channel = opened(channel);
            let device = (&*identity, path);
            let outcome = upgrade(&mut channel, device, peer, local, &mut terminal);
            let LocalGroup::Member(store) = LocalGroup::open(path, own).unwrap() else {
                panic!("not a member: {outcome:?}")
            };
            (outcome.unwrap().unwrap(), store.head().unwrap())
        });
        (screen, notes, keys, dialogue)
    };
    let users = [user(true, &member, &new), user(false, &new, &member)];
    for (_, notes, keys, _) in &users {
        // The first and only question.
        let text = notes.wait_for("yes or no", 1);
        for device in [&member, &new] {
            assert!(text.contains(&device.id().fingerprint()));
        }
        assert!(text.contains("Members: 2") && !text.contains("code"));
        let line = Zeroizing::new(b"yes\n".to_vec());
        keys.send(Some(line)).unwrap();
    }
    let ends = users.map(|(screen, _, _keys, dialogue)| {
        let end = dialogue.join().unwrap();
        assert_eq!(screen.text(), "");
        end
    });
    assert_eq!(ends[0].0, Outcome::Added { confirmed: true });
    assert_eq!(ends[1].0, Outcome::Joined);
    assert_eq!(ends[0].1, ends[1].1, "the same head");
    let relayed = h.capture.lock().unwrap();
    for hidden in [&b"laptop"[..], b"desk", &member.public_key()] {
        assert!(!relayed.windows(hidden.len()).any(|w| w == hidden));
    }
}
