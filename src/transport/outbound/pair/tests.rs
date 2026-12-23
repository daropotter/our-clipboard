use super::{super::tests::Harness, *};
use rustls::{Connection, HandshakeKind, ProtocolVersion};

pub(in super::super) fn device() -> Arc<DeviceIdentity> {
    Arc::new(DeviceIdentity::generate().unwrap())
}
/// Two devices ordered so that the first one is side A.
pub(in super::super) fn devices() -> (Arc<DeviceIdentity>, Arc<DeviceIdentity>) {
    let (a, b) = (device(), device());
    if a.public_key() < b.public_key() {
        (a, b)
    } else {
        (b, a)
    }
}
pub(in super::super) fn certified(identity: &Arc<DeviceIdentity>) -> CertifiedKey {
    DeviceKey::certified(identity.clone())
}
/// Chosen role and room, unlike the derived ones of `ApprovedPair::new`.
fn end(own: CertifiedKey, peer: &DeviceIdentity, side: Side) -> ApprovedPair {
    ApprovedPair::with_role(own, peer.public_key(), Room([5; 32]), side, ALPN).unwrap()
}
fn connection(end: &ApprovedPair) -> Connection {
    started(end.handshake().unwrap())
}
pub(in super::super) fn started(handshake: Handshake) -> Connection {
    match handshake {
        Handshake::A(c) => c.into(),
        Handshake::B(c) => c.into(),
    }
}
pub(in super::super) type Outcome = std::result::Result<(), rustls::Error>;
/// Exchange TLS records in memory until both ends stop; no sockets.
pub(in super::super) fn run(a: &mut Connection, b: &mut Connection) -> (Outcome, Outcome, Vec<u8>) {
    fn flight(from: &mut Connection, to: &mut Connection, wire: &mut Vec<u8>) -> (bool, Outcome) {
        let mut bytes = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut bytes).unwrap();
        }
        wire.extend(&bytes);
        let mut rest = bytes.as_slice();
        while !rest.is_empty() {
            to.read_tls(&mut rest).unwrap();
            if let Err(error) = to.process_new_packets() {
                return (true, Err(error));
            }
        }
        (!bytes.is_empty(), Ok(()))
    }
    let (mut at_a, mut at_b, mut wire) = (Ok(()), Ok(()), Vec::new());
    loop {
        let (sent, result) = flight(a, b, &mut wire);
        at_b = at_b.and(result);
        let (answered, result) = flight(b, a, &mut wire);
        at_a = at_a.and(result);
        if !sent && !answered {
            return (at_a, at_b, wire);
        }
    }
}
fn refused(a: &ApprovedPair, b: &ApprovedPair) -> (Outcome, Outcome) {
    let (mut a, mut b) = (connection(a), connection(b));
    let (at_a, at_b, _) = run(&mut a, &mut b);
    // A TLS 1.3 client completes first and learns of a refusal by alert.
    assert!(at_a.is_err() && at_b.is_err());
    (at_a, at_b)
}
const PIN: rustls::Error =
    rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure);

#[test]
fn room_and_side_are_stable_symmetric_and_domain_separated() {
    let (low, high) = ([1; 32], [2; 32]);
    let (room, side) = rendezvous(&low, &high, None).unwrap();
    // Computed independently: SHA-256(domain || low || high).
    let expected = "0eef92c13b10d37e5b4f943d11d29446ee845f265c922365c06fa5a227b5ec75";
    assert!(room == Room::parse(expected).unwrap());
    assert!(side == Side::A);
    let (same, other) = rendezvous(&high, &low, None).unwrap();
    assert!(same == room && other == Side::B);
    assert!(rendezvous(&low, &[3; 32], None).unwrap().0 != room);
    let mut raw = low.to_vec();
    raw.extend(high);
    let undomained = ring::digest::digest(&ring::digest::SHA256, &raw);
    // The relay sees the room; it must not learn the signed event group.
    for id in [
        crate::freshness::pair_group(low, high).as_slice(),
        undomained.as_ref(),
    ] {
        assert_ne!(room.0.as_slice(), id);
    }
    assert!(rendezvous(&low, &low, None).is_err());
    let own = device();
    assert!(ApprovedPair::new(own.clone(), own.public_key()).is_err());
}
#[test]
fn approved_devices_authenticate_each_other_without_resumption() {
    let (a, b) = devices();
    let left = ApprovedPair::new(a.clone(), b.public_key()).unwrap();
    let right = ApprovedPair::new(b.clone(), a.public_key()).unwrap();
    assert!(left.side() == Side::A && right.side() == Side::B);
    assert!(left.room == right.room);
    for _ in 0..2 {
        let (mut x, mut y) = (connection(&left), connection(&right));
        let (at_a, at_b, wire) = run(&mut x, &mut y);
        assert_eq!((at_a, at_b), (Ok(()), Ok(())));
        for (end, peer) in [(&x, &b), (&y, &a)] {
            assert!(!end.is_handshaking());
            assert_eq!(end.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(end.alpn_protocol(), Some(ALPN[0]));
            assert!(matches!(
                end.handshake_kind(),
                Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
            ));
            let presented = end.peer_certificates().unwrap();
            assert_eq!(presented[0].as_ref(), spki(&peer.public_key()).as_ref());
        }
        // Device keys travel encrypted, so the relay does not see them.
        for key in [a.public_key(), b.public_key()] {
            assert!(!wire.windows(32).any(|w| w == key));
        }
    }
}
#[test]
fn any_other_device_key_is_refused_in_either_role() {
    let ((a, b), other) = (devices(), device());
    // The peer is not the approved device.
    let (at_a, _) = refused(
        &end(certified(&a), &b, Side::A),
        &end(certified(&other), &a, Side::B),
    );
    assert_eq!(at_a, Err(PIN));
    let (_, at_b) = refused(
        &end(certified(&other), &b, Side::A),
        &end(certified(&b), &a, Side::B),
    );
    assert_eq!(at_b, Err(PIN));
    // Approval is needed in both directions.
    let (_, at_b) = refused(
        &end(certified(&a), &b, Side::A),
        &end(certified(&b), &other, Side::B),
    );
    assert_eq!(at_b, Err(PIN));
}
#[test]
fn two_ends_in_the_same_role_never_connect() {
    let (a, b) = devices();
    for side in [Side::A, Side::B] {
        let mut x = connection(&end(certified(&a), &b, side));
        let mut y = connection(&end(certified(&b), &a, side));
        let (at_a, at_b, _) = run(&mut x, &mut y);
        assert!(at_a.is_err() || x.is_handshaking());
        assert!(at_b.is_err() || y.is_handshaking());
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Forgery {
    WrongKey,
    UnofferedScheme,
    SwappedRole,
}
/// Knows the approved public key, but cannot produce its handshake signature.
#[derive(Debug, Clone)]
struct Forger(DeviceKey, Forgery);
impl SigningKey for Forger {
    fn choose_scheme(&self, _: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        Some(Box::new(self.clone()))
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}
impl Signer for Forger {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
        let mut message = message.to_vec();
        if self.1 == Forgery::SwappedRole {
            // "TLS 1.3, server CertificateVerify" <-> "TLS 1.3, client ..."
            let role = if &message[73..79] == b"server" {
                b"client"
            } else {
                b"server"
            };
            message[73..79].copy_from_slice(role);
        }
        self.0.sign(&message)
    }
    fn scheme(&self) -> SignatureScheme {
        if self.1 == Forgery::UnofferedScheme {
            SignatureScheme::ECDSA_NISTP256_SHA256
        } else {
            SignatureScheme::ED25519
        }
    }
}
#[test]
fn presenting_the_approved_key_without_its_exact_signature_is_refused() {
    let ((a, b), other) = (devices(), device());
    for forgery in [
        Forgery::WrongKey,
        Forgery::UnofferedScheme,
        Forgery::SwappedRole,
    ] {
        let forged = |victim: &Arc<DeviceIdentity>| {
            let signer = if forgery == Forgery::WrongKey {
                &other
            } else {
                victim
            };
            CertifiedKey::new(
                vec![spki(&victim.public_key()).as_ref().to_vec().into()],
                Arc::new(Forger(DeviceKey(signer.clone()), forgery)),
            )
        };
        let (at_a, _) = refused(
            &end(certified(&a), &b, Side::A),
            &end(forged(&b), &a, Side::B),
        );
        let (_, at_b) = refused(
            &end(forged(&a), &b, Side::A),
            &end(certified(&b), &a, Side::B),
        );
        for result in [at_a, at_b] {
            let error = result.unwrap_err();
            assert!(
                !matches!(error, rustls::Error::AlertReceived(_)),
                "{forgery:?} was refused by the forger, not by the verifier"
            );
        }
    }
}
#[test]
fn extra_certificates_are_refused() {
    let (a, b) = devices();
    let mut chain = certified(&b);
    chain.cert.push(chain.cert[0].clone());
    let (at_a, _) = refused(&end(certified(&a), &b, Side::A), &end(chain, &a, Side::B));
    assert!(!matches!(at_a, Err(rustls::Error::AlertReceived(_))));
}
#[test]
fn x509_offer_peers_are_refused_in_either_role() {
    let (a, b) = devices();
    let (offer, trusted) = (Identity::new().unwrap(), Identity::new().unwrap());
    let mut x = connection(&end(certified(&a), &b, Side::A));
    let server = server_config(&offer, &trusted.cert).unwrap();
    let mut y = server_connection(server).unwrap().into();
    let (at_a, at_b, _) = run(&mut x, &mut y);
    assert!(at_a.is_err() && at_b.is_err());
    let client = client_config(&offer, &trusted.cert).unwrap();
    let mut x = client_connection(client).unwrap().into();
    let mut y = connection(&end(certified(&b), &a, Side::B));
    let (at_a, at_b, _) = run(&mut x, &mut y);
    assert!(at_a.is_err() && at_b.is_err());
}
#[test]
fn tls12_is_refused_in_either_role() {
    fn record(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![22, 3, 3];
        bytes.extend((body.len() as u16 + 4).to_be_bytes());
        bytes.extend([kind, 0]);
        bytes.extend((body.len() as u16).to_be_bytes());
        bytes.extend(body);
        bytes
    }
    // Legacy version, random and empty session ID; no supported_versions.
    let mut hello = vec![3, 3];
    hello.extend([7; 32]);
    hello.push(0);
    let mut client = hello.clone();
    // ECDHE-ECDSA-AES128-GCM, null compression; Ed25519, X25519.
    client.extend([0, 2, 0xc0, 0x2b, 1, 0]);
    client.extend([0, 16, 0, 13, 0, 4, 0, 2, 8, 7, 0, 10, 0, 4, 0, 2, 0, 29]);
    let mut server = hello;
    server.extend([0xc0, 0x2b, 0]);
    let (a, b) = devices();
    for (end, flight) in [
        (end(certified(&b), &a, Side::B), record(1, &client)),
        (end(certified(&a), &b, Side::A), record(2, &server)),
    ] {
        let mut connection = connection(&end);
        connection.read_tls(&mut flight.as_slice()).unwrap();
        let error = connection.process_new_packets().unwrap_err();
        assert!(
            matches!(error, rustls::Error::PeerIncompatible(_)),
            "unexpected refusal: {error:?}"
        );
    }
}

fn dial(h: &Harness, end: ApprovedPair) -> thread::JoinHandle<R<RelayParts>> {
    let (url, token, outer) = (h.url.clone(), h.token.clone(), h.outer.clone());
    thread::spawn(move || connect_pair(&end, &url, &token, outer))
}
#[test]
fn approved_pair_meets_over_a_blind_relay_and_can_meet_again() {
    let h = Harness::new();
    let (a, b) = devices();
    for _ in 0..2 {
        let left = dial(&h, ApprovedPair::new(a.clone(), b.public_key()).unwrap());
        let right = dial(&h, ApprovedPair::new(b.clone(), a.public_key()).unwrap());
        let (mut reader, mut writer, _a) = left.join().unwrap().unwrap();
        let (mut peer_reader, mut peer_writer, _b) = right.join().unwrap().unwrap();
        let mut bytes = vec![0; SAMPLE.len()];
        writer.write_all(SAMPLE.as_bytes()).unwrap();
        writer.flush().unwrap();
        peer_reader.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, SAMPLE.as_bytes());
        peer_writer.write_all(SAMPLE.as_bytes()).unwrap();
        peer_writer.flush().unwrap();
        reader.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, SAMPLE.as_bytes());
    }
    let seen = h.capture.lock().unwrap();
    assert!(!seen.is_empty());
    assert!(!seen.windows(SAMPLE.len()).any(|w| w == SAMPLE.as_bytes()));
    for key in [a.public_key(), b.public_key()] {
        assert!(!seen.windows(32).any(|w| w == key));
    }
}
#[test]
fn unapproved_key_in_the_right_room_never_gets_a_stream() {
    let h = Harness::new();
    let ((a, b), other) = (devices(), device());
    let approved = ApprovedPair::new(a.clone(), b.public_key()).unwrap();
    let room = approved.room;
    let intruder =
        ApprovedPair::with_role(certified(&other), a.public_key(), room, Side::B, ALPN).unwrap();
    let (left, right) = (dial(&h, approved), dial(&h, intruder));
    assert!(matches!(
        left.join().unwrap(),
        Err(RelayError::PeerAuthentication)
    ));
    assert!(right.join().unwrap().is_err());
}
#[test]
fn a_missing_or_different_inner_protocol_is_refused() {
    let h = Harness::new();
    let (a, b) = devices();
    for protocols in [vec![], vec![b"our-clipboard-pair/2".to_vec()]] {
        let mut left = ApprovedPair::new(a.clone(), b.public_key()).unwrap();
        if let Config::Client(config) = &mut left.config {
            Arc::make_mut(config).alpn_protocols = protocols;
        }
        let right = ApprovedPair::new(b.clone(), a.public_key()).unwrap();
        let (left, right) = (dial(&h, left), dial(&h, right));
        // Both approved keys are right; only the protocol differs.
        assert!(left.join().unwrap().is_err());
        assert!(matches!(
            right.join().unwrap(),
            Err(RelayError::PeerAuthentication)
        ));
    }
}

#[test]
fn a_group_has_its_own_stable_rooms() {
    let (low, high, group) = ([1; 32], [2; 32], GroupId([9; 32]));
    let (room, side) = rendezvous(&low, &high, Some(&group)).unwrap();
    // Computed independently: SHA-256(domain || group || low || high).
    let expected = "5b30be44511892d28ac8bdbc1fae0438c3a2a26f908f42256b7773dab35d0595";
    assert!(room == Room::parse(expected).unwrap() && side == Side::A);
    let (same, other) = rendezvous(&high, &low, Some(&group)).unwrap();
    assert!(same == room && other == Side::B);
    assert!(rendezvous(&low, &high, Some(&GroupId([8; 32]))).unwrap().0 != room);
    assert!(rendezvous(&low, &high, None).unwrap().0 != room);
    assert!(rendezvous(&low, &low, Some(&group)).is_err());
}
#[test]
fn group_members_meet_and_never_connect_to_a_pair_or_another_key() {
    let h = Harness::new();
    let ((a, b), other, group) = (devices(), device(), GroupId([9; 32]));
    let member = |own: &Arc<DeviceIdentity>, peer: &DeviceIdentity| {
        ApprovedPair::in_group(own.clone(), group, peer.public_key()).unwrap()
    };
    let (left, right) = (dial(&h, member(&a, &b)), dial(&h, member(&b, &a)));
    let (_reader, mut writer, _a) = left.join().unwrap().unwrap();
    let (mut reader, _writer, _b) = right.join().unwrap().unwrap();
    writer
        .write_all(b"hello")
        .and_then(|_| writer.flush())
        .unwrap();
    let mut bytes = [0; 5];
    reader.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"hello");

    // Even in the right room, the other mode and another device get no connection.
    let room = || member(&a, &b).room;
    let to_a = |own, protocol| {
        ApprovedPair::with_role(certified(own), a.public_key(), room(), Side::B, protocol).unwrap()
    };
    for wrong in [to_a(&b, ALPN), to_a(&other, GROUP_ALPN)] {
        let (left, right) = (dial(&h, member(&a, &b)), dial(&h, wrong));
        assert!(left.join().unwrap().is_err() && right.join().unwrap().is_err());
    }
}

/// A member which knows the second version of the group protocol, or an older one.
fn member(own: &Arc<DeviceIdentity>, peer: &DeviceIdentity, old: bool) -> ApprovedPair {
    let (key, group) = (peer.public_key(), GroupId([9; 32]));
    let (room, side) = rendezvous(&own.public_key(), &key, Some(&group)).unwrap();
    let protocols: &[&[u8]] = match old {
        true => &[GROUP_FIRST],
        false => &[GROUP_SECOND, GROUP_FIRST],
    };
    let own = DeviceKey::certified(own.clone());
    ApprovedPair::with_role(own, key, room, side, protocols).unwrap()
}
/// Which version two members agree on; a connection between any two versions works.
#[cfg(feature = "clipboard")]
#[test]
fn members_agree_on_the_newest_version_which_both_know() {
    let (a, b) = devices();
    let h = Harness::new();
    // The TLS client, side A, is the one with the lower key; either can be the older one.
    for (old_a, old_b) in [(false, false), (true, false), (false, true), (true, true)] {
        let (left, right) = (member(&a, &b, old_a), member(&b, &a, old_b));
        assert!(left.side() == Side::A && left.room == right.room);
        let (left, right) = (dial(&h, left), dial(&h, right));
        for end in [left, right] {
            let (reader, _writer, _guard) = end.join().unwrap().unwrap();
            assert_eq!(second_group_version(&reader).unwrap(), !old_a && !old_b);
        }
    }
    // A pair never gets there.
    let left = dial(&h, ApprovedPair::new(a.clone(), b.public_key()).unwrap());
    let right = dial(&h, ApprovedPair::new(b.clone(), a.public_key()).unwrap());
    for end in [left, right] {
        let (reader, _writer, _guard) = end.join().unwrap().unwrap();
        assert!(!second_group_version(&reader).unwrap());
    }
}
/// The relay sees the names in the first message and can change them.
#[test]
fn a_relay_cannot_lower_the_version() {
    let (a, b) = devices();
    for lowered in [false, true] {
        let (mut client, mut server) = (
            connection(&member(&a, &b, false)),
            connection(&member(&b, &a, false)),
        );
        let mut first = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut first).unwrap();
        }
        let at = first
            .windows(GROUP_SECOND.len())
            .position(|name| name == GROUP_SECOND)
            .unwrap();
        if lowered {
            first[at..][..GROUP_FIRST.len()].copy_from_slice(GROUP_FIRST);
        }
        server.read_tls(&mut first.as_slice()).unwrap();
        server.process_new_packets().unwrap();
        let (at_client, at_server, _) = run(&mut client, &mut server);
        assert_eq!(at_client.is_ok() && at_server.is_ok(), !lowered);
    }
}
