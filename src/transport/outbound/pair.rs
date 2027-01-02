//! Inner TLS 1.3 authenticated directly by two approved device keys, using
//! RFC 7250 raw public keys. Nothing has to be exchanged before a run: room and
//! TLS role follow from the pinned keys.
use super::*;
use crate::{identity::DeviceIdentity, membership::GroupId};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, PeerIncompatible,
    SignatureAlgorithm, SignatureScheme,
    client::{
        AlwaysResolvesClientRawPublicKeys, Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, verify_tls13_signature_with_raw_key},
    pki_types::{ServerName, SubjectPublicKeyInfoDer, UnixTime, alg_id},
    server::{
        AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
    sign::{CertifiedKey, Signer, SigningKey, public_key_to_spki},
};
/// Visible to the relay. Both ends require one which they have in common, so another protocol or
/// an incompatible later version never shares a session with this one.
const ALPN: &[&[u8]] = &[b"our-clipboard-pair/1"];
const ROOM_DOMAIN: &[u8] = b"our-clipboard/approved-pair-room/v1\0";
/// The same for two members of a group. The separate names keep the two modes apart. The second
/// version has other frames after the same membership exchange. The third one has those as well, and
/// its exchange also carries removals from other branches. The latest is preferred, and a device which
/// only knows an earlier one gets that. TLS covers the offer and the choice with the handshake
/// signatures of both device keys, so a relay can prevent a connection but not lower its version.
const GROUP_ALPN: &[&[u8]] = &[GROUP_THIRD, GROUP_SECOND, GROUP_FIRST];
const GROUP_FIRST: &[u8] = b"our-clipboard-group/1";
const GROUP_SECOND: &[u8] = b"our-clipboard-group/2";
const GROUP_THIRD: &[u8] = b"our-clipboard-group/3";
const GROUP_ROOM_DOMAIN: &[u8] = b"our-clipboard/group-member-room/v1\0";
/// The same for turning an approved pair into a group. It carries membership and never text.
pub(super) const UPGRADE_ALPN: &[&[u8]] = &[b"our-clipboard-pair-upgrade/1"];
const UPGRADE_ROOM_DOMAIN: &[u8] = b"our-clipboard/pair-upgrade-room/v1\0";

pub(super) fn spki(public: &[u8; 32]) -> SubjectPublicKeyInfoDer<'static> {
    public_key_to_spki(&alg_id::ED25519, public)
}

/// Signs handshakes with the loaded device key. It shares the single in-memory
/// identity and exposes no key bytes. TLS 1.3 prefixes what it signs with 64
/// spaces and a TLS context string; every application signature starts with an
/// `our-clipboard/` domain, so neither can stand in for the other.
#[derive(Clone)]
pub(super) struct DeviceKey(Arc<DeviceIdentity>);
impl DeviceKey {
    /// What this device presents: its bare public key and the means to sign with it.
    pub(super) fn certified(identity: Arc<DeviceIdentity>) -> CertifiedKey {
        CertifiedKey::new(
            vec![spki(&identity.public_key()).as_ref().to_vec().into()],
            Arc::new(Self(identity)),
        )
    }
}
impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceKey")
    }
}
impl SigningKey for DeviceKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(spki(&self.0.public_key()))
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}
impl Signer for DeviceKey {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
        Ok(self.0.sign(message).to_vec())
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// Which presented key a handshake accepts. The rule is part of the verifier's type, so a
/// connection cannot be switched from one rule to another.
pub(super) trait KeyRule: std::fmt::Debug + Send + Sync + 'static {
    /// The accepted key, with which the handshake signature must then verify.
    fn accept(
        &self,
        presented: &CertificateDer<'_>,
    ) -> std::result::Result<SubjectPublicKeyInfoDer<'_>, rustls::Error>;
}
pub(super) fn refuse_key() -> rustls::Error {
    CertificateError::ApplicationVerificationFailure.into()
}

/// Accepts exactly one public key, in either TLS role. There is no name, chain
/// or validity period: the owner-signed local approval is the only authority.
#[derive(Debug)]
struct PinnedKey(SubjectPublicKeyInfoDer<'static>);
impl KeyRule for PinnedKey {
    /// Returns the pinned key itself, never received key bytes.
    fn accept(
        &self,
        presented: &CertificateDer<'_>,
    ) -> std::result::Result<SubjectPublicKeyInfoDer<'_>, rustls::Error> {
        if presented.as_ref() != self.0.as_ref() {
            return Err(refuse_key());
        }
        Ok(self.0.as_ref().into())
    }
}

/// Verifies one raw Ed25519 key and its TLS 1.3 handshake signature, in either role.
#[derive(Debug)]
struct RawKeyVerifier<K> {
    rule: K,
    provider: Arc<CryptoProvider>,
}
impl<K: KeyRule> RawKeyVerifier<K> {
    fn check(
        &self,
        presented: &CertificateDer<'_>,
        rest: &[CertificateDer<'_>],
    ) -> std::result::Result<SubjectPublicKeyInfoDer<'_>, rustls::Error> {
        // RFC 7250 sends the bare SubjectPublicKeyInfo instead of a certificate.
        if !rest.is_empty() {
            return Err(refuse_key());
        }
        self.rule.accept(presented)
    }
    fn check_signature(
        &self,
        message: &[u8],
        presented: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let key = self.check(presented, &[])?;
        if signature.scheme != SignatureScheme::ED25519 {
            return Err(PeerIncompatible::NoSignatureSchemesInCommon.into());
        }
        verify_tls13_signature_with_raw_key(
            message,
            &key,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }
}
fn refuse_tls12() -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
    Err(PeerIncompatible::Tls12NotOffered.into())
}
impl<K: KeyRule> ServerCertVerifier for RawKeyVerifier<K> {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity, intermediates)
            .map(|_| ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        refuse_tls12()
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.check_signature(message, cert, signature)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}
impl<K: KeyRule> ClientCertVerifier for RawKeyVerifier<K> {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn client_auth_mandatory(&self) -> bool {
        true
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity, intermediates)
            .map(|_| ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        refuse_tls12()
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.check_signature(message, cert, signature)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Both ends compute the same room; the lower key is side A, the TLS client.
/// The room is routing metadata, not a secret: whoever knows both public keys
/// can compute it. It differs from every other identifier of the pair. In a group
/// it also depends on the group, so it differs from the room of an approved pair.
fn rendezvous(own: &[u8; 32], peer: &[u8; 32], group: Option<&GroupId>) -> R<(Room, Side)> {
    match group {
        None => room_of(own, peer, &[ROOM_DOMAIN]),
        Some(group) => room_of(own, peer, &[GROUP_ROOM_DOMAIN, &group.0]),
    }
}
fn room_of(own: &[u8; 32], peer: &[u8; 32], purpose: &[&[u8]]) -> R<(Room, Side)> {
    let (side, low, high) = match own.cmp(peer) {
        std::cmp::Ordering::Less => (Side::A, own, peer),
        std::cmp::Ordering::Greater => (Side::B, peer, own),
        std::cmp::Ordering::Equal => return Err(RelayError::Configuration),
    };
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    for part in purpose {
        digest.update(part);
    }
    digest.update(low);
    digest.update(high);
    let room = digest
        .finish()
        .as_ref()
        .try_into()
        .map_err(|_| RelayError::Configuration)?;
    if room == [0; 32] {
        return Err(RelayError::Configuration);
    }
    Ok((Room(room), side))
}

pub(super) enum Config {
    Client(Arc<ClientConfig>),
    Server(Arc<ServerConfig>),
}
impl Config {
    /// TLS 1.3 only, one of these ALPN protocols with the preferred one first, raw keys in both
    /// directions, peer judged by `rule`.
    pub(super) fn raw_key(
        own: CertifiedKey,
        rule: impl KeyRule,
        side: Side,
        protocols: &[&[u8]],
    ) -> R<Self> {
        let own = Arc::new(own);
        let protocols: Vec<_> = protocols.iter().map(|name| name.to_vec()).collect();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Arc::new(RawKeyVerifier {
            rule,
            provider: provider.clone(),
        });
        // No resumption in either role: every connection proves both keys again.
        Ok(match side {
            Side::A => {
                let mut config = ClientConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .map_err(|_| RelayError::Configuration)?
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
                        own,
                    )));
                config.alpn_protocols = protocols;
                config.resumption = Resumption::disabled();
                config.enable_sni = false;
                Self::Client(Arc::new(config))
            }
            Side::B => {
                let mut config = ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .map_err(|_| RelayError::Configuration)?
                    .with_client_cert_verifier(verifier)
                    .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(own)));
                config.alpn_protocols = protocols;
                config.session_storage = Arc::new(NoServerSessionStorage {});
                config.send_tls13_tickets = 0;
                Self::Server(Arc::new(config))
            }
        })
    }
    pub(super) fn handshake(&self) -> R<Handshake> {
        Ok(match self {
            Self::Client(config) => Handshake::A(client_connection(config.clone())?),
            Self::Server(config) => Handshake::B(server_connection(config.clone())?),
        })
    }
}
/// One end of a connection to exactly one device. The peer key must come from an
/// authenticated local approval, or from the current member list of this device's
/// group; never from the network.
pub struct ApprovedPair {
    pub(super) room: Room,
    side: Side,
    config: Config,
    pub(super) protocols: &'static [&'static [u8]],
}
impl ApprovedPair {
    pub fn new(identity: Arc<DeviceIdentity>, peer: [u8; 32]) -> R<Self> {
        let (room, side) = rendezvous(&identity.public_key(), &peer, None)?;
        Self::with_role(DeviceKey::certified(identity), peer, room, side, ALPN)
    }
    /// Two members of `group`. `peer` has to come from [`crate::membership::exchange::peers`],
    /// asked again for every connection.
    pub fn in_group(identity: Arc<DeviceIdentity>, group: GroupId, peer: [u8; 32]) -> R<Self> {
        let (room, side) = rendezvous(&identity.public_key(), &peer, Some(&group))?;
        Self::with_role(DeviceKey::certified(identity), peer, room, side, GROUP_ALPN)
    }
    /// The same as a build does it which knows the group protocol only up to this version.
    #[cfg(all(test, feature = "clipboard"))]
    pub(crate) fn in_group_up_to(
        version: u8,
        identity: Arc<DeviceIdentity>,
        group: GroupId,
        peer: [u8; 32],
    ) -> R<Self> {
        let (room, side) = rendezvous(&identity.public_key(), &peer, Some(&group))?;
        let own = DeviceKey::certified(identity);
        let known = &GROUP_ALPN[GROUP_ALPN.len() - usize::from(version)..];
        Self::with_role(own, peer, room, side, known)
    }
    /// The approved pair, meeting to become a group. A session of the pair, which may be waiting
    /// in its own room meanwhile, is never met.
    pub(super) fn for_upgrade(identity: Arc<DeviceIdentity>, peer: [u8; 32]) -> R<Self> {
        let (room, side) = room_of(&identity.public_key(), &peer, &[UPGRADE_ROOM_DOMAIN])?;
        Self::with_role(
            DeviceKey::certified(identity),
            peer,
            room,
            side,
            UPGRADE_ALPN,
        )
    }
    fn with_role(
        own: CertifiedKey,
        peer: [u8; 32],
        room: Room,
        side: Side,
        protocols: &'static [&'static [u8]],
    ) -> R<Self> {
        Ok(Self {
            room,
            side,
            config: Config::raw_key(own, PinnedKey(spki(&peer)), side, protocols)?,
            protocols,
        })
    }
    pub fn side(&self) -> Side {
        self.side
    }
    pub(super) fn handshake(&self) -> R<Handshake> {
        self.config.handshake()
    }
}
/// Join the pair's derived room with the relay's usual access credential and
/// require both device keys. There is no fallback to offers.
pub fn connect_pair(
    pair: &ApprovedPair,
    url: &str,
    token: &AccessToken,
    outer: Arc<ClientConfig>,
) -> R<RelayParts> {
    connect_pair_controlled(pair, url, token, outer, None, None)
}
pub(crate) fn connect_pair_controlled(
    pair: &ApprovedPair,
    url: &str,
    token: &AccessToken,
    outer: Arc<ClientConfig>,
    control: Option<&SetupControl>,
    patience: Option<&Patience>,
) -> R<RelayParts> {
    connect_patiently(
        (url, token, outer),
        pair.room,
        pair.handshake()?,
        pair.protocols,
        control,
        patience,
    )
}
/// [`connect_pair_controlled`] without a relay, over a connection which is there already.
#[cfg(test)]
pub(in crate::transport) fn connect_pair_direct(
    pair: &ApprovedPair,
    socket: TcpStream,
    control: Option<&SetupControl>,
) -> R<RelayParts> {
    connect_direct(socket, pair.handshake()?, pair.protocols, control)
}
/// The version of the group protocol which the two members agreed on, or 0 for a pair.
#[cfg(any(feature = "clipboard", feature = "os-keyring"))]
pub(crate) fn group_version(connection: &RelayReader) -> R<u8> {
    let stream = connection.0.stream.lock();
    let stream = stream.map_err(|_| RelayError::Transport)?;
    let agreed = stream.protocol();
    let known = [GROUP_FIRST, GROUP_SECOND, GROUP_THIRD]
        .into_iter()
        .zip(1..);
    Ok(known
        .filter(|(name, _)| agreed == Some(*name))
        .map(|(_, version)| version)
        .next()
        .unwrap_or(0))
}
#[cfg(test)]
pub(super) mod tests;
