//! Inner TLS 1.3 authenticated directly by two approved device keys, using
//! RFC 7250 raw public keys. Nothing has to be exchanged before a run: room and
//! TLS role follow from the pinned keys.
use super::*;
use crate::identity::DeviceIdentity;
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
/// Visible to the relay. Both ends require it, so another protocol or an
/// incompatible later version never shares a session with this one.
const ALPN: &[u8] = b"our-clipboard-pair/1";
const ROOM_DOMAIN: &[u8] = b"our-clipboard/approved-pair-room/v1\0";

fn spki(public: &[u8; 32]) -> SubjectPublicKeyInfoDer<'static> {
    public_key_to_spki(&alg_id::ED25519, public)
}

/// Signs handshakes with the loaded device key. It shares the single in-memory
/// identity and exposes no key bytes. TLS 1.3 prefixes what it signs with 64
/// spaces and a TLS context string; every application signature starts with an
/// `our-clipboard/` domain, so neither can stand in for the other.
#[derive(Clone)]
struct DeviceKey(Arc<DeviceIdentity>);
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

/// Accepts exactly one public key, in either TLS role. There is no name, chain
/// or validity period: the owner-signed local approval is the only authority.
#[derive(Debug)]
struct PinnedKey {
    spki: SubjectPublicKeyInfoDer<'static>,
    provider: Arc<CryptoProvider>,
}
impl PinnedKey {
    fn check(
        &self,
        presented: &CertificateDer<'_>,
        rest: &[CertificateDer<'_>],
    ) -> std::result::Result<(), rustls::Error> {
        // RFC 7250 sends the bare SubjectPublicKeyInfo instead of a certificate.
        if presented.as_ref() != self.spki.as_ref() || !rest.is_empty() {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        Ok(())
    }
    fn check_signature(
        &self,
        message: &[u8],
        presented: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.check(presented, &[])?;
        if signature.scheme != SignatureScheme::ED25519 {
            return Err(PeerIncompatible::NoSignatureSchemesInCommon.into());
        }
        // Verified with the pinned key itself, never with received key bytes.
        verify_tls13_signature_with_raw_key(
            message,
            &self.spki,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }
}
fn refuse_tls12() -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
    Err(PeerIncompatible::Tls12NotOffered.into())
}
impl ServerCertVerifier for PinnedKey {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity, intermediates)
            .map(|()| ServerCertVerified::assertion())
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
impl ClientCertVerifier for PinnedKey {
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
            .map(|()| ClientCertVerified::assertion())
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
/// can compute it. It differs from every other identifier of the pair.
fn rendezvous(own: &[u8; 32], peer: &[u8; 32]) -> R<(Room, Side)> {
    let (side, low, high) = match own.cmp(peer) {
        std::cmp::Ordering::Less => (Side::A, own, peer),
        std::cmp::Ordering::Greater => (Side::B, peer, own),
        std::cmp::Ordering::Equal => return Err(RelayError::Configuration),
    };
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    for part in [ROOM_DOMAIN, low, high] {
        digest.update(part);
    }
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

enum Config {
    Client(Arc<ClientConfig>),
    Server(Arc<ServerConfig>),
}
/// One end of an explicitly approved pair. The peer key must come from an
/// authenticated local approval, never from the network.
pub struct ApprovedPair {
    room: Room,
    side: Side,
    config: Config,
}
impl ApprovedPair {
    pub fn new(identity: Arc<DeviceIdentity>, peer: [u8; 32]) -> R<Self> {
        let (room, side) = rendezvous(&identity.public_key(), &peer)?;
        let own = CertifiedKey::new(
            vec![spki(&identity.public_key()).as_ref().to_vec().into()],
            Arc::new(DeviceKey(identity)),
        );
        Self::with_role(own, peer, room, side)
    }
    fn with_role(own: CertifiedKey, peer: [u8; 32], room: Room, side: Side) -> R<Self> {
        let own = Arc::new(own);
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let pinned = Arc::new(PinnedKey {
            spki: spki(&peer),
            provider: provider.clone(),
        });
        // No resumption in either role: every connection proves both keys again.
        let config = match side {
            Side::A => {
                let mut config = ClientConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .map_err(|_| RelayError::Configuration)?
                    .dangerous()
                    .with_custom_certificate_verifier(pinned)
                    .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
                        own,
                    )));
                config.alpn_protocols = vec![ALPN.to_vec()];
                config.resumption = Resumption::disabled();
                config.enable_sni = false;
                Config::Client(Arc::new(config))
            }
            Side::B => {
                let mut config = ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .map_err(|_| RelayError::Configuration)?
                    .with_client_cert_verifier(pinned)
                    .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(own)));
                config.alpn_protocols = vec![ALPN.to_vec()];
                config.session_storage = Arc::new(NoServerSessionStorage {});
                config.send_tls13_tickets = 0;
                Config::Server(Arc::new(config))
            }
        };
        Ok(Self { room, side, config })
    }
    pub fn side(&self) -> Side {
        self.side
    }
    fn handshake(&self) -> R<Handshake> {
        Ok(match &self.config {
            Config::Client(config) => Handshake::A(client_connection(config.clone())?),
            Config::Server(config) => Handshake::B(server_connection(config.clone())?),
        })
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
    connect_pair_controlled(pair, url, token, outer, None)
}
pub(crate) fn connect_pair_controlled(
    pair: &ApprovedPair,
    url: &str,
    token: &AccessToken,
    outer: Arc<ClientConfig>,
    control: Option<&SetupControl>,
) -> R<RelayParts> {
    connect_inner(
        (url, token, outer),
        pair.room,
        pair.handshake()?,
        Some(ALPN),
        control,
    )
}
#[cfg(test)]
mod tests;
