//! Meeting the other member of a group. Unlike a named approval, who that may be is read from the
//! membership store again for every connection, and both ends agree on one membership head before
//! the session engine sees the link.
use super::link::{Context, Failure};
use super::*;
use crate::{
    identity::DeviceIdentity,
    membership::{
        GroupId,
        exchange::{self, ExchangeError, GroupHello, Introduction},
        store::MembershipStore,
    },
};

pub(super) struct Member {
    identity: Arc<DeviceIdentity>,
    group: GroupId,
    peer: [u8; 32],
    /// Shared with connection attempts, each on its own thread. Holding it also keeps every other
    /// process from changing this profile's membership while the session runs.
    store: Mutex<MembershipStore>,
}
// Only a profile in the system credential store has a group.
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
impl Member {
    /// Sessions connect two devices, so the group must have exactly one other member.
    pub fn new(
        identity: Arc<DeviceIdentity>,
        store: MembershipStore,
    ) -> std::result::Result<Self, &'static str> {
        let peers =
            exchange::peers(&store, &identity.public_key()).map_err(ExchangeError::message)?;
        let mut peers = peers.into_iter();
        let peer = match (peers.next(), peers.next()) {
            (Some(peer), None) => peer,
            (None, _) => {
                return Err("This group has no other device yet; add one with `pair` first.");
            }
            _ => return Err("Group sessions support two devices for now; this group has more."),
        };
        Ok(Self {
            identity,
            group: store.group(),
            peer,
            store: Mutex::new(store),
        })
    }
    pub fn peer(&self) -> [u8; 32] {
        self.peer
    }
    pub fn group(&self) -> GroupId {
        self.group
    }
    /// One end of a new connection, if the peer is still a trusted member at the current head.
    pub fn pair(&self) -> std::result::Result<ApprovedPair, Failure> {
        let store = self.store.lock().map_err(|_| Failure::Local)?;
        let own = self.identity.public_key();
        let peers = exchange::peers(&store, &own).map_err(refused)?;
        if !peers.contains(&self.peer) {
            return Err(refused(ExchangeError::PeerNotAMember));
        }
        ApprovedPair::in_group(self.identity.clone(), self.group, self.peer)
            .map_err(|_| Failure::Local)
    }
    /// Runs on the transport thread. Missing revisions are on disk when this returns.
    pub fn meet(
        &self,
        own: Hello,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> std::result::Result<(Hello, Context), Failure> {
        let own = Introduction {
            key: own.peer.key,
            session: own.peer.session,
            ttl_ms: own.ttl,
            watermark: own.watermark,
        };
        let (GroupHello { from, .. }, head) =
            exchange::meet(&self.store, &self.peer, own, input, output).map_err(refused)?;
        let hello = Hello {
            peer: PublicPeer {
                key: from.key,
                session: from.session,
            },
            ttl: from.ttl_ms,
            watermark: from.watermark,
        };
        let context = Context {
            group: self.group.0,
            membership: head.0,
        };
        Ok((hello, context))
    }
}
/// The reason is printed here, because the status and the retry policy need only its kind.
fn refused(error: ExchangeError) -> Failure {
    use crate::membership::store::StoreError;
    let failure = match error {
        // A device whose head has just moved connects again at once.
        ExchangeError::Transport | ExchangeError::Superseded => return Failure::Transport,
        ExchangeError::InvalidMessage => Failure::Protocol,
        ExchangeError::OtherDevice => Failure::PeerRejected,
        ExchangeError::Conflict => Failure::MembershipConflict,
        ExchangeError::OtherGroup
        | ExchangeError::InvalidHistory
        | ExchangeError::UnknownHead
        | ExchangeError::NotAMember
        | ExchangeError::PeerNotAMember
        | ExchangeError::RefusedByPeer
        // The peer's revisions do not fit beside the stored ones.
        | ExchangeError::Store(StoreError::Full | StoreError::TooManyBranches) => {
            Failure::MembershipRefused
        }
        ExchangeError::Store(_) => Failure::Local,
    };
    eprintln!("GROUP MEMBERSHIP: {}", error.message());
    failure
}
