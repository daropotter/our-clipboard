//! The other members of a group. Unlike a named approval, who that may be is read from the
//! membership store again for every connection, and both ends agree on one membership head before
//! the session engine sees the link.
use super::channel::Channel;
use super::dismissal::{Dismissal, Dismissed, End};
use super::link::{Context, Failure, Relay};
use super::*;
use crate::{
    identity::{DeviceId, DeviceIdentity},
    membership::{
        GroupId, MAX_GROUP_DEVICES,
        exchange::{self, Contents, ExchangeError, Introduction},
        store::MembershipStore,
    },
};
use std::{
    collections::BTreeSet,
    sync::{MutexGuard, TryLockError},
};

const TOO_MANY: &str = "This group has more than five devices, which sessions do not support.";

pub(super) struct Member {
    identity: Arc<DeviceIdentity>,
    group: GroupId,
    /// Shared with connection attempts, each on its own thread. Holding it also keeps every other
    /// process from changing this profile's membership while the session runs.
    store: Mutex<MembershipStore>,
    /// Dropped after the store, so whoever watches it knows when another session can open that.
    closed: Arc<()>,
    /// Connects as a version before `our-clipboard-group/2` does.
    #[cfg(test)]
    pub first_version_only: bool,
}
/// What the store said when it was last asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Standing {
    pub head: [u8; 32],
    /// See [`MembershipStore::entries`]. A removal on another branch takes trust away without moving
    /// the head.
    entries: usize,
    pub removal_generation: u64,
    /// Whom this device may connect to. Empty if it may connect to nobody, for example because it
    /// is no longer a member itself.
    pub peers: BTreeSet<[u8; 32]>,
}
impl Standing {
    fn is_of(&self, store: &MembershipStore) -> Result<bool> {
        let head = store.head().map_err(|_| Error::Worker)?.0;
        let entries = store.entries().map_err(|_| Error::Worker)?;
        let removal_generation = store.removal_generation().map_err(|_| Error::Worker)?;
        Ok((head, entries, removal_generation)
            == (self.head, self.entries, self.removal_generation))
    }
}
/// Also read in a log, by somebody who has not started the client by hand.
pub(super) const NO_LONGER: &str = "This device is not a member of the group any more: a member has removed it. 'our-clipboard group leave' deletes its old member list. Then it can be paired again.";
// Only a profile in the system credential store has a group.
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
impl Member {
    pub fn new(
        identity: Arc<DeviceIdentity>,
        store: MembershipStore,
    ) -> std::result::Result<Self, &'static str> {
        let peers =
            exchange::peers(&store, &identity.public_key()).map_err(|error| match error {
                ExchangeError::NotAMember => NO_LONGER,
                error => error.message(),
            })?;
        if peers.is_empty() {
            return Err("This group has no other device yet; add one with `pair` first.");
        }
        if peers.len() >= MAX_GROUP_DEVICES {
            return Err(TOO_MANY);
        }
        Ok(Self {
            identity,
            group: store.group(),
            store: Mutex::new(store),
            closed: Arc::new(()),
            #[cfg(test)]
            first_version_only: false,
        })
    }
    /// Has no strong reference left once the store is closed.
    pub fn closed(&self) -> std::sync::Weak<()> {
        Arc::downgrade(&self.closed)
    }
    pub fn group(&self) -> GroupId {
        self.group
    }
    /// The only source of peer keys. A group which is too large is refused as a whole: leaving
    /// out some of its members would be an arbitrary choice.
    fn peers(&self, store: &MembershipStore) -> std::result::Result<BTreeSet<[u8; 32]>, Failure> {
        let peers = exchange::peers(store, &self.identity.public_key()).map_err(refused)?;
        if peers.len() >= MAX_GROUP_DEVICES {
            eprintln!("GROUP MEMBERSHIP: {TOO_MANY}");
            return Err(Failure::MembershipRefused);
        }
        Ok(peers)
    }
    fn read(&self, store: &MembershipStore) -> Result<Standing> {
        let peers = match self.peers(store) {
            Ok(peers) => peers,
            Err(Failure::MembershipRefused) => BTreeSet::new(),
            Err(failure) => return Err(failure.error()),
        };
        Ok(Standing {
            head: store.head().map_err(|_| Error::Worker)?.0,
            entries: store.entries().map_err(|_| Error::Worker)?,
            removal_generation: store.removal_generation().map_err(|_| Error::Worker)?,
            peers,
        })
    }
    pub fn key(&self) -> [u8; 32] {
        self.identity.public_key()
    }
    /// See [`MembershipStore::dismissed`] and [`MembershipStore::farewells`]. Nobody, if this device is out
    /// itself.
    fn dismissed(&self) -> Result<Vec<Dismissed>> {
        let store = self.store.lock().map_err(|_| Error::Worker)?;
        if self.peers(&store).is_ok() {
            let removed = store.dismissed().map_err(|_| Error::Worker)?;
            let removed = removed
                .into_iter()
                .map(|(key, removal)| (key, End::Removed(removal)));
            let left = store.farewells().map_err(|_| Error::Worker)?;
            let left = left
                .into_iter()
                .map(|notice| (notice.device, End::Left(notice.clone())));
            return Ok(removed.chain(left).collect());
        }
        Ok(Vec::new())
    }
    /// See [`exchange::dismiss`] and [`exchange::acknowledge`].
    pub fn dismiss(
        &self,
        peer: &[u8; 32],
        end: &End,
        contents: exchange::Contents,
        input: &mut impl std::io::Read,
        output: &mut impl std::io::Write,
    ) -> std::result::Result<exchange::Answer, ExchangeError> {
        let ends = (&self.key(), peer);
        match end {
            End::Removed(removal) => {
                exchange::dismiss(&self.store, ends, removal, contents, input, output)
            }
            // An earlier version has never left like this, and cannot be told anything of the kind.
            End::Left(_) if contents == Contents::History => Ok(exchange::Answer::Nothing),
            End::Left(notice) => exchange::acknowledge(&self.store, ends, notice, input, output),
        }
    }
    /// One end of a connection which only tells `key` that it was removed. None if it is trusted.
    pub fn pair_with_removed(&self, key: &[u8; 32]) -> Option<ApprovedPair> {
        let store = self.store.lock().ok()?;
        if self.peers(&store).ok()?.contains(key) {
            return None;
        }
        ApprovedPair::in_group(self.identity.clone(), self.group, *key).ok()
    }
    pub fn standing(&self) -> Result<Standing> {
        self.read(&*self.store.lock().map_err(|_| Error::Worker)?)
    }
    /// The new standing, if a connection has changed it since `known`. Cheap enough to be asked
    /// all the time, and never waits, so None does not mean that nothing has changed: whoever is
    /// about to pass text on has to ask [`Self::unmoved`].
    pub fn moved(&self, known: &Standing) -> Result<Option<Standing>> {
        let store = match self.store.try_lock() {
            Ok(store) => store,
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Poisoned(_)) => return Err(Error::Worker),
        };
        if known.is_of(&store)? {
            return Ok(None);
        }
        self.read(&store).map(Some)
    }
    /// The locked store, if it still says exactly `known`. No connection can store a change before
    /// the guard is dropped. Never waits: None if the store has changed or is just being used.
    pub fn unmoved(&self, known: &Standing) -> Result<Option<MutexGuard<'_, MembershipStore>>> {
        let store = match self.store.try_lock() {
            Ok(store) => store,
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Poisoned(_)) => return Err(Error::Worker),
        };
        Ok(known.is_of(&store)?.then_some(store))
    }
    /// One end of a new connection to `peer`, if it is still a trusted member at the current head.
    pub fn pair(&self, peer: &[u8; 32]) -> std::result::Result<ApprovedPair, Failure> {
        let store = self.store.lock().map_err(|_| Failure::Local)?;
        if !self.peers(&store)?.contains(peer) {
            return Err(refused(ExchangeError::PeerNotAMember));
        }
        #[cfg(test)]
        if self.first_version_only {
            return ApprovedPair::in_group_up_to(1, self.identity.clone(), self.group, *peer)
                .map_err(|_| Failure::Local);
        }
        ApprovedPair::in_group(self.identity.clone(), self.group, *peer).map_err(|_| Failure::Local)
    }
    /// Runs on the transport thread. Missing revisions are on disk when this returns.
    pub fn meet(
        &self,
        peer: &[u8; 32],
        own: Hello,
        contents: Contents,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> std::result::Result<(Hello, Context), Failure> {
        let own = Introduction {
            key: own.peer.key,
            session: own.peer.session,
            ttl_ms: own.ttl,
            watermark: own.watermark,
        };
        let agreed = exchange::meet_with(&self.store, peer, own, contents, input, output)
            .map_err(refused)?;
        let from = agreed.hello.from;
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
            membership: agreed.head.0,
            removal_generation: agreed.removal_generation,
        };
        Ok((hello, context))
    }
}
/// The channels which a group session should have, following the membership store.
pub(super) struct Roster {
    pub member: Arc<Member>,
    pub standing: Standing,
    /// None only where a test supplies every connection.
    relay: Option<Relay>,
    next: link::LinkId,
    /// Boxed, since a pair has none and most groups need none.
    dismissal: Box<Dismissal>,
}
impl Roster {
    pub fn new(member: Arc<Member>, relay: Option<Relay>) -> Result<Self> {
        let mut roster = Self {
            standing: member.standing()?,
            member,
            relay,
            next: 0,
            dismissal: Box::default(),
        };
        roster.follow(roster.standing.clone())?;
        Ok(roster)
    }
    pub fn follow(&mut self, standing: Standing) -> Result<()> {
        self.standing = standing;
        (self.dismissal).follow(self.member.dismissed()?, &self.standing.peers);
        Ok(())
    }
    /// Look for removed devices which do not know it. Never waits.
    pub fn dismiss(&mut self, now: u64) {
        if let Some(relay) = &self.relay {
            self.dismissal.go_on(&self.member, relay, now);
        }
    }
    fn reconnector(&self, key: [u8; 32]) -> Option<Arc<Reconnector>> {
        self.relay.as_ref().map(|relay| {
            Arc::new(Reconnector {
                tls: PeerTls::Group(self.member.clone(), key),
                relay: relay.clone(),
                cancel: Arc::new(AtomicBool::new(false)),
            })
        })
    }
    /// A channel for every peer which has none yet.
    pub fn fill(&mut self, channels: &mut Vec<Channel>, now: u64) {
        for key in self.standing.peers.clone() {
            if channels.iter().any(|channel| channel.key == key) {
                continue;
            }
            // Counted from 1 for the user, like the `link` of a status record.
            let name = format!("link {}", self.next + 1);
            let device = DeviceId::from_public_key(&key);
            eprintln!("[{name}] Group member to meet: {}", device.fingerprint());
            let mut channel = Channel::new(self.next, name, key, None, now);
            self.renew(&mut channel);
            channels.push(channel);
            self.next += 1;
        }
    }
    /// End the attempts of this channel; later ones start afresh.
    pub fn renew(&self, channel: &mut Channel) {
        channel.attempt = None;
        channel.relay = self.reconnector(channel.key);
        // Dropping the old guard cancels what still runs.
        channel.cancel = channel.relay.as_ref().map(|relay| relay.cancel_on_drop());
    }
    /// Channels of devices which this one may not connect to any more. If it may connect to
    /// nobody, they are kept: their attempts are refused before anything is dialed, which is what
    /// the status then shows.
    pub fn outdated(&self, channels: &[Channel]) -> Vec<[u8; 32]> {
        channels
            .iter()
            .map(|channel| channel.key)
            .filter(|key| !self.standing.peers.contains(key))
            .collect()
    }
}
/// The reason is printed here, because the status and the retry policy need only its kind.
fn refused(error: ExchangeError) -> Failure {
    use crate::membership::store::StoreError;
    let failure = match error {
        // A device whose head has just moved connects again at once.
        ExchangeError::Transport | ExchangeError::Superseded => return Failure::Transport,
        // Nothing is wrong with this device. The other one will find out, or go away.
        ExchangeError::NothingNew => Failure::Transport,
        ExchangeError::InvalidMessage => Failure::Protocol,
        ExchangeError::OtherDevice => Failure::PeerRejected,
        ExchangeError::Conflict | ExchangeError::LetsBackIn | ExchangeError::TrustDiffers => {
            Failure::MembershipConflict
        }
        ExchangeError::OtherGroup
        | ExchangeError::InvalidHistory
        | ExchangeError::UnknownHead
        | ExchangeError::NotAMember
        | ExchangeError::Removed
        | ExchangeError::PeerLeft
        | ExchangeError::PeerNotAMember
        | ExchangeError::RefusedByPeer
        | ExchangeError::Store(StoreError::Full) => Failure::MembershipRefused,
        ExchangeError::Store(_) => Failure::Local,
    };
    eprintln!("GROUP MEMBERSHIP: {}", error.message());
    failure
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::membership::{
        Revision,
        store::tests::{self as members, OWNER, key, serial},
    };

    #[test]
    fn a_message_which_would_let_somebody_back_in_is_a_conflict_with_its_own_reason() {
        let error = ExchangeError::LetsBackIn;
        assert_eq!(refused(error), Failure::MembershipConflict);
        assert_ne!(error.message(), ExchangeError::Conflict.message());
    }

    fn history(devices: u8) -> Vec<Revision> {
        let mut history = vec![members::genesis()];
        for seed in 2..=devices {
            history.push(members::join(history.last().unwrap(), OWNER, seed, true));
        }
        history
    }
    /// Device 1 in a group of its first `devices` devices.
    fn member(devices: u8) -> (tempfile::TempDir, std::result::Result<Member, &'static str>) {
        let directory = members::profile();
        let history = history(devices);
        let store =
            MembershipStore::initialize(directory.path(), key(OWNER), members::group(), &history)
                .unwrap();
        let identity = Arc::new(DeviceIdentity::from_test_seed(OWNER));
        let member = Member::new(identity, store);
        (directory, member)
    }
    pub fn depart(member: &Member, notice: crate::membership::LeaveNotice) {
        member.store.lock().unwrap().depart(&[notice]).unwrap();
    }
    pub fn append(member: &Member, revisions: &[Revision]) {
        member.store.lock().unwrap().append(revisions).unwrap();
    }

    #[test]
    fn a_session_takes_two_to_five_devices() {
        let _serial = serial();
        for (devices, accepted) in [(1, false), (2, true), (5, true), (6, false)] {
            assert_eq!(member(devices).1.is_ok(), accepted, "{devices} devices");
        }
    }
    #[test]
    fn a_changed_store_is_noticed_once_and_decides_who_may_connect() {
        let _serial = serial();
        let (_directory, member) = member(3);
        let member = Arc::new(member.unwrap());
        let mut roster = Roster::new(member.clone(), None).unwrap();
        assert_eq!(roster.standing.peers, BTreeSet::from([key(2), key(3)]));
        assert_eq!(member.moved(&roster.standing), Ok(None));
        let mut channels = Vec::new();
        roster.fill(&mut channels, 0);
        assert!(roster.outdated(&channels).is_empty());

        assert!(member.unmoved(&roster.standing).unwrap().is_some());
        let head = history(3).pop().unwrap();
        let removed = members::remove(&head, 2, 3);
        append(&member, std::slice::from_ref(&removed));
        assert!(member.unmoved(&roster.standing).unwrap().is_none());
        roster.standing = member.moved(&roster.standing).unwrap().unwrap();
        assert_eq!(member.moved(&roster.standing), Ok(None));
        assert_eq!(roster.standing.head, removed.body().id().unwrap().0);
        assert_eq!(roster.outdated(&channels), [key(3)]);
        assert!(member.pair(&key(2)).is_ok());
        assert_eq!(member.pair(&key(3)).err(), Some(Failure::MembershipRefused));
    }
    /// A removal on another branch takes trust away, although this device's head stays.
    #[test]
    fn a_removal_on_another_branch_is_noticed_too() {
        let _serial = serial();
        let (_directory, member) = member(3);
        let member = member.unwrap();
        let head = history(3).pop().unwrap();
        append(&member, &[members::join(&head, OWNER, 4, false)]);
        let before = member.standing().unwrap();
        assert!(before.peers.contains(&key(3)));
        append(&member, &[members::remove(&head, 2, 3)]);
        assert!(member.unmoved(&before).unwrap().is_none());
        let after = member.moved(&before).unwrap().unwrap();
        assert_eq!(after.head, before.head);
        assert_eq!(after.peers, BTreeSet::from([key(2), key(4)]));
    }
    #[test]
    fn a_group_which_grows_too_large_is_refused_as_a_whole() {
        let _serial = serial();
        let (_directory, member) = member(5);
        let member = member.unwrap();
        let sixth = members::join(&history(5).pop().unwrap(), 2, 6, false);
        append(&member, &[sixth]);
        assert!(member.standing().unwrap().peers.is_empty());
        assert_eq!(member.pair(&key(2)).err(), Some(Failure::MembershipRefused));
    }
}
