//! Bringing two members to the same membership head before anything else passes between them.
//!
//! The two devices are already connected through TLS pinned to one device key each. Both then
//! run [`meet`] with the same steps:
//!
//! ```text
//! both    hello       group, head, height, key, session, TTL, Lamport watermark
//! first   revisions   its history without what it knows the other to have  } only if the
//! second  revisions   the same, after storing the first batch              } heads differ
//! both    head        where this device stands now, after storing
//! ```
//!
//! The device with the greater claimed height sends first, because it usually knows the other's
//! head and can leave out the shared part; the lower key breaks a tie. The two never send
//! revisions at the same time, so neither can block the other by not reading. The height is a hint
//! for this order only. It never decides which history is right.
//!
//! **Removals from other branches** do not show in the head, so two devices at the same head can
//! differ in them. From the third version of the group protocol on, which both ends have agreed on in
//! the TLS handshake, both turns are always taken, and each has more messages:
//!
//! ```text
//! revisions   as above, or none if the heads are the same
//! revisions   what its removals from other branches rest on     MembershipStore::beside
//! in force    which of these removals are in force there        MembershipStore::in_force
//! ```
//!
//! The receiver judges those removals by its own rules. A sender says that they are in force there and
//! cannot make them so elsewhere. It only says in which order all this counts: first its history and those
//! removals, and then the rest. It could say the same in two meetings, so that gives it no power.
//!
//! The two can therefore still trust different devices. Then **nothing may pass between them**: each
//! would hand on the text of the other to whom that one has put out. So
//! the last message also names whom its sender trusts, as a hash, and it is a conflict if that is not the
//! same. A member of an earlier version can neither be told of such a removal nor say whom it
//! trusts, so nothing passes to one while such a removal is in force here for a listed member.
//!
//! **Nothing is taken from the peer's word.** Received revisions go through
//! [`MembershipStore::append`], which judges them with all it already holds and commits them to
//! disk, or changes nothing. A peer whose head is still unknown after that has not justified it.
//!
//! **[`meet`] returns a head only if** both devices stand at exactly that revision and both are
//! trusted members there ([`Chain::may_exchange`]). Every other end is an error, after which the
//! caller must close the connection. A fork is such an error: both devices keep both branches, so
//! that it can be shown, and neither moves.
//!
//! **One store serves all connections of this device.** It is locked only to read or to change it,
//! never while this device waits for a peer, so a slow peer holds up nobody else. Another
//! connection can therefore move the head in between. What was already said on this one is then
//! outdated, and the exchange ends with [`ExchangeError::Superseded`]; the next one starts from
//! the new head.
//!
//! The caller sets the time limit, by making the streams fail when it has passed.
use super::{
    chain::{Chain, HeadRelation, MAX_CHAIN_BYTES, MAX_CHAIN_REVISIONS, Revoked},
    store::{MAX_BESIDE_HISTORIES, MAX_TOLD_REMOVALS, MembershipStore, StoreError},
    *,
};
use crate::events::SessionId;
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    sync::{Mutex, MutexGuard},
};

#[cfg(test)]
mod tests;

/// The version-1 hello belongs to an approved pair and has another TLS protocol name.
const HELLO_MAGIC: &[u8; 5] = b"OChl\x02";
/// No capability is defined yet; an unknown bit is refused.
const HELLO_FLAGS: u8 = 0;
pub(crate) const HELLO_BYTES: usize = 5 + 1 + 4 + 32 + 32 + 8 + 32 + 16 + 8;
pub const MAX_TTL_MS: u32 = 30_000;

const MAGIC: &[u8; 5] = b"OCmx\x01";
const REVISIONS: u8 = 1;
const HEAD: u8 = 2;
const REFUSED: u8 = 3;
const IN_FORCE: u8 = 7;
const TRUSTED_DOMAIN: &[u8] = b"our-clipboard/trusted-members/v1\0";

/// Why the two devices did not agree. Carries no name, key, identifier or content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeError {
    /// The connection ended or its time limit passed.
    Transport,
    /// Malformed, oversized or out of turn.
    InvalidMessage,
    /// The peer belongs to another group.
    OtherGroup,
    /// The hello names another device than the one the connection was made for.
    OtherDevice,
    /// The peer's revisions break the rules of the group. Nothing of them was stored.
    InvalidHistory,
    /// The peer named a head whose history it did not show.
    UnknownHead,
    /// The two histories have forked.
    Conflict,
    /// The two stand at the same head, but only one of them has applied a removal from another branch.
    TrustDiffers,
    /// This device is not, or no longer, a member.
    NotAMember,
    /// The peer is not, or no longer, a member.
    PeerNotAMember,
    /// The peer ended the exchange for a reason of its own.
    RefusedByPeer,
    /// Another connection moved this device's head meanwhile. Nothing is wrong; connect again.
    Superseded,
    /// This device could not keep or read its own membership data.
    Store(StoreError),
}
impl ExchangeError {
    pub fn message(self) -> &'static str {
        match self {
            Self::Transport => "The connection ended before group membership was agreed.",
            Self::InvalidMessage => "The peer sent an invalid membership message.",
            Self::OtherGroup => "The peer belongs to another group.",
            Self::OtherDevice => "The peer introduced itself as another device.",
            Self::InvalidHistory => "The peer's membership history breaks the group's rules.",
            Self::UnknownHead => "The peer did not show the history of its membership state.",
            Self::Conflict => "The devices have conflicting group memberships; nothing is shared.",
            Self::TrustDiffers => {
                "The devices do not agree on who was removed; nothing is shared. Update the older one, or remove that device from the list which both have."
            }
            Self::NotAMember => "This device is not a member of the group.",
            Self::PeerNotAMember => "The peer is not a member of the group.",
            Self::RefusedByPeer => "The peer refused the membership exchange.",
            Self::Superseded => "The group membership changed during the exchange.",
            Self::Store(error) => error.message(),
        }
    }
}
type Result<T> = std::result::Result<T, ExchangeError>;

impl From<StoreError> for ExchangeError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Rejected(_) | StoreError::MissingParents => Self::InvalidHistory,
            other => Self::Store(other),
        }
    }
}
fn transport(_: std::io::Error) -> ExchangeError {
    ExchangeError::Transport
}

/// The devices this one may connect to now: the trusted members at its head, without itself.
/// This is the only source of peer keys in a group; it has to be asked again for every
/// connection, since a removal takes effect here.
pub fn peers(store: &MembershipStore, own: &[u8; 32]) -> Result<BTreeSet<[u8; 32]>> {
    let mut members = store.trusted_members()?;
    if !members.remove(own) {
        return Err(ExchangeError::NotAMember);
    }
    Ok(members)
}

/// What this device says about its session. The rest of the hello comes from its store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Introduction {
    pub key: [u8; 32],
    pub session: SessionId,
    pub ttl_ms: u32,
    /// Lamport clock, so copies the peer never saw still order before its next one.
    pub watermark: u64,
}

/// First message of a group connection. Wire: magic and version, flags, TTL, group, head, height,
/// key, session, watermark; integers big-endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupHello {
    pub group: GroupId,
    pub head: RevisionId,
    pub height: u64,
    pub from: Introduction,
}
impl GroupHello {
    fn new(store: &MembershipStore, from: Introduction) -> Result<Self> {
        let head = store.head()?;
        let height = store
            .chain()?
            .revision(head)
            .ok_or(ExchangeError::Store(StoreError::InvalidState))?
            .height;
        Ok(Self {
            group: store.group(),
            head,
            height,
            from,
        })
    }

    fn to_wire(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HELLO_BYTES);
        bytes.extend(HELLO_MAGIC);
        bytes.push(HELLO_FLAGS);
        bytes.extend(self.from.ttl_ms.to_be_bytes());
        bytes.extend(self.group.0);
        bytes.extend(self.head.0);
        bytes.extend(self.height.to_be_bytes());
        bytes.extend(self.from.key);
        bytes.extend(self.from.session.0);
        bytes.extend(self.from.watermark.to_be_bytes());
        bytes
    }

    fn receive(input: &mut impl Read) -> Result<Self> {
        // Reject another protocol or version before waiting for a body of this layout.
        if &take::<5>(input)? != HELLO_MAGIC || take::<1>(input)? != [HELLO_FLAGS] {
            return Err(ExchangeError::InvalidMessage);
        }
        let ttl_ms = u32::from_be_bytes(take(input)?);
        if !(1..=MAX_TTL_MS).contains(&ttl_ms) {
            return Err(ExchangeError::InvalidMessage);
        }
        Ok(Self {
            group: GroupId(take(input)?),
            head: RevisionId(take(input)?),
            height: u64::from_be_bytes(take(input)?),
            from: Introduction {
                ttl_ms,
                key: take(input)?,
                session: SessionId(take(input)?),
                watermark: u64::from_be_bytes(take(input)?),
            },
        })
    }
}

fn take<const N: usize>(input: &mut impl Read) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes).map_err(transport)?;
    Ok(bytes)
}
fn length(input: &mut impl Read) -> Result<usize> {
    usize::try_from(u32::from_be_bytes(take(input)?)).map_err(|_| ExchangeError::InvalidMessage)
}
fn send(output: &mut impl Write, bytes: &[u8]) -> Result<()> {
    output
        .write_all(bytes)
        .and_then(|_| output.flush())
        .map_err(transport)
}
fn message(kind: u8) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    bytes.push(kind);
    bytes
}
fn expect(input: &mut impl Read, kind: u8) -> Result<()> {
    if &take::<5>(input)? != MAGIC {
        return Err(ExchangeError::InvalidMessage);
    }
    match take::<1>(input)? {
        [REFUSED] => Err(ExchangeError::RefusedByPeer),
        [other] if other == kind => Ok(()),
        _ => Err(ExchangeError::InvalidMessage),
    }
}

fn revisions_message<'a>(revisions: impl Iterator<Item = &'a Revision>) -> Vec<u8> {
    let mut count: u32 = 0;
    let mut wires = Vec::new();
    for revision in revisions {
        let wire = revision.to_wire();
        wires.extend((wire.len() as u32).to_be_bytes());
        wires.extend(wire);
        count += 1;
    }
    let mut bytes = message(REVISIONS);
    bytes.extend(count.to_be_bytes());
    bytes.extend(wires);
    bytes
}
/// What this device says in its turn: the history of its head, less that of `known` if this device
/// has it, and what else belongs to the contents.
fn update(store: &MembershipStore, known: RevisionId, contents: Contents) -> Result<Vec<u8>> {
    let chain = store.chain()?;
    let shared: BTreeSet<RevisionId> = chain.lineage(known).collect();
    let is_new =
        |revision: &&Revision| (revision.body().id()).is_ok_and(|id| !shared.contains(&id));
    let mut bytes = revisions_message(store.history()?.into_iter().filter(is_new));
    if contents == Contents::WithRemovals {
        bytes.extend(revisions_message(store.beside()?.into_iter()));
        bytes.extend(in_force_message(&store.in_force()?));
    }
    Ok(bytes)
}
fn in_force_message(removals: &[RevisionId]) -> Vec<u8> {
    let mut bytes = message(IN_FORCE);
    bytes.extend((removals.len() as u32).to_be_bytes());
    for removal in removals {
        bytes.extend(removal.0);
    }
    bytes
}
fn receive_in_force(input: &mut impl Read) -> Result<Vec<RevisionId>> {
    expect(input, IN_FORCE)?;
    let count = length(input)?;
    if count > MAX_TOLD_REMOVALS {
        return Err(ExchangeError::InvalidMessage);
    }
    (0..count).map(|_| take(input).map(RevisionId)).collect()
}
/// Every limit is checked before the memory it stands for is taken.
fn receive_revisions(input: &mut impl Read, histories: usize) -> Result<Vec<Revision>> {
    expect(input, REVISIONS)?;
    let count = length(input)?;
    if count > histories * MAX_CHAIN_REVISIONS {
        return Err(ExchangeError::InvalidMessage);
    }
    let mut revisions = Vec::new();
    let mut total = 0;
    for _ in 0..count {
        let size = length(input)?;
        if size > MAX_REVISION_BYTES || total + size > histories * MAX_CHAIN_BYTES {
            return Err(ExchangeError::InvalidMessage);
        }
        total += size;
        let mut wire = vec![0; size];
        input.read_exact(&mut wire).map_err(transport)?;
        revisions.push(Revision::from_wire(&wire).map_err(|_| ExchangeError::InvalidHistory)?);
    }
    Ok(revisions)
}

/// Whom this device trusts, to be compared with what the peer says of itself.
fn trusted_hash(store: &MembershipStore) -> Result<[u8; 32]> {
    let trusted = store.trusted_members()?;
    Ok(hash(TRUSTED_DOMAIN, &Vec::from_iter(trusted).concat()))
}
/// Whether this device trusts everybody whom its member list names.
fn trusts_all(store: &MembershipStore) -> Result<bool> {
    let chain = store.chain()?;
    let listed = chain.revision(store.head()?);
    let listed = listed.map_or(0, |body| body.members.len());
    Ok(store.trusted_members()?.len() == listed)
}

fn lock(store: &Mutex<MembershipStore>) -> Result<MutexGuard<'_, MembershipStore>> {
    store
        .lock()
        .map_err(|_| ExchangeError::Store(StoreError::Poisoned))
}
/// Where this device stands as far as the peer knows. Another connection may well store a branch meanwhile
/// which changes neither of the two: that is no reason to begin again.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Place {
    head: RevisionId,
    removal_generation: u64,
}
impl Place {
    fn of(store: &MembershipStore) -> Result<Self> {
        Ok(Self {
            head: store.head()?,
            removal_generation: store.removal_generation()?,
        })
    }
}
/// The store, if this device still stands where this exchange has it.
fn lock_at(
    store: &Mutex<MembershipStore>,
    place: Place,
) -> Result<MutexGuard<'_, MembershipStore>> {
    let store = lock(store)?;
    if Place::of(&store)? != place {
        return Err(ExchangeError::Superseded);
    }
    Ok(store)
}

/// What the two devices tell each other, which follows from the version of the group protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Contents {
    /// The history of the head, if the other device lacks it: versions 1 and 2.
    History,
    /// Also the removals from other branches: version 3.
    WithRemovals,
}

/// What two devices have agreed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Agreement {
    pub hello: GroupHello,
    pub head: RevisionId,
    /// How many [`Revoked`] this device has.
    pub revoked: usize,
    pub(crate) removal_generation: u64,
}

/// [`meet_with`] as in the first two versions.
pub fn meet(
    store: &Mutex<MembershipStore>,
    pinned: &[u8; 32],
    from: Introduction,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<(GroupHello, RevisionId)> {
    meet_with(store, pinned, from, Contents::History, input, output)
        .map(|agreed| (agreed.hello, agreed.head))
}

/// Agrees on one membership head with the device at the other end, whose key TLS has already
/// proved to be `pinned`. See the module description for what a returned head means. On an error
/// the connection must be closed; revisions which were accepted before it stay stored.
pub fn meet_with(
    store: &Mutex<MembershipStore>,
    pinned: &[u8; 32],
    from: Introduction,
    contents: Contents,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<Agreement> {
    let (own, place) = {
        let store = lock(store)?;
        (GroupHello::new(&store, from)?, Place::of(&store)?)
    };
    send(output, &own.to_wire())?;
    let result = agree((store, place), pinned, &own, contents, input, output);
    match result {
        Ok(_)
        | Err(
            ExchangeError::Transport
            | ExchangeError::RefusedByPeer
            | ExchangeError::Conflict
            | ExchangeError::TrustDiffers
            | ExchangeError::Superseded,
        ) => {}
        // Best effort: the peer then shows a refusal instead of a broken connection.
        Err(_) => _ = send(output, &message(REFUSED)),
    }
    result
}

fn agree(
    (store, mut place): (&Mutex<MembershipStore>, Place),
    pinned: &[u8; 32],
    own: &GroupHello,
    contents: Contents,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<Agreement> {
    let peer = GroupHello::receive(input)?;
    if peer.group != own.group {
        return Err(ExchangeError::OtherGroup);
    }
    if peer.from.key != *pinned || peer.from.key == own.from.key {
        return Err(ExchangeError::OtherDevice);
    }
    // The height of its head, if it has shown that one.
    let mut shown = None;
    if peer.head != own.head || contents == Contents::WithRemovals {
        let order = |hello: &GroupHello| (std::cmp::Reverse(hello.height), hello.from.key);
        let first = order(own) < order(&peer);
        if first {
            let message = update(&*lock_at(store, place)?, peer.head, contents)?;
            send(output, &message)?;
        }
        let received = receive_revisions(input, 1)?;
        let (beside, in_force) = match contents {
            Contents::History => Default::default(),
            Contents::WithRemovals => (
                receive_revisions(input, MAX_BESIDE_HISTORIES)?,
                receive_in_force(input)?,
            ),
        };
        let message = {
            let mut store = lock_at(store, place)?;
            shown = store.append_claimed((&received, &beside), (peer.head, &in_force))?;
            place = Place::of(&store)?;
            if first {
                None
            } else {
                Some(update(&store, peer.head, contents)?)
            }
        };
        if let Some(message) = message {
            send(output, &message)?;
        }
    }
    let head = place.head;
    let trusted = {
        let store = lock_at(store, place)?;
        let chain = store.chain()?;
        let known = chain.revision(peer.head).map(|body| body.height);
        if shown.or(known).ok_or(ExchangeError::UnknownHead)? != peer.height {
            return Err(ExchangeError::InvalidMessage);
        }
        trusted_hash(&store)?
    };
    let mut bytes = message(HEAD);
    bytes.extend(head.0);
    if contents == Contents::WithRemovals {
        bytes.extend(trusted);
    }
    send(output, &bytes)?;
    expect(input, HEAD)?;
    let peer_head = RevisionId(take(input)?);
    let peer_trusts: Option<[u8; 32]> = match contents {
        Contents::History => None,
        Contents::WithRemovals => Some(take(input)?),
    };
    let store = lock_at(store, place)?;
    // It has shown how it got there, but on another way than this device, which does not keep all of that.
    if peer_head == peer.head && store.chain()?.revision(peer_head).is_none() {
        return Err(ExchangeError::Conflict);
    }
    judge(
        &store.chain()?,
        store.revoked()?,
        (head, &own.from.key),
        (peer_head, &peer.from.key),
    )?;
    let same = match peer_trusts {
        None => trusts_all(&store)?,
        Some(theirs) => theirs == trusted,
    };
    if !same {
        return Err(ExchangeError::TrustDiffers);
    }
    Ok(Agreement {
        hello: peer,
        head,
        revoked: store.revoked()?.len(),
        removal_generation: place.removal_generation,
    })
}

/// `own` and `peer` are a head and a key each.
fn judge(
    chain: &Chain<'_>,
    revoked: &Revoked,
    own: (RevisionId, &[u8; 32]),
    peer: (RevisionId, &[u8; 32]),
) -> Result<()> {
    match chain.relation(own.0, peer.0) {
        HeadRelation::Same => {}
        HeadRelation::Unknown => return Err(ExchangeError::UnknownHead),
        // A device which has seen the whole history stays behind only where it has forked.
        HeadRelation::Diverged | HeadRelation::PeerBehind | HeadRelation::PeerAhead => {
            return Err(ExchangeError::Conflict);
        }
    }
    if chain.may_exchange(own, peer, revoked) {
        Ok(())
    } else if chain.trusted_members(own.0, revoked).contains(own.1) {
        Err(ExchangeError::PeerNotAMember)
    } else {
        Err(ExchangeError::NotAMember)
    }
}
