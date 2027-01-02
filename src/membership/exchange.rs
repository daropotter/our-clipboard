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
//! notices     of the listed members which have left             MembershipStore::departed
//! ```
//!
//! **A device which has left** has no member list any more. It says so with its notice in the same messages,
//! see [`say_goodbye`], and a member which was told passes the notice on. Whoever has heard of it from another
//! member does not connect to that device any more, but still says that it knows: see [`acknowledge`].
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
//! **A device can also have only something to tell**, as in [`dismiss`] and
//! [`say_goodbye`]. It takes the same turns, but the last message says so instead of naming a head. The other one then answers whether it has stored that and it
//! is in force. Another device which only tells gives no answer. But if it hears that the peer has left, and that
//! membership was over there already, its last message says that instead. That is for a peer which only tells as
//! well. One which takes part answers as to any other such message.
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
const NOTICES: u8 = 4;
const IN_FORCE: u8 = 7;
/// In place of [`HEAD`], by a device which only has something to tell: [`tell`].
const TOLD: u8 = 5;
/// The answer to that, with whether it was stored and is in force.
const ANSWER: u8 = 6;
/// In place of [`TOLD`], to a device which has shown its notice: that membership was over here before, with whether
/// the notice was known. A device which takes part gets it as well, if it counts itself as a member again after an
/// older copy of its list was put back. It answers as to [`TOLD`].
const OVER: u8 = 8;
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
    /// The peer has shown what cannot be stored without trusting a removed device again: see
    /// [`StoreError::LetsBackIn`]. Nothing of it was stored.
    LetsBackIn,
    /// The two stand at the same head, but only one of them has applied a removal from another branch.
    TrustDiffers,
    /// This device is not, or no longer, a member.
    NotAMember,
    /// The peer has shown a removal of this device by a member which may remove it. This device lacks the
    /// changes before that, and it is not told them, so its own store does not change.
    Removed,
    /// The peer does not take part, but only had something to tell which changes nothing here. It may not
    /// have heard that this device was paired again.
    NothingNew,
    /// The peer is not, or no longer, a member.
    PeerNotAMember,
    /// The peer has said that it has left the group. That is stored now.
    PeerLeft,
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
            Self::LetsBackIn => {
                "There is no room for the other device's changes of the group without trusting a removed device again. Nothing was stored. See 'group show' on that other device, and remove whoever is under 'STOPPED here' there, not here."
            }
            Self::TrustDiffers => {
                "The devices do not agree on who was removed; nothing is shared. Update the older one, or remove that device from the list which both have."
            }
            Self::NotAMember => "This device is not a member of the group.",
            Self::Removed => {
                "A member which may remove devices says that this one was removed from the group. This device lacks earlier changes and cannot check that. If it is so, it can return only by a new pairing."
            }
            Self::NothingNew => {
                "The peer counts this device or itself as removed, which was settled here already."
            }
            Self::PeerNotAMember => "The peer is not a member of the group.",
            Self::PeerLeft => "The other device has left the group.",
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
            StoreError::LetsBackIn => Self::LetsBackIn,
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
fn expect_one_of<const N: usize>(input: &mut impl Read, kinds: [u8; N]) -> Result<u8> {
    if &take::<5>(input)? != MAGIC {
        return Err(ExchangeError::InvalidMessage);
    }
    match take::<1>(input)? {
        [REFUSED] => Err(ExchangeError::RefusedByPeer),
        [other] if kinds.contains(&other) => Ok(other),
        _ => Err(ExchangeError::InvalidMessage),
    }
}
fn expect(input: &mut impl Read, kind: u8) -> Result<()> {
    expect_one_of(input, [kind]).map(|_| ())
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
        bytes.extend(notices_message(&store.departed()?));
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
fn notices_message(notices: &[&LeaveNotice]) -> Vec<u8> {
    let mut bytes = message(NOTICES);
    bytes.extend((notices.len() as u32).to_be_bytes());
    for notice in notices {
        bytes.extend(notice.to_wire());
    }
    bytes
}
fn receive_notices(input: &mut impl Read) -> Result<Vec<LeaveNotice>> {
    expect(input, NOTICES)?;
    let count = length(input)?;
    if count > MAX_LEAVE_NOTICES {
        return Err(ExchangeError::InvalidMessage);
    }
    (0..count)
        .map(|_| {
            let wire = take::<NOTICE_BYTES>(input)?;
            LeaveNotice::from_wire(&wire).map_err(|_| ExchangeError::InvalidMessage)
        })
        .collect()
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
            | ExchangeError::NothingNew
            | ExchangeError::Superseded,
        ) => {}
        // Best effort: the peer then shows a refusal instead of a broken connection.
        Err(_) => _ = send(output, &message(REFUSED)),
    }
    result
}

fn goes_first(own: &GroupHello, peer: &GroupHello) -> bool {
    let order = |hello: &GroupHello| (std::cmp::Reverse(hello.height), hello.from.key);
    order(own) < order(peer)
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
    // What the peer says of its own leaving.
    let mut goodbye = None;
    // The height of its head, if it has shown that one.
    let mut shown = None;
    if peer.head != own.head || contents == Contents::WithRemovals {
        let first = goes_first(own, &peer);
        if first {
            let message = update(&*lock_at(store, place)?, peer.head, contents)?;
            send(output, &message)?;
        }
        let told = Told::receive(input, contents, peer.head)?;
        goodbye = (told.notices.iter())
            .find(|notice| notice.device == peer.from.key)
            .cloned();
        let message = {
            let mut store = lock_at(store, place)?;
            let offered = (&told.history[..], &told.beside[..], &told.notices[..]);
            shown = match store.append_claimed(offered, (peer.head, &told.in_force)) {
                Ok(height) => height,
                Err(error) => {
                    let error = ExchangeError::from(error);
                    let removed = error == ExchangeError::InvalidHistory
                        && puts_out(&store, &own.from.key, peer.head, &told.history)?;
                    return Err(if removed {
                        ExchangeError::Removed
                    } else {
                        error
                    });
                }
            };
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
    let end = match contents {
        Contents::WithRemovals => expect_one_of(input, [HEAD, TOLD, OVER])?,
        Contents::History => {
            expect(input, HEAD)?;
            HEAD
        }
    };
    if end != HEAD {
        if end == OVER {
            // For a device which only tells. This one has stored the notice and judges it itself.
            take::<1>(input)?;
        }
        let (in_force, news) = {
            let store = lock_at(store, place)?;
            match goodbye {
                Some(notice) => (store.is_over(&notice)?, ExchangeError::PeerLeft),
                None => {
                    let is_member = store.trusted_members()?.contains(&own.from.key);
                    (!is_member, ExchangeError::NotAMember)
                }
            }
        };
        return Err(answer(in_force, news, output)?);
    }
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

/// What a device says in its turn.
struct Told {
    /// Where it says that it stands.
    head: RevisionId,
    history: Vec<Revision>,
    /// What its removals from other branches rest on.
    beside: Vec<Revision>,
    /// Which of these removals are in force there.
    in_force: Vec<RevisionId>,
    notices: Vec<LeaveNotice>,
}
impl Told {
    fn receive(input: &mut impl Read, contents: Contents, head: RevisionId) -> Result<Self> {
        let history = receive_revisions(input, 1)?;
        let (beside, in_force, notices) = match contents {
            Contents::History => Default::default(),
            Contents::WithRemovals => (
                receive_revisions(input, MAX_BESIDE_HISTORIES)?,
                receive_in_force(input)?,
                receive_notices(input)?,
            ),
        };
        Ok(Self {
            head,
            history,
            beside,
            in_force,
            notices,
        })
    }
}

/// Answers a peer which only tells something, once that is judged and stored: whether it is in force. The
/// result says what it means for this device, which cannot agree on anything with that peer now.
fn answer(in_force: bool, news: ExchangeError, output: &mut impl Write) -> Result<ExchangeError> {
    let mut bytes = message(ANSWER);
    bytes.push(u8::from(in_force));
    send(output, &bytes)?;
    Ok(match in_force {
        true => news,
        false => ExchangeError::NothingNew,
    })
}

/// Whether what a peer has shown, which does not fit to the own history, is the removal of this device: just
/// that revision and the one before, as [`dismiss`] shows them. The removal names the other one by its
/// hash, so together they prove who was taken out. The signature counts if the signer may remove members
/// here, as for every other removal. It has to be later than the present memberships of both, or it means
/// an earlier one.
///
/// If the history has split, it can still be about another membership: only the changes before it would show
/// that, and nobody shows those to a device which is out. So this is only a better reason than an
/// invalid history for one connection which ends in any case. Nothing is stored, and no other one is affected.
fn puts_out(
    store: &MembershipStore,
    own: &[u8; 32],
    claimed: RevisionId,
    shown: &[Revision],
) -> Result<bool> {
    let [before, removal] = shown else {
        return Ok(false);
    };
    let (chain, head) = (store.chain()?, store.head()?);
    let trusted = store.trusted_members()?;
    let body = removal.body();
    let is_later = |key: &[u8; 32]| {
        let admission = chain.admission(head, key).and_then(|id| chain.revision(id));
        admission.is_some_and(|admission| admission.height < body.height)
    };
    let may_remove = |key: &[u8; 32]| {
        let members = chain.revision(head).map_or(&[][..], |body| &body.members);
        let mut signer = members.iter().filter(|member| member.key == *key);
        key != own && trusted.contains(key) && signer.any(|member| member.rights.may_remove)
    };
    Ok(trusted.contains(own)
        && body.kind == RevisionKind::Remove
        && body.group == Some(store.group())
        && body.id() == Ok(claimed)
        && chain.revision(claimed).is_none()
        && (before.body().id()).is_ok_and(|id| body.parents == [id])
        && (before.body().members.iter()).any(|member| member.key == *own)
        && body.members.iter().all(|member| member.key != *own)
        && is_later(own)
        && matches!(&body.signers[..], [signer] if may_remove(signer) && is_later(signer))
        && removal.verify_signatures().is_ok())
}

/// What came of telling a device something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// It has stored it or knew it already, or it was told that its own leave notice was known.
    Stored,
    /// It has heard it, but could not store it.
    Refused,
    /// It has judged it, and it changes nothing: that membership was over, and there is a later one.
    NoEffect,
    /// It takes no notice, because it has ended the same membership by a removal before.
    Removed,
    /// It does not count as told, because it only tells as well or was the one to learn something.
    Nothing,
}

/// Tells a removed device that it is one, in the messages of [`meet_with`]. This device introduces itself
/// as if it stood at `removal`, and shows only that revision and the one before, whose list has the other
/// device. So that one learns nothing which came later, not even that there is more, and nothing about
/// this session.
///
/// If the device lacks more than that revision before, it cannot store the removal, and refuses. It knows the
/// reason then, but not any more when it starts again.
///
/// This device can be the one which is behind. So it judges the history of the other one like that of any
/// member, but keeps it only if it says that the other one is a member again, or that this one is none.
/// A device which is out cannot sign either of them: see [`super::chain::Chain::revoke`].
pub fn dismiss(
    store: &Mutex<MembershipStore>,
    (own, peer): (&[u8; 32], &[u8; 32]),
    removal: &Revision,
    contents: Contents,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<Answer> {
    let group = lock(store)?.group();
    let body = removal.body();
    let invalid = |_| ExchangeError::Store(StoreError::InvalidState);
    let hello = GroupHello {
        group,
        head: body.id().map_err(invalid)?,
        height: body.height,
        from: Introduction {
            key: *own,
            session: SessionId::random().map_err(|_| ExchangeError::Transport)?,
            ttl_ms: MAX_TTL_MS,
            watermark: 0,
        },
    };
    let before = {
        let store = lock(store)?;
        let is_before =
            |known: &&Revision| (known.body().id()).is_ok_and(|id| body.parents.contains(&id));
        store.revisions()?.iter().find(is_before).cloned()
    };
    let shown: Vec<&Revision> = before.iter().chain([removal]).collect();
    let said = (contents, &shown[..], None);
    let learn = |told: &Told| learn(store, (own, peer), told, Some(removal));
    tell(&hello, peer, said, learn, input, output)
}

/// The same for a device which has left by itself. It may still be looking for somebody who has not heard it.
pub fn acknowledge(
    store: &Mutex<MembershipStore>,
    (own, peer): (&[u8; 32], &[u8; 32]),
    notice: &LeaveNotice,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<Answer> {
    let height = {
        let store = lock(store)?;
        let chain = store.chain()?;
        let admission = chain.revision(notice.admitted_at);
        admission.ok_or(StoreError::InvalidState)?.height
    };
    let learn = |told: &Told| learn(store, (own, peer), told, None);
    tell_of(notice, height, (own, peer), learn, input, output)
}

/// What a device which only tells takes from the peer: see [`dismiss`]. `removal` is what it shows, if that is one.
fn learn(
    store: &Mutex<MembershipStore>,
    (own, peer): (&[u8; 32], &[u8; 32]),
    told: &Told,
    removal: Option<&Revision>,
) -> Result<Heard> {
    let news = |trusted: &BTreeSet<_>| trusted.contains(peer) || !trusted.contains(own);
    let offered = (&told.history[..], &told.beside[..], &told.notices[..]);
    let claimed = Some((told.head, &told.in_force[..]));
    let mut store = lock(store)?;
    match (store.append_claimed_if(offered, claimed, news)).map_err(ExchangeError::from) {
        Ok(true) => return Ok(Heard::Settled),
        // Whatever is wrong with it is no reason not to tell the device.
        Ok(false) | Err(ExchangeError::InvalidHistory) => {}
        Err(error) => return Err(error),
    }
    let over = over(&store, peer, &told.notices, removal)?;
    Ok(over.map_or(Heard::Nothing, |by_notice| Heard::Over { by_notice }))
}

/// A device which has left tells a member so, in the messages of [`meet_with`]. It presents itself at its own
/// admission, of `height`, which every member knows that still lists it. What the member says is not
/// stored.
///
/// A member which has removed this device in the meantime does not store the notice: see [`dismiss`]. If its removal
/// has ended this same membership, it says so, and does not need the notice. This device has no history any more to
/// find that out by itself. It is the word of the member about itself, so nothing of it is taken for what other members
/// think.
pub fn say_goodbye(
    notice: &LeaveNotice,
    height: u64,
    peer: &[u8; 32],
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<Answer> {
    let ends = (&notice.device, peer);
    tell_of(notice, height, ends, |_| Ok(Heard::Nothing), input, output)
}

/// What a device which only tells makes of what the peer has said.
enum Heard {
    /// It settles what there was to tell. So this end just hangs up, before the peer can take its claimed head for a
    /// real one.
    Settled,
    /// The peer has left, and the membership which its notice is about was over here already: because the notice was
    /// known, or if not, because of a removal.
    Over {
        by_notice: bool,
    },
    Nothing,
}
/// Whether one of these notices is about a membership of `peer` which was over here before, by a notice, or by the
/// `removal` which it is shown now. That is asked in the history which this device has: heights say nothing about
/// two branches. If it does not know that membership, it could still trust it later, so it has to be told again.
fn over(
    store: &MembershipStore,
    peer: &[u8; 32],
    notices: &[LeaveNotice],
    removal: Option<&Revision>,
) -> Result<Option<bool>> {
    let (chain, head, revoked) = (store.chain()?, store.head()?, store.revoked()?);
    let removal = removal.and_then(|removal| removal.body().id().ok());
    // Something can have come in since it was chosen.
    let removal = removal.filter(|removal| {
        let is_known = revoked.removals.contains(removal) || chain.is_ancestor(*removal, head);
        is_known && chain.removed(*removal) == Some(*peer)
    });
    for notice in notices.iter().filter(|notice| notice.device == *peer) {
        let at = notice.admitted_at;
        if notice.verify(store.group()).is_err() {
            continue;
        }
        if store.is_over(notice)? {
            return Ok(Some(true));
        }
        if removal.is_some_and(|removal| chain.ends_at(at, removal)) {
            return Ok(Some(false));
        }
    }
    Ok(None)
}

fn tell_of(
    notice: &LeaveNotice,
    height: u64,
    (own, peer): (&[u8; 32], &[u8; 32]),
    learn: impl FnOnce(&Told) -> Result<Heard>,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<Answer> {
    let hello = GroupHello {
        group: notice.group,
        head: notice.admitted_at,
        height,
        from: Introduction {
            key: *own,
            session: SessionId::random().map_err(|_| ExchangeError::Transport)?,
            ttl_ms: MAX_TTL_MS,
            watermark: 0,
        },
    };
    let said = (Contents::WithRemovals, &[][..], Some(notice));
    tell(&hello, peer, said, learn, input, output)
}

/// One end of [`meet_with`] for a device which only has something to say. It agrees to nothing. `learn` gets
/// what the peer says, and tells what follows from that.
///
/// If both only tell, both can show the same notice, or one can confirm that it knows the notice which
/// the other is still trying to deliver.
fn tell(
    hello: &GroupHello,
    peer: &[u8; 32],
    (contents, revisions, notice): (Contents, &[&Revision], Option<&LeaveNotice>),
    learn: impl FnOnce(&Told) -> Result<Heard>,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<Answer> {
    send(output, &hello.to_wire())?;
    let theirs = GroupHello::receive(input)?;
    if theirs.group != hello.group {
        return Err(ExchangeError::OtherGroup);
    }
    if theirs.from.key != *peer {
        return Err(ExchangeError::OtherDevice);
    }
    let with_removals = contents == Contents::WithRemovals;
    let mut same_notice = false;
    let mut confirmed_goodbye = false;
    let mut last = message(if with_removals { TOLD } else { HEAD });
    if theirs.head != hello.head || with_removals {
        let mut shown = revisions_message(revisions.iter().copied());
        if with_removals {
            shown.extend(revisions_message([].into_iter()));
            shown.extend(in_force_message(&[]));
            shown.extend(notices_message(notice.as_slice()));
        }
        let first = goes_first(hello, &theirs);
        if first {
            send(output, &shown)?;
        }
        match Told::receive(input, contents, theirs.head) {
            Err(ExchangeError::RefusedByPeer) => return Ok(Answer::Refused),
            told => {
                let told = told?;
                match learn(&told)? {
                    Heard::Settled => return Ok(Answer::Nothing),
                    Heard::Over { by_notice } if with_removals => {
                        last = message(OVER);
                        last.push(u8::from(by_notice));
                        // The acknowledgement can show a different notice than the leaver has.
                        // Once it knows that we have its own, there is nothing more to tell it.
                        confirmed_goodbye = by_notice && notice.is_some();
                    }
                    Heard::Over { .. } | Heard::Nothing => {}
                }
                same_notice = notice.is_some_and(|notice| told.notices.contains(notice));
            }
        }
        if !first {
            send(output, &shown)?;
        }
    }
    if !with_removals {
        last.extend(hello.head.0);
    }
    // A refusal may come before this.
    let sent_last = send(output, &last).is_ok();
    let kind = match expect_one_of(input, [HEAD, TOLD, OVER]) {
        Err(ExchangeError::RefusedByPeer) => return Ok(Answer::Refused),
        kind => kind?,
    };
    if kind != HEAD {
        let is_known = kind == OVER && take(input)? == [1];
        return Ok(match kind {
            _ if same_notice || is_known => Answer::Stored,
            TOLD if confirmed_goodbye && sent_last => Answer::Stored,
            // It is nothing that a device can hear which has not left.
            OVER if notice.is_some() => Answer::Removed,
            _ => Answer::Nothing,
        });
    }
    let head = RevisionId(take(input)?);
    let stored = if with_removals {
        take::<32>(input)?;
        expect(input, ANSWER)?;
        take(input)? == [1]
    } else {
        // An earlier version has no other answer than where it stands now.
        head == hello.head
    };
    Ok(match stored {
        true => Answer::Stored,
        false => Answer::NoEffect,
    })
}

/// `own` and `peer` are a head and a key each.
fn judge(
    chain: &Chain<'_>,
    revoked: &Revoked,
    own: (RevisionId, &[u8; 32]),
    peer: (RevisionId, &[u8; 32]),
) -> Result<()> {
    // Whatever else is wrong, this is the reason which its user has to know.
    if !chain.trusted_members(own.0, revoked).contains(own.1) {
        return Err(ExchangeError::NotAMember);
    }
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
    } else {
        Err(ExchangeError::PeerNotAMember)
    }
}
