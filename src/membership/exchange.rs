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
//! notices     of the listed members which have left             MembershipStore::departed
//! ```
//!
//! **A device which has left** has no member list any more. It says so with its notice in the same messages,
//! see [`say_goodbye`], and a member which was told passes the notice on.
//!
//! The receiver judges those removals by its own rules. A sender says that they are in force there and
//! cannot make them so elsewhere. The two can therefore still trust different devices. Then **nothing
//! may pass between them**: each would hand on the text of the other to whom that one has put out. So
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
    store::{MembershipStore, StoreError},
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
    /// The peer has shown a removal of this device by a member which may remove it. This device lacks the
    /// changes before that, and it is not told them, so its own store does not change.
    Removed,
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
            Self::TrustDiffers => {
                "The devices do not agree on who was removed; nothing is shared. Update the older one, or remove that device from the list which both have."
            }
            Self::NotAMember => "This device is not a member of the group.",
            Self::Removed => {
                "This device was removed from the group. It can return only by a new pairing."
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
        bytes.extend(notices_message(&store.departed()?));
    }
    Ok(bytes)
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
/// What a peer has said in its turn.
#[derive(Default)]
struct Told {
    history: Vec<Revision>,
    beside: Vec<Revision>,
    notices: Vec<LeaveNotice>,
}
impl Told {
    fn receive(input: &mut impl Read, contents: Contents) -> Result<Self> {
        let history = receive_revisions(input)?;
        Ok(match contents {
            Contents::History => Self {
                history,
                ..Self::default()
            },
            Contents::WithRemovals => Self {
                history,
                beside: receive_revisions(input)?,
                notices: receive_notices(input)?,
            },
        })
    }
}
/// Stores what a peer has said. If there is no room for the other branches, that is no reason to refuse
/// its history: the store has then written down whom their removals take out.
fn take_over(store: &mut MembershipStore, told: &Told) -> Result<()> {
    take_over_revisions(store, &told.history, &told.beside)?;
    // Last, since a notice can name an admission from this history. What the device has signed before it left
    // counts, if both arrive together.
    Ok(store.depart(&told.notices)?)
}
fn take_over_revisions(
    store: &mut MembershipStore,
    history: &[Revision],
    beside: &[Revision],
) -> Result<()> {
    let no_room = |result: &std::result::Result<(), StoreError>| {
        matches!(result, Err(StoreError::Full | StoreError::TooManyBranches))
    };
    let mut result = store.append_with(history, beside);
    if !beside.is_empty() && no_room(&result) {
        store.append(history)?;
        result = store.append(beside);
        if no_room(&result) {
            return Ok(());
        }
    }
    Ok(result?)
}

/// Every limit is checked before the memory it stands for is taken.
fn receive_revisions(input: &mut impl Read) -> Result<Vec<Revision>> {
    expect(input, REVISIONS)?;
    let count = length(input)?;
    if count > MAX_CHAIN_REVISIONS {
        return Err(ExchangeError::InvalidMessage);
    }
    let mut revisions = Vec::new();
    let mut total = 0;
    for _ in 0..count {
        let size = length(input)?;
        if size > MAX_REVISION_BYTES || total + size > MAX_CHAIN_BYTES {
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
/// Where this device stands as far as the peer knows.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Place {
    head: RevisionId,
    /// See [`MembershipStore::entries`].
    entries: usize,
}
impl Place {
    fn of(store: &MembershipStore) -> Result<Self> {
        Ok(Self {
            head: store.head()?,
            entries: store.entries()?,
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
    /// How many [`Revoked`] this device has. If there are more later, the peer does not know them.
    pub revoked: usize,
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
    let mut left = false;
    if peer.head != own.head || contents == Contents::WithRemovals {
        let first = goes_first(own, &peer);
        if first {
            let message = update(&*lock_at(store, place)?, peer.head, contents)?;
            send(output, &message)?;
        }
        let told = Told::receive(input, contents)?;
        let message = {
            let mut store = lock_at(store, place)?;
            if let Err(error) = take_over(&mut store, &told) {
                let removed = error == ExchangeError::InvalidHistory
                    && puts_out(&store, &own.from.key, &told.history)?;
                return Err(if removed {
                    ExchangeError::Removed
                } else {
                    error
                });
            }
            place = Place::of(&store)?;
            left = told
                .notices
                .iter()
                .any(|notice| notice.device == peer.from.key)
                && !store.trusted_members()?.contains(&peer.from.key);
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
        let claimed = chain
            .revision(peer.head)
            .ok_or(ExchangeError::UnknownHead)?;
        if claimed.height != peer.height {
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
    // It cannot know where this device stands, so its head says nothing.
    if left {
        return Err(ExchangeError::PeerLeft);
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
    })
}

/// Whether one of `revisions`, which do not fit to the own history, shows that this device was removed. Its
/// signature counts if the signer may remove members here, as for every other removal.
fn puts_out(store: &MembershipStore, own: &[u8; 32], revisions: &[Revision]) -> Result<bool> {
    let trusted = store.trusted_members()?;
    let chain = store.chain()?;
    let members = chain
        .revision(store.head()?)
        .map_or(&[][..], |body| &body.members);
    let may_remove = |key: &[u8; 32]| {
        let mut signer = members.iter().filter(|member| member.key == *key);
        key != own && trusted.contains(key) && signer.any(|member| member.rights.may_remove)
    };
    Ok(trusted.contains(own)
        && revisions.iter().any(|revision| {
            let body = revision.body();
            body.kind == RevisionKind::Remove
                && body.group == Some(store.group())
                && body.members.iter().all(|member| member.key != *own)
                && body.signers.iter().all(may_remove)
                && revision.verify_signatures().is_ok()
        }))
}

/// Tells a removed device that it is one, in the messages of [`meet_with`]. This device introduces itself
/// as if it stood at `removal`, and shows only that revision. So the other one learns nothing which came
/// later, not even that there is more, and nothing about this session. What it says is not stored.
///
/// True means that it has stored that it is no member. If it lacks the revision before the removal, it
/// cannot, and refuses. It knows the reason then, but not any more when it starts again.
pub fn dismiss(
    ((group, own), peer): ((GroupId, [u8; 32]), &[u8; 32]),
    removal: &Revision,
    contents: Contents,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<bool> {
    let body = removal.body();
    let invalid = |_| ExchangeError::Store(StoreError::InvalidState);
    let hello = GroupHello {
        group,
        head: body.id().map_err(invalid)?,
        height: body.height,
        from: Introduction {
            key: own,
            session: SessionId::random().map_err(|_| ExchangeError::Transport)?,
            ttl_ms: MAX_TTL_MS,
            watermark: 0,
        },
    };
    let members: Vec<[u8; 32]> = body.members.iter().map(|member| member.key).collect();
    let said = (&[removal][..], &[][..], &members[..]);
    tell(&hello, peer, contents, said, input, output)
}

/// A device which has left tells a member so, in the messages of [`meet_with`]. It presents itself at its own
/// admission, of `height`, which every member knows that still lists it. What the member says is not
/// stored. True means that the member has stored the notice. It then ends the connection, because this
/// device is no member any more.
pub fn say_goodbye(
    notice: &LeaveNotice,
    height: u64,
    peer: &[u8; 32],
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<bool> {
    let hello = GroupHello {
        group: notice.group,
        head: notice.admitted_at,
        height,
        from: Introduction {
            key: notice.device,
            session: SessionId::random().map_err(|_| ExchangeError::Transport)?,
            ttl_ms: MAX_TTL_MS,
            watermark: 0,
        },
    };
    let all = Contents::WithRemovals;
    tell(&hello, peer, all, (&[], &[notice], &[]), input, output)
}

/// One end of [`meet_with`] for a device which only has something to say: revisions and notices, and whom it
/// claims to trust. It stores nothing and agrees to nothing. True if the peer has named its
/// head, which it does after it has stored what it was told; false if it has refused after it was told.
fn tell(
    hello: &GroupHello,
    peer: &[u8; 32],
    contents: Contents,
    (revisions, notices, trusted): (&[&Revision], &[&LeaveNotice], &[[u8; 32]]),
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<bool> {
    send(output, &hello.to_wire())?;
    let theirs = GroupHello::receive(input)?;
    if theirs.group != hello.group {
        return Err(ExchangeError::OtherGroup);
    }
    if theirs.from.key != *peer {
        return Err(ExchangeError::OtherDevice);
    }
    let with_removals = contents == Contents::WithRemovals;
    let mut said = Vec::new();
    let mut first = true;
    if theirs.head != hello.head || with_removals {
        first = goes_first(hello, &theirs);
        said.extend(revisions_message(revisions.iter().copied()));
        if with_removals {
            said.extend(revisions_message([].into_iter()));
            said.extend(notices_message(notices));
        }
    }
    let mut skip_theirs = || {
        if !said.is_empty() {
            Told::receive(input, contents)?;
        }
        Ok(())
    };
    if !first {
        skip_theirs()?;
    }
    let mut last = message(HEAD);
    last.extend(hello.head.0);
    if with_removals {
        last.extend(hash(TRUSTED_DOMAIN, &trusted.concat()));
    }
    send(output, &said)?;
    // The peer may have refused before this.
    let _ = send(output, &last);
    let answer = if first { skip_theirs() } else { Ok(()) };
    match answer.and_then(|()| expect(input, HEAD)) {
        Err(ExchangeError::RefusedByPeer) => Ok(false),
        answer => answer.map(|()| true),
    }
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
