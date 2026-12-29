//! From a confirmed code to one stored membership change: a device joins a group. The same steps
//! follow when two devices which approved each other before upgrade to a group; see
//! [`crate::membership::upgrade`].
//!
//! ```text
//!  Member (adds)                                       New device (joins)
//!  history(count), revisions, proposal  ------------->  checks all of it
//!  shows the exact member list                          shows the same list
//!  user approves                                        user approves
//!                                                       STORES the pending join
//!                 <-----------------------------------  signature
//!  signs, STORES the revision
//!  complete revision  ------------------------------->  STORES the group,
//!                                                       then forgets the pending join
//!                 <-----------------------------------  stored
//! ```
//!
//! **One device decides.** The join exists from the moment the member's store has committed it, and
//! never before. Until then the member keeps nothing, and the new device at most a pending join,
//! which grants nothing. From then on the new device can only be late, not in disagreement: it
//! accepts nothing but the revision it approved, and fetches it in a later connection.
//!
//! | Interrupted | Member | New device | Next connection of the two |
//! | --- | --- | --- | --- |
//! | before the new device stores the pending join | old head | no group | a new pairing |
//! | before the member commits | old head | pending | "unknown": pending is dropped |
//! | after the member's commit | new head | pending | the revision is delivered; same head |
//! | after the new device's commit | new head | new head | nothing to do |
//!
//! While a join is pending, the new device pairs with nobody but that member; its user can discard
//! it. `stop` from the member means that it stored nothing and will not, so the new device drops the
//! pending join at once. A member which cannot know whether its commit succeeded says nothing.
//!
//! **A later connection needs no code.** TLS proves both device keys. The new device expects the
//! key which it verified with the code, and the member delivers only to a device in its list.
//!
//! [`Commit`] does no network input or output. It takes the [`Event`]s of the pairing dialogue and
//! returns [`Step`]s; every commit to disk happens before the step which depends on it.
use super::session::{Agreed, Event, Grounds, Resumed, Stop};
use crate::{
    identity::DeviceIdentity,
    membership::{
        GroupId, MAX_REVISION_BYTES, Member, Revision, RevisionBody, RevisionId, RevisionKind,
        chain::{Chain, MAX_CHAIN_BYTES, MAX_CHAIN_REVISIONS, Status},
        change::{ChangeError, JoinOffer, commitment, join_body, sign_alone},
        pending::PendingJoin,
        store::{self, MembershipStore, StoreError},
    },
    transport::outbound::enroll::{AUTHENTICATED_LIFETIME, EnrollError, MAX_AUTHENTICATED_MESSAGE},
};
use std::{
    collections::{BTreeSet, VecDeque},
    path::Path,
    time::{Duration, Instant},
};
#[cfg(test)]
mod tests;

/// For the history, at most 4 MiB.
pub const HISTORY_LIMIT: Duration = Duration::from_secs(60);
/// For both users to approve the exact list.
pub const DECISION_LIMIT: Duration = Duration::from_secs(300);
/// For an answer which needs no user.
pub const ANSWER_LIMIT: Duration = Duration::from_secs(10);
const _: () = assert!(
    HISTORY_LIMIT.as_secs() + DECISION_LIMIT.as_secs() + 2 * ANSWER_LIMIT.as_secs()
        < AUTHENTICATED_LIFETIME.as_secs()
        && MAX_REVISION_BYTES < MAX_AUTHENTICATED_MESSAGE
);

/// Contains no key, name, code or received data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitFailure {
    Cancelled,
    Refused,
    /// The other device ended it and stored nothing.
    Stopped(Stop),
    Timeout,
    InvalidMessage,
    /// The history or the proposed list is not what the pairing code confirmed.
    ProposalMismatch,
    /// The group changed after the pairing had started.
    HeadChanged,
    /// The other device never stored the approved join, or has undone it.
    NotCompleted,
    /// On the member: the other device asked for a join which this group does not have. It need
    /// not be known here at all, so the text repeats nothing which it claims.
    NotDelivered,
    /// This device signed, but does not know whether the other one stored the join.
    Undecided,
    Change(ChangeError),
    Store(StoreError),
    Channel(EnrollError),
}
impl CommitFailure {
    pub fn message(self) -> &'static str {
        match self {
            Self::Cancelled => "The membership change was cancelled. Nothing changed.",
            Self::Refused => "You refused the membership change. Nothing changed.",
            Self::Stopped(Stop::Refused) => {
                "The membership change was refused on the other device. Nothing changed."
            }
            Self::Stopped(_) => "The other device ended the membership change. Nothing changed.",
            Self::Timeout => "The membership change was not approved in time. Nothing changed.",
            Self::InvalidMessage => {
                "The other device sent invalid membership data. Nothing changed."
            }
            Self::ProposalMismatch => {
                "The proposed member list is not the one this pairing was for. Nothing changed."
            }
            Self::HeadChanged => "The group changed during pairing. Nothing was added; pair again.",
            Self::NotDelivered => "Pairing ended. Nothing changed on this device.",
            Self::NotCompleted => {
                "The other device does not have the pending join, so this device is not a member. It was discarded; pair again."
            }
            Self::Undecided => {
                "The join is PENDING: the other device may have stored it. Pair with the same device again to finish it, or see 'group cancel-join'."
            }
            Self::Change(error) => error.message(),
            Self::Store(error) => error.message(),
            Self::Channel(error) => error.message(),
        }
    }
}
impl From<StoreError> for CommitFailure {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// This member's group contains the other device. If `confirmed` is false, the other device
    /// has not said that it knows, and may still have the join pending.
    Added { confirmed: bool },
    /// This device is a member.
    Joined,
}

/// The exact change, for the user to approve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The full member list which will result.
    pub body: RevisionBody,
    pub joiner: [u8; 32],
    /// Earlier changes of the group, all checked.
    pub earlier: usize,
}

pub enum Step {
    Send(Vec<u8>),
    AskChange(Box<Change>),
    /// Always the last one.
    Finished(Result<Outcome, CommitFailure>),
}

enum Message<'a> {
    History(u16),
    Revision(&'a [u8]),
    Proposal(&'a [u8]),
    Signature([u8; 64]),
    Complete(&'a [u8]),
    Stored,
    /// Answer to a device which wants to finish a join this member does not have.
    Unknown,
    Stop(Stop),
}
impl<'a> Message<'a> {
    fn encode(&self) -> Vec<u8> {
        match self {
            Self::History(count) => [&[0x11][..], &count.to_be_bytes()].concat(),
            Self::Revision(wire) => [&[0x12][..], wire].concat(),
            Self::Proposal(body) => [&[0x13][..], body].concat(),
            Self::Signature(signature) => [&[0x14][..], signature].concat(),
            Self::Complete(wire) => [&[0x15][..], wire].concat(),
            Self::Stored => vec![0x16],
            Self::Unknown => vec![0x17],
            Self::Stop(reason) => vec![0x18, *reason as u8],
        }
    }
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        Some(match bytes {
            [0x11, high, low] => Self::History(u16::from_be_bytes([*high, *low])),
            [0x12, wire @ ..] => Self::Revision(wire),
            [0x13, body @ ..] => Self::Proposal(body),
            [0x14, signature @ ..] => Self::Signature(signature.try_into().ok()?),
            [0x15, wire @ ..] => Self::Complete(wire),
            [0x16] => Self::Stored,
            [0x17] => Self::Unknown,
            [0x18, reason] => Self::Stop(Stop::from_wire(*reason)?),
            _ => return None,
        })
    }
}

/// Tells the other device that this one stored nothing and will not. For a dialogue which ends
/// before there is a [`Commit`].
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
pub(crate) fn encode_stop(reason: Stop) -> Vec<u8> {
    Message::Stop(reason).encode()
}
#[cfg_attr(not(feature = "os-keyring"), allow(dead_code))]
pub(crate) fn decode_stop(bytes: &[u8]) -> Option<Stop> {
    match Message::decode(bytes)? {
        Message::Stop(reason) => Some(reason),
        _ => None,
    }
}

/// What the new device can accept.
enum Expected {
    /// The change which the code confirmed, or which the approved device announced.
    New {
        group: GroupId,
        change: [u8; 32],
        nonce: [u8; 32],
        label: String,
        pairing: ([u8; 16], [u8; 32]),
    },
    /// Exactly the revision approved earlier.
    Pending(Box<PendingJoin>),
}

enum State {
    /// Member: waiting for this device's user and the other device's signature.
    Proposed {
        offer: JoinOffer,
        body: RevisionBody,
        approved: bool,
        signature: Option<[u8; 64]>,
    },
    /// Member: the join is stored here. Nothing can undo that any more.
    Delivered,
    /// New device: waiting for `count` revisions, once that number is known.
    Receiving {
        expected: Expected,
        count: Option<usize>,
        history: Vec<Revision>,
        bytes: usize,
    },
    /// New device: waiting for its user.
    Reviewing {
        history: Vec<Revision>,
        body: RevisionBody,
    },
    /// New device: the pending join is stored and the signature sent.
    Signed {
        history: Vec<Revision>,
        pending: PendingJoin,
    },
    Over,
}

enum Party<'a> {
    Member(&'a mut MembershipStore),
    /// The profile directory of a device without a group.
    New(&'a Path),
}

/// One membership change on one authenticated channel. See the module documentation.
pub struct Commit<'a> {
    party: Party<'a>,
    identity: &'a DeviceIdentity,
    peer: [u8; 32],
    state: State,
    until: Instant,
    /// Latest end of the decision on the other device.
    decided_by: Instant,
    steps: VecDeque<Step>,
}

/// Lets tests end the process between two effects.
fn crash_point() {
    #[cfg(test)]
    tests::crash_point();
}

fn id_of(revision: &Revision) -> RevisionId {
    let id = revision.body().id();
    id.expect("a Revision holds a validated body")
}

impl<'a> Commit<'a> {
    fn new(
        party: Party<'a>,
        identity: &'a DeviceIdentity,
        peer: [u8; 32],
        limit: Duration,
        now: Instant,
    ) -> Self {
        Self {
            party,
            identity,
            peer,
            state: State::Over,
            until: now + limit,
            decided_by: now + HISTORY_LIMIT + DECISION_LIMIT + ANSWER_LIMIT,
            steps: VecDeque::new(),
        }
    }

    /// On the member, after the code or for an approved device. `offer` has to be the one whose hello the code confirmed.
    pub fn add(
        store: &'a mut MembershipStore,
        identity: &'a DeviceIdentity,
        offer: JoinOffer,
        grounds: impl Into<Grounds>,
        now: Instant,
    ) -> Self {
        let grounds = grounds.into();
        let limit = HISTORY_LIMIT + DECISION_LIMIT;
        let peer = grounds.peer_key;
        let mut commit = Self::new(Party::Member(store), identity, peer, limit, now);
        match commit.propose(offer, grounds) {
            Ok(state) => commit.state = state,
            Err(failure) => commit.fail(failure),
        }
        commit
    }

    /// On the new device, after the code or with an approved device.
    pub fn join(
        profile: &'a Path,
        identity: &'a DeviceIdentity,
        grounds: impl Into<Grounds>,
        now: Instant,
    ) -> Self {
        let grounds = grounds.into();
        let (peer, pairing) = (grounds.peer_key, grounds.pairing);
        let mut commit = Self::new(Party::New(profile), identity, peer, HISTORY_LIMIT, now);
        match grounds.agreed {
            Agreed::Joining {
                group,
                change,
                nonce,
                label,
            } => {
                commit.state = State::Receiving {
                    expected: Expected::New {
                        group,
                        change,
                        nonce,
                        label,
                        pairing,
                    },
                    count: None,
                    history: Vec::new(),
                    bytes: 0,
                }
            }
            _ => commit.fail(CommitFailure::InvalidMessage),
        }
        commit
    }

    /// On the member: hand out a join which it may have stored before an interruption.
    pub fn deliver(
        store: &'a mut MembershipStore,
        identity: &'a DeviceIdentity,
        resumed: Resumed,
        now: Instant,
    ) -> Self {
        let peer = resumed.peer_key;
        let limit = HISTORY_LIMIT + ANSWER_LIMIT;
        let mut commit = Self::new(Party::Member(store), identity, peer, limit, now);
        match commit.redeliver(resumed) {
            Ok(true) => commit.state = State::Delivered,
            Ok(false) => {
                commit.send(Message::Unknown);
                commit.finish(Err(CommitFailure::NotDelivered));
            }
            Err(failure) => commit.fail(failure),
        }
        commit
    }

    /// On the new device: ask for the outcome of its pending join.
    pub fn resume(
        profile: &'a Path,
        identity: &'a DeviceIdentity,
        pending: PendingJoin,
        resumed: Resumed,
        now: Instant,
    ) -> Self {
        let peer = resumed.peer_key;
        let mut commit = Self::new(Party::New(profile), identity, peer, HISTORY_LIMIT, now);
        if (pending.approver(), pending.group(), pending.id())
            == (peer, resumed.group, resumed.revision)
        {
            commit.state = State::Receiving {
                expected: Expected::Pending(Box::new(pending)),
                count: None,
                history: Vec::new(),
                bytes: 0,
            };
        } else {
            commit.fail(CommitFailure::Undecided);
        }
        commit
    }

    /// The next thing to do. Take all of them before the next event.
    pub fn next_step(&mut self) -> Option<Step> {
        self.steps.pop_front()
    }

    /// Ignored once the change has finished.
    pub fn handle(&mut self, now: Instant, event: Event) {
        let state = std::mem::replace(&mut self.state, State::Over);
        let late = now >= self.until;
        let next = match state {
            State::Over => return,
            // Stored: whatever happens now, the other device is a member.
            State::Delivered => match event {
                Event::Message(bytes) if !late => {
                    let confirmed = matches!(Message::decode(&bytes), Some(Message::Stored));
                    return self.finish(Ok(Outcome::Added { confirmed }));
                }
                Event::Tick | Event::Approve | Event::Refuse | Event::Code(_) if !late => {
                    Ok(State::Delivered)
                }
                _ => return self.finish(Ok(Outcome::Added { confirmed: false })),
            },
            // Signed: only the member knows how this ends.
            State::Signed { history, pending } => match event {
                Event::Message(bytes) if !late => self.concluded(history, pending, &bytes),
                Event::Tick | Event::Approve | Event::Refuse | Event::Code(_) if !late => {
                    Ok(State::Signed { history, pending })
                }
                event => {
                    if matches!(event, Event::Cancel) {
                        self.send(Message::Stop(Stop::Cancelled));
                    }
                    Err(CommitFailure::Undecided)
                }
            },
            state => {
                let resuming = matches!(
                    &state,
                    State::Receiving {
                        expected: Expected::Pending(_),
                        ..
                    }
                );
                let next = match event {
                    Event::Lost(error) => Err(CommitFailure::Channel(error)),
                    _ if late => Err(CommitFailure::Timeout),
                    Event::Tick => Ok(state),
                    Event::Cancel => Err(CommitFailure::Cancelled),
                    event => self.step(now, state, event),
                };
                next.map_err(|failure| match failure {
                    CommitFailure::NotCompleted | CommitFailure::Store(_) => failure,
                    // The earlier join is as open as before.
                    _ if resuming => CommitFailure::Undecided,
                    failure => failure,
                })
            }
        };
        match next {
            Ok(state) => self.state = state,
            Err(failure) => self.fail(failure),
        }
    }

    fn step(&mut self, now: Instant, state: State, event: Event) -> Result<State, CommitFailure> {
        match (state, event) {
            (state, Event::Message(bytes)) => {
                match Message::decode(&bytes).ok_or(CommitFailure::InvalidMessage)? {
                    Message::Stop(reason) => Err(CommitFailure::Stopped(reason)),
                    message => self.receive(now, state, message),
                }
            }
            (
                State::Proposed {
                    offer,
                    body,
                    approved: false,
                    signature,
                },
                Event::Approve,
            ) => self.decide(now, offer, body, true, signature),
            (State::Reviewing { history, body }, Event::Approve) => self.sign(history, body),
            (State::Proposed { .. } | State::Reviewing { .. }, Event::Refuse) => {
                Err(CommitFailure::Refused)
            }
            // Input which nobody asked for.
            (state, _) => Ok(state),
        }
    }

    fn receive(
        &mut self,
        now: Instant,
        state: State,
        message: Message<'_>,
    ) -> Result<State, CommitFailure> {
        match (state, message) {
            (
                State::Proposed {
                    offer,
                    body,
                    approved,
                    signature: None,
                },
                Message::Signature(signature),
            ) => self.decide(now, offer, body, approved, Some(signature)),
            (
                State::Receiving {
                    expected,
                    count: None,
                    history,
                    bytes,
                },
                Message::History(count),
            ) if (1..=MAX_CHAIN_REVISIONS).contains(&usize::from(count)) => Ok(State::Receiving {
                expected,
                count: Some(count.into()),
                history,
                bytes,
            }),
            (
                State::Receiving {
                    expected,
                    count: Some(count),
                    mut history,
                    mut bytes,
                },
                Message::Revision(wire),
            ) if history.len() < count && bytes + wire.len() <= MAX_CHAIN_BYTES => {
                bytes += wire.len();
                history.push(Revision::from_wire(wire).map_err(|_| CommitFailure::InvalidMessage)?);
                match expected {
                    Expected::Pending(pending) if history.len() == count => {
                        if !history.iter().any(|known| id_of(known) == pending.id()) {
                            return Err(CommitFailure::Undecided);
                        }
                        self.install(&pending, &history)
                    }
                    expected => Ok(State::Receiving {
                        expected,
                        count: Some(count),
                        history,
                        bytes,
                    }),
                }
            }
            (
                State::Receiving {
                    expected: expected @ Expected::New { .. },
                    count: Some(count),
                    history,
                    ..
                },
                Message::Proposal(proposal),
            ) if history.len() == count => {
                let body = self.review(expected, &history, proposal)?;
                self.until = (now + DECISION_LIMIT).min(self.decided_by - ANSWER_LIMIT);
                self.ask(&body, self.identity.public_key(), count);
                Ok(State::Reviewing { history, body })
            }
            (
                State::Receiving {
                    expected: Expected::Pending(_),
                    count: None,
                    ..
                },
                Message::Unknown,
            ) => {
                self.forget_pending()?;
                Err(CommitFailure::NotCompleted)
            }
            _ => Err(CommitFailure::InvalidMessage),
        }
    }

    fn propose(&mut self, offer: JoinOffer, grounds: Grounds) -> Result<State, CommitFailure> {
        let pairing = grounds.pairing;
        let Agreed::Adding { label } = grounds.agreed else {
            return Err(CommitFailure::InvalidMessage);
        };
        let own_key = self.identity.public_key();
        if self.store()?.head()? != offer.stored_head {
            return Err(CommitFailure::HeadChanged);
        }
        let mut history = self.history()?;
        history.extend(self.departures(&offer)?);
        let parent = history
            .last()
            .filter(|parent| id_of(parent) == offer.head)
            .ok_or(CommitFailure::HeadChanged)?;
        let joiner = Member {
            key: self.peer,
            rights: offer.rights,
            label,
        };
        let body = join_body(offer.group, parent.body(), joiner, own_key, pairing)
            .map_err(CommitFailure::Change)?;
        let bytes = body.to_bytes().map_err(|_| StoreError::InvalidState)?;
        self.send_history(&history);
        self.send(Message::Proposal(&bytes));
        self.ask(&body, self.peer, history.len());
        Ok(State::Proposed {
            offer,
            body,
            approved: false,
            signature: None,
        })
    }

    /// The removals of those who have left. The new device sees them before they are stored here, and
    /// they grant nothing.
    fn departures(&self, offer: &JoinOffer) -> Result<Vec<Revision>, CommitFailure> {
        (offer.departures.iter())
            .map(|body| sign_alone(body.clone(), self.identity).map_err(CommitFailure::Change))
            .collect()
    }

    /// Commits as soon as this device's user has approved and the other device has signed.
    fn decide(
        &mut self,
        now: Instant,
        offer: JoinOffer,
        body: RevisionBody,
        approved: bool,
        signature: Option<[u8; 64]>,
    ) -> Result<State, CommitFailure> {
        let (true, Some(theirs)) = (approved, signature) else {
            return Ok(State::Proposed {
                offer,
                body,
                approved,
                signature,
            });
        };
        let own = body
            .sign(self.identity)
            .map_err(|_| StoreError::InvalidState)?;
        let signatures = body
            .signers
            .iter()
            .map(|key| if *key == self.peer { theirs } else { own })
            .collect();
        let revision =
            Revision::assemble(body, signatures).map_err(|_| CommitFailure::InvalidMessage)?;
        let mut changes = self.departures(&offer)?;
        changes.push(revision.clone());
        let store = self.store()?;
        if store.head()? != offer.stored_head {
            return Err(CommitFailure::HeadChanged);
        }
        crash_point();
        store.append(&changes)?;
        crash_point();
        self.send(Message::Complete(&revision.to_wire()));
        self.until = now + ANSWER_LIMIT;
        Ok(State::Delivered)
    }

    fn redeliver(&mut self, resumed: Resumed) -> Result<bool, CommitFailure> {
        let history = self.history()?;
        let joined = history.iter().any(|revision| {
            id_of(revision) == resumed.revision
                && revision.body().kind == RevisionKind::Join
                && revision.body().signers.contains(&self.peer)
        });
        let trusted = self.store()?.trusted_members()?;
        if !joined || !trusted.contains(&self.peer) {
            return Ok(false);
        }
        self.send_history(&history);
        Ok(true)
    }

    /// Checks the whole history and that the proposal is exactly what the code confirmed.
    fn review(
        &self,
        expected: Expected,
        history: &[Revision],
        proposal: &[u8],
    ) -> Result<RevisionBody, CommitFailure> {
        const MISMATCH: CommitFailure = CommitFailure::ProposalMismatch;
        let Expected::New {
            group,
            change,
            nonce,
            label,
            pairing,
        } = expected
        else {
            return Err(CommitFailure::InvalidMessage);
        };
        let body = RevisionBody::from_bytes(proposal).map_err(|_| CommitFailure::InvalidMessage)?;
        let chain = Chain::evaluate(group, history, store::POLICY).map_err(|_| MISMATCH)?;
        let ids: BTreeSet<RevisionId> = history.iter().map(id_of).collect();
        let Status::Head(head) = chain.status() else {
            return Err(MISMATCH);
        };
        if ids.len() != history.len() || ids.iter().any(|id| chain.revision(*id).is_none()) {
            return Err(MISMATCH);
        }
        let parent = chain.revision(head).ok_or(MISMATCH)?;
        let own_key = self.identity.public_key();
        let own = body.members.iter().find(|member| member.key == own_key);
        let rights = own.ok_or(MISMATCH)?.rights;
        let joiner = Member {
            key: own_key,
            rights,
            label,
        };
        let wanted = join_body(group, parent, joiner, self.peer, pairing).map_err(|_| MISMATCH)?;
        if body != wanted || commitment(&nonce, group, head, rights) != change {
            return Err(MISMATCH);
        }
        Ok(body)
    }

    fn sign(&mut self, history: Vec<Revision>, body: RevisionBody) -> Result<State, CommitFailure> {
        let signature = body
            .sign(self.identity)
            .map_err(|_| StoreError::InvalidState)?;
        let pending = PendingJoin::new(self.identity.public_key(), self.peer, body)
            .ok_or(StoreError::InvalidState)?;
        crash_point();
        pending.save(self.profile()?)?;
        crash_point();
        self.send(Message::Signature(signature));
        self.until = self.decided_by;
        Ok(State::Signed { history, pending })
    }

    /// The member's answer to the signature.
    fn concluded(
        &mut self,
        mut history: Vec<Revision>,
        pending: PendingJoin,
        bytes: &[u8],
    ) -> Result<State, CommitFailure> {
        match Message::decode(bytes) {
            Some(Message::Complete(wire)) => {
                let revision = Revision::from_wire(wire)
                    .ok()
                    .filter(|revision| id_of(revision) == pending.id())
                    .ok_or(CommitFailure::Undecided)?;
                history.push(revision);
                self.install(&pending, &history)
            }
            // It stored nothing and has ended.
            Some(Message::Stop(reason)) => {
                self.forget_pending()?;
                Err(CommitFailure::Stopped(reason))
            }
            _ => Err(CommitFailure::Undecided),
        }
    }

    /// Becomes a member. A failure leaves the join pending. Signatures, rules, a single head and
    /// this device's membership are all checked by the store.
    fn install(
        &mut self,
        pending: &PendingJoin,
        history: &[Revision],
    ) -> Result<State, CommitFailure> {
        let (profile, own_key) = (self.profile()?, self.identity.public_key());
        crash_point();
        MembershipStore::initialize(profile, own_key, pending.group(), history)?;
        crash_point();
        // If the file stays, the next look at the profile removes it.
        let _ = PendingJoin::discard(profile);
        crash_point();
        self.send(Message::Stored);
        self.finish(Ok(Outcome::Joined));
        Ok(State::Over)
    }

    fn forget_pending(&self) -> Result<(), CommitFailure> {
        PendingJoin::discard(self.profile()?)?;
        Ok(())
    }

    fn profile(&self) -> Result<&'a Path, CommitFailure> {
        match &self.party {
            Party::New(profile) => Ok(profile),
            Party::Member(_) => Err(CommitFailure::InvalidMessage),
        }
    }
    fn store(&mut self) -> Result<&mut MembershipStore, CommitFailure> {
        match &mut self.party {
            Party::Member(store) => Ok(store),
            Party::New(_) => Err(CommitFailure::InvalidMessage),
        }
    }
    fn history(&mut self) -> Result<Vec<Revision>, CommitFailure> {
        Ok(self.store()?.history()?.into_iter().cloned().collect())
    }
    fn send_history(&mut self, history: &[Revision]) {
        let count = u16::try_from(history.len()).expect("at most 1024 revisions");
        self.send(Message::History(count));
        for revision in history {
            self.send(Message::Revision(&revision.to_wire()));
        }
    }
    fn ask(&mut self, body: &RevisionBody, joiner: [u8; 32], earlier: usize) {
        let change = Change {
            body: body.clone(),
            joiner,
            earlier,
        };
        self.steps.push_back(Step::AskChange(Box::new(change)));
    }

    fn fail(&mut self, failure: CommitFailure) {
        // A stop promises that nothing was stored here and that nothing will be.
        let reason = match failure {
            CommitFailure::Cancelled => Some(Stop::Cancelled),
            CommitFailure::Refused => Some(Stop::Refused),
            CommitFailure::Timeout => Some(Stop::TimedOut),
            CommitFailure::HeadChanged | CommitFailure::Change(_) => Some(Stop::Unavailable),
            CommitFailure::InvalidMessage | CommitFailure::ProposalMismatch => {
                Some(Stop::InvalidData)
            }
            CommitFailure::Store(StoreError::Storage | StoreError::Poisoned)
            | CommitFailure::Stopped(_)
            | CommitFailure::NotCompleted
            | CommitFailure::NotDelivered
            | CommitFailure::Undecided
            | CommitFailure::Channel(_) => None,
            CommitFailure::Store(_) => Some(Stop::Unavailable),
        };
        if let Some(reason) = reason {
            self.send(Message::Stop(reason));
        }
        self.finish(Err(failure));
    }
    fn finish(&mut self, result: Result<Outcome, CommitFailure>) {
        self.steps.push_back(Step::Finished(result));
    }
    fn send(&mut self, message: Message<'_>) {
        self.steps.push_back(Step::Send(message.encode()));
    }
}
