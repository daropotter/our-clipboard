use super::super::{pake::Confirmed, session::Paired};
use super::*;
use crate::{
    freshness::STATE_TEST_LOCK,
    membership::{
        change::{MANAGES_MEMBERS, NO_RIGHTS, found},
        pending::LocalGroup,
    },
};
use CommitFailure as F;
use std::{
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::MutexGuard,
};

thread_local! {
    /// How many crash points are passed before one ends the process.
    static CRASH: Cell<Option<usize>> = const { Cell::new(None) };
}
pub(super) fn crash_point() {
    if let Some(left) = CRASH.get() {
        CRASH.set(left.checked_sub(1));
        assert!(left > 0, "simulated crash");
    }
}
fn serial() -> MutexGuard<'static, ()> {
    STATE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// A device whose profile survives its processes.
struct Device {
    profile: tempfile::TempDir,
    identity: DeviceIdentity,
}
impl Device {
    fn new(seed: u8) -> Self {
        let profile = tempfile::tempdir().unwrap();
        crate::private::restrict(profile.path()).unwrap();
        let identity = DeviceIdentity::from_test_seed(seed);
        Self { profile, identity }
    }
    fn founder(seed: u8) -> Self {
        let device = Self::new(seed);
        let genesis = found(&device.identity, "Home", "desk").unwrap();
        let group = genesis.body().group_id().unwrap();
        MembershipStore::initialize(device.path(), device.key(), group, &[genesis]).unwrap();
        device
    }
    fn path(&self) -> &Path {
        self.profile.path()
    }
    fn key(&self) -> [u8; 32] {
        self.identity.public_key()
    }
    fn local(&self) -> LocalGroup {
        LocalGroup::open(self.path(), self.key()).unwrap()
    }
    fn store(&self) -> MembershipStore {
        match self.local() {
            LocalGroup::Member(store) => store,
            _ => panic!("no member"),
        }
    }
    fn pending(&self) -> Option<PendingJoin> {
        match self.local() {
            LocalGroup::Pending(pending) => Some(pending),
            _ => None,
        }
    }
    /// The head and its members, if this device has a group.
    fn state(&self) -> Option<(RevisionId, Vec<Member>)> {
        let LocalGroup::Member(store) = self.local() else {
            return None;
        };
        let head = store.head().unwrap();
        let members = store
            .chain()
            .unwrap()
            .revision(head)
            .unwrap()
            .members
            .clone();
        Some((head, members))
    }
}

/// The new device's side of a proof for `offer`, and the member's.
fn proofs(member: &Device, new: &Device, offer: &JoinOffer) -> (Paired, Paired) {
    let nonce = [7; 32];
    let paired = |peer_key, agreed| Paired {
        peer_key,
        request_id: [8; 16],
        confirmed: Confirmed::for_test([9; 32]),
        agreed,
    };
    let label = || "laptop".to_owned();
    let joining = Agreed::Joining {
        group: offer.group,
        change: offer.commitment(&nonce),
        nonce,
        label: label(),
    };
    (
        paired(new.key(), Agreed::Adding { label: label() }),
        paired(member.key(), joining),
    )
}

type Alter<'l> = Box<dyn FnMut(End, &[u8]) -> Vec<Vec<u8>> + 'l>;
type Results = [Option<Result<Outcome, F>>; 2];
/// The member does not have the join which the new device asks for.
const UNKNOWN: Results = [Some(Err(F::NotDelivered)), Some(Err(F::NotCompleted))];
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Member,
    New,
}
use End::{Member as M, New as N};

/// What happens to one connection besides the protocol.
#[derive(Default)]
struct Script<'l> {
    /// This device dies once that many messages have arrived.
    kill: Option<(End, usize)>,
    /// The connection breaks once that many messages have arrived; both devices live on.
    cut: Option<usize>,
    /// Replaces one message by any number of others.
    alter: Option<Alter<'l>>,
    /// An answer other than yes to the exact list.
    answer: Option<(End, fn() -> Event)>,
}
struct Line<'a, 'l> {
    ends: [Option<Commit<'a>>; 2],
    results: Results,
    changes: Vec<(End, Change)>,
    /// Sender and kind of every message.
    sent: Vec<(End, u8)>,
    script: Script<'l>,
    now: Instant,
}
impl Line<'_, '_> {
    /// A crash ends one device; the other one only sees a lost connection.
    fn handle(&mut self, end: End, event: Event) {
        let now = self.now;
        let Some(commit) = &mut self.ends[end as usize] else {
            return;
        };
        if catch_unwind(AssertUnwindSafe(|| commit.handle(now, event))).is_err() {
            self.dies(end);
        }
    }
    fn dies(&mut self, end: End) {
        self.ends[end as usize] = None;
        let other = if end == M { N } else { M };
        self.handle(other, Event::Lost(EnrollError::Transport));
    }
    fn run(&mut self) {
        let mut arrived = 0;
        loop {
            if self.script.cut == Some(arrived) {
                self.script.cut = None;
                for end in [M, N] {
                    self.handle(end, Event::Lost(EnrollError::Transport));
                }
            }
            if let Some((end, _)) = self.script.kill.take_if(|(_, at)| *at == arrived) {
                self.dies(end);
            }
            let next = [M, N].into_iter().find_map(|end| {
                let step = self.ends[end as usize].as_mut()?.next_step()?;
                Some((end, step))
            });
            let Some((end, step)) = next else { return };
            match step {
                Step::Send(message) => {
                    self.sent.push((end, message[0]));
                    assert!(message.len() <= MAX_AUTHENTICATED_MESSAGE);
                    let messages = match &mut self.script.alter {
                        Some(alter) => alter(end, &message),
                        None => vec![message],
                    };
                    for message in messages {
                        self.handle(if end == M { N } else { M }, Event::Message(message));
                    }
                    arrived += 1;
                }
                Step::AskChange(change) => {
                    self.changes.push((end, *change));
                    let event = match self.script.answer {
                        Some((who, event)) if who == end => event(),
                        _ => Event::Approve,
                    };
                    self.handle(end, event);
                }
                Step::Finished(result) => {
                    let earlier = self.results[end as usize].replace(result);
                    assert!(earlier.is_none(), "finished twice");
                }
            }
        }
    }
}

/// What one connection left behind.
struct Seen {
    results: Results,
    changes: Vec<(End, Change)>,
    sent: Vec<(End, u8)>,
}
fn connect<'a>(member: Commit<'a>, new: Commit<'a>, script: Script<'_>) -> Seen {
    let mut line = Line {
        ends: [Some(member), Some(new)],
        results: [None; 2],
        changes: Vec::new(),
        sent: Vec::new(),
        script,
        now: Instant::now(),
    };
    line.run();
    // Whoever is still waiting gives up in the end.
    line.now += AUTHENTICATED_LIFETIME;
    for end in [M, N] {
        line.handle(end, Event::Tick);
    }
    line.run();
    Seen {
        results: line.results,
        changes: line.changes,
        sent: line.sent,
    }
}
fn pair_as(
    member: &Device,
    new: &Device,
    rights: crate::membership::Rights,
    script: Script,
) -> Seen {
    let mut store = member.store();
    let offer = JoinOffer::new(&store, member.key(), rights).unwrap();
    let (at_member, at_new) = proofs(member, new, &offer);
    let now = Instant::now();
    connect(
        Commit::add(&mut store, &member.identity, offer, at_member, now),
        Commit::join(new.path(), &new.identity, at_new, now),
        script,
    )
}
fn pair(member: &Device, new: &Device, script: Script) -> Seen {
    pair_as(member, new, MANAGES_MEMBERS, script)
}
/// The next connection of a device whose join is pending.
fn resume(member: &Device, new: &Device, script: Script) -> Seen {
    let mut store = member.store();
    let pending = new.pending().expect("a pending join");
    let resumed = |peer_key| Resumed {
        peer_key,
        group: pending.group(),
        revision: pending.id(),
    };
    let now = Instant::now();
    connect(
        Commit::deliver(&mut store, &member.identity, resumed(new.key()), now),
        Commit::resume(
            new.path(),
            &new.identity,
            pending.clone(),
            resumed(member.key()),
            now,
        ),
        script,
    )
}
fn joined(seen: &Seen) -> bool {
    seen.results
        == [
            Some(Ok(Outcome::Added { confirmed: true })),
            Some(Ok(Outcome::Joined)),
        ]
}

#[test]
fn both_users_approve_one_exact_list_and_both_stores_have_it() {
    let _serial = serial();
    let (a, b, c) = (Device::founder(1), Device::new(2), Device::new(3));
    let seen = pair(&a, &b, Script::default());
    assert!(joined(&seen));
    let kinds = [
        (M, 0x11),
        (M, 0x12),
        (M, 0x13),
        (N, 0x14),
        (M, 0x15),
        (N, 0x16),
    ];
    assert_eq!(seen.sent, kinds);
    let [(M, at_a), (N, at_b)] = seen.changes.as_slice() else {
        panic!("both users are asked once")
    };
    assert_eq!(at_a, at_b);
    assert_eq!((at_a.joiner, at_a.earlier), (b.key(), 1));
    let (head, members) = a.state().unwrap();
    assert_eq!(at_a.body.members, members);
    assert_eq!(b.state(), a.state());
    assert_eq!(head, at_a.body.id().unwrap());
    assert_eq!(at_a.body.pairing_request, [8; 16]);
    assert_eq!(at_a.body.pairing_binding, [9; 32]);
    let laptop = members.iter().find(|m| m.key == b.key()).unwrap();
    assert_eq!(
        (laptop.label.as_str(), laptop.rights),
        ("laptop", MANAGES_MEMBERS)
    );

    // The new member may extend the group; its founder learns of that later.
    assert!(joined(&pair_as(&b, &c, NO_RIGHTS, Script::default())));
    assert_eq!(b.state(), c.state());
    assert_eq!(b.state().unwrap().1.len(), 3);
    assert_eq!(a.state().unwrap().0, head);
    // One without the right may not.
    assert_eq!(
        JoinOffer::new(&c.store(), c.key(), NO_RIGHTS).unwrap_err(),
        ChangeError::Refused(crate::membership::chain::Rejection::SignerLacksRight)
    );
}

/// Device 2 has left. The next pairing takes it out with its notice, together with the join or not at all.
/// It can be the one which joins.
#[test]
fn a_pairing_takes_out_who_has_left_together_with_the_join() {
    use crate::membership::LeaveNotice;
    let _serial = serial();
    for joiner in [3, 2] {
        let (a, b) = (Device::founder(1), Device::new(2));
        assert!(joined(&pair(&a, &b, Script::default())));
        let (admission, _) = a.state().unwrap();
        let group = a.store().group();
        let notice = LeaveNotice::sign(&b.identity, group, admission, admission);
        a.store().depart(std::slice::from_ref(&notice)).unwrap();
        let before = a.state();

        let new = Device::new(joiner);
        for end in [M, N] {
            let script = Script {
                answer: Some((end, || Event::Refuse)),
                ..Script::default()
            };
            assert!(!joined(&pair(&a, &new, script)));
            assert_eq!(a.state(), before);
            assert_eq!(a.store().revisions().unwrap().len(), 2);
        }

        let seen = pair(&a, &new, Script::default());
        assert!(joined(&seen));
        assert_eq!(a.state(), new.state());
        let (_, members) = a.state().unwrap();
        assert!(members.iter().any(|member| member.key == new.key()));
        assert_eq!(members.len(), 2);
        let store = a.store();
        let history = store.history().unwrap();
        assert_eq!(history.len(), 4);
        assert_eq!(history[2].body().kind, RevisionKind::Remove);
        assert_eq!(history[2].body().leave_notices, [notice]);
        drop(store);
        // Everybody in the new list is trusted on both, also who had left and is back.
        for device in [&a, &new] {
            assert_eq!(device.store().trusted_members().unwrap().len(), 2);
        }
    }
}

type Connect = fn(&Device, &Device, Script) -> Seen;
/// The states two devices may be in after any interruption, and how they leave them.
fn settle(a: &Device, b: &Device, before: &(RevisionId, Vec<Member>), context: &str) {
    settle_by((pair, resume), a, b, before, context);
}
/// The same with other ways to add the new device and to finish its pending join.
fn settle_by(
    (add, finish): (Connect, Connect),
    a: &Device,
    b: &Device,
    before: &(RevisionId, Vec<Member>),
    context: &str,
) {
    let at_a = a.state().unwrap();
    let a_has_b = at_a.1.iter().any(|member| member.key == b.key());
    assert_eq!(a_has_b, at_a != *before, "{context}");
    match b.local() {
        LocalGroup::Member(store) => {
            drop(store);
            assert_eq!(b.state().unwrap(), at_a, "{context}");
            return;
        }
        LocalGroup::Pending(pending) => {
            // Never anything else than what the member has, if it has anything.
            assert!(!a_has_b || pending.id() == at_a.0, "{context}");
            let seen = finish(a, b, Script::default());
            if a_has_b {
                assert!(joined(&seen), "{context}");
                assert!(seen.changes.is_empty(), "approved before");
            } else {
                assert_eq!(seen.results, UNKNOWN, "{context}");
            }
        }
        LocalGroup::None => assert!(!a_has_b, "{context}: the member trusts a stranger"),
    }
    assert_eq!(b.state().is_some(), a_has_b, "{context}");
    if !a_has_b {
        assert!(b.pending().is_none(), "{context}");
        assert!(joined(&add(a, b, Script::default())), "{context}");
    }
    assert_eq!(a.state(), b.state(), "{context}");
}
#[test]
fn a_crash_between_any_two_effects_ends_in_one_state() {
    let _serial = serial();
    let mut ends = Vec::new();
    for point in 0.. {
        let (a, b) = (Device::founder(1), Device::new(2));
        let before = a.state().unwrap();
        CRASH.set(Some(point));
        let seen = pair(&a, &b, Script::default());
        let crashed = CRASH.take().is_none();
        if !crashed {
            assert!(joined(&seen));
            break;
        }
        // Who reported nothing has died.
        assert!(!joined(&seen));
        ends.push((
            a.state().unwrap() != before,
            b.pending().is_some(),
            b.state().is_some(),
        ));
        settle(&a, &b, &before, &format!("crash point {point}"));
    }
    // Member's new head, pending join, new device's group: in the order in which they appear.
    let (no, yes) = (false, true);
    assert_eq!(
        ends,
        [
            (no, no, no),
            (no, yes, no),
            (no, yes, no),
            (yes, yes, no),
            (yes, yes, no),
            (yes, no, yes),
            (yes, no, yes),
        ]
    );
}
#[test]
fn killing_either_device_or_the_connection_at_any_message_ends_in_one_state() {
    let _serial = serial();
    for arrived in 0..=6 {
        for who in [Some(M), Some(N), None] {
            let (a, b) = (Device::founder(1), Device::new(2));
            let before = a.state().unwrap();
            let script = Script {
                kill: who.map(|who| (who, arrived)),
                cut: who.is_none().then_some(arrived),
                ..Script::default()
            };
            let seen = pair(&a, &b, script);
            for (end, result) in [M, N].into_iter().zip(seen.results) {
                // A device which lives on says how it ended, and never claims too much.
                assert!(result.is_some() || who == Some(end));
                match (end, result) {
                    (M, Some(result)) => {
                        assert_eq!(result.is_ok(), a.state().unwrap() != before);
                    }
                    (N, Some(Ok(_))) => assert!(b.state().is_some()),
                    (N, Some(Err(failure))) => {
                        assert_eq!(failure == F::Undecided, b.pending().is_some());
                    }
                    (_, None) => {}
                }
            }
            settle(&a, &b, &before, &format!("{who:?} after {arrived}"));
        }
    }
}
#[test]
fn an_interrupted_recovery_can_be_repeated() {
    let _serial = serial();
    let (a, b) = (Device::founder(1), Device::new(2));
    let before = a.state().unwrap();
    // The member has stored the join, and its last message is lost.
    let cut = |cut| Script {
        cut: Some(cut),
        ..Script::default()
    };
    let seen = pair(
        &a,
        &b,
        Script {
            kill: Some((N, 4)),
            ..Script::default()
        },
    );
    assert_eq!(
        seen.results,
        [Some(Ok(Outcome::Added { confirmed: false })), None]
    );
    for arrived in 0..3 {
        let seen = resume(&a, &b, cut(arrived));
        assert_eq!(
            seen.results[N as usize],
            Some(Err(F::Undecided)),
            "{arrived}"
        );
    }
    for point in 0..2 {
        CRASH.set(Some(point));
        resume(&a, &b, Script::default());
        assert!(CRASH.take().is_none());
        if point == 0 {
            assert!(b.pending().is_some() && b.state().is_none());
        }
    }
    // The crash after the commit left the file behind; opening the profile removed it.
    settle(&a, &b, &before, "recovered");
    assert!(!PendingJoin::discard(b.path()).unwrap());
}
#[test]
fn a_late_joiner_gets_the_whole_history_or_learns_that_it_was_removed() {
    let _serial = serial();
    let lost = || Script {
        kill: Some((N, 4)),
        ..Script::default()
    };
    let (a, b, c) = (Device::founder(1), Device::new(2), Device::new(3));
    pair(&a, &b, lost());
    assert!(joined(&pair(&a, &c, Script::default())));
    // The group has moved on since; the approved revision is still part of it.
    assert!(joined(&resume(&a, &b, Script::default())));
    assert!(a.state() == b.state() && b.state().unwrap().1.len() == 3);

    let (a, b) = (Device::founder(1), Device::new(2));
    pair(&a, &b, lost());
    let mut store = a.store();
    let parent = store.history().unwrap().pop().unwrap().body().clone();
    let mut body = RevisionBody {
        kind: RevisionKind::Remove,
        height: parent.height + 1,
        parents: vec![parent.id().unwrap()],
        pairing_request: [0; 16],
        pairing_binding: [0; 32],
        signers: vec![a.key()],
        ..parent
    };
    body.members.retain(|member| member.key != b.key());
    let signature = body.sign(&a.identity).unwrap();
    store
        .append(&[Revision::assemble(body, vec![signature]).unwrap()])
        .unwrap();
    drop(store);
    let seen = resume(&a, &b, Script::default());
    assert_eq!(seen.results, UNKNOWN);
    assert!(matches!(b.local(), LocalGroup::None));
}
#[test]
fn a_no_on_either_side_changes_nothing_anywhere() {
    let _serial = serial();
    let (a, b) = (Device::founder(1), Device::new(2));
    let before = a.state();
    type Answer = fn() -> Event;
    let answers: [(Answer, F, Stop); 3] = [
        (|| Event::Refuse, F::Refused, Stop::Refused),
        (|| Event::Cancel, F::Cancelled, Stop::Cancelled),
        // No answer; both devices run out of time.
        (|| Event::Tick, F::Timeout, Stop::TimedOut),
    ];
    for (event, own, told) in answers {
        for who in [M, N] {
            let script = Script {
                answer: Some((who, event)),
                ..Script::default()
            };
            let results = pair(&a, &b, script).results;
            assert_eq!(results[who as usize], Some(Err(own)));
            let other = results[1 - who as usize].unwrap().unwrap_err();
            if own != F::Timeout {
                assert_eq!(other, F::Stopped(told));
            }
            assert_eq!(a.state(), before);
            // Also when the new device had approved and signed: the member said that it stopped.
            if own != F::Timeout {
                assert!(matches!(b.local(), LocalGroup::None), "{who:?} {own:?}");
            } else if b.pending().is_some() {
                assert_eq!(other, F::Undecided);
                resume(&a, &b, Script::default());
            }
        }
    }
}

/// The member runs changed software: the code was right, but the change is another one.
#[test]
fn the_right_code_does_not_confirm_another_change() {
    let _serial = serial();
    let (a, b) = (Device::founder(1), Device::new(2));
    let before = a.state();
    type Change<'c> = &'c dyn Fn(&mut RevisionBody);
    let stranger = Member {
        key: DeviceIdentity::from_test_seed(9).public_key(),
        rights: MANAGES_MEMBERS,
        label: "laptop".into(),
    };
    let changes: [Change; 8] = [
        &|body| body.name = "Other".into(),
        &|body| body.pairing_request[0] ^= 1,
        &|body| body.pairing_binding[0] ^= 1,
        &|body| body.parents[0].0[0] ^= 1,
        &|body| body.group = Some(GroupId([1; 32])),
        &|body| body.members.iter_mut().for_each(|m| m.rights = NO_RIGHTS),
        &|body| body.members.iter_mut().for_each(|m| m.label.push('!')),
        &|body| {
            body.members.push(stranger.clone());
            body.members.sort_by_key(|m| m.key);
        },
    ];
    for (number, change) in changes.iter().enumerate() {
        let alter = |end, message: &[u8]| {
            if (end, message[0]) != (M, 0x13) {
                return vec![message.to_vec()];
            }
            let mut body = RevisionBody::from_bytes(&message[1..]).unwrap();
            change(&mut body);
            vec![[&[0x13], &body.to_bytes().unwrap()[..]].concat()]
        };
        let script = Script {
            alter: Some(Box::new(alter)),
            ..Script::default()
        };
        let seen = pair(&a, &b, script);
        assert_eq!(
            seen.results[N as usize],
            Some(Err(F::ProposalMismatch)),
            "{number}"
        );
        assert!(
            seen.changes.iter().all(|(end, _)| *end == M),
            "not even shown"
        );
        assert_eq!(
            seen.results[M as usize],
            Some(Err(F::Stopped(Stop::InvalidData)))
        );
        assert!(matches!(b.local(), LocalGroup::None) && a.state() == before);
    }
    // A consistent proposal for a parent, rights or group other than those in the hello.
    let mut store = a.store();
    let honest = JoinOffer::new(&store, a.key(), MANAGES_MEMBERS).unwrap();
    let alterations: [fn(&mut JoinOffer); 3] = [
        |o| o.rights = NO_RIGHTS,
        |o| o.head.0[0] ^= 1,
        |o| o.group.0[0] ^= 1,
    ];
    for alter in alterations {
        let mut promised = honest.clone();
        alter(&mut promised);
        let (at_a, _) = proofs(&a, &b, &honest);
        let (_, at_b) = proofs(&a, &b, &promised);
        let now = Instant::now();
        let seen = connect(
            Commit::add(&mut store, &a.identity, honest.clone(), at_a, now),
            Commit::join(b.path(), &b.identity, at_b, now),
            Script::default(),
        );
        assert_eq!(seen.results[N as usize], Some(Err(F::ProposalMismatch)));
    }
    // The group changed between the hello and the proposal.
    let mut stale = honest.clone();
    stale.head.0[0] ^= 1;
    let (at_a, _) = proofs(&a, &b, &stale);
    let mut commit = Commit::add(&mut store, &a.identity, stale, at_a, Instant::now());
    assert!(matches!(commit.next_step(), Some(Step::Send(m)) if m == [0x18, 4]));
    let last = commit.next_step();
    assert!(matches!(last, Some(Step::Finished(Err(F::HeadChanged)))));
}
#[test]
fn altered_repeated_reordered_or_replayed_messages_never_split_the_devices() {
    let _serial = serial();
    type Replace = fn(&[u8], &[Vec<u8>]) -> Vec<Vec<u8>>;
    let changes: [Replace; 8] = [
        |m, _| vec![m[..m.len() - 1].to_vec()],
        |m, _| vec![[m, &[0]].concat()],
        |_, _| vec![vec![]],
        |m, _| vec![[&[0x19], &m[1..]].concat()],
        |m, _| {
            let mut changed = m.to_vec();
            *changed.last_mut().unwrap() ^= 1;
            vec![changed]
        },
        |m, _| vec![m.to_vec(), m.to_vec()],
        // Replayed: the first message of the same kind of an earlier, successful pairing.
        |m, earlier| vec![earlier.iter().find(|e| e[0] == m[0]).unwrap().clone()],
        // A later message too early.
        |m, _| vec![vec![0x16], m.to_vec()],
    ];
    let mut earlier = Vec::new();
    let (x, y) = (Device::founder(4), Device::new(5));
    let record = |_, message: &[u8]| {
        earlier.push(message.to_vec());
        vec![message.to_vec()]
    };
    let script = Script {
        alter: Some(Box::new(record)),
        ..Script::default()
    };
    assert!(joined(&pair(&x, &y, script)));
    let count = earlier.len();
    let (mut a, mut b) = (Device::founder(1), Device::new(2));
    for (number, change) in changes.into_iter().enumerate() {
        for position in 0..count {
            let context = format!("change {number} of message {position}");
            let mut seen = 0;
            let earlier = &earlier;
            let alter = move |_, message: &[u8]| {
                seen += 1;
                if seen == position + 1 {
                    change(message, earlier)
                } else {
                    vec![message.to_vec()]
                }
            };
            let script = Script {
                alter: Some(Box::new(alter)),
                ..Script::default()
            };
            let before = a.state().unwrap();
            let outcome = pair(&a, &b, script);
            // Nothing is left to go wrong with the last two messages when they are repeated, nor
            // with a last message which is the same in every pairing.
            let harmless = matches!((number, position), (5, 4 | 5) | (6, 5) | (7, 5));
            let harmless = harmless || number == 6 && position == 0;
            assert_eq!(joined(&outcome), harmless, "{context}");
            if a.state().unwrap() != before || b.state().is_some() {
                settle(&a, &b, &before, &context);
                (a, b) = (Device::founder(1), Device::new(2));
            } else if b.pending().is_some() {
                assert_eq!(
                    resume(&a, &b, Script::default()).results,
                    UNKNOWN,
                    "{context}"
                );
            }
        }
    }
}
#[test]
fn a_pending_join_accepts_only_its_own_device_group_and_revision() {
    let _serial = serial();
    let (a, b, other) = (Device::founder(1), Device::new(2), Device::founder(3));
    pair(
        &a,
        &b,
        Script {
            kill: Some((N, 4)),
            ..Script::default()
        },
    );
    let pending = b.pending().unwrap();
    let right = Resumed {
        peer_key: a.key(),
        group: pending.group(),
        revision: pending.id(),
    };
    for wrong in [
        Resumed {
            peer_key: other.key(),
            ..right
        },
        Resumed {
            group: other.store().group(),
            ..right
        },
        Resumed {
            revision: RevisionId([1; 32]),
            ..right
        },
    ] {
        let now = Instant::now();
        let mut commit = Commit::resume(b.path(), &b.identity, pending.clone(), wrong, now);
        let last = commit.next_step();
        assert!(matches!(last, Some(Step::Finished(Err(F::Undecided)))));
    }
    // A history without the approved revision, though it is a valid one of a member's group.
    let wire = |device: &Device| {
        let store = device.store();
        let genesis = store.history().unwrap()[0].to_wire();
        [&[0x12][..], &genesis].concat()
    };
    for genesis in [wire(&a), wire(&other)] {
        let now = Instant::now();
        let mut commit = Commit::resume(b.path(), &b.identity, pending.clone(), right, now);
        commit.handle(now, Event::Message(vec![0x11, 0, 1]));
        commit.handle(now, Event::Message(genesis));
        let last = commit.next_step();
        assert!(matches!(last, Some(Step::Finished(Err(F::Undecided)))));
    }
    // The member gives nothing to a device which is not in its list.
    let mut store = a.store();
    let stranger = Resumed {
        peer_key: other.key(),
        ..right
    };
    let mut commit = Commit::deliver(&mut store, &a.identity, stranger, Instant::now());
    assert!(matches!(commit.next_step(), Some(Step::Send(m)) if m == [0x17]));
    drop(store);
    // A second approval never replaces the first one.
    assert_eq!(pending.save(b.path()), Err(StoreError::Storage));
    assert_eq!(b.pending(), Some(pending));
    assert!(joined(&resume(&a, &b, Script::default())));
}
#[test]
fn a_failed_commit_of_the_member_is_not_reported_as_nothing() {
    let _serial = serial();
    let (a, b) = (Device::founder(1), Device::new(2));
    let mut store = a.store();
    store.fail_writes_for_test();
    let offer = JoinOffer::new(&store, a.key(), MANAGES_MEMBERS).unwrap();
    let (at_a, at_b) = proofs(&a, &b, &offer);
    let now = Instant::now();
    let seen = connect(
        Commit::add(&mut store, &a.identity, offer, at_a, now),
        Commit::join(b.path(), &b.identity, at_b, now),
        Script::default(),
    );
    drop(store);
    let storage = F::Store(StoreError::Storage);
    assert_eq!(seen.results, [Some(Err(storage)), Some(Err(F::Undecided))]);
    assert!(b.pending().is_some(), "only the member's disk knows");
    resume(&a, &b, Script::default());
    assert!(matches!(b.local(), LocalGroup::None));
}
#[test]
fn history_limits_are_checked_before_anything_is_kept() {
    let _serial = serial();
    let (a, b) = (Device::founder(1), Device::new(2));
    let store = a.store();
    let offer = JoinOffer::new(&store, a.key(), NO_RIGHTS).unwrap();
    let genesis = [&[0x12][..], &store.history().unwrap()[0].to_wire()].concat();
    let count = |count: u16| [&[0x11][..], &count.to_be_bytes()].concat();
    let cases = [
        vec![count(0)],
        vec![count(1025)],
        vec![count(1), count(1)],
        vec![genesis.clone()],
        vec![count(1), genesis.clone(), genesis.clone()],
        vec![count(2), genesis, vec![0x13]],
        vec![vec![0x17]],
    ];
    for messages in cases {
        let (_, at_b) = proofs(&a, &b, &offer);
        let now = Instant::now();
        let mut commit = Commit::join(b.path(), &b.identity, at_b, now);
        for message in messages {
            commit.handle(now, Event::Message(message));
        }
        assert!(matches!(commit.next_step(), Some(Step::Send(m)) if m == [0x18, 5]));
        let last = commit.next_step();
        assert!(matches!(last, Some(Step::Finished(Err(F::InvalidMessage)))));
    }
}
/// Anybody with the connection number can ask to finish a join. The member's user has approved
/// nothing at that point, and must not be told anything which the stranger chose.
#[test]
fn an_unknown_device_asking_for_a_join_gets_and_causes_nothing() {
    let _serial = serial();
    let (a, b, c) = (Device::founder(1), Device::new(2), Device::new(3));
    assert!(joined(&pair(&a, &b, Script::default())));
    let of_b = a.state().unwrap().0;
    assert!(joined(&pair(&a, &c, Script::default())));
    let before = a.state();
    let mut store = a.store();
    let stranger = DeviceIdentity::from_test_seed(9).public_key();
    let group = store.group();
    // A made-up join, a real one of somebody else, and one of another member.
    for (peer_key, revision) in [
        (stranger, RevisionId([1; 32])),
        (stranger, of_b),
        (c.key(), of_b),
        (b.key(), RevisionId([1; 32])),
    ] {
        let asked = Resumed {
            peer_key,
            group,
            revision,
        };
        let mut commit = Commit::deliver(&mut store, &a.identity, asked, Instant::now());
        assert!(matches!(commit.next_step(), Some(Step::Send(m)) if m == [0x17]));
        let last = commit.next_step();
        assert!(matches!(last, Some(Step::Finished(Err(F::NotDelivered)))));
        assert!(commit.next_step().is_none());
    }
    drop(store);
    assert_eq!(a.state(), before);
    let text = F::NotDelivered.message();
    for claim in ["member", "join", "discarded", "pending", "group"] {
        assert!(!text.contains(claim), "{text}");
    }
    assert_eq!(
        text,
        super::super::session::Failure::NothingToFinish.message()
    );
}

/// The same change without a code, between two devices which had approved each other.
#[cfg(feature = "os-keyring")]
mod upgrade {
    use super::*;
    use crate::{
        membership::upgrade::{agree, hello, prepare},
        pairing::{
            cli::{Met, commit, plan, settings},
            hello::Plan,
            session::Failure,
        },
    };

    fn plan_of(device: &Device, peer: [u8; 32], manage: Option<&str>) -> Result<Plan, Failure> {
        let mut options = vec!["--relay", "-"];
        options.extend(
            manage
                .iter()
                .flat_map(|manage| ["--manage-members", manage]),
        );
        let options: Vec<_> = options.into_iter().map(String::from).collect();
        let options = settings(None, &options, true).unwrap();
        prepare(plan(&device.local(), device.key(), &options).unwrap(), peer)
    }
    /// What both devices conclude from the first messages.
    fn greet(a: (&Device, &Plan), b: (&Device, &Plan)) -> [Result<Met, Failure>; 2] {
        let [of_a, of_b] = [a.1, b.1].map(|plan| hello(plan).unwrap());
        [agree(a.1, b.0.key(), &of_b), agree(b.1, a.0.key(), &of_a)]
    }
    fn refusals(a: &Device, b: &Device) -> [Failure; 2] {
        let plans = [plan_of(a, b.key(), None), plan_of(b, a.key(), None)];
        let [at_a, at_b] = plans.map(Result::unwrap);
        greet((a, &at_a), (b, &at_b)).map(|met| met.unwrap_err())
    }
    fn upgrade_as(a: &Device, b: &Device, manage: Option<&str>, script: Script) -> Seen {
        let at_a = plan_of(a, b.key(), manage).unwrap();
        let at_b = plan_of(b, a.key(), None).unwrap();
        let [met_a, met_b] = greet((a, &at_a), (b, &at_b)).map(Result::unwrap);
        let Plan::Add(offer) = at_a else {
            panic!("no member")
        };
        let (mut of_a, mut of_b) = (a.local(), b.local());
        let now = Instant::now();
        let (at_a, at_b) = ((&a.identity, a.path()), (&b.identity, b.path()));
        connect(
            commit(at_a, &mut of_a, Some(offer), met_a, now).unwrap(),
            commit(at_b, &mut of_b, None, met_b, now).unwrap(),
            script,
        )
    }
    /// Runs the command on both devices, whatever state they are in.
    fn upgrade(a: &Device, b: &Device, script: Script) -> Seen {
        upgrade_as(a, b, None, script)
    }

    #[test]
    fn both_users_approve_one_exact_list_which_names_no_pairing() {
        let _serial = serial();
        let (a, b) = (Device::founder(1), Device::new(2));
        let seen = upgrade(&a, &b, Script::default());
        assert!(joined(&seen));
        let [(M, at_a), (N, at_b)] = seen.changes.as_slice() else {
            panic!("both users are asked once")
        };
        assert_eq!(at_a, at_b);
        assert_eq!(at_a.body.pairing_request, [0; 16]);
        assert_eq!(at_a.body.pairing_binding, [0; 32]);
        assert_eq!(a.state(), b.state());
        let members = a.state().unwrap().1;
        assert_eq!(members, at_a.body.members);
        assert_eq!(members.len(), 2);
        // Once more: there is nothing left to do, and nothing changes.
        assert_eq!(refusals(&a, &b), [Failure::AlreadyMember; 2]);
    }
    #[test]
    fn devices_in_other_states_are_refused_before_any_change() {
        let _serial = serial();
        let (a, b) = (Device::founder(1), Device::new(2));
        let (other, fresh) = (Device::founder(3), Device::new(4));
        assert_eq!(refusals(&a, &other), [Failure::TwoGroups; 2]);
        assert_eq!(refusals(&b, &fresh), [Failure::NoGroup; 2]);
        // Always a group of two: a third device needs a pairing.
        assert!(joined(&upgrade(&a, &b, Script::default())));
        for member in [&a, &b] {
            let refused = plan_of(member, fresh.key(), None).unwrap_err();
            assert_eq!(refused, Failure::GroupFull);
        }
        // A member which has lost its group is not added a second time. It learns of that from the
        // other device's answer.
        let lost = Device::new(2);
        let plans = [plan_of(&a, b.key(), None), plan_of(&lost, a.key(), None)];
        let [at_a, at_lost] = plans.map(Result::unwrap);
        let [refused, _] = greet((&a, &at_a), (&lost, &at_lost));
        assert_eq!(refused.unwrap_err(), Failure::AlreadyMember);
    }
    #[test]
    fn a_pending_join_is_finished_only_with_the_device_it_was_approved_for() {
        let _serial = serial();
        let (a, b, other) = (Device::founder(1), Device::new(2), Device::founder(3));
        let lost = Script {
            kill: Some((N, 4)),
            ..Script::default()
        };
        upgrade(&a, &b, lost);
        let pending = b.pending().unwrap();
        let refused = plan_of(&b, other.key(), None).unwrap_err();
        assert_eq!(refused, Failure::OtherJoinPending);
        assert_eq!(b.pending().unwrap().id(), pending.id());
        // Either command finishes it.
        assert!(joined(&resume(&a, &b, Script::default())));
        let (a, b) = (Device::founder(1), Device::new(2));
        let lost = Script {
            kill: Some((N, 4)),
            ..Script::default()
        };
        pair(&a, &b, lost);
        let seen = upgrade(&a, &b, Script::default());
        assert!(joined(&seen) && seen.changes.is_empty());
        assert_eq!(a.state(), b.state());
    }
    #[test]
    fn a_crash_or_a_lost_connection_anywhere_ends_in_one_state() {
        let _serial = serial();
        let way: (Connect, Connect) = (upgrade, upgrade);
        let mut points = 0;
        for point in 0.. {
            let (a, b) = (Device::founder(1), Device::new(2));
            let before = a.state().unwrap();
            CRASH.set(Some(point));
            let seen = upgrade(&a, &b, Script::default());
            if CRASH.take().is_some() {
                assert!(joined(&seen));
                break;
            }
            points += 1;
            assert!(!joined(&seen));
            settle_by(way, &a, &b, &before, &format!("crash point {point}"));
        }
        assert_eq!(points, 7);
        for arrived in 0..=6 {
            for who in [Some(M), Some(N), None] {
                let (a, b) = (Device::founder(1), Device::new(2));
                let before = a.state().unwrap();
                let script = Script {
                    kill: who.map(|who| (who, arrived)),
                    cut: who.is_none().then_some(arrived),
                    ..Script::default()
                };
                upgrade(&a, &b, script);
                settle_by(way, &a, &b, &before, &format!("{who:?} after {arrived}"));
            }
        }
    }
    #[test]
    fn a_no_on_either_side_changes_nothing_anywhere() {
        let _serial = serial();
        let (a, b) = (Device::founder(1), Device::new(2));
        let before = a.state();
        for who in [M, N] {
            let script = Script {
                answer: Some((who, || Event::Refuse)),
                ..Script::default()
            };
            let results = upgrade(&a, &b, script).results;
            assert_eq!(results[who as usize], Some(Err(F::Refused)));
            let told = Some(Err(F::Stopped(Stop::Refused)));
            assert_eq!(results[1 - who as usize], told);
            assert!(a.state() == before && matches!(b.local(), LocalGroup::None));
        }
    }
    /// Replayed inside a connection of the two approved devices; nobody else gets that far.
    #[test]
    fn messages_of_an_earlier_upgrade_cause_no_other_change() {
        let _serial = serial();
        let (a, b) = (Device::founder(1), Device::new(2));
        let before = a.state().unwrap();
        // An upgrade in which the new device should manage members, and which was not completed.
        let mut earlier = Vec::new();
        let record = |_, message: &[u8]| {
            earlier.push(message.to_vec());
            vec![message.to_vec()]
        };
        let script = Script {
            alter: Some(Box::new(record)),
            answer: Some((N, || Event::Refuse)),
            ..Script::default()
        };
        upgrade(&a, &b, script);
        assert_eq!(a.state().unwrap(), before);
        // Now it should not. The old proposal is not the announced one, and is not even shown.
        let old = |end, message: &[u8]| {
            let found = earlier.iter().find(|old| end == M && old[0] == message[0]);
            vec![found.map_or(message.to_vec(), Clone::clone)]
        };
        let script = Script {
            alter: Some(Box::new(old)),
            ..Script::default()
        };
        let seen = upgrade_as(&a, &b, Some("no"), script);
        assert_eq!(seen.results[N as usize], Some(Err(F::ProposalMismatch)));
        assert!(seen.changes.iter().all(|(end, _)| *end == M));
        assert_eq!(a.state().unwrap(), before);
        assert!(matches!(b.local(), LocalGroup::None));

        // An old first message after the upgrade meets a device which is a member already.
        let old = hello(&plan_of(&a, b.key(), None).unwrap()).unwrap();
        assert!(joined(&upgrade(&a, &b, Script::default())));
        let now = plan_of(&b, a.key(), None).unwrap();
        assert_eq!(
            agree(&now, a.key(), &old).unwrap_err(),
            Failure::AlreadyMember
        );
    }
    #[test]
    fn a_pairing_and_an_upgrade_never_confirm_each_other() {
        let _serial = serial();
        let (a, b) = (Device::founder(1), Device::new(2));
        let mut store = a.store();
        let offer = JoinOffer::new(&store, a.key(), MANAGES_MEMBERS).unwrap();
        let without_code = |paired: Paired| Grounds::approved(paired.peer_key(), paired.agreed);
        for upgrading in [M, N] {
            let (at_a, at_b) = proofs(&a, &b, &offer);
            let (at_a, at_b) = match upgrading {
                M => (without_code(at_a), at_b.into()),
                N => (at_a.into(), without_code(at_b)),
            };
            let now = Instant::now();
            let seen = connect(
                Commit::add(&mut store, &a.identity, offer.clone(), at_a, now),
                Commit::join(b.path(), &b.identity, at_b, now),
                Script::default(),
            );
            assert_eq!(seen.results[N as usize], Some(Err(F::ProposalMismatch)));
            assert!(matches!(b.local(), LocalGroup::None));
        }
    }
    #[test]
    fn only_whole_first_messages_of_this_version_count() {
        let _serial = serial();
        let (a, b) = (Device::founder(1), Device::new(2));
        let plan = plan_of(&b, a.key(), None).unwrap();
        let good = hello(&plan_of(&a, b.key(), None).unwrap()).unwrap();
        let read = |bytes: &[u8]| agree(&plan, a.key(), bytes).map(|_| ());
        assert_eq!(read(&good), Ok(()));
        for end in 0..good.len() {
            assert_eq!(read(&good[..end]), Err(Failure::InvalidMessage), "{end}");
        }
        assert_eq!(
            read(&[&good[..], &[0]].concat()),
            Err(Failure::InvalidMessage)
        );
        let changed = |at: usize, value: u8| {
            let mut bytes = good.clone();
            bytes[at] = value;
            read(&bytes)
        };
        // The magic of a pairing hello, a later version, an unknown operation.
        assert_eq!(changed(3, b'H'), Err(Failure::InvalidMessage));
        assert_eq!(changed(4, 2), Err(Failure::Unsupported));
        assert_eq!(changed(5, 9), Err(Failure::Unsupported));
        for reason in [Stop::Refused, Stop::Cancelled, Stop::InvalidData] {
            let stopped = Err(Failure::Stopped(reason));
            assert_eq!(read(&encode_stop(reason)), stopped);
        }
    }
}
