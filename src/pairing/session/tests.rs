use super::super::hello::HEADER_BYTES;
use super::*;
use crate::{
    freshness::STATE_TEST_LOCK,
    membership::change::{JoinOffer, MANAGES_MEMBERS, NO_RIGHTS},
    transport::outbound::enroll::MAX_MESSAGE,
};
use std::{
    cell::Cell,
    fs,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    rc::Rc,
    sync::MutexGuard,
};

const DISPLAYER: [u8; 32] = [1; 32];
const TYPER: [u8; 32] = [2; 32];
const EXPORTER: [u8; 32] = [7; 32];
const GROUP: GroupId = GroupId([3; 32]);
const REVISION: RevisionId = RevisionId([4; 32]);
/// Messages of a session in which the first code is right.
const MESSAGES: usize = 9;
use Failure as F;
use Role::{Displayer as D, Typer as T};

/// Wall clock which can fail or crash the process at a chosen later reading.
#[derive(Clone)]
struct TestClock {
    now: Rc<Cell<u64>>,
    fault: Rc<Cell<Option<(u32, Fault)>>>,
}
#[derive(Clone, Copy)]
enum Fault {
    Unreadable,
    Crash,
}
impl Clock for TestClock {
    fn now_ms(&self) -> Option<u64> {
        if let Some((readings, fault)) = self.fault.take() {
            if readings > 0 {
                self.fault.set(Some((readings - 1, fault)));
            } else {
                match fault {
                    Fault::Unreadable => return None,
                    Fault::Crash => panic!("simulated crash"),
                }
            }
        }
        Some(self.now.get())
    }
}

struct Device {
    profile: tempfile::TempDir,
    clock: TestClock,
}
impl Device {
    fn new() -> Self {
        let profile = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(profile.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let clock = TestClock {
            now: Rc::new(Cell::new(1_800_000_000_000)),
            fault: Rc::default(),
        };
        Self { profile, clock }
    }
    fn open(&self) -> Limiter<TestClock> {
        Limiter::open(self.profile.path(), Policy::DEFAULT, self.clock.clone()).unwrap()
    }
    /// After a restart: the seconds which `candidate` has to wait.
    fn delay(&self, candidate: [u8; 32]) -> Option<u64> {
        let refused = self.open().check(candidate).err()?;
        Some(refused.retry_after_secs().unwrap())
    }
}

/// Two devices, whose limits survive their sessions.
struct World {
    _serial: MutexGuard<'static, ()>,
    d: Device,
    t: Device,
}
impl World {
    fn new() -> Self {
        Self {
            _serial: STATE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner()),
            d: Device::new(),
            t: Device::new(),
        }
    }
    fn pass(&self, time: Duration) {
        for device in [&self.d, &self.t] {
            let now = device.clock.now.get();
            device.clock.now.set(now + time.as_millis() as u64);
        }
    }
    /// Forgets every failure. Much faster than new files, which are synced to disk.
    fn next_case(&self) {
        self.pass(Policy::DEFAULT.quiet_reset);
    }
    fn delays(&self) -> (Option<u64>, Option<u64>) {
        (self.d.delay(TYPER), self.t.delay(DISPLAYER))
    }
    fn run<R>(&self, test: impl FnOnce(Duo<'_>) -> R) -> R {
        self.run_with(honest(), test)
    }
    fn run_with<R>(
        &self,
        facts: (ChannelFacts, ChannelFacts),
        test: impl FnOnce(Duo<'_>) -> R,
    ) -> R {
        self.run_plans(facts, (Plan::Add(offer()), joining()), test)
    }
    fn run_plans<R>(
        &self,
        (at_d, at_t): (ChannelFacts, ChannelFacts),
        (by_d, by_t): (Plan, Plan),
        test: impl FnOnce(Duo<'_>) -> R,
    ) -> R {
        let (mut d, mut t) = (self.d.open(), self.t.open());
        let now = Instant::now();
        test(Duo {
            world: self,
            d: Session::start(&mut d, D, by_d, at_d, now),
            t: Session::start(&mut t, T, by_t, at_t, now),
            now,
            elapsed: Duration::ZERO,
            sent: Vec::new(),
            deliver: usize::MAX,
            alter: None,
            code: None,
            tries: Vec::new(),
            asked: [None, None],
            results: [None, None],
            resumed: [None; 2],
        })
    }
}
/// The displayer's group, of which the typer is no member.
fn offer() -> JoinOffer {
    JoinOffer {
        group: GROUP,
        name: "Home".into(),
        approver_label: "desk".into(),
        head: RevisionId([5; 32]),
        rights: MANAGES_MEMBERS,
        members: [DISPLAYER].into(),
        full: false,
    }
}
fn joining() -> Plan {
    Plan::Join {
        label: "laptop".into(),
    }
}
fn finishing() -> Plan {
    Plan::Finish {
        approver: DISPLAYER,
        group: GROUP,
        revision: REVISION,
    }
}
/// What both ends of one TLS connection see. As in the application, the typer is side A.
fn honest() -> (ChannelFacts, ChannelFacts) {
    let at_d = ChannelFacts {
        own_key: DISPLAYER,
        unverified_peer_key: TYPER,
        channel_binding: EXPORTER,
        side: Side::B,
    };
    let at_t = ChannelFacts {
        own_key: TYPER,
        unverified_peer_key: DISPLAYER,
        channel_binding: EXPORTER,
        side: Side::A,
    };
    (at_d, at_t)
}

type Alter<'l> = Box<dyn FnMut(Role, &[u8]) -> Vec<Vec<u8>> + 'l>;
struct Duo<'l> {
    world: &'l World,
    d: Session<'l, TestClock>,
    t: Session<'l, TestClock>,
    now: Instant,
    elapsed: Duration,
    /// Sender and content of every message, in order.
    sent: Vec<(Role, Vec<u8>)>,
    /// Messages after this many are lost.
    deliver: usize,
    /// Replaces one message by any number of others.
    alter: Option<Alter<'l>>,
    code: Option<String>,
    tries: Vec<(Role, u8)>,
    /// What the displayer's and the typer's user has to approve.
    asked: [Option<Partner>; 2],
    results: [Option<Result<Paired, Ended>>; 2],
    resumed: [Option<Resumed>; 2],
}
impl<'l> Duo<'l> {
    fn end(&mut self, role: Role) -> &mut Session<'l, TestClock> {
        match role {
            D => &mut self.d,
            T => &mut self.t,
        }
    }
    /// Takes all outputs, and passes messages on until nothing moves.
    fn pump(&mut self) {
        loop {
            let (role, output) = match (self.d.next_output(), D) {
                (Some(output), role) => (role, output),
                (None, _) => match self.t.next_output() {
                    Some(output) => (T, output),
                    None => return,
                },
            };
            match output {
                Output::Send(message) => {
                    assert!(message.len() <= MAX_MESSAGE);
                    let lost = self.sent.len() >= self.deliver;
                    self.sent.push((role, message.clone()));
                    if lost {
                        continue;
                    }
                    let arriving = match &mut self.alter {
                        Some(alter) => alter(role, &message),
                        None => vec![message],
                    };
                    let (now, to) = (self.now, if role == D { T } else { D });
                    for message in arriving {
                        self.end(to).handle(now, Event::Message(message));
                    }
                }
                Output::AskApproval(partner) => self.asked[role as usize] = Some(partner),
                Output::Resumed(resumed) => self.resumed[role as usize] = Some(resumed),
                Output::ShowCode(code) => {
                    assert!(role == D && self.code.is_none());
                    self.code = Some(code.digits().to_owned());
                }
                Output::AskCode => assert_eq!(role, T),
                Output::WrongCode { tries_left } => self.tries.push((role, tries_left)),
                Output::Finished(result) => {
                    let earlier = self.results[role as usize].replace(result);
                    assert!(earlier.is_none(), "finished twice");
                }
            }
        }
    }
    fn user(&mut self, role: Role, event: Event) {
        let now = self.now;
        self.end(role).handle(now, event);
        self.pump();
    }
    fn approve(&mut self) {
        self.pump();
        for role in [T, D] {
            if self.asked[role as usize].is_some() {
                self.user(role, Event::Approve);
            }
        }
    }
    fn enter(&mut self, code: &str) {
        self.user(
            T,
            Event::Code(PairingCode::from_digits(code.as_bytes()).unwrap()),
        );
    }
    fn enter_right(&mut self) {
        if let Some(code) = self.code.clone() {
            self.enter(&code);
        }
    }
    fn enter_wrong(&mut self) {
        let code: u32 = self.code.as_ref().unwrap().parse().unwrap();
        self.enter(&format!("{:06}", (code + 1) % 1_000_000));
    }
    fn pass(&mut self, time: Duration) {
        self.now += time;
        self.elapsed += time;
        self.world.pass(time);
        for role in [D, T] {
            self.user(role, Event::Tick);
        }
    }
    fn failure(&self, role: Role) -> F {
        self.results[role as usize]
            .clone()
            .unwrap()
            .expect_err("no pairing")
            .failure
    }
    fn failures(&self) -> (F, F) {
        (self.failure(D), self.failure(T))
    }
    fn paired(&self) -> bool {
        self.results.iter().any(|r| matches!(r, Some(Ok(_))))
    }
}
/// The kind of each message: its first byte.
fn kinds(sent: &[(Role, Vec<u8>)]) -> Vec<(Role, u8)> {
    sent.iter().map(|(role, m)| (*role, m[0])).collect()
}
const HELLO: u8 = b'O';

#[test]
fn the_right_code_pairs_both_devices_with_the_same_proof() {
    let world = World::new();
    world.run(|mut duo| {
        duo.approve();
        duo.enter_right();
        let [Some(Ok(at_d)), Some(Ok(at_t))] = duo.results.clone() else {
            panic!("not paired")
        };
        assert_eq!((at_d.peer_key(), at_t.peer_key()), (TYPER, DISPLAYER));
        assert_eq!(at_d.pairing_binding(), at_t.pairing_binding());
        assert_eq!(at_d.request_id(), at_t.request_id());
        // Each device learned, and the code confirmed, what the change needs.
        let hello = &duo.sent[0].1;
        let nonce: [u8; 32] = hello[8..40].try_into().unwrap();
        let label = || "laptop".to_owned();
        assert_eq!(at_d.agreed, Agreed::Adding { label: label() });
        assert_eq!(
            at_t.agreed,
            Agreed::Joining {
                group: GROUP,
                change: offer().commitment(&nonce),
                nonce,
                label: label(),
            }
        );
        assert_eq!(
            duo.asked,
            [
                Some(Partner::Joins { label: label() }),
                Some(Partner::Adds {
                    group: GROUP,
                    name: "Home".into(),
                    label: "desk".into(),
                }),
            ]
        );
        let expected = [
            (D, HELLO),
            (T, HELLO),
            (T, 2),
            (D, 3),
            (T, 4),
            (D, 4),
            (T, 5),
            (D, 5),
            (T, 7),
        ];
        assert_eq!(kinds(&duo.sent), expected);
        assert_eq!(duo.sent.len(), MESSAGES);
        // Later input changes nothing.
        duo.user(D, Event::Cancel);
        assert_eq!(duo.sent.len(), MESSAGES);
    });
    assert_eq!(world.delays(), (None, None));
}
#[test]
fn two_wrong_codes_and_a_right_one_pair_and_cost_nothing() {
    for wrong in [1, 2] {
        let world = World::new();
        world.run(|mut duo| {
            duo.approve();
            for _ in 0..wrong {
                duo.enter_wrong();
            }
            let left = [(D, 2), (T, 2), (D, 1), (T, 1)];
            assert_eq!(duo.tries, left[..2 * wrong]);
            duo.enter_right();
            assert!(duo.results.iter().all(|r| matches!(r, Some(Ok(_)))));
        });
        assert_eq!(world.delays(), (None, None));
    }
}
#[test]
fn the_third_wrong_code_ends_the_session_and_three_sessions_lock() {
    let world = World::new();
    for (round, delay) in [60, 60, 3600].into_iter().enumerate() {
        world.run(|mut duo| {
            duo.approve();
            for _ in 0..3 {
                assert!(duo.results.iter().all(Option::is_none));
                duo.enter_wrong();
            }
            assert_eq!(duo.failures(), (F::CodeRejected, F::CodeRejected));
            for result in duo.results.clone() {
                let refused = result.unwrap().unwrap_err().delay.unwrap();
                assert_eq!(refused.retry_after_secs(), Some(delay));
                assert_eq!(
                    round == 2,
                    matches!(refused, LimitError::LockedOut { .. }),
                    "{refused:?}"
                );
            }
            // Even the right code is worthless now.
            let sent = duo.sent.len();
            duo.enter_right();
            assert!(duo.sent.len() == sent && !duo.paired());
        });
        // Both devices still know after a restart.
        assert_eq!(world.delays(), (Some(delay), Some(delay)));
        if round < 2 {
            world.pass(Duration::from_secs(60));
        }
    }
    // Nobody is asked and no code is created while a delay runs.
    world.run(|mut duo| {
        duo.pump();
        assert_eq!(duo.asked, [None, None]);
        assert!(duo.code.is_none());
        assert_eq!(kinds(&duo.sent), [(D, 8), (T, 8)]);
        let locked = F::Limit(LimitError::LockedOut {
            retry_after_secs: 3600,
        });
        assert_eq!(duo.failures(), (locked, locked));
    });
    // One device alone is enough, and it does not tell the other one for how long.
    fs::remove_dir_all(world.t.profile.path().join("membership")).unwrap();
    fs::remove_file(world.t.profile.path().join("pairing.state")).unwrap();
    world.run(|mut duo| {
        duo.pump();
        assert_eq!(duo.failure(T), F::Stopped(Stop::Unavailable));
    });
}
/// Someone in between ends TLS towards both devices and passes on every message.
#[test]
fn the_right_code_fails_when_the_devices_see_different_channels() {
    let world = World::new();
    type Change = fn(&mut ChannelFacts, &mut ChannelFacts);
    const M: [u8; 32] = [9; 32];
    let changes: [Change; 7] = [
        // What such a person gets: another exporter and their key on both legs.
        |d, t| {
            d.channel_binding = [8; 32];
            (d.unverified_peer_key, t.unverified_peer_key) = (M, M);
        },
        // Each value alone is enough.
        |d, _| d.channel_binding[31] ^= 1,
        |_, t| t.channel_binding[0] ^= 1,
        |d, _| d.unverified_peer_key = M,
        |_, t| t.unverified_peer_key = M,
        |d, _| d.own_key = M,
        |_, t| t.own_key = M,
    ];
    for change in changes {
        world.next_case();
        let (mut at_d, mut at_t) = honest();
        change(&mut at_d, &mut at_t);
        world.run_with((at_d, at_t), |mut duo| {
            duo.approve();
            for _ in 0..3 {
                duo.enter_right();
            }
            assert_eq!(duo.failures(), (F::CodeRejected, F::CodeRejected));
        });
    }
}
/// Whatever a person in between changes in a hello, the code confirms another request: another
/// group, parent or rights (both in `change`), name, label or nonce.
#[test]
fn a_code_never_confirms_another_change() {
    let world = World::new();
    let change = HEADER_BYTES + 32;
    // The first byte of a name or label, and one byte of every other field.
    let of_d = [
        HEADER_BYTES - 1,
        change - 1,
        change,
        change + 33,
        change + 38,
    ];
    let of_t = [HEADER_BYTES - 1, HEADER_BYTES + 1];
    let cases = of_d
        .map(|at| (D, at))
        .into_iter()
        .chain(of_t.map(|at| (T, at)));
    for (sender, index) in cases {
        world.next_case();
        world.run(|mut duo| {
            duo.alter = Some(Box::new(move |from, message| {
                let mut message = message.to_vec();
                if from == sender && message[0] == HELLO {
                    message[index] ^= 1;
                }
                vec![message]
            }));
            duo.approve();
            duo.enter_right();
            assert_eq!(duo.tries, [(D, 2), (T, 2)], "{sender:?} {index}");
            assert!(!duo.paired());
            duo.user(D, Event::Cancel);
        });
    }
}
#[test]
fn the_offered_change_is_fixed_but_not_shown() {
    let nonce = [6; 32];
    let first = offer().commitment(&nonce);
    let mut others = vec![offer().commitment(&[7; 32])];
    for alter in [
        |o: &mut JoinOffer| o.group.0[0] ^= 1,
        |o: &mut JoinOffer| o.head.0[31] ^= 1,
        |o: &mut JoinOffer| o.rights = NO_RIGHTS,
        |o: &mut JoinOffer| o.rights.may_remove = false,
    ] {
        let mut other = offer();
        alter(&mut other);
        others.push(other.commitment(&nonce));
    }
    assert!(!others.contains(&first));
    // SHA-256("our-clipboard/pairing-change/v1\0" || nonce || group || head || rights).
    let hex: String = first.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "d6fcf0addb1149489e9aa49e2760dcde68d06754c80c6ce490c0cb97b57b6221"
    );
    // Before the code, neither the parent revision nor the rights are in any message.
    let world = World::new();
    world.run(|mut duo| {
        duo.approve();
        for (_, message) in &duo.sent {
            assert!(!message.windows(32).any(|w| w == offer().head.0));
        }
    });
}
#[test]
fn only_matching_plans_lead_to_a_code() {
    let add = || Plan::Add(offer());
    let add_with = |alter: fn(&mut JoinOffer)| {
        let mut offer = offer();
        alter(&mut offer);
        Plan::Add(offer)
    };
    let world = World::new();
    let cases = [
        (joining(), joining(), F::NoGroup, F::NoGroup),
        (joining(), finishing(), F::NoGroup, F::NoGroup),
        (add(), add(), F::AlreadyMember, F::AlreadyMember),
        (
            add(),
            add_with(|o| o.group = GroupId([9; 32])),
            F::TwoGroups,
            F::TwoGroups,
        ),
        (
            add_with(|o| o.group = GroupId([9; 32])),
            finishing(),
            F::NothingToFinish,
            F::OtherGroup,
        ),
        (Plan::Confirm, joining(), F::Unsupported, F::Unsupported),
    ];
    for (by_d, by_t, at_d, at_t) in cases {
        world.run_plans(honest(), (by_d, by_t), |mut duo| {
            duo.pump();
            assert_eq!(duo.failures(), (at_d, at_t));
            assert_eq!(duo.asked, [None, None]);
            assert_eq!(duo.resumed, [None, None]);
        });
    }
    // Only this device knows its own list; the other one is told why.
    let member = add_with(|o| {
        o.members.insert(TYPER);
    });
    for (by_d, at_d, at_t) in [
        (member, F::AlreadyMember, Stop::AlreadyMember),
        (add_with(|o| o.full = true), F::GroupFull, Stop::Unavailable),
    ] {
        world.run_plans(honest(), (by_d, joining()), |mut duo| {
            duo.pump();
            assert_eq!(duo.failures(), (at_d, F::Stopped(at_t)));
            assert_eq!(duo.asked[D as usize], None);
        });
    }
    let label = "x".repeat(65);
    world.run_plans(honest(), (add(), Plan::Join { label }), |mut duo| {
        duo.pump();
        assert_eq!(duo.failure(T), F::InvalidLabel);
    });
    assert_eq!(world.delays(), (None, None));
}
#[test]
fn an_earlier_join_is_finished_only_with_the_device_which_approved_it() {
    let world = World::new();
    // Also when the group has become full, perhaps through this very join.
    let mut full = offer();
    (full.full, full.members) = (true, [DISPLAYER, TYPER].into());
    world.run_plans(honest(), (Plan::Add(full), finishing()), |mut duo| {
        duo.pump();
        for (role, peer_key) in [(D, TYPER), (T, DISPLAYER)] {
            assert_eq!(
                duo.resumed[role as usize],
                Some(Resumed {
                    peer_key,
                    group: GROUP,
                    revision: REVISION,
                })
            );
        }
        assert!(duo.asked == [None, None] && duo.results == [None, None] && duo.code.is_none());
    });
    // Somebody else does not even learn that there is one.
    let (mut at_d, mut at_t) = honest();
    (at_d.own_key, at_t.unverified_peer_key) = ([9; 32], [9; 32]);
    world.run_plans(
        (at_d, at_t),
        (Plan::Add(offer()), finishing()),
        |mut duo| {
            duo.pump();
            assert_eq!(duo.failure(T), F::OtherJoinPending);
            assert_eq!(kinds(&duo.sent)[..2], [(D, HELLO), (T, 8)]);
            assert_eq!(duo.resumed, [None, None]);
        },
    );
    assert_eq!(world.delays(), (None, None));
}
#[test]
fn only_a_complementary_hello_of_this_version_is_accepted() {
    let world = World::new();
    let cases: [(usize, u8, F); 8] = [
        (5, 1, F::Unsupported),
        (5, 3, F::Unsupported),
        (4, 1, F::Unsupported),
        (7, 5, F::Unsupported),
        // The fields of another operation.
        (7, 2, F::InvalidMessage),
        (6, D.byte(), F::SameRole),
        (6, 0, F::InvalidMessage),
        (6, 3, F::InvalidMessage),
    ];
    for (index, value, failure) in cases {
        world.next_case();
        world.run(|mut duo| {
            duo.alter = Some(Box::new(move |from, message| {
                let mut message = message.to_vec();
                if from == T && message[0] == HELLO {
                    message[index] = value;
                }
                vec![message]
            }));
            duo.pump();
            assert_eq!(duo.failure(D), failure);
            assert!(duo.asked[D as usize].is_none());
        });
        assert_eq!(world.delays(), (None, None));
    }
}
#[test]
fn altered_repeated_or_misplaced_messages_end_the_session() {
    let world = World::new();
    type Change = fn(&[u8]) -> Vec<Vec<u8>>;
    let changes: [Change; 9] = [
        |m| vec![m[..m.len() - 1].to_vec()],
        |m| vec![[m, &[0]].concat()],
        |_| vec![vec![]],
        |_| vec![vec![0; MAX_MESSAGE]],
        |m| vec![[&[9], &m[1..]].concat()],
        |m| vec![m.to_vec(), m.to_vec()],
        // A later message too early.
        |m| vec![vec![7], m.to_vec()],
        |m| vec![vec![5; 2 + TAG_BYTES], m.to_vec()],
        // The same kind of message for another attempt.
        |m| match m {
            [kind @ (4 | 5), attempt, rest @ ..] => vec![[&[*kind, attempt + 1], rest].concat()],
            _ => vec![vec![6, 2]],
        },
    ];
    for (number, change) in changes.into_iter().enumerate() {
        for position in 0..MESSAGES {
            // The receiver of the last message has nothing left to refuse when it is repeated,
            // nor has the typer after the displayer's tag.
            if number == 5 && position >= MESSAGES - 2 || number == 6 && position == MESSAGES - 1 {
                continue;
            }
            world.next_case();
            world.run(|mut duo| {
                let mut seen = 0;
                duo.alter = Some(Box::new(move |_, message| {
                    seen += 1;
                    if seen == position + 1 {
                        change(message)
                    } else {
                        vec![message.to_vec()]
                    }
                }));
                duo.approve();
                duo.enter_right();
                let receiver = if duo.sent[position].0 == D { T } else { D };
                assert_eq!(
                    duo.failure(receiver),
                    F::InvalidMessage,
                    "change {number} of message {position}"
                );
            });
        }
    }
}
#[test]
fn messages_of_an_earlier_attempt_are_refused() {
    let world = World::new();
    for kind in [4, 5] {
        for sender in [D, T] {
            world.next_case();
            world.run(|mut duo| {
                let mut first: Option<Vec<u8>> = None;
                duo.alter = Some(Box::new(move |from, message| {
                    if from != sender || message[0] != kind {
                        return vec![message.to_vec()];
                    }
                    vec![first.get_or_insert_with(|| message.to_vec()).clone()]
                }));
                duo.approve();
                duo.enter_wrong();
                duo.enter_right();
                // A displayer sends no tag for a wrong code, so its first one is the right one.
                if (kind, sender) != (5, D) {
                    let receiver = if sender == D { T } else { D };
                    assert_eq!(duo.failure(receiver), F::InvalidMessage);
                }
            });
        }
    }
}
/// The other device goes silent at every point, or its user does.
#[test]
fn every_step_ends_by_itself_and_costs_only_a_tested_code() {
    let world = World::new();
    for deliver in 0..=MESSAGES {
        world.next_case();
        world.run(|mut duo| {
            duo.deliver = deliver;
            duo.approve();
            duo.enter_right();
            while duo.results.iter().any(Option::is_none) {
                duo.pass(Duration::from_secs(1));
                assert!(duo.elapsed < CHANNEL_LIFETIME, "after {deliver} messages");
            }
            for (role, last) in [(D, 9), (T, 8)] {
                assert_eq!(
                    matches!(duo.results[role as usize], Some(Ok(_))),
                    deliver >= last
                );
                if deliver < last {
                    let failure = duo.failure(role);
                    assert!(
                        matches!(failure, F::Timeout | F::CodeExpired),
                        "{failure:?}"
                    );
                }
            }
        });
        // Only the typer's tag tests a code: sent as message 7 and answered by message 8.
        let (d, t) = world.delays();
        assert_eq!(d, None, "{deliver}");
        assert_eq!(t.is_some(), (6..8).contains(&deliver), "{deliver}");
    }
}
#[test]
fn a_user_who_does_nothing_ends_the_session() {
    for silent in [D, T] {
        let world = World::new();
        world.run(|mut duo| {
            duo.pump();
            let other = if silent == D { T } else { D };
            duo.user(other, Event::Approve);
            duo.pass(APPROVAL_LIMIT - Duration::from_millis(1));
            assert!(duo.results.iter().all(Option::is_none) && duo.code.is_none());
            duo.pass(Duration::from_millis(1));
            assert!(duo.results.iter().all(Option::is_some) && !duo.paired());
            assert!(duo.code.is_none());
        });
        assert_eq!(world.delays(), (None, None));
    }
}
#[test]
fn the_code_lives_exactly_two_minutes_from_the_moment_it_is_shown() {
    let world = World::new();
    for (late, wrong) in [(false, false), (true, false), (true, true)] {
        world.next_case();
        world.run(|mut duo| {
            duo.pump();
            // Time before the code exists is not taken from it.
            duo.pass(APPROVAL_LIMIT - Duration::from_secs(1));
            duo.approve();
            if wrong {
                duo.enter_wrong();
            }
            duo.pass(Duration::from_millis(119_999));
            if late {
                duo.pass(Duration::from_millis(1));
                assert_eq!(duo.failure(D), F::CodeExpired);
                duo.enter_right();
                assert!(!duo.paired());
            } else {
                duo.enter_right();
                assert!(duo.results.iter().all(|r| matches!(r, Some(Ok(_)))));
            }
        });
        let delay = wrong.then_some(60);
        assert_eq!(world.delays(), (delay, delay));
    }
}
#[test]
fn either_user_can_cancel_at_every_step() {
    let world = World::new();
    for who in [D, T] {
        for deliver in 0..=MESSAGES {
            world.next_case();
            world.run(|mut duo| {
                duo.deliver = deliver;
                duo.approve();
                duo.enter_right();
                duo.deliver = usize::MAX;
                let open = duo.results.clone().map(|r| r.is_none());
                duo.user(who, Event::Cancel);
                let other = if who == D { T } else { D };
                if open[who as usize] {
                    assert_eq!(duo.failure(who), F::Cancelled);
                    if open[other as usize] {
                        assert_eq!(duo.failure(other), F::Stopped(Stop::Cancelled));
                    }
                }
            });
        }
    }
}
#[test]
fn cancelling_after_a_wrong_code_still_costs_the_delay() {
    let world = World::new();
    world.run(|mut duo| {
        duo.approve();
        duo.enter_wrong();
        duo.user(T, Event::Cancel);
        assert_eq!(duo.failures(), (F::Stopped(Stop::Cancelled), F::Cancelled));
    });
    assert_eq!(world.delays(), (Some(60), Some(60)));
}
#[test]
fn a_refusal_ends_the_request_without_a_code_or_a_delay() {
    for who in [D, T] {
        let world = World::new();
        world.run(|mut duo| {
            duo.pump();
            duo.user(who, Event::Refuse);
            let other = if who == D { T } else { D };
            assert_eq!(duo.failure(who), F::Refused);
            assert_eq!(duo.failure(other), F::Stopped(Stop::Refused));
            duo.user(who, Event::Approve);
            duo.user(other, Event::Approve);
            assert!(duo.code.is_none());
        });
        assert_eq!(world.delays(), (None, None));
    }
}
#[test]
fn a_lost_channel_is_reported_and_unasked_input_is_ignored() {
    let world = World::new();
    world.run(|mut duo| {
        duo.enter("000000");
        assert_eq!(kinds(&duo.sent), [(D, HELLO), (T, HELLO)]);
        duo.approve();
        for event in [Event::Approve, Event::Refuse] {
            duo.user(D, event);
        }
        duo.enter_wrong();
        for role in [D, T] {
            duo.user(role, Event::Lost(EnrollError::Transport));
            assert_eq!(duo.failure(role), F::Channel(EnrollError::Transport));
        }
    });
    assert_eq!(world.delays(), (Some(60), Some(60)));
}
/// Runs up to the point where `role` is about to handle the message which makes it record.
fn before_the_record(duo: &mut Duo<'_>, role: Role) -> Event {
    duo.approve();
    // Its own share comes back to the typer as message 6, its tag to the displayer as 7.
    duo.deliver = if role == D { 6 } else { 5 };
    duo.enter_right();
    let (_, message) = duo.sent.last().unwrap().clone();
    assert_eq!(message[0], if role == D { 5 } else { 4 });
    Event::Message(message)
}
#[test]
fn without_a_record_nothing_reveals_whether_the_code_was_right() {
    for role in [D, T] {
        let world = World::new();
        world.run(|mut duo| {
            let event = before_the_record(&mut duo, role);
            let before = duo.sent.len();
            let device = if role == D { &world.d } else { &world.t };
            device.clock.fault.set(Some((0, Fault::Unreadable)));
            duo.user(role, event);
            assert_eq!(kinds(&duo.sent[before..]), [(role, 8)]);
            assert_eq!(duo.failure(role), F::Limit(LimitError::Clock));
        });
    }
}
#[test]
fn a_crash_after_the_record_keeps_the_attempt() {
    // The displayer dies between the record and the result, even with the right code.
    let world = World::new();
    world.run(|mut duo| {
        let event = before_the_record(&mut duo, D);
        world.d.clock.fault.set(Some((1, Fault::Crash)));
        let now = duo.now;
        let crashed = catch_unwind(AssertUnwindSafe(|| duo.d.handle(now, event)));
        assert!(crashed.is_err());
        assert!(duo.d.next_output().is_none(), "nothing had been revealed");
    });
    assert_eq!(world.d.delay(TYPER), Some(60));
    drop(world);
    // The typer dies as soon as its tag is out.
    let world = World::new();
    world.run(|mut duo| {
        let event = before_the_record(&mut duo, T);
        let now = duo.now;
        duo.t.handle(now, event);
        assert!(matches!(duo.t.next_output(), Some(Output::Send(m)) if m[0] == 5));
    });
    assert_eq!(world.t.delay(DISPLAYER), Some(60));
}
#[test]
fn codes_are_uniform_and_six_digits_long() {
    let text = |random| ShownCode::from_random(random).map(|c| c.digits().to_owned());
    assert_eq!(text(0).as_deref(), Some("000000"));
    assert_eq!(text(42).as_deref(), Some("000042"));
    assert_eq!(text(1_234_567).as_deref(), Some("234567"));
    // 4294 full millions are used, and nothing above them.
    assert_eq!(text(4_293_999_999).as_deref(), Some("999999"));
    assert_eq!(text(4_294_000_000), None);
    assert_eq!(text(u32::MAX), None);
    let codes: std::collections::HashSet<_> = (0..50)
        .map(|_| ShownCode::generate().unwrap().digits().to_owned())
        .collect();
    assert!(codes.len() > 40);
}
#[test]
fn the_code_is_in_no_message_file_or_result() {
    fn files(directory: &Path, found: &mut Vec<u8>) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files(&path, found);
            } else {
                found.extend(fs::read(path).unwrap());
            }
        }
    }
    let world = World::new();
    let (code, mut seen) = world.run(|mut duo| {
        duo.approve();
        duo.enter_wrong();
        duo.enter_right();
        assert!(duo.paired());
        let mut seen = format!("{:?}", duo.results).into_bytes();
        for (_, message) in &duo.sent {
            seen.extend(message);
        }
        (duo.code.unwrap(), seen)
    });
    files(world.d.profile.path(), &mut seen);
    files(world.t.profile.path(), &mut seen);
    assert!(seen.len() > 1000);
    assert!(!seen.windows(6).any(|w| w == code.as_bytes()));
}
#[test]
fn the_request_values_match_an_independent_computation() {
    let of = |role: Role, operation: u8, nonce: u8, fields: &[u8]| {
        let header = [b'O', b'C', b'E', b'H', 0, 2, role.byte(), operation];
        [&header[..], &[nonce; 32], fields].concat()
    };
    let adding = [&[3; 32][..], &[5; 32], b"\x04Home\x04desk"].concat();
    let (a, b) = (of(T, 3, 0xaa, b"\x06laptop"), of(D, 2, 0xbb, &adding));
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    for (own, peer, side) in [(&a, &b, Side::A), (&b, &a, Side::B)] {
        let request = Request::new(own, peer, side, &EXPORTER);
        assert_eq!(
            hex(&request.hello_hash),
            "e48819ff9683bafde432a7f47227b0ec6023d2699b9b8f791e62f85f01688d28"
        );
        assert_eq!(hex(&request.id), "479e0ee07a7c57387d6a4f68ea85f7ed");
        let (_, operation) = hello::parse(own).unwrap();
        let joins = matches!(&operation, Operation::Join { label } if label == "laptop");
        let adds = matches!(&operation, Operation::Add { group, change, name, label }
            if *group == GROUP && *change == [5; 32] && name == "Home" && label == "desk");
        assert!(joins || adds);
        // Nothing shorter, longer or with other text is a hello.
        for end in 0..own.len() {
            assert!(hello::parse(&own[..end]).is_err());
        }
        assert!(hello::parse(&[own.as_slice(), &[0]].concat()).is_err());
        for bad in [0x07, 0xff] {
            let mut text = own.clone();
            *text.last_mut().unwrap() = bad;
            assert!(hello::parse(&text).is_err());
        }
    }
}
