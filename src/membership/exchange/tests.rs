use super::*;
use crate::membership::store::tests::{
    OWNER, create, genesis, group, join, key, profile, remove, serial, sign,
};
use std::{io, sync::mpsc, thread};

mod cost;
mod dismissal;
mod notices;
mod order;
mod removals;

/// The second device; it manages members, so either device can make a change.
const PEER: u8 = 2;

fn introduction(seed: u8) -> Introduction {
    Introduction {
        key: key(seed),
        session: SessionId([seed; 16]),
        ttl_ms: 2_000,
        watermark: 7,
    }
}
fn id(revision: &Revision) -> RevisionId {
    revision.body().id().unwrap()
}
/// Genesis and the join of the second device.
fn pair() -> Vec<Revision> {
    let first = genesis();
    let second = join(&first, OWNER, PEER, true);
    vec![first, second]
}
fn with(mut history: Vec<Revision>, more: impl Fn(&Revision) -> Revision) -> Vec<Revision> {
    history.push(more(history.last().unwrap()));
    history
}
struct Device {
    seed: u8,
    directory: tempfile::TempDir,
    store: Option<Mutex<MembershipStore>>,
}
impl Device {
    fn new(seed: u8, history: &[Revision]) -> Self {
        let directory = profile();
        let store =
            MembershipStore::initialize(directory.path(), key(seed), group(), history).unwrap();
        Self {
            seed,
            directory,
            store: Some(Mutex::new(store)),
        }
    }
    fn store(&mut self) -> &mut MembershipStore {
        self.store.as_mut().unwrap().get_mut().unwrap()
    }
    fn shared(&self) -> &Mutex<MembershipStore> {
        self.store.as_ref().unwrap()
    }
    fn head(&mut self) -> RevisionId {
        self.store().head().unwrap()
    }
    /// The head after a restart, so what is on disk and not only in memory.
    fn stored_head(&mut self) -> RevisionId {
        self.store = None;
        let store = MembershipStore::open(self.directory.path(), key(self.seed)).unwrap();
        self.store = Some(Mutex::new(store));
        self.head()
    }
    /// Runs against bytes prepared in advance, and returns what this device sent.
    fn against(&mut self, peer: u8, script: &[u8]) -> (Result<RevisionId>, Vec<u8>) {
        let (from, mut sent) = (introduction(self.seed), Vec::new());
        let result = meet(self.shared(), &key(peer), from, &mut &script[..], &mut sent);
        (result.map(|(_, head)| head), sent)
    }
}
impl Device {
    fn trusts(&mut self, seed: u8) -> bool {
        self.store().trusted_members().unwrap().contains(&key(seed))
    }
}

/// Runs both devices over bounded pipes, so that a turn taken wrongly would block.
fn run(a: &mut Device, b: &mut Device) -> (Result<RevisionId>, Result<RevisionId>) {
    let (at_a, at_b) = run_with(Contents::History, a, b);
    (at_a.map(|met| met.head), at_b.map(|met| met.head))
}
fn run_with(
    contents: Contents,
    a: &mut Device,
    b: &mut Device,
) -> (Result<Agreement>, Result<Agreement>) {
    let (mut from_b, mut to_a) = io::pipe().unwrap();
    let (mut from_a, mut to_b) = io::pipe().unwrap();
    let (key_a, key_b) = (key(a.seed), key(b.seed));
    let (own_a, own_b) = (introduction(a.seed), introduction(b.seed));
    let (store_a, store_b) = (a.shared(), b.shared());
    thread::scope(|scope| {
        let at_b = scope.spawn(move || {
            meet_with(store_b, &key_a, own_b, contents, &mut from_a, &mut to_a)
                .inspect(|met| assert_eq!(met.hello.from, own_a))
        });
        let at_a = scope.spawn(move || {
            meet_with(store_a, &key_b, own_a, contents, &mut from_b, &mut to_b)
                .inspect(|met| assert_eq!(met.hello.from, own_b))
        });
        (at_a.join().unwrap(), at_b.join().unwrap())
    })
}

/// The messages of a peer standing at the end of `history`.
fn hello(seed: u8, head: &Revision) -> GroupHello {
    GroupHello {
        group: group(),
        head: id(head),
        height: head.body().height,
        from: introduction(seed),
    }
}
fn batch(revisions: &[Revision]) -> Vec<u8> {
    let mut bytes = message(REVISIONS);
    bytes.extend((revisions.len() as u32).to_be_bytes());
    for revision in revisions {
        let wire = revision.to_wire();
        bytes.extend((wire.len() as u32).to_be_bytes());
        bytes.extend(wire);
    }
    bytes
}
fn at(head: RevisionId) -> Vec<u8> {
    [message(HEAD), head.0.to_vec()].concat()
}

/// A validly signed revision near the size limit. Its content is not allowed by the chain rules.
fn largest(parent: &Revision) -> Revision {
    let mut body = parent.body().clone();
    body.members.extend((10..40).map(|seed| Member {
        key: key(seed),
        rights: Rights::default(),
        label: "x".repeat(MAX_LABEL_BYTES),
    }));
    body.members.sort_by_key(|member| member.key);
    body.leave_notices = (1..=MAX_LEAVE_NOTICES as u8)
        .map(|n| LeaveNotice {
            group: group(),
            device: [n; 32],
            admitted_at: id(parent),
            last_head: id(parent),
            signature: [n; 64],
        })
        .collect();
    sign(body)
}

#[test]
fn the_hello_has_a_stable_layout_and_strict_limits() {
    let hello = GroupHello {
        group: GroupId([3; 32]),
        head: RevisionId([4; 32]),
        height: 0x0102,
        from: Introduction {
            key: [5; 32],
            session: SessionId([6; 16]),
            ttl_ms: 30_000,
            watermark: 0x0708,
        },
    };
    let mut expected = b"OChl\x02\x00\x00\x00\x75\x30".to_vec();
    expected.extend([3; 32]);
    expected.extend([4; 32]);
    expected.extend([0, 0, 0, 0, 0, 0, 1, 2]);
    expected.extend([5; 32]);
    expected.extend([6; 16]);
    expected.extend([0, 0, 0, 0, 0, 0, 7, 8]);
    assert_eq!(expected.len(), HELLO_BYTES);
    assert_eq!(hello.to_wire(), expected);
    assert_eq!(GroupHello::receive(&mut &expected[..]), Ok(hello));
    let receive = |bytes: &[u8]| GroupHello::receive(&mut &bytes[..]).unwrap_err();
    for (at, value) in [(0, b'X'), (4, 1), (4, 3), (5, 1), (7, 1)] {
        let mut wrong = expected.clone();
        wrong[at] = value;
        assert_eq!(receive(&wrong), ExchangeError::InvalidMessage, "byte {at}");
    }
    let mut zero_ttl = expected.clone();
    zero_ttl[6..10].fill(0);
    assert_eq!(receive(&zero_ttl), ExchangeError::InvalidMessage);
    assert_eq!(receive(&expected[..60]), ExchangeError::Transport);
}

#[test]
fn equal_heads_agree_without_sending_history() {
    let _serial = serial();
    let history = pair();
    let head = id(&history[1]);
    let (mut a, mut b) = (Device::new(OWNER, &history), Device::new(PEER, &history));
    assert_eq!(run(&mut a, &mut b), (Ok(head), Ok(head)));
    let script = [hello(PEER, &history[1]).to_wire(), at(head)].concat();
    let (result, sent) = a.against(PEER, &script);
    assert_eq!(result, Ok(head));
    assert_eq!(
        sent,
        [hello(OWNER, &history[1]).to_wire(), at(head)].concat()
    );
}

#[test]
fn the_device_behind_is_updated_on_disk_whichever_it_is() {
    let _serial = serial();
    let old = pair();
    // Two devices again, but at a later head: a third joined and was removed.
    let new = with(old.clone(), |head| join(head, OWNER, 3, false));
    let new = with(new, |head| remove(head, PEER, 3));
    let head = id(new.last().unwrap());
    for (at_a, at_b) in [(&old, &new), (&new, &old)] {
        let (mut a, mut b) = (Device::new(OWNER, at_a), Device::new(PEER, at_b));
        assert_eq!(run(&mut a, &mut b), (Ok(head), Ok(head)));
        assert_eq!((a.stored_head(), b.stored_head()), (head, head));
    }
    // Only the missing part is sent, and only after the hello showed what is missing.
    let mut a = Device::new(OWNER, &new);
    let script = [hello(PEER, &old[1]).to_wire(), batch(&[]), at(head)].concat();
    let (result, sent) = a.against(PEER, &script);
    assert_eq!(result, Ok(head));
    let expected = [hello(OWNER, &new[3]).to_wire(), batch(&new[2..]), at(head)].concat();
    assert_eq!(sent, expected);
}

#[test]
fn a_history_larger_than_the_pipes_passes() {
    let _serial = serial();
    let old = pair();
    let mut new = old.clone();
    for _ in 0..80 {
        new = with(new, |head| join(head, OWNER, 3, false));
        new = with(new, |head| remove(head, OWNER, 3));
    }
    assert!(batch(&new).len() > 64 * 1024);
    let head = id(new.last().unwrap());
    let (mut a, mut b) = (Device::new(OWNER, &old), Device::new(PEER, &new));
    assert_eq!(run(&mut a, &mut b), (Ok(head), Ok(head)));
}

#[test]
fn a_fork_is_a_conflict_on_both_devices_and_moves_neither() {
    let _serial = serial();
    let base = pair();
    let left = with(base.clone(), |head| join(head, OWNER, 3, false));
    let right = with(base, |head| join(head, PEER, 4, false));
    let (mut a, mut b) = (Device::new(OWNER, &left), Device::new(PEER, &right));
    let heads = (a.head(), b.head());
    // The second time neither head is news, and it is a conflict still.
    for _ in 0..2 {
        let conflict = Err(ExchangeError::Conflict);
        assert_eq!(run(&mut a, &mut b), (conflict, conflict));
        assert_eq!((a.stored_head(), b.stored_head()), heads);
        for device in [&mut a, &mut b] {
            // Both branches are kept, so that a person can be shown them.
            assert_eq!(device.store().revisions().unwrap().len(), 4);
        }
    }
}

/// The peer has shown how it got to its head. This device does not keep so many versions, but that is not the fault
/// of the peer.
#[test]
fn a_head_which_is_shown_but_not_kept_is_a_conflict() {
    let _serial = serial();
    let base = pair();
    let siblings: Vec<_> = (10..110)
        .map(|new| join(&base[1], PEER, new, false))
        .collect();
    let mut first = Device::new(OWNER, &base);
    first.store().append(&siblings).unwrap();
    let kept = first.store().revisions().unwrap().to_vec();
    let dropped = siblings.iter().find(|r| !kept.contains(r)).unwrap();
    // Whether this device already has all it can keep of them, or hears of them now.
    for mut a in [first, Device::new(OWNER, &base)] {
        let head = a.head();
        for wrong in [0, 1] {
            let mut hello = hello(PEER, dropped);
            hello.height += wrong;
            let end = at(id(dropped));
            let script = [hello.to_wire(), batch(&siblings), end].concat();
            let expected = match wrong {
                0 => ExchangeError::Conflict,
                _ => ExchangeError::InvalidMessage,
            };
            assert_eq!(a.against(PEER, &script).0, Err(expected));
            assert_eq!(a.stored_head(), head);
            assert!(!a.store().revisions().unwrap().contains(dropped));
        }
    }
}

#[test]
fn a_head_which_is_not_justified_is_refused() {
    let _serial = serial();
    let (old, foreign) = (pair(), RevisionId([9; 32]));
    let mut a = Device::new(OWNER, &old);
    let mut claimed = hello(PEER, &old[1]);
    claimed.head = foreign;
    // Shows nothing, or a history which does not lead to the claimed head.
    for shown in [&old[..0], &old[..]] {
        let script = [claimed.to_wire(), batch(shown), at(foreign)].concat();
        let (result, sent) = a.against(PEER, &script);
        assert_eq!(result, Err(ExchangeError::UnknownHead));
        assert!(sent.ends_with(&message(REFUSED)));
    }
    // The first head was fine, but the confirmed one was never shown.
    let script = [hello(PEER, &old[1]).to_wire(), at(foreign)].concat();
    assert_eq!(a.against(PEER, &script).0, Err(ExchangeError::UnknownHead));
    // The height is part of the claim.
    let mut wrong = hello(PEER, &old[1]);
    wrong.height += 1;
    let script = [wrong.to_wire(), at(id(&old[1]))].concat();
    assert_eq!(
        a.against(PEER, &script).0,
        Err(ExchangeError::InvalidMessage)
    );
    assert_eq!(a.stored_head(), id(&old[1]));
}

#[test]
fn revisions_which_break_the_rules_change_nothing() {
    let _serial = serial();
    let old = pair();
    // Device 3 may not add members, so the second change is not allowed.
    let good = with(old.clone(), |head| join(head, OWNER, 3, false));
    let bad = with(good.clone(), |head| join(head, 3, 4, false));
    let gap = with(good.clone(), |head| remove(head, OWNER, 3));
    let mut a = Device::new(OWNER, &old);
    for (head, shown) in [(&bad[3], &bad[2..]), (&gap[3], &gap[3..])] {
        let script = [hello(PEER, head).to_wire(), batch(shown), at(id(head))].concat();
        let (result, sent) = a.against(PEER, &script);
        assert_eq!(result, Err(ExchangeError::InvalidHistory));
        assert!(sent.ends_with(&message(REFUSED)));
        assert_eq!(a.store().revisions().unwrap().len(), 2);
    }
    // A changed signature.
    let mut unsigned = batch(&good[2..]);
    *unsigned.last_mut().unwrap() ^= 1;
    let script = [hello(PEER, &good[2]).to_wire(), unsigned].concat();
    assert_eq!(
        a.against(PEER, &script).0,
        Err(ExchangeError::InvalidHistory)
    );
    assert_eq!(a.stored_head(), id(&old[1]));
}

#[test]
fn oversized_transfers_are_refused_before_they_are_read() {
    let _serial = serial();
    let old = pair();
    let new = with(old.clone(), |head| join(head, OWNER, 3, false));
    let mut a = Device::new(OWNER, &old);
    let start = hello(PEER, &new[2]).to_wire();
    let numbers = |numbers: &[usize]| -> Vec<u8> {
        let bytes = numbers.iter().flat_map(|n| (*n as u32).to_be_bytes());
        [start.clone(), message(REVISIONS), bytes.collect()].concat()
    };
    // Nothing follows the length, so reading on would fail as a transport error instead.
    for script in [
        numbers(&[MAX_CHAIN_REVISIONS + 1]),
        numbers(&[1, MAX_REVISION_BYTES + 1]),
        numbers(&[u32::MAX as usize]),
    ] {
        assert_eq!(
            a.against(PEER, &script).0,
            Err(ExchangeError::InvalidMessage)
        );
    }
    assert_eq!(
        a.against(PEER, &numbers(&[1, MAX_REVISION_BYTES])).0,
        Err(ExchangeError::Transport)
    );
    // Each one is small enough, and so is their number, but not all of them together.
    let large = largest(&old[1]);
    let count = MAX_CHAIN_BYTES / large.to_wire().len() + 1;
    assert!(count <= MAX_CHAIN_REVISIONS);
    let script = [start, batch(&vec![large; count])].concat();
    assert_eq!(
        a.against(PEER, &script).0,
        Err(ExchangeError::InvalidMessage)
    );
    assert_eq!(a.stored_head(), id(&old[1]));
}

#[test]
fn another_group_device_or_message_ends_the_exchange() {
    let _serial = serial();
    let history = pair();
    let mut a = Device::new(OWNER, &history);
    let good = hello(PEER, &history[1]);
    let mut other_group = good;
    other_group.group = GroupId([1; 32]);
    let mut other_device = good;
    other_device.from.key = key(3);
    let mut reflected = good;
    reflected.from.key = key(OWNER);
    for (hello, error) in [
        (other_group, ExchangeError::OtherGroup),
        (other_device, ExchangeError::OtherDevice),
        (reflected, ExchangeError::OtherDevice),
    ] {
        assert_eq!(a.against(PEER, &hello.to_wire()).0, Err(error));
    }
    // Revisions nobody asked for, an unknown kind, a refusal and a closed connection.
    for (message, error) in [
        (batch(&[]), ExchangeError::InvalidMessage),
        (message(9), ExchangeError::InvalidMessage),
        (b"OCdf\x01\x03".to_vec(), ExchangeError::InvalidMessage),
        (message(REFUSED), ExchangeError::RefusedByPeer),
        (vec![], ExchangeError::Transport),
    ] {
        let script = [good.to_wire(), message].concat();
        assert_eq!(a.against(PEER, &script).0, Err(error));
    }
}

#[test]
fn only_trusted_members_may_connect_and_agree() {
    let _serial = serial();
    let old = pair();
    let three = with(old.clone(), |head| join(head, OWNER, 3, false));
    let mut a = Device::new(OWNER, &three);
    assert_eq!(
        peers(a.store(), &key(OWNER)),
        Ok([key(PEER), key(3)].into())
    );
    assert_eq!(peers(a.store(), &key(4)), Err(ExchangeError::NotAMember));

    // Removed by a change this device already has: the key is no longer offered to TLS, and a
    // connection made before that gets no agreement either.
    let without = with(three.clone(), |head| remove(head, OWNER, 3));
    a.store().append(&without).unwrap();
    assert_eq!(peers(a.store(), &key(OWNER)), Ok([key(PEER)].into()));
    let head = id(&without[3]);
    let script = [hello(3, &without[3]).to_wire(), at(head)].concat();
    assert_eq!(a.against(3, &script).0, Err(ExchangeError::PeerNotAMember));

    // Learns during the exchange that the peer, or this device itself, was removed.
    let mut a = Device::new(OWNER, &three);
    let script = [
        hello(3, &without[3]).to_wire(),
        batch(&without[3..]),
        at(head),
    ]
    .concat();
    assert_eq!(a.against(3, &script).0, Err(ExchangeError::PeerNotAMember));
    let mut b = Device::new(PEER, &old);
    let gone = with(old, |head| remove(head, OWNER, PEER));
    let head = id(&gone[2]);
    let script = [
        hello(OWNER, &gone[2]).to_wire(),
        batch(&gone[2..]),
        at(head),
    ]
    .concat();
    assert_eq!(b.against(OWNER, &script).0, Err(ExchangeError::NotAMember));
    assert_eq!(peers(b.store(), &key(PEER)), Err(ExchangeError::NotAMember));
}

#[test]
fn an_update_which_cannot_be_stored_is_never_confirmed() {
    let _serial = serial();
    let old = pair();
    let new = with(old.clone(), |head| join(head, OWNER, 3, false));
    let directory = profile();
    let store = create(directory.path(), &old).unwrap();
    store.fail_writes_for_test();
    let head = id(&new[2]);
    let script = [hello(PEER, &new[2]).to_wire(), batch(&new[2..]), at(head)].concat();
    let mut sent = Vec::new();
    let from = introduction(OWNER);
    let result = meet(
        &Mutex::new(store),
        &key(PEER),
        from,
        &mut &script[..],
        &mut sent,
    );
    assert_eq!(
        result.unwrap_err(),
        ExchangeError::Store(StoreError::Storage)
    );
    assert!(sent.ends_with(&message(REFUSED)));
    assert!(!sent.windows(6).any(|bytes| bytes == message(HEAD)));
}

/// Runs `during` when the exchange first waits for the peer's bytes after `after` of them.
struct Interrupted<'a, F: FnMut()> {
    script: &'a [u8],
    after: usize,
    read: usize,
    during: F,
}
impl<F: FnMut()> Read for Interrupted<'_, F> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.read == self.after {
            (self.during)();
        }
        let limit = if self.read < self.after {
            (self.after - self.read).min(buffer.len())
        } else {
            buffer.len()
        };
        let taken = self.script.read(&mut buffer[..limit])?;
        self.read += taken;
        Ok(taken)
    }
}

/// Another connection of the same device learns a newer state while this one waits for its peer.
#[test]
fn a_head_moved_by_another_connection_ends_the_exchange_without_a_refusal() {
    let _serial = serial();
    let old = pair();
    let new = with(old.clone(), |head| join(head, OWNER, 3, false));
    let head = id(&old[1]);
    let equal = [hello(PEER, &old[1]).to_wire(), at(head)].concat();
    let first = [hello(PEER, &old[0]).to_wire(), batch(&[]), at(head)].concat();
    // Before the peer's hello, before its revisions and before its last word.
    for (script, after) in [
        (&equal, 0),
        (&equal, HELLO_BYTES),
        (&first, HELLO_BYTES),
        (&first, HELLO_BYTES + batch(&[]).len()),
    ] {
        let a = Device::new(OWNER, &old);
        let mut input = Interrupted {
            script,
            after,
            read: 0,
            during: || a.shared().lock().unwrap().append(&new).unwrap(),
        };
        let mut sent = Vec::new();
        let from = introduction(OWNER);
        let result = meet(a.shared(), &key(PEER), from, &mut input, &mut sent);
        assert_eq!(result.unwrap_err(), ExchangeError::Superseded);
        assert!(!sent.ends_with(&message(REFUSED)));
    }
}

/// Such as the branch of a third device, which cannot agree with this one.
#[test]
fn a_branch_stored_by_another_connection_does_not_disturb_the_exchange() {
    let _serial = serial();
    let known = with(pair(), |head| join(head, OWNER, 3, false));
    let base = known.last().unwrap();
    let ours = with(known.clone(), |head| join(head, OWNER, 4, false));
    let beside = join(base, OWNER, 5, false);
    let last = ours.last().unwrap();
    let equal = [hello(PEER, last).to_wire(), at(id(last))].concat();
    for after in [0, HELLO_BYTES] {
        let a = Device::new(OWNER, &ours);
        let store_it = || {
            let mut store = a.shared().lock().unwrap();
            store.append(std::slice::from_ref(&beside)).unwrap();
        };
        let mut input = Interrupted {
            script: &equal,
            after,
            read: 0,
            during: store_it,
        };
        let from = introduction(OWNER);
        let met = meet(a.shared(), &key(PEER), from, &mut input, &mut Vec::new());
        assert_eq!(met.unwrap().1, id(last));
        assert_eq!(a.shared().lock().unwrap().revisions().unwrap().len(), 5);
    }
}

/// One peer says nothing after its hello; another one is met meanwhile.
#[test]
fn a_silent_peer_does_not_keep_the_store_from_other_connections() {
    let _serial = serial();
    let three = with(pair(), |head| join(head, OWNER, 3, false));
    let head = id(&three[2]);
    let a = Device::new(OWNER, &three);
    let (mut from_silent, mut silent) = io::pipe().unwrap();
    silent.write_all(&hello(3, &three[2]).to_wire()).unwrap();
    let script = [hello(PEER, &three[2]).to_wire(), at(head)].concat();
    thread::scope(|scope| {
        let (sender, sent) = mpsc::channel();
        let store = a.shared();
        let waiting = scope.spawn(move || {
            let mut output = Announced(sender);
            let from = introduction(OWNER);
            meet(store, &key(3), from, &mut from_silent, &mut output).map(|_| ())
        });
        // Its hello and its head: now it only waits.
        for _ in 0..2 {
            sent.recv().unwrap();
        }
        let from = introduction(OWNER);
        let met = meet(store, &key(PEER), from, &mut &script[..], &mut Vec::new());
        assert_eq!(met.unwrap().1, head);
        drop(silent);
        assert_eq!(waiting.join().unwrap(), Err(ExchangeError::Transport));
    });
}
/// Tells of every message which was sent.
struct Announced(mpsc::Sender<()>);
impl Write for Announced {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0
            .send(())
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}

/// A member shows one batch of a single line after the other. The first one is allowed at most, so that a device
/// which has taken it can still show its whole history to the others.
#[test]
fn no_member_can_make_the_history_too_long_for_the_others() {
    let _serial = serial();
    let base = with(pair(), |head| join(head, OWNER, 4, true));
    // As large as it can be, with notices which nobody needs.
    let padded = |revision: Revision| {
        let mut body = revision.body().clone();
        body.leave_notices = largest(&base[1]).body().leave_notices.clone();
        sign(body)
    };
    let refused = Err(ExchangeError::InvalidHistory);
    for (count, is_padded, results) in [
        (900, false, [Ok(()), refused]),
        (440, true, [refused, refused]),
    ] {
        let mut a = Device::new(OWNER, &base);
        let mut tip = base[2].clone();
        for expected in results {
            let mut line = Vec::new();
            for at in 0..count {
                let next = match at % 2 {
                    0 => join(&tip, PEER, 3, false),
                    _ => remove(&tip, PEER, 3),
                };
                tip = if is_padded { padded(next) } else { next };
                line.push(tip.clone());
            }
            let script = [hello(PEER, &tip).to_wire(), batch(&line), at(id(&tip))].concat();
            assert_eq!(a.against(PEER, &script).0.map(|_| ()), expected);
            let mut other = Device::new(4, &base);
            let (one, two) = run(&mut a, &mut other);
            assert_eq!(one.unwrap(), two.unwrap());
        }
    }
}
