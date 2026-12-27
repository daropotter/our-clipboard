//! Notices of devices which have left: told by themselves, and passed on by members.
use super::*;
use crate::membership::store::tests::leaves;

const LEAVER: u8 = 3;

/// The history before the device has joined, and with it.
fn history() -> Vec<Revision> {
    with(pair(), |head| join(head, OWNER, LEAVER, false))
}
fn notice(history: &[Revision]) -> LeaveNotice {
    leaves(LEAVER, &history[2], &history[2])
}
fn told(at: &mut Device) -> bool {
    let left = at.store().departed().unwrap().len();
    assert_eq!(left == 1, !at.trusts(LEAVER));
    left == 1
}
/// The device which has left meets a member, which knows nothing of it.
fn goodbye(member: &mut Device, notice: &LeaveNotice) -> (Result<Answer>, Result<Agreement>) {
    let (mut from_member, mut to_leaver) = io::pipe().unwrap();
    let (mut from_leaver, mut to_member) = io::pipe().unwrap();
    let (peer, store) = (key(member.seed), member.shared());
    let own = introduction(member.seed);
    thread::scope(|scope| {
        let leaver =
            scope.spawn(move || say_goodbye(notice, 2, &peer, &mut from_member, &mut to_member));
        let all = Contents::WithRemovals;
        let (input, output) = (&mut from_leaver, &mut to_leaver);
        let met = meet_with(store, &key(LEAVER), own, all, input, output);
        drop((from_leaver, to_leaver));
        (leaver.join().unwrap(), met)
    })
}

#[test]
fn a_device_which_has_left_tells_a_member_and_that_one_all_others() {
    let _serial = serial();
    let history = history();
    let notice = notice(&history);
    // The member can have moved on since, or lack changes which the leaver knew.
    for later in [0, 2] {
        let mut whole = history.clone();
        for seed in (5..).take(later) {
            whole = with(whole, |head| join(head, OWNER, seed, false));
        }
        let mut a = Device::new(OWNER, &whole);
        let mut b = Device::new(PEER, &whole);
        let head = a.head();
        let (said, met) = goodbye(&mut a, &notice);
        assert_eq!(said, Ok(Answer::Stored));
        assert_eq!(met.unwrap_err(), ExchangeError::PeerLeft);
        // It is on disk, and the list is as before.
        assert_eq!(a.stored_head(), head);
        assert!(told(&mut a));

        // An earlier version cannot be told, and would go on passing text to that device.
        let (at_a, at_b) = run(&mut a, &mut b);
        assert_eq!(at_a, Err(ExchangeError::TrustDiffers));
        assert_eq!(at_b, Ok(head));
        assert!(!told(&mut b));

        let (at_a, at_b) = run_with(Contents::WithRemovals, &mut a, &mut b);
        assert_eq!((at_a.unwrap().head, at_b.unwrap().head), (head, head));
        assert!(told(&mut b));
        assert_eq!(b.stored_head(), head);
        assert!(told(&mut b));
    }
}

/// The notice names the admission, so it is stored after the history which has it.
#[test]
fn a_member_which_is_behind_gets_the_history_and_the_notice_together() {
    let _serial = serial();
    let history = history();
    let mut a = Device::new(OWNER, &history);
    let mut b = Device::new(PEER, &history[..2]);
    a.store().depart(&[notice(&history)]).unwrap();
    let (at_a, at_b) = run_with(Contents::WithRemovals, &mut a, &mut b);
    assert!(at_a.is_ok() && at_b.is_ok());
    assert!(told(&mut b));
}

#[test]
fn a_notice_is_told_only_as_long_as_the_list_names_the_device() {
    let _serial = serial();
    let history = history();
    let notice = notice(&history);
    let mut a = Device::new(OWNER, &history);
    a.store().depart(std::slice::from_ref(&notice)).unwrap();
    let gone = remove(&history[2], OWNER, LEAVER);
    a.store().append(std::slice::from_ref(&gone)).unwrap();
    assert!(a.store().departed().unwrap().is_empty());
    let back = join(&gone, OWNER, LEAVER, false);
    a.store().append(&[back]).unwrap();
    assert!(a.store().departed().unwrap().is_empty());
    // Whoever repeats it to a member finds that it has no effect.
    assert!(a.trusts(LEAVER));
    a.store().depart(&[notice]).unwrap();
    assert!(a.trusts(LEAVER));
}

#[test]
fn a_false_notice_ends_the_exchange_and_too_many_are_not_read() {
    let _serial = serial();
    let history = history();
    let head = id(&history[2]);
    let mut a = Device::new(OWNER, &history);
    let mut against = |notices: Vec<u8>| {
        let script = [
            hello(PEER, &history[2]).to_wire(),
            batch(&[]),
            batch(&[]),
            in_force_message(&[]),
            notices,
            at(head),
            vec![0; 32],
        ]
        .concat();
        let from = introduction(OWNER);
        let (all, mut sent) = (Contents::WithRemovals, Vec::new());
        let peer = key(PEER);
        let met = meet_with(a.shared(), &peer, from, all, &mut &script[..], &mut sent);
        (met.unwrap_err(), a.trusts(LEAVER))
    };
    let mut forged = notice(&history);
    forged.signature[0] ^= 1;
    let refused = (ExchangeError::InvalidHistory, true);
    assert_eq!(against(notices_message(&[&forged])), refused);
    let mut many = message(NOTICES);
    many.extend((MAX_LEAVE_NOTICES as u32 + 1).to_be_bytes());
    assert_eq!(against(many), (ExchangeError::InvalidMessage, true));
    // A good one from somebody else counts. Only then the two do not trust the same devices.
    let good = notices_message(&[&notice(&history)]);
    assert_eq!(against(good), (ExchangeError::TrustDiffers, false));
}

/// Two devices which leave at the same time, or one which leaves and one which wants to tell it of its
/// removal. Neither keeps the notice, so nobody was told. But the one which leaves learns that the other one does
/// not list it any more, unless that removal has only ended an earlier membership.
#[test]
fn a_device_which_only_tells_is_no_member_which_was_told() {
    let _serial = serial();
    let history = history();
    let last = &history[2];
    let gone = remove(last, OWNER, LEAVER);
    let owner = Device::new(OWNER, &[&history[..], std::slice::from_ref(&gone)].concat());
    let [ours, theirs] =
        [(LEAVER, 2), (OWNER, 0)].map(|(seed, at)| leaves(seed, &history[at], last));
    // Whether the owner leaves as well, and the height of the last admission which the leaver knows of.
    for (owner_leaves, admitted, learned) in [
        (true, 2, Answer::Nothing),
        (false, 2, Answer::Removed),
        (false, 3, Answer::Nothing),
        (false, 7, Answer::Nothing),
    ] {
        let (mut from_owner, mut to_leaver) = io::pipe().unwrap();
        let (mut from_leaver, mut to_owner) = io::pipe().unwrap();
        let (ours, theirs, gone, store) = (&ours, &theirs, &gone, owner.shared());
        let answers = thread::scope(|scope| {
            let leaver = scope.spawn(move || {
                say_goodbye(ours, admitted, &key(OWNER), &mut from_owner, &mut to_owner)
            });
            let (peer, input, output) = (key(LEAVER), &mut from_leaver, &mut to_leaver);
            let answer = if owner_leaves {
                say_goodbye(theirs, 0, &peer, input, output)
            } else {
                let (all, ends) = (Contents::WithRemovals, (&key(OWNER), &peer));
                dismiss(store, ends, gone, all, input, output)
            };
            drop((from_leaver, to_leaver));
            [leaver.join().unwrap(), answer]
        });
        assert_eq!(answers, [Ok(learned), Ok(Answer::Nothing)]);
    }
}

/// What the peer shows is only its own word, but it has to be a removal of this device from this membership.
#[test]
fn only_a_later_removal_of_the_device_itself_takes_it_out() {
    let history = history();
    let notice = notice(&history);
    let last = &history[2];
    let gone = remove(last, OWNER, LEAVER);
    let other = remove(last, OWNER, PEER);
    let next = remove(&gone, OWNER, PEER);
    let mut forged = gone.to_wire();
    *forged.last_mut().unwrap() ^= 1;
    let forged = Revision::from_wire(&forged).unwrap();
    let out = |shown: &[&Revision]| {
        let shown: Vec<_> = shown.iter().map(|revision| (*revision).clone()).collect();
        takes_out(&notice, 2, &shown)
    };
    assert!(out(&[last, &gone]));
    assert!(out(&[last, &gone, &next]));
    // The change before is what shows that the device was in the list.
    assert!(!out(&[]) && !out(&[last]) && !out(&[&gone]));
    assert!(!out(&[last, &other]) && !out(&[&gone, &next]));
    assert!(!out(&[last, &forged]));

    // The signer has to be a member which may remove others, and nothing else may change.
    let base = join(&join(last, OWNER, 5, false), OWNER, 6, true);
    let good = remove(&base, 6, LEAVER);
    assert!(out(&[&base, &good]));
    assert!(!out(&[&base, &remove(&base, 5, LEAVER)]));
    assert!(!out(&[&base, &remove(&base, 7, LEAVER)]));
    assert!(!out(&[&base, &remove(&base, LEAVER, LEAVER)]));
    let altered = |change: &dyn Fn(&mut RevisionBody)| {
        let mut body = good.body().clone();
        change(&mut body);
        out(&[&base, &sign(body)])
    };
    assert!(altered(&|_| {}));
    assert!(!altered(&|body| body
        .members
        .retain(|member| member.key != key(5))));
    assert!(!altered(&|body| body.members[0].rights.may_add ^= true));
    assert!(!altered(&|body| body.height += 1));
    assert!(!altered(&|body| body.kind = RevisionKind::Join));
    // Nor may the list before be forged, which gives the right.
    let mut wire = base.to_wire();
    *wire.last_mut().unwrap() ^= 1;
    assert!(!out(&[&Revision::from_wire(&wire).unwrap(), &good]));
}

/// The member knows that the device was paired again, after it had left.
#[test]
fn an_old_goodbye_is_not_taken_for_a_new_one() {
    let _serial = serial();
    let history = history();
    let notice = notice(&history);
    let again = with(history.clone(), |head| remove(head, OWNER, LEAVER));
    let again = with(again, |head| join(head, OWNER, LEAVER, false));
    let mut member = Device::new(PEER, &again);
    let (said, met) = goodbye(&mut member, &notice);
    assert_eq!(said, Ok(Answer::NoEffect));
    assert_eq!(met.unwrap_err(), ExchangeError::NothingNew);
    assert!(member.trusts(LEAVER));
    // One which lacks the pairing cannot judge it.
    let mut member = Device::new(PEER, &history[..2]);
    let (said, met) = goodbye(&mut member, &notice);
    assert_eq!(said, Ok(Answer::Refused));
    assert_eq!(met.unwrap_err(), ExchangeError::UnknownHead);
}

/// Another member has passed the notice on. This one does not connect to the device any more, but tells it
/// that it knows. Whoever was paired again since is not told that it has left.
#[test]
fn a_member_which_knows_already_says_so() {
    let _serial = serial();
    let history = history();
    let notice = notice(&history);
    let gone = with(history.clone(), |head| remove(head, OWNER, LEAVER));
    let again = with(gone.clone(), |head| join(head, OWNER, LEAVER, false));
    for (own, listed) in [(&history, true), (&gone, false)] {
        let mut member = Device::new(PEER, own);
        member
            .store()
            .depart(std::slice::from_ref(&notice))
            .unwrap();
        assert_eq!(
            member.store().departed().unwrap().len(),
            usize::from(listed)
        );
        assert_eq!(member.store().farewells(), Ok(vec![&notice]));
        let (store, notice) = (member.shared(), &notice);
        let (mut from_member, mut to_leaver) = io::pipe().unwrap();
        let (mut from_leaver, mut to_member) = io::pipe().unwrap();
        let answers = thread::scope(|scope| {
            let leaver = scope.spawn(move || {
                say_goodbye(notice, 2, &key(PEER), &mut from_member, &mut to_member)
            });
            let ends = (&key(PEER), &key(LEAVER));
            let answer = acknowledge(store, ends, notice, &mut from_leaver, &mut to_leaver);
            drop((from_leaver, to_leaver));
            [leaver.join().unwrap(), answer]
        });
        assert_eq!(answers, [Ok(Answer::Stored); 2]);

        let mut back = Device::new(LEAVER, &again);
        let (mut from_member, mut to_leaver) = io::pipe().unwrap();
        let (mut from_leaver, mut to_member) = io::pipe().unwrap();
        thread::scope(|scope| {
            let member = scope.spawn(move || {
                let ends = (&key(PEER), &key(LEAVER));
                acknowledge(store, ends, notice, &mut from_leaver, &mut to_leaver)
            });
            let (from, all) = (introduction(LEAVER), Contents::WithRemovals);
            let (input, output) = (&mut from_member, &mut to_member);
            let met = meet_with(back.shared(), &key(PEER), from, all, input, output);
            assert!(met.is_err());
            drop((from_member, to_member));
            assert_eq!(member.join().unwrap(), Ok(Answer::Nothing));
        });
        assert!(back.trusts(LEAVER) && member.trusts(LEAVER));
        assert_eq!(member.store().farewells(), Ok(vec![]));
        let _ = member.stored_head();
    }
}

/// The member does not trust the device any more, but this notice is about no membership, so it is not kept.
#[test]
fn a_notice_without_effect_is_not_reported_as_known() {
    let _serial = serial();
    let history = history();
    let gone = with(history.clone(), |head| remove(head, OWNER, LEAVER));
    let mut member = Device::new(PEER, &gone);
    let wrong = leaves(LEAVER, &history[1], &history[2]);
    let (from_member, peer) = (hello(LEAVER, &history[1]), key(LEAVER));
    let script = [
        from_member.to_wire(),
        batch(&[]),
        batch(&[]),
        in_force_message(&[]),
        notices_message(&[&wrong]),
        message(TOLD),
    ]
    .concat();
    let (from, all, mut sent) = (introduction(PEER), Contents::WithRemovals, Vec::new());
    let met = meet_with(
        member.shared(),
        &peer,
        from,
        all,
        &mut &script[..],
        &mut sent,
    );
    assert_eq!(met.unwrap_err(), ExchangeError::NothingNew);
    assert!(sent.ends_with(&[&message(ANSWER)[..], &[0]].concat()));
    assert!(!member.trusts(LEAVER));
}
