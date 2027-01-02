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

/// The device which has left meets the owner, which does not take part but has something to tell itself.
fn goodbye_to_one_which_tells(
    notice: &LeaveNotice,
    height: u64,
    tells: impl FnOnce(
        (&[u8; 32], &[u8; 32]),
        &mut io::PipeReader,
        &mut io::PipeWriter,
    ) -> Result<Answer>,
) -> (Result<Answer>, Result<Answer>) {
    let (mut from_owner, mut to_leaver) = io::pipe().unwrap();
    let (mut from_leaver, mut to_owner) = io::pipe().unwrap();
    thread::scope(|scope| {
        let leaver = scope.spawn(move || {
            say_goodbye(notice, height, &key(OWNER), &mut from_owner, &mut to_owner)
        });
        let ends = (&key(OWNER), &key(LEAVER));
        let answer = tells(ends, &mut from_leaver, &mut to_leaver);
        drop((from_leaver, to_leaver));
        (leaver.join().unwrap(), answer)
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
/// not list it any more.
#[test]
fn a_device_which_only_tells_is_no_member_which_was_told() {
    let _serial = serial();
    let history = history();
    let last = &history[2];
    let gone = &remove(last, OWNER, LEAVER);
    let owner = Device::new(OWNER, &[&history[..], std::slice::from_ref(gone)].concat());
    let [ours, theirs] =
        [(LEAVER, 2), (OWNER, 0)].map(|(seed, at)| leaves(seed, &history[at], last));
    let both_leave = goodbye_to_one_which_tells(&ours, 2, |(_, peer), input, output| {
        say_goodbye(&theirs, 0, peer, input, output)
    });
    assert_eq!(both_leave, (Ok(Answer::Nothing), Ok(Answer::Nothing)));
    let removed = goodbye_to_one_which_tells(&ours, 2, |ends, input, output| {
        let all = Contents::WithRemovals;
        dismiss(owner.shared(), ends, gone, all, input, output)
    });
    assert_eq!(removed, (Ok(Answer::Removed), Ok(Answer::Nothing)));
    assert!(
        owner
            .shared()
            .lock()
            .unwrap()
            .farewells()
            .unwrap()
            .is_empty()
    );
}

/// The history has split. The owner has removed the device further up on its own branch than where it was paired again on
/// the other one. That removal does not end the new membership, except if a device has approved it which the removed one
/// had let in. If the owner does not know the pairing, it could still trust the device when it learns of it.
#[test]
fn a_removal_on_another_branch_is_not_taken_for_one_of_this_membership() {
    let _serial = serial();
    let helper = 8;
    let history = with(pair(), |head| join(head, OWNER, LEAVER, true));
    let history = with(history, |head| join(head, LEAVER, helper, true));
    let base = history.last().unwrap();
    let mut own = vec![join(base, OWNER, 5, false)];
    own.push(remove(&own[0], OWNER, 5));
    own.push(join(&own[1], OWNER, 6, false));
    own.push(remove(&own[2], OWNER, LEAVER));
    let gone = own.last().unwrap();
    let [by_member, by_helper] = [PEER, helper].map(|by| {
        let out = remove(base, PEER, LEAVER);
        let back = join(&out, by, LEAVER, true);
        assert!(back.body().height < gone.body().height);
        [out, back]
    });
    for (known, admitted, learned) in [
        (&[][..], &history[2], Answer::Removed),
        (&[], &by_member[1], Answer::Nothing),
        (&by_member, &by_member[1], Answer::Nothing),
        (&[], &by_helper[1], Answer::Nothing),
        (&by_helper, &by_helper[1], Answer::Removed),
    ] {
        let mut owner = Device::new(OWNER, &[&history[..], &own].concat());
        owner.store().append_with(&[], known, &[]).unwrap();
        let notice = leaves(LEAVER, admitted, admitted);
        let height = admitted.body().height;
        let answers = goodbye_to_one_which_tells(&notice, height, |ends, input, output| {
            let all = Contents::WithRemovals;
            dismiss(owner.shared(), ends, gone, all, input, output)
        });
        assert_eq!(answers, (Ok(learned), Ok(Answer::Nothing)));
    }
}

/// The device was paired again on both branches of a split history, and has left each time. The owner wants to tell it that
/// it knows the notice about the highest of these pairings, but the device can have left another one last.
#[test]
fn a_member_which_knows_several_notices_says_so_for_each_of_them() {
    let _serial = serial();
    let history = history();
    let last = &history[2];
    let near = remove(last, PEER, LEAVER);
    let near = [near.clone(), join(&near, PEER, LEAVER, false)];
    let mut far = vec![join(last, OWNER, 5, false)];
    far.push(remove(&far[0], OWNER, LEAVER));
    far.push(join(&far[1], OWNER, LEAVER, false));
    let mut owner = Device::new(OWNER, &history);
    let pairings = [last, &near[1], &far[2]];
    let notices = pairings.map(|at| leaves(LEAVER, at, at));
    let beside = [&near[..], &far].concat();
    owner.store().append_with(&[], &beside, &notices).unwrap();
    let chosen = owner.store().farewells().unwrap()[0].clone();
    assert_eq!(chosen, notices[2]);
    for (notice, admitted) in notices.iter().zip(pairings) {
        let height = admitted.body().height;
        let answers = goodbye_to_one_which_tells(notice, height, |ends, input, output| {
            acknowledge(owner.shared(), ends, &chosen, input, output)
        });
        assert_eq!(answers, (Ok(Answer::Stored), Ok(Answer::Stored)));
    }
}

/// A device which has left has put back an older copy of its list, so it takes part as a member again. One which
/// only says that it knows the notice may have the first or the second turn there.
#[test]
fn a_device_which_has_left_and_takes_part_again_hears_why_it_cannot() {
    let _serial = serial();
    let history = history();
    let notice = notice(&history);
    let all = Contents::WithRemovals;
    let longer = with(history.clone(), |head| join(head, OWNER, 5, false));
    for (copy, first) in [(&history, false), (&longer, true)] {
        let mut owner = Device::new(OWNER, &history);
        owner.store().depart(std::slice::from_ref(&notice)).unwrap();
        let mut restored = Device::new(LEAVER, copy);
        assert!(restored.trusts(LEAVER));
        let hellos =
            [(LEAVER, copy), (OWNER, &history)].map(|(by, at)| hello(by, at.last().unwrap()));
        assert_eq!(goes_first(&hellos[0], &hellos[1]), first);

        let (mut from_owner, mut to_restored) = io::pipe().unwrap();
        let (mut from_restored, mut to_owner) = io::pipe().unwrap();
        let (at_owner, at_restored) = (owner.shared(), restored.shared());
        let (met, answer) = thread::scope(|scope| {
            let meets = scope.spawn(move || {
                let own = introduction(LEAVER);
                meet_with(
                    at_restored,
                    &key(OWNER),
                    own,
                    all,
                    &mut from_owner,
                    &mut to_owner,
                )
            });
            let ends = (&key(OWNER), &key(LEAVER));
            let (input, output) = (&mut from_restored, &mut to_restored);
            let answer = acknowledge(at_owner, ends, &notice, input, output);
            drop((from_restored, to_restored));
            (meets.join().unwrap(), answer)
        });
        assert_eq!(met.unwrap_err(), ExchangeError::NotAMember);
        assert_eq!(answer, Ok(Answer::Stored));
        assert!(!restored.trusts(LEAVER));
    }
    // It reads the whole message, and says whether the notice is in force.
    let restored = Device::new(LEAVER, &history);
    let script = [
        hello(OWNER, &history[2]).to_wire(),
        batch(&[]),
        batch(&[]),
        in_force_message(&[]),
        notices_message(&[&notice]),
        [&message(OVER)[..], &[1]].concat(),
    ]
    .concat();
    let (own, mut input, mut sent) = (introduction(LEAVER), &script[..], Vec::new());
    let met = meet_with(
        restored.shared(),
        &key(OWNER),
        own,
        all,
        &mut input,
        &mut sent,
    );
    assert_eq!(
        (met.unwrap_err(), input),
        (ExchangeError::NotAMember, &[][..])
    );
    let answer = [&message(ANSWER)[..], &[1], &message(REFUSED)].concat();
    assert!(sent.ends_with(&answer));
}

/// Only the device itself can say that it has left, and only for itself.
#[test]
fn a_removed_device_hears_that_its_membership_was_over_only_if_it_has_left() {
    let _serial = serial();
    let history = history();
    let last = &history[2];
    let gone = remove(last, OWNER, LEAVER);
    let owner = Device::new(OWNER, &[&history[..], std::slice::from_ref(&gone)].concat());
    let good = notice(&history);
    let mut forged = good.clone();
    forged.signature[0] ^= 1;
    let by_another = leaves(PEER, last, last);
    let over = [&message(OVER)[..], &[0]].concat();
    for (notices, end) in [
        (vec![&good], &over),
        (vec![&by_another, &good], &over),
        (vec![&forged], &message(TOLD)),
        (vec![&by_another], &message(TOLD)),
        (vec![], &message(TOLD)),
    ] {
        // It says the same itself, but has nothing to hear.
        let script = [
            hello(LEAVER, last).to_wire(),
            batch(&[]),
            batch(&[]),
            in_force_message(&[]),
            notices_message(&notices),
            over.clone(),
        ]
        .concat();
        let (ends, mut sent) = ((&key(OWNER), &key(LEAVER)), Vec::new());
        let (all, input) = (Contents::WithRemovals, &mut &script[..]);
        let answer = dismiss(owner.shared(), ends, &gone, all, input, &mut sent);
        assert_eq!(answer, Ok(Answer::Nothing));
        assert!(sent.ends_with(end));
    }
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
