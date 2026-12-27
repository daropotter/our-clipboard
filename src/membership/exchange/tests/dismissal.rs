//! A removed device which comes back learns that, and nothing else.
use super::*;
use crate::membership::store::tests::{leaves, remove_with};
use std::slice::from_ref;

/// The removed device. Its peer is the owner, or whoever else is still a member.
const LOST: u8 = 3;

/// The history which the lost device has, its removal, and what the others have done since.
struct Story {
    known: Vec<Revision>,
    missed: Vec<Revision>,
    removal: Revision,
    later: Revision,
}
fn story(missed: usize) -> Story {
    let known = with(pair(), |head| join(head, OWNER, LOST, false));
    let mut whole = known.clone();
    for seed in (5..).take(missed) {
        whole = with(whole, |head| join(head, OWNER, seed, false));
    }
    let removal = remove(whole.last().unwrap(), PEER, LOST);
    Story {
        missed: whole.split_off(known.len()),
        later: join(&removal, OWNER, 20, false),
        known,
        removal,
    }
}
impl Story {
    /// The owner, who knows everything.
    fn owner(&self) -> Device {
        let after = [self.removal.clone(), self.later.clone()];
        Device::new(OWNER, &[&self.known[..], &self.missed, &after].concat())
    }
}
/// A member meets the owner as always, and the owner tells it. Returns what each has made of it.
fn told(
    owner: &Device,
    member: &Device,
    removal: &Revision,
    contents: Contents,
) -> (Result<Answer>, Result<Agreement>) {
    let (mut from_teller, mut to_member) = io::pipe().unwrap();
    let (mut from_member, mut to_teller) = io::pipe().unwrap();
    let (own, peer) = (key(owner.seed), key(member.seed));
    let store = owner.shared();
    thread::scope(|scope| {
        let teller = scope.spawn(move || {
            let (input, output) = (&mut from_member, &mut to_member);
            dismiss(store, (&own, &peer), removal, contents, input, output)
        });
        let from = introduction(member.seed);
        let (input, output) = (&mut from_teller, &mut to_teller);
        let met = meet_with(member.shared(), &own, from, contents, input, output);
        drop((from_teller, to_teller));
        (teller.join().unwrap(), met)
    })
}
/// Shows this to a member, by a member which claims to stand at the last one, or at `claimed`.
fn shown(
    member: &Device,
    by: u8,
    (history, beside): (&[Revision], &[Revision]),
    claimed: Option<&Revision>,
) -> ExchangeError {
    let claimed = claimed.or(history.last()).unwrap();
    let script = [
        hello(by, claimed).to_wire(),
        batch(history),
        batch(beside),
        in_force_message(&[]),
        notices_message(&[]),
    ]
    .concat();
    let (from, all) = (introduction(member.seed), Contents::WithRemovals);
    let (input, output) = (&mut &script[..], &mut vec![]);
    meet_with(member.shared(), &key(by), from, all, input, output).unwrap_err()
}
/// Both only tell each other that they were removed.
fn both_tell(one: (&Device, &Revision), other: (&Device, &Revision)) -> [Answer; 2] {
    let (mut from_one, mut to_other) = io::pipe().unwrap();
    let (mut from_other, mut to_one) = io::pipe().unwrap();
    let keys = [one.0, other.0].map(|device| key(device.seed));
    let all = Contents::WithRemovals;
    let [ours, theirs] = [one.0.shared(), other.0.shared()];
    thread::scope(|scope| {
        let first = scope.spawn(move || {
            let (input, output) = (&mut from_other, &mut to_other);
            dismiss(ours, (&keys[0], &keys[1]), one.1, all, input, output)
        });
        let (input, output) = (&mut from_one, &mut to_one);
        let second = dismiss(theirs, (&keys[1], &keys[0]), other.1, all, input, output);
        drop((from_one, to_one));
        // One of them can have hung up, because it has learned something.
        let answer = |result: Result<Answer>| result.unwrap_or(Answer::Nothing);
        [answer(first.join().unwrap()), answer(second)]
    })
}

#[test]
fn a_removed_device_stores_its_removal_and_nothing_else() {
    let _serial = serial();
    for contents in [Contents::History, Contents::WithRemovals] {
        let story = story(0);
        let mut lost = Device::new(LOST, &story.known);
        let (said, met) = told(&story.owner(), &lost, &story.removal, contents);
        assert_eq!(said, Ok(Answer::Stored));
        assert_eq!(met.unwrap_err(), ExchangeError::NotAMember);
        assert_eq!(lost.stored_head(), id(&story.removal));
        assert_eq!(
            lost.store().revisions().unwrap().len(),
            story.known.len() + 1
        );
        assert!(!lost.trusts(LOST));
    }
}

/// A peer which does not read must not keep the store from the other connections.
#[test]
fn nothing_is_sent_while_the_store_is_locked() {
    struct Unlocked<'a>(&'a Mutex<MembershipStore>, usize);
    impl Write for Unlocked<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            assert!(self.0.try_lock().is_ok(), "locked at write {}", self.1);
            self.1 += 1;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let _serial = serial();
    let story = story(0);
    let last = story.known.last().unwrap();
    let lost = Device::new(LOST, &story.known);
    let shown = [last.clone(), story.removal.clone()];
    let script = [
        hello(OWNER, &story.removal).to_wire(),
        batch(&shown),
        batch(&[]),
        in_force_message(&[]),
        notices_message(&[]),
        message(TOLD),
    ]
    .concat();
    let (from, all) = (introduction(LOST), Contents::WithRemovals);
    let mut output = Unlocked(lost.shared(), 0);
    let (peer, input) = (key(OWNER), &mut &script[..]);
    let met = meet_with(lost.shared(), &peer, from, all, input, &mut output);
    assert_eq!(met.unwrap_err(), ExchangeError::NotAMember);
    assert!(output.1 >= 3);

    let owner = story.owner();
    let script = [
        hello(LOST, last).to_wire(),
        batch(&[]),
        batch(&[]),
        in_force_message(&[]),
        notices_message(&[]),
        message(TOLD),
    ]
    .concat();
    let mut output = Unlocked(owner.shared(), 0);
    let (ends, input) = ((&key(OWNER), &key(LOST)), &mut &script[..]);
    let told = dismiss(
        owner.shared(),
        ends,
        &story.removal,
        all,
        input,
        &mut output,
    );
    assert_eq!(told, Ok(Answer::Nothing));
    assert!(output.1 >= 3);
}

/// It has missed only the change which it is shown as well.
#[test]
fn a_removed_device_which_has_missed_one_change_can_still_check_its_removal() {
    let _serial = serial();
    for contents in [Contents::History, Contents::WithRemovals] {
        let story = story(1);
        assert_eq!(story.missed.len(), 1);
        let mut lost = Device::new(LOST, &story.known);
        let (said, met) = told(&story.owner(), &lost, &story.removal, contents);
        assert_eq!(said, Ok(Answer::Stored));
        assert_eq!(met.unwrap_err(), ExchangeError::NotAMember);
        assert_eq!(lost.stored_head(), id(&story.removal));
        assert!(!lost.trusts(LOST));
    }
}

/// It cannot check the way to its removal, which it is not told. But the signature is by a member which
/// may remove it here.
#[test]
fn a_removed_device_which_has_missed_more_is_told_and_changes_nothing() {
    let _serial = serial();
    for contents in [Contents::History, Contents::WithRemovals] {
        let story = story(2);
        assert_eq!(story.missed.len(), 2);
        let mut lost = Device::new(LOST, &story.known);
        let (said, met) = told(&story.owner(), &lost, &story.removal, contents);
        assert_eq!(said, Ok(Answer::Refused));
        assert_eq!(met.unwrap_err(), ExchangeError::Removed);
        assert_eq!(lost.stored_head(), id(story.known.last().unwrap()));
        assert_eq!(lost.store().revisions().unwrap().len(), story.known.len());
    }
}

/// It has changed the list meanwhile, so that its removal is on another branch.
#[test]
fn a_removal_beside_a_change_of_the_removed_device_itself_counts_there_too() {
    let _serial = serial();
    let base = with(pair(), |head| join(head, OWNER, LOST, true));
    let removal = remove(base.last().unwrap(), PEER, LOST);
    let owner = Device::new(OWNER, &[&base[..], from_ref(&removal)].concat());
    let own = with(base, |head| join(head, LOST, 9, false));
    for contents in [Contents::History, Contents::WithRemovals] {
        let mut lost = Device::new(LOST, &own);
        let (said, met) = told(&owner, &lost, &removal, contents);
        // One of an earlier version has no way to say so, if its head is another one.
        assert_eq!(
            said == Ok(Answer::Stored),
            contents == Contents::WithRemovals
        );
        assert_eq!(met.unwrap_err(), ExchangeError::NotAMember);
        assert!(!lost.trusts(LOST));
    }
}

/// Who may not remove it here cannot make it believe that it is out.
#[test]
fn only_a_removal_by_who_may_do_that_is_believed() {
    let _serial = serial();
    let base = with(pair(), |head| join(head, OWNER, LOST, false));
    let base = with(base, |head| join(head, OWNER, 4, false));
    // With only one missed change, the device could check everything.
    let missed = join(base.last().unwrap(), OWNER, 5, false);
    let unknown = join(&missed, PEER, 8, false);
    let mut forged = remove(&unknown, PEER, LOST).to_wire();
    *forged.last_mut().unwrap() ^= 1;
    // Nobody takes that for a removal, although both may remove devices.
    let mut by_two = remove(&unknown, PEER, LOST).body().clone();
    by_two.signers = vec![key(OWNER), key(PEER)];
    by_two.signers.sort();
    // Device 5 has never been on this way.
    let elsewhere = with(pair(), |head| join(head, OWNER, 5, false));
    let elsewhere = with(elsewhere, |head| join(head, OWNER, 6, false));
    let elsewhere = with(elsewhere, |head| join(head, OWNER, 7, false));
    let elsewhere = elsewhere.last().unwrap();
    for (what, before, revision, removed) in [
        ("by a manager", &unknown, remove(&unknown, PEER, LOST), true),
        (
            "by another member",
            &unknown,
            remove(&unknown, 4, LOST),
            false,
        ),
        ("by two managers", &unknown, sign(by_two), false),
        ("by nobody here", &unknown, remove(&unknown, 5, LOST), false),
        (
            "of another device",
            &unknown,
            remove(&unknown, PEER, 4),
            false,
        ),
        ("without it", elsewhere, remove(elsewhere, PEER, 5), false),
        (
            "after another one",
            &unknown,
            remove(elsewhere, PEER, 5),
            false,
        ),
        (
            "forged",
            &unknown,
            Revision::from_wire(&forged).unwrap(),
            false,
        ),
        (
            "no removal",
            &unknown,
            join(&unknown, OWNER, 6, false),
            false,
        ),
    ] {
        let mut lost = Device::new(LOST, &base);
        let error = shown(&lost, OWNER, (&[before.clone(), revision], &[]), None);
        assert_eq!(error == ExchangeError::Removed, removed, "{what}");
        assert!(removed || error == ExchangeError::InvalidHistory, "{what}");
        assert!(lost.trusts(LOST));
    }
}

/// The connection is only for telling: it neither says that there is more nor anything of the session.
#[test]
fn whoever_tells_shows_only_the_removal_and_the_change_before() {
    let _serial = serial();
    let Story {
        known,
        removal,
        later,
        ..
    } = story(0);
    let owner = Device::new(OWNER, &[&known[..], from_ref(&removal)].concat());
    let ends = (&key(OWNER), &key(LOST));
    // The lost device claims everything it could to get more.
    let mut claim = hello(LOST, &later);
    claim.height = 0;
    let script = [
        claim.to_wire(),
        batch(&known),
        batch(&[]),
        in_force_message(&[]),
        notices_message(&[]),
        message(REFUSED),
    ]
    .concat();
    let mut sent = Vec::new();
    let all = Contents::WithRemovals;
    let answer = dismiss(
        owner.shared(),
        ends,
        &removal,
        all,
        &mut &script[..],
        &mut sent,
    );
    assert_eq!(answer, Ok(Answer::Refused));
    let mut sent = &sent[..];
    let said = GroupHello::receive(&mut sent).unwrap();
    assert_eq!(
        (said.head, said.height),
        (id(&removal), removal.body().height)
    );
    assert_eq!(said.from.watermark, 0);
    assert_eq!(
        receive_revisions(&mut sent, 1),
        Ok(vec![known.last().unwrap().clone(), removal.clone()])
    );
    assert_eq!(receive_revisions(&mut sent, 1), Ok(vec![]));
    assert_eq!(receive_in_force(&mut sent), Ok(vec![]));
    assert_eq!(receive_notices(&mut sent), Ok(vec![]));
    assert_eq!(sent, message(TOLD));

    // Not to another device or group.
    let mut elsewhere = hello(LOST, &later);
    elsewhere.group = GroupId([7; 32]);
    for (wrong, error) in [
        (hello(PEER, &later), ExchangeError::OtherDevice),
        (elsewhere, ExchangeError::OtherGroup),
    ] {
        let mut sent = Vec::new();
        let script = [
            wrong.to_wire(),
            batch(&known),
            batch(&[]),
            in_force_message(&[]),
            notices_message(&[]),
        ]
        .concat();
        let result = dismiss(
            owner.shared(),
            ends,
            &removal,
            all,
            &mut &script[..],
            &mut sent,
        );
        assert_eq!(result, Err(error));
        assert_eq!(sent.len(), HELLO_BYTES);
    }
}

/// The owner has not heard that the device was paired again. It learns that from it, and nobody is told
/// anything false.
#[test]
fn a_device_which_was_paired_again_corrects_whoever_counts_it_as_removed() {
    let _serial = serial();
    let known = with(pair(), |head| join(head, OWNER, LOST, true));
    let gone = with(known.clone(), |head| remove(head, OWNER, LOST));
    let again = with(gone.clone(), |head| join(head, PEER, LOST, true));
    let removal = gone.last().unwrap();
    for contents in [Contents::History, Contents::WithRemovals] {
        let mut owner = Device::new(OWNER, &gone);
        let mut back = Device::new(LOST, &again);
        let (said, met) = told(&owner, &back, removal, contents);
        assert_eq!(said, Ok(Answer::Nothing));
        // It connects again at once, and finds a member.
        assert_eq!(met.unwrap_err(), ExchangeError::Transport);
        assert!(back.trusts(LOST) && owner.trusts(LOST));
        assert_eq!(owner.stored_head(), id(again.last().unwrap()));
        let (at_owner, at_back) = run_with(contents, &mut owner, &mut back);
        assert!(at_owner.is_ok() && at_back.is_ok());
    }

    // It can be that the owner cannot follow. Then the device is still not told anything false.
    for contents in [Contents::History, Contents::WithRemovals] {
        let mut owner = Device::new(OWNER, &gone);
        owner
            .store()
            .append(&[join(removal, OWNER, 9, false)])
            .unwrap();
        let mut back = Device::new(LOST, &again);
        let (said, met) = told(&owner, &back, removal, contents);
        assert_eq!(said, Ok(Answer::NoEffect));
        let error = met.unwrap_err();
        assert_eq!(
            error == ExchangeError::NothingNew,
            contents == Contents::WithRemovals
        );
        assert!(back.trusts(LOST) && !owner.trusts(LOST));
        assert_eq!(owner.store().revisions().unwrap().len(), gone.len() + 1);
    }
}

/// Whatever the removed device says of itself, a member which tells it so keeps nothing of it.
#[test]
fn a_removed_device_cannot_bring_in_anything_when_it_is_told() {
    let _serial = serial();
    let base = with(pair(), |head| join(head, OWNER, LOST, true));
    let removal = remove(base.last().unwrap(), OWNER, LOST);
    let owner = Device::new(OWNER, &[&base[..], from_ref(&removal)].concat());
    let mut own_changes = with(base.clone(), |head| join(head, LOST, 9, true));
    own_changes = with(own_changes, |head| remove(head, 9, LOST));
    own_changes = with(own_changes, |head| join(head, 9, LOST, true));
    // For itself it has removed the owner before that. Everybody else can still tell it.
    let revenge = with(base.clone(), |head| remove(head, LOST, OWNER));
    for (changes, answer) in [(revenge, Answer::NoEffect), (own_changes, Answer::Stored)] {
        let mut lost = Device::new(LOST, &changes);
        let (said, _) = told(&owner, &lost, &removal, Contents::WithRemovals);
        assert_eq!(said, Ok(answer));
        assert_eq!(lost.trusts(LOST), answer == Answer::NoEffect);
        let store = owner.shared().lock().unwrap();
        assert_eq!(store.head(), Ok(id(&removal)));
        assert_eq!(store.revisions().unwrap().len(), base.len() + 1);
    }
}

/// Each has heard that the other one was removed. Neither takes the talk of the other one for an answer.
#[test]
fn two_devices_which_both_only_tell_do_not_count_as_told() {
    let _serial = serial();
    let base = with(pair(), |head| join(head, OWNER, 4, true));
    let last = base.last().unwrap();
    let without_peer = remove(last, OWNER, PEER);
    let without_owner = remove(last, 4, OWNER);
    let mut owner = Device::new(OWNER, &[&base[..], from_ref(&without_peer)].concat());
    let mut peer = Device::new(PEER, &[&base[..], from_ref(&without_owner)].concat());
    let answers = both_tell((&owner, &without_peer), (&peer, &without_owner));
    assert_eq!(answers, [Answer::Nothing; 2]);
    // The owner has learned that a member which it trusts has removed it.
    assert!(!owner.trusts(OWNER));
    // Or neither can judge what the other one says.
    let far = |seed| with(base.clone(), |head| join(head, OWNER, seed, false));
    let ours = with(far(5), |head| remove(head, OWNER, PEER));
    let theirs = with(far(6), |head| remove(head, 4, OWNER));
    let owner_too = Device::new(OWNER, &ours);
    let peer_too = Device::new(PEER, &theirs);
    let (ours, theirs) = (ours.last().unwrap(), theirs.last().unwrap());
    let answers = both_tell((&owner_too, ours), (&peer_too, theirs));
    assert_eq!(answers, [Answer::Nothing; 2]);
    // That was signed by the owner before, so the peer learns the same if it was not gone already.
    let all = Contents::WithRemovals;
    peer.store().append(from_ref(&without_peer)).unwrap();
    assert!(peer.trusts(PEER));
    assert!(told(&peer, &owner, &without_owner, all).0.is_ok());
}

/// The removed device knows of a removal on another branch which the owner has not heard of: its own.
#[test]
fn whoever_tells_can_hear_that_it_was_removed_itself_on_another_branch() {
    let _serial = serial();
    let base = with(pair(), |head| join(head, OWNER, 4, true));
    let base = with(base, |head| join(head, OWNER, LOST, false));
    let last = base.last().unwrap();
    let removal = remove(last, OWNER, LOST);
    let mut owner = Device::new(OWNER, &[&base[..], from_ref(&removal)].concat());
    let mut lost = Device::new(LOST, &with(base.clone(), |head| join(head, PEER, 9, false)));
    lost.store().append(&[remove(last, 4, OWNER)]).unwrap();
    assert!(lost.trusts(LOST) && !lost.trusts(OWNER));
    let ends = Contents::WithRemovals;
    let (said, _) = told(&owner, &lost, &removal, ends);
    assert_ne!(said, Ok(Answer::Stored));
    assert!(!owner.trusts(OWNER) && !owner.trusts(LOST));
    assert_eq!(owner.stored_head(), id(&removal));
    assert!(!owner.trusts(OWNER));
}

/// The lost device has removed the owner, and was removed by it, while they were apart. A friend goes on
/// telling the owner so. The owner has paired the device again.
#[test]
fn the_revenge_of_a_device_puts_nobody_out_who_has_paired_it_again() {
    let _serial = serial();
    let base = with(pair(), |head| join(head, OWNER, 4, false));
    let base = with(base, |head| join(head, OWNER, LOST, true));
    let revenge = remove(base.last().unwrap(), LOST, OWNER);
    let gone = with(base.clone(), |head| remove(head, OWNER, LOST));
    let again = with(gone.clone(), |head| join(head, OWNER, LOST, true));
    let mut friend = Device::new(PEER, &[&base[..], from_ref(&revenge)].concat());
    assert_eq!(
        friend.store().dismissed(),
        Ok(vec![(key(OWNER), revenge.clone())])
    );
    for own in [&gone, &again] {
        let mut owner = Device::new(OWNER, own);
        for contents in [Contents::History, Contents::WithRemovals] {
            let friend = Device::new(PEER, &[&base[..], from_ref(&revenge)].concat());
            told(&friend, &owner, &revenge, contents).1.unwrap_err();
            assert!(owner.trusts(OWNER));
            assert_eq!(owner.stored_head(), id(own.last().unwrap()));
            assert!(owner.trusts(OWNER));
        }
        // Nor by the ordinary way.
        let mut friend = Device::new(PEER, &[&base[..], from_ref(&revenge)].concat());
        let _ = run_with(Contents::WithRemovals, &mut friend, &mut owner);
        assert!(owner.trusts(OWNER));
    }
}

/// Any member can repeat what everybody has seen, together with something wrong.
#[test]
fn an_old_removal_does_not_say_that_this_device_was_removed() {
    let _serial = serial();
    let base = with(pair(), |head| join(head, OWNER, 4, false));
    let base = with(base, |head| join(head, OWNER, 5, false));
    let base = with(base, |head| remove(head, OWNER, 5));
    let base = with(base, |head| join(head, OWNER, LOST, false));
    let base = with(base, |head| remove(head, OWNER, LOST));
    let base = with(base, |head| join(head, OWNER, LOST, false));
    let junk = join(base.last().unwrap(), 4, 9, false);
    // These are of the time before the device was paired, and it does not know them.
    let elsewhere = with(pair(), |head| join(head, OWNER, 7, false));
    let elsewhere = with(elsewhere, |head| join(head, OWNER, 6, false));
    let elsewhere = with(elsewhere, |head| remove(head, OWNER, 6));
    // This one is of the device itself, on another way, and older than its membership.
    let earlier = with(pair(), |head| join(head, OWNER, 7, false));
    let earlier = with(earlier, |head| join(head, OWNER, LOST, false));
    let earlier = with(earlier, |head| remove(head, OWNER, LOST));
    let mut member = Device::new(LOST, &base);
    let mut refuses = |history: &[Revision], claimed: Option<&Revision>| {
        let error = shown(&member, 4, (history, &[]), claimed);
        assert!(member.trusts(LOST));
        assert_eq!(error, ExchangeError::InvalidHistory);
    };
    for old in [&base[3..5], &base[5..7], &elsewhere[3..]] {
        let with_junk = [old, from_ref(&junk)].concat();
        refuses(&with_junk, None);
        refuses(&with_junk, old.last());
    }
    refuses(&elsewhere[3..], None);
    refuses(&earlier[3..], None);
    // A real one, but not as a device shows it which has only that to tell.
    let missed = join(base.last().unwrap(), OWNER, 7, false);
    let missed = join(&missed, OWNER, 8, false);
    let real = [missed.clone(), remove(&missed, OWNER, LOST)];
    let with_junk = [&real[..], from_ref(&junk)].concat();
    refuses(&with_junk, real.last());
    refuses(&real, Some(&junk));
    refuses(&real[1..], None);
    let error = shown(&member, 4, (&real, &[]), None);
    assert_eq!(error, ExchangeError::Removed);
}

/// The signer of these is a member and may remove others, but it signed them in an earlier membership.
#[test]
fn a_removal_of_an_earlier_membership_of_its_signer_does_not_say_that_either() {
    let _serial = serial();
    let base = with(pair(), |head| join(head, OWNER, 4, true));
    let base = with(base, |head| join(head, OWNER, LOST, false));
    let mut elsewhere = vec![join(base.last().unwrap(), OWNER, 5, false)];
    elsewhere = with(elsewhere, |head| join(head, OWNER, 6, false));
    let lower = [elsewhere[1].clone(), remove(&elsewhere[1], 4, LOST)];
    elsewhere = with(elsewhere, |head| remove(head, OWNER, 6));
    elsewhere = with(elsewhere, |head| join(head, OWNER, 6, false));
    elsewhere = with(elsewhere, |head| remove(head, 4, LOST));
    let mut again = with(base.clone(), |head| join(head, OWNER, 7, false));
    again = with(again, |head| remove(head, OWNER, 7));
    again = with(again, |head| remove(head, OWNER, 4));
    again = with(again, |head| join(head, OWNER, 4, true));
    let junk = join(elsewhere.last().unwrap(), 5, 9, false);
    let mut member = Device::new(LOST, &again);
    let refused = ExchangeError::InvalidHistory;
    // Older than the present membership of the signer.
    assert_eq!(shown(&member, 4, (&lower, &[]), None), refused);
    // Known already, and without effect.
    member.store().append(&elsewhere).unwrap();
    let known = (&elsewhere[3..], from_ref(&junk));
    assert_eq!(shown(&member, 4, known, None), refused);
    assert!(member.trusts(LOST) && member.trusts(4));
}

/// The lost device has removed the owner on a branch, then left by itself, and was paired again. What it did
/// before belongs to its earlier membership.
#[test]
fn a_removal_by_a_device_which_has_left_and_come_back_puts_nobody_out() {
    let _serial = serial();
    let base = with(pair(), |head| join(head, OWNER, LOST, true));
    let last = base.last().unwrap();
    let notice = leaves(LOST, last, last);
    let revenge = remove(last, LOST, OWNER);
    let gone = with(base.clone(), |head| {
        remove_with(head, OWNER, LOST, notice.clone())
    });
    let again = with(gone, |head| join(head, OWNER, LOST, true));
    for contents in [Contents::History, Contents::WithRemovals] {
        let friend = Device::new(PEER, &[&base[..], from_ref(&revenge)].concat());
        let mut owner = Device::new(OWNER, &again);
        told(&friend, &owner, &revenge, contents).1.unwrap_err();
        assert!(owner.trusts(OWNER) && owner.trusts(LOST));
        assert_eq!(owner.stored_head(), id(again.last().unwrap()));
        assert!(owner.trusts(OWNER) && owner.trusts(LOST));
    }
}
