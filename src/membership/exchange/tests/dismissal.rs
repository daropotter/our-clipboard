//! A removed device which comes back learns that, and nothing else.
use super::*;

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
/// The lost device meets the owner as always, and the owner tells it. Returns what each has made of it.
fn told(
    lost: &mut Device,
    removal: &Revision,
    contents: Contents,
) -> (Result<bool>, Result<Agreement>) {
    let (mut from_owner, mut to_lost) = io::pipe().unwrap();
    let (mut from_lost, mut to_owner) = io::pipe().unwrap();
    let store = lost.shared();
    thread::scope(|scope| {
        let owner = scope.spawn(move || {
            let ends = ((group(), key(OWNER)), &key(LOST));
            dismiss(ends, removal, contents, &mut from_lost, &mut to_lost)
        });
        let own = introduction(LOST);
        let (input, output) = (&mut from_owner, &mut to_owner);
        let met = meet_with(store, &key(OWNER), own, contents, input, output);
        drop((from_owner, to_owner));
        (owner.join().unwrap(), met)
    })
}

#[test]
fn a_removed_device_stores_its_removal_and_nothing_else() {
    let _serial = serial();
    for contents in [Contents::History, Contents::WithRemovals] {
        let story = story(0);
        let mut lost = Device::new(LOST, &story.known);
        let (said, met) = told(&mut lost, &story.removal, contents);
        assert_eq!(said, Ok(true));
        assert_eq!(met.unwrap_err(), ExchangeError::NotAMember);
        assert_eq!(lost.stored_head(), id(&story.removal));
        assert_eq!(
            lost.store().revisions().unwrap().len(),
            story.known.len() + 1
        );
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
        let (said, met) = told(&mut lost, &story.removal, contents);
        assert_eq!(said, Ok(false));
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
    let mut lost = Device::new(LOST, &with(base, |head| join(head, LOST, 9, false)));
    let (said, met) = told(&mut lost, &removal, Contents::WithRemovals);
    assert_eq!(said, Ok(true));
    assert!(met.is_err());
    assert!(!lost.trusts(LOST));
}

/// Who may not remove it here cannot make it believe that it is out.
#[test]
fn only_a_removal_by_who_may_do_that_is_believed() {
    let _serial = serial();
    let base = with(pair(), |head| join(head, OWNER, LOST, false));
    let base = with(base, |head| join(head, OWNER, 4, false));
    let unknown = join(base.last().unwrap(), OWNER, 5, false);
    let mut forged = remove(&unknown, PEER, LOST).to_wire();
    *forged.last_mut().unwrap() ^= 1;
    for (what, revision, removed) in [
        ("by a manager", remove(&unknown, PEER, LOST), true),
        ("by another member", remove(&unknown, 4, LOST), false),
        ("by nobody here", remove(&unknown, 5, LOST), false),
        ("of another device", remove(&unknown, PEER, 4), false),
        ("forged", Revision::from_wire(&forged).unwrap(), false),
        ("no removal", join(&unknown, OWNER, 6, false), false),
    ] {
        let mut lost = Device::new(LOST, &base);
        let (_, met) = told(&mut lost, &revision, Contents::WithRemovals);
        let error = met.unwrap_err();
        assert_eq!(error == ExchangeError::Removed, removed, "{what}");
        assert!(removed || error == ExchangeError::InvalidHistory, "{what}");
        assert!(lost.trusts(LOST));
    }
}

/// The connection is only for telling: it neither says that there is more nor anything of the session.
#[test]
fn whoever_tells_shows_only_the_removal() {
    let _serial = serial();
    let Story {
        known,
        removal,
        later,
        ..
    } = story(0);
    let ends = ((group(), key(OWNER)), &key(LOST));
    // The lost device claims everything it could to get more.
    let mut claim = hello(LOST, &later);
    claim.height = 0;
    let script = [
        claim.to_wire(),
        batch(&known),
        batch(&[]),
        notices_message(&[]),
        message(REFUSED),
    ]
    .concat();
    let mut sent = Vec::new();
    let all = Contents::WithRemovals;
    dismiss(ends, &removal, all, &mut &script[..], &mut sent).unwrap();
    let mut sent = &sent[..];
    let said = GroupHello::receive(&mut sent).unwrap();
    assert_eq!(
        (said.head, said.height),
        (id(&removal), removal.body().height)
    );
    assert_eq!(said.from.watermark, 0);
    assert_eq!(receive_revisions(&mut sent), Ok(vec![removal.clone()]));
    assert_eq!(receive_revisions(&mut sent), Ok(vec![]));
    assert_eq!(receive_notices(&mut sent), Ok(vec![]));
    assert_eq!(sent.len(), 5 + 1 + 32 + 32);
    assert_eq!(&sent[6..38], id(&removal).0);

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
            notices_message(&[]),
        ]
        .concat();
        let result = dismiss(ends, &removal, all, &mut &script[..], &mut sent);
        assert_eq!(result, Err(error));
        assert_eq!(sent.len(), HELLO_BYTES);
    }
}
