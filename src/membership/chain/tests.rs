use super::*;
use Rejection as R;

const ANY: ChainPolicy = ChainPolicy {
    join_grants: JoinGrants::Any,
};
const HELD: ChainPolicy = ChainPolicy {
    join_grants: JoinGrants::HeldByApprover,
};
const BOTH: u8 = 3;
const ADD: u8 = 1;
const REMOVE: u8 = 2;
const NONE: u8 = 0;

fn device(seed: u8) -> DeviceIdentity {
    DeviceIdentity::from_test_seed(seed)
}
fn key(seed: u8) -> [u8; 32] {
    device(seed).public_key()
}
fn keys(seeds: &[u8]) -> BTreeSet<[u8; 32]> {
    seeds.iter().map(|seed| key(*seed)).collect()
}
fn member(seed: u8, rights: u8) -> Member {
    Member {
        key: key(seed),
        rights: Rights::from_wire(rights).unwrap(),
        label: format!("device {seed}"),
    }
}
fn signers(seeds: &[u8]) -> Vec<[u8; 32]> {
    keys(seeds).into_iter().collect()
}
/// Signs with whichever test devices the body names.
fn sign(body: RevisionBody) -> Revision {
    let signatures = body
        .signers
        .iter()
        .map(|wanted| {
            let identity = (1..=12)
                .map(device)
                .find(|identity| identity.public_key() == *wanted)
                .unwrap();
            body.sign(&identity).unwrap()
        })
        .collect();
    Revision::assemble(body, signatures).unwrap()
}
fn genesis_of(entropy: u8) -> Revision {
    sign(RevisionBody {
        kind: RevisionKind::Genesis,
        group: None,
        height: 0,
        parents: vec![],
        entropy: Some([entropy; 32]),
        pairing_request: [0; 16],
        pairing_binding: [0; 32],
        name: "Home".into(),
        aliases: vec![],
        members: vec![member(1, BOTH)],
        leave_notices: vec![],
        signers: signers(&[1]),
    })
}
fn genesis() -> Revision {
    genesis_of(7)
}
fn id(revision: &Revision) -> RevisionId {
    revision.body().id().unwrap()
}
fn group() -> GroupId {
    genesis().body().group_id().unwrap()
}
/// The parent's content as an unfinished child of the given kind.
fn child(parent: &Revision, kind: RevisionKind) -> RevisionBody {
    let parent_body = parent.body();
    RevisionBody {
        kind,
        group: Some(parent_body.group_id().unwrap()),
        height: parent_body.height + 1,
        parents: vec![id(parent)],
        entropy: None,
        pairing_request: [0; 16],
        pairing_binding: [0; 32],
        leave_notices: vec![],
        signers: vec![],
        ..parent_body.clone()
    }
}
fn join_body(parent: &Revision, by: u8, new: u8, rights: u8) -> RevisionBody {
    let mut body = child(parent, RevisionKind::Join);
    body.members.push(member(new, rights));
    body.members.sort_by_key(|member| member.key);
    body.members.dedup_by_key(|member| member.key);
    body.signers = signers(&[by, new]);
    body
}
fn remove_body(parent: &Revision, by: u8, gone: u8) -> RevisionBody {
    let mut body = child(parent, RevisionKind::Remove);
    body.members.retain(|member| member.key != key(gone));
    body.signers = signers(&[by]);
    body
}
fn join(parent: &Revision, by: u8, new: u8, rights: u8) -> Revision {
    sign(join_body(parent, by, new, rights))
}
fn remove(parent: &Revision, by: u8, gone: u8) -> Revision {
    sign(remove_body(parent, by, gone))
}
fn evaluate(revisions: &[Revision]) -> Chain<'_> {
    Chain::evaluate(group(), revisions, ANY).unwrap()
}
/// What a device standing at `head` trusts if everything arrives there at once.
fn trusted(chain: &Chain<'_>, head: RevisionId) -> BTreeSet<[u8; 32]> {
    chain.trusted_members(head, &chain.revoke(head, head, &Revoked::default()))
}
fn may_exchange(
    chain: &Chain<'_>,
    own_head: RevisionId,
    own: &[u8; 32],
    peer_head: RevisionId,
    peer: &[u8; 32],
) -> bool {
    let revoked = chain.revoke(own_head, own_head, &Revoked::default());
    chain.may_exchange((own_head, own), (peer_head, peer), &revoked)
}
fn conflict<'a>(chain: &'a Chain<'_>) -> (&'a [RevisionId], RevisionId) {
    match chain.status() {
        Status::Conflict {
            heads,
            common_ancestor,
        } => (heads, common_ancestor),
        other => panic!("no conflict: {other:?}"),
    }
}
fn ascending(revisions: &[&Revision]) -> Vec<RevisionId> {
    let mut ids: Vec<_> = revisions.iter().map(|revision| id(revision)).collect();
    ids.sort();
    ids
}

/// Genesis (1: both), then 2 (may add), 3 (may remove) and 4 (no right) join.
fn base() -> Vec<Revision> {
    let mut history = vec![genesis()];
    for (new, rights) in [(2, ADD), (3, REMOVE), (4, NONE)] {
        let next = join(history.last().unwrap(), 1, new, rights);
        history.push(next);
    }
    history
}

#[test]
fn allowed_changes_extend_the_history() {
    let history = base();
    let head = history.last().unwrap();
    let paired = sign(RevisionBody {
        pairing_request: [8; 16],
        pairing_binding: [9; 32],
        ..join_body(head, 1, 5, BOTH)
    });
    let with_notice = sign(RevisionBody {
        leave_notices: vec![LeaveNotice {
            group: group(),
            device: key(4),
            admitted_at: id(head),
            last_head: id(head),
            signature: [0; 64],
        }],
        ..remove_body(head, 3, 4)
    });
    for allowed in [
        join(head, 1, 5, NONE),
        join(head, 2, 5, NONE),
        join(head, 2, 5, ADD),
        remove(head, 1, 2),
        remove(head, 3, 1),
        paired,
        with_notice,
    ] {
        for policy in [ANY, HELD] {
            let mut set = history.clone();
            set.push(allowed.clone());
            let chain = Chain::evaluate(group(), &set, policy).unwrap();
            assert_eq!(chain.rejection(id(&allowed)), None, "{allowed:?}");
            assert_eq!(chain.status(), Status::Head(id(&allowed)));
        }
    }
}

#[test]
fn every_refusal_has_its_reason() {
    let history = base();
    let head = history.last().unwrap();
    let edited = |mut body: RevisionBody, change: &dyn Fn(&mut RevisionBody)| {
        change(&mut body);
        sign(body)
    };
    let new_join = || join_body(head, 1, 5, NONE);
    let new_remove = || remove_body(head, 1, 4);
    let relabel = |body: &mut RevisionBody| {
        let kept = body.members.iter_mut().find(|m| m.key == key(2)).unwrap();
        kept.label = "other".into();
    };
    let promote = |body: &mut RevisionBody| {
        let kept = body.members.iter_mut().find(|m| m.key == key(2)).unwrap();
        kept.rights = Rights::from_wire(BOTH).unwrap();
    };
    let drop_4 = |body: &mut RevisionBody| body.members.retain(|m| m.key != key(4));
    let add_6 = |body: &mut RevisionBody| {
        body.members.push(member(6, NONE));
        body.members.sort_by_key(|m| m.key);
    };
    let cases = [
        (edited(new_join(), &|b| b.height += 1), R::WrongHeight),
        (edited(new_remove(), &|b| b.height -= 1), R::WrongHeight),
        (
            edited(new_join(), &|b| b.name = "Work".into()),
            R::GroupDetailsChanged,
        ),
        (
            edited(new_remove(), &|b| b.aliases = vec![GroupId([1; 32])]),
            R::GroupDetailsChanged,
        ),
        (edited(new_join(), &relabel), R::MemberAltered),
        (edited(new_join(), &promote), R::MemberAltered),
        (edited(new_remove(), &promote), R::MemberAltered),
        (edited(new_join(), &add_6), R::WrongMemberChange),
        (edited(new_join(), &drop_4), R::WrongMemberChange),
        // A join of a device which is a member already adds nothing.
        (
            edited(join_body(head, 1, 4, NONE), &|_| {}),
            R::WrongMemberChange,
        ),
        (edited(new_remove(), &add_6), R::WrongMemberChange),
        (
            edited(new_remove(), &|b| b.members.retain(|m| m.key != key(2))),
            R::WrongMemberChange,
        ),
        (
            edited(new_remove(), &|b| b.members = head.body().members.clone()),
            R::WrongMemberChange,
        ),
        (
            edited(new_join(), &|b| b.signers = signers(&[1])),
            R::WrongSigners,
        ),
        (
            edited(new_join(), &|b| b.signers = signers(&[5])),
            R::WrongSigners,
        ),
        // The new device has not consented.
        (
            edited(new_join(), &|b| b.signers = signers(&[1, 2])),
            R::WrongSigners,
        ),
        (
            edited(new_remove(), &|b| b.signers = signers(&[1, 3])),
            R::WrongSigners,
        ),
        // The removed device signs, alone or with an allowed member.
        (remove(head, 3, 3), R::WrongSigners),
        (
            edited(new_remove(), &|b| b.signers = signers(&[1, 4])),
            R::WrongSigners,
        ),
        (join(head, 9, 5, NONE), R::SignerNotAMember),
        (remove(head, 9, 4), R::SignerNotAMember),
        (join(head, 3, 5, NONE), R::SignerLacksRight),
        (join(head, 4, 5, NONE), R::SignerLacksRight),
        (remove(head, 2, 4), R::SignerLacksRight),
        (remove(head, 4, 2), R::SignerLacksRight),
        (
            edited(new_remove(), &|b| b.pairing_request = [1; 16]),
            R::UnexpectedPairing,
        ),
        (
            edited(new_remove(), &|b| b.pairing_binding = [1; 32]),
            R::UnexpectedPairing,
        ),
        (
            sign(RevisionBody {
                signers: signers(&[1]),
                ..child(head, RevisionKind::ChangeRights)
            }),
            R::UnsupportedKind,
        ),
        (
            sign(RevisionBody {
                group: Some(GroupId([1; 32])),
                ..new_join()
            }),
            R::ForeignGroup,
        ),
        (genesis_of(8), R::ForeignGroup),
    ];
    for (refused, reason) in cases {
        let mut set = history.clone();
        set.push(refused.clone());
        let chain = evaluate(&set);
        assert_eq!(chain.rejection(id(&refused)), Some(reason), "{refused:?}");
        assert_eq!(chain.status(), Status::Head(id(head)));
        assert!(chain.revision(id(&refused)).is_none());
    }
}

#[test]
fn merge_and_resolve_are_refused_and_do_not_end_a_fork() {
    let history = base();
    let head = history.last().unwrap();
    let left = join(head, 1, 5, NONE);
    let right = join(head, 1, 6, NONE);
    for kind in [RevisionKind::Merge, RevisionKind::Resolve] {
        let mut parents = vec![id(&left), id(&right)];
        parents.sort();
        let both = sign(RevisionBody {
            parents,
            signers: signers(&[1]),
            ..child(&left, kind)
        });
        let after = join(&both, 1, 7, NONE);
        let mut set = history.clone();
        set.extend([left.clone(), right.clone(), both.clone(), after.clone()]);
        let chain = evaluate(&set);
        assert_eq!(chain.rejection(id(&both)), Some(R::UnsupportedKind));
        assert_eq!(chain.rejection(id(&after)), Some(R::RejectedParent));
        assert_eq!(conflict(&chain).0, ascending(&[&left, &right]));
    }
}

#[test]
fn a_genesis_with_pairing_fields_founds_nothing() {
    let paired = sign(RevisionBody {
        pairing_request: [1; 16],
        ..genesis().body().clone()
    });
    let joined = join(&paired, 1, 2, NONE);
    let group = paired.body().group_id().unwrap();
    let set = [paired.clone(), joined.clone()];
    let chain = Chain::evaluate(group, &set, ANY).unwrap();
    assert_eq!(chain.rejection(id(&paired)), Some(R::UnexpectedPairing));
    assert_eq!(chain.rejection(id(&joined)), Some(R::RejectedParent));
    assert_eq!(chain.status(), Status::Empty);
}

#[test]
fn the_policy_decides_which_rights_an_approver_may_give() {
    let history = base();
    let head = history.last().unwrap();
    for (rights, held) in [(NONE, true), (ADD, true), (REMOVE, false), (BOTH, false)] {
        let added = join(head, 2, 5, rights);
        let mut set = history.clone();
        set.push(added.clone());
        let chain = Chain::evaluate(group(), &set, ANY).unwrap();
        assert_eq!(chain.rejection(id(&added)), None);
        let chain = Chain::evaluate(group(), &set, HELD).unwrap();
        let expected = (!held).then_some(R::RightsNotGrantable);
        assert_eq!(chain.rejection(id(&added)), expected, "rights {rights}");
    }
}

#[test]
fn authority_is_judged_in_the_parent_and_not_elsewhere() {
    let history = base();
    let head = history.last().unwrap();
    let without_2 = remove(head, 1, 2);
    // Device 2 may no longer add on top of its own removal...
    let after = join(&without_2, 2, 5, NONE);
    // ...but a change on the old parent is valid there, and is therefore a fork.
    let before = join(head, 2, 5, NONE);
    let mut set = history.clone();
    set.extend([without_2.clone(), after.clone(), before.clone()]);
    let chain = evaluate(&set);
    assert_eq!(chain.rejection(id(&after)), Some(R::SignerNotAMember));
    assert_eq!(
        conflict(&chain),
        (&ascending(&[&without_2, &before])[..], id(head))
    );
}

#[test]
fn a_bad_signature_refuses_a_revision_unless_a_good_copy_exists() {
    let history = base();
    let good = join(history.last().unwrap(), 1, 5, NONE);
    let mut wire = good.to_wire();
    *wire.last_mut().unwrap() ^= 1;
    let bad = Revision::from_wire(&wire).unwrap();
    let after = join(&good, 1, 6, NONE);

    let mut set = history.clone();
    set.extend([bad.clone(), after.clone()]);
    let chain = evaluate(&set);
    assert_eq!(chain.rejection(id(&good)), Some(R::InvalidSignature));
    assert_eq!(chain.rejection(id(&after)), Some(R::RejectedParent));

    for copies in [[bad.clone(), good.clone()], [good.clone(), bad.clone()]] {
        let mut set = history.clone();
        set.extend(copies);
        set.push(after.clone());
        let chain = evaluate(&set);
        assert_eq!(chain.rejection(id(&good)), None);
        assert_eq!(chain.status(), Status::Head(id(&after)));
    }
}

#[test]
fn an_absent_parent_is_asked_for_and_never_assumed() {
    let history = base();
    let gap = join(history.last().unwrap(), 1, 5, NONE);
    let next = join(&gap, 1, 6, NONE);
    let last = join(&next, 1, 7, NONE);
    let mut set = history.clone();
    set.extend([last.clone(), next.clone()]);
    let chain = evaluate(&set);
    assert_eq!(chain.status(), Status::Head(id(history.last().unwrap())));
    assert_eq!(*chain.missing(), BTreeSet::from([id(&gap)]));
    assert_eq!(*chain.pending(), BTreeSet::from([id(&next), id(&last)]));
    assert_eq!(chain.rejection(id(&next)), None);

    set.push(gap);
    let chain = evaluate(&set);
    assert_eq!(chain.status(), Status::Head(id(&last)));
    assert!(chain.missing().is_empty() && chain.pending().is_empty());
}

#[test]
fn a_set_without_the_trusted_genesis_has_no_head() {
    assert_eq!(evaluate(&[]).status(), Status::Empty);
    let foreign = [genesis_of(8)];
    assert_eq!(evaluate(&foreign).status(), Status::Empty);
    let orphan = [join(&genesis(), 1, 2, NONE)];
    let chain = evaluate(&orphan);
    assert_eq!(chain.status(), Status::Empty);
    assert_eq!(*chain.missing(), BTreeSet::from([id(&genesis())]));
}

#[test]
fn two_children_are_a_conflict_whatever_their_length() {
    let history = base();
    let head = history.last().unwrap();
    let left = join(head, 1, 5, NONE);
    let right = join(head, 1, 6, NONE);
    let longer = join(&right, 1, 7, NONE);
    let third = remove(head, 1, 4);
    let mut set = history.clone();
    set.extend([left.clone(), right.clone()]);
    assert_eq!(
        conflict(&evaluate(&set)),
        (&ascending(&[&left, &right])[..], id(head))
    );
    set.extend([longer.clone(), third.clone()]);
    let chain = evaluate(&set);
    assert_eq!(
        conflict(&chain),
        (&ascending(&[&left, &longer, &third])[..], id(head))
    );
    // Nothing is unioned: each head keeps exactly its own list.
    assert_eq!(trusted(&chain, id(&left)).len(), 4); // 4 is removed by `third`
    assert!(!trusted(&chain, id(&left)).contains(&key(6)));
    assert!(!trusted(&chain, id(&longer)).contains(&key(5)));
}

#[test]
fn heads_relate_and_text_crosses_only_between_equal_heads() {
    let history = base();
    let head = history.last().unwrap();
    let older = &history[2];
    let left = join(head, 1, 5, NONE);
    let right = join(head, 1, 6, NONE);
    let mut set = history.clone();
    set.extend([left.clone(), right.clone()]);
    let chain = evaluate(&set);
    let (own, unknown) = (id(&left), RevisionId([1; 32]));
    for (peer, relation) in [
        (own, HeadRelation::Same),
        (id(head), HeadRelation::PeerBehind),
        (id(&right), HeadRelation::Diverged),
        (unknown, HeadRelation::Unknown),
    ] {
        assert_eq!(chain.relation(own, peer), relation);
        assert_eq!(
            may_exchange(&chain, own, &key(1), peer, &key(2)),
            relation == HeadRelation::Same
        );
    }
    assert_eq!(chain.relation(id(older), own), HeadRelation::PeerAhead);
    assert_eq!(chain.relation(unknown, own), HeadRelation::Unknown);
    // Both devices have to be members at that head.
    assert!(!may_exchange(&chain, own, &key(1), own, &key(6)));
    assert!(!may_exchange(&chain, own, &key(6), own, &key(1)));
    assert!(trusted(&chain, unknown).is_empty());
}

#[test]
fn a_removed_member_adding_concurrently_does_not_return() {
    let history = base();
    let head = history.last().unwrap();
    // 1 removes 2 while 2, not knowing, admits 5.
    let removal = remove(head, 1, 2);
    let addition = join(head, 2, 5, NONE);
    let mut set = history.clone();
    set.extend([removal.clone(), addition.clone()]);
    let chain = evaluate(&set);
    conflict(&chain);
    // Where the removal is known, the other branch changes nothing.
    assert_eq!(trusted(&chain, id(&removal)), keys(&[1, 3, 4]));
    // On the other branch the removal applies at once, because 1 may still remove there.
    assert_eq!(trusted(&chain, id(&addition)), keys(&[1, 3, 4, 5]));
    assert!(!may_exchange(
        &chain,
        id(&addition),
        &key(1),
        id(&addition),
        &key(2)
    ));
    assert!(!may_exchange(
        &chain,
        id(&addition),
        &key(2),
        id(&addition),
        &key(1)
    ));
    assert!(may_exchange(
        &chain,
        id(&addition),
        &key(1),
        id(&addition),
        &key(5)
    ));
    // A member which has not moved yet drops the removed device too.
    assert_eq!(trusted(&chain, id(head)), keys(&[1, 3, 4]));
}

#[test]
fn a_known_admission_does_not_make_its_approver_independent() {
    let start = genesis();
    let first = join(&start, 1, 2, BOTH);
    let second = join(&first, 2, 3, BOTH);
    let shared = join(&second, 3, 4, BOTH);
    let removal = remove(&shared, 1, 2);
    let local_removal = remove(&shared, 3, 2);
    let dependent = join(&local_removal, 4, 2, BOTH);
    let independent = join(&local_removal, 1, 2, BOTH);
    let (dependent_head, independent_head) = (id(&dependent), id(&independent));
    let revisions = [
        start,
        first,
        second,
        shared,
        removal,
        local_removal,
        dependent,
        independent,
    ];
    let chain = evaluate(&revisions);

    assert_eq!(trusted(&chain, dependent_head), keys(&[1, 3, 4]));
    assert_eq!(trusted(&chain, independent_head), keys(&[1, 2, 3, 4]));
}

#[test]
fn a_removal_counts_only_if_its_signer_may_remove_here() {
    let history = base();
    let head = history.last().unwrap();
    // 1 and 3 remove each other while separated.
    let no_3 = remove(head, 1, 3);
    let no_1 = remove(head, 3, 1);
    let mut set = history.clone();
    set.extend([no_3.clone(), no_1.clone()]);
    let chain = evaluate(&set);
    assert_eq!(trusted(&chain, id(&no_3)), keys(&[1, 2, 4]));
    assert_eq!(trusted(&chain, id(&no_1)), keys(&[2, 3, 4]));
    assert_eq!(trusted(&chain, id(head)), keys(&[2, 4]));

    // A device already removed cannot remove anyone here with a branch from the old state.
    let without_3 = remove(head, 1, 3);
    let revenge = remove(head, 3, 2);
    let mut set = history.clone();
    set.extend([without_3.clone(), revenge]);
    assert_eq!(trusted(&evaluate(&set), id(&without_3)), keys(&[1, 2, 4]));
}

#[test]
fn replaying_old_revisions_does_not_undo_a_removal() {
    let history = base();
    let head = history.last().unwrap();
    let removal = remove(head, 1, 2);
    let mut set = history.clone();
    set.push(removal.clone());
    set.extend(history.clone()); // every old revision again, including the one admitting 2
    let chain = evaluate(&set);
    assert_eq!(chain.status(), Status::Head(id(&removal)));
    assert_eq!(trusted(&chain, id(&removal)), keys(&[1, 3, 4]));

    // A later, properly signed join brings the device back.
    let again = join(&removal, 1, 2, ADD);
    set.push(again.clone());
    let chain = evaluate(&set);
    assert_eq!(chain.status(), Status::Head(id(&again)));
    assert_eq!(trusted(&chain, id(&again)), keys(&[1, 2, 3, 4]));
}

fn permute<T: Clone>(items: &mut [T], from: usize, visit: &mut dyn FnMut(&[T])) {
    if from == items.len() {
        return visit(items);
    }
    for index in from..items.len() {
        items.swap(from, index);
        permute(items, from + 1, visit);
        items.swap(from, index);
    }
}

/// Everything a caller can learn about a set.
fn snapshot(chain: &Chain<'_>, set: &[Revision]) -> String {
    let each: BTreeMap<_, _> = set
        .iter()
        .map(|revision| {
            let id = id(revision);
            (
                id,
                (
                    chain.revision(id).is_some(),
                    chain.rejection(id),
                    trusted(chain, id),
                ),
            )
        })
        .collect();
    format!(
        "{:?} {:?} {:?} {each:?}",
        chain.status(),
        chain.pending(),
        chain.missing()
    )
}

#[test]
fn every_arrival_order_gives_the_same_verdict() {
    let start = genesis();
    let second = join(&start, 1, 2, BOTH);
    let left = remove(&second, 1, 2);
    let right = join(&second, 2, 3, NONE);
    let refused = join(&second, 9, 4, NONE);
    let orphan = join(&join(&second, 1, 5, NONE), 1, 6, NONE);
    let mut set = vec![start, second, left, right, refused, orphan];
    let expected = snapshot(&evaluate(&set), &set);
    let reference = set.clone();
    let mut orders = 0;
    permute(&mut set, 0, &mut |order| {
        orders += 1;
        assert_eq!(snapshot(&evaluate(order), &reference), expected);
    });
    assert_eq!(orders, 720);
}

/// Deterministic test randomness (xorshift).
struct Random(u64);
impl Random {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % limit
    }
}

/// The reference model keeps only seeds and right bits, and states the rules directly.
#[test]
fn random_histories_match_a_reference_model() {
    let mut outcomes = [0usize; 2];
    for case in 1..=40u64 {
        let mut random = Random(case.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let start = genesis();
        let mut accepted = vec![(start.clone(), BTreeMap::from([(1u8, BOTH)]), None)];
        let mut set = vec![start];
        for _ in 0..24 {
            // Mostly extend recent revisions, so that both chains and forks appear.
            let back = random.below(3).min(accepted.len() as u64 - 1) as usize;
            let (parent, members, _) = &accepted[accepted.len() - 1 - back];
            let by = 1 + random.below(6) as u8;
            let target = 1 + random.below(6) as u8;
            let rights = random.below(4) as u8;
            let holds = |bit: u8| members.get(&by).is_some_and(|held| held & bit != 0);
            let mut after = members.clone();
            let (revision, allowed, removed) = if random.below(3) > 0 {
                let allowed = !members.contains_key(&target) && by != target && holds(ADD);
                if members.contains_key(&target) || by == target {
                    continue; // Such a body is covered by the table above.
                }
                after.insert(target, rights);
                (join(parent, by, target, rights), allowed, None)
            } else {
                if !members.contains_key(&target) || members.len() == 1 {
                    continue;
                }
                let allowed = by != target && holds(REMOVE);
                after.remove(&target);
                let removed = Some((by, target));
                (remove(parent, by, target), allowed, removed)
            };
            if set.iter().any(|known| id(known) == id(&revision)) {
                continue;
            }
            outcomes[usize::from(allowed)] += 1;
            set.push(revision.clone());
            if allowed {
                accepted.push((revision, after, removed));
            }
        }

        let mut shuffled = set.clone();
        for index in (1..shuffled.len()).rev() {
            shuffled.swap(index, random.below(index as u64 + 1) as usize);
        }
        let chain = evaluate(&set);
        assert_eq!(
            snapshot(&chain, &set),
            snapshot(&evaluate(&shuffled), &set),
            "case {case}"
        );
        for revision in &set {
            let expected = accepted.iter().any(|(known, ..)| id(known) == id(revision));
            assert_eq!(
                chain.revision(id(revision)).is_some(),
                expected,
                "case {case}"
            );
        }
        let is_parent = |wanted: RevisionId| {
            accepted
                .iter()
                .any(|(other, ..)| other.body().parents.contains(&wanted))
        };
        let leaves: Vec<_> = accepted
            .iter()
            .map(|(revision, ..)| revision)
            .filter(|revision| !is_parent(id(revision)))
            .collect();
        match chain.status() {
            Status::Head(head) => assert_eq!(vec![head], ascending(&leaves), "case {case}"),
            Status::Conflict { heads, .. } => assert_eq!(heads, ascending(&leaves), "case {case}"),
            Status::Empty => panic!("case {case}"),
        }
        for (own, members, _) in &accepted {
            let mut history = vec![id(own)];
            let mut at = own.body().parents.first().copied();
            while let Some(parent) = at {
                history.push(parent);
                at = accepted
                    .iter()
                    .find(|(known, ..)| id(known) == parent)
                    .and_then(|(known, ..)| known.body().parents.first().copied());
            }
            let mut trusted_seeds: BTreeSet<u8> = members.keys().copied().collect();
            for (other, _, removed) in &accepted {
                // The history is newest first, so this is where the present membership began.
                let ends_here = |gone: &u8| {
                    let began = history.iter().take_while(|at| {
                        let mut known = accepted.iter();
                        let known = known.find(|(known, ..)| id(known) == **at).unwrap();
                        known.1.contains_key(gone)
                    });
                    began
                        .last()
                        .is_some_and(|began| chain.is_ancestor(*began, id(other)))
                };
                if let Some((by, gone)) = removed
                    && !history.contains(&id(other))
                    && ends_here(gone)
                    && members.get(by).is_some_and(|held| held & REMOVE != 0)
                {
                    trusted_seeds.remove(gone);
                }
            }
            let expected: BTreeSet<_> = trusted_seeds.into_iter().map(key).collect();
            assert_eq!(trusted(&chain, id(own)), expected, "case {case}");
        }
    }
    assert!(outcomes.iter().all(|count| *count > 50), "{outcomes:?}");
}

#[test]
fn work_is_bounded_by_count_and_bytes() {
    let start = genesis();
    let full = vec![start.clone(); MAX_CHAIN_REVISIONS];
    assert_eq!(evaluate(&full).status(), Status::Head(id(&start)));
    let over = vec![start; MAX_CHAIN_REVISIONS + 1];
    assert_eq!(
        Chain::evaluate(group(), &over, ANY).err(),
        Some(ChainError::TooManyRevisions)
    );

    // Near the largest revision, so that the byte limit is reached before the count limit.
    let mut body = genesis().body().clone();
    body.kind = RevisionKind::Join;
    body.group = Some(group());
    body.entropy = None;
    body.height = 1;
    body.parents = vec![RevisionId([1; 32])];
    body.members = (1..=MAX_MEMBERS as u8)
        .map(|index| Member {
            key: [index; 32],
            rights: Rights::default(),
            label: "x".repeat(MAX_LABEL_BYTES),
        })
        .collect();
    body.leave_notices = (1..=MAX_LEAVE_NOTICES as u8)
        .map(|index| LeaveNotice {
            group: group(),
            device: [index; 32],
            admitted_at: RevisionId([1; 32]),
            last_head: RevisionId([1; 32]),
            signature: [0; 64],
        })
        .collect();
    let large = sign(body);
    let fits = MAX_CHAIN_BYTES / large.to_wire().len();
    assert!(fits < MAX_CHAIN_REVISIONS);
    let mut set = vec![large; fits];
    assert!(Chain::evaluate(group(), &set, ANY).is_ok());
    set.push(set[0].clone());
    assert_eq!(
        Chain::evaluate(group(), &set, ANY).err(),
        Some(ChainError::TooLarge)
    );
}

/// One version up to the last join, and another one for the rest.
#[test]
fn a_history_at_the_revision_limit_is_evaluated() {
    let mut set = vec![genesis()];
    while set.len() as u64 <= MAX_JOIN_HEIGHT {
        let last = set.last().unwrap();
        let next = if set.len() % 2 == 1 {
            join(last, 1, 2, NONE)
        } else {
            remove(last, 1, 2)
        };
        set.push(next);
    }
    let head = id(set.last().unwrap());
    let start = set[0].clone();
    assert_eq!(evaluate(&set).status(), Status::Head(head));
    let mut tip = start.clone();
    while set.len() < MAX_CHAIN_REVISIONS {
        tip = match tip.body().members.len() {
            1 => join(&tip, 1, 3, NONE),
            _ => remove(&tip, 1, 3),
        };
        set.push(tip.clone());
    }
    let chain = evaluate(&set);
    assert!(chain.is_ancestor(id(&start), head));
    let Status::Conflict { heads, .. } = chain.status() else {
        panic!("one head");
    };
    assert!(heads.contains(&head) && heads.contains(&id(&tip)));
}

/// Every member judges alike when a history takes no more devices. Whoever is in it can still be removed.
#[test]
fn a_join_has_to_come_in_time() {
    let head = &base()[3];
    let verdict = |height: u64, mut child: RevisionBody| {
        let mut parent = head.body().clone();
        (parent.height, child.height) = (height - 1, height);
        judge(&child, &parent, HELD).map(|_| ())
    };
    let late = Err(Rejection::TooLateToJoin);
    for (height, join) in [
        (MAX_JOIN_HEIGHT - 1, Ok(())),
        (MAX_JOIN_HEIGHT, Ok(())),
        (MAX_JOIN_HEIGHT + 1, late),
        (u64::MAX, late),
    ] {
        assert_eq!(
            verdict(height, join_body(head, 1, 5, NONE)),
            join,
            "{height}"
        );
        assert_eq!(verdict(height, remove_body(head, 1, 4)), Ok(()), "{height}");
    }
}

/// Whatever a notice says: they would only take the room which is needed for removals.
#[test]
fn a_change_carries_no_notices_without_need() {
    let head = &base()[3];
    let notice = |seed| LeaveNotice {
        group: group(),
        device: key(seed),
        admitted_at: id(head),
        last_head: id(head),
        signature: [0; 64],
    };
    let mut notices = [notice(4), notice(5)];
    notices.sort_by_key(|notice| notice.device);
    let verdict = |mut body: RevisionBody, count: usize| {
        body.leave_notices = notices[..count].to_vec();
        judge(&body, head.body(), HELD).map(|_| ())
    };
    let unexpected = Err(Rejection::UnexpectedNotice);
    for (count, in_join, in_removal) in [
        (0, Ok(()), Ok(())),
        (1, unexpected, Ok(())),
        (2, unexpected, unexpected),
    ] {
        assert_eq!(verdict(join_body(head, 1, 5, NONE), count), in_join);
        assert_eq!(verdict(remove_body(head, 1, 4), count), in_removal);
    }
}

/// [`Chain::revoke`] as it is meant, without anything remembered.
fn revoke_slowly(chain: &Chain<'_>, from: RevisionId, to: RevisionId, before: &Revoked) -> Revoked {
    let mut revoked = before.clone();
    for removal in chain.ids().filter(|id| chain.removed(*id).is_some()) {
        let (signer, parent) = chain.approver(removal).unwrap();
        let admission = chain.admission(parent, &signer).unwrap();
        let earlier = chain.revision(from).unwrap().height;
        let at = match chain.revision(admission).unwrap().height > earlier {
            true => admission,
            false => from,
        };
        if chain.ends_at(to, removal)
            && chain.is_ancestor(admission, to)
            && chain.admission(at, &signer) == Some(admission)
            && !chain.is_out(at, &signer, before, Some(removal))
        {
            revoked.removals.insert(removal);
        }
    }
    revoked
}
/// On random trees, from each place to those after it, with what was in force there.
#[test]
fn what_is_remembered_changes_no_removal() {
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    let mut below = |bound: usize| random.below(bound as u64) as usize;
    let (mut moved, mut grown) = (0, 0);
    for _ in 0..60 {
        let mut set = vec![genesis()];
        for new in [2, 3, 4] {
            set.push(join(set.last().unwrap(), 1, new, BOTH));
        }
        while set.len() < 36 {
            let parent = &set[set.len() - 1 - below(set.len().min(7))];
            let is_listed = |seed: &u8| find(parent.body(), &key(*seed)).is_some();
            let listed: Vec<u8> = (1..=7).filter(is_listed).collect();
            let (by, who) = (listed[below(listed.len())], 1 + below(7) as u8);
            if by == who {
                continue;
            }
            let next = match is_listed(&who) {
                true => remove(parent, by, who),
                false => join(parent, by, who, BOTH),
            };
            if !set.contains(&next) {
                set.push(next);
            }
        }
        let chain = Chain::evaluate(group(), &set, ANY).unwrap();
        for head in chain.heads.clone() {
            let mut way: Vec<RevisionId> = chain.lineage(head).collect();
            way.reverse();
            let (mut from, mut before) = (way[0], Revoked::default());
            for to in way {
                let revoked = chain.revoke(from, to, &before);
                assert_eq!(revoked, revoke_slowly(&chain, from, to, &before));
                moved += 1;
                grown += usize::from(revoked.len() > before.len());
                if below(3) > 0 {
                    (from, before) = (to, revoked);
                }
                // Somebody leaves, and names a head which is known here or not.
                let gone = key(1 + below(7) as u8);
                if below(4) == 0
                    && let Some(admission) = chain.admission(from, &gone)
                {
                    let last = (below(4) > 0).then(|| id(&set[below(set.len())]));
                    before.left.insert(admission, last);
                }
            }
        }
    }
    assert!(moved > 1_000 && grown > 300, "{moved} {grown}");
}
