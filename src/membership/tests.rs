use super::*;
use crate::events::{EventContext, SessionId, SignedTextEvent};
use MembershipError as E;

// Known answers for device seeds [1; 32] and [2; 32], produced by a separate encoder written from
// the field table (SHA-256 and Ed25519 from OpenSSL). Changing any of them changes the format.
const GENESIS_BODY: &str = "4f434d5201010000000000000000000000000000000000000000000000000000000000000000000000000000000000070707070707070707070707070707070707070707070707070707070707070700000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004486f6d6500018a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c03046465736b00018a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
const GENESIS_SIG: &str = "6045531aa3b82cc9ccabca2b7582d4d26007dfa3c3ceeebdb5728411e5a2c41635cbe2d0755e9882b8cb4cc17946f5ea24116ae690cede0a64a759b588de1308";
const GENESIS_ID: &str = "b4f16665497ae14b7cb73e9eb9af0ede425ee2a4575c688b05fcad0a5b34f272";
const GROUP_ID: &str = "64a83d2519e94f6761c87a197fd3f3401c744fe9f9c46c1c07446723b7c388c1";
const JOIN_BODY: &str = "4f434d52010264a83d2519e94f6761c87a197fd3f3401c744fe9f9c46c1c07446723b7c388c1000000000000000101b4f16665497ae14b7cb73e9eb9af0ede425ee2a4575c688b05fcad0a5b34f272000000000000000000000000000000000000000000000000000000000000000008080808080808080808080808080808090909090909090909090909090909090909090909090909090909090909090904486f6d6500028139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b39400066c6170746f708a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c03046465736b00028139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b3948a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
const JOIN_ID: &str = "3c86bdd5c10be40cedfd1b55731b3f0d831671db23720d19d2e60c8f62e79da1";
const JOIN_SIGS: &str = "fe34a871f1d5537d0bba3638454fc7dd5b18460c10b31db814a79cf6b0ff4fa1dd1e42c72a89b3c865b72c09f04367b40e22b7d0e2b4666c1ff9af04f4df2007b3f108eaf8b2b9a0cceaa261239ea2149cd3874d458fb16961f3e26df6b0d6453eff76268cff5cf9a6a9e1c6e57c64a9a02cf40d7c5df0365764d26a8c0ebe03";
const NOTICE_SIG: &str = "f4bced722f1d224ac34164bae1d729c522ac0fc14e305aab8087c9dd80afddc5ba7d26a396a47b563f0b4cc208c8d165f15eca1d8a44648dc223ffa774b88a0e";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn device(seed: u8) -> DeviceIdentity {
    DeviceIdentity::from_test_seed(seed)
}
fn member(seed: u8, rights: u8, label: &str) -> Member {
    Member {
        key: device(seed).public_key(),
        rights: Rights::from_wire(rights).unwrap(),
        label: label.into(),
    }
}
fn sorted_keys(seeds: &[u8]) -> Vec<[u8; 32]> {
    let mut keys: Vec<_> = seeds
        .iter()
        .map(|seed| device(*seed).public_key())
        .collect();
    keys.sort();
    keys
}
fn genesis() -> RevisionBody {
    RevisionBody {
        kind: RevisionKind::Genesis,
        group: None,
        height: 0,
        parents: vec![],
        entropy: Some([7; 32]),
        pairing_request: [0; 16],
        pairing_binding: [0; 32],
        name: "Home".into(),
        aliases: vec![],
        members: vec![member(1, 3, "desk")],
        leave_notices: vec![],
        signers: sorted_keys(&[1]),
    }
}
fn join() -> RevisionBody {
    let mut members = vec![member(1, 3, "desk"), member(2, 0, "laptop")];
    members.sort_by_key(|member| member.key);
    RevisionBody {
        kind: RevisionKind::Join,
        group: Some(genesis().group_id().unwrap()),
        height: 1,
        parents: vec![genesis().id().unwrap()],
        entropy: None,
        pairing_request: [8; 16],
        pairing_binding: [9; 32],
        members,
        signers: sorted_keys(&[1, 2]),
        ..genesis()
    }
}
fn notice(device: u8) -> LeaveNotice {
    LeaveNotice {
        group: GroupId([4; 32]),
        device: [device; 32],
        admitted_at: RevisionId([5; 32]),
        last_head: RevisionId([6; 32]),
        signature: [device; 64],
    }
}
/// Uses every list, with two entries each, so that order can be attacked.
fn full() -> RevisionBody {
    RevisionBody {
        kind: RevisionKind::Merge,
        height: 5,
        parents: vec![RevisionId([1; 32]), RevisionId([2; 32])],
        aliases: vec![GroupId([1; 32]), GroupId([2; 32])],
        leave_notices: vec![notice(1), notice(2)],
        ..join()
    }
}
/// Signs with whichever of the test devices the body names.
fn signed(body: RevisionBody) -> Revision {
    let signatures = body
        .signers
        .iter()
        .map(|key| {
            let identity = (1..=3)
                .map(device)
                .find(|identity| identity.public_key() == *key)
                .unwrap();
            body.sign(&identity).unwrap()
        })
        .collect();
    Revision::assemble(body, signatures).unwrap()
}

#[test]
fn known_answers_fix_the_bytes_identifiers_and_fingerprint() {
    for (body, bytes, id, signatures) in [
        (genesis(), GENESIS_BODY, GENESIS_ID, GENESIS_SIG),
        (join(), JOIN_BODY, JOIN_ID, JOIN_SIGS),
    ] {
        assert_eq!(hex(&body.to_bytes().unwrap()), bytes);
        assert_eq!(hex(&body.id().unwrap().0), id);
        assert_eq!(hex(&body.group_id().unwrap().0), GROUP_ID);
        assert_eq!(hex(&signed(body).to_wire()), format!("{bytes}{signatures}"));
    }
    assert_eq!(
        genesis().group_id().unwrap().fingerprint(),
        format!("ocgroup-sha256-v1:{GROUP_ID}")
    );
}

#[test]
fn every_kind_round_trips() {
    use RevisionKind::*;
    let one_parent = |kind| RevisionBody { kind, ..join() };
    let resolve = RevisionBody {
        kind: Resolve,
        ..full()
    };
    for body in [
        genesis(),
        one_parent(Join),
        one_parent(Remove),
        one_parent(ChangeRights),
        full(),
        resolve,
    ] {
        let bytes = body.to_bytes().unwrap();
        assert_eq!(RevisionBody::from_bytes(&bytes).unwrap(), body);
        let revision = signed(body);
        let wire = revision.to_wire();
        let decoded = Revision::from_wire(&wire).unwrap();
        assert_eq!(decoded, revision);
        assert_eq!(decoded.to_wire(), wire);
        decoded.verify_signatures().unwrap();
    }
}

#[test]
fn no_altered_byte_is_accepted_as_signed() {
    for body in [genesis(), join(), full()] {
        let wire = signed(body).to_wire();
        for index in 0..wire.len() {
            for mask in [1, 0x80, 0xff] {
                let mut changed = wire.clone();
                changed[index] ^= mask;
                if let Ok(decoded) = Revision::from_wire(&changed) {
                    assert!(decoded.verify_signatures().is_err(), "byte {index}");
                }
            }
        }
    }
}

#[test]
fn truncated_extended_and_mixed_up_encodings_are_rejected() {
    let body = full().to_bytes().unwrap();
    let wire = signed(full()).to_wire();
    for length in 0..wire.len() {
        assert!(Revision::from_wire(&wire[..length]).is_err());
    }
    for length in 0..body.len() {
        assert!(RevisionBody::from_bytes(&body[..length]).is_err());
    }
    assert_eq!(
        Revision::from_wire(&[&wire[..], &[0]].concat()),
        Err(E::InvalidEncoding)
    );
    assert_eq!(
        RevisionBody::from_bytes(&[&body[..], &[0]].concat()),
        Err(E::InvalidEncoding)
    );
    assert!(RevisionBody::from_bytes(&wire).is_err());
    assert!(Revision::from_wire(&body).is_err());
}

#[test]
fn unknown_magic_version_and_kind_are_rejected() {
    let body = genesis().to_bytes().unwrap();
    let with = |index: usize, value: u8| {
        let mut bytes = body.clone();
        bytes[index] = value;
        RevisionBody::from_bytes(&bytes)
    };
    assert_eq!(with(0, b'X'), Err(E::InvalidEncoding));
    for version in [0, 2, 255] {
        assert_eq!(with(4, version), Err(E::UnsupportedVersion));
    }
    for kind in [0, 7, 255] {
        assert_eq!(with(5, kind), Err(E::InvalidEncoding));
    }
}

#[test]
fn every_list_must_be_strictly_ascending() {
    let breakers: [fn(&mut RevisionBody, bool); 5] = [
        |body, repeat| disorder(&mut body.parents, repeat),
        |body, repeat| disorder(&mut body.aliases, repeat),
        |body, repeat| disorder(&mut body.members, repeat),
        |body, repeat| disorder(&mut body.leave_notices, repeat),
        |body, repeat| disorder(&mut body.signers, repeat),
    ];
    for breaker in breakers {
        for repeat in [false, true] {
            let mut body = full();
            breaker(&mut body, repeat);
            assert_eq!(body.to_bytes(), Err(E::InvalidRevision));
            // The decoder refuses the same bytes, not only the encoder.
            assert_eq!(
                RevisionBody::from_bytes(&codec::encode(&body)),
                Err(E::InvalidRevision)
            );
        }
    }
}
fn disorder<T: Clone>(items: &mut [T], repeat: bool) {
    if repeat {
        items[1] = items[0].clone();
    } else {
        items.swap(0, 1);
    }
}

#[test]
fn structural_rules_of_each_kind_are_enforced() {
    let refused = |base: RevisionBody, change: &dyn Fn(&mut RevisionBody)| {
        let mut body = base;
        change(&mut body);
        assert_eq!(body.to_bytes(), Err(E::InvalidRevision), "{body:?}");
        assert!(RevisionBody::from_bytes(&codec::encode(&body)).is_err());
    };
    refused(genesis(), &|b| b.group = Some(GroupId([1; 32])));
    refused(genesis(), &|b| b.height = 1);
    refused(genesis(), &|b| b.parents = vec![RevisionId([1; 32])]);
    refused(genesis(), &|b| b.entropy = None);
    refused(genesis(), &|b| b.aliases = vec![GroupId([1; 32])]);
    refused(genesis(), &|b| b.leave_notices = vec![notice(1)]);
    refused(genesis(), &|b| b.members = join().members);
    refused(genesis(), &|b| b.signers = sorted_keys(&[2]));
    refused(genesis(), &|b| b.signers = sorted_keys(&[1, 2]));
    refused(join(), &|b| b.group = None);
    refused(join(), &|b| b.height = 0);
    refused(join(), &|b| b.parents = vec![]);
    refused(join(), &|b| b.parents = full().parents);
    refused(join(), &|b| b.entropy = Some([1; 32]));
    refused(join(), &|b| b.members = vec![]);
    refused(join(), &|b| b.signers = vec![]);
    refused(join(), &|b| b.signers = sorted_keys(&[1, 2, 3]));
    refused(full(), &|b| b.parents = join().parents);
    refused(full(), &|b| b.aliases = vec![b.group.unwrap()]);

    // These two have no distinct in-memory form of "zero", so they are refused when built.
    for body in [
        RevisionBody {
            group: Some(GroupId([0; 32])),
            ..join()
        },
        RevisionBody {
            entropy: Some([0; 32]),
            ..genesis()
        },
    ] {
        assert_eq!(body.to_bytes(), Err(E::InvalidRevision));
    }
}

#[test]
fn text_must_be_short_utf8_without_control_characters() {
    for text in [
        "a\nb",
        "a\0b",
        "\u{7f}",
        "\u{85}",
        &"x".repeat(65),
        &"ż".repeat(33),
    ] {
        let mut body = genesis();
        body.name = text.into();
        assert_eq!(body.to_bytes(), Err(E::InvalidRevision));
        let mut body = genesis();
        body.members[0].label = text.into();
        assert_eq!(body.to_bytes(), Err(E::InvalidRevision));
    }
    let mut bytes = genesis().to_bytes().unwrap();
    let name = bytes.windows(4).position(|w| w == b"Home").unwrap();
    bytes[name] = 0xff;
    assert_eq!(RevisionBody::from_bytes(&bytes), Err(E::InvalidEncoding));
}

#[test]
fn unknown_right_bits_are_rejected() {
    let mut bytes = genesis().to_bytes().unwrap();
    let label = bytes.windows(4).position(|w| w == b"desk").unwrap();
    for bits in 0..=255u8 {
        bytes[label - 2] = bits;
        assert_eq!(RevisionBody::from_bytes(&bytes).is_ok(), bits < 4);
    }
}

fn numbered<const N: usize>(index: usize) -> [u8; N] {
    let mut value = [0; N];
    value[0] = u8::try_from(index + 1).unwrap();
    value
}
fn largest() -> RevisionBody {
    let mut members: Vec<_> = (0..MAX_MEMBERS)
        .map(|index| Member {
            key: numbered(index),
            rights: Rights::default(),
            label: "x".repeat(MAX_LABEL_BYTES),
        })
        .collect();
    members.sort_by_key(|member| member.key);
    RevisionBody {
        kind: RevisionKind::Merge,
        name: "x".repeat(MAX_GROUP_NAME_BYTES),
        aliases: (0..MAX_ALIASES).map(|i| GroupId(numbered(i))).collect(),
        members,
        leave_notices: (0..MAX_LEAVE_NOTICES)
            .map(|i| notice(u8::try_from(i + 1).unwrap()))
            .collect(),
        ..full()
    }
}

#[test]
fn limits_hold_at_the_boundary_and_one_past_it() {
    let body = largest();
    let bytes = body.to_bytes().unwrap();
    assert_eq!(bytes.len() + MAX_SIGNERS * 64, 10_148);
    assert!(bytes.len() + MAX_SIGNERS * 64 <= MAX_REVISION_BYTES);
    assert_eq!(RevisionBody::from_bytes(&bytes).unwrap(), body);

    let mut over = largest();
    over.members.push(Member {
        key: [0xff; 32],
        ..over.members[0].clone()
    });
    let mut aliases = largest();
    aliases.aliases.push(GroupId([0xff; 32]));
    let mut notices = largest();
    notices.leave_notices.push(notice(0xff));
    for body in [over, aliases, notices] {
        assert_eq!(body.to_bytes(), Err(E::InvalidRevision));
        assert_eq!(
            RevisionBody::from_bytes(&codec::encode(&body)),
            Err(E::InvalidRevision)
        );
    }
}

#[test]
fn counts_and_sizes_are_refused_before_their_content_is_read() {
    // Each input ends right after the excessive number, so reading on would report truncation.
    let bytes = genesis().to_bytes().unwrap();
    let parents = 4 + 1 + 1 + 32 + 8;
    let name = parents + 1 + 32 + 16 + 32;
    let aliases = name + 1 + 4;
    let members = aliases + 1;
    let label = members + 1 + 32 + 1;
    let notices = label + 1 + 4;
    let signers = notices + 1;
    for (offset, limit) in [
        (parents, MAX_PARENTS),
        (name, MAX_GROUP_NAME_BYTES),
        (aliases, MAX_ALIASES),
        (members, MAX_MEMBERS),
        (label, MAX_LABEL_BYTES),
        (notices, MAX_LEAVE_NOTICES),
        (signers, MAX_SIGNERS),
    ] {
        let mut input = bytes[..=offset].to_vec();
        input[offset] = u8::try_from(limit + 1).unwrap();
        assert_eq!(
            RevisionBody::from_bytes(&input),
            Err(E::InvalidRevision),
            "offset {offset}"
        );
    }
    let huge = vec![0; MAX_REVISION_BYTES + 1];
    assert_eq!(Revision::from_wire(&huge), Err(E::TooLarge));
    assert_eq!(RevisionBody::from_bytes(&huge), Err(E::TooLarge));
}

#[test]
fn only_the_named_signers_over_the_exact_body_verify() {
    let body = join();
    assert_eq!(body.sign(&device(3)), Err(E::NotASigner));
    let good = signed(body.clone()).signatures().to_vec();
    let refused = |body: &RevisionBody, signatures: Vec<[u8; 64]>| {
        assert_eq!(
            Revision::assemble(body.clone(), signatures),
            Err(E::InvalidSignature)
        );
    };
    refused(&body, vec![]);
    refused(&body, vec![good[0]]);
    refused(&body, vec![good[0], good[1], good[1]]);
    refused(&body, vec![good[1], good[0]]);
    let foreign = device(3).sign(&signature_input(&body.to_bytes().unwrap()));
    refused(&body, vec![good[0], foreign]);
    let mut changed = good.clone();
    changed[1][0] ^= 1;
    refused(&body, changed);
    let renamed = RevisionBody {
        name: "Work".into(),
        ..body
    };
    refused(&renamed, good);
}

#[test]
fn identifiers_cover_the_body_and_not_the_signatures() {
    let genesis = genesis();
    let other = RevisionBody {
        entropy: Some([1; 32]),
        ..genesis.clone()
    };
    assert_ne!(genesis.id().unwrap(), other.id().unwrap());
    assert_ne!(genesis.group_id().unwrap(), other.group_id().unwrap());
    assert_ne!(genesis.id().unwrap().0, genesis.group_id().unwrap().0);
    // A later rename is a later body: it keeps the group ID it names.
    let renamed = RevisionBody {
        name: "Work".into(),
        ..join()
    };
    assert_eq!(renamed.group_id(), genesis.group_id());

    let mut wire = signed(genesis.clone()).to_wire();
    *wire.last_mut().unwrap() ^= 1;
    let altered = Revision::from_wire(&wire).unwrap();
    assert_eq!(altered.body().id(), genesis.id());
    assert!(altered.verify_signatures().is_err());
}

#[test]
fn event_and_revision_signatures_do_not_cross_domains() {
    let identity = device(1);
    let context = EventContext {
        group: genesis().group_id().unwrap().0,
        membership: genesis().id().unwrap().0,
        session: SessionId([3; 16]),
        sequence: 1,
        lamport: 1,
        created_unix_ms: 1000,
        created_boot_ms: 1000,
        ttl_ms: 30_000,
    };
    let event = SignedTextEvent::sign(context, "synthetic", &identity)
        .unwrap()
        .to_wire();
    let (header_and_text, event_signature) = event.split_at(event.len() - 64);
    let event_signature: [u8; 64] = event_signature.try_into().unwrap();
    assert_eq!(
        Revision::assemble(genesis(), vec![event_signature]),
        Err(E::InvalidSignature)
    );

    let revision_signature = genesis().sign(&identity).unwrap();
    let forged = [header_and_text, &revision_signature].concat();
    assert!(
        SignedTextEvent::from_wire(&forged)
            .unwrap()
            .verify_with_trusted_key(&identity.public_key())
            .is_err()
    );

    // Neither a bare body nor one signed under the event domain is a revision signature.
    let body = genesis().to_bytes().unwrap();
    for message in [
        body.clone(),
        [&b"our-clipboard/signed-text-event/v1\0"[..], &body].concat(),
    ] {
        assert_eq!(
            Revision::assemble(genesis(), vec![identity.sign(&message)]),
            Err(E::InvalidSignature)
        );
    }
}

/// Device 2 leaves the group of the known answers right after it has joined.
#[test]
fn a_leave_notice_is_signed_by_its_device_for_one_group_and_one_admission() {
    let group = genesis().group_id().unwrap();
    let joined = join().id().unwrap();
    let notice = LeaveNotice::sign(&device(2), group, joined, joined);
    let key = hex(&device(2).public_key());
    let content = format!("4f434c5601{GROUP_ID}{key}{JOIN_ID}{JOIN_ID}");
    assert_eq!(hex(&notice.to_wire()), content + NOTICE_SIG);
    assert_eq!(notice.to_wire().len(), NOTICE_BYTES);
    assert_eq!(
        LeaveNotice::from_wire(&notice.to_wire()),
        Ok(notice.clone())
    );
    assert_eq!(notice.verify(group), Ok(()));
    assert_eq!(notice.verify(GroupId([4; 32])), Err(E::InvalidRevision));

    let changes: [fn(&mut LeaveNotice); 4] = [
        |notice| notice.device = device(1).public_key(),
        |notice| notice.admitted_at.0[31] ^= 1,
        |notice| notice.last_head.0[0] ^= 1,
        |notice| notice.signature[63] ^= 1,
    ];
    for change in changes {
        let mut changed = notice.clone();
        change(&mut changed);
        assert_eq!(changed.verify(group), Err(E::InvalidSignature));
    }
    let mut other = notice.clone();
    other.group = GroupId([4; 32]);
    assert_eq!(other.verify(other.group), Err(E::InvalidSignature));
    // The same bytes signed for another purpose are no notice.
    let mut undomained = notice.clone();
    undomained.signature = device(2).sign(&notice.to_wire()[..NOTICE_BYTES - 64]);
    assert_eq!(undomained.verify(group), Err(E::InvalidSignature));

    let wire = notice.to_wire();
    for wrong in [
        &wire[1..],
        &wire[..NOTICE_BYTES - 1],
        &[&wire[..], &[0]].concat(),
    ] {
        assert!(LeaveNotice::from_wire(wrong).is_err());
    }
    let mut later = wire;
    later[4] = 2;
    assert!(LeaveNotice::from_wire(&later).is_err());
}
