use super::*;

fn context() -> PairingContext {
    PairingContext {
        typer_key: [0x11; 32],
        displayer_key: [0x22; 32],
        protocol_version: 1,
        hello_hash: [0x33; 32],
        channel_binding: [0x44; 32],
        request_id: [0x55; 16],
        attempt: 2,
    }
}

fn code(digits: &str) -> PairingCode {
    PairingCode::from_digits(digits.as_bytes()).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Two honest devices which may disagree on the code or the context. Neither may notice before
/// the tags. Returns the verdict of each device about the other's genuine tag.
fn exchange(
    typer: (&str, PairingContext),
    displayer: (&str, PairingContext),
) -> [Result<Confirmed, PakeError>; 2] {
    let (typer, typer_share) = Typer::start(&code(typer.0), typer.1).unwrap();
    let (displayer, displayer_share) =
        Displayer::respond(&code(displayer.0), displayer.1, &typer_share).unwrap();
    let (typer, typer_tag) = typer.finish(&displayer_share).unwrap();
    // The public API withholds this tag on failure; the typer must refuse it regardless.
    let displayer_tag = displayer.0.tag();
    [
        typer.confirm(&displayer_tag),
        displayer.confirm(&typer_tag).map(|(confirmed, tag)| {
            assert_eq!(tag, displayer_tag);
            confirmed
        }),
    ]
}

const REFUSED: [Result<Confirmed, PakeError>; 2] = [Err(PakeError::NotConfirmed); 2];

#[test]
fn matching_code_and_context_confirm_both_devices() {
    for digits in ["000000", "493027", "999999"] {
        let [typer, displayer] = exchange((digits, context()), (digits, context()));
        assert!(typer.is_ok());
        assert_eq!(typer, displayer);
    }
}

#[test]
fn every_run_has_its_own_shares_and_binding() {
    let run = || exchange(("493027", context()), ("493027", context()))[0].unwrap();
    assert_ne!(run().pairing_binding(), run().pairing_binding());
    let start = || Typer::start(&code("493027"), context()).unwrap().1;
    assert_ne!(start(), start());
}

#[test]
fn wrong_code_is_refused_by_both_devices() {
    for wrong in ["493028", "593027", "720394", "000000"] {
        assert_eq!(
            exchange((wrong, context()), ("493027", context())),
            REFUSED,
            "{wrong}"
        );
    }
}

#[test]
fn every_context_field_is_bound() {
    type Change = fn(&mut PairingContext);
    let changes: [(&str, Change); 8] = [
        ("typer key", |c| c.typer_key[31] ^= 1),
        ("displayer key", |c| c.displayer_key[0] ^= 1),
        ("protocol version", |c| c.protocol_version ^= 1),
        ("hello hash", |c| c.hello_hash[31] ^= 1),
        ("channel binding", |c| c.channel_binding[0] ^= 1),
        ("request ID", |c| c.request_id[15] ^= 1),
        ("attempt", |c| c.attempt ^= 1),
        ("roles", |c| {
            std::mem::swap(&mut c.typer_key, &mut c.displayer_key)
        }),
    ];
    for (name, change) in changes {
        let mut changed = context();
        change(&mut changed);
        let honest = ("493027", context());
        let other = ("493027", changed);
        assert_eq!(exchange(honest, other), REFUSED, "{name}");
        assert_eq!(exchange(other, honest), REFUSED, "{name}");
        assert_ne!(
            changed.channel_identifier(),
            context().channel_identifier(),
            "{name}"
        );
    }
}

/// Expected values computed separately with Python's hashlib from the documented layout.
#[test]
fn derived_inputs_match_golden_values() {
    assert_eq!(
        hex(&context().session_id()),
        "2c1841c65882a851d2b8df2ab2a72d9c"
    );
    assert_eq!(
        hex(&context().channel_identifier()),
        "1f1da8346c90ce6e51663ca75a981e81802f4ed100d2b893076d8817b2b78bd2\
         1fe20eb8dfea076ff9f69e17561378a2476c5da3550a7df10fb01cbd880031c3"
    );
    assert_eq!(
        hex(&context().binding(&[0x66; 32], &[0x77; 32])),
        "1b612d030fd6c58c7e8546661b9e6e909faee5c70eafafc87f493c92c243975e"
    );
}

#[test]
fn message_encoding_is_length_prefixed_and_strict() {
    let message = Message.network_encode_with(&[7; 32]);
    assert_eq!(
        message,
        [&[32][..], &[7; 32], &[0]].concat(),
        "lv_cat(Y, \"\")"
    );
    assert_eq!(
        Message::network_decode_from(&message).ok().map(|(_, y)| y),
        Some([7; 32])
    );
    for end in 0..message.len() {
        assert!(Message::network_decode_from(&message[..end]).is_err());
    }
    for (at, value) in [(0, 31), (33, 1)] {
        let mut changed = message.clone();
        changed[at] = value;
        assert!(Message::network_decode_from(&changed).is_err());
    }
    let longer = [&message[..], &[0]].concat();
    assert!(Message::network_decode_from(&longer).is_err());
}

#[test]
fn invalid_neutral_and_low_order_shares_are_refused_in_both_roles() {
    let from_hex = |text: &str| -> Share {
        std::array::from_fn(|at| u8::from_str_radix(&text[2 * at..2 * at + 2], 16).unwrap())
    };
    for share in [
        // Draft 21, B.3.11: not a point, and the neutral element.
        "2b3c6b8c4f3800e7aef6864025b4ed79bd599117e427c41bd47d93d654b4a51c",
        "0000000000000000000000000000000000000000000000000000000000000000",
        // The remaining Edwards encodings of the eight low-order points of Curve25519.
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        // The Ed25519 base point, which is not a ristretto255 encoding.
        "5866666666666666666666666666666666666666666666666666666666666666",
        // Zero encoded as the field prime, and all bits set.
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ] {
        let peer = from_hex(share);
        let (typer, _) = Typer::start(&code("493027"), context()).unwrap();
        assert_eq!(
            typer.finish(&peer).err(),
            Some(PakeError::InvalidShare),
            "{share}"
        );
        assert_eq!(
            Displayer::respond(&code("493027"), context(), &peer).err(),
            Some(PakeError::InvalidShare),
            "{share}"
        );
    }
}

#[test]
fn echoed_share_is_refused() {
    let (typer, share) = Typer::start(&code("493027"), context()).unwrap();
    assert_eq!(typer.finish(&share).err(), Some(PakeError::InvalidShare));
}

/// Why the echo check exists: the key exchange alone accepts its own messages, code unknown.
#[test]
fn vendored_confirmation_alone_would_accept_an_echo() {
    let state = context().begin(&code("493027")).unwrap();
    let echoed = state.message().to_vec();
    let (negotiation, _) = state.initiator_process_message::<Message>(echoed).unwrap();
    let echoed_tag = negotiation.tag();
    assert!(negotiation.verify_tag(&echoed_tag).is_ok());
}

#[test]
fn echoed_or_altered_tags_are_refused() {
    let run = || {
        let (typer, share) = Typer::start(&code("493027"), context()).unwrap();
        let (displayer, share) = Displayer::respond(&code("493027"), context(), &share).unwrap();
        let (typer, tag) = typer.finish(&share).unwrap();
        (typer, tag, displayer)
    };
    let (typer, own_tag, _) = run();
    assert_eq!(typer.confirm(&own_tag), Err(PakeError::NotConfirmed));
    let (_, _, displayer) = run();
    let own_tag = displayer.0.tag();
    assert_eq!(displayer.confirm(&own_tag), Err(PakeError::NotConfirmed));
    for at in 0..TAG_BYTES {
        let (_, mut tag, displayer) = run();
        tag[at] ^= 1;
        assert_eq!(displayer.confirm(&tag), Err(PakeError::NotConfirmed));
    }
    let (_, _, displayer) = run();
    let (_, other_run, _) = run();
    assert_eq!(displayer.confirm(&other_run), Err(PakeError::NotConfirmed));
}

#[test]
fn a_share_replaced_in_transit_is_refused() {
    let (typer, share) = Typer::start(&code("493027"), context()).unwrap();
    let (_, other_share) = Typer::start(&code("493027"), context()).unwrap();
    let (displayer, displayer_share) =
        Displayer::respond(&code("493027"), context(), &other_share).unwrap();
    assert_ne!(share, other_share);
    let (_, tag) = typer.finish(&displayer_share).unwrap();
    assert_eq!(displayer.confirm(&tag), Err(PakeError::NotConfirmed));
}

#[test]
fn two_typers_cannot_confirm_each_other() {
    let (a, share_a) = Typer::start(&code("493027"), context()).unwrap();
    let (b, share_b) = Typer::start(&code("493027"), context()).unwrap();
    let (a, tag_a) = a.finish(&share_b).unwrap();
    let (b, tag_b) = b.finish(&share_a).unwrap();
    assert_eq!(a.confirm(&tag_b), Err(PakeError::NotConfirmed));
    assert_eq!(b.confirm(&tag_a), Err(PakeError::NotConfirmed));
}

#[test]
fn one_device_in_both_roles_is_refused() {
    let mut same = context();
    same.displayer_key = same.typer_key;
    assert_eq!(
        Typer::start(&code("493027"), same).err(),
        Some(PakeError::InvalidContext)
    );
    let (_, share) = Typer::start(&code("493027"), context()).unwrap();
    assert_eq!(
        Displayer::respond(&code("493027"), same, &share).err(),
        Some(PakeError::InvalidContext)
    );
}

#[test]
fn code_must_be_six_ascii_digits() {
    for bad in [
        "", "49302", "4930271", "49302a", " 49302", "49302\n", "+49302", "４９",
    ] {
        assert_eq!(
            PairingCode::from_digits(bad.as_bytes()).err(),
            Some(PakeError::InvalidCode),
            "{bad:?}"
        );
    }
}
