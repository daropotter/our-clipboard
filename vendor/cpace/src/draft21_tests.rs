//! Local addition, not part of upstream: see `VENDORED.md`.
//!
//! The ristretto255/SHA-512 vectors of draft-irtf-cfrg-cpace-21, appendix B.3
//! (<https://www.ietf.org/archive/id/draft-irtf-cfrg-cpace-21.txt>). Upstream's own tests use the
//! vectors of draft 06, whose inputs differ.

use crate::{
    formatting::generator_string,
    keys::{calculate_generator, compute_shared_k},
    CPace, Error, NetworkEncoder, Packet, SessionID, UnverifiedNegotiation,
};
use alloc::{string::String, vec::Vec};
use core::convert::TryInto;
use curve25519_dalek::{ristretto::CompressedRistretto, scalar::Scalar};

// B.3.1
const PRS: &[u8] = b"Password";
const CI: &[u8] = b"\x0bA_initiator\x0bB_responder";
const SID: &str = "7e4b4791d6a8ef019b936c79fb7f2c57";
const GENERATOR_HASH: &str = "da6d3ddc8802fca9058755ffd3ebde08a9c2c74945901a258482a288\
     b6663af06bf645c93cd1c51512307199c80e84908916d983b34af77205f90851a657ee27";
const GENERATOR: &str = "222b6b195fe84b1652badb6f6a3ae3d24341e7306967f0b8115b40d5698c7e56";
// B.3.2
const Y_A_SECRET: &str = "da3d23700a9e5699258aef94dc060dfda5ebb61f02a5ea77fad53f4ff0976d08";
const Y_A: &str = "d6bac480f2c386c394efc7c47adb9925dcd2630b64f240c50f8d0eec482b9157";
// B.3.3
const Y_B_SECRET: &str = "d2316b454718c35362d83d69df6320f38578ed5984651435e2949762d900b80d";
const Y_B: &str = "3ea7e0b19560d7c0b0f5734f63b955286dfa8232b5ebe63324e2d9e7433f7258";
// B.3.4
const K: &str = "80b69a8a76457ab6a4d7f887a4bf6b55a2f80ac19c333f917a05fc9887c8b40f";
// B.3.5
const TRANSCRIPT_IR: &str = "20d6bac480f2c386c394efc7c47adb9925dcd2630b64f240c50f8d0e\
     ec482b915703414461203ea7e0b19560d7c0b0f5734f63b955286dfa8232b5ebe63324e2d9e7433f725803414462";
const ISK_IR: &str = "b69effbf61b51d56401c0f65601abe428de8206feaaf0e32198896dc\
     ae7b35cd2b38950a39dfd5d4a79164614c2984f7daa460b588c1e80c3fa2068af7900447";
// B.3.10
const S: &str = "7cd0e075fa7955ba52c02759a6c90dbbfc10e6d40aea8d283e407d88cf538a05";
const X: &str = "2c3c6b8c4f3800e7aef6864025b4ed79bd599117e427c41bd47d93d654b4a51c";
const S_TIMES_X: &str = "7c13645fe790a468f62c39beb7388e541d8405d1ade69d1778c5fe3e7f6b600e";
// B.3.11
const Y_I1: &str = "2b3c6b8c4f3800e7aef6864025b4ed79bd599117e427c41bd47d93d654b4a51c";
const Y_I2: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn hex(text: &str) -> Vec<u8> {
    let digits: String = text.split_whitespace().collect();
    assert_eq!(digits.len() % 2, 0);
    (0..digits.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).unwrap())
        .collect()
}

fn hex32(text: &str) -> [u8; 32] {
    hex(text).as_slice().try_into().unwrap()
}

fn sid() -> SessionID {
    hex(SID).as_slice().try_into().unwrap()
}

fn scalar(text: &str) -> Scalar {
    Scalar::from_canonical_bytes(hex32(text)).unwrap()
}

/// `lv_cat(Y, AD)` for the short values used here, as section 6.3 defines a transcript part.
struct Ad(Vec<u8>);

impl NetworkEncoder for Ad {
    fn network_encode_with(&self, data: &Packet) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(32);
        out.extend(data);
        out.push(self.0.len().try_into().unwrap());
        out.extend(&self.0);
        out
    }

    fn network_decode_from(msg: &[u8]) -> Result<(Self, Packet), Error> {
        let big_y = msg[1..33].try_into().unwrap();
        Ok((Ad(msg[34..].to_vec()), big_y))
    }
}

/// A party with the draft's fixed scalar in place of a random one.
fn party(secret: &str, ad: &[u8]) -> CPace {
    let private_y = scalar(secret);
    let big_y = (calculate_generator(PRS, CI, &sid()) * private_y)
        .compress()
        .to_bytes();
    CPace {
        session_id: sid(),
        private_y,
        msg: Ad(ad.to_vec()).network_encode_with(&big_y),
    }
}

fn respond(msg_a: Vec<u8>, ctx: CPace) -> Result<UnverifiedNegotiation, Error> {
    CPace::responder_process_message::<Ad>(msg_a)?.0.finish(ctx)
}

#[test]
fn b_3_1_generator() {
    assert_eq!(
        generator_string(PRS, CI, &sid()).summarize().to_vec(),
        hex(GENERATOR_HASH)
    );
    assert_eq!(
        calculate_generator(PRS, CI, &sid()).compress().to_bytes(),
        hex32(GENERATOR)
    );
}

#[test]
fn b_3_2_to_b_3_5_complete_exchange() {
    let a = party(Y_A_SECRET, b"ADa");
    let b = party(Y_B_SECRET, b"ADb");
    let (msg_a, msg_b) = (a.message().to_vec(), b.message().to_vec());
    assert_eq!(msg_a[1..33], hex32(Y_A));
    assert_eq!(msg_b[1..33], hex32(Y_B));
    assert_eq!([&msg_a[..], &msg_b[..]].concat(), hex(TRANSCRIPT_IR));

    for (secret, public) in [(Y_A_SECRET, Y_B), (Y_B_SECRET, Y_A)].iter() {
        let point = CompressedRistretto(hex32(public)).decompress().unwrap();
        assert_eq!(compute_shared_k(scalar(secret), &point), Ok(hex32(K)));
    }

    let b = respond(msg_a, b).unwrap();
    let (a, _) = a.initiator_process_message::<Ad>(msg_b).unwrap();
    assert_eq!(a.isk.to_vec(), hex(ISK_IR));
    assert_eq!(b.isk.to_vec(), hex(ISK_IR));
}

#[test]
fn b_3_10_valid_scalar_multiplication() {
    let point = CompressedRistretto(hex32(X)).decompress().unwrap();
    assert_eq!(compute_shared_k(scalar(S), &point), Ok(hex32(S_TIMES_X)));
}

#[test]
fn b_3_11_invalid_points_abort_both_roles() {
    for (point, error) in [
        (Y_I1, Error::InvalidPublicKey),
        (Y_I2, Error::InvalidSharedKey),
    ]
    .iter()
    {
        let msg = Ad(Vec::new()).network_encode_with(&hex32(point));
        let as_initiator = party(S, b"")
            .initiator_process_message::<Ad>(msg.clone())
            .map(|_| ());
        assert_eq!(as_initiator.as_ref(), Err(error));
        let as_responder = respond(msg, party(S, b"")).map(|_| ());
        assert_eq!(as_responder.as_ref(), Err(error));
    }
}
