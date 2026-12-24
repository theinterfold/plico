// SPDX-License-Identifier: LGPL-3.0-only

//! Synthetic public key: constant polynomials 1..=18 in all six limbs.
//! The reader at 08b4dab independently computed the four commitments.

use plico_bfv::v1::{EnvelopeCommitment, Profile, Publication, Request, Session, Setup};

pub fn digest(hex: &str) -> [u8; 32] {
    core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

pub fn request() -> Request {
    Request {
        chain: [1; 32],
        contract: [2; 20],
        id: [3; 32],
        committee: [4; 32],
    }
}

pub fn publication() -> Publication<'static> {
    Publication {
        session: Session::new(Profile::Minimum, request(), &[0, 2]).unwrap(),
        envelope: EnvelopeCommitment(digest(
            "0ce4ab6ceecb50ee5782fef4882549974b63d032102019a2c895f4f6be2d8016",
        )),
    }
}

pub fn envelope() -> Vec<u8> {
    let mut bytes = b"IFLBFVKE\x00\x03\x00\x00\x00\x00\x00\xb2\xe1\x4a".to_vec();
    for family in 0..3 {
        if family != 2 {
            bytes.push(if family == 0 { 10 } else { 18 });
            bytes.extend_from_slice(b"\xf6\xc0\xee\x01");
        }
        for i in 0..6 {
            bytes.push(if family == 2 { 26 } else { 10 });
            bytes.extend_from_slice(b"\x8a\xe0\x27\x08\x03\x10\x80\x80\x01\x1a\x80\xe0\x27");
            for _ in 0..6 {
                bytes.push(1 + family * 6 + i);
                bytes.resize(bytes.len() + 108543, 0);
            }
        }
        if family != 2 {
            bytes.extend_from_slice(&[26, 32]);
            bytes.extend_from_slice(if family == 0 {
                &Setup::URS
            } else {
                &Setup::CRS
            });
        }
    }
    bytes
}
