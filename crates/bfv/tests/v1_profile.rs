// SPDX-License-Identifier: LGPL-3.0-only
#![cfg(feature = "v1")]

use plico_bfv::{
    Error,
    sampling::{Purpose, sample},
    v1::{Profile, Request, Session},
};

fn request() -> Request {
    Request {
        chain: [1; 32],
        contract: [2; 20],
        id: [3; 32],
        committee: [4; 32],
    }
}

#[test]
fn bind_the_request_before_using_the_roster() {
    // Same parameters and addresses in independently restored buffers.
    // Accept the original IDs in committee order, including gaps.
    let restored = [0, 2];
    let session = |r, ids| Session::new(Profile::Minimum, r, ids);
    let a = session(request(), &[0, 2]).unwrap();
    assert!(a == session(request(), &restored).unwrap());
    assert!(a != session(request(), &[0, 1]).unwrap());
    for changed in [
        Request {
            chain: [9; 32],
            ..request()
        },
        Request {
            contract: [9; 20],
            ..request()
        },
        Request {
            id: [9; 32],
            ..request()
        },
        Request {
            committee: [9; 32],
            ..request()
        },
    ] {
        assert!(a != session(changed, &restored).unwrap());
    }
    for ids in [&[0][..], &[0, 0], &[2, 1], &[0, 3], &[0, 1, 2]] {
        assert!(matches!(
            session(request(), ids),
            Err(Error::InvalidMembers)
        ));
    }
}

#[test]
fn the_same_threshold_ring_has_three_different_noise_splits() {
    let vectors = include_str!("../../../testing/v1-profiles.txt");
    let mut lines = vectors.lines();
    // The pinned calculator uses N parties even though H dealers contribute.
    // The split is ceil(bits(2B)/2). Check both signs in all six limbs.
    for (profile, n, h, quorum, bits, rem) in [
        (Profile::Minimum, 3, 2, 2, 141, 2613255774822596),
        (Profile::Micro, 9, 5, 5, 144, 761971014776391),
        (Profile::Small, 19, 14, 10, 145, 757878688597980),
    ] {
        assert_eq!(profile.sizes(), (n, h, quorum));
        assert_eq!(
            Profile::resolve(profile.id(), "interfold-bfv-v5"),
            Ok(profile)
        );
        assert!(Profile::resolve(profile.id(), "interfold-bfv-v6").is_err());
        assert!(Profile::resolve([0; 32], "interfold-bfv-v5").is_err());
        let bound = profile.smudging();
        let line = lines.next().unwrap();
        let mut fields = line.split_whitespace();
        assert_eq!(fields.next().unwrap(), n.to_string());
        let id = fields.next().unwrap();
        let sm = fields.next().unwrap();
        let expected =
            core::array::from_fn(|i| u8::from_str_radix(&id[2 * i..2 * i + 2], 16).unwrap());
        assert_eq!(profile.id(), expected, "configuration for N={n}");
        let words = core::array::from_fn(|i| {
            u64::from_str_radix(&sm[64 - 16 * i..80 - 16 * i], 16).unwrap()
        });
        assert_eq!(bound, words, "B_sm for N={n}");
        let mut carry = 0;
        let twice = bound.map(|w| {
            let x = w << 1 | carry;
            carry = w >> 63;
            x
        });
        for offset in [[0; 5], twice] {
            let lift = sample(&[0; 32], Purpose::Smudging(0, bound), 0, |_, w| {
                w.copy_from_slice(&offset);
                true
            })
            .unwrap();
            let split = lift.split().unwrap();
            assert_eq!(split.bits(), bits);
            for (i, q) in profile.threshold().moduli().iter().enumerate() {
                let m = u128::from(q.value());
                let r = bound
                    .iter()
                    .rev()
                    .fold(0u128, |x, &w| ((x << 64) + u128::from(w)) % m);
                if i == 0 {
                    assert_eq!(r, rem);
                }
                assert_eq!(
                    u128::from(lift.residue(q)),
                    if offset == twice { r } else { (m - r) % m }
                );
            }
        }
        assert_eq!(profile.transport().moduli().len(), 2);
        assert!(profile.threshold() != profile.transport());
        assert!(
            profile
                .transport()
                .moduli()
                .iter()
                .map(|m| m.value())
                .eq([18014398510661633, 18014398511382529])
        );
    }
    assert!(lines.next().is_none());
    assert_eq!(
        (Profile::PLAINTEXT, Profile::ERROR, Profile::USER_ERROR),
        (65537, 20, 438110171750601850880)
    );
    assert_eq!(
        (Profile::FAN_IN, Profile::DEPTH, Profile::WIDTH),
        (5000, 3, 50)
    );
}
