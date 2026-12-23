// SPDX-License-Identifier: LGPL-3.0-only
#![cfg(feature = "v1")]

use plico_bfv::{
    Error,
    sharing::Committee,
    v1::{Basis, Commitments},
};
use plico_math::rns::{Modulus, Ring};

fn digest(hex: &str) -> [u8; 32] {
    core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn transport_key_packs_three_wide_digits_per_field() {
    // A 62-bit prime gives 61-bit centered magnitudes. V1 adds 2^64
    // to each coefficient and packs three 68-bit digits per field.
    // Truncating a digit to u64 loses bit 64 for +b and for the padding
    // at the end of each component, while −b fits in the low word.
    let q = (1_u64 << 62) - (1 << 16) + 1;
    let fields = [Modulus::new(q).unwrap()];
    let ring = Ring::new(8, &fields).unwrap();
    let b = (q / 2) as i64;
    let key = [[b, -b, 1, -1, 0, 7, -7, b], [-1, b, 0, -b, 2, -2, 1, -1]];
    // V1 compute_dkg_pk_commitment (08b4dab), reversing each component.
    let expected = "137b748ebaa557176d28f1719dc17fece5441f1442f9a76f56a969164884b8e2";
    assert_eq!(
        Commitments::default().transport_key(ring, [&key[0], &key[1]]),
        Ok(digest(expected))
    );
}

#[test]
fn commitments_match_v1_and_bind_order_and_shape() {
    let v1 = Commitments::default();
    // Two synthetic 53-bit primes. A centered transport digit uses 52
    // bits here, while threshold packing advances to the next nibble.
    let qs = [9007199254740881, 9007199254740529];
    let fields = qs.map(|q| Modulus::new(q).unwrap());
    let ring = Ring::new(8, &fields).unwrap();
    let group = Committee::new(ring, &[1, 2, 3], 3, 2).unwrap();
    let a: [i64; 16] = core::array::from_fn(|i| i as i64 - 7);
    let b: [i64; 16] = core::array::from_fn(|i| 2 * i as i64 - 11);
    let rows = [a, b]
        .map(|r| core::array::from_fn::<_, 16, _>(|i| r[i].rem_euclid(qs[i / 8] as i64) as u64));
    let polys = rows.each_ref().map(|row| ring.import_coeffs(row).unwrap());
    let msg = [0, 1, 2, 3, 4, 5, 6, 7];
    let root = |id, i, row: &[u64], chunk| v1.share_root(group, id, i, row, chunk);
    let prefix = |x: &[u64]| v1.decryption_share(ring, 3, x.chunks_exact(8).map(|row| &row[..3]));
    let actual = [
        v1.transport_key(ring, [&a, &b]),
        root(2, 1, &msg, 2),
        v1.aggregate(&polys[0]),
        v1.aggregate(&polys[1]),
        v1.ciphertext(Basis::Threshold, polys.each_ref()),
        prefix(&rows[0]),
        v1.ciphertext(Basis::Transport, polys.each_ref()),
    ]
    .map(Result::unwrap);
    // Pinned V1 witness (08b4dab): full 32-byte big-endian scalar encodings.
    let expected = [
        "11a191ed6f6056d814a29fe6cb9f41ecace24c0811201b93cc0a9e081a1c87d5",
        "1fa07b4182cb2a302f9a67fda1a4dec433faca2fdff10a27bfe167203882d450",
        "29125e1c006322e5b1b6a8e85220f552707680f8f95869c9650fa032bff8e30c",
        "2660ba32eb93b5c04ef5c742eea72ab12b71196b96f6b65bcbcf26003e126b85",
        "1a5fb1041d996695921dacd5a6ef40af6955cccd4f99735cfe6a2a98763f85e4",
        "2453b4ca25f4f0a14b105ef0fab358d8833659ebe592249b8d70bc363dfbf622",
        "14a5c95a03c1527093877cdd5402af6f8d9d9f89e04df9d266e32edc96669c9f",
    ];
    for (got, hex) in actual.iter().zip(expected) {
        assert_eq!(*got, digest(hex));
    }
    assert_ne!(v1.transport_key(ring, [&b, &a]).unwrap(), actual[0]);
    assert!(v1.transport_key(ring, [&a, &b[1..]]).is_err());
    // Both endpoints of each centered window are legal. One extra
    // unit on the smaller limb must fail even if it fits a packed digit.
    let edge: [i64; 16] = core::array::from_fn(|i| (qs[i / 8] / 2) as i64);
    v1.transport_key(ring, [&edge, &edge.map(|x| -x)]).unwrap();
    assert!(
        v1.transport_key(ring, [&a, &[qs[1] as i64 / 2 + 1; 16]])
            .is_err()
    );
    let mut swapped = msg;
    swapped.rotate_left(2);
    for other in [
        root(1, 1, &msg, 2),
        root(2, 0, &msg, 2),
        root(2, 1, &swapped, 2),
        root(2, 1, &msg, 4),
    ] {
        assert_ne!(other.unwrap(), actual[1]);
    }
    for invalid in [
        root(3, 1, &msg, 2),
        root(2, 2, &msg, 2),
        root(2, 1, &msg, 0),
        root(2, 1, &msg, 3),
    ] {
        assert_eq!(invalid, Err(Error::InvalidContext));
    }
    for row in [&msg[1..], &[qs[1]; 8]] {
        assert_eq!(root(2, 1, row, 2), Err(Error::InvalidShare));
    }
    let [x, y] = polys.each_ref();
    // Both rows are canonical under the same ordered pair of moduli.
    // Moving a value across a limb boundary must change the commitment.
    let mut reordered = rows[1];
    reordered.swap(6, 14);
    assert_ne!(
        v1.aggregate(&ring.import_coeffs(&reordered).unwrap())
            .unwrap(),
        actual[3]
    );
    assert_ne!(v1.ciphertext(Basis::Threshold, [y, x]).unwrap(), actual[4]);
    let reversed = [qs[1], qs[0]].map(|q| Modulus::new(q).unwrap());
    let foreign = Ring::new(8, &reversed)
        .unwrap()
        .import_coeffs(&[0; 16])
        .unwrap();
    assert!(v1.ciphertext(Basis::Threshold, [x, &foreign]).is_err());
    // Only the first three native coefficients per limb are opened.
    for i in [0, 2, 3, 7, 8, 10, 11, 15] {
        let mut changed = rows[0];
        changed[i] ^= 1;
        assert_eq!(prefix(&changed).unwrap() == actual[5], i % 8 >= 3);
    }
    for (width, count) in [(0, 2), (9, 2), (3, 1), (3, 3), (4, 2)] {
        assert!(
            v1.decryption_share(ring, width, core::iter::repeat_n(&[0; 3][..], count))
                .is_err()
        );
    }
    assert!(
        v1.decryption_share(ring, 3, [&[0; 3][..], &[0, 0, qs[1]]])
            .is_err()
    );
    // Two invalid words cannot cancel one another in the validation scan.
    assert!(
        v1.decryption_share(ring, 3, [&[0; 3][..], &[qs[1], 0, qs[1]]])
            .is_err()
    );
    // Reusing the table after rejecting limb one must start a fresh transcript.
    assert_eq!(prefix(&rows[0]).unwrap(), actual[5]);
    assert!(v1.decryption_share(ring, 9, [&[0; 9][..]; 2]).is_err());
    // Zero padding makes the appended zero indistinguishable. A receiver
    // must use the authorized width even when both digests are identical.
    let zeros = [&[0; 8][..]; 2];
    let full = v1.decryption_share(ring, 8, zeros).unwrap();
    assert_eq!(
        v1.decryption_share(ring, 7, [&[0; 7][..]; 2]).unwrap(),
        full
    );
    let even = [Modulus::new(16).unwrap()];
    let other = Ring::new(8, &even).unwrap().import_coeffs(&[0; 8]).unwrap();
    assert!(v1.aggregate(&other).is_err());
}

#[test]
#[cfg(target_pointer_width = "64")]
fn reject_unencodable_shapes_before_asking_for_coefficients() {
    let v1 = Commitments::default();
    // At 62 bits only three digits fit a carrier. Three limbs of length
    // 2^31 require more than 2^31−1 carriers. A degree of 2^32 cannot
    // be encoded in the V1 header even if the prefix itself is short.
    let fields = [3, 5, (1 << 62) - 1].map(|q| Modulus::new(q).unwrap());
    for (n, width) in [(1 << 31, 1 << 31), (1 << 32, 1)] {
        let ring = Ring::new(n, &fields).unwrap();
        let rows = core::iter::from_fn(|| panic!("read an unencodable prefix"));
        assert!(v1.decryption_share(ring, width, rows).is_err());
    }
}
