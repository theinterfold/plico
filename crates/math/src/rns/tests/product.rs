// SPDX-License-Identifier: LGPL-3.0-only

use crate::rns::tests::{AUXILIARY, THRESHOLD, TRANSPORT};
use crate::rns::*;
extern crate alloc;
use alloc::vec;

fn m(q: u64) -> Modulus {
    Modulus::new(q).unwrap()
}

#[test]
fn exact_products_keep_wrap_sign_and_zero_length_convention() {
    let basis = [m(17), m(97)];
    let mut table = [0; 16];
    let ntt = NegacyclicNtt::new(Ring::new(8, &basis).unwrap(), &[3, 8], &mut table).unwrap();
    let ct = [m(113)];
    let ring = Ring::new(8, &ct).unwrap();
    let product = BoundedProduct::new(ring, &ntt, 3, 5).unwrap();
    let right = [1, 2, -3, 4, 0, -5, 2, -1];
    let mut prepared = [9; 17];
    product
        .with_factor(&right, &mut prepared, |factor| {
            for left in [[0; 8], [3; 8], [-3, 1, 1, 1, 1, 1, 1, 3]] {
                let mut work = [99; 19];
                let mut got = vec![];
                factor.multiply(&left, &mut work, |x| {
                    got.push(x);
                    Ok(())
                })?;
                let mut coeffs = [0_i128; 15];
                for (i, &a) in left.iter().enumerate() {
                    for (j, &b) in right.iter().enumerate() {
                        coeffs[i + j] += i128::from(a) * i128::from(b);
                    }
                }
                // Long division by X⁸+1 subtracts, even for negative high terms.
                for i in (8..15).rev() {
                    coeffs[i - 8] -= coeffs[i];
                }
                assert_eq!(got, &coeffs[..8]);
                assert_eq!(work, [0; 19]);
            }
            let mut work = [33; 16];
            assert!(factor.multiply(&[1; 7], &mut work, |_| Ok(())).is_err());
            assert!(
                factor
                    .multiply(&[1; 8], &mut work[..15], |_| Ok(()))
                    .is_err()
            );
            assert_eq!(work, [33; 16]);
            assert!(factor.multiply(&[4; 8], &mut work, |_| Ok(())).is_err());
            assert_eq!(work, [0; 16]);
            assert!(
                factor
                    .multiply(&[1; 8], &mut work, |_| Err(PolyError::WrongLength))
                    .is_err()
            );
            assert_eq!(work, [0; 16]);
            Ok(())
        })
        .unwrap();
    assert_eq!(prepared, [0; 17]);
    assert!(
        product
            .with_factor(&[-6; 8], &mut prepared, |_| Ok(()))
            .is_err()
    );
    assert!(
        product
            .with_factor(&[1; 7], &mut prepared, |_| Ok(()))
            .is_err()
    );
    assert!(
        product
            .with_factor(&right, &mut [0; 15], |_| Ok(()))
            .is_err()
    );
    assert!(BoundedProduct::new(ntt.ring(), &ntt, 1, 2).is_err());
    // Even disjoint primes and a sufficient window cannot change X⁸+1 to X¹⁶+1.
    assert!(matches!(
        BoundedProduct::new(Ring::new(16, &ct).unwrap(), &ntt, 1, 2),
        Err(PolyError::RingMismatch)
    ));
    // Sharing a factor also overlaps a composite ciphertext limb.
    let shared = [m(3 * 17)];
    assert!(BoundedProduct::new(Ring::new(8, &shared).unwrap(), &ntt, 1, 2).is_err());
    // 2·8·10·11 > 17·97: reject this window even for an all-zero run.
    assert!(BoundedProduct::new(ring, &ntt, 10, 11).is_err());
    assert!(BoundedProduct::new(ring, &ntt, u64::MAX, u64::MAX).is_err());
    let mut tiny_table = [0; 8];
    let tiny =
        NegacyclicNtt::new(Ring::new(8, &basis[..1]).unwrap(), &[3], &mut tiny_table).unwrap();
    assert!(BoundedProduct::new(ring, &tiny, 1, 2).is_err());
}

#[test]
fn last_pair_of_distinguishable_signed_products() {
    // 17·97 = 2·8·103 + 1. The two constant arrays reach ±824 at X⁷,
    // adjacent residues in the auxiliary basis. A strict check against
    // floor(P/2) would reject both. Raising either bound loses uniqueness.
    let aux = [m(97), m(17)];
    let ct = [m(113)];
    let ring = Ring::new(8, &ct).unwrap();
    let mut table = [0; 16];
    let ntt = NegacyclicNtt::new(Ring::new(8, &aux).unwrap(), &[8, 3], &mut table).unwrap();
    assert!(BoundedProduct::new(ring, &ntt, 1, 104).is_err());
    let product = BoundedProduct::new(ring, &ntt, 1, 103).unwrap();
    product
        .with_factor(&[103; 8], &mut [0; 16], |factor| {
            for sign in [-1, 1] {
                let mut last = 0;
                factor.multiply(&[sign; 8], &mut [0; 16], |x| {
                    last = x;
                    Ok(())
                })?;
                assert_eq!(last, 824 * i128::from(sign));
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn quotient_handles_signed_endpoints_and_nonunits() {
    assert!(m(8).centered_quotient(1).is_err());
    for q in [3_i128, 7, 17, 65, (1 << 62) - 1] {
        for x in [
            i128::MIN,
            // 2^128 mod 65 = 61. At magnitude 2^127−33, Barrett leaves
            // 95, near 3q/2. One correction gives 30 on the positive side.
            i128::MIN + 33,
            i128::MAX - 32,
            -q,
            -q / 2 - 1,
            -q / 2,
            0,
            q / 2,
            q / 2 + 1,
            q,
            i128::MAX,
        ] {
            // Divide first so neither endpoint overflows on adding half q.
            let (k, r) = (x / q, x % q);
            let adjust = i128::from(r > q / 2) - i128::from(r < -q / 2);
            assert_eq!(
                m(q as u64).centered_quotient(x).unwrap(),
                ((r - adjust * q) as i64, -k - adjust)
            );
        }
    }
}

#[test]
fn threshold_quotients_cross_the_word_boundary() {
    let pair = [AUXILIARY[0], AUXILIARY[1]];
    let basis = pair.map(|(q, _)| m(q));
    let roots = pair.map(|(_, root)| root);
    let n = 16384;
    let mut table = vec![0; 2 * n];
    let ntt = NegacyclicNtt::new(Ring::new(n, &basis).unwrap(), &roots, &mut table).unwrap();
    let threshold = THRESHOLD[0].0;
    for (q, b) in [(threshold, threshold / 2), (TRANSPORT[1].0, 1)] {
        let a = q / 2;
        let ct = [m(q)];
        let ring = Ring::new(n, &ct).unwrap();
        let product = BoundedProduct::new(ring, &ntt, a, b).unwrap();
        if b == 1 {
            assert!(BoundedProduct::new(ring, &ntt, a, a).is_err());
        }
        product
            .with_factor(&vec![b as i64; n], &mut vec![0; 2 * n], |factor| {
                for sign in [1, -1] {
                    let mut j = 0;
                    factor.multiply(&vec![sign * a as i64; n], &mut vec![0; 2 * n], |x| {
                        // j+1 positive terms and n−1−j wraps. No wraps at n−1.
                        let expected = (2 * j + 2 - n as i128)
                            * i128::from(sign)
                            * i128::from(a)
                            * i128::from(b);
                        assert_eq!(x, expected);
                        let (d, r) = ct[0].centered_quotient(x)?;
                        let q = i128::from(q);
                        assert_eq!(i128::from(d), (x + q / 2).rem_euclid(q) - q / 2);
                        assert_eq!(x + q * r, i128::from(d));
                        assert_ne!(x + q * (r + 1), i128::from(d));
                        if j == n as i128 - 1 && b != 1 {
                            assert_eq!(d, sign * 4096);
                            assert_eq!(r, -i128::from(sign) * 18446744113974865920);
                        }
                        j += 1;
                        Ok(())
                    })?;
                    assert_eq!(j, n as i128);
                }
                Ok(())
            })
            .unwrap();
    }
}
