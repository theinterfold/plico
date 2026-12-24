// SPDX-License-Identifier: LGPL-3.0-only

use crate::rns::tests::modulus as m;
use crate::rns::*;
extern crate alloc;
use alloc::vec;

#[test]
fn centered_product_uses_each_operands_declared_limb() {
    let fields = [m(7), m(11)];
    let ring = Ring::new(8, &fields).unwrap();
    let aux = [m(17), m(97)];
    let mut table = [0; 16];
    let t = NegacyclicNtt::new(Ring::new(8, &aux).unwrap(), &[3, 8], &mut table).unwrap();
    let product = BoundedProduct::new(ring, &t, 5, 5).unwrap();
    // The same word 5 denotes −2 or +5. At index 7 no products wrap.
    let a = ring.import_coeffs(&[5; 16]).unwrap();
    let mut work = [77; 33];
    for (i, last) in [32, 200].into_iter().enumerate() {
        let mut got = vec![];
        product
            .multiply_centered(&a, &a, i, &mut work, |x| {
                got.push(x);
                Ok(())
            })
            .unwrap();
        assert_eq!((got.len(), got[7]), (8, last));
        assert_eq!(work, [0; 33]);
    }
    let other = t.ring().import_coeffs(a.residues()).unwrap();
    // Both rings have the same shape. A wrong left or right modulus
    // changes the centered lift even when the words themselves are valid.
    for (left, right, i, len, error) in [
        (&other, &a, 0, 32, PolyError::RingMismatch),
        (&a, &other, 0, 32, PolyError::RingMismatch),
        (&a, &a, 2, 32, PolyError::InvalidBasis),
        (&a, &a, 1, 31, PolyError::WrongLength),
    ] {
        assert_eq!(
            product.multiply_centered(left, right, i, &mut work[..len], |_| panic!()),
            Err(error)
        );
    }
}

#[test]
fn split_products_keep_both_digits_of_each_signed_coefficient() {
    let b = 1_i64 << 31;
    let ct = [m((1 << 62) - 1)];
    let ring = Ring::new(8, &ct).unwrap();
    let aux = [m(998244353), m(2013265921)];
    let mut table = [0; 16];
    // Primitive 16th roots: 3^((p−1)/16) and 31^((q−1)/16).
    let roots = [929031873, 196396260];
    let t = NegacyclicNtt::new(Ring::new(8, &aux).unwrap(), &roots, &mut table).unwrap();
    let plan = BoundedProduct::new(ring, &t, SplitProduct::BOUND, 1).unwrap();
    let max = (1_i64 << 61) - 1;
    let values = [max, -max, b / 2, -b / 2, b / 2 - 1, -b / 2 - 1, b, -b];
    let native = values.map(|x| x.rem_euclid(ct[0].value() as i64) as u64);
    let a = ring.import_coeffs(&native).unwrap();
    let x = ring.import_coeffs(&[0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    let mut work = [99; 33];
    let mut got = [0_i128; 8];
    let mut count = 0;
    plan.multiply_centered_split(&a, &x, 0, &mut work, |i, part| {
        assert_eq!(i, count % 8);
        match part {
            SplitProduct::High(h) => {
                assert!(count < 8);
                got[i] = h * i128::from(b);
            }
            SplitProduct::Low(l) => {
                assert!(count >= 8);
                assert!(l.abs() <= i128::from(b / 2));
                got[i] += l;
            }
        }
        count += 1;
        Ok(())
    })
    .unwrap();
    // Multiplication by X negates the wrapped coefficient. The inputs hit
    // both centered ties and the largest possible signed high digits.
    let mut expected = values.map(i128::from);
    expected.rotate_right(1);
    expected[0] = -expected[0];
    assert_eq!((got, count), (expected, 16));
    assert_eq!(work, [0; 33]);
    // A right operand over its declared bound must fail before either pass.
    work.fill(99);
    assert_eq!(
        plan.multiply_centered_split(&x, &a, 0, &mut work, |_, _| panic!()),
        Err(PolyError::BoundExceeded)
    );
    assert_eq!(work, [0; 33]);
    // Both passes need the declared window, even if this input is tiny.
    let short = BoundedProduct::new(ring, &t, SplitProduct::BOUND - 1, 1).unwrap();
    assert_eq!(
        short.multiply_centered_split(&x, &x, 0, &mut work, |_, _| panic!()),
        Err(PolyError::BoundExceeded)
    );
    // A cancelled high pass must clear both transforms and skip the low pass.
    work.fill(99);
    assert_eq!(
        plan.multiply_centered_split(&a, &x, 0, &mut work, |i, part| {
            assert!(i == 0 && matches!(part, SplitProduct::High(_)));
            Err(PolyError::WrongLength)
        }),
        Err(PolyError::WrongLength)
    );
    assert_eq!(work, [0; 33]);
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
                // Residue 110 represents −3 mod 113. A canonical lift in
                // place of centering would spoil the exact signed product.
                let residues = left.map(|x| x.rem_euclid(113) as u64);
                let poly = ring.import_coeffs(&residues)?;
                got.clear();
                work.fill(99);
                factor.multiply_limb(&poly, 0, &mut work, |x| {
                    got.push(x);
                    Ok(())
                })?;
                assert_eq!(got, &coeffs[..8]);
                assert_eq!(work, [0; 19]);
                assert!(
                    factor
                        .multiply_limb(&poly, 1, &mut work, |_| panic!())
                        .is_err()
                );
                assert!(
                    factor
                        .multiply_limb(&poly, 0, &mut work[..15], |_| panic!())
                        .is_err()
                );
                let other = ntt.ring().import_coeffs(&[0; 16])?;
                assert!(
                    factor
                        .multiply_limb(&other, 0, &mut work, |_| panic!())
                        .is_err()
                );
            }
            let mut work = [33; 16];
            for (n, len) in [(7, 16), (8, 15)] {
                let result = factor.multiply(&[1; 8][..n], &mut work[..len], |_| panic!());
                assert_eq!(result, Err(PolyError::WrongLength));
            }
            assert_eq!(work, [33; 16]);
            let result = factor.multiply(&[4; 8], &mut work, |_| panic!());
            assert_eq!(result, Err(PolyError::BoundExceeded));
            assert_eq!(work, [0; 16]);
            Ok(())
        })
        .unwrap();
    assert_eq!(prepared, [0; 17]);
    let mut prepare = |v: &[i64], len| product.with_factor(v, &mut prepared[..len], |_| Ok(()));
    assert_eq!(prepare(&[-6; 8], 16), Err(PolyError::BoundExceeded));
    assert_eq!(prepare(&right[..7], 16), Err(PolyError::WrongLength));
    assert_eq!(prepare(&right, 15), Err(PolyError::WrongLength));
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
fn prepared_limbs_keep_their_order_and_bounds() {
    let fields = [m(113), m(193)];
    let ring = Ring::new(8, &fields).unwrap();
    let basis = [m(17), m(97)];
    let aux = Ring::new(8, &basis).unwrap();
    let (mut table, mut other) = ([0; 16], [0; 16]);
    let ntt = NegacyclicNtt::new(aux, &[3, 8], &mut table).unwrap();
    let reversed = NegacyclicNtt::new(aux, &[6, 8], &mut other).unwrap();
    let ctx = BoundedProduct::new(ring, &ntt, 3, 1).unwrap();
    let mut inputs = [0; 16];
    inputs[7] = 3;
    inputs[8] = -2;
    let mut storage = [0; 32];
    assert!(matches!(
        ctx.prepare_left(&inputs, &mut storage[..31]),
        Err(PolyError::WrongLength)
    ));
    assert!(matches!(
        ctx.prepare_left(&[4; 16], &mut storage),
        Err(PolyError::BoundExceeded)
    ));
    let prepared = ctx.prepare_left(&inputs, &mut storage).unwrap();
    let mut scratch = [7; 17];
    let x = [0, 1, 0, 0, 0, 0, 0, 0];
    ctx.with_factor(&x, &mut [0; 16], |factor| {
        // 3X⁷·X wraps to −3; −2·X does not. Revisit limb 0 to detect
        // an in-place multiplication overwriting the public preparation.
        for i in [0, 1, 0] {
            let mut out = vec![];
            factor.multiply_prepared(&prepared, i, &mut scratch, |v| {
                out.push(v);
                Ok(())
            })?;
            let mut want = [0; 8];
            want[i] = [-3, -2][i];
            assert_eq!(out, want);
            assert_eq!(scratch, [0; 17]);
        }
        assert_eq!(
            factor.multiply_prepared(&prepared, 2, &mut scratch, |_| panic!()),
            Err(PolyError::InvalidBasis)
        );
        assert_eq!(
            factor.multiply_prepared(&prepared, 0, &mut scratch[..15], |_| panic!()),
            Err(PolyError::WrongLength)
        );
        scratch.fill(42);
        assert_eq!(
            factor.multiply_prepared(&prepared, 1, &mut scratch, |_| Err(PolyError::WrongLength)),
            Err(PolyError::WrongLength)
        );
        assert_eq!(scratch, [0; 17]);
        Ok(())
    })
    .unwrap();
    // Equal auxiliary primes do not establish ciphertext limb order, root
    // order or the lifting window. Limb 0 must still belong to modulus 113.
    let swapped = [m(193), m(113)];
    for (source, transform, bound) in [
        (Ring::new(8, &swapped).unwrap(), &ntt, 3),
        (ring, &reversed, 3),
        (ring, &ntt, 2),
    ] {
        let other = BoundedProduct::new(source, transform, bound, 1).unwrap();
        scratch.fill(42);
        assert!(
            other
                .with_factor(&x, &mut [0; 16], |f| f.multiply_prepared(
                    &prepared,
                    0,
                    &mut scratch,
                    |_| panic!()
                ))
                .is_err()
        );
        assert_eq!(scratch, [0; 17]);
    }
}

#[test]
fn last_pair_of_distinguishable_signed_products() {
    // 17·97 = 2·8·103 + 1. The two constant arrays reach ±824 at X⁷,
    // adjacent residues in the auxiliary basis. A strict check against
    // floor(P/2) would reject both. Raising either bound loses uniqueness.
    let ct = [m(113)];
    let ring = Ring::new(8, &ct).unwrap();
    let mut table = [0; 16];
    // At +824 the residues are (48,8) in basis (97,17). Using the first
    // word as a digit modulo 17 without reduction underflows 8+17−48.
    for (primes, roots) in [([97, 17], [8, 3]), ([17, 97], [3, 8])] {
        let aux = primes.map(m);
        let ntt = NegacyclicNtt::new(Ring::new(8, &aux).unwrap(), &roots, &mut table).unwrap();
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
}

#[test]
fn signed_window_uses_every_prime_in_either_order() {
    let ct = [m(193)];
    let ring = Ring::new(8, &ct).unwrap();
    // At n=8, 17=16·1+1 and 17·97·113=16·11646+1. The last
    // coefficient can reach either endpoint of the centered interval.
    // Dropping even the smallest prime loses the full signed range.
    for (primes, roots, bound) in [
        (&[17][..], &[3][..], 1),
        (&[17, 97, 113], &[3, 8, 35], 11646),
        (&[113, 97, 17], &[35, 8, 3], 11646),
    ] {
        let fields = primes.iter().copied().map(m).collect::<vec::Vec<_>>();
        let aux = Ring::new(8, &fields).unwrap();
        let words = aux.residue_count();
        let mut table = vec![0; words];
        let t = NegacyclicNtt::new(aux, roots, &mut table).unwrap();
        let plan = BoundedProduct::new(ring, &t, bound, 1).unwrap();
        assert!(matches!(
            BoundedProduct::new(ring, &t, bound + 1, 1),
            Err(PolyError::InsufficientWindow)
        ));
        let mut right = vec![99; words + 1];
        let mut work = vec![99; words + 1];
        plan.with_factor(&[1; 8], &mut right, |factor| {
            for a in [bound as i64, -(bound as i64)] {
                let mut got = vec![];
                factor.multiply(&[a; 8], &mut work, |x| {
                    got.push(x);
                    Ok(())
                })?;
                // At degree j there are j+1 positive terms and 7−j wraps.
                assert_eq!(got, [-6, -4, -2, 0, 2, 4, 6, 8].map(|c| c * i128::from(a)));
                assert!(work.iter().all(|&x| x == 0));
            }
            Ok(())
        })
        .unwrap();
        assert!(right.iter().all(|&x| x == 0));
        // Even a redundant last prime must be disjoint from composite limbs.
        let shared = [m(3 * primes.last().unwrap())];
        assert!(matches!(
            BoundedProduct::new(Ring::new(8, &shared).unwrap(), &t, 1, 1),
            Err(PolyError::RingMismatch)
        ));
    }
}

#[test]
fn consumer_error_stops_scalar_delivery_and_clears_both_operands() {
    let ct = [m(193)];
    let ring = Ring::new(8, &ct).unwrap();
    let primes = [17, 97, 113, 241].map(m);
    for count in 1..=4 {
        let aux = Ring::new(8, &primes[..count]).unwrap();
        let mut table = vec![0; aux.residue_count()];
        let t = NegacyclicNtt::new(aux, &[3, 8, 35, 44][..count], &mut table).unwrap();
        let plan = BoundedProduct::new(ring, &t, 1, 1).unwrap();
        let mut work = vec![99; plan.operand_words() + 1];
        let mut right = work.clone();
        let mut seen = 0;
        let result = plan.with_factor(&[1; 8], &mut right, |factor| {
            factor.multiply(&[1; 8], &mut work, |x| {
                // j+1 positive terms minus 7−j wraps. Stop after three
                // coefficients on both the two-prime and general lifts.
                assert_eq!(x, 2 * seen - 6);
                seen += 1;
                if seen == 3 {
                    Err(PolyError::WrongLength)
                } else {
                    Ok(())
                }
            })
        });
        assert_eq!(result, Err(PolyError::WrongLength));
        assert_eq!(seen, 3);
        assert!(work.iter().chain(&right).all(|&x| x == 0));
    }
}

#[test]
fn prepared_stride_and_last_root_are_bound_before_delivery() {
    let fields = [m(7), m(11)];
    let ring = Ring::new(8, &fields).unwrap();
    let primes = [17, 97, 113].map(m);
    let aux = Ring::new(8, &primes).unwrap();
    let mut table = [0; 24];
    let t = NegacyclicNtt::new(aux, &[3, 8, 35], &mut table).unwrap();
    let plan = BoundedProduct::new(ring, &t, 3, 1).unwrap();
    let mut storage = [0; 48];
    let prepared = plan.prepare_left(&[3; 16], &mut storage).unwrap();
    // All buffers have room for limb 1 even at the wrong stride. Changing
    // only the final root to −ψ must also fail. An independently built plan
    // with the same roots and a wider window can reuse this preparation.
    for (count, root, expected) in [
        (2, 35, Err(PolyError::RingMismatch)),
        (3, 113 - 35, Err(PolyError::OrderMismatch)),
        (3, 35, Ok(())),
    ] {
        let roots = [3, 8, root];
        let mut table = [0; 24];
        let aux = Ring::new(8, &primes[..count]).unwrap();
        let t = NegacyclicNtt::new(aux, &roots[..count], &mut table[..8 * count]).unwrap();
        let other = BoundedProduct::new(ring, &t, 4, 1).unwrap();
        let (mut right, mut work) = ([77; 25], [99; 25]);
        let mut got = vec![];
        let result = other.with_factor(&[1; 8], &mut right, |factor| {
            factor.multiply_prepared(&prepared, 1, &mut work, |x| {
                got.push(x);
                Ok(())
            })
        });
        assert_eq!(result, expected);
        if expected.is_ok() {
            assert_eq!(got, [-18, -12, -6, 0, 6, 12, 18, 24]);
        } else {
            assert!(got.is_empty());
        }
        assert_eq!((right, work), ([0; 25], [0; 25]));
    }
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
