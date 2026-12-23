// SPDX-License-Identifier: LGPL-3.0-only

use super::{AUX_ROOTS, N, P, Q, ROOTS, boundary_phase, modulus};
use crate::Tensor;
use plico_math::rns::{NegacyclicNtt, PolyError, Ring};
use std::vec;

#[test]
fn tensor_rejects_different_degrees_and_a_seventh_limb() {
    // Use valid disjoint transforms. 97·193 covers 5·8·17 even though
    // folding at degree 16 would give the wrong sign at X⁸.
    let q = [modulus(17)];
    let p = [97, 193, 113, 241, 257, 337, 353].map(modulus);
    let (mut qt, mut pt) = ([0; 8], [0; 56]);
    let a = NegacyclicNtt::new(Ring::new(8, &q).unwrap(), &[3], &mut qt).unwrap();
    let b = NegacyclicNtt::new(Ring::new(16, &p[..2]).unwrap(), &[19, 8], &mut pt[..32]).unwrap();
    let t = modulus(5);
    assert!(matches!(
        Tensor::new(&a, &b, &t),
        Err(PolyError::RingMismatch)
    ));
    // The inverse table has six entries. Check the cap before capacity,
    // in both directions, so an insufficient P cannot hide a missing guard.
    let roots = [8, 3, 35, 44, 2, 30, 36];
    let b = NegacyclicNtt::new(Ring::new(8, &p).unwrap(), &roots, &mut pt).unwrap();
    for (src, aux) in [(&a, &b), (&b, &a)] {
        assert!(matches!(
            Tensor::new(src, aux, &t),
            Err(PolyError::InvalidBasis)
        ));
    }
}

#[test]
fn all_components_round_signed_integer_products() {
    let (q, p) = ([modulus(17)], [97, 113].map(modulus));
    let ring = Ring::new(8, &q).unwrap();
    let (mut qt, mut pt) = ([0; 8], [0; 16]);
    let ntt = NegacyclicNtt::new(ring, &[3], &mut qt).unwrap();
    let aux = NegacyclicNtt::new(Ring::new(8, &p).unwrap(), &[8, 35], &mut pt).unwrap();
    let t = modulus(5);
    let ctx = Tensor::new(&ntt, &aux, &t).unwrap();
    let mut cases = vec![
        [[8; 8], [8; 8], [-8; 8], [-8; 8]],
        [[8; 8]; 4],
        [
            [-1, 2, -3, 4, 0, 8, -8, 3],
            [2; 8],
            [4; 8],
            [0, 2, 4, 6, 8, -3, -5, -7],
        ],
    ];
    for delta in -2..=2 {
        let mut a = [[0; 8]; 4];
        a[0][0] = 1;
        // 5⁻¹=7. A lift off by 17 adds 5 to the rounded constant.
        a[2][0] = ((7_i64 * (8 + delta) + 8).rem_euclid(17)) - 8;
        cases.push(a);
    }
    for values in cases {
        let src = values.map(|a| a.map(|x| x.rem_euclid(17) as u64));
        let [a, b, c, d] = src.each_ref().map(|x| ring.import_coeffs(x).unwrap());
        let mut out = [99; 24];
        let mut scratch = vec![42; ctx.scratch_words() + 1];
        assert!(
            ctx.multiply(
                [&a, &b],
                [&c, &d],
                &mut out,
                &mut scratch[..ctx.scratch_words() - 1]
            )
            .is_err()
        );
        assert_eq!(out, [99; 24]);
        ctx.multiply([&a, &b], [&c, &d], &mut out, &mut scratch)
            .unwrap();
        assert!(scratch.iter().all(|&x| x == 0));
        let mut exact = [0_i64; 24];
        for i in 0..2 {
            for h in 0..2 {
                for j in 0..8 {
                    for k in 0..8 {
                        let term = values[i][j] * values[2 + h][k];
                        exact[(i + h) * 8 + (j + k) % 8] += if j + k < 8 { term } else { -term };
                    }
                }
            }
        }
        assert_eq!(
            out,
            exact.map(|x| (5 * x + 8).div_euclid(17).rem_euclid(17) as u64)
        );
    }
    assert!(Tensor::new(&ntt, &ntt, &t).is_err());
    assert!(Tensor::new(&ntt, &aux, &modulus(34)).is_err());
    // Equal n does not give a coefficient in P the meaning of one in Q.
    let a = ring.import_coeffs(&[1; 8]).unwrap();
    let other = aux.ring().import_coeffs(&[1; 16]).unwrap();
    let mut out = [99; 24];
    let mut work = [42; 80];
    assert!(
        ctx.multiply([&a, &a], [&a, &other], &mut out, &mut work)
            .is_err()
    );
    assert!(
        ctx.multiply([&a, &a], [&a, &a], &mut out[..23], &mut work)
            .is_err()
    );
    assert_eq!(out, [99; 24]);
    assert_eq!(work, [42; 80]);
}

#[test]
fn capacity_includes_both_cross_terms() {
    // At n=8, Q=17 and t=5 an outer component reaches round(5·8·8²/17)=151.
    // A prime of 401 covers that but loses the middle component (301).
    // Enforce the public sufficient bound tnQ=680 even at P=641.
    let basis = [modulus(17)];
    let mut table = [0; 8];
    let q = NegacyclicNtt::new(Ring::new(8, &basis).unwrap(), &[3], &mut table).unwrap();
    for (p, root) in [(401, 30), (641, 16), (769, 27)] {
        let aux = [modulus(p)];
        let roots = [root];
        let mut table = [0; 8];
        let ntt = NegacyclicNtt::new(Ring::new(8, &aux).unwrap(), &roots, &mut table).unwrap();
        assert_eq!(Tensor::new(&q, &ntt, &modulus(5)).is_ok(), p > 680);
    }
}

#[test]
fn full_level_product_rounds_at_the_centered_boundary() {
    // Multiply by 1. Choose k with tu = (Q−1)/2 + δ + kQ. For a centered
    // input, subtracting Q also subtracts t from the rounded result. This
    // distinguishes a wrong lift even when the answer mod t is unchanged.
    let t = 65537_u64;
    let basis = Q.map(modulus);
    let aux = P.map(modulus);
    let q = Ring::new(N, &basis).unwrap();
    let p = Ring::new(N, &aux).unwrap();
    let (mut qt, mut pt) = (vec![0; 6 * N], vec![0; 6 * N]);
    let qntt = NegacyclicNtt::new(q, &ROOTS, &mut qt).unwrap();
    let pntt = NegacyclicNtt::new(p, &AUX_ROOTS, &mut pt).unwrap();
    let ctx = Tensor::new(&qntt, &pntt, &modulus(t)).unwrap();
    let mut identity = vec![0; 6 * N];
    let mut values = vec![0; 6 * N];
    let mut expected = vec![0; 18 * N];
    let zero = vec![0; 6 * N];
    for (j, delta) in (-2_i64..=2).enumerate() {
        let (u, k) = boundary_phase(delta);
        // u>Q/2 iff 2k+1>t, or equality and δ>0.
        let negative = 2 * k + 1 > t as i64 || (2 * k + 1 == t as i64 && delta > 0);
        let h = k + i64::from(delta > 0) - i64::from(negative) * t as i64;
        for (i, &m) in Q.iter().enumerate() {
            identity[i * N] = 1;
            values[i * N + j] = u[i];
            expected[i * N + j] = h.rem_euclid(m as i64) as u64;
        }
    }
    let (a, b, z) = (
        q.import_coeffs(&identity).unwrap(),
        q.import_coeffs(&values).unwrap(),
        q.import_coeffs(&zero).unwrap(),
    );
    let mut out = vec![0; expected.len()];
    ctx.multiply(
        [&a, &z],
        [&b, &z],
        &mut out,
        &mut vec![0; ctx.scratch_words()],
    )
    .unwrap();
    for (x, y) in out.iter().zip(expected) {
        assert_eq!(*x, y);
    }
}

#[test]
fn six_primes_cover_the_signed_middle_component_in_either_order() {
    // At X^(n−1) every term has the same sign: the cross terms reach
    // ±2nM². Dropping a prime loses the rounding window; reversing the
    // auxiliary primes and roots together must preserve all Q residues.
    let n = N;
    let qs = Q.map(modulus);
    let q = Ring::new(n, &qs).unwrap();
    let mut qt = vec![0; q.residue_count()];
    let ntt = NegacyclicNtt::new(q, &ROOTS, &mut qt).unwrap();
    let t = modulus(65537);
    let mut p = P.map(modulus);
    let mut roots = AUX_ROOTS;
    let mut table = vec![0; 6 * n];
    let short = NegacyclicNtt::new(
        Ring::new(n, &p[..5]).unwrap(),
        &roots[..5],
        &mut table[..5 * n],
    )
    .unwrap();
    assert!(Tensor::new(&ntt, &short, &t).is_err());
    for _ in 0..2 {
        let aux = NegacyclicNtt::new(Ring::new(n, &p).unwrap(), &roots, &mut table).unwrap();
        let ctx = Tensor::new(&ntt, &aux, &t).unwrap();
        let mut work = vec![0; ctx.scratch_words()];
        let mut out = vec![0; 3 * q.residue_count()];
        let pos: std::vec::Vec<_> = Q
            .iter()
            .flat_map(|x| core::iter::repeat_n(x / 2, n))
            .collect();
        let neg: std::vec::Vec<_> = pos.iter().map(|x| x + 1).collect();
        let a = q.import_coeffs(&pos).unwrap();
        for (sign, src) in [(1, &pos), (-1, &neg)] {
            let b = q.import_coeffs(src).unwrap();
            ctx.multiply([&a, &a], [&b, &b], &mut out, &mut work)
                .unwrap();
            super::profile::check_extreme_tensor(&out, sign);
        }
        p.reverse();
        roots.reverse();
    }
}
