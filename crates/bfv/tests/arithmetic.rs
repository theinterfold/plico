// SPDX-License-Identifier: LGPL-3.0-only

#[path = "../../../testing/fixtures.rs"]
mod fixtures;
use fixtures::{Basis, degrees, modulus as m, primes};
use plico_bfv::{CiphertextProduct, decode, decode_words};
use plico_math::rns::{PolyError, Ring};

#[test]
fn decode_rounds_across_the_final_wrap() {
    // At Q=17,t=5 the last two values give 4 and 0. Check the same
    // transition for a product of primes and an even plaintext modulus.
    for (qs, t) in [(vec![17], 5), (vec![7, 11, 13], 8), (vec![35], 6)] {
        let basis: Vec<_> = qs.iter().copied().map(m).collect();
        let ring = Ring::new(1, &basis).unwrap();
        let q = qs.iter().product::<u64>();
        let mut work = vec![99; decode_words(ring).unwrap()];
        let mut out = [99];
        for u in 0..q {
            let residues: Vec<_> = qs.iter().map(|p| u % p).collect();
            let phase = ring.import_coeffs(&residues).unwrap();
            if u == 0 {
                for len in 0..work.len() {
                    assert!(decode(&phase, &m(t), &mut out, &mut work[..len]).is_err());
                }
                assert!(decode(&phase, &m(t), &mut [0; 2], &mut work).is_err());
                assert!(work.iter().all(|&x| x == 99));
                assert!(decode(&phase, &basis[0], &mut out, &mut work).is_err());
                assert_eq!(out, [99]);
            }
            decode(&phase, &m(t), &mut out, &mut work).unwrap();
            assert_eq!(out, [(t * u + q / 2) / q % t]);
            assert!(work.iter().all(|&x| x == 0));
        }
    }
}

#[test]
fn multiplication_sizes_tables_from_both_bases() {
    // At n=8 and t=5 one outer term fits in 401, but the two middle
    // terms need a wider window. Seven auxiliary limbs must also work.
    let mut basis = Basis::new(8, &[17]);
    let a = basis.transform();
    for prime in [401, 641, 769] {
        let mut aux = Basis::new(8, &[prime]);
        let b = aux.transform();
        let mut buf = vec![0; CiphertextProduct::table_words(&a, &b).unwrap()];
        assert_eq!(
            CiphertextProduct::new(&a, &b, &m(5), &mut buf).is_ok(),
            prime > 5 * 8 * 17
        );
    }
    // Both have ample capacity, but the first changes the wrap sign at X⁸
    // and the second makes Q noninvertible modulo the auxiliary product.
    for (n, qs) in [(16, [97, 193]), (8, [17, 193])] {
        let mut aux = Basis::new(n, &qs);
        let b = aux.transform();
        let mut buf = vec![0; CiphertextProduct::table_words(&a, &b).unwrap()];
        assert!(CiphertextProduct::new(&a, &b, &m(5), &mut buf).is_err());
    }
    let mut aux = Basis::new(8, &primes(8, 10, 7));
    let b = aux.transform();
    let words = CiphertextProduct::table_words(&a, &b).unwrap();
    let mut table = vec![0; words];
    assert!(CiphertextProduct::new(&a, &b, &m(17), &mut table).is_err());
    assert!(CiphertextProduct::new(&a, &b, &m(5), &mut table[1..]).is_err());
    let product = CiphertextProduct::new(&a, &b, &m(5), &mut table).unwrap();
    // Distinct polynomials expose a swapped or omitted cross term.
    let values = [
        [8_i64; 8],
        [-1, 2, -3, 4, 0, 8, -8, 3],
        [4; 8],
        [0, 2, 4, 6, 8, -3, -5, -7],
    ];
    let input = values.map(|xs| xs.map(|x| x.rem_euclid(17) as u64));
    let [x, y, z, w] = input.each_ref().map(|v| a.ring().import_coeffs(v).unwrap());
    let mut out = [99; 24];
    let mut work = vec![55; product.scratch_words()];
    // Same length and canonical everywhere, but w belongs to another ring.
    let foreign = [m(97)];
    let ring = Ring::new(8, &foreign).unwrap();
    let other = ring.import_coeffs(w.residues()).unwrap();
    let wrong = product.multiply([&x, &y], [&z, &other], &mut out, &mut work);
    assert_eq!(wrong, Err(PolyError::RingMismatch));
    let short = product.multiply([&x, &y], [&z, &w], &mut out, &mut work[1..]);
    assert_eq!(short, Err(PolyError::WrongLength));
    assert_eq!(out, [99; 24]);
    assert!(work.iter().all(|&x| x == 55));
    product
        .multiply([&x, &y], [&z, &w], &mut out, &mut work)
        .unwrap();
    assert!(work.iter().all(|&x| x == 0));
    let mut exact = [0_i64; 24];
    for (i, lhs) in values[..2].iter().enumerate() {
        for (h, rhs) in values[2..].iter().enumerate() {
            for (j, a) in lhs.iter().enumerate() {
                for (k, b) in rhs.iter().enumerate() {
                    exact[8 * (i + h) + (j + k) % 8] += a * b * if j + k < 8 { 1 } else { -1 };
                }
            }
        }
    }
    assert_eq!(
        out,
        exact.map(|x| (5 * x + 8).div_euclid(17).rem_euclid(17) as u64)
    );
}

#[test]
#[cfg(feature = "v1")]
#[cfg_attr(debug_assertions, ignore = "full-size tensor")]
fn auxiliary_order_and_signed_tensor_at_level_zero() {
    let ring = plico_bfv::v1::Profile::Small.threshold();
    let n = ring.degree();
    let qs: Vec<_> = ring.moduli().iter().map(|m| m.value()).collect();
    let mut basis = Basis::new(n, &qs);
    let q = basis.transform();
    let mut primes = primes(n, 60, 6);
    let mut short = Basis::new(n, &primes[..5]);
    let p = short.transform();
    let mut table = vec![0; CiphertextProduct::table_words(&q, &p).unwrap()];
    let t = m(65537);
    // Five 60-bit primes cannot cover tnQ (over 342 bits). Six do.
    assert!(matches!(
        CiphertextProduct::new(&q, &p, &t, &mut table),
        Err(PolyError::InsufficientWindow)
    ));
    let mut plus = vec![0; ring.residue_count()];
    let mut minus = plus.clone();
    for (i, &qi) in qs.iter().enumerate() {
        plus[i * n] = qi / 2;
        minus[i * n] = qi / 2 + 1;
    }
    let a = ring.import_coeffs(&plus).unwrap();
    let b = ring.import_coeffs(&minus).unwrap();
    for _ in 0..2 {
        primes.reverse();
        let mut aux = Basis::new(n, &primes);
        let p = aux.transform();
        let mut table = vec![0; CiphertextProduct::table_words(&q, &p).unwrap()];
        let op = CiphertextProduct::new(&q, &p, &t, &mut table).unwrap();
        let mut scratch = vec![7; op.scratch_words()];
        let mut out = vec![7; 3 * plus.len()];
        // (M,-M)(-M,M) = (-M²,2M²,-M²), M=(Q−1)/2.
        // A canonical lift in place of −M adds Q and changes the rounded
        // product. The tiny signed term ±t/(4Q) decides the middle half tie.
        op.multiply([&a, &b], [&b, &a], &mut out, &mut scratch)
            .unwrap();
        for (i, limb) in out.chunks_exact(n).enumerate() {
            let qi = i128::from(qs[i % 6]);
            let rem = qs.iter().fold(1, |x, &v| x * i128::from(v) % (4 * qi));
            let k = [-1, 2, -1][i / 6];
            let rounded = (k * 65537 * (rem - 2) + 2 - i128::from(k < 0)).div_euclid(4);
            assert_eq!(i128::from(limb[0]), rounded.rem_euclid(qi));
            assert!(limb[1..].iter().all(|&x| x == 0));
        }
        assert!(scratch.iter().all(|&x| x == 0));
    }
}

#[test]
#[ignore = "wide products and every rounding boundary"]
fn full_degree_products_and_midpoints() {
    for n in degrees() {
        let qs = primes(n, 53, 7);
        let mut q = Basis::new(n, &qs);
        let mut p = Basis::new(n, &primes(n, 62, 7));
        let (q, p, t) = (q.transform(), p.transform(), u64::from(u16::MAX));
        let ring = q.ring();
        let mut table = vec![0; CiphertextProduct::table_words(&q, &p).unwrap()];
        let product = CiphertextProduct::new(&q, &p, &m(t), &mut table).unwrap();
        let mut work = vec![0; product.scratch_words()];
        let mut input: Vec<_> = qs.iter().flat_map(|q| vec![q / 2; n]).collect();
        let a = ring.import_coeffs(&input).unwrap();
        let mut out = vec![0; 3 * input.len()];
        product
            .multiply([&a, &a], [&a, &a], &mut out, &mut work)
            .unwrap();
        for (i, limb) in out.chunks_exact(n).enumerate() {
            // M²/Q=(Q−2)/4+1/(4Q) for M=(Q−1)/2. The last term
            // breaks exact half ties away from zero. Keep Q modulo 4q.
            let q = i128::from(qs[i % qs.len()]);
            let rem = qs.iter().fold(1, |x, &v| x * i128::from(v) % (4 * q));
            for (j, &got) in limb.iter().enumerate() {
                let k = (2 * j as i128 + 2 - n as i128) * if i / qs.len() == 1 { 2 } else { 1 };
                let x = k * i128::from(t) * (rem - 2);
                assert_eq!(
                    i128::from(got),
                    (x + 2 - i128::from(k < 0)).div_euclid(4).rem_euclid(q)
                );
            }
        }
        // Check both neighbors of ceil((2j+1)Q/(2t)). Reducing Q mod
        // 2tq changes that ceiling by a multiple of q and keeps products <2^124.
        for start in (0..t).step_by(n / 2) {
            for (&q, limb) in qs.iter().zip(input.chunks_exact_mut(n)) {
                let d = u128::from(2 * t);
                let rem = qs
                    .iter()
                    .fold(1, |x, &v| x * u128::from(v) % (d * u128::from(q)));
                for (i, pair) in limb.chunks_exact_mut(2).enumerate() {
                    let j = (start + i as u64) % t;
                    let u = (u128::from(2 * j + 1) * rem).div_ceil(d);
                    let v = (u % u128::from(q)) as u64;
                    pair.copy_from_slice(&[(v + q - 1) % q, v]);
                }
            }
            decode(
                &ring.import_coeffs(&input).unwrap(),
                &m(t),
                &mut out[..n],
                &mut work,
            )
            .unwrap();
            for (i, pair) in out[..n].chunks_exact(2).enumerate() {
                let j = (start + i as u64) % t;
                assert_eq!(pair, [j, (j + 1) % t]);
            }
        }
    }
}
