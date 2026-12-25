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
    // Four live inputs suffice. Their first three slots become the tensor
    // and the fourth can hold the centered remainder after interpolation.
    // The seven auxiliary limbs set both sizes here.
    assert_eq!(product.scratch_words(), 4 * 8 * 7 + 7);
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
    for len in [23, 25] {
        let mut dst = vec![99; len];
        assert_eq!(
            product.multiply([&x, &y], [&z, &w], &mut dst, &mut work),
            Err(PolyError::WrongLength)
        );
        assert!(dst.iter().all(|&x| x == 99));
    }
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
fn more_source_limbs_than_auxiliary_limbs() {
    // Q = 17·97, P = 65537 > 3·8·Q. Now Q sets the scratch size.
    // Use ±824 across both limbs to catch a projection using one digit.
    let mut source = Basis::new(8, &[17, 97]);
    let mut aux = Basis::new(8, &[65537]);
    let (q, p) = (source.transform(), aux.transform());
    let mut table = vec![0; CiphertextProduct::table_words(&q, &p).unwrap()];
    let op = CiphertextProduct::new(&q, &p, &m(3), &mut table).unwrap();
    let mut work = [91; 4 * 16 + 2];
    assert_eq!(op.scratch_words(), work.len());
    let mut out = [92; 48];
    let mut a = [0; 16];
    let mut b = [0; 16];
    let mut expected = [0; 48];
    // (MX⁷,−MX)(−MX,MX⁷) = M²(1,X²−X⁶,1), since X⁸ = −1.
    let h = (3 * 824 * 824 + 824) / 1649;
    for (i, modulus) in [17, 97].into_iter().enumerate() {
        a[8 * i + 7] = modulus / 2;
        b[8 * i + 1] = modulus / 2 + 1;
        expected[8 * i] = h % modulus;
        expected[16 + 8 * i + 2] = h % modulus;
        expected[16 + 8 * i + 6] = (modulus - h % modulus) % modulus;
        expected[32 + 8 * i] = h % modulus;
    }
    let [x, y] = [&a, &b].map(|v| q.ring().import_coeffs(v).unwrap());
    assert_eq!(
        op.multiply([&x, &y], [&y, &x], &mut out, &mut work[1..]),
        Err(PolyError::WrongLength)
    );
    assert_eq!(out, [92; 48]);
    assert_eq!(work, [91; 66]);
    op.multiply([&x, &y], [&y, &x], &mut out, &mut work)
        .unwrap();
    assert_eq!(out, expected);
    assert_eq!(work, [0; 66]);
}

// M²/Q=(Q−2)/4+1/(4Q) for M=(Q−1)/2. The last term breaks exact
// half ties away from zero. Reducing Q modulo 4q changes the integer
// answer by a multiple of q and keeps all products below 2^126.
fn check_dense(qs: &[u64], n: usize, t: u64, sign: i128, out: &[u64]) {
    for (i, limb) in out.chunks_exact(n).enumerate() {
        let q = i128::from(qs[i % qs.len()]);
        let rem = qs.iter().fold(1, |x, &v| x * i128::from(v) % (4 * q));
        let terms = if i / qs.len() == 1 { 2 } else { 1 };
        for (j, &got) in limb.iter().enumerate() {
            // j+1 positive terms and n−1−j wrapped terms. At n−1 the
            // middle component reaches the full signed bound ±2nM².
            let k = sign * terms * (2 * j as i128 + 2 - n as i128);
            let x = k * i128::from(t) * (rem - 2);
            assert_eq!(
                i128::from(got),
                (x + 2 - i128::from(k < 0)).div_euclid(4).rem_euclid(q)
            );
        }
    }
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
        let dense = |negative: bool| -> Vec<u64> {
            qs.iter()
                .flat_map(|&q| core::iter::repeat_n(q / 2 + u64::from(negative), n))
                .collect()
        };
        let (pos, neg) = (dense(false), dense(true));
        let f = ring.import_coeffs(&pos).unwrap();
        let g = ring.import_coeffs(&neg).unwrap();
        // Put −M on each side in turn. Otherwise a canonical lift of
        // just the first left input can escape the signed checks above.
        for (lhs, rhs, sign) in [(&f, &f, 1), (&g, &f, -1), (&f, &g, -1)] {
            op.multiply([lhs, lhs], [rhs, rhs], &mut out, &mut scratch)
                .unwrap();
            check_dense(&qs, n, t.value(), sign, &out);
            assert!(scratch.iter().all(|&x| x == 0));
        }
    }
}

#[test]
#[cfg(feature = "v1")]
#[cfg_attr(debug_assertions, ignore = "full-size tensor")]
fn level_zero_product_rounds_at_the_exact_half_step() {
    let ring = plico_bfv::v1::Profile::Small.threshold();
    let n = ring.degree();
    let qs: Vec<_> = ring.moduli().iter().map(|q| q.value()).collect();
    let mut basis = Basis::new(n, &qs);
    let mut aux = Basis::new(n, &primes(n, 60, 6));
    let (a, b) = (basis.transform(), aux.transform());
    let mut table = vec![0; CiphertextProduct::table_words(&a, &b).unwrap()];
    let t = 65537i128;
    let op = CiphertextProduct::new(&a, &b, &m(t as u64), &mut table).unwrap();
    let mut scratch = vec![99; op.scratch_words() + 1];
    let w = ring.residue_count();
    let mut one = vec![0; w];
    let mut x = vec![0; w];
    let mut expected = vec![0; w];
    // Choose x with t·x ≡ (Q−1)/2+δ mod Q. Write 2t·x=cQ+2δ−1.
    // The unique odd c in (−t,t) gives the centered lift. The fractional
    // part is just below 1/2 for δ≤0 and just above for δ>0. Losing even a
    // single bit in the centered remainder changes one of these answers.
    // d ≤ 2tq < 2^71 and every factor is < 2^53.
    let q_mod = |d| qs.iter().fold(1i128, |x, &q| x * i128::from(q) % d);
    let r = q_mod(2 * t);
    for (j, delta) in (-2..=2).enumerate() {
        let error = 2 * delta - 1;
        let c = (-t + 2..t)
            .step_by(2)
            .find(|c| (c * r + error) % (2 * t) == 0)
            .unwrap();
        for (i, &qi) in qs.iter().enumerate() {
            let q = i128::from(qi);
            one[i * n] = 1;
            // Reducing Q mod 2tq keeps the division exact and leaves x
            // unchanged mod q. No projection or inverse from the library.
            let v = c * q_mod(2 * t * q) + error;
            assert_eq!(v % (2 * t), 0);
            x[i * n + j] = (v / (2 * t)).rem_euclid(q) as u64;
            expected[i * n + j] = (c.div_euclid(2) + i128::from(delta > 0)).rem_euclid(q) as u64;
        }
    }
    // 1·(−1) rounds to zero. Extending Q−1 without centering would
    // instead give t, which is invisible after reduction modulo t.
    for (limb, &q) in x.chunks_exact_mut(n).zip(&qs) {
        limb[n - 1] = q - 1;
    }
    let zero = vec![0; w];
    let [one, x, z] = [&one, &x, &zero].map(|v| ring.import_coeffs(v).unwrap());
    let mut out = vec![99; 3 * w];
    for (side, want) in [
        ([&x, &z], [&expected, &expected, &zero]),
        ([&z, &x], [&zero, &expected, &expected]),
    ] {
        op.multiply([&one, &one], side, &mut out, &mut scratch)
            .unwrap();
        for (got, reference) in out.chunks_exact(w).zip(want) {
            assert_eq!(got, reference.as_slice());
        }
        assert!(scratch.iter().all(|&x| x == 0));
    }
}

#[cfg(feature = "v1")]
#[test]
fn dealer_workspace_tracks_the_committee_and_auxiliary_basis() {
    use plico_bfv::{
        Error,
        v1::{Commitments, Profile, Request, Setup, fixture::Fixture},
    };

    let hashes = Commitments::default();
    let mut table = vec![0; Setup::WORDS];
    let setup = Setup::new(&mut table).unwrap();
    let request = Request {
        chain: [1; 32],
        contract: [2; 20],
        id: [3; 32],
        committee: [4; 32],
    };
    let n = 16384;
    let qs: Vec<_> = Profile::Small
        .transport()
        .moduli()
        .iter()
        .map(|q| q.value())
        .collect();
    let mut dkg = Basis::new(n, &qs);
    let dkg = dkg.transform();
    for m in [1, 2, 3, 13] {
        let mut aux = Basis::new(n, &primes(n, 62, m));
        let aux = aux.transform();
        for (profile, parties) in [
            (Profile::Minimum, 3),
            (Profile::Micro, 9),
            (Profile::Small, 19),
        ] {
            let fixture = Fixture::new(&hashes, &setup, profile, request, &dkg, &aux);
            if m == 1 {
                // One 62-bit prime cannot cover 2n·floor(q/2) for a 55-bit limb.
                assert!(matches!(
                    fixture,
                    Err(Error::Arithmetic(PolyError::InsufficientWindow))
                ));
            } else {
                // The matrix takes 6N per party. Each auxiliary prime adds
                // four prepared key limbs and two operands to the fixed 10N.
                // A fixed two-prime size or a separate constant breaks this bound.
                let expected = (6 * parties + 10 + 6 * m) * n;
                let f = fixture.unwrap();
                assert_eq!(f.scratch_words(), expected);
                assert_eq!(Fixture::READ_C0_WORDS, 4 * n);
                assert_eq!(f.c0_words(), 2 * m * n);
                assert_eq!(Fixture::AGGREGATE_WORDS, 12 * n);
                // At 13 primes the local key check (26n) exceeds both
                // totals plus row decryption (24n + 8). Summing those
                // phases wastes space; always using the latter truncates it.
                assert_eq!(f.recovery_words(), (2 * m * n).max(24 * n + 8));
                assert!(f.recovery_words() <= f.scratch_words());
            }
        }
    }
}

#[cfg(all(
    feature = "v1",
    target_pointer_width = "64",
    any(target_os = "linux", target_os = "macos")
))]
#[path = "arithmetic/witness.rs"]
mod witness;

#[cfg(all(
    feature = "v1",
    target_pointer_width = "64",
    any(target_os = "linux", target_os = "macos")
))]
#[path = "arithmetic/sharing.rs"]
mod sharing;

#[cfg(all(
    feature = "v1",
    target_pointer_width = "64",
    any(target_os = "linux", target_os = "macos")
))]
#[test]
#[cfg_attr(debug_assertions, ignore = "native release allocation counts")]
fn native_resource_limits() {
    use allocation_counter::measure;
    use plico_bfv::v1::{Commitments, Profile};
    use std::hint::black_box;

    // Measure the one-time load of the permutation constants separately.
    let setup = measure(|| {
        black_box(Commitments::default());
    });
    let ring = Profile::Small.threshold();
    let n = ring.degree();
    let qs: Vec<_> = ring.moduli().iter().map(|m| m.value()).collect();
    let mut basis = Basis::new(n, &qs);
    let mut aux = Basis::new(n, &primes(n, 60, 6));
    let (q, p) = (basis.transform(), aux.transform());
    let t = m(65537);
    let mut table = vec![0; CiphertextProduct::table_words(&q, &p).unwrap()];
    let op = CiphertextProduct::new(&q, &p, &t, &mut table).unwrap();
    let mut work = vec![91; op.scratch_words()];
    let mut out = vec![92; 3 * ring.residue_count()];
    // #25 square: four separate arrays of M=(Q−1)/2. Include the four
    // imports and clearing. Check the full tensor outside the counter.
    let input: Vec<_> = qs
        .iter()
        .flat_map(|q| core::iter::repeat_n(q / 2, n))
        .collect();
    let inputs = [input.clone(), input.clone(), input.clone(), input];
    let square = measure(|| {
        let [a, b, c, d] = inputs.each_ref().map(|v| ring.import_coeffs(v).unwrap());
        op.multiply([&a, &b], [&c, &d], &mut out, &mut work)
            .unwrap();
    });
    check_dense(&qs, n, t.value(), 1, &out);
    assert!(work.iter().all(|&x| x == 0));

    // tM/Q = 32768.5 − t/(2Q). Rounding up changes every output.
    // Include construction of the single-target projection.
    let mut scratch = vec![93; decode_words(ring).unwrap()];
    let decoded = measure(|| {
        let phase = ring.import_coeffs(&inputs[0]).unwrap();
        decode(&phase, &t, &mut out[..n], &mut scratch).unwrap();
    });
    assert!(out[..n].iter().all(|&x| x == 32768));
    assert!(scratch.iter().all(|&x| x == 0));
    let mut observed = format!(
        "v1-setup.requests {}\nv1-setup.bytes {}\n\
         small-square.requests {}\nsmall-square.scratch-bytes {}\n\
         small-decode.requests {}\nsmall-decode.scratch-bytes {}\n",
        setup.count_total,
        setup.bytes_total,
        square.count_total,
        work.len() * 8,
        decoded.count_total,
        scratch.len() * 8,
    );
    witness::measure_rows(&mut observed);
    sharing::measure_distributions(&mut observed);
    let limits = include_str!("../../../testing/native-limits.txt");
    assert!(observed == limits, "observed:\n{observed}limits:\n{limits}");
}

#[test]
#[ignore = "wide products and every rounding boundary"]
fn full_degree_products_and_midpoints() {
    // Keep the seven-limb sweep and carry through two eight-term blocks
    // on a short ring. Both projection directions and decode need digit 17.
    for (n, limbs) in degrees().map(|n| (n, 7)).chain([(64, 17)]) {
        let qs = primes(n, 53, limbs);
        let mut q = Basis::new(n, &qs);
        let mut p = Basis::new(n, &primes(n, 62, limbs));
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
        check_dense(&qs, n, t, 1, &out);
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
