// SPDX-License-Identifier: LGPL-3.0-only

use super::{N, Q, boundary_phase, modulus};
use crate::decode;
use plico_math::rns::{PolyError, Ring};
use std::vec;

#[test]
fn midpoint() {
    // For odd Q and t, the phases immediately across Q/2 round to
    // (t−1)/2 and (t+1)/2. An approximate lift can round both upwards.
    let basis = Q.map(modulus);
    let ring = Ring::new(N, &basis).unwrap();
    let mut input = vec![0; ring.residue_count()];
    super::profile::midpoint(&mut input);
    let phase = ring.import_coeffs(&input).unwrap();
    let mut out = vec![99; N];
    decode(
        &phase,
        &modulus(65537),
        &mut out,
        &mut vec![0; input.len() + 34],
    )
    .unwrap();
    assert_eq!(out[..5], super::profile::MIDPOINT_EXACT);
    assert!(out[5..].iter().all(|&x| x == 0));
}

#[test]
fn rounding_wraps_at_the_last_threshold() {
    // The integer shifts 500 and 17 reduce to 4 mod 8 and 5 mod 6.
    // Reducing Q first and then halving gives 0 and 2, even at phase zero.
    for (q, t) in [(17, 5), (1001, 8), (35, 6)] {
        let basis = if q == 1001 {
            vec![modulus(7), modulus(11), modulus(13)]
        } else {
            vec![modulus(q)]
        };
        let ring = Ring::new(1, &basis).unwrap();
        for u in 0..q {
            // Direct integer division includes 15 → 4, 16 → 0 for (17,5).
            // Truncation loses the interval that rounds up to t.
            let input: std::vec::Vec<_> = basis.iter().map(|m| u % m.value()).collect();
            let mut out = [99];
            let mut work = [77; 16];
            decode(
                &ring.import_coeffs(&input).unwrap(),
                &modulus(t),
                &mut out,
                &mut work,
            )
            .unwrap();
            assert_eq!(out, [(t * u + q / 2) / q % t]);
            assert_eq!(work, [0; 16]);
        }
    }
}

#[test]
fn every_full_level_threshold_has_two_sides() {
    const T: u64 = 65537;
    let basis = Q.map(modulus);
    let n = N;
    let ring = Ring::new(n, &basis).unwrap();
    let mut input = vec![0; ring.residue_count()];
    let mut work = vec![0; input.len() + 34];
    let mut out = vec![0; n];
    // For d=2t, reducing the numerator modulo d·q before division
    // changes ceil(num/d) by a multiple of q. Products here are < 2^124.
    // Check u_j−1 and u_j, including the final wrap, in full-size batches.
    for first in (0..T).step_by(n / 2) {
        for (&q, limb) in Q.iter().zip(input.chunks_exact_mut(n)) {
            let d = u128::from(2 * T);
            let product = Q
                .iter()
                .fold(1_u128, |x, &p| x * u128::from(p) % (d * u128::from(q)));
            for (i, pair) in limb.chunks_exact_mut(2).enumerate() {
                let j = (first + i as u64) % T;
                let u = (u128::from(2 * j + 1) * product).div_ceil(d);
                let x = (u % u128::from(q)) as u64;
                pair.copy_from_slice(&[(x + q - 1) % q, x]);
            }
        }
        decode(
            &ring.import_coeffs(&input).unwrap(),
            &modulus(T),
            &mut out,
            &mut work,
        )
        .unwrap();
        for (i, pair) in out.chunks_exact(2).enumerate() {
            let j = (first + i as u64) % T;
            assert_eq!(pair, [j, (j + 1) % T]);
        }
    }
    // Crossing δ=1 changes the nearest integer from k to k+1.
    for delta in -2_i64..=2 {
        let (u, k) = boundary_phase(delta);
        let mut answer = [0];
        decode(
            &Ring::new(1, &basis).unwrap().import_coeffs(&u).unwrap(),
            &modulus(T),
            &mut answer,
            &mut work,
        )
        .unwrap();
        assert_eq!(answer, [(k as u64 + u64::from(delta > 0)) % T]);
    }
}

#[test]
fn reject_missing_inverse_invalid_phase_and_short_buffers() {
    let basis = [modulus(15)];
    let r = Ring::new(1, &basis).unwrap();
    assert!(r.import_coeffs(&[15]).is_err());
    let phase = r.import_coeffs(&[14]).unwrap();
    let mut out = [99];
    assert!(decode(&phase, &modulus(10), &mut out, &mut [0; 5]).is_err());
    // One coefficient and one limb need three table words, one scaled
    // residue and one digit. A late error at length four clears the first
    // four words; shorter buffers could panic while splitting them.
    let mut scratch = [77; 5];
    for len in (0..5).rev() {
        assert_eq!(
            decode(&phase, &modulus(8), &mut out, &mut scratch[..len]),
            Err(PolyError::WrongLength)
        );
        assert_eq!(scratch, [77; 5]);
        assert_eq!(out, [99]);
    }
    assert!(decode(&phase, &modulus(8), &mut [], &mut [0; 5]).is_err());
    // Both layers reject the extra word. A late rejection by projection
    // would still take ownership of scratch and clear it.
    assert_eq!(
        decode(&phase, &modulus(8), &mut [99; 2], &mut scratch),
        Err(PolyError::WrongLength)
    );
    assert_eq!(scratch, [77; 5]);
    assert_eq!(out, [99]);
}
