// SPDX-License-Identifier: LGPL-3.0-only

use super::*;
use crate::rns::tests::modulus as m;
extern crate alloc;
use alloc::{vec, vec::Vec};

fn project(q: &[u64], targets: &[u64], n: usize, input: &[u64], centered: bool) -> Vec<u64> {
    let basis = |qs: &[u64]| qs.iter().copied().map(m).collect::<Vec<_>>();
    let (src, dst) = (basis(q), basis(targets));
    let (src, dst) = (Ring::new(n, &src).unwrap(), Ring::new(n, &dst).unwrap());
    let mut table = vec![0; Projection::table_words(src, dst).unwrap()];
    let p = Projection::new(src, dst, &mut table).unwrap();
    let a = src.import_coeffs(input).unwrap();
    let mut result = vec![u64::MAX; dst.residue_count()];
    let mut scratch = vec![9; q.len() + 1];
    if centered {
        p.centered(&a, &mut result, &mut scratch).unwrap();
    } else {
        p.canonical(&a, &mut result, &mut scratch).unwrap();
    }
    assert!(scratch.iter().all(|&x| x == 0));
    result
}

#[test]
fn shared_limbs_cannot_identify_the_lift() {
    // Both 16 and −1 look like 16 mod 17. Only the new limb distinguishes them.
    assert_eq!(project(&[17], &[17, 13], 1, &[16], false), [16, 3]);
    assert_eq!(project(&[17], &[17, 13], 1, &[16], true), [16, 12]);
}

#[test]
fn every_small_crt_tuple_in_both_orders() {
    // 715, 364 and 924 are 1 in their own limb, 0 in the other two.
    // The wrap is at 501. The shift 500 is 4 mod 8, but halving
    // 1001 mod 8 gives 0. Modulo 10 both calculations would give 0.
    for a in 0..7 {
        for b in 0..11 {
            for c in 0..13 {
                let x = (715 * a + 364 * b + 924 * c) % 1001;
                for centered in [false, true] {
                    let y = if centered && x > 500 {
                        x as i64 - 1001
                    } else {
                        x as i64
                    };
                    let dst = [13, 8, 17, 100];
                    let expected = dst.map(|m| y.rem_euclid(m as i64) as u64);
                    assert_eq!(
                        project(&[7, 11, 13], &dst, 1, &[a, b, c], centered),
                        expected
                    );
                    // Reorder both axes independently. Restore destination
                    // order before comparing, including the shared limb 13.
                    let mut reordered =
                        project(&[13, 7, 11], &[100, 13, 8, 17], 1, &[c, a, b], centered);
                    reordered.rotate_left(1);
                    assert_eq!(reordered, expected);
                }
            }
        }
    }
    assert_ne!(
        project(&[7, 11, 13], &[17], 1, &[1, 2, 3], false),
        project(&[7, 11, 13], &[17], 1, &[2, 1, 3], false)
    );
}

#[test]
fn wide_endpoints_use_the_whole_basis() {
    // Pairwise coprime powers of distinct primes, product wider than u128.
    let q = [3_u64.pow(38), 5_u64.pow(26), 7_u64.pow(21), 11_u64.pow(17)];
    let dst = [(1 << 62) - 1, 100, q[2]];
    let input: Vec<_> = q
        .iter()
        .flat_map(|&p| {
            let b = p / 2;
            [0, 1, b - 1, b, b + 1, b + 2, p - 1, 0]
        })
        .collect();
    for centered in [false, true] {
        let result = project(&q, &dst, 8, &input, centered);
        for (&m, got) in dst.iter().zip(result.chunks_exact(8)) {
            // Directly multiply Q mod 2m. This retains the bit needed to halve
            // the integer Q−1 even in the even destination.
            let m = i128::from(m);
            let product = q.iter().fold(1, |x, &p| x * i128::from(p) % (2 * m));
            let b = (product - 1) / 2;
            let offset = if centered { product } else { 0 };
            let want = [
                0,
                1,
                b - 1,
                b,
                b + 1 - offset,
                b + 2 - offset,
                product - 1 - offset,
                0,
            ];
            assert_eq!(got, want.map(|x| x.rem_euclid(m) as u64));
        }
    }
}

#[test]
fn digit_rows_cross_the_reduction_boundary() {
    // At M=(Q−1)/2 the centered projection evaluates the digits of Q−1.
    // At M+1 all shifted digits are zero. Do both across the eighth and
    // sixteenth digit to catch a lost carry or a misplaced diagonal weight.
    let primes = [
        3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61,
    ];
    for k in [8, 9, 16, 17] {
        let basis = &primes[..k];
        let q = basis.iter().map(|&x| i128::from(x)).product::<i128>();
        let x = [q / 2, q / 2 + 1, q / 3, 2 * q / 3];
        let input: Vec<_> = basis
            .iter()
            .flat_map(|&p| x.map(|a| (a % i128::from(p)) as u64))
            .collect();
        let dst = [2, 101, 61];
        let actual = project(basis, &dst, 4, &input, true);
        for (row, m) in actual.chunks_exact(4).zip(dst) {
            let centered = x.map(|a| if a > q / 2 { a - q } else { a });
            assert_eq!(row, centered.map(|a| a.rem_euclid(i128::from(m)) as u64));
        }
    }
}

#[test]
fn weighted_digits_reduce_between_groups() {
    // At the upper bound, 17 copies of (m−1)² need 129 bits. Each term
    // is 1 mod m. Deferring reduction to term 17 loses 2¹²⁸ ≡ 16 mod m.
    let modulus = (1_u64 << 62) - 1;
    let high = [modulus - 1; 17];
    assert_eq!(evaluate(&m(modulus), &high, &high), 17);

    // Every digit of Q−1 is maximal. The unreduced sum of weighted digits
    // for this destination needs 129 bits. Dropping the carry changes it.
    let q: Vec<_> = (1..=256)
        .map(|i| (1_u64 << 62) - 2 * i + 1)
        .filter(|&x| (3..=511).step_by(2).all(|d| x % d != 0))
        .collect();
    // A common factor would have to divide the difference (at most 510).
    let input: Vec<_> = q.iter().map(|x| x - 1).collect();
    let m = (1_u64 << 62) - 2;
    let mut sum = Some(0_u128);
    let product = q.iter().fold(1_u128, |x, &p| {
        sum = sum.and_then(|s| s.checked_add(x * u128::from(p - 1)));
        x * u128::from(p) % u128::from(m)
    });
    assert!(sum.is_none(), "test must exceed a single accumulator");
    assert_eq!(
        project(&q, &[m], 1, &input, false),
        [(product as u64 + m - 1) % m]
    );
    assert_eq!(project(&q, &[m], 1, &input, true), [m - 1]);
}

#[test]
fn projection_rejects_bad_context_and_sizes_before_output() {
    let mods = [9, 15, 8, 7].map(m);
    let ring = |q| Ring::new(1, q).unwrap();
    let src = ring(&mods[3..]);
    let dst = ring(&mods[..2]);
    let mut table = [0; 5];
    assert_eq!(Projection::table_words(src, dst), Ok(5));
    for invalid in [dst, ring(&mods[2..])] {
        assert!(matches!(
            Projection::new(invalid, src, &mut [0; 6]),
            Err(PolyError::InvalidBasis)
        ));
    }
    // The table depends on limb counts, not degree. Keep its size right
    // when changing only n, then test both wrong sizes with n restored.
    let other = Ring::new(2, &mods[..2]).unwrap();
    assert!(matches!(
        Projection::new(src, other, &mut table),
        Err(PolyError::RingMismatch)
    ));
    for len in [4, 6] {
        assert!(matches!(
            Projection::new(src, dst, &mut [0; 6][..len]),
            Err(PolyError::WrongLength)
        ));
    }
    let p = Projection::new(src, dst, &mut table).unwrap();
    let mut out = [88; 2];
    let a = src.import_coeffs(&[6]).unwrap();
    assert!(src.import_coeffs(&[7]).is_err());
    assert!(p.centered(&a, &mut out, &mut []).is_err());
    assert!(p.canonical(&a, &mut out[..1], &mut [0]).is_err());
    let wrong = ring(&mods[..1]).import_coeffs(&[6]).unwrap();
    assert!(p.canonical(&wrong, &mut out, &mut [0]).is_err());
    assert_eq!(out, [88; 2]);
}
