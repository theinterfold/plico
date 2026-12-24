// SPDX-License-Identifier: LGPL-3.0-only

#[path = "../../../testing/fixtures.rs"]
mod fixtures;
use fixtures::{Basis, degrees, modulus, primes};
use plico_math::rns::{BoundedProduct, PolyError, Ring, SplitProduct};

#[test]
fn split_checks_the_digit_range_on_a_wide_plan() {
    // At degree 63 the full product is 64·(2⁶¹−1)² > i128::MAX.
    // The balanced digits of 2⁶¹−1 are 2³⁰ and −1. Neither contribution
    // needs a wide output, even when the plan covers the unsplit product.
    let fields = [modulus((1 << 62) - 1)];
    let ring = Ring::new(64, &fields).unwrap();
    let b = fields[0].value() / 2;
    let mut basis = Basis::new(64, &primes(64, 61, 3));
    let t = basis.transform();
    let plan = BoundedProduct::new(ring, &t, b, b).unwrap();
    let values = [b; 64];
    let a = ring.import_coeffs(&values).unwrap();
    let mut work = [99; 2 * 3 * 64];
    assert_eq!(
        plan.multiply_centered(&a, &a, 0, &mut work, |_| panic!()),
        Err(PolyError::BoundExceeded)
    );
    assert_eq!(work, [0; 2 * 3 * 64]);
    work.fill(99);
    let mut last = [0; 2];
    plan.multiply_centered_split(&a, &a, 0, &mut work, |i, part| {
        if i == 63 {
            match part {
                SplitProduct::High(x) => last[0] = x,
                SplitProduct::Low(x) => last[1] = x,
            }
        }
        Ok(())
    })
    .unwrap();
    let sum = 64 * i128::from(b);
    assert_eq!(last, [sum << 30, -sum]);
    assert_eq!(work, [0; 2 * 3 * 64]);
}

#[test]
fn narrow_lift_can_cross_the_endpoint_before_the_last_digit() {
    // At X⁷, 8·(2⁶²−1)·(2⁶²+1) = 2¹²⁷−8. Its last digit modulo
    // 97 is −39, so the preceding multiply exceeds i128::MAX by 32.
    let ct = [modulus(7)];
    let mut ps = primes(8, 62, 2);
    ps.insert(0, 97);
    let mut basis = Basis::new(8, &ps);
    let t = basis.transform();
    let (a, b) = ((1 << 62) - 1, (1 << 62) + 1);
    let plan = BoundedProduct::new(Ring::new(8, &ct).unwrap(), &t, a, b).unwrap();
    plan.with_factor(&[b as i64; 8], &mut [0; 24], |factor| {
        for sign in [1, -1] {
            let mut last = 0;
            factor.multiply(&[sign * a as i64; 8], &mut [0; 24], |x| {
                last = x;
                Ok(())
            })?;
            assert_eq!(last, i128::from(sign) * (i128::MAX - 7));
        }
        Ok(())
    })
    .unwrap();
}

#[test]
fn wide_windows_check_both_capacity_and_delivery_width() {
    let ct = [modulus(7)];
    let ring = Ring::new(8, &ct).unwrap();
    // Three 44-bit primes have a product above 2¹²⁸, but below
    // 16·(2⁶⁴−1)². Overflow of P alone must never admit this window.
    let mut basis = Basis::new(8, &primes(8, 44, 3));
    let t = basis.transform();
    assert!(matches!(
        BoundedProduct::new(ring, &t, u64::MAX, u64::MAX),
        Err(PolyError::InsufficientWindow)
    ));
    // The same basis covers 8·2⁶³·(2⁶³−1), but scalar callbacks cannot
    // represent the last coefficient. Reject before delivering any prefix.
    let plan = BoundedProduct::new(ring, &t, 1 << 63, i64::MAX as u64).unwrap();
    let mut right = [77; 25];
    let mut work = [99; 25];
    let result = plan.with_factor(&[i64::MAX; 8], &mut right, |factor| {
        factor.multiply(&[i64::MIN; 8], &mut work, |_| panic!())
    });
    assert_eq!(result, Err(PolyError::BoundExceeded));
    assert_eq!((right, work), ([0; 25], [0; 25]));
}

#[test]
fn wide_products_keep_every_digit_without_a_prime_count_limit() {
    let n = 128;
    let ct = [modulus(primes(n, 62, 1)[0])];
    let ring = Ring::new(n, &ct).unwrap();
    let b = ct[0].value() / 2;
    let values = [b; 128];
    let a = ring.import_coeffs(&values).unwrap();
    // n·b² exceeds u128. Test three large primes, seven necessary small
    // primes and a basis longer than a byte can index.
    assert!(u128::from(b).pow(2).checked_mul(n as u128).is_none());
    for (bits, count) in [(61, 3), (20, 7), (20, 257)] {
        let mut ps = primes(n, bits, count);
        ps.swap(0, count - 1);
        let mut basis = Basis::new(n, &ps);
        let t = basis.transform();
        let plan = BoundedProduct::new(ring, &t, b, b).unwrap();
        let mut work = vec![99; 2 * n * count + 1];
        let mut j = 0;
        plan.multiply_centered_wide(&a, &a, 0, &mut work, |digits| {
            let digits = digits.collect::<Vec<_>>();
            assert!(digits.iter().map(|&(p, _)| p).eq(ps.iter().rev().copied()));
            assert!(digits.iter().all(|&(p, d)| d.unsigned_abs() <= p / 2));
            // The centered digits imply |x| ≤ (P−1)/2. Check x mod every
            // prime independently: j+1 positive terms and n−1−j wraps.
            for q in ps.iter().copied().map(i128::from) {
                let got = digits.iter().fold(0_i128, |x, &(p, d)| {
                    (x * i128::from(p) + i128::from(d)).rem_euclid(q)
                });
                let term = i128::from(b).pow(2) % q;
                assert_eq!(got, (term * (2 * (j + 1) - n as i128)).rem_euclid(q));
            }
            j += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(j, n as i128);
        assert!(work.iter().all(|&x| x == 0));
        work.fill(77);
        let cancelled = plan.multiply_centered_wide(&a, &a, 0, &mut work, |_| {
            j += 1;
            Err(PolyError::WrongLength)
        });
        assert_eq!(cancelled, Err(PolyError::WrongLength));
        assert_eq!(j, n as i128 + 1);
        assert!(work.iter().all(|&x| x == 0));
    }
}

#[test]
#[ignore = "full-degree transform and exact product sweep"]
fn ordered_slots_and_wide_products() {
    for n in degrees() {
        let qs = primes(n, 62, 2);
        let mut basis = Basis::new(n, &qs);
        let roots = basis.roots.clone();
        let t = basis.transform();
        let mut x = vec![0; 2 * n];
        x[1] = 1;
        x[n + 1] = 1;
        let image = t
            .ring()
            .import_coeffs_mut(&mut x)
            .unwrap()
            .into_ntt(&t)
            .unwrap();
        // A matched inverse could hide a root permutation. Generate odd
        // powers in exponent order and check each slot of X independently.
        for ((&q, r), limb) in qs.iter().zip(roots).zip(image.residues().chunks_exact(n)) {
            let mul = |a, b| (u128::from(a) * u128::from(b) % u128::from(q)) as u64;
            let mut point = r;
            for i in 0..n {
                assert_eq!(limb[i.reverse_bits() >> (usize::BITS - n.ilog2())], point);
                point = mul(point, mul(r, r));
            }
        }
        let q = (1_u64 << 55) - 1;
        let ct = [modulus(q)];
        let a = q / 2;
        let exact = BoundedProduct::new(Ring::new(n, &ct).unwrap(), &t, a, a).unwrap();
        exact
            .with_factor(&vec![a as i64; n], &mut vec![0; 2 * n], |factor| {
                for sign in [-1, 1] {
                    let mut count = 0;
                    factor.multiply(&vec![sign * a as i64; n], &mut vec![0; 2 * n], |x| {
                        // j+1 positive terms and n−1−j wraps. At n=2^14
                        // the last quotient exceeds even an unsigned word.
                        count += 1;
                        assert_eq!(
                            x,
                            (2 * count - n as i128) * i128::from(sign) * i128::from(a).pow(2)
                        );
                        let (d, h) = ct[0].centered_quotient(x)?;
                        assert!(d.unsigned_abs() <= a);
                        assert_eq!(x + i128::from(q) * h, i128::from(d));
                        if n == 1 << 14 && count == n as i128 {
                            assert!(h.unsigned_abs() > u128::from(u64::MAX))
                        }
                        Ok(())
                    })?;
                    assert_eq!(count, n as i128);
                }
                Ok(())
            })
            .unwrap();
    }
}
