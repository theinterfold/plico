// SPDX-License-Identifier: LGPL-3.0-only

#[path = "../../../testing/fixtures.rs"]
mod fixtures;
use fixtures::{Basis, degrees, modulus, primes};
use plico_math::rns::{BoundedProduct, PolyError, ProductDigits, Ring, SplitProduct};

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
fn wide_products_keep_every_digit_without_a_prime_count_limit() {
    let ct = [modulus(7)];
    let ring = Ring::new(8, &ct).unwrap();
    // Three 44-bit primes have a product above 2¹²⁸, but below
    // 16·(2⁶⁴−1)². Overflow of P alone must never admit this window.
    let mut basis = Basis::new(8, &primes(8, 44, 3));
    assert!(matches!(
        BoundedProduct::new(ring, &basis.transform(), u64::MAX, u64::MAX),
        Err(PolyError::InsufficientWindow)
    ));

    // Three large primes, many necessary small primes, and a basis
    // longer than a byte can index. Neither P nor n·A·B fits u128.
    for (bits, count) in [(62, 3), (17, 8), (17, 257)] {
        let mut ps = primes(8, bits, count);
        ps.swap(0, count - 1);
        let mut basis = Basis::new(8, &ps);
        let t = basis.transform();
        let plan = BoundedProduct::new(ring, &t, u64::MAX, u64::MAX).unwrap();
        let (a, b) = (i64::MIN, i64::MAX);
        let mut storage = vec![0; plan.prepared_words().unwrap()];
        let prepared = plan.prepare_left(&[a; 8], &mut storage).unwrap();
        let mut right = vec![77; 8 * count + 1];
        let mut work = vec![99; 8 * count + 1];
        let cancelled = plan.with_factor(&[b; 8], &mut right, |factor| {
            // Even the first narrow callback would expose a partial result.
            assert_eq!(
                factor.multiply(&[a; 8], &mut work, |_| panic!()),
                Err(PolyError::BoundExceeded)
            );
            assert!(work.iter().all(|&x| x == 0));
            for reuse in [false, true] {
                let mut j = 0;
                let check = |digits: ProductDigits<'_>| {
                    let digits = digits.collect::<Vec<_>>();
                    assert!(digits.iter().map(|&(p, _)| p).eq(ps.iter().rev().copied()));
                    assert!(digits.iter().all(|&(p, d)| d.unsigned_abs() <= p / 2));
                    // The centered digits imply |x| ≤ (P−1)/2. Check x mod
                    // every prime independently: each residue is the sum
                    // of j+1 positive products and 7−j negative wraps.
                    for q in ps.iter().copied().map(i128::from) {
                        let got = digits.iter().fold(0_i128, |x, &(p, d)| {
                            (x * i128::from(p) + i128::from(d)).rem_euclid(q)
                        });
                        let term = i128::from(a) * i128::from(b) % q;
                        assert_eq!(got, (term * (2 * j - 6)).rem_euclid(q));
                    }
                    j += 1;
                    Ok(())
                };
                work.fill(99);
                if reuse {
                    factor.multiply_prepared_wide(&prepared, 0, &mut work, check)?;
                } else {
                    factor.multiply_wide(&[a; 8], &mut work, check)?;
                }
                assert_eq!(j, 8);
                assert!(work.iter().all(|&x| x == 0));
            }
            work.fill(77);
            factor.multiply_prepared_wide(&prepared, 0, &mut work, |_| Err(PolyError::WrongLength))
        });
        assert_eq!(cancelled, Err(PolyError::WrongLength));
        assert!(work.iter().chain(&right).all(|&x| x == 0));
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
