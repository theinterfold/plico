// SPDX-License-Identifier: LGPL-3.0-only

#[path = "../../../testing/fixtures.rs"]
mod fixtures;
use fixtures::{Basis, degrees, modulus, primes};
use plico_math::rns::{BoundedProduct, Ring};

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
