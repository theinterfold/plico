// SPDX-License-Identifier: LGPL-3.0-only

use plico_math::rns::Modulus;

mod profile;
use profile::{AUX_ROOTS, N, P, Q, ROOTS};

fn modulus(q: u64) -> Modulus {
    Modulus::new(q).unwrap()
}

// Choose k such that u=((Q−1)/2+δ+kQ)/t is integral. Reducing Q mod
// 2tq keeps the half bit and changes u by a multiple of q. Independent
// of the implementation's mixed-radix digits and inverse modulo t.
fn boundary_phase(delta: i64) -> ([u64; 6], i64) {
    let t = 65537_i64;
    let product = |m| Q.iter().fold(1_i128, |x, &p| x * i128::from(p) % m);
    let qt = product(2 * i128::from(t)) as i64;
    let k = (0..t).find(|k| (qt / 2 + delta + k * qt) % t == 0).unwrap();
    let limbs = Q.map(|m| {
        let q = product(2 * i128::from(t) * i128::from(m));
        let numerator = q / 2 + i128::from(delta) + i128::from(k) * q;
        assert_eq!(numerator % i128::from(t), 0);
        (numerator / i128::from(t)).rem_euclid(i128::from(m)) as u64
    });
    (limbs, k)
}

mod decode;
mod encryption;
mod rows;
mod sampling;
mod sharing;
mod tensor;
