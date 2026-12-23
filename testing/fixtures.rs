// SPDX-License-Identifier: LGPL-3.0-only

//! Public rings constructed from a degree and a bit width. No stored tables.

use plico_math::rns::{Modulus, NegacyclicNtt, Ring};

pub fn modulus(q: u64) -> Modulus {
    Modulus::new(q).unwrap()
}

pub fn degrees() -> impl Iterator<Item = usize> {
    (6..=14).map(|power| 1 << power)
}

pub fn primes(n: usize, bits: u32, count: usize) -> Vec<u64> {
    // Search downwards in the congruence class 1 mod 2n.
    (1..)
        .map(|i| (1_u64 << bits) + 1 - i * (2 * n as u64))
        .filter(|&q| modulus(q).is_prime())
        .take(count)
        .collect()
}

fn power(mut x: u64, mut e: u64, q: u64) -> u64 {
    let mul = |x, y| (u128::from(x) * u128::from(y) % u128::from(q)) as u64;
    let mut y = 1;
    while e != 0 {
        if e & 1 != 0 {
            y = mul(y, x)
        }
        x = mul(x, x);
        e >>= 1;
    }
    y
}

pub struct Basis {
    moduli: Vec<Modulus>,
    pub roots: Vec<u64>,
    table: Vec<u64>,
}

impl Basis {
    pub fn new(n: usize, qs: &[u64]) -> Self {
        let roots = qs
            .iter()
            .map(|&q| {
                assert!((q - 1).is_multiple_of(2 * n as u64) && modulus(q).is_prime());
                (2..q)
                    .map(|x| power(x, (q - 1) / (2 * n as u64), q))
                    .find(|&r| power(r, n as u64, q) == q - 1)
                    .unwrap()
            })
            .collect();
        Self {
            moduli: qs.iter().copied().map(modulus).collect(),
            roots,
            table: vec![0; n * qs.len()],
        }
    }

    pub fn transform(&mut self) -> NegacyclicNtt<'_> {
        let ring = Ring::new(self.table.len() / self.moduli.len(), &self.moduli).unwrap();
        NegacyclicNtt::new(ring, &self.roots, &mut self.table).unwrap()
    }
}
