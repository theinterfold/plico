// SPDX-License-Identifier: LGPL-3.0-only
// V1 public row format: Interfold 08b4dab and fhe.rs e454a38.

use super::{
    Profile,
    profile::{L, N},
};
use crate::Error;
use plico_math::rns::{Coeff, NegacyclicNtt, Ntt, Poly, PolyError};
use rand_chacha::{
    ChaCha8Rng,
    rand_core::{RngCore, SeedableRng},
};
use sha2::{Digest, Sha256};

/// The public `a` and `d1` rows of the fixed V1 setup.
#[derive(Clone, Copy)]
pub enum Family {
    Crs,
    Urs,
}

/// Reusable table for reading public V1 records. These fixed strings lack
/// ceremony and level separation. Never use them to start a new deal.
pub struct Setup<'a> {
    pub(super) transform: NegacyclicNtt<'a>,
}

// Image of X in slot zero of each limb. The remaining points are in
// bit-reversed odd-power order. Changing these changes the sampled polynomial.
const ROOTS: [u64; L] = [
    3026062590873944,
    2970766075829508,
    2756347022816665,
    4426111538498088,
    2868419873825081,
    48836000708790,
];

impl<'a> Setup<'a> {
    pub const WORDS: usize = N * L;
    pub const CRS: [u8; 32] = [
        0x23, 0x5a, 0x38, 0xb7, 0x34, 0xd5, 0xf8, 0x73, 0xbd, 0x8e, 0x54, 0x79, 0xa1, 0x9b, 0x88,
        0x03, 0xe2, 0xc6, 0xf8, 0x2d, 0x76, 0x92, 0x71, 0x34, 0x78, 0x52, 0xd4, 0x1f, 0xc1, 0xbe,
        0x8d, 0xb5,
    ];
    pub const URS: [u8; 32] = [
        0x1e, 0xf7, 0xb9, 0xcd, 0xfa, 0x8c, 0xc7, 0x3f, 0xa2, 0x9a, 0xf4, 0xc1, 0x89, 0x75, 0xd7,
        0x37, 0xc3, 0x96, 0xab, 0x27, 0x9a, 0xed, 0x56, 0x92, 0xb0, 0x23, 0x5b, 0xfc, 0xcd, 0x77,
        0x88, 0x4b,
    ];

    /// Supply exactly `WORDS` table words, shared across the three profiles.
    pub fn new(table: &'a mut [u64]) -> Result<Self, Error> {
        Ok(Self {
            transform: NegacyclicNtt::new(Profile::Minimum.threshold(), &ROOTS, table)?,
        })
    }

    /// Expand row 0..6 in ascending coefficient order in `WORDS` output words.
    /// Only the two public, fixed seed streams are supported.
    pub fn row<'b>(
        &self,
        family: Family,
        row: usize,
        out: &'b mut [u64],
    ) -> Result<Poly<'_, Coeff, &'b mut [u64]>, Error> {
        if row >= L || out.len() != Self::WORDS {
            return Err(PolyError::WrongLength.into());
        }
        let mut seeds = ChaCha8Rng::from_seed(match family {
            Family::Crs => Self::CRS,
            Family::Urs => Self::URS,
        });
        let mut seed = [0; 32];
        for _ in 0..=row {
            seeds.fill_bytes(&mut seed);
        }
        expand(&self.transform, &ROOTS, seed, out)
    }
}

// C0 stores one seed directly. The committee rows each use one sub-seed.
pub(super) fn expand<'a, 'b>(
    transform: Ntt<'a>,
    roots: &[u64],
    seed: [u8; 32],
    out: &'b mut [u64],
) -> Result<Poly<'a, Coeff, &'b mut [u64]>, Error> {
    let mut stream = ChaCha8Rng::from_seed(Sha256::digest(seed).into());
    for (limb, m) in out.chunks_exact_mut(N).zip(transform.ring().moduli()) {
        let q = m.value();
        let cutoff = q.wrapping_neg() % q;
        for x in limb {
            *x = uniform(q, cutoff, || stream.next_u64());
        }
    }
    Ok(transform.interpolate(roots, out)?)
}

// The low word must be at least 2^64 mod q for the high word to be
// uniform on [0,q). Each rejection consumes one more complete u64.
fn uniform(q: u64, cutoff: u64, mut next: impl FnMut() -> u64) -> u64 {
    loop {
        let (lo, hi) = next().carrying_mul(q, 0);
        if lo >= cutoff {
            return hi;
        }
    }
}

#[test]
fn rejected_sample_consumes_one_word() {
    // At q=17 the cutoff is 1. Zero rejects and (2^64-1)*17 has high word 16.
    let mut draws = [0, u64::MAX, 1].into_iter();
    assert_eq!(uniform(17, 1, || draws.next().unwrap()), 16);
    assert_eq!(draws.next(), Some(1));
}
