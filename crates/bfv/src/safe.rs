// SPDX-License-Identifier: LGPL-3.0-only
// Adapted from Interfold 08b4dab, crates/safe and crates/zk/witness/src/packing.rs.

use crate::Error;
use ark_bn254::Fr;
use ark_ff::{AdditiveGroup, BigInt, PrimeField};
use fast_poseidon2::{ct::Poseidon2Ct, instances::bn254::ct::t4};
use sha3::{Digest, Keccak256};
use zeroize::Zeroizing;

type Permutation = Poseidon2Ct<Fr, 4, 8, 56, 5>;

/// Reusable public parameters for V1 commitments. Construct once with
/// `Commitments::default()`. Setup uses temporary heap storage to decode
/// the 92 field constants. Each commitment has its own stack-only state.
pub struct Commitments {
    permutation: Permutation,
}

impl Default for Commitments {
    fn default() -> Self {
        Self { permutation: t4() }
    }
}

/// One ABSORB of a declared length, then SQUEEZE(1).
pub(super) struct Sponge<'a> {
    permutation: &'a Permutation,
    state: Zeroizing<[Fr; 4]>,
    position: usize,
    remaining: usize,
}

impl Commitments {
    pub(super) fn sponge(&self, domain: &[u8], len: usize) -> Result<Sponge<'_>, Error> {
        if !(1..1 << 31).contains(&len) || domain.len() > 64 {
            return Err(Error::InvalidContext);
        }
        // Two big-endian IO words, then the full zero-padded domain.
        let mut bytes = [0; 72];
        bytes[..4].copy_from_slice(&(0x8000_0000 | len as u32).to_be_bytes());
        bytes[7] = 1;
        bytes[8..8 + domain.len()].copy_from_slice(domain);
        let digest = Keccak256::digest(bytes);
        let tag = u128::from_be_bytes(digest[..16].try_into().unwrap());
        Ok(Sponge {
            permutation: &self.permutation,
            state: Zeroizing::new([Fr::from(tag), Fr::ZERO, Fr::ZERO, Fr::ZERO]),
            position: 1,
            remaining: len,
        })
    }
}

impl Sponge<'_> {
    pub fn push(&mut self, value: Fr) -> Result<(), Error> {
        let value = Zeroizing::new(value);
        self.remaining = self.remaining.checked_sub(1).ok_or(Error::InvalidContext)?;
        if self.position == 4 {
            self.permutation.permute(&mut self.state);
            self.position = 1;
        }
        self.state[self.position] += *value;
        self.position += 1;
        Ok(())
    }

    pub fn finish(mut self) -> Result<Fr, Error> {
        if self.remaining != 0 {
            return Err(Error::InvalidContext);
        }
        self.permutation.permute(&mut self.state);
        Ok(self.state[1])
    }
}

#[derive(Clone, Copy)]
pub(super) struct Packing {
    shift: u32,
    group: usize,
}

impl Packing {
    // At most 62 coefficient bits. Every digit width is divisible by four,
    // so floor(254/shift)·shift ≤ 252, strictly below the BN254 modulus width.
    pub fn new(bits: u32) -> Self {
        let shift = bits.next_multiple_of(4) + 4;
        Self {
            shift,
            group: 254 / shift as usize,
        }
    }

    pub fn count(self, n: usize) -> usize {
        n.div_ceil(self.group)
    }

    fn digit(self, x: i128) -> Result<u128, Error> {
        let x = Zeroizing::new(x);
        let offset = 1_i128 << (self.shift - 4);
        if !(-offset..15 * offset).contains(&*x) {
            return Err(Error::InvalidContext);
        }
        Ok((*x + offset) as u128)
    }

    pub fn absorb(
        self,
        sponge: &mut Sponge<'_>,
        row: impl ExactSizeIterator<Item = i128>,
    ) -> Result<(), Error> {
        self.for_each(row, |word| {
            sponge.push(Fr::from_bigint(*word).ok_or(Error::InvalidContext)?)
        })
    }

    pub(super) fn for_each(
        self,
        mut row: impl ExactSizeIterator<Item = i128>,
        mut emit: impl FnMut(&BigInt<4>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        // Start a new group at every limb or chunk. The final group's
        // unfilled slots encode coefficient zero, whose shifted digit is nonzero.
        for _ in 0..self.count(row.len()) {
            let mut word = Zeroizing::new(BigInt::<4>::default());
            for _ in 0..self.group {
                let d = Zeroizing::new(self.digit(row.next().unwrap_or(0))?);
                *word <<= self.shift;
                // The shift vacates all digit bits, including the high
                // four bits in the second word for 68-bit digits.
                word.0[0] |= *d as u64;
                word.0[1] |= (*d >> 64) as u64;
            }
            emit(&word)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/safe.rs"]
mod tests;
