// SPDX-License-Identifier: LGPL-3.0-only

//! Public samples. Bind each job to its parameters, ordered membership, key,
//! session, dealer and operation. Use a distinct job per encryption and
//! independent uniform words per draw. Callers own the stream and copies.
//!
//! Draw IDs encode `plico/draw/v1`, tag, 32-byte job, u64 slot, u32 coefficient,
//! limb, power and u32 attempt, little-endian. Tag, limb and power are bytes.
//! Tags 1–5 follow the order of `Purpose`; 6 and 7 are key and noise masks.
//! Unused fields are zero. Only the current draw retries, at attempts 0..128.

use crate::Error;
use plico_math::rns::{Modulus, with_temporary_residues};

/// Bounds are unsigned little-endian words. Use enough words for `2B`.
#[derive(Clone, Copy)]
pub enum Purpose<const N: usize> {
    /// Secret and ephemeral factors are differences of two random bits.
    Secret,
    Ephemeral,
    /// Error index and bits per population count, in 1..=32.
    Error(u32, u8),
    /// Inclusive uniform bound B for a user encryption error.
    UserError([u64; N]),
    /// Pre-dealt noise slot and inclusive uniform bound B.
    Smudging(u64, [u64; N]),
}

pub(crate) fn draw_id(
    job: &[u8; 32],
    tag: u8,
    slot: u64,
    index: u32,
    limb: u8,
    power: u8,
) -> [u8; 64] {
    let mut id = [0; 64];
    id[..13].copy_from_slice(b"plico/draw/v1");
    id[13] = tag;
    id[14..46].copy_from_slice(job);
    id[46..54].copy_from_slice(&slot.to_le_bytes());
    id[54..58].copy_from_slice(&index.to_le_bytes());
    id[58] = limb;
    id[59] = power;
    id
}

pub(crate) fn retry<T>(
    mut id: [u8; 64],
    mut draw: impl FnMut(&[u8; 64]) -> Result<Option<T>, Error>,
) -> Result<T, Error> {
    for attempt in 0_u32..128 {
        id[60..].copy_from_slice(&attempt.to_le_bytes());
        if let Some(value) = draw(&id)? {
            return Ok(value);
        }
    }
    Err(Error::Unavailable)
}

fn twice<const N: usize>(bound: [u64; N]) -> [u64; N] {
    let mut carry = 0;
    bound.map(|w| {
        let word = w << 1 | carry;
        carry = w >> 63;
        word
    })
}

fn reduce(m: &Modulus, words: &[u64]) -> u64 {
    // One reduced word followed by 64 bits gives a numerator below 2^126.
    words.iter().rev().fold(0, |x, &w| {
        m.reduce((u128::from(x) << 64) | u128::from(w)).into_u64()
    })
}

/// Signed sample e stored exactly as the offset B+e. Drop clears the offset.
pub struct Lift<const N: usize> {
    bound: [u64; N],
    offset: [u64; N],
    split: Option<usize>,
}

/// Fill every requested word or return false. Each attempt starts with zeros.
/// Exhausting the retry budget fails instead of reducing a biased sample
/// modulo the range.
pub fn sample<const N: usize>(
    job: &[u8; 32],
    purpose: Purpose<N>,
    index: u32,
    mut draw: impl FnMut(&[u8; 64], &mut [u64]) -> bool,
) -> Result<Lift<N>, Error> {
    let (tag, slot, mut bound, bits) = match purpose {
        Purpose::Secret => (1, 0, [0; N], 1),
        Purpose::Ephemeral => (2, 0, [0; N], 1),
        Purpose::Error(i, b @ 1..=32) => (3, u64::from(i), [0; N], b),
        Purpose::Error(..) => return Err(Error::InvalidContext),
        Purpose::UserError(b) => (4, 0, b, 0),
        Purpose::Smudging(slot, b) => (5, slot, b, 0),
    };
    if N == 0 || bound[N - 1] >> 63 != 0 {
        return Err(Error::InvalidContext);
    }
    if bits != 0 {
        bound[0] = u64::from(bits)
    }
    let limit = twice(bound);
    let last = limit
        .iter()
        .rposition(|&w| w != 0)
        .ok_or(Error::InvalidContext)?;
    let unused = limit[last].leading_zeros();
    let width = (last + 1) * 64 - unused as usize;
    let mut lift = Lift {
        bound,
        offset: [0; N],
        split: (tag == 5).then_some(width.div_ceil(2)),
    };
    retry(draw_id(job, tag, slot, index, 0, 0), |id| {
        let w = &mut lift.offset[..=last];
        w.fill(0);
        if !draw(id, w) {
            return Err(Error::Unavailable);
        }
        if bits != 0 {
            let mask = (1_u64 << bits) - 1;
            w[0] = bound[0] + u64::from((w[0] & mask).count_ones())
                - u64::from(((w[0] >> bits) & mask).count_ones());
            return Ok(Some(()));
        }
        w[last] &= u64::MAX >> unused;
        let mut borrow = false;
        for (&a, &b) in limit.iter().zip(w.iter()) {
            (_, borrow) = a.borrowing_sub(b, borrow);
        }
        Ok((!borrow).then_some(()))
    })?;
    Ok(lift)
}

impl<const N: usize> Lift<N> {
    pub fn offset(&self) -> &[u64; N] {
        &self.offset
    }

    /// Every field receives the same signed integer, even at negative multiples of q.
    pub fn residue(&self, m: &Modulus) -> u64 {
        let x = reduce(m, &self.offset) + m.value() - reduce(m, &self.bound);
        m.reduce(u128::from(x)).into_u64()
    }

    /// Split both smudging offsets at K=ceil(bit_length(2B)/2).
    pub fn split(&self) -> Result<Split<N>, Error> {
        let bits = self.split.ok_or(Error::InvalidContext)?;
        let mut minus = twice(self.bound);
        with_temporary_residues(&mut minus, |minus| {
            let mut borrow = false;
            for (x, &y) in minus.iter_mut().zip(&self.offset) {
                (*x, borrow) = x.borrowing_sub(y, borrow);
            }
            let mut parts = [[[0; N]; 2]; 2];
            let (whole, shift) = (bits / 64, bits % 64);
            for ([lo, hi], src) in parts.iter_mut().zip([self.offset.as_slice(), minus]) {
                lo[..whole].copy_from_slice(&src[..whole]);
                lo[whole] = src[whole] & ((1 << shift) - 1);
                for (i, &word) in src.iter().enumerate().skip(whole) {
                    hi[i - whole] = word >> shift;
                    if shift != 0 && i + 1 < N {
                        hi[i - whole] |= src[i + 1] << (64 - shift)
                    }
                }
            }
            // B+e plus B−e can carry just one bit past the low halves.
            let mut carry = 0_u128;
            for (i, (&a, &b)) in parts[0][0][..=whole].iter().zip(&parts[1][0]).enumerate() {
                carry += u128::from(a) + u128::from(b);
                carry >>= if i == whole { shift } else { 64 };
            }
            Ok(Split {
                bits,
                bound: self.bound,
                parts,
                carry: carry as u64,
            })
        })
    }
}

impl<const N: usize> Drop for Lift<N> {
    fn drop(&mut self) {
        with_temporary_residues(&mut self.offset, |_| ())
    }
}

/// Low and high halves in radix 2^K, zero-extended to the input width.
pub struct Split<const N: usize> {
    bits: usize,
    bound: [u64; N],
    parts: [[[u64; N]; 2]; 2],
    carry: u64,
}

impl<const N: usize> Split<N> {
    pub fn bits(&self) -> usize {
        self.bits
    }
    pub fn plus(&self) -> &[[u64; N]; 2] {
        &self.parts[0]
    }
    pub fn minus(&self) -> &[[u64; N]; 2] {
        &self.parts[1]
    }
    pub fn carry(&self) -> u64 {
        self.carry
    }

    /// Signed two's complement h satisfying
    /// `high·(2^K mod q)+low−(B mod q) = center_q(e)+qh` for odd q.
    /// The caller clears the returned words.
    pub fn quotient(&self, m: &Modulus) -> Result<[u64; N], Error> {
        let q = m.value();
        if q.is_multiple_of(2) {
            return Err(Error::InvalidContext);
        }
        let mut power = [0; N];
        power[self.bits / 64] = 1 << (self.bits % 64);
        let radix = reduce(m, &power);
        let [lo, hi] = self.plus();
        // Bias by q to use unsigned division, then subtract one. Each
        // multiply-add fits 127 bits. −1 ≤ h < 2^(K+1), K ≤ 32N.
        with_temporary_residues(&mut [0; N], |w| {
            let mut carry = u128::from(q + q / 2 - reduce(m, &self.bound));
            for i in 0..N {
                let z = u128::from(hi[i]) * u128::from(radix) + u128::from(lo[i]) + carry;
                w[i] = z as u64;
                carry = z >> 64;
            }
            // Each half is below 2^(32N), so the biased numerator is
            // below q·2^(64N). The first carry and every remainder are
            // below q: each quotient digit fits a word. Use the existing
            // reciprocal instead of dividing the sampled numerator.
            for x in w.iter_mut().rev() {
                let (digit, rem) = m.div_rem((carry << 64) | u128::from(*x));
                *x = digit as u64;
                carry = u128::from(rem);
            }
            let mut borrow = true;
            Ok(core::array::from_fn(|i| {
                let (v, b) = w[i].borrowing_sub(0, borrow);
                borrow = b;
                v
            }))
        })
    }
}

impl<const N: usize> Drop for Split<N> {
    fn drop(&mut self) {
        with_temporary_residues(self.parts.as_flattened_mut().as_flattened_mut(), |_| ());
        with_temporary_residues(core::slice::from_mut(&mut self.carry), |_| ());
    }
}
