// SPDX-License-Identifier: LGPL-3.0-only

//! Public sampling fixtures. Supply independent uniform words for each label.
//! The caller owns stream state, entropy, job identity and durable reservations.
//! Rejection and division have not been qualified for private inputs.
//!
//! The 64-byte label is `plico/draw/v1`, tag, 32-byte job, `u64` slot,
//! `u32` coefficient, limb, power and `u32` attempt. Integers are little-endian;
//! tag, limb and power are single bytes. Unused fields are zero. Attempts
//! start at zero and stop after 128 draws. Tags 6 and 7 identify the key and
//! noise masks in [`crate::sharing::Small::deal_limb`].

use crate::{Error, check_threshold};
use plico_math::rns::{Coeff, Modulus, Poly, Ring, with_temporary_residues};

/// Small, 19 parties, 5,000 inputs, depth three, λ=45. Little-endian words.
pub const SMUDGING_BOUND: [u64; 5] = [
    0,
    10726157390381899776,
    14907382111861663822,
    14457540175418156169,
    6516348338,
];
/// Inclusive magnitude of the row-zero user error. The smallest B for
/// which B(B+1) ≥ 3·63980174197113950682582616558744119541760.
pub const USER_BOUND: u128 = 438110171750601850880;

/// The application must bind the job to the algorithm version, profile, setup,
/// session, ordered committee and coordinate map, dealer, key and operation.
/// Distinct encryptions need distinct jobs, even with the same key.
#[derive(Clone, Copy)]
pub enum Purpose {
    /// Tag 1: difference of two independent bits, probabilities 1/4, 1/2, 1/4.
    Secret,
    /// Tag 2: the same ternary distribution for row-zero encryption.
    UserU,
    /// Tag 3: difference of two 20-bit population counts. Use a distinct
    /// error index (encoded in the slot) for each error polynomial.
    SmallError(u32),
    /// Tag 4: uniform on `[-USER_BOUND, USER_BOUND]`.
    UserError,
    /// Tag 5: uniform on `[-B,B]` for the Small [`SMUDGING_BOUND`].
    /// Fix the slot at dealing time, before any opening target exists.
    Smudging(u64),
}

// Bytes 60..64 address independent retry draws. Neither a worker number nor
// the order of other draws enters the label.
pub(crate) fn label(
    job: &[u8; 32],
    purpose: u8,
    slot: u64,
    index: u32,
    limb: u8,
    power: u8,
) -> [u8; 64] {
    let mut id = [0; 64];
    id[..13].copy_from_slice(b"plico/draw/v1");
    id[13] = purpose;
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

fn twice(bound: &[u64; 5]) -> [u64; 5] {
    let mut carry = 0;
    bound.map(|w| {
        let word = w << 1 | carry;
        carry = w >> 63;
        word
    })
}

fn reduce(m: &Modulus, words: &[u64]) -> u64 {
    // At most (q−1)·2^64 + 2^64−1 < 2^126.
    words.iter().rev().fold(0_u64, |x, &w| {
        m.reduce((u128::from(x) << 64) | u128::from(w)).into_u64()
    })
}

/// A signed sample `e` stored exactly as the nonnegative offset `B+e`.
/// All limbs derive from this one integer. Drop clears the stored offset.
pub struct Lift {
    bound: [u64; 5],
    offset: [u64; 5],
}

impl Drop for Lift {
    fn drop(&mut self) {
        with_temporary_residues(&mut self.offset, |_| ());
        // Inspect the live fields here; a test cannot read a dropped value.
        #[cfg(test)]
        assert_eq!(self.offset, [0; 5]);
    }
}

/// The callback must fill every requested word or return false. A failed
/// draw or exhausted rejection budget returns an error, never a biased value.
pub fn sample(
    job: &[u8; 32],
    purpose: Purpose,
    index: u32,
    mut draw: impl FnMut(&[u8; 64], &mut [u64]) -> bool,
) -> Result<Lift, Error> {
    let (tag, slot, bound, bits) = match purpose {
        Purpose::Secret => (1, 0, [1, 0, 0, 0, 0], 1),
        Purpose::UserU => (2, 0, [1, 0, 0, 0, 0], 1),
        Purpose::SmallError(i) => (3, u64::from(i), [20, 0, 0, 0, 0], 20),
        Purpose::UserError => (
            4,
            0,
            [USER_BOUND as u64, (USER_BOUND >> 64) as u64, 0, 0, 0],
            0,
        ),
        Purpose::Smudging(slot) => (5, slot, SMUDGING_BOUND, 0),
    };
    let limit = twice(&bound);
    let size = limit.iter().rposition(|&w| w != 0).unwrap() + 1;
    let top = u64::MAX >> limit[size - 1].leading_zeros();
    let mut lift = Lift {
        bound,
        offset: [0; 5],
    };
    retry(label(job, tag, slot, index, 0, 0), |id| {
        let w = &mut lift.offset[..size];
        if !draw(id, w) {
            return Err(Error::Unavailable);
        }
        if bits != 0 {
            // Difference of two independent Binomial(bits, 1/2) counts.
            let mask = (1_u64 << bits) - 1;
            w[0] = bound[0] + u64::from((w[0] & mask).count_ones())
                - u64::from(((w[0] >> bits) & mask).count_ones());
            return Ok(Some(()));
        }
        w[size - 1] &= top;
        // Uniform on [0,2B] conditional on success. Compare all words.
        let mut borrow = false;
        for (&a, &b) in limit.iter().zip(w.iter()) {
            (_, borrow) = a.borrowing_sub(b, borrow);
        }
        Ok((!borrow).then_some(()))
    })?;
    Ok(lift)
}

impl Lift {
    /// Little-endian `B+e` for the witness. The caller clears retained copies.
    pub fn offset(&self) -> &[u64; 5] {
        &self.offset
    }

    /// Reduce the signed integer, including for a negative exact multiple of q.
    pub fn residue(&self, m: &Modulus) -> u64 {
        let a = reduce(m, &self.offset);
        let b = reduce(m, &self.bound);
        m.reduce(u128::from(a + m.value() - b)).into_u64()
    }

    /// Split the Small C2b lift at K=145. Reject other distributions.
    pub fn split(&self) -> Result<Split, Error> {
        if self.bound != SMUDGING_BOUND {
            return Err(Error::InvalidContext);
        }
        let mut words = twice(&self.bound);
        with_temporary_residues(&mut words, |words| {
            let mut borrow = false;
            for (x, &y) in words.iter_mut().zip(&self.offset) {
                (*x, borrow) = x.borrowing_sub(y, borrow);
            }
            // Carry out of the low 145 bits of (B+e)+(B−e).
            let (_, lo) = self.offset[0].overflowing_add(words[0]);
            let (_, mid) = self.offset[1].carrying_add(words[1], lo);
            let top = (self.offset[2] & 131071) + (words[2] & 131071) + u64::from(mid);
            Ok(Split {
                plus: halves(&self.offset),
                minus: halves(words),
                carry: top >> 17,
            })
        })
    }
}

// Both offsets are at most 2B < 2^290. The split is 2·64+17 bits.
fn halves(w: &[u64]) -> [[u64; 3]; 2] {
    [
        [w[0], w[1], w[2] & 131071],
        [w[2] >> 17 | w[3] << 47, w[3] >> 17 | w[4] << 47, w[4] >> 17],
    ]
}

/// Both offsets as `[low, high]` in radix 2^145, each half little-endian.
pub struct Split {
    plus: [[u64; 3]; 2],
    minus: [[u64; 3]; 2],
    carry: u64,
}

impl Split {
    /// B+e.
    pub fn plus(&self) -> &[[u64; 3]; 2] {
        &self.plus
    }

    /// B−e.
    pub fn minus(&self) -> &[[u64; 3]; 2] {
        &self.minus
    }

    /// Carry from adding the two low halves.
    pub fn carry(&self) -> u64 {
        self.carry
    }

    /// Signed 192-bit two's complement quotient for
    /// `high·(2^145 mod q)+low−(B mod q) = center_q(e)+q·quotient`.
    pub fn quotient(&self, m: &Modulus) -> Result<[u64; 3], Error> {
        let q = m.value();
        if !crate::THRESHOLD.contains(&q) {
            return Err(Error::InvalidContext);
        }
        let radix = reduce(m, &[0, 0, 1 << 17]);
        let offset = reduce(m, &SMUDGING_BOUND);
        let [low, high] = &self.plus;
        // Bias by q before division, then subtract 1, so even quotient −1
        // uses unsigned long division. Numerator <2^208; quotient <2^147.
        let mut words = [0; 4];
        with_temporary_residues(&mut words, |w| {
            let mut carry = u128::from(q + q / 2 - offset);
            for (i, dst) in w[..3].iter_mut().enumerate() {
                let z = u128::from(high[i]) * u128::from(radix) + u128::from(low[i]) + carry;
                *dst = z as u64;
                carry = z >> 64;
            }
            w[3] = carry as u64;
            let mut r = 0;
            for x in w.iter_mut().rev() {
                let z = (r << 64) | u128::from(*x);
                *x = (z / u128::from(q)) as u64;
                r = z % u128::from(q);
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

impl Drop for Split {
    fn drop(&mut self) {
        for words in [
            self.plus.as_flattened_mut(),
            self.minus.as_flattened_mut(),
            core::slice::from_mut(&mut self.carry),
        ] {
            with_temporary_residues(words, |_| ());
        }
        #[cfg(test)]
        assert!(self.plus == [[0; 3]; 2] && self.minus == [[0; 3]; 2] && self.carry == 0);
    }
}

/// The key identity includes the ceremony. Member IDs are zero-based.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    pub key: [u8; 32],
    pub member: u8,
    pub index: u64,
}

/// A reserved, non-cloneable noise share. The application must enforce
/// uniqueness across processes and restarts, including after failure.
///
/// ```compile_fail,E0382
/// use plico_bfv::sampling::Opening;
/// fn reuse(owner: Opening<'_>) {
///     owner.consume(|_,_,_| Ok(())).unwrap();
///     owner.consume(|_,_,_| Ok(())).unwrap();
/// }
/// ```
///
/// ```compile_fail
/// use plico_bfv::sampling::Opening;
/// fn escape<'a>(owner: Opening<'a>) -> &'a [u64] {
///     owner.consume(|_,_,noise| Ok(noise.residues())).unwrap()
/// }
/// ```
pub struct Opening<'a> {
    slot: Slot,
    target: [u8; 32],
    ring: Ring<'a>,
    noise: &'a mut [u64],
}

impl<'a> Opening<'a> {
    /// Load and authenticate this slot's exact share before calling. A
    /// cleared or stale buffer can still contain canonical residues.
    /// `reserve` must durably bind slot ↔ authorized target before returning
    /// true. Return false on duplicate, conflicting or unknown state. Replay a
    /// persisted result outside this API. The caller clears the buffer on
    /// pre-reservation failure. After reservation even invalid noise is cleared.
    pub fn reserve(
        slot: Slot,
        target: [u8; 32],
        ring: Ring<'a>,
        noise: &'a mut [u64],
        reserve: impl FnOnce(Slot, [u8; 32]) -> bool,
    ) -> Result<Self, Error> {
        check_threshold(ring)?;
        if slot.member >= 19 || noise.len() != ring.residue_count() {
            return Err(Error::InvalidContext);
        }
        if !reserve(slot, target) {
            return Err(Error::Unavailable);
        }
        let owner = Self {
            slot,
            target,
            ring,
            noise,
        };
        owner.ring.import_coeffs(owner.noise).map(|_| ())?;
        Ok(owner)
    }

    /// Consume before starting workers. Pass the original slot, authorized
    /// target and a scoped noise borrow to the operation.
    pub fn consume<T>(
        self,
        work: impl FnOnce(Slot, [u8; 32], &Poly<'_, Coeff, &[u64]>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        work(
            self.slot,
            self.target,
            &self.ring.import_coeffs(self.noise)?,
        )
    }
}

impl Drop for Opening<'_> {
    fn drop(&mut self) {
        with_temporary_residues(self.noise, |_| ());
    }
}
