// SPDX-License-Identifier: LGPL-3.0-only

//! Shamir sharing over each prime independently. IDs are zero-based;
//! the evaluation point of member `id` is always `id + 1`.

use crate::{
    Error,
    sampling::{draw_id, retry},
};
use plico_math::rns::{Coeff, Poly, Ring, with_temporary_residues};

/// Key and pre-dealt noise slots use independent masks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sharing {
    Key,
    Noise(u64),
}

/// Row `r` is delivered to member `coordinates[r] - 1`, including self.
#[derive(Clone, Copy)]
pub struct Committee<'a> {
    pub(crate) ring: Ring<'a>,
    pub(crate) coordinates: &'a [u8],
    roster_size: usize,
    quorum: usize,
}

// Do not return an earlier polynomial or an unused tail on source failure.
struct PendingLimb<'a>(&'a mut [u64]);

impl Drop for PendingLimb<'_> {
    fn drop(&mut self) {
        with_temporary_residues(self.0, |_| ());
    }
}

impl<'a> Committee<'a> {
    /// Validate a permutation of 1..=n and `2 ≤ quorum ≤ roster_size ≤ n`.
    /// The caller sets both sizes according to its authorization policy.
    pub fn new(
        ring: Ring<'a>,
        coordinates: &'a [u8],
        roster_size: usize,
        quorum: usize,
    ) -> Result<Self, Error> {
        let n = coordinates.len();
        if quorum < 2 || quorum > roster_size || roster_size > n || n > u8::MAX as usize {
            return Err(Error::InvalidMembers);
        }
        for (i, &x) in coordinates.iter().enumerate() {
            if x == 0 || usize::from(x) > n || coordinates[..i].contains(&x) {
                return Err(Error::InvalidMembers);
            }
        }
        // Each coordinate must be distinct and nonzero in every field.
        // The draw encoding reserves one byte for the limb and four for j.
        if u32::try_from(ring.degree() - 1).is_err()
            || u8::try_from(ring.moduli().len() - 1).is_err()
            || ring
                .moduli()
                .iter()
                .any(|q| q.value() <= n as u64 || !q.is_prime())
        {
            return Err(Error::InvalidContext);
        }
        Ok(Self {
            ring,
            coordinates,
            roster_size,
            quorum,
        })
    }

    /// One limb in row-major order. Supply independent uniform words for each
    /// draw ID. Each attempt borrows a zero word. After the input checks,
    /// failure or unwinding clears the whole limb. The caller clears success.
    pub fn deal_limb(
        &self,
        constant: &Poly<'_, Coeff, impl AsRef<[u64]>>,
        limb: usize,
        job: &[u8; 32],
        kind: Sharing,
        out: &mut [u64],
        mut draw: impl FnMut(&[u8; 64], &mut [u64]) -> bool,
    ) -> Result<(), Error> {
        let n = self.ring.degree();
        let m = self.ring.moduli().get(limb).ok_or(Error::InvalidContext)?;
        if constant.ring() != self.ring || n.checked_mul(self.coordinates.len()) != Some(out.len())
        {
            return Err(Error::InvalidContext);
        }
        let (tag, slot) = match kind {
            Sharing::Key => (6, 0),
            Sharing::Noise(s) => (7, s),
        };
        let q = m.value();
        let cutoff = q.wrapping_neg() % q;
        // Starting from a reduced carry, bound each Horner step by v·max(x)+q−1.
        // The public window is at least one: q<2^62 and x<2^8.
        let max = u128::from(q - 1);
        let mut bound = max;
        let mut window = 0;
        while window < self.quorum {
            let Some(v) = bound
                .checked_mul(self.coordinates.len() as u128)
                .and_then(|v| v.checked_add(max))
            else {
                break;
            };
            bound = v;
            window += 1;
        }
        let mut pending = PendingLimb(out);
        let mut coefficients = [0; u8::MAX as usize];
        with_temporary_residues(&mut coefficients[..self.quorum], |a| {
            for j in 0..n {
                a[0] = constant.residues()[limb * n + j];
                for (power, c) in a.iter_mut().enumerate().skip(1) {
                    let id = draw_id(job, tag, slot, j as u32, limb as u8, power as u8);
                    *c = retry(id, |id| {
                        *c = 0;
                        if !draw(id, core::slice::from_mut(c)) {
                            return Err(Error::Unavailable);
                        }
                        // Reject the excess 2^64 mod q low products, leaving
                        // exactly floor(2^64/q) preimages per field element.
                        let (lo, hi) = c.carrying_mul(q, 0);
                        Ok((lo >= cutoff).then_some(hi))
                    })?;
                }
                for (row, &x) in pending.0.chunks_exact_mut(n).zip(self.coordinates) {
                    let mut y = 0_u64;
                    for block in a.rchunks(window) {
                        let sum = block
                            .iter()
                            .rev()
                            .fold(u128::from(y), |v, &c| v * u128::from(x) + u128::from(c));
                        y = m.reduce(sum).into_u64();
                    }
                    row[j] = y;
                }
            }
            Ok::<_, Error>(())
        })?;
        pending.0 = &mut [];
        Ok(())
    }

    /// Select after verification. Sort both lists by increasing member ID,
    /// independent of deal order. Supply `quorum * limb_count` weight words.
    pub fn select(
        &self,
        roster: &[u8],
        members: &'a [Member],
        weights: &'a mut [u64],
    ) -> Result<Selection<'a>, Error> {
        if roster.len() != self.roster_size
            || members.len() != self.quorum
            || !roster.is_sorted_by(|a, b| a < b)
            || usize::from(roster[roster.len() - 1]) >= self.coordinates.len()
            || !members.is_sorted_by(|a, b| a.id < b.id)
            || members.iter().any(|m| !roster.contains(&m.id))
        {
            return Err(Error::InvalidMembers);
        }
        if weights.len() != self.quorum * self.ring.moduli().len() {
            return Err(Error::InvalidContext);
        }
        for (row, m) in weights
            .chunks_exact_mut(self.quorum)
            .zip(self.ring.moduli())
        {
            for (dst, member) in row.iter_mut().zip(members) {
                // L_i(0) = ∏ y/(y−x). All differences are units; each
                // multiply before reduction is bounded by 2q² < 2^125.
                let x = u64::from(member.id) + 1;
                let (mut num, mut den) = (1_u64, 1_u64);
                for y in members
                    .iter()
                    .map(|m| u64::from(m.id) + 1)
                    .filter(|&y| y != x)
                {
                    num = m.reduce(u128::from(num) * u128::from(y)).into_u64();
                    den = m
                        .reduce(u128::from(den) * u128::from(m.value() + y - x))
                        .into_u64();
                }
                let inv = m.invert_public(den).ok_or(Error::InvalidMembers)?;
                *dst = m.reduce(u128::from(num) * u128::from(inv)).into_u64();
            }
        }
        Ok(Selection {
            ring: self.ring,
            members,
            weights,
        })
    }
}

/// A reference to a publication authenticated by the application.
pub struct Member {
    pub id: u8,
    pub anchor: [u8; 32],
}

pub struct Share<'a> {
    pub id: u8,
    pub values: Poly<'a, Coeff, &'a [u64]>,
}

pub struct Selection<'a> {
    ring: Ring<'a>,
    members: &'a [Member],
    weights: &'a [u64],
}

impl Selection<'_> {
    /// Authenticate all labelled shares against the selected records before
    /// writing the interpolated polynomial. Arrival order is irrelevant.
    pub fn recover(
        &self,
        shares: &[Share<'_>],
        phase: &mut [u64],
        mut verify: impl FnMut(&Member, &[u64]) -> bool,
    ) -> Result<(), Error> {
        if shares.len() != self.members.len() || phase.len() != self.ring.residue_count() {
            return Err(Error::InvalidContext);
        }
        let mut order = [0_u8; u8::MAX as usize];
        for (pos, m) in order.iter_mut().zip(self.members) {
            let i = shares
                .iter()
                .position(|s| s.id == m.id)
                .ok_or(Error::InvalidShare)?;
            let values = &shares[i].values;
            if values.ring() != self.ring || !verify(m, values.residues()) {
                return Err(Error::InvalidShare);
            }
            *pos = i as u8;
        }
        let n = self.ring.degree();
        for (i, (m, weights)) in self
            .ring
            .moduli()
            .iter()
            .zip(self.weights.chunks_exact(shares.len()))
            .enumerate()
        {
            for (j, dst) in phase[i * n..][..n].iter_mut().enumerate() {
                // A product plus one reduced carry is below 2^124 + 2^62.
                let mut sum = 0_u64;
                for (&index, &w) in order.iter().zip(weights) {
                    let y = shares[usize::from(index)].values.residues()[i * n + j];
                    sum = m
                        .reduce(u128::from(sum) + u128::from(y) * u128::from(w))
                        .into_u64();
                }
                *dst = sum;
            }
        }
        Ok(())
    }
}
