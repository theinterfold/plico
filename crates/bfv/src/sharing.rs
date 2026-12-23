// SPDX-License-Identifier: LGPL-3.0-only

//! Public Small fixtures: all 19 recipients at dealing, then 10 verified
//! shares from an authenticated roster of 14. The application owns selection.

use crate::{
    Error, check_threshold,
    sampling::{label, retry},
};
use plico_math::rns::{Coeff, Poly, Ring, with_temporary_residues};

/// Separate polynomials for the key and each pre-dealt noise slot.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Sharing {
    Key,
    Noise(u64),
}

/// One permutation of the original coordinates 1…19, including the dealer.
/// Row `r` belongs to member `coordinates[r] - 1` throughout the deal.
pub struct Small<'a> {
    ring: Ring<'a>,
    coordinates: [u8; 19],
}

impl<'a> Small<'a> {
    /// The fixed prime basis makes 1…19 distinct nonzero field elements.
    pub fn new(ring: Ring<'a>, coordinates: [u8; 19]) -> Result<Self, Error> {
        check_threshold(ring)?;
        for (i, &x) in coordinates.iter().enumerate() {
            if !(1..=19).contains(&x) || coordinates[..i].contains(&x) {
                return Err(Error::InvalidMembers);
            }
        }
        Ok(Self { ring, coordinates })
    }

    /// Evaluate one constant-first polynomial at every coordinate.
    pub fn evaluate(&self, limb: usize, a: &[u64; 10]) -> Result<[u64; 19], Error> {
        let m = self.ring.moduli().get(limb).ok_or(Error::InvalidContext)?;
        if a.iter().fold(false, |bad, &c| bad | (c >= m.value())) {
            return Err(Error::InvalidShare);
        }
        // Every partial sum is bounded by (q−1)(1+19+…+19⁹) < 2^91.
        // Only this degree, basis and coordinate range have been admitted.
        Ok(self.coordinates.map(|x| {
            let y = a
                .iter()
                .rev()
                .fold(0_u128, |v, &c| v * u128::from(x) + u128::from(c));
            m.reduce(y).into_u64()
        }))
    }

    /// Write `19*n` residues directly in recipient-major order for one limb.
    /// Deliver `out[r*n..(r+1)*n]` to member `coordinates[r] - 1`.
    /// Keep the constant and all rows for C2, including self. The caller owns
    /// inputs, outputs (also on partial failure) and the stream behind `draw`.
    /// For each [label](crate::sampling), fill one independent uniform word
    /// or return false. Discard the entire deal on error.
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
        let q = self
            .ring
            .moduli()
            .get(limb)
            .ok_or(Error::InvalidContext)?
            .value();
        if constant.ring() != self.ring || out.len() != 19 * n {
            return Err(Error::InvalidContext);
        }
        let (tag, slot) = match kind {
            Sharing::Key => (6, 0),
            Sharing::Noise(i) => (7, i),
        };
        let threshold = q.wrapping_neg() % q;
        let mut a = [0; 10];
        with_temporary_residues(&mut a, |a| {
            let a: &mut [u64; 10] = a.try_into().unwrap();
            for j in 0..n {
                a[0] = constant.residues()[limb * n + j];
                for (degree, c) in a.iter_mut().enumerate().skip(1) {
                    let id = label(job, tag, slot, j as u32, limb as u8, degree as u8);
                    // Reject the excess 2^64 mod q low products. Each high
                    // word in [0,q) then has exactly floor(2^64/q) preimages.
                    *c = retry(id, |id| {
                        if !draw(id, core::slice::from_mut(c)) {
                            return Err(Error::Unavailable);
                        }
                        let (lo, hi) = c.carrying_mul(q, 0);
                        Ok((lo >= threshold).then_some(hi))
                    })?;
                }
                let mut values = self.evaluate(limb, a)?;
                with_temporary_residues(&mut values, |values| {
                    for (row, &y) in out.chunks_exact_mut(n).zip(values.iter()) {
                        row[j] = y;
                    }
                });
            }
            Ok(())
        })
    }
}

/// Zero-based committee ID and application-authenticated, context-bound
/// reference to the corresponding verified share.
#[derive(Clone, Copy)]
pub struct Member {
    pub id: u8,
    pub anchor: [u8; 32],
}

/// A verified share labelled with its original zero-based member ID.
pub struct Share<'a> {
    pub id: u8,
    pub values: Poly<'a, Coeff, &'a [u64]>,
}

/// The ordered subset is selected after verification. Weights belong only to
/// these member IDs and this ring. No early choice of responders is needed.
/// Interpolate at `x = id + 1`, independent of row and arrival order.
pub struct Selection<'a> {
    ring: Ring<'a>,
    members: [Member; 10],
    weights: [[u64; 10]; 6],
}

impl<'a> Selection<'a> {
    /// Supply exactly 14 authenticated roster IDs and 10 eligible members,
    /// both in committee order. The application checks expulsion and proofs.
    pub fn new(ring: Ring<'a>, roster: &[u8], members: &[Member]) -> Result<Self, Error> {
        check_threshold(ring)?;
        let members: [Member; 10] = members.try_into().map_err(|_| Error::InvalidMembers)?;
        if roster.len() != 14
            || !roster.is_sorted_by(|a, b| a < b)
            || roster[13] >= 19
            || !members.is_sorted_by(|a, b| a.id < b.id)
            || members.iter().any(|m| !roster.contains(&m.id))
        {
            return Err(Error::InvalidMembers);
        }
        let xs = members.map(|m| u64::from(m.id) + 1);
        let mut weights = [[0; 10]; 6];
        for (row, m) in weights.iter_mut().zip(ring.moduli()) {
            let q = m.value();
            for (i, &x) in xs.iter().enumerate() {
                // L_i(0) = ∏ y/(y−x). The denominator is a public unit.
                let (mut num, mut den) = (1_u64, 1_u64);
                for &y in &xs {
                    if x == y {
                        continue;
                    }
                    num = m.reduce(u128::from(num) * u128::from(y)).into_u64();
                    den = m.reduce(u128::from(den) * u128::from(q + y - x)).into_u64();
                }
                let inv = m.invert_public(den).ok_or(Error::InvalidMembers)?;
                row[i] = m.reduce(u128::from(num) * u128::from(inv)).into_u64();
            }
        }
        Ok(Self {
            ring,
            members,
            weights,
        })
    }

    /// Check labelled values against the established bindings before writing
    /// any phase word. `verify` must authenticate the exact bytes, identity,
    /// session and target under the selected anchor. The caller owns the phase.
    pub fn recover(
        &self,
        shares: &[Share<'_>],
        phase: &mut [u64],
        mut verify: impl FnMut(&Member, &[u64]) -> bool,
    ) -> Result<(), Error> {
        if shares.len() != 10 || phase.len() != self.ring.residue_count() {
            return Err(Error::InvalidContext);
        }
        let mut ordered = [&[][..]; 10];
        for (i, m) in self.members.iter().enumerate() {
            let s = shares
                .iter()
                .find(|s| s.id == m.id)
                .ok_or(Error::InvalidShare)?;
            if s.values.ring() != self.ring || !verify(m, s.values.residues()) {
                return Err(Error::InvalidShare);
            }
            ordered[i] = s.values.residues();
        }
        let n = self.ring.degree();
        for (i, (dst, m)) in phase
            .chunks_exact_mut(n)
            .zip(self.ring.moduli())
            .enumerate()
        {
            for (j, v) in dst.iter_mut().enumerate() {
                // Exactly ten products; 10(q−1)² < 2^108 in this basis.
                let mut sum = 0_u128;
                for (a, &w) in ordered.iter().zip(&self.weights[i]) {
                    sum += u128::from(a[i * n + j]) * u128::from(w);
                }
                *v = m.reduce(sum).into_u64();
            }
        }
        Ok(())
    }
}
