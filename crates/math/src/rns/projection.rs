// SPDX-License-Identifier: LGPL-3.0-only

use super::{Coeff, Modulus, Poly, PolyError, Ring, with_temporary_residues};

/// Exact change of basis for coefficients. The destination may contain shared,
/// even or mutually noncoprime moduli. Only the source needs reconstruction.
pub struct Projection<'r> {
    source: Ring<'r>,
    destination: Ring<'r>,
    triangular: &'r [u64],
    targets: &'r [u64],
}

// Position i has weight q₀…qᵢ₋₁ mod m. Return the next weight for inversion.
fn prefixes(m: &Modulus, basis: &[Modulus], weights: &mut [u64]) -> u64 {
    let mut prefix = 1;
    for (w, q) in weights.iter_mut().zip(basis) {
        *w = prefix;
        prefix = m.reduce(u128::from(prefix) * u128::from(q.q)).value;
    }
    prefix
}

// Each digit and weight is below 2^62, including for a smaller destination.
// Accumulate at most 8 products plus a reduced carry: 8·2^124+2^62 < 2^128.
fn evaluate(m: &Modulus, weights: &[u64], digits: &[u64]) -> u64 {
    let mut carry = 0;
    for (ws, ds) in weights.chunks(8).zip(digits.chunks(8)) {
        let mut sum = u128::from(carry);
        for (&w, &d) in ws.iter().zip(ds) {
            sum += u128::from(w) * u128::from(d);
        }
        carry = m.reduce(sum).value;
    }
    carry
}

impl<'r> Projection<'r> {
    /// Public words: `k(k+1)/2 + d(k+1)` for k source and d destination limbs.
    pub fn table_words(source: Ring<'_>, destination: Ring<'_>) -> Result<usize, PolyError> {
        let k = source.moduli().len();
        let d = destination.moduli().len();
        // Ring construction bounds each count by isize::MAX / 8.
        (k + 1)
            .checked_mul(k + 2 * d)
            .map(|twice| twice / 2)
            .filter(|&words| words <= isize::MAX as usize / 8)
            .ok_or(PolyError::CapacityExceeded)
    }

    /// Supply exactly [`Self::table_words`] public words. Setup may partially
    /// fill this table on error.
    pub fn new(
        source: Ring<'r>,
        destination: Ring<'r>,
        table: &'r mut [u64],
    ) -> Result<Self, PolyError> {
        let basis = source.moduli();
        if source.degree() != destination.degree() {
            return Err(PolyError::RingMismatch);
        }
        if table.len() != Self::table_words(source, destination)? {
            return Err(PolyError::WrongLength);
        }
        let k = basis.len();
        let (triangular, targets) = table.split_at_mut(k * (k + 1) / 2);
        let mut rest = &mut *triangular;
        for (i, q) in basis.iter().enumerate() {
            if q.q.is_multiple_of(2) {
                return Err(PolyError::InvalidBasis);
            }
            let (row, tail) = rest.split_at_mut(i + 1);
            let prefix = prefixes(q, basis, &mut row[..i]);
            row[i] = q.invert_public(prefix).ok_or(PolyError::InvalidBasis)?;
            rest = tail;
        }
        // For odd factors, (Q−1)/2 has mixed-radix digits (qᵢ−1)/2.
        // Divide in the integers, including for even destinations.
        for (row, m) in targets.chunks_exact_mut(k + 1).zip(destination.moduli()) {
            prefixes(m, basis, &mut row[..k]);
            row[k] = basis.iter().rev().fold(0_u64, |x, p| {
                m.reduce(u128::from(x) * u128::from(p.q) + u128::from(p.q / 2))
                    .value
            });
        }
        Ok(Self {
            source,
            destination,
            triangular,
            targets,
        })
    }

    /// Project the representative in `[0,Q)`. Supply exactly one destination
    /// polynomial and at least one scratch word per source limb. After validation
    /// the entire scratch slice is cleared on exit. The caller owns the output.
    pub fn canonical(
        &self,
        input: &Poly<'_, Coeff, impl AsRef<[u64]>>,
        out: &mut [u64],
        scratch: &mut [u64],
    ) -> Result<(), PolyError> {
        self.project(input, out, scratch, false)
    }

    /// Project the representative in `[−(Q−1)/2,(Q−1)/2]`. Same storage
    /// contract as [`Self::canonical`].
    pub fn centered(
        &self,
        input: &Poly<'_, Coeff, impl AsRef<[u64]>>,
        out: &mut [u64],
        scratch: &mut [u64],
    ) -> Result<(), PolyError> {
        self.project(input, out, scratch, true)
    }

    fn project(
        &self,
        input: &Poly<'_, Coeff, impl AsRef<[u64]>>,
        out: &mut [u64],
        scratch: &mut [u64],
        centered: bool,
    ) -> Result<(), PolyError> {
        let basis = self.source.moduli();
        let n = self.source.degree();
        if input.ring() != self.source {
            return Err(PolyError::RingMismatch);
        }
        if out.len() != self.destination.residue_count() || scratch.len() < basis.len() {
            return Err(PolyError::WrongLength);
        }
        // center(x) = canonical(x+b)−b. Only the caller's choice of lift
        // controls the offsets. There is no comparison of a coefficient to b.
        with_temporary_residues(scratch, |digits| {
            let digits = &mut digits[..basis.len()];
            for j in 0..n {
                let mut rest = self.triangular;
                for (i, q) in basis.iter().enumerate() {
                    let (row, tail) = rest.split_at(i + 1);
                    rest = tail;
                    let x = input.residues()[i * n + j];
                    let x = if centered {
                        q.add_canonical_residues(x, q.q / 2)
                    } else {
                        x
                    };
                    let low = evaluate(q, &row[..i], &digits[..i]);
                    // x = low + (q₀…qᵢ₋₁)dᵢ mod qᵢ. Difference in [0,2qᵢ).
                    digits[i] = q.mul_reduced(x + q.q - low, row[i]);
                }
                let rows = self.targets.chunks_exact(basis.len() + 1);
                for (i, (m, row)) in self.destination.moduli().iter().zip(rows).enumerate() {
                    let x = evaluate(m, &row[..basis.len()], digits);
                    out[i * n + j] = if centered {
                        m.reduce_once(x + m.q - row[basis.len()])
                    } else {
                        x
                    };
                }
            }
        });
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/projection.rs"]
mod tests;
