// SPDX-License-Identifier: LGPL-3.0-only

use crate::inverse_product;
use plico_math::rns::{Coeff, Modulus, Poly, PolyError, Projection, Ring, with_temporary_residues};

/// One scaled polynomial, one digit per limb and the projection table.
pub fn decode_words(ring: Ring<'_>) -> Result<usize, PolyError> {
    let k = ring.moduli().len();
    (k + 1)
        .checked_mul(k + 2)
        .map(|twice| ring.residue_count() + k + twice / 2)
        .filter(|&n| n <= isize::MAX as usize / 8)
        .ok_or(PolyError::CapacityExceeded)
}

/// Decode every phase coefficient as `floor((tu + (Q−1)/2)/Q) mod t`.
/// Requires odd, pairwise coprime source limbs and `gcd(t,Q)=1`.
/// Supply `n` output words and `nk + k + (k+1)(k+2)/2` scratch words for `k` limbs.
/// After size checks all scratch is cleared on exit. The caller clears the
/// phase and retained plaintext. This checks arithmetic only, not noise.
pub fn decode(
    phase: &Poly<'_, Coeff, impl AsRef<[u64]>>,
    t: &Modulus,
    out: &mut [u64],
    scratch: &mut [u64],
) -> Result<(), PolyError> {
    let ring = phase.ring();
    let n = ring.degree();
    let dst = Ring::new(n, core::slice::from_ref(t))?;
    let words = Projection::table_words(ring, dst)?;
    if out.len() != n || scratch.len() < decode_words(ring)? {
        return Err(PolyError::WrongLength);
    }
    with_temporary_residues(scratch, |scratch| {
        let (table, scratch) = scratch.split_at_mut(words);
        let (scaled, digits) = scratch.split_at_mut(ring.residue_count());
        let projection = Projection::new(ring, dst, table)?;
        let inverse = inverse_product(ring, t)?;
        for ((x, y), q) in phase
            .residues()
            .chunks_exact(n)
            .zip(scaled.chunks_exact_mut(n))
            .zip(ring.moduli())
        {
            for (&u, v) in x.iter().zip(y) {
                *v = q.reduce(u128::from(u) * u128::from(t.value())).into_u64();
            }
        }
        // r=center_Q(tu) lies within half Q of zero, so (tu−r)/Q is
        // the nearest integer. Modulo t it is −r/Q. Both products <2^124.
        projection.centered(&ring.import_coeffs(scaled)?, out, digits)?;
        for r in out {
            *r = t
                .reduce(u128::from(*r) * u128::from(t.value() - inverse))
                .into_u64();
        }
        Ok(())
    })
}
