// SPDX-License-Identifier: LGPL-3.0-only

//! One member's partial decryption. The application authenticates the
//! ciphertext, aggregate shares and reservation. Use public inputs only.

use crate::{
    Error,
    opening::{Opening, Slot},
    sharing::Committee,
};
use plico_math::rns::{BoundedProduct, Coeff, Ntt, Poly, PolyError, with_temporary_residues};

#[cfg(feature = "v1")]
#[path = "checked.rs"]
pub(crate) mod checked;

/// One full share and its integer witness, borrowed until delivery returns.
pub struct Evidence<'a> {
    pub noise: &'a Poly<'a, Coeff, &'a [u64]>,
    share: Poly<'a, Coeff, &'a [u64]>,
    r: &'a [[u64; 2]],
    width: usize,
}

impl Evidence<'_> {
    /// Canonical residues in ascending degree within each limb.
    pub fn share(&self) -> &Poly<'_, Coeff, &[u64]> {
        &self.share
    }

    /// The low coefficients of each limb, without reversing or centering.
    /// A binding to this prefix says nothing about a zero plaintext tail.
    pub fn prefix(&self) -> impl ExactSizeIterator<Item = &[u64]> {
        self.share
            .residues()
            .chunks_exact(self.share.ring().degree())
            .map(|row| &row[..self.width])
    }

    /// `center(d) = center(c₀) + fold(center(c₁)·center(s)) + center(e) + q·r`.
    /// Same order as the full share. Keep both signs and all 128 bits.
    pub fn quotients(&self) -> impl ExactSizeIterator<Item = i128> + DoubleEndedIterator {
        self.r
            .iter()
            .map(|&[lo, hi]| i128::from(lo) | (i128::from(hi) << 64))
    }
}

/// Exact signed products for one ordered committee ring and public prefix width.
pub struct Decryption<'a> {
    committee: Committee<'a>,
    product: BoundedProduct<'a>,
    width: usize,
}

impl<'a> Decryption<'a> {
    /// Build this plan and allocate [`Self::scratch_words`] before calling
    /// [`Opening::reserve`]. The two disjoint auxiliary primes must support
    /// the same degree `n`. For `b = maxᵢ floor(qᵢ/2)`, their product must
    /// exceed `2n·b²` or construction returns [`PolyError::InsufficientWindow`].
    pub fn new(committee: Committee<'a>, aux: Ntt<'a>, width: usize) -> Result<Self, Error> {
        let ring = committee.ring;
        if width == 0 || width > ring.degree() {
            return Err(Error::InvalidContext);
        }
        let bound = ring.moduli().iter().map(|m| m.value() / 2).max().unwrap();
        let product = BoundedProduct::new(ring, aux, bound, bound)?;
        let ctx = Self {
            committee,
            product,
            width,
        };
        if ctx.scratch_words() > isize::MAX as usize / 8 {
            return Err(PolyError::CapacityExceeded.into());
        }
        Ok(ctx)
    }

    /// One residue and two quotient words per coefficient, plus one pair
    /// of two-prime operands reused across limbs. Ring bounds `8nk` by isize::MAX.
    pub fn scratch_words(&self) -> usize {
        let ring = self.committee.ring;
        3 * ring.residue_count() + 4 * ring.degree()
    }

    /// Consume the reservation even on failure. Check slot, target and noise
    /// against the exact key and ciphertext before any product. Only complete
    /// evidence reaches `consume`. Callers clear inputs and retained copies.
    pub fn open<R>(
        &self,
        owner: Opening<'_>,
        [c0, c1]: [&Poly<'_, Coeff, impl AsRef<[u64]>>; 2],
        key: &Poly<'_, Coeff, impl AsRef<[u64]>>,
        scratch: &mut [u64],
        authenticate: impl FnOnce(Slot, [u8; 32], &Poly<'_, Coeff, &[u64]>) -> bool,
        consume: impl FnOnce(Evidence<'_>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        if scratch.len() < self.scratch_words() {
            return Err(PolyError::WrongLength.into());
        }
        let ring = self.committee.ring;
        with_temporary_residues(scratch, |work| {
            owner.consume(|slot, target, noise| {
                if [c0.ring(), c1.ring(), key.ring(), noise.ring()] != [ring; 4] {
                    return Err(Error::InvalidContext);
                }
                if !authenticate(slot, target, noise) {
                    return Err(Error::InvalidShare);
                }
                let size = ring.residue_count();
                let (share, work) = work.split_at_mut(size);
                let (r, work) = work.split_at_mut(2 * size);
                let (r, _) = r.as_chunks_mut::<2>();
                let work = &mut work[..4 * ring.degree()];
                for (i, q) in ring.moduli().iter().enumerate() {
                    let mut terms = c0.centered_limb(i)?.zip(noise.centered_limb(i)?);
                    let mut j = i * ring.degree();
                    self.product.multiply_centered(c1, key, i, work, |x| {
                        // |x| ≤ n·floor(q/2)² < 2^123. The two addends together
                        // have magnitude < q < 2^62. With b=floor(q/2),
                        // |q·r| ≤ n·b²+3b, so the exact check fits i128.
                        let (a, e) = terms.next().unwrap();
                        let sum = x + i128::from(a + e);
                        let (d, h) = q.centered_quotient(sum)?;
                        if sum + i128::from(q.value()) * h != i128::from(d) {
                            return Err(PolyError::BoundExceeded);
                        }
                        share[j] = (d + i64::from(d < 0) * q.value() as i64) as u64;
                        r[j] = [h as u64, (h >> 64) as u64];
                        j += 1;
                        Ok(())
                    })?;
                }
                consume(Evidence {
                    noise,
                    share: ring.import_coeffs(share)?,
                    r,
                    width: self.width,
                })
            })
        })
    }
}
