// SPDX-License-Identifier: LGPL-3.0-only

//! One member's partial decryption. The application authenticates the
//! ciphertext, aggregate shares and reservation. Use public inputs only.

use crate::{
    Error,
    opening::{Opening, Slot},
    sharing::Committee,
};
use plico_math::rns::{
    BoundedProduct, Coeff, Modulus, Ntt, Poly, PolyError, ProductDigits, SplitProduct,
    with_temporary_residues,
};

#[cfg(feature = "v1")]
#[path = "checked.rs"]
pub(crate) mod checked;

#[cfg(test)]
#[path = "tests/decryption.rs"]
mod tests;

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
        self.r.iter().copied().map(signed)
    }
}

fn signed([lo, hi]: [u64; 2]) -> i128 {
    i128::from(lo) | (i128::from(hi) << 64)
}

fn words(x: i128) -> [u64; 2] {
    [x as u64, (x >> 64) as u64]
}

// The direct plan leaves room for c₀, e and d. A split product or
// one mixed-radix step is below 2¹²³ + 2⁹³, so q·r = d−x also fits.
fn reduce(q: &Modulus, x: i128) -> Result<(i64, i128), PolyError> {
    let (d, r) = q.centered_quotient(x)?;
    if x + i128::from(q.value()) * r != i128::from(d) {
        return Err(PolyError::BoundExceeded);
    }
    Ok((d, r))
}

// If d = x + q·r, centering p·d + digit with quotient h gives r' = p·r + h.
// Each prefix is the full product rounded after division by the remaining
// radices. Thus |r'| ≤ n·q/4+1 and |p·r| ≤ |r'|+|h| < 2⁹⁴ (n ≤ 2³²).
fn reduce_digits(q: &Modulus, digits: ProductDigits<'_>) -> Result<(i64, i128), PolyError> {
    let (mut d, mut r) = (0_i64, 0_i128);
    for (p, digit) in digits {
        let p = i128::from(p);
        let (next, h) = reduce(q, p * i128::from(d) + i128::from(digit))?;
        d = next;
        r = p * r + h;
    }
    Ok((d, r))
}

/// Exact signed products for one ordered committee ring and public prefix width.
pub struct Decryption<'a> {
    committee: Committee<'a>,
    product: BoundedProduct<'a>,
    plan: Plan,
    width: usize,
}

enum Plan {
    Direct,
    Wide,
    Split,
}

impl<'a> Decryption<'a> {
    /// Build this plan and allocate [`Self::scratch_words`] before calling
    /// [`Opening::reserve`]. All disjoint auxiliary primes must support
    /// the same degree `n`. For `b = maxᵢ floor(qᵢ/2)`, use one product
    /// when `P > 2n·b²`, or two when `P > 2n·b·2³⁰`, where `P` is the
    /// auxiliary product. Otherwise return [`PolyError::InsufficientWindow`].
    pub fn new(committee: Committee<'a>, aux: Ntt<'a>, width: usize) -> Result<Self, Error> {
        let ring = committee.ring;
        if width == 0 || width > ring.degree() {
            return Err(Error::InvalidContext);
        }
        let bound = ring.moduli().iter().map(|m| m.value() / 2).max().unwrap();
        let b = u128::from(bound);
        let (product, plan) = match BoundedProduct::new(ring, aux, bound, bound) {
            Ok(product) => {
                let direct = b * b <= (i128::MAX as u128 - 3 * b) / ring.degree() as u128;
                (product, if direct { Plan::Direct } else { Plan::Wide })
            }
            Err(PolyError::InsufficientWindow) => (
                BoundedProduct::new(ring, aux, SplitProduct::BOUND, bound)?,
                Plan::Split,
            ),
            Err(e) => return Err(e.into()),
        };
        let ctx = Self {
            committee,
            product,
            plan,
            width,
        };
        if ctx.scratch_words() > isize::MAX as usize / 8 {
            return Err(PolyError::CapacityExceeded.into());
        }
        Ok(ctx)
    }

    /// One residue and two quotient words per coefficient, plus two operands
    /// reused across limbs and digits: `3nk + 2nm` for `m` auxiliary primes.
    pub fn scratch_words(&self) -> usize {
        let ring = self.committee.ring;
        3 * ring.residue_count() + 2 * self.product.operand_words()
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
                let n = ring.degree();
                let work = &mut work[..2 * self.product.operand_words()];
                for (i, q) in ring.moduli().iter().enumerate() {
                    let mut terms = c0.centered_limb(i)?.zip(noise.centered_limb(i)?);
                    let row = &mut r[i * n..][..n];
                    let mut j = i * n;
                    let mut finish = |dst: &mut [u64; 2], x: i128, carry: i128| {
                        let (a, e) = terms.next().unwrap();
                        let (d, h) = reduce(q, x + i128::from(a + e))?;
                        share[j] = (d + i64::from(d < 0) * q.value() as i64) as u64;
                        *dst = words(h + carry);
                        j += 1;
                        Ok(())
                    };
                    let mut out = row.iter_mut();
                    match self.plan {
                        Plan::Direct => self.product.multiply_centered(c1, key, i, work, |x| {
                            finish(out.next().unwrap(), x, 0)
                        })?,
                        Plan::Wide => {
                            self.product
                                .multiply_centered_wide(c1, key, i, work, |digits| {
                                    let (d, r) = reduce_digits(q, digits)?;
                                    finish(out.next().unwrap(), i128::from(d), r)
                                })?
                        }
                        Plan::Split => {
                            // Store H in the eventual quotient slot. If dₕ=H+q·rₕ,
                            // reduce L+B·dₕ+c₀+e and add B·rₕ to its quotient.
                            // |rₕ| ≤ n·2³⁰/2+1, n ≤ 2³², B=2³¹. The combined
                            // quotient fits i128 even when B·H+L would overflow.
                            let b = i128::from(SplitProduct::RADIX);
                            self.product
                                .multiply_centered_split(c1, key, i, work, |k, part| {
                                    match part {
                                        SplitProduct::High(x) => row[k] = words(x),
                                        SplitProduct::Low(x) => {
                                            let (d, h) = reduce(q, signed(row[k]))?;
                                            finish(&mut row[k], x + b * i128::from(d), b * h)?;
                                        }
                                    }
                                    Ok(())
                                })?;
                        }
                    }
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
