// SPDX-License-Identifier: LGPL-3.0-only

use super::{Coeff, Modulus, Ntt, Poly, PolyError, Ring, with_temporary_residues};

/// Signed integer convolution in a public window. The caller chooses the
/// number `m` of auxiliary primes. One transformed operand takes `mn` words.
pub struct BoundedProduct<'r> {
    ciphertext: Ring<'r>,
    transform: Ntt<'r>,
    bounds: [u64; 2],
    pair_inverse: Option<u64>,
}

/// One signed coefficient, most significant mixed-radix digit first.
/// Starting at zero, apply `x = x·p + d` for each `(p, d)`. Every `p` is
/// an auxiliary prime in reverse basis order and `|d| ≤ floor(p/2)`.
/// The caller owns copied digits and any reconstructed value.
pub struct ProductDigits<'a> {
    primes: &'a [Modulus],
    column: &'a [u64],
    stride: usize,
}

impl Iterator for ProductDigits<'_> {
    type Item = (u64, i64);

    fn next(&mut self) -> Option<Self::Item> {
        let (p, rest) = self.primes.split_last()?;
        self.primes = rest;
        let digit = self.column[rest.len() * self.stride];
        Some((p.q, digit as i64 - (p.q / 2) as i64))
    }
}

/// One transformed right operand, borrowed only inside [`BoundedProduct::with_factor`].
pub struct PreparedFactor<'a> {
    context: &'a BoundedProduct<'a>,
    right: Poly<'a, Ntt<'a>, &'a mut [u64]>,
}

/// One public left operand per ciphertext limb, in the original order.
pub struct PreparedLeft<'a> {
    context: &'a BoundedProduct<'a>,
    evaluations: &'a [u64],
}

/// One contribution to an integer coefficient `RADIX·High + Low`.
/// Each contribution fits `i128` separately. Their sum may exceed it.
pub enum SplitProduct {
    High(i128),
    Low(i128),
}

impl SplitProduct {
    /// Two balanced digits cover every centered input below 2⁶¹ in magnitude.
    pub const RADIX: i64 = 1 << 31;
    /// Maximum magnitude of either input digit, before multiplication.
    pub const BOUND: u64 = (Self::RADIX / 2) as u64;
}

impl<'r> BoundedProduct<'r> {
    /// Require auxiliary primes coprime to every ciphertext limb, at the
    /// same degree `n`. Their product must exceed `2n·left_bound·right_bound`.
    /// For bounds with `n·left_bound·right_bound > i128::MAX`, use the
    /// `*_wide` methods to receive [`ProductDigits`] instead of `i128`.
    pub fn new(
        ciphertext: Ring<'r>,
        transform: Ntt<'r>,
        left_bound: u64,
        right_bound: u64,
    ) -> Result<Self, PolyError> {
        let aux = transform.ring();
        if aux.degree() != ciphertext.degree()
            || aux
                .moduli()
                .iter()
                .any(|p| ciphertext.moduli().iter().any(|m| m.q.is_multiple_of(p.q)))
        {
            return Err(PolyError::RingMismatch);
        }
        // Every NTT prime is 1 mod 2n. Writing P = 2n·c+1 gives
        // (P·p−1)/(2n) = c·p + floor(p/(2n)). Once saturated, c
        // exceeds every possible product of two u64 bounds.
        let step = 2 * aux.degree() as u64;
        let capacity = aux.moduli().iter().fold(0_u128, |c, p| {
            c.saturating_mul(u128::from(p.q))
                .saturating_add(u128::from(p.q / step))
        });
        if capacity < u128::from(left_bound) * u128::from(right_bound) {
            return Err(PolyError::InsufficientWindow);
        }
        // Keep the smaller-prime-first lift for the two-prime case.
        let pair_inverse = if let [p, q] = aux.moduli() {
            let (p, q) = if p.q < q.q { (p, q) } else { (q, p) };
            Some(q.invert_public(p.q).ok_or(PolyError::InvalidBasis)?)
        } else {
            None
        };
        Ok(Self {
            ciphertext,
            transform,
            bounds: [left_bound, right_bound],
            pair_inverse,
        })
    }

    /// Scratch for one operand, `mn` words. Centered products use twice this.
    pub fn operand_words(&self) -> usize {
        self.transform.ring().residue_count()
    }

    /// Storage for one public operand across all `k` ciphertext limbs: `kmn`.
    pub fn prepared_words(&self) -> Result<usize, PolyError> {
        self.operand_words()
            .checked_mul(self.ciphertext.moduli().len())
            .filter(|&words| words <= isize::MAX as usize / 8)
            .ok_or(PolyError::CapacityExceeded)
    }

    fn prepare<'a>(
        &self,
        input: impl Iterator<Item = i64> + Clone,
        bound: u64,
        scratch: &'a mut [u64],
    ) -> Result<Poly<'r, Ntt<'r>, &'a mut [u64]>, PolyError> {
        let ring = self.transform.ring();
        let mut invalid = false;
        for x in input.clone() {
            invalid |= x.unsigned_abs() > bound;
        }
        if invalid {
            return Err(PolyError::BoundExceeded);
        }
        let words = &mut scratch[..ring.residue_count()];
        for (limb, m) in words.chunks_exact_mut(ring.degree()).zip(ring.moduli()) {
            for (dst, x) in limb.iter_mut().zip(input.clone()) {
                let r = m.reduce(u128::from(x.unsigned_abs())).value;
                let mut value = r;
                cmov::Cmov::cmovnz(&mut value, &m.reduce_once(m.q - r), u8::from(x < 0));
                *dst = value;
            }
        }
        ring.import_coeffs_mut(words)?.into_ntt(self.transform)
    }

    /// Transform each signed public limb in the full auxiliary basis.
    /// Supply `nk` coefficients and [`Self::prepared_words`] words. The caller
    /// owns and clears the storage, including partially written output on failure.
    pub fn prepare_left<'a>(
        &'a self,
        left: &[i64],
        storage: &'a mut [u64],
    ) -> Result<PreparedLeft<'a>, PolyError> {
        let n = self.ciphertext.degree();
        if left.len() != self.ciphertext.residue_count()
            || storage.len() != self.prepared_words()?
        {
            return Err(PolyError::WrongLength);
        }
        for (src, dst) in left
            .chunks_exact(n)
            .zip(storage.chunks_exact_mut(self.operand_words()))
        {
            let _ = self.prepare(src.iter().copied(), self.bounds[0], dst)?;
        }
        Ok(PreparedLeft {
            context: self,
            evaluations: storage,
        })
    }

    /// Supply `n` signed coefficients and at least [`Self::operand_words`] scratch words.
    /// After length checks the full scratch slice is cleared on exit.
    pub fn with_factor<T>(
        &self,
        right: &[i64],
        scratch: &mut [u64],
        use_factor: impl FnOnce(&PreparedFactor<'_>) -> Result<T, PolyError>,
    ) -> Result<T, PolyError> {
        let ring = self.transform.ring();
        if right.len() != ring.degree() || scratch.len() < ring.residue_count() {
            return Err(PolyError::WrongLength);
        }
        with_temporary_residues(scratch, |scratch| {
            let right = self.prepare(right.iter().copied(), self.bounds[1], scratch)?;
            use_factor(&PreparedFactor {
                context: self,
                right,
            })
        })
    }

    /// Multiply one centered limb of two coefficient polynomials without
    /// materializing signed copies. Supply `2mn` words, cleared after admission.
    pub fn multiply_centered(
        &self,
        left: &Poly<'_, Coeff, impl AsRef<[u64]>>,
        right: &Poly<'_, Coeff, impl AsRef<[u64]>>,
        limb: usize,
        scratch: &mut [u64],
        emit: impl FnMut(i128) -> Result<(), PolyError>,
    ) -> Result<(), PolyError> {
        self.with_centered_factor(left.ring(), right, limb, scratch, |factor, work| {
            let a = factor.product(left.centered_limb(limb)?, work)?;
            self.lift(a, emit)
        })
    }

    /// As [`Self::multiply_centered`], with no `i128` output restriction.
    pub fn multiply_centered_wide(
        &self,
        left: &Poly<'_, Coeff, impl AsRef<[u64]>>,
        right: &Poly<'_, Coeff, impl AsRef<[u64]>>,
        limb: usize,
        scratch: &mut [u64],
        emit: impl FnMut(ProductDigits<'_>) -> Result<(), PolyError>,
    ) -> Result<(), PolyError> {
        self.with_centered_factor(left.ring(), right, limb, scratch, |factor, work| {
            let a = factor.product(left.centered_limb(limb)?, work)?;
            self.lift_wide(a, emit)
        })
    }

    /// Split the centered left limb as `B·h + l`, `B = 2³¹`. The left
    /// bound applies to each digit and must be at least [`SplitProduct::BOUND`].
    /// Only the digit products must fit `i128`. Emit all `n` high products,
    /// then all `n` low products, each indexed from zero. The caller owns
    /// retained partial results. Both passes share `2mn` scratch words,
    /// cleared after admission.
    pub fn multiply_centered_split(
        &self,
        left: &Poly<'_, Coeff, impl AsRef<[u64]>>,
        right: &Poly<'_, Coeff, impl AsRef<[u64]>>,
        limb: usize,
        scratch: &mut [u64],
        mut emit: impl FnMut(usize, SplitProduct) -> Result<(), PolyError>,
    ) -> Result<(), PolyError> {
        self.with_centered_factor(left.ring(), right, limb, scratch, |factor, work| {
            if self.bounds[0] < SplitProduct::BOUND {
                return Err(PolyError::BoundExceeded);
            }
            let a = left.centered_limb(limb)?;
            // |x| < 2⁶¹, hence |h| ≤ 2³⁰ and −2³⁰ ≤ l < 2³⁰ even
            // at a negative tie. The right operand stays transformed.
            const B: i64 = SplitProduct::RADIX;
            let high = |x: i64| (x + B / 2) >> B.ilog2();
            // A plan may also cover the unsplit product. Use the tighter
            // digit bound when checking the range of each i128 output.
            let digits = Self {
                bounds: [SplitProduct::BOUND, self.bounds[1]],
                ..*self
            };
            let mut j = 0;
            let high_product = factor.product(a.clone().map(high), work)?;
            digits.lift(high_product, |v| {
                emit(j, SplitProduct::High(v))?;
                j += 1;
                Ok(())
            })?;
            j = 0;
            let low_product = factor.product(a.map(|x| x - B * high(x)), work)?;
            digits.lift(low_product, |v| {
                emit(j, SplitProduct::Low(v))?;
                j += 1;
                Ok(())
            })
        })
    }

    fn with_centered_factor(
        &self,
        left: Ring<'_>,
        right: &Poly<'_, Coeff, impl AsRef<[u64]>>,
        limb: usize,
        scratch: &mut [u64],
        apply: impl FnOnce(&PreparedFactor<'_>, &mut [u64]) -> Result<(), PolyError>,
    ) -> Result<(), PolyError> {
        if left != self.ciphertext || right.ring() != self.ciphertext {
            return Err(PolyError::RingMismatch);
        }
        let words = self.operand_words();
        if scratch.len() < 2 * words {
            return Err(PolyError::WrongLength);
        }
        let b = right.centered_limb(limb)?;
        with_temporary_residues(scratch, |work| {
            let (left, right) = work.split_at_mut(words);
            let right = self.prepare(b, self.bounds[1], right)?;
            let factor = PreparedFactor {
                context: self,
                right,
            };
            apply(&factor, left)
        })
    }
}

impl PreparedFactor<'_> {
    /// Emit exactly `n` coefficients in ascending order on success. A consumer
    /// error stops delivery. Callers own any retained prefix and both inputs.
    /// Supply another `mn` words; after length checks the full slice is cleared.
    /// A declared product bound wider than `i128` returns [`PolyError::BoundExceeded`]
    /// before delivery. Use [`Self::multiply_wide`] for such a window.
    pub fn multiply(
        &self,
        left: &[i64],
        scratch: &mut [u64],
        emit: impl FnMut(i128) -> Result<(), PolyError>,
    ) -> Result<(), PolyError> {
        self.with_product(left, scratch, |a| self.context.lift(a, emit))
    }

    /// As [`Self::multiply`], with no `i128` output restriction.
    pub fn multiply_wide(
        &self,
        left: &[i64],
        scratch: &mut [u64],
        emit: impl FnMut(ProductDigits<'_>) -> Result<(), PolyError>,
    ) -> Result<(), PolyError> {
        self.with_product(left, scratch, |a| self.context.lift_wide(a, emit))
    }

    fn with_product(
        &self,
        left: &[i64],
        scratch: &mut [u64],
        finish: impl FnOnce(&mut [u64]) -> Result<(), PolyError>,
    ) -> Result<(), PolyError> {
        if left.len() != self.context.ciphertext.degree()
            || scratch.len() < self.context.operand_words()
        {
            return Err(PolyError::WrongLength);
        }
        with_temporary_residues(scratch, |work| {
            finish(self.product(left.iter().copied(), work)?)
        })
    }

    /// As [`Self::multiply`], using one previously transformed public limb.
    /// The lifting window must cover its original bound. Neither operand changes.
    pub fn multiply_prepared(
        &self,
        left: &PreparedLeft<'_>,
        limb: usize,
        scratch: &mut [u64],
        emit: impl FnMut(i128) -> Result<(), PolyError>,
    ) -> Result<(), PolyError> {
        self.with_prepared_product(left, limb, scratch, |a| self.context.lift(a, emit))
    }

    /// As [`Self::multiply_prepared`], with no `i128` output restriction.
    pub fn multiply_prepared_wide(
        &self,
        left: &PreparedLeft<'_>,
        limb: usize,
        scratch: &mut [u64],
        emit: impl FnMut(ProductDigits<'_>) -> Result<(), PolyError>,
    ) -> Result<(), PolyError> {
        self.with_prepared_product(left, limb, scratch, |a| self.context.lift_wide(a, emit))
    }

    fn with_prepared_product(
        &self,
        left: &PreparedLeft<'_>,
        limb: usize,
        scratch: &mut [u64],
        finish: impl FnOnce(&mut [u64]) -> Result<(), PolyError>,
    ) -> Result<(), PolyError> {
        let len = self.context.operand_words();
        if scratch.len() < len {
            return Err(PolyError::WrongLength);
        }
        with_temporary_residues(scratch, |work| {
            if left.context.ciphertext != self.context.ciphertext {
                return Err(PolyError::RingMismatch);
            }
            if left.context.bounds[0] > self.context.bounds[0] {
                return Err(PolyError::BoundExceeded);
            }
            // Locate the limb with its own stride. mul_evaluations checks
            // the complete auxiliary ring and root order before use.
            let values = left
                .evaluations
                .chunks_exact(left.context.operand_words())
                .nth(limb)
                .ok_or(PolyError::InvalidBasis)?;
            let mut a = self.right.copy_to(&mut work[..len])?;
            a.mul_evaluations(left.context.transform, values)?;
            let _ = a.into_coeffs();
            finish(&mut work[..len])
        })
    }

    fn product<'a>(
        &self,
        left: impl Iterator<Item = i64> + Clone,
        scratch: &'a mut [u64],
    ) -> Result<&'a mut [u64], PolyError> {
        let ctx = self.context;
        let mut a = ctx.prepare(left, ctx.bounds[0], scratch)?;
        a.try_mul_assign(&self.right)?;
        let _ = a.into_coeffs();
        Ok(&mut scratch[..ctx.operand_words()])
    }
}

impl BoundedProduct<'_> {
    fn lift(
        &self,
        residues: &mut [u64],
        mut emit: impl FnMut(i128) -> Result<(), PolyError>,
    ) -> Result<(), PolyError> {
        let ring = self.transform.ring();
        let Some(inverse) = self.pair_inverse else {
            let [a, b] = self.bounds;
            if u128::from(a) * u128::from(b) > i128::MAX as u128 / ring.degree() as u128 {
                return Err(PolyError::BoundExceeded);
            }
            // Horner modulo 2¹²⁸ permits a multiply to cross the endpoint
            // before a negative digit. The bound above proves the final fit.
            return self.lift_wide(residues, |digits| {
                emit(digits.fold(0_i128, |x, (p, d)| {
                    x.wrapping_mul(i128::from(p)).wrapping_add(i128::from(d))
                }))
            });
        };
        let (lo, hi) = residues.split_at(ring.degree());
        let (p, q) = (&ring.moduli()[0], &ring.moduli()[1]);
        let (p, q, lo, hi) = if p.q < q.q {
            (p, q, lo, hi)
        } else {
            (q, p, hi, lo)
        };
        let product = i128::from(p.q) * i128::from(q.q);
        for (&x, &y) in lo.iter().zip(hi) {
            // x < p < q, so y+q−x is in [0,2q). The digit is (y−x)/p
            // mod q. The lift x+p·digit is below pq < 2^124.
            let diff = y + q.q - x;
            let digit = q.mul_reduced(diff, inverse);
            let z = i128::from(x) + i128::from(p.q) * i128::from(digit);
            emit(z - product * i128::from(z > product / 2))?;
        }
        Ok(())
    }

    fn lift_wide(
        &self,
        residues: &mut [u64],
        mut emit: impl FnMut(ProductDigits<'_>) -> Result<(), PolyError>,
    ) -> Result<(), PolyError> {
        let ring = self.transform.ring();
        let n = ring.degree();
        let primes = ring.moduli();
        // As in centered projection, recover the digits of x + (P−1)/2.
        // The shift modulo pᵢ and its i-th digit are both (pᵢ−1)/2.
        // Overwrite each residue row once the lower digits are available.
        for (i, p) in primes.iter().enumerate() {
            let (lower, tail) = residues.split_at_mut(i * n);
            let row = &mut tail[..n];
            let mut weight = 1;
            for (digits, q) in lower.chunks_exact(n).zip(primes) {
                // Subtract dⱼ·p₀…pⱼ₋₁ mod pᵢ. Digits may exceed pᵢ;
                // both word products are below 2¹²⁴ in any basis order.
                for (x, &d) in row.iter_mut().zip(digits) {
                    let term = p.div_rem(u128::from(weight) * u128::from(d)).1;
                    *x = p.reduce_once(*x + p.q - term);
                }
                weight = p.div_rem(u128::from(weight) * u128::from(q.q)).1;
            }
            let inverse = p.invert_public(weight).ok_or(PolyError::InvalidBasis)?;
            for x in row {
                *x = p.mul_reduced(*x + p.q / 2, inverse);
            }
        }
        for j in 0..n {
            emit(ProductDigits {
                primes,
                column: &residues[j..],
                stride: n,
            })?;
        }
        Ok(())
    }
}

impl Modulus {
    /// For odd q return `(d,r)` with `d=x+q·r` and `|d|≤q/2`. The signed
    /// quotient may exceed a machine word. The caller owns both results.
    pub fn centered_quotient(&self, x: i128) -> Result<(i64, i128), PolyError> {
        if self.q.is_multiple_of(2) {
            return Err(PolyError::InvalidBasis);
        }
        // For R=2^128 and μ=floor(R/q), even i128::MIN gives a=|x|≤R/2.
        // Thus 0≤a/q−aμ/R<1/2. Flooring aμ/R leaves 0≤r<3q/2<2^63,
        // so one subtraction centers r. Since q≥3 the quotient fits i128.
        let a = x.unsigned_abs();
        let (_, k) = a.carrying_mul(self.barrett_reciprocal, 0);
        let r = (a - k * u128::from(self.q)) as u64;
        let adjust = u64::from(r > self.q / 2);
        let d = r as i64 - (adjust * self.q) as i64;
        let sign = 1 - 2 * i64::from(x < 0);
        Ok((
            d * sign,
            -i128::from(sign) * (k as i128 + i128::from(adjust)),
        ))
    }
}

#[cfg(test)]
#[path = "tests/product.rs"]
mod tests;
