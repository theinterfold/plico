// SPDX-License-Identifier: LGPL-3.0-only

use super::{Coeff, Modulus, Ntt, Poly, PolyError, Ring, with_temporary_residues};

/// Signed integer convolution in a public two-prime window.
pub struct BoundedProduct<'r> {
    ciphertext: Ring<'r>,
    transform: Ntt<'r>,
    bounds: [u64; 2],
    inverse: u64,
    product: i128,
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
    /// Require two auxiliary primes coprime to every ciphertext limb, at the
    /// same degree `n`. Their product must exceed `2n·left_bound·right_bound`.
    pub fn new(
        ciphertext: Ring<'r>,
        transform: Ntt<'r>,
        left_bound: u64,
        right_bound: u64,
    ) -> Result<Self, PolyError> {
        let aux = transform.ring();
        let [p, q] = aux.moduli() else {
            return Err(PolyError::InvalidBasis);
        };
        if aux.degree() != ciphertext.degree()
            || ciphertext
                .moduli()
                .iter()
                .any(|m| m.q.is_multiple_of(p.q) || m.q.is_multiple_of(q.q))
        {
            return Err(PolyError::RingMismatch);
        }
        let product = u128::from(p.q) * u128::from(q.q);
        let bound = u128::from(left_bound) * u128::from(right_bound);
        if bound > (product / 2) / (aux.degree() as u128) {
            return Err(PolyError::InsufficientWindow);
        }
        // Start the lift with the smaller prime, regardless of transform order.
        let (p, q) = if p.q < q.q { (p, q) } else { (q, p) };
        let inverse = q.invert_public(p.q).ok_or(PolyError::InvalidBasis)?;
        Ok(Self {
            ciphertext,
            transform,
            bounds: [left_bound, right_bound],
            inverse,
            product: product as i128,
        })
    }

    fn prepare<'a>(
        &'a self,
        input: impl Iterator<Item = i64> + Clone,
        bound: u64,
        scratch: &'a mut [u64],
    ) -> Result<Poly<'a, Ntt<'a>, &'a mut [u64]>, PolyError> {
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

    /// Transform each signed public limb separately in both auxiliary primes.
    /// Supply `nk` coefficients and `2nk` storage words. The caller owns and
    /// clears the storage, including partially written output on failure.
    pub fn prepare_left<'a>(
        &'a self,
        left: &[i64],
        storage: &'a mut [u64],
    ) -> Result<PreparedLeft<'a>, PolyError> {
        let n = self.ciphertext.degree();
        if left.len() != self.ciphertext.residue_count() || storage.len() != 2 * left.len() {
            return Err(PolyError::WrongLength);
        }
        for (src, dst) in left.chunks_exact(n).zip(storage.chunks_exact_mut(2 * n)) {
            let _ = self.prepare(src.iter().copied(), self.bounds[0], dst)?;
        }
        Ok(PreparedLeft {
            context: self,
            evaluations: storage,
        })
    }

    /// Supply `n` signed coefficients and at least `2n` scratch words.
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
    /// materializing signed copies. Supply `4n` words, cleared after admission.
    pub fn multiply_centered(
        &self,
        left: &Poly<'_, Coeff, impl AsRef<[u64]>>,
        right: &Poly<'_, Coeff, impl AsRef<[u64]>>,
        limb: usize,
        scratch: &mut [u64],
        emit: impl FnMut(i128) -> Result<(), PolyError>,
    ) -> Result<(), PolyError> {
        self.with_centered_factor(left.ring(), right, limb, scratch, |factor, work| {
            factor.product(left.centered_limb(limb)?, work, emit)
        })
    }

    /// Split the centered left limb as `B·h + l`, `B = 2³¹`. The left
    /// bound applies to each digit and must be at least [`SplitProduct::BOUND`].
    /// Emit all `n` high products, then all `n` low products, each indexed
    /// from zero. The caller owns retained partial results. The same `4n`
    /// scratch words cover both passes and are cleared after admission.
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
            let mut j = 0;
            factor.product(a.clone().map(high), work, |v| {
                emit(j, SplitProduct::High(v))?;
                j += 1;
                Ok(())
            })?;
            j = 0;
            factor.product(a.map(|x| x - B * high(x)), work, |v| {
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
        let n = self.ciphertext.degree();
        if scratch.len() < 4 * n {
            return Err(PolyError::WrongLength);
        }
        let b = right.centered_limb(limb)?;
        with_temporary_residues(scratch, |work| {
            let (left, right) = work.split_at_mut(2 * n);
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
    /// Supply another `2n` words; after length checks the full slice is cleared.
    pub fn multiply(
        &self,
        left: &[i64],
        scratch: &mut [u64],
        emit: impl FnMut(i128) -> Result<(), PolyError>,
    ) -> Result<(), PolyError> {
        let ring = self.context.transform.ring();
        if left.len() != ring.degree() || scratch.len() < ring.residue_count() {
            return Err(PolyError::WrongLength);
        }
        with_temporary_residues(scratch, |scratch| {
            self.product(left.iter().copied(), scratch, emit)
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
        let len = self.context.transform.ring().residue_count();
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
            let values = left
                .evaluations
                .chunks_exact(len)
                .nth(limb)
                .ok_or(PolyError::InvalidBasis)?;
            let mut a = self.right.copy_to(&mut work[..len])?;
            a.mul_evaluations(left.context.transform, values)?;
            self.finish(a, emit)
        })
    }

    fn product(
        &self,
        left: impl Iterator<Item = i64> + Clone,
        scratch: &mut [u64],
        emit: impl FnMut(i128) -> Result<(), PolyError>,
    ) -> Result<(), PolyError> {
        let ctx = self.context;
        let mut a = ctx.prepare(left, ctx.bounds[0], scratch)?;
        a.try_mul_assign(&self.right)?;
        self.finish(a, emit)
    }

    fn finish(
        &self,
        a: Poly<'_, Ntt<'_>, &mut [u64]>,
        mut emit: impl FnMut(i128) -> Result<(), PolyError>,
    ) -> Result<(), PolyError> {
        let ctx = self.context;
        let ring = ctx.transform.ring();
        let a = a.into_coeffs();
        let (lo, hi) = a.residues().split_at(ring.degree());
        let (p, q) = (&ring.moduli()[0], &ring.moduli()[1]);
        let (p, q, lo, hi) = if p.q < q.q {
            (p, q, lo, hi)
        } else {
            (q, p, hi, lo)
        };
        for (&x, &y) in lo.iter().zip(hi) {
            // x < p < q, so y+q−x is in [0,2q). The digit is (y−x)/p
            // mod q. The lift x+p·digit is below pq < 2^124.
            let diff = y + q.q - x;
            let digit = q.mul_reduced(diff, ctx.inverse);
            let z = i128::from(x) + i128::from(p.q) * i128::from(digit);
            emit(z - ctx.product * i128::from(z > ctx.product / 2))?;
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
