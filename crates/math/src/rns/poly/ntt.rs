// SPDX-License-Identifier: LGPL-3.0-only

use super::{Coeff, Modulus, Poly, PolyError, Ring};
use crate::rns::{subtract_once, with_temporary_residues};

/// Reusable negacyclic transform for public polynomials in one ordered ring.
///
/// In limb `i`, slot `j` holds `a(ψᵢ^(2·rev(j)+1)) mod qᵢ`, where `rev`
/// reverses the low `log₂(n)` bits. The caller chooses the roots `ψᵢ`.
pub struct NegacyclicNtt<'r> {
    ring: Ring<'r>,
    roots: &'r [u64],
    table: &'r [u64],
}

/// Evaluation form borrows the exact transform needed for inversion.
pub type Ntt<'t> = &'t NegacyclicNtt<'t>;

impl<'r> NegacyclicNtt<'r> {
    /// The ordered ring for which the roots and table were checked.
    pub fn ring(&self) -> Ring<'r> {
        self.ring
    }

    /// Supply one canonical primitive `2n`-th root per modulus and exactly
    /// [`Ring::residue_count`] table entries. Requires `n ≥ 8` and prime
    /// `qᵢ ≡ 1 mod 2n`. Rejects invalid inputs before writing to `table`.
    /// Both directions operate in place with no extra scratch or allocation.
    pub fn new(ring: Ring<'r>, roots: &'r [u64], table: &'r mut [u64]) -> Result<Self, PolyError> {
        let n = ring.degree;
        if n < 8 {
            return Err(PolyError::UnsupportedDegree);
        }
        if roots.len() != ring.moduli.len() || table.len() != ring.residue_count() {
            return Err(PolyError::WrongLength);
        }
        // Ring bounds 8n by isize::MAX. For power-of-two n, ψⁿ = −1
        // excludes every proper divisor of 2n as the order of ψ.
        for (m, &root) in ring.moduli.iter().zip(roots) {
            if m.q % (2 * n as u64) != 1 || !m.is_prime() {
                return Err(PolyError::InvalidNttModulus);
            }
            if !m.is_canonical(root) || m.pow(root, n as u64) != m.q - 1 {
                return Err(PolyError::InvalidRoot);
            }
        }

        for ((m, &root), limb) in ring.moduli.iter().zip(roots).zip(table.chunks_exact_mut(n)) {
            // Stages use indices 1..n. Slot 0 holds n⁻¹: for q = kn + 1,
            // floor(q/n) = k and n(q − k) ≡ 1 mod q.
            limb[0] = m.q - m.q / n as u64;
            let mut power = root;
            for exponent in 1..n {
                let slot = exponent.reverse_bits() >> (usize::BITS - n.ilog2());
                limb[slot] = power;
                power = m.mul_reduced(power, root);
            }
        }
        Ok(Self { ring, roots, table })
    }

    /// Interpolate public samples taken directly at the ordered points of
    /// this transform. Supply the sampler's roots in limb order. Check every
    /// canonical sample before overwriting the buffer. No additional scratch.
    pub fn interpolate<'a>(
        &self,
        roots: &[u64],
        residues: &'a mut [u64],
    ) -> Result<Poly<'r, Coeff, &'a mut [u64]>, PolyError> {
        if roots != self.roots {
            return Err(PolyError::OrderMismatch);
        }
        self.ring.check(residues)?;
        Ok(Poly {
            ring: self.ring,
            form: self,
            residues,
        }
        .into_coeffs())
    }

    /// Multiplies two temporary polynomials in place and lends the result to `consume`.
    ///
    /// Supply two disjoint work buffers of at least [`Ring::residue_count`] words
    /// each. Short buffers return [`PolyError::WrongLength`] before either is
    /// touched. Fill only inside `fill`, which receives two zeroed polynomials.
    /// Both must be canonical in this transform's ring.
    ///
    /// Once admitted, both buffers (including unused tails) are cleared on return,
    /// error or Rust unwinding. The right buffer is cleared before inversion.
    /// The caller owns any copies or outputs made by either callback.
    pub fn with_temporary_product<T, E: From<PolyError>>(
        &self,
        left: &mut [u64],
        right: &mut [u64],
        fill: impl FnOnce(&mut [u64], &mut [u64]) -> Result<(), E>,
        consume: impl FnOnce(&Poly<'r, Coeff, &mut [u64]>) -> Result<T, E>,
    ) -> Result<T, E> {
        let count = self.ring.residue_count();
        if left.len() < count || right.len() < count {
            return Err(PolyError::WrongLength.into());
        }
        with_temporary_residues(left, |left| {
            let product = with_temporary_residues(right, |right| -> Result<_, E> {
                let (a, b) = (&mut left[..count], &mut right[..count]);
                a.fill(0);
                b.fill(0);
                fill(a, b)?;
                let a = self.ring.import_coeffs_mut(a)?;
                let b = self.ring.import_coeffs_mut(b)?;
                let mut x = a.into_ntt(self)?;
                x.try_mul_assign(&b.into_ntt(self)?)?;
                Ok(x)
            })?;
            consume(&product.into_coeffs())
        })
    }
}

impl<'r, 'a> Poly<'r, Coeff, &'a mut [u64]> {
    /// Evaluate in place. A ring mismatch leaves the caller's buffer unchanged.
    pub fn into_ntt<'t>(
        self,
        transform: &'t NegacyclicNtt<'_>,
    ) -> Result<Poly<'r, Ntt<'t>, &'a mut [u64]>, PolyError> {
        if self.ring != transform.ring {
            return Err(PolyError::RingMismatch);
        }
        let n = self.ring.degree;
        let limbs = self.residues.chunks_exact_mut(n);
        for ((a, table), m) in limbs
            .zip(transform.table.chunks_exact(n))
            .zip(self.ring.moduli)
        {
            m.forward(a, table);
        }
        Ok(Poly {
            ring: self.ring,
            form: transform,
            residues: self.residues,
        })
    }
}

impl<'r, 'a, 't> Poly<'r, Ntt<'t>, &'a mut [u64]> {
    /// Duplicate checked evaluations in caller-owned storage, retaining their order.
    pub fn copy_to<'b>(
        &self,
        residues: &'b mut [u64],
    ) -> Result<Poly<'r, Ntt<'t>, &'b mut [u64]>, PolyError> {
        if residues.len() != self.residues.len() {
            return Err(PolyError::WrongLength);
        }
        residues.copy_from_slice(self.residues);
        Ok(Poly {
            ring: self.ring,
            form: self.form,
            residues,
        })
    }

    /// Add evaluations at identical points before interpolation.
    pub fn try_add_evaluations(
        &mut self,
        rhs: &Poly<'_, Ntt<'_>, &mut [u64]>,
    ) -> Result<(), PolyError> {
        self.check_order(rhs.form)?;
        self.add_words(rhs.residues());
        Ok(())
    }

    fn check_order(&self, rhs: Ntt<'_>) -> Result<(), PolyError> {
        if self.ring != rhs.ring {
            return Err(PolyError::RingMismatch);
        }
        if self.form.roots != rhs.roots {
            return Err(PolyError::OrderMismatch);
        }
        Ok(())
    }

    /// Multiply matching evaluations in place. Checks all limbs and their
    /// evaluation order by value before writing to the destination.
    pub fn try_mul_assign(&mut self, rhs: &Poly<'_, Ntt<'_>, &mut [u64]>) -> Result<(), PolyError> {
        self.mul_evaluations(rhs.form, rhs.residues())
    }

    /// Multiply `(self + bZ)(c + dZ)` at each evaluation point. Replace
    /// `self`, `b`, `c` with the constant, linear and quadratic terms.
    /// Check all four orders before writing. No extra storage is required.
    pub fn try_mul_linear(
        &mut self,
        b: &mut Poly<'_, Ntt<'_>, &mut [u64]>,
        c: &mut Poly<'_, Ntt<'_>, &mut [u64]>,
        d: &Poly<'_, Ntt<'_>, &mut [u64]>,
    ) -> Result<(), PolyError> {
        self.check_order(b.form)?;
        self.check_order(c.form)?;
        self.check_order(d.form)?;
        let n = self.ring.degree;
        let a = self.residues.chunks_exact_mut(n);
        let b = b.residues.chunks_exact_mut(n);
        let c = c.residues.chunks_exact_mut(n);
        let d = d.residues.chunks_exact(n);
        for ((((a, b), c), d), m) in a.zip(b).zip(c).zip(d).zip(self.ring.moduli) {
            for i in 0..n {
                let (x, y, z, w) = (a[i], b[i], c[i], d[i]);
                a[i] = m.mul_reduced(x, z);
                b[i] = m.add_canonical_residues(m.mul_reduced(x, w), m.mul_reduced(y, z));
                c[i] = m.mul_reduced(y, w);
            }
        }
        Ok(())
    }

    // Both Poly and PreparedLeft retain the checked transform alongside
    // its canonical evaluations.
    pub(in crate::rns) fn mul_evaluations(
        &mut self,
        transform: Ntt<'_>,
        rhs: &[u64],
    ) -> Result<(), PolyError> {
        self.check_order(transform)?;
        debug_assert_eq!(rhs.len(), self.residues.len());
        let n = self.ring.degree;
        let left = self.residues.chunks_exact_mut(n);
        let right = rhs.chunks_exact(n);
        for ((a, b), m) in left.zip(right).zip(self.ring.moduli) {
            for (x, &y) in a.iter_mut().zip(b) {
                *x = m.mul_reduced(*x, y);
            }
        }
        Ok(())
    }

    /// Interpolate in place with the original roots and return canonical coefficients.
    pub fn into_coeffs(self) -> Poly<'r, Coeff, &'a mut [u64]> {
        let n = self.ring.degree;
        let limbs = self.residues.chunks_exact_mut(n);
        for ((a, table), m) in limbs
            .zip(self.form.table.chunks_exact(n))
            .zip(self.ring.moduli)
        {
            m.inverse(a, table);
        }
        Poly {
            ring: self.ring,
            form: Coeff,
            residues: self.residues,
        }
    }
}

impl Modulus {
    /// Deterministic Miller–Rabin for public field setup. The first twelve
    /// prime bases suffice beyond 2⁶⁴ (Sorenson & Webster, Theorem 1.1,
    /// <https://arxiv.org/abs/1509.00864v1>).
    pub fn is_prime(&self) -> bool {
        if self.q.is_multiple_of(2) {
            return self.q == 2;
        }
        let minus_one = self.q - 1;
        let s = minus_one.trailing_zeros();
        let d = minus_one >> s;
        'bases: for base in [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
            if base >= self.q {
                break;
            }
            let mut x = self.pow(base, d);
            if x == 1 || x == minus_one {
                continue;
            }
            for _ in 1..s {
                x = self.mul_reduced(x, x);
                if x == minus_one {
                    continue 'bases;
                }
            }
            return false;
        }
        true
    }

    fn pow(&self, mut base: u64, mut exponent: u64) -> u64 {
        let mut x = 1;
        while exponent != 0 {
            if exponent & 1 != 0 {
                x = self.mul_reduced(x, base);
            }
            base = self.mul_reduced(base, base);
            exponent >>= 1;
        }
        x
    }

    // Both inputs are below 2q. The sum and biased difference are below
    // 4q < 2⁶⁴. Keep both outputs below 2q for the next lazy product.
    fn butterfly(&self, x: u64, y: u64) -> (u64, u64) {
        let bound = 2 * self.q;
        debug_assert!(x < bound && y < bound);
        (
            subtract_once(x + y, bound),
            subtract_once(x + bound - y, bound),
        )
    }

    fn forward(&self, a: &mut [u64], table: &[u64]) {
        let n = a.len();
        // Split each block modulo X^(width/2) − w and X^(width/2) + w.
        // For group j of g, w = ψ^((2·rev(j)+1)·n/(2g)). The last split
        // therefore evaluates at the odd powers, in bit-reversed slot order.
        for stage in 0..n.ilog2() {
            let groups = 1 << stage;
            let width = n / groups;
            for (block, &w) in a.chunks_exact_mut(width).zip(&table[groups..2 * groups]) {
                let (left, right) = block.split_at_mut(width / 2);
                for (x, y) in left.iter_mut().zip(right) {
                    (*x, *y) = self.butterfly(*x, self.mul_lazy(*y, w));
                }
            }
        }
        for x in a {
            *x = self.reduce_once(*x);
        }
    }

    fn inverse(&self, a: &mut [u64], table: &[u64]) {
        let n = a.len();
        for stage in (0..n.ilog2()).rev() {
            let groups = 1 << stage;
            let width = n / groups;
            // Mirrored exponents in a stage sum to n. Since ψⁿ = −1,
            // the reversed stage supplies −w⁻¹; swap x and y to cancel the sign.
            let factors = table[groups..2 * groups].iter().rev();
            for (block, &w) in a.chunks_exact_mut(width).zip(factors) {
                let (left, right) = block.split_at_mut(width / 2);
                for (x, y) in left.iter_mut().zip(right) {
                    let (sum, difference) = self.butterfly(*y, *x);
                    *x = sum;
                    *y = self.mul_lazy(difference, w);
                }
            }
        }
        // Each inverse stage doubles the scale. Divide by n = 2^log₂(n) once.
        for x in a {
            *x = self.mul_reduced(*x, table[0]);
        }
    }
}
