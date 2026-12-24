// SPDX-License-Identifier: LGPL-3.0-only

mod ntt;

use super::Modulus;
pub use ntt::{NegacyclicNtt, Ntt};

/// A ring, polynomial import or operation failed validation.
#[derive(Debug, PartialEq, Eq)]
pub enum PolyError {
    /// The degree must be a nonzero power of two.
    InvalidDegree,
    /// A polynomial needs at least one limb.
    EmptyBasis,
    /// Two limbs have the same modulus.
    DuplicateModulus,
    /// The residue buffer cannot fit in a slice on this target.
    CapacityExceeded,
    /// The residue, root or table count differs from the required size.
    WrongLength,
    /// A residue is at least its limb's modulus.
    NonCanonicalResidue,
    /// The degree or ordered moduli differ.
    RingMismatch,
    /// The transform requires a degree of at least eight.
    UnsupportedDegree,
    /// A limb is not prime or does not admit a primitive `2n`-th root.
    InvalidNttModulus,
    /// A supplied root is noncanonical or has the wrong order.
    InvalidRoot,
    /// The evaluations use different points in at least one slot.
    OrderMismatch,
    /// Reconstruction needs an odd product of pairwise coprime moduli.
    InvalidBasis,
    /// The public reconstruction window is too small for the declared product.
    InsufficientWindow,
    /// An operand or its declared result exceeds the required range.
    BoundExceeded,
}

/// Ordered product of `(ℤ/qᵢℤ)[X]/(Xⁿ + 1)`. Coprimality and NTT roots are unchecked.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ring<'r> {
    degree: usize,
    moduli: &'r [Modulus],
}

/// Coefficients in ascending powers of `X` within each limb.
pub struct Coeff;

/// A borrowed view of canonical residues. Public evaluation samples enter
/// through [`NegacyclicNtt::interpolate`] and leave in coefficient form.
#[must_use]
pub struct Poly<'r, Form, Storage> {
    ring: Ring<'r>,
    form: Form,
    residues: Storage,
}

impl<'r> Ring<'r> {
    /// Requires a nonzero power of two and a nonempty basis of distinct moduli.
    /// Checks the buffer size without allocating. Bound the basis length `k`
    /// before calling: duplicate detection takes up to `k(k−1)/2` comparisons.
    pub fn new(degree: usize, moduli: &'r [Modulus]) -> Result<Self, PolyError> {
        if !degree.is_power_of_two() {
            return Err(PolyError::InvalidDegree);
        }
        if moduli.is_empty() {
            return Err(PolyError::EmptyBasis);
        }
        let residue_count = degree
            .checked_mul(moduli.len())
            .ok_or(PolyError::CapacityExceeded)?;
        if residue_count > isize::MAX as usize / size_of::<u64>() {
            return Err(PolyError::CapacityExceeded);
        }
        for (i, modulus) in moduli.iter().enumerate() {
            if moduli[..i].contains(modulus) {
                return Err(PolyError::DuplicateModulus);
            }
        }
        Ok(Self { degree, moduli })
    }

    /// Number of coefficients per limb.
    pub fn degree(&self) -> usize {
        self.degree
    }

    /// The moduli in storage order.
    pub fn moduli(&self) -> &'r [Modulus] {
        self.moduli
    }

    /// Number of `u64` residues per polynomial: one per coefficient per modulus.
    pub fn residue_count(&self) -> usize {
        self.degree * self.moduli.len()
    }

    /// Residue payload only: `8 * degree * moduli.len()` bytes.
    pub fn byte_len(&self) -> usize {
        self.residue_count() * size_of::<u64>()
    }

    /// Borrows exactly [`Self::residue_count`] residues. At index `i*n + j`, supply
    /// the coefficient of `Xʲ` in `[0, qᵢ)`. Out-of-range values are rejected.
    pub fn import_coeffs<'a>(
        &self,
        residues: &'a [u64],
    ) -> Result<Poly<'r, Coeff, &'a [u64]>, PolyError> {
        self.import(residues)
    }

    /// Checks the same layout as [`Self::import_coeffs`] and borrows it exclusively.
    /// The caller retains the buffer. For temporary storage wrap the import and
    /// its uses in [`super::with_temporary_residues`].
    pub fn import_coeffs_mut<'a>(
        &self,
        residues: &'a mut [u64],
    ) -> Result<Poly<'r, Coeff, &'a mut [u64]>, PolyError> {
        self.import(residues)
    }

    // Keep this private: callers must not be able to swap the validated slice.
    fn import<S: AsRef<[u64]>>(&self, residues: S) -> Result<Poly<'r, Coeff, S>, PolyError> {
        self.check(residues.as_ref())?;
        Ok(Poly {
            ring: *self,
            form: Coeff,
            residues,
        })
    }

    fn check(&self, slice: &[u64]) -> Result<(), PolyError> {
        if slice.len() != self.residue_count() {
            return Err(PolyError::WrongLength);
        }
        if self.noncanonical_count(slice) != 0 {
            return Err(PolyError::NonCanonicalResidue);
        }
        Ok(())
    }

    // Visit every word before revealing the single validity bit. The count
    // is private and at most the checked slice length.
    fn noncanonical_count(&self, residues: &[u64]) -> usize {
        let mut count = 0;
        for (limb, modulus) in residues.chunks_exact(self.degree).zip(self.moduli) {
            for &x in limb {
                count += usize::from(!modulus.is_canonical(x));
            }
        }
        count
    }
}

impl<'r, Form, S: AsRef<[u64]>> Poly<'r, Form, S> {
    /// The ring used to validate this polynomial.
    pub fn ring(&self) -> Ring<'r> {
        self.ring
    }

    /// Canonical coefficients or evaluations, one contiguous limb per modulus.
    pub fn residues(&self) -> &[u64] {
        self.residues.as_ref()
    }
}

impl<S: AsRef<[u64]>> Poly<'_, Coeff, S> {
    /// Signed coefficients of one limb, in `[-q/2, q/2)`. This lift is
    /// independent for each limb; it does not reconstruct the CRT integer.
    pub fn centered_limb(
        &self,
        index: usize,
    ) -> Result<impl DoubleEndedIterator<Item = i64> + ExactSizeIterator + Clone, PolyError> {
        let q = self
            .ring
            .moduli
            .get(index)
            .ok_or(PolyError::InvalidBasis)?
            .q;
        let n = self.ring.degree;
        Ok(self.residues()[index * n..][..n]
            .iter()
            .map(move |&x| x as i64 - i64::from(x >= q.div_ceil(2)) * q as i64))
    }
}

impl Poly<'_, Coeff, &mut [u64]> {
    /// Sets `aᵢⱼ = (aᵢⱼ + bᵢⱼ) mod qᵢ` in place. A different degree or
    /// ordered basis returns [`PolyError::RingMismatch`] before any write.
    pub fn try_add_assign(
        &mut self,
        rhs: &Poly<'_, Coeff, impl AsRef<[u64]>>,
    ) -> Result<(), PolyError> {
        if self.ring != rhs.ring {
            return Err(PolyError::RingMismatch);
        }
        self.add_words(rhs.residues());
        Ok(())
    }
}

impl<Form> Poly<'_, Form, &mut [u64]> {
    fn add_words(&mut self, rhs: &[u64]) {
        let n = self.ring.degree;
        let left = self.residues.chunks_exact_mut(n);
        let right = rhs.chunks_exact(n);
        for ((a, b), modulus) in left.zip(right).zip(self.ring.moduli) {
            for (x, &y) in a.iter_mut().zip(b) {
                *x = modulus.add_canonical_residues(*x, y);
            }
        }
    }
}

#[cfg(any(test, doctest))]
#[path = "tests/poly.rs"]
mod tests;
