// SPDX-License-Identifier: LGPL-3.0-only

use core::marker::PhantomData;

use super::Modulus;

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
    /// The buffer length differs from [`Ring::residue_count`].
    WrongLength,
    /// A residue is at least its limb's modulus.
    NonCanonicalResidue,
    /// The degree or ordered moduli differ.
    RingMismatch,
}

/// Ordered product of `(ℤ/qᵢℤ)[X]/(Xⁿ + 1)`. Coprimality and NTT roots are unchecked.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ring<'r> {
    degree: usize,
    moduli: &'r [Modulus],
}

/// Coefficients in ascending powers of `X` within each limb.
pub enum Coeff {}

/// Evaluations in transform order. There is no raw import for this form.
pub enum Ntt {}

/// A borrowed view of canonical residues. The caller supplies the correct form and order.
#[must_use]
pub struct Poly<'r, Form, Storage> {
    ring: Ring<'r>,
    form: PhantomData<Form>,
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
    pub fn import_coeffs_mut<'a>(
        &self,
        residues: &'a mut [u64],
    ) -> Result<Poly<'r, Coeff, &'a mut [u64]>, PolyError> {
        self.import(residues)
    }

    // Keep this private: callers must not be able to swap the validated slice.
    fn import<S: AsRef<[u64]>>(&self, residues: S) -> Result<Poly<'r, Coeff, S>, PolyError> {
        let slice = residues.as_ref();
        if slice.len() != self.residue_count() {
            return Err(PolyError::WrongLength);
        }
        for (limb, modulus) in slice.chunks_exact(self.degree).zip(self.moduli) {
            if limb.iter().any(|&x| !modulus.is_canonical(x)) {
                return Err(PolyError::NonCanonicalResidue);
            }
        }
        Ok(Poly {
            ring: *self,
            form: PhantomData,
            residues,
        })
    }
}

impl<'r, S: AsRef<[u64]>> Poly<'r, Coeff, S> {
    /// The ring used to validate this polynomial.
    pub fn ring(&self) -> Ring<'r> {
        self.ring
    }

    /// Canonical coefficients, one contiguous limb per modulus.
    pub fn residues(&self) -> &[u64] {
        self.residues.as_ref()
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
        let n = self.ring.degree;
        let left = self.residues.chunks_exact_mut(n);
        let right = rhs.residues().chunks_exact(n);
        for ((a, b), modulus) in left.zip(right).zip(self.ring.moduli) {
            for (x, &y) in a.iter_mut().zip(b) {
                *x = modulus.add_canonical_residues(*x, y);
            }
        }
        Ok(())
    }
}
