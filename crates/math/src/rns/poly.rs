// SPDX-License-Identifier: LGPL-3.0-only

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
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
    /// The buffer length differs from [`Ring::word_len`].
    WrongLength,
    /// A residue is at least its limb's modulus.
    NonCanonicalResidue,
    /// The degree or ordered moduli differ.
    RingMismatch,
}

/// The product of the rings `(ℤ/qᵢℤ)[X]/(Xⁿ + 1)` in the supplied order.
///
/// Each limb can be added independently. Reconstruction modulo the product
/// requires coprimality; transforms require suitable roots. Neither is assumed.
///
/// ```
/// use plico_math::rns::{Modulus, Ring};
///
/// let basis = [Modulus::new(17).unwrap(), Modulus::new(97).unwrap()];
/// let ring = Ring::new(2, &basis).unwrap();
/// // 20 + 2X has residues [3, 2] modulo 17 and [20, 2] modulo 97.
/// let mut dst = [3, 2, 20, 2];
/// let mut a = ring.import_coeffs_mut(&mut dst).unwrap();
/// let b = ring.import_coeffs(&[14, 1, 14, 1]).unwrap();
/// a.try_add_assign(&b).unwrap();
/// assert_eq!(dst, [0, 3, 34, 3]);
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ring<'r> {
    degree: usize,
    moduli: &'r [Modulus],
}

/// Coefficients in ascending powers of `X` within each limb.
pub enum Coeff {}

/// Evaluations in transform order. There is no raw import for this form.
pub enum Ntt {}

/// A public polynomial with one flat buffer of canonical residues.
///
/// The ring borrows the moduli even when the polynomial owns the buffer.
/// Only [`Ring`] can import a buffer, as [`Coeff`]. The caller supplies the
/// intended limb and coefficient order; range checks cannot establish it.
#[must_use]
pub struct Poly<'r, Form, Storage> {
    ring: Ring<'r>,
    residues: Storage,
    form: PhantomData<Form>,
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
        let words = degree
            .checked_mul(moduli.len())
            .ok_or(PolyError::CapacityExceeded)?;
        if words > isize::MAX as usize / size_of::<u64>() {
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

    /// Exact number of `u64` residues required for one polynomial.
    pub fn word_len(&self) -> usize {
        self.degree * self.moduli.len()
    }

    /// `8 * degree * moduli.len()` bytes of residues. Account separately for
    /// the basis, handles, spare capacity and allocator overhead. Import and
    /// addition need no plan, cache or scratch buffer.
    pub fn byte_len(&self) -> usize {
        self.word_len() * size_of::<u64>()
    }

    /// Borrows exactly [`Self::word_len`] residues. At index `i*n + j`, supply
    /// the coefficient of `Xʲ` in `[0, qᵢ)`. Out-of-range values are rejected.
    pub fn import_coeffs<'a>(
        &self,
        residues: &'a [u64],
    ) -> Result<Poly<'r, Coeff, &'a [u64]>, PolyError> {
        self.import(residues).map_err(|(kind, _)| kind)
    }

    /// Checks the same layout as [`Self::import_coeffs`] and borrows it exclusively.
    pub fn import_coeffs_mut<'a>(
        &self,
        residues: &'a mut [u64],
    ) -> Result<Poly<'r, Coeff, &'a mut [u64]>, PolyError> {
        self.import(residues).map_err(|(kind, _)| kind)
    }

    /// Checks the same layout as [`Self::import_coeffs`] and takes the caller's
    /// allocation, returning it unchanged if validation fails. Requires `alloc`.
    #[cfg(feature = "alloc")]
    pub fn import_coeffs_owned(
        &self,
        residues: Vec<u64>,
    ) -> Result<Poly<'r, Coeff, Vec<u64>>, OwnedImportError> {
        self.import(residues)
            .map_err(|(kind, residues)| OwnedImportError { kind, residues })
    }

    // Only the three concrete imports above can supply storage. The validated
    // slice must stay the same for the lifetime of the polynomial.
    fn import<S: AsRef<[u64]>>(&self, residues: S) -> Result<Poly<'r, Coeff, S>, (PolyError, S)> {
        let slice = residues.as_ref();
        if slice.len() != self.word_len() {
            return Err((PolyError::WrongLength, residues));
        }
        for (limb, modulus) in slice.chunks_exact(self.degree).zip(self.moduli) {
            if limb.iter().any(|&x| !modulus.is_canonical(x)) {
                return Err((PolyError::NonCanonicalResidue, residues));
            }
        }
        Ok(Poly {
            ring: *self,
            residues,
            form: PhantomData,
        })
    }
}

/// A rejected owned import. Formatting reports only the error kind.
#[cfg(feature = "alloc")]
pub struct OwnedImportError {
    /// Reason for rejection.
    pub kind: PolyError,
    /// Original, unmodified buffer.
    pub residues: Vec<u64>,
}

#[cfg(feature = "alloc")]
impl core::fmt::Debug for OwnedImportError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.kind.fmt(f)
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

    /// Consumes the polynomial and returns its original storage.
    pub fn into_residues(self) -> S {
        self.residues
    }
}

impl<S: AsMut<[u64]>> Poly<'_, Coeff, S> {
    /// Sets `aᵢⱼ = (aᵢⱼ + bᵢⱼ) mod qᵢ` in place. A different degree or
    /// ordered basis returns [`PolyError::RingMismatch`] before any write.
    ///
    /// ```
    /// use plico_math::rns::{Coeff, Ntt, Poly};
    /// fn add(a: &mut Poly<'_, Coeff, &mut [u64]>, b: &Poly<'_, Coeff, &[u64]>) {
    ///     a.try_add_assign(b).unwrap();
    /// }
    /// ```
    ///
    /// Evaluations cannot be added to coefficients:
    /// ```compile_fail
    /// use plico_math::rns::{Coeff, Ntt, Poly};
    /// fn add(a: &mut Poly<'_, Coeff, &mut [u64]>, b: &Poly<'_, Ntt, &[u64]>) {
    ///     a.try_add_assign(b).unwrap();
    /// }
    /// ```
    pub fn try_add_assign(
        &mut self,
        rhs: &Poly<'_, Coeff, impl AsRef<[u64]>>,
    ) -> Result<(), PolyError> {
        if self.ring != rhs.ring {
            return Err(PolyError::RingMismatch);
        }
        let n = self.ring.degree;
        let left = self.residues.as_mut().chunks_exact_mut(n);
        let right = rhs.residues().chunks_exact(n);
        for ((a, b), modulus) in left.zip(right).zip(self.ring.moduli) {
            for (x, &y) in a.iter_mut().zip(b) {
                *x = modulus.add_canonical(*x, y);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
