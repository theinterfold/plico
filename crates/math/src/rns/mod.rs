// SPDX-License-Identifier: LGPL-3.0-only

mod poly;
mod product;
mod projection;

use cmov::Cmov;
pub use poly::{Coeff, NegacyclicNtt, Ntt, Poly, PolyError, Ring};
pub use product::{BoundedProduct, PreparedFactor, PreparedLeft, ProductDigits, SplitProduct};
pub use projection::Projection;
use zeroize::Zeroize;

/// A public input failed a range or compatibility check.
#[derive(Debug, PartialEq, Eq)]
pub enum ModularError {
    /// The modulus is outside `[2, 2⁶²)`.
    InvalidModulus,
    /// The supplied value is at least the modulus.
    NonCanonicalResidue,
    /// The two operands have different moduli.
    ModulusMismatch,
}

/// A public modulus in `[2, 2⁶²)`, so `4q` fits in a `u64`.
/// Equality compares only the numerical modulus.
pub struct Modulus {
    q: u64,
    barrett_reciprocal: u128,
}

impl PartialEq for Modulus {
    fn eq(&self, other: &Self) -> bool {
        self.q == other.q
    }
}

impl Eq for Modulus {}

/// A public value in `[0, q)`. Binary operations check modulus equality by
/// value and return a residue borrowing the left operand's modulus.
/// Drop clears the stored word. The caller owns any input or exported copy.
#[must_use]
pub struct Residue<'m> {
    modulus: &'m Modulus,
    value: u64,
}

impl Drop for Residue<'_> {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

// Keep the guard outside the callback so a caller can only borrow its storage.
struct ClearOnDrop<'a, T: Zeroize + ?Sized>(&'a mut T);

impl<T: Zeroize + ?Sized> Drop for ClearOnDrop<'_, T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Lends the entire initialized slice to `use_residues`, then zeroes it in place.
/// Enter the scope before filling or importing temporary polynomials. Split the
/// slice inside the scope to cover both operands, including any unused words.
///
/// Cleanup runs on return (including `Err`) and Rust unwinding. It cannot run
/// after an abort, trap or forced termination. Callers own any copies they make,
/// storage outside this slice and any values returned from the scope.
pub fn with_temporary_residues<T>(
    residues: &mut [u64],
    use_residues: impl FnOnce(&mut [u64]) -> T,
) -> T {
    let guard = ClearOnDrop(residues);
    use_residues(guard.0)
}

/// Lends a conversion buffer with the same cleanup rules as
/// [`with_temporary_residues`]. Include unused bytes in the supplied slice.
/// Copy a completed output to caller-owned storage only after conversion succeeds.
pub fn with_temporary_bytes<T>(bytes: &mut [u8], use_bytes: impl FnOnce(&mut [u8]) -> T) -> T {
    let guard = ClearOnDrop(bytes);
    use_bytes(guard.0)
}

// For bound = q or 2q, value < 2·bound ≤ 4q < 2⁶⁴. Compute both candidates
// even on underflow and select the original word on borrow.
fn subtract_once(value: u64, bound: u64) -> u64 {
    debug_assert!(value < 2 * bound);
    let (mut difference, borrow) = value.overflowing_sub(bound);
    difference.cmovnz(&value, u8::from(borrow));
    difference
}

impl Modulus {
    /// The public integer defining this limb.
    pub fn value(&self) -> u64 {
        self.q
    }

    /// Variable-time extended Euclid for public setup. Returns `None` for nonunits.
    pub fn invert_public(&self, x: u64) -> Option<u64> {
        let (mut a, mut b) = (self.q, x % self.q);
        let (mut u, mut v) = (0_i128, 1_i128);
        // The absolute Bezout coefficients grow to q/gcd(q,x) at most.
        // Even the separate quotient times coefficient is below 2^124.
        while b != 0 {
            let k = a / b;
            (a, b) = (b, a % b);
            (u, v) = (v, u - i128::from(k) * v);
        }
        (a == 1).then(|| u.rem_euclid(i128::from(self.q)) as u64)
    }

    /// Prepares a shared reciprocal for reduction and multiplication.
    /// Accepts `2 ≤ q < 2⁶²`, including composite moduli.
    /// Returns [`ModularError::InvalidModulus`] outside this interval.
    pub fn new(q: u64) -> Result<Self, ModularError> {
        if !(2..(1 << 62)).contains(&q) {
            return Err(ModularError::InvalidModulus);
        }
        // floor(2¹²⁸/q) ≤ 2¹²⁷. Dividing 2¹²⁸ − 1 instead loses one exactly
        // when q divides 2¹²⁸, i.e. when q is a power of two.
        Ok(Self {
            q,
            barrett_reciprocal: u128::MAX / u128::from(q) + u128::from(q.is_power_of_two()),
        })
    }

    /// Accepts a public value in `[0, q)` or returns [`ModularError::NonCanonicalResidue`].
    pub fn import(&self, value: u64) -> Result<Residue<'_>, ModularError> {
        if !self.is_canonical(value) {
            return Err(ModularError::NonCanonicalResidue);
        }
        Ok(Residue {
            modulus: self,
            value,
        })
    }

    /// Uses Barrett reduction to map any public `u128` into `[0, q)`.
    pub fn reduce(&self, integer: u128) -> Residue<'_> {
        Residue {
            modulus: self,
            value: self.div_rem(integer).1,
        }
    }

    /// Return the exact quotient and canonical remainder of `integer / q`.
    /// The caller owns both words of the quotient and the remainder.
    #[inline]
    pub fn div_rem(&self, integer: u128) -> (u128, u64) {
        // For R = 2¹²⁸ and x = integer, k = floor(x·floor(R/q)/R).
        // Since x/R < 1, rounding R/q down makes k exact or one short.
        let (_, k) = integer.carrying_mul(self.barrett_reciprocal, 0);
        let remainder = self.lazy_remainder(integer as u64, k as u64);
        (
            k + u128::from(remainder >= self.q),
            self.reduce_once(remainder),
        )
    }

    // Both estimates give 0 ≤ x − k·q < 2q < 2⁶³, so the low words suffice.
    fn lazy_remainder(&self, x_low: u64, k_low: u64) -> u64 {
        x_low.wrapping_sub(k_low.wrapping_mul(self.q))
    }

    fn estimate_product_quotient(&self, a: u64, b: u64) -> u64 {
        // W = 2⁶⁴, μ = floor(W²/q). Since b < q, b·μ < W² and s < W.
        let s = ((u128::from(b) * self.barrett_reciprocal) >> 64) as u64;
        // 0 ≤ b·W/q − s < 1 + b/W. For a < 2q and b < q < W/4,
        // 0 ≤ ab/q − as/W < 5/8. Thus k is exact or one short.
        let (_, k) = a.carrying_mul(s, 0);
        k
    }

    // Generalized Shoup: [0, 2q) × [0, q) → [0, 2q). Order matters here.
    fn mul_lazy(&self, a: u64, b: u64) -> u64 {
        debug_assert!(a < 2 * self.q && b < self.q);
        self.lazy_remainder(a.wrapping_mul(b), self.estimate_product_quotient(a, b))
    }

    fn mul_reduced(&self, a: u64, b: u64) -> u64 {
        self.reduce_once(self.mul_lazy(a, b))
    }

    fn is_canonical(&self, value: u64) -> bool {
        value < self.q
    }

    // Both scalar and polynomial addition establish a, b < q, so a+b < 2q < 2⁶³.
    fn add_canonical_residues(&self, a: u64, b: u64) -> u64 {
        self.reduce_once(a + b)
    }

    // One correction suffices for [0, 2q), including a+q−b and q−a for canonical inputs.
    fn reduce_once(&self, value: u64) -> u64 {
        subtract_once(value, self.q)
    }
}

impl Residue<'_> {
    fn check_same_modulus(&self, rhs: &Residue<'_>) -> Result<(), ModularError> {
        if self.modulus != rhs.modulus {
            return Err(ModularError::ModulusMismatch);
        }
        Ok(())
    }

    /// Returns `(a + b) mod q` or [`ModularError::ModulusMismatch`].
    pub fn try_add(&self, rhs: &Residue<'_>) -> Result<Self, ModularError> {
        self.check_same_modulus(rhs)?;
        Ok(Self {
            value: self.modulus.add_canonical_residues(self.value, rhs.value),
            ..*self
        })
    }

    /// Returns `(a − b) mod q` or [`ModularError::ModulusMismatch`].
    pub fn try_sub(&self, rhs: &Residue<'_>) -> Result<Self, ModularError> {
        self.check_same_modulus(rhs)?;
        let difference = self.value + self.modulus.q - rhs.value;
        Ok(Self {
            value: self.modulus.reduce_once(difference),
            ..*self
        })
    }

    /// Returns `(a · b) mod q` or [`ModularError::ModulusMismatch`].
    /// Generalized Shoup multiplication reuses the reciprocal from [`Modulus::new`].
    pub fn try_mul(&self, rhs: &Residue<'_>) -> Result<Self, ModularError> {
        self.check_same_modulus(rhs)?;
        Ok(Self {
            value: self.modulus.mul_reduced(self.value, rhs.value),
            ..*self
        })
    }

    /// Returns `−a mod q`, preserving zero.
    pub fn negate(&self) -> Self {
        Self {
            value: self.modulus.reduce_once(self.modulus.q - self.value),
            ..*self
        }
    }

    /// Consumes the residue and returns its representative in `[0, q)`.
    pub fn into_u64(self) -> u64 {
        self.value
    }
}

#[cfg(any(test, doctest))]
#[path = "tests/rns.rs"]
mod tests;
