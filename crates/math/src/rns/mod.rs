// SPDX-License-Identifier: LGPL-3.0-only

mod poly;

#[cfg_attr(not(test), expect(dead_code, reason = "For NTT plans (#11)"))]
mod shoup;

pub use poly::{Coeff, Ntt, Poly, PolyError, Ring};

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

/// A public modulus in `[2, 2⁶²)`, so `4p` fits in a `u64`.
/// Equality compares only the numerical modulus.
pub struct Modulus {
    p: u64,
    reciprocal: u128,
}

impl PartialEq for Modulus {
    fn eq(&self, other: &Self) -> bool {
        self.p == other.p
    }
}

impl Eq for Modulus {}

/// A public value in `[0, p)`. Binary operations check modulus equality by
/// value and return a residue borrowing the left operand's modulus.
#[must_use]
pub struct Residue<'m> {
    modulus: &'m Modulus,
    value: u64,
}

impl Modulus {
    /// Prepares reduction for `2 ≤ p < 2⁶²`, including composite moduli.
    /// Returns [`ModularError::InvalidModulus`] outside this interval.
    pub fn new(p: u64) -> Result<Self, ModularError> {
        if !(2..(1 << 62)).contains(&p) {
            return Err(ModularError::InvalidModulus);
        }
        let reciprocal = u128::MAX / u128::from(p);
        Ok(Self { p, reciprocal })
    }

    fn is_canonical(&self, value: u64) -> bool {
        value < self.p
    }

    /// Accepts a public value in `[0, p)` or returns [`ModularError::NonCanonicalResidue`].
    pub fn import(&self, value: u64) -> Result<Residue<'_>, ModularError> {
        if !self.is_canonical(value) {
            return Err(ModularError::NonCanonicalResidue);
        }
        Ok(Residue {
            modulus: self,
            value,
        })
    }

    /// Reduces any public `u128` to its representative in `[0, p)`.
    pub fn reduce(&self, integer: u128) -> Residue<'_> {
        // For B = 2¹²⁸, 0 < B/p − reciprocal ≤ 1. Scaling by integer/B
        // loses less than one, so the high half is exact or one short.
        let (_, estimate) = integer.carrying_mul(self.reciprocal, 0);
        self.finish_product(integer as u64, estimate as u64)
    }

    // Both estimates give 0 ≤ x − q·p < 2p < 2⁶³, so wrapping modulo 2⁶⁴ preserves it.
    fn finish_product(&self, x_low: u64, q_low: u64) -> Residue<'_> {
        Residue {
            modulus: self,
            value: self.reduce_once(x_low.wrapping_sub(q_low.wrapping_mul(self.p))),
        }
    }

    // Both scalar and polynomial addition establish a, b < p, so a+b < 2p < 2⁶³.
    fn add_canonical(&self, a: u64, b: u64) -> u64 {
        self.reduce_once(a + b)
    }

    // For canonical a and b, a+p−b and p−a also fit below 2p.
    fn reduce_once(&self, value: u64) -> u64 {
        if value >= self.p {
            value - self.p
        } else {
            value
        }
    }
}

impl Residue<'_> {
    fn check_modulus(&self, rhs: &Residue<'_>) -> Result<(), ModularError> {
        if self.modulus != rhs.modulus {
            return Err(ModularError::ModulusMismatch);
        }
        Ok(())
    }

    /// Returns `(a + b) mod p` or [`ModularError::ModulusMismatch`].
    pub fn try_add(&self, rhs: &Residue<'_>) -> Result<Self, ModularError> {
        self.check_modulus(rhs)?;
        Ok(Self {
            value: self.modulus.add_canonical(self.value, rhs.value),
            ..*self
        })
    }

    /// Returns `(a − b) mod p` or [`ModularError::ModulusMismatch`].
    pub fn try_sub(&self, rhs: &Residue<'_>) -> Result<Self, ModularError> {
        self.check_modulus(rhs)?;
        let difference = self.value + self.modulus.p - rhs.value;
        Ok(Self {
            value: self.modulus.reduce_once(difference),
            ..*self
        })
    }

    /// Returns `(a · b) mod p` or [`ModularError::ModulusMismatch`].
    /// The full product is below `p² < 2¹²⁴`.
    pub fn try_mul(&self, rhs: &Residue<'_>) -> Result<Self, ModularError> {
        self.check_modulus(rhs)?;
        let product = u128::from(self.value) * u128::from(rhs.value);
        Ok(self.modulus.reduce(product))
    }

    /// Returns `−a mod p`, preserving zero.
    pub fn negate(&self) -> Self {
        Self {
            value: self.modulus.reduce_once(self.modulus.p - self.value),
            ..*self
        }
    }

    /// Consumes the residue and returns its representative in `[0, p)`.
    pub fn into_u64(self) -> u64 {
        self.value
    }
}

#[cfg(any(test, doctest))]
mod tests {
    #[doc = include_str!("tests/forms.md")]
    mod poly;
    mod rns;
}
