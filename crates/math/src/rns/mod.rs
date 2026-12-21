// SPDX-License-Identifier: LGPL-3.0-only

mod poly;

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
#[must_use]
pub struct Residue<'m> {
    modulus: &'m Modulus,
    value: u64,
}

impl Modulus {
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
        // For R = 2¹²⁸ and x = integer, k = floor(x·floor(R/q)/R).
        // Since x/R < 1, rounding R/q down makes k exact or one short.
        let (_, k) = integer.carrying_mul(self.barrett_reciprocal, 0);
        self.finish_reduction(integer as u64, k as u64)
    }

    // Both estimates give 0 ≤ x − k·q < 2q < 2⁶³, so the low words suffice.
    fn finish_reduction(&self, x_low: u64, k_low: u64) -> Residue<'_> {
        let remainder = x_low.wrapping_sub(k_low.wrapping_mul(self.q));
        Residue {
            modulus: self,
            value: self.reduce_once(remainder),
        }
    }

    fn is_canonical(&self, value: u64) -> bool {
        value < self.q
    }

    // Both scalar and polynomial addition establish a, b < q, so a+b < 2q < 2⁶³.
    fn add_canonical_residues(&self, a: u64, b: u64) -> u64 {
        self.reduce_once(a + b)
    }

    // For canonical a and b, a+q−b and q−a also fit below 2q.
    fn reduce_once(&self, value: u64) -> u64 {
        if value >= self.q {
            value - self.q
        } else {
            value
        }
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
        let k = self.estimate_product_quotient(rhs);
        let product_low = self.value.wrapping_mul(rhs.value);
        Ok(self.modulus.finish_reduction(product_low, k))
    }

    fn estimate_product_quotient(&self, rhs: &Residue<'_>) -> u64 {
        // W = 2⁶⁴, μ = floor(W²/q). Since b < q, b·μ < W² and s = floor(b·μ/W) < W.
        let s = ((u128::from(rhs.value) * rhs.modulus.barrett_reciprocal) >> 64) as u64;
        // The two roundings give 0 ≤ b·W/q − s < 1 + b/W. With a,b < q < W/4,
        // 0 ≤ a·b/q − a·s/W < 5/16, so k = floor(a·s/W) is exact or one short.
        let (_, k) = self.value.carrying_mul(s, 0);
        k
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
mod tests {
    mod poly;
    mod rns;
}
