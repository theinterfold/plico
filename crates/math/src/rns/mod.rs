// SPDX-License-Identifier: LGPL-3.0-only

#[cfg_attr(not(test), expect(dead_code, reason = "For NTT plans (#11)"))]
mod shoup;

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
pub struct Modulus {
    p: u64,
    reciprocal: u128,
}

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
    // Rust 1.100.0 fails to compile some small products with inlined setup.
    // OpenVM's pinned compiler handles them and can elide unused divisions (#8).
    #[cfg_attr(not(target_os = "zkvm"), inline(never))]
    pub fn new(p: u64) -> Result<Self, ModularError> {
        if !(2..(1 << 62)).contains(&p) {
            return Err(ModularError::InvalidModulus);
        }
        let reciprocal = u128::MAX / u128::from(p);
        Ok(Self { p, reciprocal })
    }

    /// Accepts a public value in `[0, p)` or returns [`ModularError::NonCanonicalResidue`].
    pub fn import(&self, value: u64) -> Result<Residue<'_>, ModularError> {
        if value >= self.p {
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
        self.reduce_once(x_low.wrapping_sub(q_low.wrapping_mul(self.p)))
    }

    // For canonical a and b, a+b, a+p−b and p−a are all below 2p.
    fn reduce_once(&self, value: u64) -> Residue<'_> {
        let value = if value >= self.p {
            value - self.p
        } else {
            value
        };
        Residue {
            modulus: self,
            value,
        }
    }
}

impl Residue<'_> {
    fn check_modulus(&self, rhs: &Residue<'_>) -> Result<(), ModularError> {
        if self.modulus.p != rhs.modulus.p {
            return Err(ModularError::ModulusMismatch);
        }
        Ok(())
    }

    /// Returns `(a + b) mod p` or [`ModularError::ModulusMismatch`].
    pub fn try_add(&self, rhs: &Residue<'_>) -> Result<Self, ModularError> {
        self.check_modulus(rhs)?;
        Ok(self.modulus.reduce_once(self.value + rhs.value))
    }

    /// Returns `(a − b) mod p` or [`ModularError::ModulusMismatch`].
    pub fn try_sub(&self, rhs: &Residue<'_>) -> Result<Self, ModularError> {
        self.check_modulus(rhs)?;
        let difference = self.value + self.modulus.p - rhs.value;
        Ok(self.modulus.reduce_once(difference))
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
        self.modulus.reduce_once(self.modulus.p - self.value)
    }

    /// Consumes the residue and returns its representative in `[0, p)`.
    pub fn into_u64(self) -> u64 {
        self.value
    }
}

#[cfg(test)]
mod tests;
