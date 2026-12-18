// SPDX-License-Identifier: LGPL-3.0-only

use super::{ModularError, Modulus, Residue};

pub(super) struct ShoupMultiplier<'m> {
    factor: Residue<'m>,
    shoup: u64,
}

impl Modulus {
    /// For public `b < p`, `b·2⁶⁴ < 2¹²⁶` and the quotient fits in a `u64`.
    pub(super) fn prepare_public_multiplier(
        &self,
        factor: u64,
    ) -> Result<ShoupMultiplier<'_>, ModularError> {
        let factor = self.import(factor)?;
        let shoup = ((u128::from(factor.value) << 64) / u128::from(self.p)) as u64;
        Ok(ShoupMultiplier { factor, shoup })
    }
}

impl Residue<'_> {
    /// Multiplies two canonical residues under the same modulus, returning `a·b mod p`.
    pub(super) fn try_mul_shoup(&self, rhs: &ShoupMultiplier<'_>) -> Result<Self, ModularError> {
        self.check_modulus(&rhs.factor)?;
        // Rounding b·2⁶⁴/p down loses at most a/2⁶⁴ < 1 in the scaled product.
        let (_, estimate) = self.value.carrying_mul(rhs.shoup, 0);
        let product = self.value.wrapping_mul(rhs.factor.value);
        Ok(self.modulus.finish_product(product, estimate))
    }
}
