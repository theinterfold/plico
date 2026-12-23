// SPDX-License-Identifier: LGPL-3.0-only

//! Public arithmetic fixtures. The application supplies authorized inputs,
//! randomness and storage. See SECURITY.md before use.
#![no_std]

mod decode;
pub mod encryption;
pub mod sampling;
pub mod sharing;
mod tensor;
pub use decode::decode;
pub use tensor::Tensor;

use plico_math::rns::{Modulus, PolyError, Ring};

/// Failures at the public fixture boundaries.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Arithmetic(PolyError),
    InvalidContext,
    InvalidMembers,
    InvalidShare,
    Unavailable,
}

impl From<PolyError> for Error {
    fn from(error: PolyError) -> Self {
        Self::Arithmetic(error)
    }
}

/// Ordered threshold basis of the Secure-16384 public fixture.
pub const THRESHOLD: [u64; 6] = [
    4503599637200897,
    4503599635628033,
    4503599634644993,
    4503599634579457,
    4503599633989633,
    4503599632613377,
];

fn check_threshold(ring: Ring<'_>) -> Result<(), Error> {
    if ring.degree() > 16384 || !ring.moduli().iter().map(Modulus::value).eq(THRESHOLD) {
        return Err(Error::InvalidContext);
    }
    Ok(())
}

// All factors are public. This checks every required inverse before a
// coefficient is processed, including for composite plaintext moduli.
fn inverse_product(ring: Ring<'_>, m: &Modulus) -> Result<u64, PolyError> {
    let product = ring.moduli().iter().fold(1_u64, |x, q| {
        m.reduce(u128::from(x) * u128::from(q.value())).into_u64()
    });
    m.invert_public(product).ok_or(PolyError::InvalidBasis)
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests;
