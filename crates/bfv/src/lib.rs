// SPDX-License-Identifier: LGPL-3.0-only

//! BFV arithmetic for public inputs. Callers supply parameters, storage,
//! randomness and authenticated records. See SECURITY.md before use.
#![no_std]

mod decode;
pub mod decryption;
pub mod encryption;
pub mod opening;
mod product;
pub mod sampling;
pub mod sharing;
#[cfg(feature = "v1")]
#[path = "commitments.rs"]
pub mod v1;
pub use decode::{decode, decode_words};
pub use product::CiphertextProduct;

use plico_math::rns::{Modulus, PolyError, Ring};

/// Validation, binding or randomness failure.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Arithmetic(PolyError),
    InvalidContext,
    InvalidMembers,
    InvalidShare,
    Unavailable,
    /// Application evidence failed verification.
    InvalidProof,
    /// The verifier could not supply a verdict.
    VerifierFailure,
    /// Unsupported support or magnitude for ordinary integer semantics.
    PlaintextRange,
    /// Unsupported fresh fan-in or multiplicative depth.
    NoiseBudget,
}

impl From<PolyError> for Error {
    fn from(error: PolyError) -> Self {
        Self::Arithmetic(error)
    }
}

fn product_mod(ring: Ring<'_>, m: &Modulus) -> u64 {
    ring.moduli().iter().fold(1_u64, |x, q| {
        m.reduce(u128::from(x) * u128::from(q.value())).into_u64()
    })
}

// All factors are public. This checks every required inverse before a
// coefficient is processed, including for composite plaintext moduli.
fn inverse_product(ring: Ring<'_>, m: &Modulus) -> Result<u64, PolyError> {
    m.invert_public(product_mod(ring, m))
        .ok_or(PolyError::InvalidBasis)
}
