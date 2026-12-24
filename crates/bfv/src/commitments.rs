// SPDX-License-Identifier: LGPL-3.0-only
// Adapted from Interfold 08b4dab, crates/zk/witness/src/commitments.rs.

//! V1 BFV commitments, encoded as 32-byte big-endian BN254 scalars.
//! Inputs are in native ascending degree. Authenticate the exact parameters,
//! roles, member, session and slot separately. Only odd moduli and degrees
//! fitting `u32` are supported. Each hash takes fewer than 2³¹ field elements.
//! Use public inputs only.
//!
//! For a 53-bit threshold limb, the circuit packs four 60-bit digits per
//! field. The first native chunk `[0, 1]` becomes `[1, 0, 0, 0]` in the
//! leaf, with `2^56` added to **each** slot, including padding. A decryption
//! prefix keeps ascending order and leaves the remaining coefficients unbound.

mod client;
mod evaluation;
pub mod fixture;
mod key;
mod profile;
pub mod release;
mod safe;
mod setup;

pub use crate::decryption::checked::{CheckedAggregates, CheckedOutput, Output};
use crate::{Error, encryption::check_key, sharing::Committee};
use ark_bn254::Fr;
use ark_ff::PrimeField;
pub use client::{Ciphertext, Client, ClientEvidence, Coins, Signals};
pub use evaluation::{
    Admission, Bounds, Evaluator, Occurrence, Plan, Program, ProofInput, ResultBinding, Run,
};
pub use key::{CommitteeKey, EnvelopeCommitment, Publication, RowCommitment};
use plico_math::rns::{Coeff, Poly, Ring};
pub use profile::{Profile, Request, Session};
pub use safe::Commitments;
use safe::Packing;
pub use setup::{Family, Setup};

/// Select the packing rule for the authorized ciphertext context.
#[derive(Clone, Copy)]
pub enum Basis {
    /// Use the bit width of the largest centered coefficient.
    Transport,
    /// Allow room for the corresponding native residues.
    Threshold,
}

impl Basis {
    fn packing(self, ring: Ring<'_>) -> Result<Packing, Error> {
        if u32::try_from(ring.degree()).is_err()
            || ring.moduli().iter().any(|q| q.value().is_multiple_of(2))
        {
            return Err(Error::InvalidContext);
        }
        let half = ring.moduli().iter().map(|m| m.value() / 2).max().unwrap();
        // Threshold adds a bit at nibble boundaries. Rounding the native
        // width up to a nibble gives the same layout for every odd modulus.
        let bits = half.ilog2() + 1 + u32::from(matches!(self, Self::Threshold));
        Ok(Packing::new(bits))
    }
}

fn encode(x: Fr) -> [u8; 32] {
    encode_words(&x.into_bigint().0)
}

fn encode_words(words: &[u64; 4]) -> [u8; 32] {
    let mut bytes = [0; 32];
    for (dst, word) in bytes.rchunks_exact_mut(8).zip(words) {
        dst.copy_from_slice(&word.to_be_bytes());
    }
    bytes
}

impl Commitments {
    /// Commit the same centered key accepted by [`crate::encryption::Row`].
    /// Component zero precedes component one, with all limbs in ring order.
    pub fn transport_key(&self, ring: Ring<'_>, key: [&[i64]; 2]) -> Result<[u8; 32], Error> {
        let packing = Basis::Transport.packing(ring)?;
        check_key(ring, key)?;
        let n = ring.degree();
        let mut sponge = self.sponge(b"PK", 2 * ring.moduli().len() * packing.count(n))?;
        for component in key {
            for row in component.chunks_exact(n) {
                packing.absorb(&mut sponge, row.iter().rev().copied().map(i128::from))?;
            }
        }
        sponge.finish().map(encode)
    }

    /// Bind one native share row to its recipient, threshold limb and chunk layout.
    /// The dealer and the key or noise role are absent from this transcript.
    /// An invalid recipient, limb or chunk size gives [`Error::InvalidContext`].
    /// A wrong row length or noncanonical residue gives [`Error::InvalidShare`].
    pub fn share_root(
        &self,
        committee: Committee<'_>,
        recipient: u8,
        limb: u8,
        message: &[u64],
        chunk: usize,
    ) -> Result<[u8; 32], Error> {
        const DOMAIN: &[u8] = b"SHARE_COMPUTATION_CHUNK";
        let ring = committee.ring;
        let n = ring.degree();
        let q = ring
            .moduli()
            .get(usize::from(limb))
            .ok_or(Error::InvalidContext)?;
        if usize::from(recipient) >= committee.coordinates.len()
            || chunk == 0
            || !n.is_multiple_of(chunk)
        {
            return Err(Error::InvalidContext);
        }
        if message.len() != n || message.iter().fold(false, |bad, &v| bad | (v >= q.value())) {
            return Err(Error::InvalidShare);
        }
        let packing = Basis::Threshold.packing(ring)?;
        let (id, l, degree, size) = (
            u64::from(recipient),
            u64::from(limb),
            n as u64,
            chunk as u64,
        );
        let mut parent = self.sponge(DOMAIN, 6 + n / chunk)?;
        for v in [1, 2, id, l, degree, size] {
            parent.push(Fr::from(v))?;
        }
        // V1 counts chunks from the end of the reversed polynomial. Visit
        // native chunks in order and reverse only the coefficients within each.
        for (i, row) in message.chunks_exact(chunk).enumerate() {
            let mut leaf = self.sponge(DOMAIN, 7 + packing.count(chunk))?;
            for v in [0, 2, id, l, i as u64, degree, size] {
                leaf.push(Fr::from(v))?;
            }
            packing.absorb(&mut leaf, row.iter().rev().copied().map(i128::from))?;
            parent.push(leaf.finish()?)?;
        }
        parent.finish().map(encode)
    }

    fn centered(
        &self,
        domain: &[u8],
        packing: Packing,
        poly: &Poly<'_, Coeff, impl AsRef<[u64]>>,
    ) -> Result<Fr, Error> {
        let ring = poly.ring();
        let limbs = ring.moduli().len();
        let mut sponge = self.sponge(domain, limbs * packing.count(ring.degree()))?;
        for i in 0..limbs {
            packing.absorb(&mut sponge, poly.centered_limb(i)?.rev().map(i128::from))?;
        }
        sponge.finish()
    }

    /// The aggregate key and noise share use the same domain. Their authenticated
    /// records must distinguish these roles even when the digests are equal.
    pub fn aggregate(&self, share: &Poly<'_, Coeff, impl AsRef<[u64]>>) -> Result<[u8; 32], Error> {
        let packing = Basis::Threshold.packing(share.ring())?;
        self.centered(b"AGGREGATED_SHARES", packing, share)
            .map(encode)
    }

    /// Commit each ciphertext component separately, then their ordered pair.
    pub fn ciphertext(
        &self,
        basis: Basis,
        ct: [&Poly<'_, Coeff, impl AsRef<[u64]>>; 2],
    ) -> Result<[u8; 32], Error> {
        const DOMAIN: &[u8] = b"CIPHERTEXT";
        if ct[0].ring() != ct[1].ring() {
            return Err(Error::InvalidContext);
        }
        let packing = basis.packing(ct[0].ring())?;
        let mut parent = self.sponge(DOMAIN, 2)?;
        for component in ct {
            parent.push(self.centered(DOMAIN, packing, component)?)?;
        }
        parent.finish().map(encode)
    }

    /// Commit exactly `width` native low coefficients in every limb, as supplied
    /// by [`crate::decryption::Evidence::prefix`] or received for recovery.
    /// Authenticate the width separately: trailing zeros can coincide with padding.
    pub fn decryption_share<'a>(
        &self,
        ring: Ring<'_>,
        width: usize,
        prefix: impl IntoIterator<Item = &'a [u64]>,
    ) -> Result<[u8; 32], Error> {
        if width == 0 || width > ring.degree() {
            return Err(Error::InvalidContext);
        }
        let packing = Basis::Threshold.packing(ring)?;
        let mut sponge = self.sponge(
            b"THRESHOLD_DECRYPTION_SHARE",
            ring.moduli().len() * packing.count(width),
        )?;
        let mut rows = prefix.into_iter();
        for q in ring.moduli() {
            let row = rows.next().ok_or(Error::InvalidShare)?;
            if row.len() != width || row.iter().fold(false, |bad, &v| bad | (v >= q.value())) {
                return Err(Error::InvalidShare);
            }
            packing.absorb(&mut sponge, row.iter().copied().map(i128::from))?;
        }
        if rows.next().is_some() {
            return Err(Error::InvalidShare);
        }
        sponge.finish().map(encode)
    }
}
