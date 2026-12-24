// SPDX-License-Identifier: LGPL-3.0-only

use super::{Decryption, Evidence};
use crate::{
    Error,
    opening::{Opening, Slot},
    sharing::Sharing,
    v1::{Basis, Commitments},
};
use plico_math::rns::{Coeff, Poly, PolyError, with_temporary_residues};

type Coefficients<'a> = &'a Poly<'a, Coeff, &'a [u64]>;

/// Caller-authenticated output record. `key` identifies the same versioned
/// session, roster and key as [`Slot::key`]. `target` must bind the approved
/// computation, domain, output position, exact byte digest and prefix width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Output {
    pub key: [u8; 32],
    pub target: [u8; 32],
    pub digest: [u8; 32],
    pub commitment: [u8; 32],
    pub width: usize,
}

/// The immutable ciphertext whose exact encoding and V1 commitment were checked.
pub struct CheckedOutput<'a> {
    record: Output,
    ct: [Coefficients<'a>; 2],
}

/// A checked aggregate key and one exclusively borrowed noise slot. Dropping
/// this owner clears unreserved noise. The caller clears the aggregate key.
///
/// ```compile_fail,E0382
/// use plico_bfv::{decryption::Decryption, v1::{CheckedAggregates, CheckedOutput}};
/// fn reuse(d: &Decryption<'_>, shares: CheckedAggregates<'_>,
///          ct: &CheckedOutput<'_>, work: &mut [u64]) {
///     let _ = d.open_checked(shares, ct, work, |_, _| false, |_| Ok(()));
///     let _ = d.open_checked(shares, ct, work, |_, _| false, |_| Ok(()));
/// }
/// ```
pub struct CheckedAggregates<'a> {
    pub(crate) slot: Slot,
    pub(crate) anchors: [(Sharing, [u8; 32]); 2],
    key: Coefficients<'a>,
    noise: &'a mut [u64],
}

impl Drop for CheckedAggregates<'_> {
    fn drop(&mut self) {
        with_temporary_residues(self.noise, |_| ())
    }
}

impl Commitments {
    /// At output admission, digest the exact canonical encoding of these
    /// ordered components. The caller verifies the receipt and encoding rules.
    pub fn check_output<'a>(
        &self,
        record: Output,
        ct: [Coefficients<'a>; 2],
        digest: impl FnOnce([&[u64]; 2]) -> Result<[u8; 32], Error>,
    ) -> Result<CheckedOutput<'a>, Error> {
        let ring = ct[0].ring();
        if ct[1].ring() != ring || !(1..=ring.degree()).contains(&record.width) {
            return Err(Error::InvalidContext);
        }
        if digest(ct.map(Poly::residues))? != record.digest
            || self.ciphertext(Basis::Threshold, ct)? != record.commitment
        {
            return Err(Error::InvalidShare);
        }
        Ok(CheckedOutput { record, ct })
    }

    /// Check both authenticated anchors at aggregation or on every restore.
    /// The records must distinguish roles even when the digests coincide.
    /// Takes responsibility for clearing `noise` immediately, including on error.
    pub fn check_aggregates<'a>(
        &self,
        slot: Slot,
        key: Coefficients<'a>,
        noise: &'a mut [u64],
        authenticate: impl FnOnce(Slot, [(Sharing, [u8; 32]); 2]) -> bool,
    ) -> Result<CheckedAggregates<'a>, Error> {
        let mut shares = CheckedAggregates {
            slot,
            key,
            noise,
            anchors: [(Sharing::Key, [0; 32]); 2],
        };
        let e = key.ring().import_coeffs(shares.noise)?;
        shares.anchors = [
            (Sharing::Key, self.aggregate(key)?),
            (Sharing::Noise(slot.index), self.aggregate(&e)?),
        ];
        if !authenticate(slot, shares.anchors) {
            return Err(Error::InvalidShare);
        }
        Ok(shares)
    }
}

impl Decryption<'_> {
    /// Check current authority and durably reserve slot ↔ target in `reserve`.
    /// Failure after reservation still consumes the slot. Compute any prefix
    /// commitment from this delivery's evidence. The caller clears retained copies.
    /// Scratch is admitted only after reservation, as in [`Self::open`].
    pub fn open_checked<R>(
        &self,
        mut shares: CheckedAggregates<'_>,
        output: &CheckedOutput<'_>,
        scratch: &mut [u64],
        reserve: impl FnOnce(Slot, Output) -> bool,
        consume: impl FnOnce(Evidence<'_>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let record = output.record;
        let ring = self.committee.ring;
        if shares.slot.key != record.key
            || record.width != self.width
            || shares.key.ring() != ring
            || output.ct[0].ring() != ring
        {
            return Err(Error::InvalidContext);
        }
        if scratch.len() < self.scratch_words() {
            return Err(PolyError::WrongLength.into());
        }
        let owner = Opening::reserve_from(
            self.committee,
            shares.slot,
            record.target,
            &mut shares.noise,
            |slot, _, _| reserve(slot, record),
        )?;
        // No input can be replaced between the checks and this scoped borrow.
        self.open(
            owner,
            output.ct,
            shares.key,
            scratch,
            |_, _, _| true,
            consume,
        )
    }
}
