// SPDX-License-Identifier: LGPL-3.0-only

//! One-use access to a pre-dealt noise share. The caller owns persistent state.

use crate::{Error, sharing::Committee};
use plico_math::rns::{Coeff, Poly, Ring, with_temporary_residues};

/// The application binds the key to its session and committee.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    pub key: [u8; 32],
    pub member: u8,
    pub index: u64,
}

/// A successful reservation cannot be used twice.
///
/// ```compile_fail,E0382
/// use plico_bfv::opening::Opening;
/// fn reuse(owner: Opening<'_>) {
///     owner.consume(|_,_,_| Ok(())).unwrap();
///     owner.consume(|_,_,_| Ok(())).unwrap();
/// }
/// ```
/// ```compile_fail
/// use plico_bfv::opening::Opening;
/// fn escape<'a>(owner: Opening<'a>) -> &'a [u64] {
///     owner.consume(|_,_,noise| Ok(noise.residues())).unwrap()
/// }
/// ```
pub struct Opening<'a> {
    slot: Slot,
    target: [u8; 32],
    ring: Ring<'a>,
    noise: &'a mut [u64],
}

impl<'a> Opening<'a> {
    /// Authenticate the exact restored bytes and durably reserve slot ↔ target
    /// before returning true. The caller clears the buffer on refusal. After
    /// reservation this owner clears it even on invalid data or worker failure.
    pub fn reserve(
        committee: Committee<'a>,
        slot: Slot,
        target: [u8; 32],
        mut noise: &'a mut [u64],
        reserve: impl FnOnce(Slot, [u8; 32], &[u64]) -> bool,
    ) -> Result<Self, Error> {
        let owner = Self::reserve_from(committee, slot, target, &mut noise, reserve)?;
        // Raw restored words still need validation. Checked aggregates have
        // already imported the same exclusively borrowed slice.
        let _ = owner.ring.import_coeffs(owner.noise)?;
        Ok(owner)
    }

    // Take the buffer only after authorization. On refusal or unwinding the
    // original owner still has the full slice and its cleanup responsibility.
    pub(crate) fn reserve_from<'noise: 'a>(
        committee: Committee<'a>,
        slot: Slot,
        target: [u8; 32],
        noise: &mut &'noise mut [u64],
        reserve: impl FnOnce(Slot, [u8; 32], &[u64]) -> bool,
    ) -> Result<Self, Error> {
        let ring = committee.ring;
        if usize::from(slot.member) >= committee.coordinates.len()
            || noise.len() != ring.residue_count()
        {
            return Err(Error::InvalidContext);
        }
        if !reserve(slot, target, noise) {
            return Err(Error::Unavailable);
        }
        Ok(Self {
            slot,
            target,
            ring,
            noise: core::mem::take(noise),
        })
    }

    /// Consume before starting workers. Only the scoped borrow can be shared.
    pub fn consume<T>(
        self,
        work: impl FnOnce(Slot, [u8; 32], &Poly<'_, Coeff, &[u64]>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        work(
            self.slot,
            self.target,
            &self.ring.import_coeffs(self.noise)?,
        )
    }
}

impl Drop for Opening<'_> {
    fn drop(&mut self) {
        with_temporary_residues(self.noise, |_| ())
    }
}
