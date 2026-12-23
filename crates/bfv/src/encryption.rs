// SPDX-License-Identifier: LGPL-3.0-only

//! Public Small share encryption (C3a and C3b). The caller authenticates the
//! key and share, supplies fresh coins per row and owns all input buffers.

use crate::{Error, THRESHOLD, sharing::Sharing};
use plico_math::rns::{BoundedProduct, Modulus, Ntt, PolyError, Ring, with_temporary_residues};

/// Ordered level-zero transport primes. The plaintext modulus is `THRESHOLD[0]`.
pub const TRANSPORT: [u64; 2] = [18014398510661633, 18014398511382529];
const T: u64 = THRESHOLD[0];
const SCALE: u128 = TRANSPORT[0] as u128 * TRANSPORT[1] as u128 % T as u128;

/// Original zero-based member IDs and threshold limb, including the slot
/// for a noise row. A dealer keeps its own share locally.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Label {
    pub dealer: u8,
    pub recipient: u8,
    pub limb: u8,
    pub kind: Sharing,
}

/// One operation, in ascending powers of X. The two centered public key
/// components each contain two transport limbs in modulus-major order.
/// The message is one canonical threshold row. Supply one signed lift of
/// each error (magnitude ≤ 20) for both limbs. The ternary `u` is borrowed
/// directly by the product. All three coin arrays belong to this row only.
pub struct Row<'a> {
    pub label: Label,
    pub level: u8,
    pub key: [&'a [i64]; 2],
    pub message: &'a [u64],
    pub u: &'a [i64],
    pub e0: &'a [i8],
    pub e1: &'a [i8],
}

/// Scoped output. Ciphertext residues and signed quotients use component,
/// then transport limb, then ascending coefficient order. `k1` and `z`
/// satisfy `k1 + t·z = (Q mod t)·message`, `0 ≤ k1 < t`, where `Q` is
/// the product of the transport primes and `t` their plaintext modulus.
pub struct Evidence<'a> {
    pub ciphertext: &'a [u64],
    pub k1: &'a [u64],
    pub z: &'a [u64],
    r: &'a [u64],
}

impl Evidence<'_> {
    /// `center(ct) = pk·u + e + term + q·r`, with `term = (−t)⁻¹·k1`
    /// on component zero and zero on component one.
    pub fn quotients(&self) -> impl ExactSizeIterator<Item = i64> + DoubleEndedIterator {
        self.r.iter().copied().map(u64::cast_signed)
    }
}

impl Row<'_> {
    fn check(&self, n: usize) -> Result<(), Error> {
        let label = self.label;
        if label.recipient >= 19 || label.dealer >= 19 || label.recipient == label.dealer {
            return Err(Error::InvalidMembers);
        }
        let q = *THRESHOLD
            .get(usize::from(label.limb))
            .ok_or(Error::InvalidContext)?;
        if self.level != 0
            || self.key.iter().any(|pk| pk.len() != 2 * n)
            || self.message.len() != n
            || self.u.len() != n
            || self.e0.len() != n
            || self.e1.len() != n
        {
            return Err(Error::InvalidContext);
        }
        let mut bad = self.message.iter().fold(false, |b, &x| b | (x >= q));
        for &x in self.u {
            bad |= x.unsigned_abs() > 1;
        }
        for &x in self.e0.iter().chain(self.e1) {
            bad |= x.unsigned_abs() > 20;
        }
        for pk in self.key {
            for (limb, m) in pk.chunks_exact(n).zip(TRANSPORT) {
                for &x in limb {
                    bad |= x.unsigned_abs() > m / 2;
                }
            }
        }
        if bad {
            return Err(PolyError::BoundExceeded.into());
        }
        Ok(())
    }

    /// Encrypt one public fixture. Require the exact ordered [`TRANSPORT`]
    /// basis, degree ≤ 16384, a two-prime auxiliary transform and at least `14n`
    /// scratch words. Reduced degrees are for arithmetic tests only.
    ///
    /// `authenticate` must check the complete label, recipient's frozen key
    /// and labelled share root against the session's authenticated records.
    /// `consume` sees all four products' results together. After the ring and
    /// capacity checks, the entire scratch slice is cleared, including on error
    /// and unwind. The caller clears inputs, conversions and any retained copies.
    ///
    /// ```compile_fail
    /// use plico_bfv::{Error, encryption::{Evidence, Row}};
    /// use plico_math::rns::{Ntt, Ring};
    /// fn escape<'a>(row: Row<'a>, ring: Ring<'a>, aux: Ntt<'a>, work: &'a mut [u64],
    ///               check: fn(&Row<'_>) -> bool) -> Result<Evidence<'a>, Error> {
    ///     row.encrypt(ring, aux, work, check, |_, evidence| Ok(evidence))
    /// }
    /// ```
    pub fn encrypt<R>(
        self,
        ring: Ring<'_>,
        auxiliary: Ntt<'_>,
        scratch: &mut [u64],
        authenticate: impl FnOnce(&Self) -> bool,
        consume: impl FnOnce(&Self, Evidence<'_>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let n = ring.degree();
        if n > 16384 || !ring.moduli().iter().map(Modulus::value).eq(TRANSPORT) {
            return Err(Error::InvalidContext);
        }
        if scratch.len() < 14 * n {
            return Err(PolyError::WrongLength.into());
        }
        with_temporary_residues(scratch, |buf| {
            let product = BoundedProduct::new(ring, auxiliary, TRANSPORT[1] / 2, 1)?;
            self.check(n)?;
            if !authenticate(&self) {
                return Err(Error::InvalidShare);
            }
            let (k1, buf) = buf.split_at_mut(n);
            let (z, buf) = buf.split_at_mut(n);
            let (ciphertext, buf) = buf.split_at_mut(4 * n);
            let (r, buf) = buf.split_at_mut(4 * n);
            let (right, work) = buf[..4 * n].split_at_mut(2 * n);
            // SCALE,m < T < 2^53. The Euclidean carry z is below SCALE.
            for (j, &m) in self.message.iter().enumerate() {
                let scaled = SCALE * u128::from(m);
                k1[j] = (scaled % u128::from(T)) as u64;
                z[j] = (scaled / u128::from(T)) as u64;
            }
            product.with_factor(self.u, right, |factor| {
                for (i, q) in ring.moduli().iter().enumerate() {
                    let k0 = q
                        .invert_public(q.value() - T)
                        .ok_or(PolyError::InvalidBasis)?;
                    for (leg, error, scale) in [(0, self.e0, k0), (1, self.e1, 0)] {
                        let pk = &self.key[leg][i * n..][..n];
                        let mut j = 0;
                        factor.multiply(pk, work, |x| {
                            let at = (2 * leg + i) * n + j;
                            let term = i128::from(scale) * i128::from(k1[j]);
                            let sum = x + i128::from(error[j]) + term;
                            (ciphertext[at], r[at]) = reduce(q, sum)?;
                            j += 1;
                            Ok(())
                        })?;
                    }
                }
                Ok(())
            })?;
            consume(
                &self,
                Evidence {
                    ciphertext,
                    k1,
                    z,
                    r,
                },
            )
        })
    }
}

// |product| ≤ n·floor(q/2) < 2^68, |error| ≤ 20, term < q·T < 2^108.
// Thus |r| ≤ T + n/2 + 1 < 2^54. Store the checked signed word in scratch.
fn reduce(q: &Modulus, sum: i128) -> Result<(u64, u64), PolyError> {
    let (d, r) = q.centered_quotient(sum)?;
    let r = i64::try_from(r).map_err(|_| PolyError::BoundExceeded)?;
    let canonical = d + i64::from(d < 0) * q.value() as i64;
    Ok((canonical as u64, r.cast_unsigned()))
}
