// SPDX-License-Identifier: LGPL-3.0-only

//! Encrypt and decrypt a single share. The application authenticates the
//! session, recipient key, routing and exact share. Use public inputs only.

use crate::{
    Error, decode, decode_words, product_mod,
    sharing::{Committee, Sharing},
};
use plico_math::rns::{
    BoundedProduct, Coeff, Modulus, Ntt, Poly, PolyError, PreparedLeft, Ring,
    with_temporary_residues,
};

/// The dealer keeps its own share locally. A noise share also names its slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShareId {
    pub dealer: u8,
    pub recipient: u8,
    pub limb: u8,
    pub kind: Sharing,
}

/// Centered public key components in modulus-major order, a canonical
/// share and fresh per-row coins. Use the same signed errors in every limb.
pub struct Row<'a> {
    pub id: ShareId,
    pub level: u8,
    pub key: [&'a [i64]; 2],
    pub message: &'a [u64],
    pub u: &'a [i64],
    pub e0: &'a [i8],
    pub e1: &'a [i8],
}

/// Ciphertext and quotients in component, limb, coefficient order.
/// `k1 + t·z = (Q mod t)·message`, where Q is the transport product.
pub struct Evidence<'a> {
    pub ciphertext: &'a [u64],
    pub k1: &'a [u64],
    pub z: &'a [u64],
    r: &'a [u64],
}

impl Evidence<'_> {
    /// `center(ct) = pk·u + e + term + q·r`. Only component zero
    /// carries the term `((−t)⁻¹ mod q)·k1`.
    pub fn quotients(&self) -> impl ExactSizeIterator<Item = i64> + DoubleEndedIterator {
        self.r.iter().copied().map(u64::cast_signed)
    }
}

/// One full-level encryption basis for the shares of a committee.
pub struct Transport<'a> {
    committee: Committee<'a>,
    ntt: Ntt<'a>,
    product: BoundedProduct<'a>,
    t: &'a Modulus,
    scale: u64,
    error_bound: u8,
    words: usize,
    decrypt_words: usize,
}

/// One authenticated public key, borrowed inside [`Transport::with_key`].
/// The transport fixes the committee, ordered rings, roots and bounds.
pub struct PreparedKey<'a> {
    transport: &'a Transport<'a>,
    session: [u8; 32],
    recipient: u8,
    key: [&'a [i64]; 2],
    components: [PreparedLeft<'a>; 2],
}

impl PreparedKey<'_> {
    /// Require the same session, recipient and key. Authenticate every row
    /// and supply fresh independent coins, just as for [`Transport::encrypt`].
    pub fn encrypt<R>(
        &self,
        session: [u8; 32],
        row: &Row<'_>,
        scratch: &mut [u64],
        authenticate: impl FnOnce(&Row<'_>) -> bool,
        consume: impl FnOnce(Evidence<'_>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        self.transport
            .encrypt_row(row, Some((self, session)), scratch, authenticate, consume)
    }
}

pub(crate) fn check_key(ring: Ring<'_>, key: [&[i64]; 2]) -> Result<(), Error> {
    if key.iter().any(|pk| pk.len() != ring.residue_count()) {
        return Err(Error::InvalidContext);
    }
    let mut bad = false;
    for pk in key {
        for (limb, m) in pk.chunks_exact(ring.degree()).zip(ring.moduli()) {
            for &x in limb {
                bad |= x.unsigned_abs() > m.value() / 2
            }
        }
    }
    if bad {
        return Err(PolyError::BoundExceeded.into());
    }
    Ok(())
}

impl<'a> Transport<'a> {
    /// Each share modulus must fit in t. Every transport prime must exceed t.
    /// The auxiliary product must cover the exact centered key times ternary u.
    pub fn new(
        committee: Committee<'a>,
        ntt: Ntt<'a>,
        t: &'a Modulus,
        aux: Ntt<'a>,
        error_bound: u8,
    ) -> Result<Self, Error> {
        let ring = ntt.ring();
        let n = ring.degree();
        if committee.ring.degree() != n
            || committee
                .ring
                .moduli()
                .iter()
                .any(|q| q.value() > t.value())
            || ring.moduli().iter().any(|q| q.value() <= t.value())
            || error_bound > i8::MAX as u8
        {
            return Err(Error::InvalidContext);
        }
        let max = ring.moduli().iter().map(Modulus::value).max().unwrap();
        let product = BoundedProduct::new(ring, aux, max / 2, 1)?;
        let size = ring.residue_count();
        // Each ring fits a u64 slice. Serial rows use two auxiliary operands
        // independent of the number of limbs in the optional prepared key.
        let encrypt = 4 * size + 2 * n + 2 * product.operand_words();
        // The decoded message and phase stay live while the transformed
        // key's storage is reused by decode (at least `size` words).
        let decrypt_words = n + size + decode_words(ring)?;
        let words = encrypt.max(decrypt_words);
        if words > isize::MAX as usize / 8 {
            return Err(PolyError::CapacityExceeded.into());
        }
        Ok(Self {
            committee,
            ntt,
            product,
            t,
            scale: product_mod(ring, t),
            error_bound,
            words,
            decrypt_words,
        })
    }

    /// Reuse this workspace for encryption or decryption. Both clear the
    /// entire slice after capacity checks, including on error and unwinding.
    pub fn scratch_words(&self) -> usize {
        self.words
    }

    /// Minimum scratch for [`Self::decrypt`] alone. Decryption uses the
    /// transport ring, independent of the auxiliary encryption basis.
    pub fn decrypt_words(&self) -> usize {
        self.decrypt_words
    }

    /// Two components across `k` transport and `m` auxiliary primes: `2kmn`.
    /// If this exceeds a slice, [`Self::encrypt`] remains available.
    pub fn key_words(&self) -> Result<usize, PolyError> {
        // prepared_words already bounds one component by isize::MAX / 8.
        let words = 2 * self.product.prepared_words()?;
        (words <= isize::MAX as usize / 8)
            .then_some(words)
            .ok_or(PolyError::CapacityExceeded)
    }

    /// Prepare one recipient's public key across rows. Authenticate its
    /// coefficients and commitment in the frozen, versioned session. Supply
    /// at least [`Self::key_words`] additional words, cleared after admission
    /// even if authentication or a later row fails. The caller owns the key.
    pub fn with_key<R>(
        &self,
        session: [u8; 32],
        recipient: u8,
        key: [&[i64]; 2],
        storage: &mut [u64],
        authenticate: impl FnOnce([u8; 32], u8, [&[i64]; 2]) -> bool,
        use_key: impl FnOnce(&PreparedKey<'_>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let words = self.key_words()?;
        if storage.len() < words {
            return Err(PolyError::WrongLength.into());
        }
        with_temporary_residues(storage, |buf| {
            if usize::from(recipient) >= self.committee.coordinates.len() {
                return Err(Error::InvalidMembers);
            }
            check_key(self.ntt.ring(), key)?;
            if !authenticate(session, recipient, key) {
                return Err(Error::InvalidShare);
            }
            let (a, b) = buf[..words].split_at_mut(words / 2);
            use_key(&PreparedKey {
                transport: self,
                session,
                recipient,
                key,
                components: [
                    self.product.prepare_left(key[0], a)?,
                    self.product.prepare_left(key[1], b)?,
                ],
            })
        })
    }

    fn share_modulus(&self, id: ShareId) -> Result<u64, Error> {
        if id.dealer == id.recipient
            || usize::from(id.dealer.max(id.recipient)) >= self.committee.coordinates.len()
        {
            return Err(Error::InvalidMembers);
        }
        self.committee
            .ring
            .moduli()
            .get(usize::from(id.limb))
            .map(Modulus::value)
            .ok_or(Error::InvalidContext)
    }

    fn check(
        &self,
        row: &Row<'_>,
        prepared: Option<(&PreparedKey<'_>, [u8; 32])>,
    ) -> Result<(), Error> {
        let q = self.share_modulus(row.id)?;
        let ring = self.ntt.ring();
        let n = ring.degree();
        if row.level != 0 || [row.message.len(), row.u.len(), row.e0.len(), row.e1.len()] != [n; 4]
        {
            return Err(Error::InvalidContext);
        }
        if let Some((pk, session)) = prepared {
            if session != pk.session || row.id.recipient != pk.recipient || row.key != pk.key {
                return Err(Error::InvalidShare);
            }
        } else {
            check_key(ring, row.key)?;
        }
        let mut bad = row.message.iter().fold(false, |b, &x| b | (x >= q));
        for &x in row.u {
            bad |= x.unsigned_abs() > 1
        }
        for &x in row.e0.iter().chain(row.e1) {
            bad |= x.unsigned_abs() > self.error_bound
        }
        if bad {
            return Err(PolyError::BoundExceeded.into());
        }
        Ok(())
    }

    /// Authenticate the exact ID, key and message against frozen records.
    /// Only a complete witness reaches `consume`. Callers clear inputs and copies.
    ///
    /// ```compile_fail
    /// use plico_bfv::{Error,encryption::{Transport,Row,Evidence}};
    /// fn escape<'a>(tx:&Transport<'_>, row:&Row<'_>, work:&'a mut [u64]) -> Result<Evidence<'a>,Error> {
    ///     tx.encrypt(row,work,|_| true,Ok)
    /// }
    /// ```
    pub fn encrypt<R>(
        &self,
        row: &Row<'_>,
        scratch: &mut [u64],
        authenticate: impl FnOnce(&Row<'_>) -> bool,
        consume: impl FnOnce(Evidence<'_>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        self.encrypt_row(row, None, scratch, authenticate, consume)
    }

    fn encrypt_row<R>(
        &self,
        row: &Row<'_>,
        prepared: Option<(&PreparedKey<'_>, [u8; 32])>,
        scratch: &mut [u64],
        authenticate: impl FnOnce(&Row<'_>) -> bool,
        consume: impl FnOnce(Evidence<'_>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        if scratch.len() < self.words {
            return Err(PolyError::WrongLength.into());
        }
        let ring = self.ntt.ring();
        let (n, size, t) = (ring.degree(), ring.residue_count(), self.t.value());
        with_temporary_residues(scratch, |buf| {
            self.check(row, prepared)?;
            if !authenticate(row) {
                return Err(Error::InvalidShare);
            }
            let (k1, buf) = buf.split_at_mut(n);
            let (z, buf) = buf.split_at_mut(n);
            let (ciphertext, buf) = buf.split_at_mut(2 * size);
            let (r, buf) = buf.split_at_mut(2 * size);
            let words = self.product.operand_words();
            let (right, work) = buf[..2 * words].split_at_mut(words);
            for (j, &msg) in row.message.iter().enumerate() {
                // Both factors are below t, so the carry is below t < 2^62.
                let (carry, digit) = self.t.div_rem(u128::from(self.scale) * u128::from(msg));
                k1[j] = digit;
                z[j] = carry as u64;
            }
            self.product.with_factor(row.u, right, |factor| {
                for (i, q) in ring.moduli().iter().enumerate() {
                    let k0 = q
                        .invert_public(q.value() - t)
                        .ok_or(PolyError::InvalidBasis)?;
                    for (leg, error, scale) in [(0, row.e0, k0), (1, row.e1, 0)] {
                        let mut j = 0;
                        let emit = |x| {
                            let at = leg * size + i * n + j;
                            // |x| ≤ n·floor(q/2), n≤2^32, term < q·t < 2^124.
                            // Thus |r| ≤ t+n/2+128, inside a signed word.
                            let sum =
                                x + i128::from(error[j]) + i128::from(scale) * i128::from(k1[j]);
                            let (d, h) = q.centered_quotient(sum)?;
                            ciphertext[at] = (d + i64::from(d < 0) * q.value() as i64) as u64;
                            r[at] = i64::try_from(h)
                                .map_err(|_| PolyError::BoundExceeded)?
                                .cast_unsigned();
                            j += 1;
                            Ok(())
                        };
                        if let Some((pk, _)) = prepared {
                            factor.multiply_prepared(&pk.components[leg], i, work, emit)?;
                        } else {
                            factor.multiply(&row.key[leg][i * n..][..n], work, emit)?;
                        }
                    }
                }
                Ok(())
            })?;
            consume(Evidence {
                ciphertext,
                k1,
                z,
                r,
            })
        })
    }

    /// Supply authenticated ciphertext and recipient key. Decode c₀+c₁·s,
    /// then verify the recovered share against the original deal before copying.
    /// Supply at least [`Self::decrypt_words`] scratch words. The caller
    /// clears the key, ciphertext and retained output.
    pub fn decrypt(
        &self,
        id: ShareId,
        ct: &[u64],
        secret: &Poly<'_, Coeff, impl AsRef<[u64]>>,
        out: &mut [u64],
        scratch: &mut [u64],
        verify: impl FnOnce(ShareId, &[u64]) -> bool,
    ) -> Result<(), Error> {
        if scratch.len() < self.decrypt_words {
            return Err(PolyError::WrongLength.into());
        }
        let ring = self.ntt.ring();
        let size = ring.residue_count();
        with_temporary_residues(scratch, |work| {
            let q = self.share_modulus(id)?;
            if ct.len() != 2 * size || secret.ring() != ring || out.len() != ring.degree() {
                return Err(Error::InvalidContext);
            }
            let (a, b) = ct.split_at(size);
            let a = ring.import_coeffs(a)?;
            let (message, work) = work.split_at_mut(out.len());
            let (phase, work) = work.split_at_mut(size);
            phase.copy_from_slice(b);
            work[..size].copy_from_slice(secret.residues());
            let mut product = ring.import_coeffs_mut(phase)?.into_ntt(self.ntt)?;
            product.try_mul_assign(
                &ring
                    .import_coeffs_mut(&mut work[..size])?
                    .into_ntt(self.ntt)?,
            )?;
            let mut phase = product.into_coeffs();
            phase.try_add_assign(&a)?;
            decode(&phase, self.t, message, work)?;
            if message.iter().fold(false, |bad, &v| bad | (v >= q)) || !verify(id, message) {
                return Err(Error::InvalidShare);
            }
            out.copy_from_slice(message);
            Ok(())
        })
    }
}
