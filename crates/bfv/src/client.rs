// SPDX-License-Identifier: LGPL-3.0-only
// V1 wire and lifted identities: fhe.rs e454a38 and Interfold 08b4dab.

use super::{
    Basis, Commitments, CommitteeKey, Packing, Profile, RowCommitment, Setup, encode,
    key::{PAYLOAD, pack, unpack},
    profile::N,
};
use crate::{Error, product_mod};
use plico_math::rns::{BoundedProduct, Modulus, Ntt, PolyError, with_temporary_residues};
use sha3::{Digest, Keccak256};

const HEADER: &[u8] = b"\x0a\x8a\xe0\x27\x08\x02\x10\x80\x80\x01\x1a\x80\xe0\x27";
const COMPONENT: usize = HEADER.len() + PAYLOAD;
pub(super) const WORDS: usize = 2 * Setup::WORDS;

/// Exact wire digest and SAFE commitment. Neither establishes input history.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Ciphertext {
    pub digest: [u8; 32],
    pub commitment: [u8; 32],
}

impl Ciphertext {
    /// Two unseeded level-zero NTT-tagged components in ascending power basis.
    pub const BYTES: usize = 2 * COMPONENT;

    pub(super) fn decode(bytes: &[u8], out: &mut [u64]) -> Result<(), Error> {
        if bytes.len() != Self::BYTES || out.len() != WORDS {
            return Err(PolyError::WrongLength.into());
        }
        for (row, dst) in bytes
            .chunks_exact(COMPONENT)
            .zip(out.chunks_exact_mut(Setup::WORDS))
        {
            unpack::<53>(row.strip_prefix(HEADER).ok_or(Error::InvalidContext)?, dst);
            let _ = Profile::Minimum.threshold().import_coeffs(dst)?;
        }
        Ok(())
    }

    pub(super) fn write(h: &Commitments, words: &[u64], out: &mut [u8]) -> Result<Self, Error> {
        if out.len() != Self::BYTES || words.len() != WORDS {
            return Err(PolyError::WrongLength.into());
        }
        let commitment = h.pair(words)?;
        for (row, src) in out
            .chunks_exact_mut(COMPONENT)
            .zip(words.chunks_exact(Setup::WORDS))
        {
            row[..HEADER.len()].copy_from_slice(HEADER);
            pack::<53>(src.iter().copied(), &mut row[HEADER.len()..]);
        }
        Ok(Self {
            digest: Keccak256::digest(out).into(),
            commitment,
        })
    }
}

impl Commitments {
    fn pair(&self, words: &[u64]) -> Result<[u8; 32], Error> {
        let ring = Profile::Minimum.threshold();
        let (a, b) = words.split_at(Setup::WORDS);
        self.ciphertext(
            Basis::Threshold,
            [&ring.import_coeffs(a)?, &ring.import_coeffs(b)?],
        )
    }

    /// Retain the checked public words in `out` (exactly `2*Setup::WORDS`).
    /// Discard them on error. Inspection cannot admit an input for evaluation.
    pub fn inspect(&self, bytes: &[u8], out: &mut [u64]) -> Result<Ciphertext, Error> {
        Ciphertext::decode(bytes, out)?;
        Ok(Ciphertext {
            digest: Keccak256::digest(bytes).into(),
            commitment: self.pair(out)?,
        })
    }
}

/// Fresh per-message polynomials in ascending order, shared across all limbs.
/// The caller supplies and clears each array. Only public fixtures are supported.
#[derive(Clone, Copy)]
pub struct Coins<'a> {
    pub u: &'a [i64],
    pub e0: &'a [i128],
    pub e1: &'a [i8],
}

/// Public client outputs. The application also verifies both verifier chains.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Signals {
    pub key: RowCommitment,
    pub ciphertext: Ciphertext,
    pub k1: [u8; 32],
}

/// Borrowed from one encryption. Reverse each native limb for the V1 witness.
pub struct ClientEvidence<'a> {
    pub coins: Coins<'a>,
    pub k1: &'a [u64],
    pub ciphertext: &'a [u64],
    quotients: &'a [u64],
}

type Handoff<'a> = dyn FnMut(ClientEvidence<'_>) -> Result<(), Error> + 'a;

impl ClientEvidence<'_> {
    /// Component, limb, ascending coefficient. `center(c) = pk·u + e + term + q·r`.
    pub fn quotients(&self) -> impl ExactSizeIterator<Item = i64> + DoubleEndedIterator {
        self.quotients.iter().copied().map(u64::cast_signed)
    }
}

/// The authenticated row zero is the only encryption key for this client.
pub struct Client<'a> {
    hashes: &'a Commitments,
    key: &'a CommitteeKey<'a>,
    product: BoundedProduct<'a>,
}

impl<'a> Client<'a> {
    pub fn new(
        hashes: &'a Commitments,
        key: &'a CommitteeKey<'a>,
        aux: Ntt<'a>,
    ) -> Result<Self, Error> {
        let ring = key.publication().session.profile.threshold();
        let bound = ring.moduli().iter().map(|q| q.value() / 2).max().unwrap();
        let product = BoundedProduct::new(ring, aux, bound, 1)?;
        if product.operand_words() > (isize::MAX as usize / 8 - N - 2 * WORDS) / 2 {
            return Err(PolyError::CapacityExceeded.into());
        }
        Ok(Self {
            hashes,
            key,
            product,
        })
    }

    pub fn scratch_words(&self, evidence: bool) -> usize {
        N + WORDS * (1 + usize::from(evidence)) + 2 * self.product.operand_words()
    }

    /// Encrypt 1..=16384 ascending coefficients below 65537, padding with
    /// zeros. Only the application can attest to narrower support. On success
    /// `out` contains the exact publication. Scratch is cleared on all admitted
    /// paths. The adapter clears its copies, including failed handoffs.
    pub fn encrypt(
        &self,
        message: &[u64],
        coins: Coins<'_>,
        out: &mut [u8],
        scratch: &mut [u64],
        evidence: Option<&mut Handoff<'_>>,
    ) -> Result<Signals, Error> {
        if !(1..=N).contains(&message.len())
            || [coins.u.len(), coins.e0.len(), coins.e1.len()] != [N; 3]
            || out.len() != Ciphertext::BYTES
            || scratch.len() < self.scratch_words(evidence.is_some())
        {
            return Err(PolyError::WrongLength.into());
        }
        with_temporary_residues(scratch, |work| {
            // Check every admitted word before deciding whether to proceed.
            let mut bad = false;
            for &m in message {
                bad |= m >= Profile::PLAINTEXT;
            }
            for &x in coins.u {
                bad |= x.unsigned_abs() > 1;
            }
            for &x in coins.e0 {
                bad |= x.unsigned_abs() > Profile::USER_ERROR;
            }
            for &x in coins.e1 {
                bad |= x.unsigned_abs() > Profile::ERROR;
            }
            if bad {
                return Err(PolyError::BoundExceeded.into());
            }
            let (pk, key) = self.key.row_zero();
            let ring = self.key.publication().session.profile.threshold();
            let t = Modulus::new(Profile::PLAINTEXT).unwrap();
            let scale = product_mod(ring, &t);
            let (k1, work) = work.split_at_mut(N);
            let (ct, work) = work.split_at_mut(WORDS);
            let (r, work) = work.split_at_mut(WORDS * usize::from(evidence.is_some()));
            let (factor, left) = work.split_at_mut(self.product.operand_words());
            k1.fill(0);
            for (dst, &x) in k1.iter_mut().zip(message) {
                *dst = t.reduce(u128::from(x) * u128::from(scale)).into_u64();
            }
            self.product.with_factor(coins.u, factor, |u| {
                for (leg, component) in pk.into_iter().enumerate() {
                    let a = ring.import_coeffs(component)?;
                    for (i, q) in ring.moduli().iter().enumerate() {
                        let k0 = q
                            .invert_public(q.value() - t.value())
                            .ok_or(PolyError::InvalidBasis)?;
                        let mut j = 0;
                        u.multiply_limb(&a, i, left, |x| {
                            let at = leg * Setup::WORDS + i * N + j;
                            // |pk·u| < 2^66, |e₀| < 2^69, k₀k₁ < 2^70.
                            // The sum fits 72 signed bits plus sign, |r| < 2^20.
                            let term = if leg == 0 {
                                coins.e0[j] + i128::from(k0) * i128::from(k1[j])
                            } else {
                                i128::from(coins.e1[j])
                            };
                            let (d, h) = q.centered_quotient(x + term)?;
                            ct[at] = (d + i64::from(d < 0) * q.value() as i64) as u64;
                            if !r.is_empty() {
                                r[at] = i64::try_from(h)
                                    .map_err(|_| PolyError::BoundExceeded)?
                                    .cast_unsigned();
                            }
                            j += 1;
                            Ok(())
                        })?;
                    }
                }
                Ok(())
            })?;
            let packing = Packing::new(17);
            let mut s = self
                .hashes
                .sponge(b"USER_DATA_ENCRYPTION_COMMITMENT", packing.count(N))?;
            packing.absorb(&mut s, k1.iter().rev().copied().map(i128::from))?;
            let k1_commitment = encode(s.finish()?);
            if let Some(consume) = evidence {
                consume(ClientEvidence {
                    coins,
                    k1,
                    ciphertext: ct,
                    quotients: r,
                })?;
            }
            Ok(Signals {
                key,
                k1: k1_commitment,
                ciphertext: Ciphertext::write(self.hashes, ct, out)?,
            })
        })
    }
}
