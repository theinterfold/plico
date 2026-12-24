// SPDX-License-Identifier: LGPL-3.0-only
// V3 wire layout and SAFE transcripts: Interfold 08b4dab,
// crates/bfv/client/src/lbfv_key_envelope.rs and crates/zk/witness/src/commitments.rs.

use super::{Basis, Commitments, Family, Session, Setup, encode, profile::L};
use crate::Error;
use ark_bn254::Fr;
use plico_math::rns::{PolyError, with_temporary_residues};

/// Expected combined commitment from the authenticated publication.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EnvelopeCommitment(pub [u8; 32]);

/// One ordered PK aggregation output, including both `b` and `a`.
///
/// ```compile_fail,E0308
/// use plico_bfv::v1::{EnvelopeCommitment, RowCommitment};
/// let proof_key: RowCommitment = EnvelopeCommitment([0; 32]);
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RowCommitment(pub [u8; 32]);

/// The application authenticates this association. The V1 commitment alone
/// does not identify a ceremony, deployment or roster.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Publication<'a> {
    pub session: Session<'a>,
    pub envelope: EnvelopeCommitment,
}

/// A checked v3 envelope. The two encryption components and the serialized
/// relinearization material stay borrowed together. Recheck on restore.
pub struct CommitteeKey<'a> {
    publication: Publication<'a>,
    encoded: &'a [u8],
    encryption: [&'a [u64]; 2],
    rows: [RowCommitment; L],
    pk: [u8; 32],
    rlk: [u8; 32],
}

impl<'a> CommitteeKey<'a> {
    pub fn check(&self, expected: Publication<'_>) -> Result<(), Error> {
        if self.publication != expected {
            return Err(Error::InvalidContext);
        }
        Ok(())
    }

    pub fn publication(&self) -> Publication<'a> {
        self.publication
    }

    pub fn encoded(&self) -> &'a [u8] {
        self.encoded
    }

    /// Ordered row commitments used to link a client proof to the whole PK.
    pub fn rows(&self) -> &[RowCommitment; L] {
        &self.rows
    }

    /// Ordered PK and RLK family commitments, respectively.
    pub fn families(&self) -> ([u8; 32], [u8; 32]) {
        (self.pk, self.rlk)
    }

    /// Public `b₀,a₀` coefficient residues, with the corresponding proof input.
    pub fn row_zero(&self) -> ([&'a [u64]; 2], RowCommitment) {
        (self.encryption, self.rows[0])
    }
}

// Only the seeded, level-zero writer form is accepted. Literal framing
// checks the field order, minimal lengths, representation and absence of
// extra fields, including timing flags. No wire value determines a slice size.
const HEADER: &[u8] = b"IFLBFVKE\x00\x03\x00\x00\x00\x00\x00\xb2\xe1\x4a";
const KSK: usize = 5 + L * ROW + 34;
const ROW: usize = 14 + PAYLOAD;
pub(super) const PAYLOAD: usize = Setup::WORDS * 53 / 8;
const PK: &[u8] = b"PK_AGGREGATION";
const POLY: &[u8] = b"\x8a\xe0\x27\x08\x03\x10\x80\x80\x01\x1a\x80\xe0\x27";

impl Setup<'_> {
    pub const ENVELOPE_BYTES: usize = HEADER.len() + 2 * KSK + L * ROW;
}

pub(super) fn write_envelope(
    bytes: &mut [u8],
    mut row: impl FnMut(usize, usize, &mut [u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    if bytes.len() != Setup::ENVELOPE_BYTES {
        return Err(PolyError::WrongLength.into());
    }
    bytes[..HEADER.len()].copy_from_slice(HEADER);
    let mut body = &mut bytes[HEADER.len()..];
    for (family, seed) in [Some(Setup::URS), Some(Setup::CRS), None]
        .into_iter()
        .enumerate()
    {
        if seed.is_some() {
            body[..5].copy_from_slice(&[10 + 8 * family as u8, 0xf6, 0xc0, 0xee, 1]);
            body = &mut body[5..];
        }
        for i in 0..L {
            body[0] = if seed.is_some() { 10 } else { 26 };
            body[1..14].copy_from_slice(POLY);
            row(family, i, &mut body[14..ROW])?;
            body = &mut body[ROW..];
        }
        if let Some(seed) = seed {
            body[..2].copy_from_slice(&[26, 32]);
            body[2..34].copy_from_slice(&seed);
            body = &mut body[34..];
        }
    }
    Ok(())
}

pub(super) fn parse(bytes: &[u8]) -> Result<[[&[u8]; L]; 3], Error> {
    if bytes.len() != Setup::ENVELOPE_BYTES || !bytes.starts_with(HEADER) {
        return Err(Error::InvalidContext);
    }
    let mut body = &bytes[HEADER.len()..];
    let mut families = [[&[][..]; L]; 3];
    for (i, rows) in families.iter_mut().enumerate() {
        if i < 2 {
            if body[..5] != [10 + 8 * i as u8, 0xf6, 0xc0, 0xee, 1] {
                return Err(Error::InvalidContext);
            }
            body = &body[5..];
        }
        let tag = if i == 2 { 26 } else { 10 };
        for j in 0..L {
            if body[0] != tag || &body[1..14] != POLY || rows[..j].contains(&&body[14..ROW]) {
                return Err(Error::InvalidContext);
            }
            rows[j] = &body[14..ROW];
            body = &body[ROW..];
        }
        if i < 2 {
            // d1 is absent from the combined commitment. Its entire canonical
            // representation is the URS seed; each a row also enters the PK hash.
            if body[..2] != [26, 32] || body[2..34] != [Setup::URS, Setup::CRS][i] {
                return Err(Error::InvalidContext);
            }
            body = &body[34..];
        }
    }
    Ok(families)
}

// Eight 53-bit or 55-bit residues take exactly WIDTH bytes. Even with
// a seven-bit starting offset one little-endian word covers each window.
pub(super) fn unpack<const WIDTH: usize>(bytes: &[u8], out: &mut [u64]) {
    for (i, word) in out.iter_mut().enumerate() {
        let bit = WIDTH * i;
        let start = bit / 8;
        let mut buf = [0; 8];
        let len = (bytes.len() - start).min(8);
        buf[..len].copy_from_slice(&bytes[start..start + len]);
        *word = (u64::from_le_bytes(buf) >> (bit % 8)) & ((1 << WIDTH) - 1);
    }
}

// Each octet of coefficients ends on a byte boundary. Flush low bytes
// immediately so the accumulator holds at most 7+55 bits (C0).
pub(super) fn pack<const WIDTH: usize>(words: impl Iterator<Item = u64>, bytes: &mut [u8]) {
    let (mut value, mut bits, mut pos) = (0u64, 0, 0);
    for word in words {
        value |= word << bits;
        bits += WIDTH;
        while bits >= 8 {
            bytes[pos] = value as u8;
            value >>= 8;
            pos += 1;
            bits -= 8;
        }
    }
    debug_assert_eq!((pos, bits), (bytes.len(), 0));
}

#[test]
fn unpack_all_eight_offsets() {
    // Step by 53 bits through each possible starting offset. With bits
    // 0 and 52 set, a short window, wrong mask or missing shift loses data.
    let expected: [u64; 8] = core::array::from_fn(|i| (1 << 52) + 2 * i as u64 + 1);
    let mut bytes = [0; 53];
    for (i, &x) in expected.iter().enumerate() {
        for j in 0..53 {
            let bit = 53 * i + j;
            bytes[bit / 8] |= ((x >> j & 1) as u8) << (bit % 8);
        }
    }
    let mut decoded = [0; 8];
    unpack::<53>(&bytes, &mut decoded);
    assert_eq!(decoded, expected);
}

pub(super) struct KeyHashes<'a> {
    pub(super) envelope: EnvelopeCommitment,
    first: &'a [u8],
    pub(super) rows: [RowCommitment; L],
    pub(super) switching: [[u8; 32]; 2 * L],
    pk: [u8; 32],
    rlk: [u8; 32],
}

impl Commitments {
    /// Check the entire V1 seeded envelope before returning either key.
    /// Supply exactly `2 * Setup::WORDS` retained public words and at least
    /// `Setup::WORDS` scratch words. Admitted scratch is cleared on exit.
    /// The caller authenticates `expected` and keeps the original bytes.
    pub fn bind_key<'a>(
        &self,
        expected: Publication<'a>,
        setup: &Setup<'_>,
        bytes: &'a [u8],
        retained: &'a mut [u64],
        scratch: &mut [u64],
    ) -> Result<CommitteeKey<'a>, Error> {
        if retained.len() != 2 * Setup::WORDS || scratch.len() < Setup::WORDS {
            return Err(PolyError::WrongLength.into());
        }
        let checked = self.key_hashes(setup, bytes, scratch)?;
        if checked.envelope != expected.envelope {
            return Err(Error::InvalidContext);
        }
        let (first, second) = retained.split_at_mut(Setup::WORDS);
        unpack::<53>(checked.first, first);
        let _ = setup.row(Family::Crs, 0, second)?;
        Ok(CommitteeKey {
            publication: expected,
            encoded: bytes,
            encryption: [first, second],
            rows: checked.rows,
            pk: checked.pk,
            rlk: checked.rlk,
        })
    }

    pub(super) fn key_hashes<'a>(
        &self,
        setup: &Setup<'_>,
        bytes: &'a [u8],
        scratch: &mut [u64],
    ) -> Result<KeyHashes<'a>, Error> {
        let [d0, d2, b] = parse(bytes)?;
        let ring = setup.transform.ring();
        let packing = Basis::Threshold.packing(ring)?;
        let mut rows = [RowCommitment([0; 32]); L];
        let mut switching = [[0; 32]; 2 * L];
        let (pk, rlk) = with_temporary_residues(scratch, |work| -> Result<_, Error> {
            let work = &mut work[..Setup::WORDS];
            let mut rlk = self.sponge(b"LBFV_RLK_V1", 2 + 2 * L)?;
            rlk.push(Fr::from(1u64))?;
            rlk.push(Fr::from(L as u64))?;
            for (dst, data) in switching.iter_mut().zip(d0.into_iter().chain(d2)) {
                unpack::<53>(data, work);
                let root =
                    self.centered(b"RLK_AGGREGATION", packing, &ring.import_coeffs(work)?)?;
                *dst = encode(root);
                rlk.push(root)?;
            }
            let mut pk = self.sponge(b"LBFV_PUBLIC_KEY_V1", 2 + L)?;
            pk.push(Fr::from(1u64))?;
            pk.push(Fr::from(L as u64))?;
            for (i, data) in b.iter().enumerate() {
                let mut row = self.sponge(PK, 2)?;
                unpack::<53>(data, work);
                row.push(self.centered(PK, packing, &ring.import_coeffs(work)?)?)?;
                row.push(self.centered(PK, packing, &setup.row(Family::Crs, i, work)?)?)?;
                let root = row.finish()?;
                rows[i] = RowCommitment(encode(root));
                pk.push(root)?;
            }
            Ok((pk.finish()?, rlk.finish()?))
        })?;
        let mut envelope = self.sponge(b"LBFV_KEY_ENVELOPE_V1", 3)?;
        for value in [Fr::from(1u64), pk, rlk] {
            envelope.push(value)?;
        }
        Ok(KeyHashes {
            envelope: EnvelopeCommitment(encode(envelope.finish()?)),
            first: b[0],
            rows,
            switching,
            pk: encode(pk),
            rlk: encode(rlk),
        })
    }
}
