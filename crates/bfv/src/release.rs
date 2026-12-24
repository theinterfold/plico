// SPDX-License-Identifier: LGPL-3.0-only

//! Public secret-shared smudging fixtures only. The application authenticates all records,
//! verifies proofs, enforces current eligibility and owns durable state.
//! Plico checks the joins and computes one output at position and slot zero.

use super::{
    Admission, CheckedAggregates, CheckedOutput, Ciphertext, Commitments, Output, Profile,
    Publication, ResultBinding, Run, Setup,
    profile::{L, N},
};
use crate::{
    Error, decode, decode_words,
    decryption::{Decryption, Evidence},
    opening::Slot,
    sharing::{Member, Share, Sharing},
};
use plico_math::rns::{Modulus, Ntt, PolyError, with_temporary_residues};
use sha3::{Digest, Keccak256};

type Hash = [u8; 32];
const W: usize = Setup::WORDS;
const MAX_QUORUM: usize = 10;

/// Caller-authenticated record of exact published bytes. Bind the signed
/// PK and RLK documents, manifest and labelled C3 deliveries together to
/// [`Contribution::document`](super::fixture::Contribution::document).
/// Bind the signed C6 statement and full share to [`Reservation::id`].
/// Store all proof and signature bytes before sending. Seal private state
/// separately.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Stored {
    pub version: u32,
    pub digest: Hash,
}

impl Stored {
    pub fn bind(instance: Hash, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() {
            return Err(Error::Unavailable);
        }
        let mut h = Keccak256::new();
        h.update(b"plico/stored/v1");
        h.update(instance);
        h.update(bytes);
        Ok(Self {
            version: 1,
            digest: h.finalize().into(),
        })
    }

    /// The caller verifies the seal and the latest durable revision.
    pub fn replay(self, instance: Hash, bytes: &[u8]) -> Result<&[u8], Error> {
        if Self::bind(instance, bytes)? != self {
            return Err(Error::InvalidShare);
        }
        Ok(bytes)
    }
}

/// Independently expected application record and verified receipt fields.
/// `accepted` identifies the exact contribution documents; `domain` and
/// `receipt` identify the authorized output domain and final receipt bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Release<'a> {
    pub publication: Publication<'a>,
    pub result: ResultBinding,
    pub accepted: Hash,
    pub domain: Hash,
    pub position: u32,
    pub receipt: Hash,
}

impl Publication<'_> {
    /// Stable scope for the C4 statement and member-local persistent index.
    /// Alternate contribution documents, dispatch IDs and receipt aliases
    /// cannot grant another slot for the same published key.
    pub fn key_id(self) -> Hash {
        let mut h = Keccak256::new();
        h.update(b"plico/key/v1");
        self.bind(&mut h);
        h.finalize().into()
    }
}

impl Release<'_> {
    fn output(self) -> Output {
        let key = self.publication.key_id();
        let Ciphertext { digest, commitment } = self.result.output;
        let mut h = Keccak256::new();
        h.update(b"plico/output/v1");
        h.update(key);
        h.update(self.result.root);
        h.update(self.domain);
        h.update(self.position.to_le_bytes());
        h.update(digest);
        h.update(commitment);
        Output {
            key,
            target: h.finalize().into(),
            digest,
            commitment,
            width: Profile::WIDTH,
        }
    }
}

pub struct Authorized<'a> {
    release: Release<'a>,
    hashes: &'a Commitments,
    checked: CheckedOutput<'a>,
    output: Output,
}

impl Run<'_> {
    /// Use the application's own run and admission. `verify` must check
    /// finality, the deployed image and parameters, the receipt, the expected
    /// application root and the link to this exact ordered Plico transcript.
    /// Use `2*Setup::WORDS` words of public storage. No slot is touched here.
    pub fn with_authorized<'a, R>(
        &self,
        admission: &Admission,
        expected: Release<'_>,
        bytes: &[u8],
        words: &mut [u64],
        verify: impl FnOnce() -> Result<Release<'a>, Error>,
        consume: impl FnOnce(&Authorized<'_>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        self.key.check(expected.publication)?;
        if expected.position != 0
            || expected.result.root != self.root
            || !admission.matches(&expected.result)
            || verify()? != expected
        {
            return Err(Error::InvalidContext);
        }
        Ciphertext::decode(bytes, words)?;
        let ring = expected.publication.session.profile.threshold();
        let (a, b) = words.split_at(W);
        let (a, b) = (ring.import_coeffs(a)?, ring.import_coeffs(b)?);
        let output = expected.output();
        let checked = self
            .hashes
            .check_output(output, [&a, &b], |_| Ok(Keccak256::digest(bytes).into()))?;
        consume(&Authorized {
            release: expected,
            hashes: self.hashes,
            checked,
            output,
        })
    }
}

/// Caller-authenticated C4 statement in key, noise order. The roles remain
/// distinct even for equal-valued shares. `slot.key` is [`Publication::key_id`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct C4 {
    pub slot: Slot,
    /// The exact ordered set of contribution documents, as in [`Release`].
    pub accepted: Hash,
    pub anchors: [(Sharing, Hash); 2],
}

/// Persist this value atomically under both slot and target for this member.
/// Keep the stable key and member as the scope of both indexes. Never use
/// [`Self::id`] as the uniqueness constraint: receipt aliases must conflict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub version: u32,
    pub c4: C4,
    pub output: Output,
    pub receipt: Hash,
}

impl Reservation {
    /// Identity of a validated reservation. The target already binds key,
    /// position and ciphertext. Version 1 fixes width, slot and role order.
    pub fn id(self) -> Hash {
        let mut h = Keccak256::new();
        h.update(b"plico/reservation/v1");
        h.update(self.version.to_le_bytes());
        h.update(self.output.target);
        h.update(self.receipt);
        h.update([self.c4.slot.member]);
        h.update(self.c4.accepted);
        for (_, anchor) in self.c4.anchors {
            h.update(anchor);
        }
        h.finalize().into()
    }
}

/// The application returns the authenticated state after its transaction.
/// Missing, ambiguous, stale or concurrently leased history must return Err.
pub enum History<'a> {
    /// A new reservation or an exclusive recovery of the same unfinished one.
    Reserved(Reservation),
    /// The original reservation, sealed result record and complete publication.
    Published(Reservation, Stored, &'a [u8]),
}

#[expect(
    clippy::large_enum_variant,
    reason = "one stack-owned permit; no allocator in the guest"
)]
pub enum Action<'a, 'b> {
    Open(Permit<'a>),
    Replay(&'b [u8]),
}

/// One attempt. Dropping this value never releases the durable reservation.
///
/// ```compile_fail,E0382
/// use plico_bfv::v1::{CheckedAggregates, release::Permit};
/// fn retry(p: Permit<'_>, a: CheckedAggregates<'_>, b: CheckedAggregates<'_>, w: &mut [u64]) {
///     let _ = p.open(a, w, |_, _| Ok(()));
///     let _ = p.open(b, w, |_, _| Ok(()));
/// }
/// ```
pub struct Permit<'a> {
    auth: &'a Authorized<'a>,
    plan: Decryption<'a>,
    reservation: Reservation,
}

/// The native prefix enters the circuit. The independent full digest covers
/// all transported words in limb-major, ascending, little-endian u64 order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct C6 {
    pub reservation: Reservation,
    pub commitment: Hash,
    pub digest: Hash,
}

fn share_digest(words: &[u64]) -> Hash {
    let mut h = Keccak256::new();
    h.update(b"plico/full-share/v1");
    for &word in words {
        h.update(word.to_le_bytes())
    }
    h.finalize().into()
}

fn matches_digest(member: &Member, words: &[u64]) -> bool {
    share_digest(words) == member.anchor
}

impl Permit<'_> {
    pub fn scratch_words(&self) -> usize {
        self.plan.scratch_words()
    }

    /// Restore the exact sealed C4 values with `check_aggregates` only after
    /// reservation. Persist the full publication before sending it. The caller
    /// clears every handoff copy, even on failed proof or publication.
    pub fn open<R>(
        self,
        shares: CheckedAggregates<'_>,
        scratch: &mut [u64],
        consume: impl FnOnce(C6, Evidence<'_>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let reservation = self.reservation;
        if shares.slot != reservation.c4.slot || shares.anchors != reservation.c4.anchors {
            return Err(Error::InvalidShare);
        }
        self.plan.open_checked(
            shares,
            &self.auth.checked,
            scratch,
            |slot, output| slot == reservation.c4.slot && output == reservation.output,
            |e| {
                let commitment = self.auth.hashes.decryption_share(
                    e.share().ring(),
                    Profile::WIDTH,
                    e.prefix(),
                )?;
                let digest = share_digest(e.share().residues());
                consume(
                    C6 {
                        reservation,
                        commitment,
                        digest,
                    },
                    e,
                )
            },
        )
    }
}

/// `shares` contains full polynomials. C7 uses only the first 50 native
/// coefficients of each limb, in the same increasing one-based coordinate
/// order as recovery. The caller clears any retained copies.
///
/// The prefix commitment cannot establish that the tail is zero. For
/// example, `X²⁵·X²⁵` and zero have identical low 50 coefficients. A
/// whole-result claim requires authenticated input bounds and execution.
pub struct C7<'a> {
    pub coordinates: &'a [u8],
    pub claims: &'a [C6],
    pub shares: &'a [Share<'a>],
    pub message: &'a [u64],
}

impl Authorized<'_> {
    fn binding(&self, c4: C4, eligible: &[u8]) -> Result<Reservation, Error> {
        let roster = self.release.publication.session.roster;
        if !eligible.is_sorted_by(|a, b| a < b)
            || eligible.iter().any(|m| !roster.contains(m))
            || !eligible.contains(&c4.slot.member)
        {
            return Err(Error::InvalidMembers);
        }
        if c4.slot.key != self.output.key
            || c4.accepted != self.release.accepted
            || c4.slot.index != 0
            || c4.anchors.map(|a| a.0) != [Sharing::Key, Sharing::Noise(0)]
        {
            return Err(Error::InvalidContext);
        }
        Ok(Reservation {
            version: 1,
            c4,
            output: self.output,
            receipt: self.release.receipt,
        })
    }

    /// `eligible` lists currently authorized, non-expelled members in committee
    /// order. Recheck that decision in `transact`, which atomically reserves
    /// both directions or returns the sealed state. Never reopen a publication.
    pub fn reserve<'a, 'b>(
        &'a self,
        c4: C4,
        eligible: &[u8],
        aux: Ntt<'a>,
        transact: impl FnOnce(Reservation) -> Result<History<'b>, Error>,
    ) -> Result<Action<'a, 'b>, Error> {
        let reservation = self.binding(c4, eligible)?;
        let plan = Decryption::new(
            self.release.publication.session.profile.committee()?,
            aux,
            Profile::WIDTH,
        )?;
        match transact(reservation)? {
            History::Reserved(saved) if saved == reservation => Ok(Action::Open(Permit {
                auth: self,
                plan,
                reservation,
            })),
            History::Published(saved, record, bytes) if saved == reservation => {
                Ok(Action::Replay(record.replay(reservation.id(), bytes)?))
            }
            _ => Err(Error::InvalidContext),
        }
    }

    fn check_prefix(
        &self,
        eligible: &[u8],
        claim: &C6,
        share: &Share<'_>,
    ) -> Result<Member, Error> {
        let c4 = claim.reservation.c4;
        let ring = self.release.publication.session.profile.threshold();
        if self.binding(c4, eligible)? != claim.reservation
            || share.id != c4.slot.member
            || share.values.ring() != ring
        {
            return Err(Error::InvalidShare);
        }
        let rows = share
            .values
            .residues()
            .chunks_exact(N)
            .map(|row| &row[..Profile::WIDTH]);
        if self.hashes.decryption_share(ring, Profile::WIDTH, rows)? != claim.commitment {
            return Err(Error::InvalidShare);
        }
        Ok(Member {
            id: share.id,
            anchor: claim.digest,
        })
    }

    /// Check one incoming full share against its independently authenticated
    /// C6 record. The caller verifies the signature and proofs. This does not
    /// select the member: [`Self::combine`] rechecks current eligibility.
    pub fn check_share(&self, eligible: &[u8], claim: &C6, share: &Share<'_>) -> Result<(), Error> {
        let member = self.check_prefix(eligible, claim, share)?;
        if !matches_digest(&member, share.values.residues()) {
            return Err(Error::InvalidShare);
        }
        Ok(())
    }

    pub fn combine_words(&self) -> usize {
        W + N + decode_words(self.release.publication.session.profile.threshold()).unwrap()
    }

    /// Supply exactly the late selected C6 records and full shares in
    /// committee order. Independently verify the signed share digest, C4 and
    /// C6 proofs at each position. Only `InvalidProof` denotes proof failure.
    /// Never pad a received prefix into a full share. This operation checks
    /// the digest of every full share and rejects a nonzero decoded tail.
    pub fn combine<R>(
        &self,
        eligible: &[u8],
        claims: &[C6],
        shares: &[Share<'_>],
        scratch: &mut [u64],
        mut verify: impl FnMut(usize) -> Result<C6, Error>,
        consume: impl FnOnce(C7<'_>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let session = self.release.publication.session;
        let ring = session.profile.threshold();
        let count = session.profile.sizes().2;
        if claims.len() != count
            || shares.len() != count
            || !shares.is_sorted_by(|a, b| a.id < b.id)
        {
            return Err(Error::InvalidMembers);
        }
        if scratch.len() < self.combine_words() {
            return Err(PolyError::WrongLength.into());
        }
        with_temporary_residues(scratch, |work| {
            let mut ids = [0; MAX_QUORUM];
            let mut members: [Member; MAX_QUORUM] = core::array::from_fn(|_| Member {
                id: 0,
                anchor: [0; 32],
            });
            for (i, (claim, share)) in claims.iter().zip(shares).enumerate() {
                members[i] = self.check_prefix(eligible, claim, share)?;
                if verify(i)? != *claim {
                    return Err(Error::InvalidShare);
                }
                ids[i] = share.id + 1;
            }
            let mut weights = [0; L * MAX_QUORUM];
            let selected = session.profile.committee()?.select(
                session.roster,
                &members[..count],
                &mut weights[..L * count],
            )?;
            let (phase, rest) = work.split_at_mut(W);
            let (message, work) = rest.split_at_mut(N);
            selected.recover(shares, phase, matches_digest)?;
            decode(
                &ring.import_coeffs(phase)?,
                &Modulus::new(Profile::PLAINTEXT).unwrap(),
                message,
                work,
            )?;
            if message[Profile::WIDTH..].iter().fold(0, |acc, &v| acc | v) != 0 {
                return Err(Error::PlaintextRange);
            }
            consume(C7 {
                coordinates: &ids[..count],
                claims,
                shares,
                message: &message[..Profile::WIDTH],
            })
        })
    }
}
