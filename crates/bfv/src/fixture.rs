// SPDX-License-Identifier: LGPL-3.0-only

//! Deterministic **public** replay of the V1 deal. Every draw, including
//! every secret, is derivable from public identifiers. Never use these
//! values for a real deployment. No import of a dealer summand or entropy.

mod generation;
mod recovery;
use super::{
    Commitments, Profile, Request, Setup,
    profile::{COORDS, L, N},
};
use crate::{
    Error,
    encryption::Transport,
    sampling::{Purpose, sample},
    sharing::Committee,
};
pub use generation::{Component, Contribution, DealerWork, Event, KeyRow, Link};
use plico_math::rns::{BoundedProduct, NegacyclicNtt, Ntt, PolyError, with_temporary_residues};
pub use recovery::{Accepted, Candidate, Recipient, Recovered, RecoveredRow};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

type Hash = [u8; 32];
const W: usize = Setup::WORDS;

fn hash(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part)
    }
    h.finalize().into()
}

// Each draw includes its own purpose, coefficient, limb, power and retry.
// The job also names the ceremony and original party. All inputs are public.
fn draw(id: &[u8; 64], out: &mut [u64]) -> bool {
    for (i, block) in out.chunks_mut(4).enumerate() {
        let bytes = hash(&[id, &[i as u8]]);
        for (x, b) in block.iter_mut().zip(bytes.chunks_exact(8)) {
            *x = u64::from_le_bytes(b.try_into().unwrap());
        }
    }
    true
}

fn small(
    job: &Hash,
    purpose: Purpose<1>,
    index: usize,
    source: impl FnMut(&[u8; 64], &mut [u64]) -> bool,
) -> Result<i64, Error> {
    let b = match purpose {
        Purpose::Secret | Purpose::Ephemeral => 1,
        Purpose::Error(_, b) => i64::from(b),
        _ => return Err(Error::InvalidContext),
    };
    Ok(sample(job, purpose, index as u32, source)?.offset()[0] as i64 - b)
}

/// The application authenticates all three fields before restoring a key.
#[derive(Clone, Copy)]
pub struct C0Record {
    pub context: Hash,
    pub owner: u8,
    pub commitment: Hash,
}

/// Seeded V1 transport key. Only the canonical level-zero writer form is supported.
#[derive(Clone, Copy)]
pub struct C0<'a> {
    record: C0Record,
    seed: Hash,
    key: [&'a [i64]; 2],
}

const HEADER: &[u8] = b"\x0a\xb0\xe0\x0d\x0a\x8a\xe0\x0d\x08\x02\x10\x80\x80\x01\x1a\x80\xe0\x0d";
const END: usize = HEADER.len() + 2 * N * 55 / 8;

impl C0<'_> {
    pub const BYTES: usize = END + 34;
    pub fn record(self) -> C0Record {
        self.record
    }
    pub fn write(&self, out: &mut [u8]) -> Result<(), Error> {
        if out.len() != Self::BYTES {
            return Err(PolyError::WrongLength.into());
        }
        out[..HEADER.len()].copy_from_slice(HEADER);
        let ring = Profile::Minimum.transport();
        let values = self.key[0]
            .chunks_exact(N)
            .zip(ring.moduli())
            .flat_map(|(row, q)| {
                row.iter()
                    .map(move |&x| (x + i64::from(x < 0) * q.value() as i64) as u64)
            });
        super::key::pack::<55>(values, &mut out[HEADER.len()..END]);
        out[END..END + 2].copy_from_slice(&[18, 32]);
        out[END + 2..].copy_from_slice(&self.seed);
        Ok(())
    }
}

/// Both centered components and the C0 commitment. The caller clears any
/// copies made here, even if delivery fails.
pub struct C0Evidence<'a> {
    pub owner: u8,
    pub secret: &'a [i64],
    pub key: [&'a [i64]; 2],
    pub commitment: Hash,
}

// Recovery needs the original output after a successful C0 handoff.
// Until then guard the caller's slice in place, without a second copy.
struct PendingSecret<'a>(&'a mut [i64]);

impl Drop for PendingSecret<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

pub struct Fixture<'a> {
    hashes: &'a Commitments,
    setup: &'a Setup<'a>,
    profile: Profile,
    request: Request,
    context: Hash,
    committee: Committee<'a>,
    tx: Transport<'a>,
    threshold: BoundedProduct<'a>,
    transport: BoundedProduct<'a>,
    scratch: usize,
}

impl<'a> Fixture<'a> {
    pub fn new(
        hashes: &'a Commitments,
        setup: &'a Setup<'a>,
        profile: Profile,
        request: Request,
        dkg: Ntt<'a>,
        aux: Ntt<'a>,
    ) -> Result<Self, Error> {
        if dkg.ring() != profile.transport() {
            return Err(Error::InvalidContext);
        }
        let parties = profile.sizes().0;
        let ring = profile.threshold();
        let committee = profile.committee()?;
        let tx = Transport::new(committee, dkg, &ring.moduli()[0], aux, Profile::ERROR)?;
        let threshold = BoundedProduct::new(ring, aux, ring.moduli()[0].value() / 2, 1)?;
        let transport =
            BoundedProduct::new(dkg.ring(), aux, dkg.ring().moduli()[1].value() / 2, 1)?;
        // W = 6N. Even Minimum has a 3W matrix and at least 4N key words,
        // enough for C4's 2W+7N alongside transport scratch. Generation
        // needs 3W and two auxiliary operands. Transport scratch includes
        // those operands and 10N words, so it can also hold one constant
        // before any row is encrypted.
        let scratch = parties * W + tx.scratch_words() + tx.key_words()?;
        if scratch > isize::MAX as usize / 8 {
            return Err(PolyError::CapacityExceeded.into());
        }
        let context = hash(&[
            b"plico/public-fixture/v1",
            Profile::STATEMENT.as_bytes(),
            &profile.id(),
            &Setup::CRS,
            &Setup::URS,
            &request.chain,
            &request.contract,
            &request.id,
            &request.committee,
            &COORDS[..parties],
        ]);
        Ok(Self {
            hashes,
            setup,
            profile,
            request,
            context,
            committee,
            tx,
            threshold,
            transport,
            scratch,
        })
    }

    /// Dealer scratch, also sufficient for any single fixture operation.
    /// For separate workers, size each operation independently below.
    pub fn scratch_words(&self) -> usize {
        self.scratch
    }

    /// Scratch for [`Self::read_c0`]: one two-limb transform table and one
    /// polynomial. Unpacking `b` finishes before expanding `a`.
    pub const READ_C0_WORDS: usize = 4 * N;

    /// Scratch for [`Self::c0_only`]. After expansion, the same storage holds
    /// two auxiliary operands for `b = −a·s + e`.
    pub fn c0_words(&self) -> usize {
        Self::READ_C0_WORDS.max(2 * self.transport.operand_words())
    }

    /// Scratch for [`Accepted::aggregate`]: one sum and one incoming row.
    pub const AGGREGATE_WORDS: usize = 2 * W;

    /// Scratch for [`Candidate::recover`]. Check the local C0 pair first.
    /// Then retain both totals, the two-limb key, ciphertext and message
    /// alongside one decryption. Both phases fit [`Self::scratch_words`].
    pub fn recovery_words(&self) -> usize {
        self.c0_words().max(2 * W + 7 * N + self.tx.decrypt_words())
    }

    fn c0_job(&self, owner: u8) -> Hash {
        hash(&[&self.context, b"C0", &[owner]])
    }

    // Both creation and restored local use check the public fixture's
    // entire b = -a·s+e. Other parties may supply any authenticated C0.
    fn c0_coefficients(
        &self,
        job: &Hash,
        secret: &[i64],
        a: &[i64],
        work: &mut [u64],
        mut emit: impl FnMut(usize, i64),
    ) -> Result<(), Error> {
        let size = self.transport.operand_words();
        let (factor, left) = work[..2 * size].split_at_mut(size);
        self.transport.with_factor(secret, factor, |s| {
            for (i, q) in self.profile.transport().moduli().iter().enumerate() {
                let mut j = 0;
                s.multiply(&a[i * N..][..N], left, |x| {
                    // Same error in each limb. |x| < 2^68.
                    let error = small(job, Purpose::Error(0, Profile::ERROR), j, draw)
                        .map_err(|_| PolyError::BoundExceeded)?;
                    emit(i * N + j, q.centered_quotient(i128::from(error) - x)?.0);
                    j += 1;
                    Ok(())
                })?;
            }
            Ok(())
        })?;
        Ok(())
    }

    fn expand_a(&self, seed: Hash, a: &mut [i64], work: &mut [u64]) -> Result<(), Error> {
        // The serialized seed fixes the sampler's slot order even when
        // the caller uses different roots for the subsequent C3 products.
        const ROOTS: [u64; 2] = [16914711519538200, 2212550988622070];
        let (table, buf) = work[..Self::READ_C0_WORDS].split_at_mut(2 * N);
        let ntt = NegacyclicNtt::new(self.profile.transport(), &ROOTS, table)?;
        let poly = super::setup::expand(&ntt, &ROOTS, seed, buf)?;
        for (i, dst) in a.chunks_exact_mut(N).enumerate() {
            for (x, y) in dst.iter_mut().zip(poly.centered_limb(i)?) {
                *x = y;
            }
        }
        Ok(())
    }

    /// Restore a public transport key under the authenticated C0 output.
    /// Retain `4*n` signed words; discard them on error. Supply at least
    /// [`Self::READ_C0_WORDS`] scratch words.
    pub fn read_c0<'b>(
        &self,
        record: C0Record,
        bytes: &[u8],
        key: &'b mut [i64],
        scratch: &mut [u64],
    ) -> Result<C0<'b>, Error> {
        if record.context != self.context
            || usize::from(record.owner) >= self.profile.sizes().0
            || bytes.len() != C0::BYTES
            || !bytes.starts_with(HEADER)
            || bytes[END..END + 2] != [18, 32]
            || key.len() != 4 * N
            || scratch.len() < Self::READ_C0_WORDS
        {
            return Err(Error::InvalidContext);
        }
        let seed = bytes[END + 2..].try_into().unwrap();
        let ring = self.profile.transport();
        let (b, a) = key.split_at_mut(2 * N);
        with_temporary_residues(scratch, |work| {
            super::key::unpack::<55>(&bytes[HEADER.len()..END], &mut work[..2 * N]);
            let public = ring.import_coeffs(&work[..2 * N])?;
            for (i, dst) in b.chunks_exact_mut(N).enumerate() {
                for (x, y) in dst.iter_mut().zip(public.centered_limb(i)?) {
                    *x = y;
                }
            }
            self.expand_a(seed, a, work)
        })?;
        let key = [&*b, &*a];
        if self.hashes.transport_key(ring, key)? != record.commitment {
            return Err(Error::InvalidShare);
        }
        Ok(C0 { record, seed, key })
    }

    /// Generate a labelled transport pair in a shared dealer workspace.
    /// Check [`Self::scratch_words`] before drawing, so a short dealer
    /// allocation fails before handing off any key. For a separate key
    /// worker use [`Self::c0_only`], which has the same output contract.
    pub fn c0<'b>(
        &self,
        owner: u8,
        key: &'b mut [i64],
        secret: &mut [i64],
        work: &mut [u64],
        emit: impl FnOnce(C0Evidence<'_>) -> Result<(), Error>,
    ) -> Result<C0<'b>, Error> {
        if work.len() < self.scratch {
            return Err(Error::InvalidContext);
        }
        self.c0_only(owner, key, secret, work, emit)
    }

    /// Generate a labelled transport pair. Supply `4*n` signed words for
    /// `(b,a)`, `n` for the secret and at least [`Self::c0_words`] scratch
    /// words. Invalid owner or lengths leave the buffers untouched. After
    /// admission, failure or unwinding clears the secret.
    /// The caller discards the public key on error and clears the retained
    /// secret after successful use.
    pub fn c0_only<'b>(
        &self,
        owner: u8,
        key: &'b mut [i64],
        secret: &mut [i64],
        work: &mut [u64],
        emit: impl FnOnce(C0Evidence<'_>) -> Result<(), Error>,
    ) -> Result<C0<'b>, Error> {
        if usize::from(owner) >= self.profile.sizes().0
            || key.len() != 4 * N
            || secret.len() != N
            || work.len() < self.c0_words()
        {
            return Err(Error::InvalidContext);
        }
        let mut pending = PendingSecret(secret);
        let job = self.c0_job(owner);
        for (j, s) in pending.0.iter_mut().enumerate() {
            *s = small(&job, Purpose::Secret, j, draw)?;
        }
        let ring = self.profile.transport();
        let (b, a) = key.split_at_mut(2 * N);
        let seed = hash(&[&job, b"a"]);
        with_temporary_residues(work, |work| {
            self.expand_a(seed, a, work)?;
            self.c0_coefficients(&job, pending.0, a, work, |i, x| b[i] = x)
        })?;
        let key = [&*b, &*a];
        let commitment = self.hashes.transport_key(ring, key)?;
        emit(C0Evidence {
            owner,
            key,
            secret: pending.0,
            commitment,
        })?;
        pending.0 = &mut [];
        Ok(C0 {
            record: C0Record {
                context: self.context,
                owner,
                commitment,
            },
            seed,
            key,
        })
    }

    /// Freeze all N positions with at least H present keys before dealer
    /// draws. The caller persists and authenticates `id()` before replay.
    pub fn freeze<'b>(&'b self, recipients: &'b [Option<C0<'b>>]) -> Result<View<'b>, Error> {
        let (n, h, _) = self.profile.sizes();
        if recipients.len() != n || recipients.iter().flatten().count() < h {
            return Err(Error::InvalidMembers);
        }
        let mut h = Sha256::new();
        h.update(self.context);
        for (i, slot) in recipients.iter().enumerate() {
            h.update([i as u8, u8::from(slot.is_some())]);
            if let Some(key) = slot {
                if key.record.context != self.context || usize::from(key.record.owner) != i {
                    return Err(Error::InvalidContext);
                }
                h.update(key.record.commitment);
            }
        }
        Ok(View {
            fixture: self,
            recipients,
            id: h.finalize().into(),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Route {
    Local,
    Remote,
    Placeholder,
}

pub struct View<'a> {
    fixture: &'a Fixture<'a>,
    recipients: &'a [Option<C0<'a>>],
    id: Hash,
}

impl View<'_> {
    pub fn id(&self) -> Hash {
        self.id
    }
    pub fn check(&self, pinned: Hash) -> Result<(), Error> {
        if self.id == pinned {
            Ok(())
        } else {
            Err(Error::InvalidContext)
        }
    }
    pub fn links(&self) -> usize {
        2 * L * self.recipients.len()
    }
    pub fn route(&self, dealer: u8, recipient: u8) -> Result<Route, Error> {
        if !matches!(self.recipients.get(usize::from(dealer)), Some(Some(_))) {
            return Err(Error::InvalidMembers);
        }
        let key = self
            .recipients
            .get(usize::from(recipient))
            .ok_or(Error::InvalidMembers)?;
        Ok(if dealer == recipient {
            Route::Local
        } else if key.is_some() {
            Route::Remote
        } else {
            Route::Placeholder
        })
    }
}
