// SPDX-License-Identifier: LGPL-3.0-only
// Same-level key switching: fhe.rs e454a38, lbfv/keys/relinearization_key.rs.

use super::{
    Ciphertext, Commitments, CommitteeKey, Family, Profile, Publication, Setup, Signals,
    client::WORDS,
    key::{parse, unpack},
    profile::{L, N},
};
use crate::{CiphertextProduct, Error};
use plico_math::rns::{Modulus, Ntt, PolyError, with_temporary_residues};
use sha3::{Digest, Keccak256};

const W: usize = Setup::WORDS;
// At depth three a binary expression has at most eight sums and seven products.
const MAX: usize = (2 << Profile::DEPTH) - 1;

/// Authenticated support and per-coefficient bound for nonnegative integers.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Bounds {
    pub width: usize,
    pub maximum: u64,
}

impl Bounds {
    fn check(self) -> Result<Self, Error> {
        if !(1..=N).contains(&self.width) || self.maximum >= Profile::PLAINTEXT {
            return Err(Error::PlaintextRange);
        }
        Ok(self)
    }
}

/// Metadata authenticates the sender and all application selection fields.
/// `None` includes this occurrence in the transcript but skips arithmetic.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Occurrence {
    pub metadata: [u8; 32],
    pub group: Option<u8>,
    pub bounds: Bounds,
}

/// Fixed by the verified program. Each selected input enters exactly one
/// fresh sum. Products name earlier nodes, numbering sums first. The last
/// node is the complete output. Adding a product is not an instruction.
#[derive(Clone, Copy)]
pub struct Program<'a> {
    pub image: [u8; 32],
    pub parameters: [u8; 32],
    pub verifiers: [[u8; 32]; 2],
    pub inputs: &'a [Occurrence],
    pub sums: u8,
    pub products: &'a [[u8; 2]],
}

pub struct Plan<'a> {
    program: Program<'a>,
    nodes: usize,
}

impl<'a> Program<'a> {
    /// Validate every bound before hashing or expanding an input. An operand
    /// of lower depth fits the monotone allowance at the larger depth.
    pub fn validate(self) -> Result<Plan<'a>, Error> {
        let sums = usize::from(self.sums);
        let nodes = sums + self.products.len();
        if sums == 0 || nodes > MAX || self.inputs.is_empty() {
            return Err(Error::InvalidContext);
        }
        let mut count = [0usize; MAX];
        let mut bound = [Bounds::default(); MAX];
        let mut depth = [0u8; MAX];
        for input in self.inputs {
            let b = input.bounds.check()?;
            if let Some(group) = input.group {
                let i = usize::from(group);
                if i >= sums {
                    return Err(Error::InvalidContext);
                }
                count[i] += 1;
                if count[i] > Profile::FAN_IN {
                    return Err(Error::NoiseBudget);
                }
                // Both addends and both factors below have already passed
                // check(): each product bound is at most 16384·65536².
                bound[i] = Bounds {
                    width: bound[i].width.max(b.width),
                    maximum: bound[i].maximum + b.maximum,
                }
                .check()?;
            }
        }
        if count[..sums].contains(&0) {
            return Err(Error::InvalidContext);
        }
        let mut used = [false; MAX];
        for (i, pair) in self.products.iter().enumerate() {
            let dst = sums + i;
            let [x, y] = pair.map(usize::from);
            if x >= dst || y >= dst {
                return Err(Error::InvalidContext);
            }
            used[x] = true;
            used[y] = true;
            depth[dst] = 1 + depth[x].max(depth[y]);
            if depth[dst] > Profile::DEPTH {
                return Err(Error::NoiseBudget);
            }
            let (a, b) = (bound[x], bound[y]);
            bound[dst] = Bounds {
                width: a.width + b.width - 1,
                maximum: a.width.min(b.width) as u64 * a.maximum * b.maximum,
            }
            .check()?;
        }
        if used[..nodes - 1].contains(&false) {
            return Err(Error::InvalidContext);
        }
        if bound[nodes - 1].width > Profile::WIDTH {
            return Err(Error::PlaintextRange);
        }
        Ok(Plan {
            program: self,
            nodes,
        })
    }
}

/// Values authenticated by the application for one occurrence. `constrained`
/// comes from the application relation; `signals` from encryption verification.
#[derive(Clone, Copy)]
pub struct ProofInput<'a> {
    pub publication: Publication<'a>,
    pub image: [u8; 32],
    pub parameters: [u8; 32],
    pub verifiers: [[u8; 32]; 2],
    pub index: usize,
    pub occurrence: Occurrence,
    pub signals: Signals,
    pub constrained: [u8; 32],
}

/// A conditional guest result. A receipt and an application verdict are
/// required separately. The transcript is a Plico binding, not a contract ABI.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ResultBinding {
    pub root: [u8; 32],
    pub output: Ciphertext,
}

pub struct Admission([u8; 32]);

impl Admission {
    pub fn matches(&self, result: &ResultBinding) -> bool {
        self.0 == result.root
    }
}

/// First-pass records remain borrowed and cannot be changed under the root.
pub struct Run<'a> {
    plan: &'a Plan<'a>,
    pub(super) hashes: &'a Commitments,
    pub(super) key: &'a CommitteeKey<'a>,
    records: &'a [Ciphertext],
    pub(super) root: [u8; 32],
}

impl Publication<'_> {
    pub(super) fn bind(&self, h: &mut Keccak256) {
        let s = self.session;
        let r = s.request;
        h.update(Profile::STATEMENT);
        h.update(s.profile.id());
        h.update(r.chain);
        h.update(r.contract);
        h.update(r.id);
        h.update(r.committee);
        h.update(s.roster);
        h.update(self.envelope.0);
    }
}

impl Plan<'_> {
    /// Read exactly the ordered stream defined by the program. The reader
    /// reports the full record length. Supply a buffer at least as large as
    /// a ciphertext and the largest rejected entry allowed by the application.
    /// An incomplete read always fails. A malformed entry can only be skipped:
    /// bind its digest and a rejection tag without a mathematical commitment.
    pub fn inspect<'a>(
        &'a self,
        hashes: &'a Commitments,
        key: &'a CommitteeKey<'a>,
        records: &'a mut [Ciphertext],
        words: &mut [u64],
        buffer: &mut [u8],
        mut read: impl FnMut(usize, &mut [u8]) -> Result<usize, Error>,
    ) -> Result<Run<'a>, Error> {
        let p = self.program;
        if records.len() != p.inputs.len()
            || words.len() != WORDS
            || buffer.len() < Ciphertext::BYTES
        {
            return Err(PolyError::WrongLength.into());
        }
        let mut h = Keccak256::new();
        h.update(b"plico/program/v1");
        key.publication().bind(&mut h);
        h.update(p.image);
        h.update(p.parameters);
        for id in p.verifiers {
            h.update(id);
        }
        h.update([p.sums, p.products.len() as u8]);
        for pair in p.products {
            h.update(pair);
        }
        h.update((records.len() as u64).to_le_bytes());
        for (i, (record, input)) in records.iter_mut().zip(p.inputs).enumerate() {
            let len = read(i, buffer)?;
            let bytes = buffer.get(..len).ok_or(PolyError::WrongLength)?;
            h.update(input.metadata);
            h.update([input.group.unwrap_or(255)]);
            h.update((input.bounds.width as u64).to_le_bytes());
            h.update(input.bounds.maximum.to_le_bytes());
            match hashes.inspect(bytes, words) {
                Ok(ct) => {
                    *record = ct;
                    h.update([1]);
                    h.update(ct.digest);
                    h.update(ct.commitment);
                }
                Err(
                    Error::InvalidContext
                    | Error::Arithmetic(PolyError::WrongLength | PolyError::NonCanonicalResidue),
                ) if input.group.is_none() => {
                    *record = Ciphertext {
                        digest: Keccak256::digest(bytes).into(),
                        commitment: [0; 32],
                    };
                    h.update([0]);
                    h.update(record.digest);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(Run {
            plan: self,
            hashes,
            key,
            records,
            root: h.finalize().into(),
        })
    }
}

impl Run<'_> {
    /// Call on the application's own stream. `verify` verifies both proofs,
    /// signatures, sender and duplicate policy. Propagate its rejection or
    /// unavailable verdict distinctly from a mismatch of verified values.
    pub fn admit<'a>(
        &self,
        mut verify: impl FnMut(usize) -> Result<ProofInput<'a>, Error>,
    ) -> Result<Admission, Error> {
        let p = self.plan.program;
        for (i, occurrence) in p.inputs.iter().enumerate() {
            if occurrence.group.is_none() {
                continue;
            }
            let proof = verify(i)?;
            self.key.check(proof.publication)?;
            if proof.index != i
                || proof.occurrence != *occurrence
                || proof.image != p.image
                || proof.parameters != p.parameters
                || proof.verifiers != p.verifiers
                || proof.signals.key != self.key.rows()[0]
                || proof.signals.ciphertext != self.records[i]
                || proof.signals.k1 != proof.constrained
            {
                return Err(Error::InvalidShare);
            }
        }
        Ok(Admission(self.root))
    }
}

/// One full-level tensor plan. The checked run supplies both key families.
pub struct Evaluator<'a> {
    setup: &'a Setup<'a>,
    tensor: CiphertextProduct<'a>,
}

impl Setup<'_> {
    pub fn product_table_words(&self, aux: Ntt<'_>) -> Result<usize, Error> {
        Ok(CiphertextProduct::table_words(&self.transform, aux)?)
    }
    pub fn evaluator<'a>(
        &'a self,
        aux: Ntt<'a>,
        table: &'a mut [u64],
    ) -> Result<Evaluator<'a>, Error> {
        let t = Modulus::new(Profile::PLAINTEXT).unwrap();
        Ok(Evaluator {
            setup: self,
            tensor: CiphertextProduct::new(&self.transform, aux, &t, table)?,
        })
    }
}

impl Evaluator<'_> {
    pub fn scratch_words(&self, plan: &Plan<'_>) -> Result<usize, Error> {
        let extra = if plan.program.products.is_empty() {
            WORDS
        } else {
            3 * W + self.tensor.scratch_words()
        };
        (plan.nodes * WORDS)
            .checked_add(extra)
            .filter(|&n| n <= isize::MAX as usize / 8)
            .ok_or(PolyError::CapacityExceeded.into())
    }

    /// Re-read selected bytes in order, then evaluate the checked program.
    /// Only the final two components are serialized. All scratch is cleared;
    /// the caller discards the public byte buffer on failure.
    pub fn evaluate(
        &self,
        run: &Run<'_>,
        scratch: &mut [u64],
        buffer: &mut [u8],
        mut read: impl FnMut(usize, &mut [u8]) -> Result<usize, Error>,
    ) -> Result<ResultBinding, Error> {
        if scratch.len() < self.scratch_words(run.plan)? || buffer.len() != Ciphertext::BYTES {
            return Err(PolyError::WrongLength.into());
        }
        let p = run.plan.program;
        let ring = self.setup.transform.ring();
        with_temporary_residues(scratch, |work| {
            let (nodes, work) = work.split_at_mut(run.plan.nodes * WORDS);
            nodes.fill(0);
            for (i, input) in p.inputs.iter().enumerate() {
                let Some(group) = input.group else { continue };
                if read(i, buffer)? != buffer.len()
                    || <[u8; 32]>::from(Keccak256::digest(&*buffer)) != run.records[i].digest
                {
                    return Err(Error::InvalidShare);
                }
                Ciphertext::decode(buffer, &mut work[..WORDS])?;
                let sum = &mut nodes[usize::from(group) * WORDS..][..WORDS];
                for (a, b) in sum.chunks_exact_mut(W).zip(work.chunks_exact(W)) {
                    ring.import_coeffs_mut(a)?
                        .try_add_assign(&ring.import_coeffs(b)?)?;
                }
            }
            for (i, pair) in p.products.iter().enumerate() {
                let (prior, next) = nodes.split_at_mut((usize::from(p.sums) + i) * WORDS);
                let [a, b] = pair.map(|idx| &prior[usize::from(idx) * WORDS..][..WORDS]);
                let (tensor, work) = work.split_at_mut(3 * W);
                self.tensor.multiply(
                    [&ring.import_coeffs(&a[..W])?, &ring.import_coeffs(&a[W..])?],
                    [&ring.import_coeffs(&b[..W])?, &ring.import_coeffs(&b[W..])?],
                    tensor,
                    work,
                )?;
                self.relinearize(run.key, tensor, &mut next[..WORDS], work)?;
            }
            let output = Ciphertext::write(run.hashes, &nodes[nodes.len() - WORDS..], buffer)?;
            Ok(ResultBinding {
                root: run.root,
                output,
            })
        })
    }

    fn relinearize(
        &self,
        key: &CommitteeKey<'_>,
        tensor: &[u64],
        out: &mut [u64],
        work: &mut [u64],
    ) -> Result<(), Error> {
        let [d0, d2, b] = parse(key.encoded())?;
        out.copy_from_slice(&tensor[..WORDS]);
        let (c0, c1) = out.split_at_mut(W);
        let c2 = &tensor[WORDS..];
        let (v, work) = work.split_at_mut(W);
        v.fill(0);
        // v = Σ digit_i(c₂)·b_i. The second decomposition uses the
        // canonical residues of v, independently of the digits of c₂.
        self.accumulate(c2, Some(b), v, work)?;
        self.accumulate(v, Some(d0), c0, work)?;
        self.accumulate(v, None, c1, work)?;
        self.accumulate(c2, Some(d2), c1, work)
    }

    fn accumulate(
        &self,
        input: &[u64],
        rows: Option<[&[u8]; L]>,
        sum: &mut [u64],
        work: &mut [u64],
    ) -> Result<(), Error> {
        let ring = self.setup.transform.ring();
        let (left, right) = work[..2 * W].split_at_mut(W);
        let mut acc = ring.import_coeffs_mut(sum)?;
        for (i, digits) in input.chunks_exact(N).enumerate() {
            self.setup.transform.with_temporary_product(
                left,
                right,
                |a, b| {
                    for (limb, q) in a.chunks_exact_mut(N).zip(ring.moduli()) {
                        for (dst, &x) in limb.iter_mut().zip(digits) {
                            *dst = q.reduce(u128::from(x)).into_u64();
                        }
                    }
                    if let Some(rows) = rows {
                        unpack::<53>(rows[i], b)
                    } else {
                        let _ = self.setup.row(Family::Urs, i, b)?;
                    }
                    Ok::<_, Error>(())
                },
                |product| Ok(acc.try_add_assign(product)?),
            )?;
        }
        Ok(())
    }
}
