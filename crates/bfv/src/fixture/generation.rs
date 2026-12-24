// SPDX-License-Identifier: LGPL-3.0-only
// Row identities and SAFE layouts: Interfold 08b4dab, crates/zk/witness.

use super::{Fixture, Hash, L, N, Route, View, W, draw, hash, small};
use crate::{
    Error,
    encryption::{Evidence, Row, ShareId},
    sampling::{Lift, Purpose, sample},
    sharing::Sharing,
    v1::{Basis, Family, Packing, Profile, encode},
};
use ark_bn254::Fr;
use plico_math::rns::PolyError;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

#[cfg(test)]
#[path = "../tests/draws.rs"]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Component {
    D0,
    D2,
    B,
}
impl Component {
    pub(super) const ORDER: [Self; 3] = [Self::D0, Self::D2, Self::B];

    pub(super) fn position(self, index: usize) -> Result<usize, Error> {
        if index >= L {
            return Err(Error::InvalidContext);
        }
        Ok(self as usize * L + index)
    }
}

/// One row, with the exact error and signed quotient of the centered identity.
pub struct KeyRow<'a> {
    pub component: Component,
    pub index: usize,
    pub values: &'a [u64],
    pub commitment: Hash,
    pub secret: &'a [i64],
    pub ephemeral: &'a [i64],
    pub error: &'a [i8],
    quotients: &'a [u64],
}

impl KeyRow<'_> {
    pub fn quotients(&self) -> impl ExactSizeIterator<Item = i64> + DoubleEndedIterator {
        self.quotients.iter().copied().map(u64::cast_signed)
    }
}

/// Stage each delivery. Discard all staged copies on failure. Only the
/// completed contribution may enter the accepted set.
pub enum Event<'a> {
    Key(KeyRow<'a>),
    Lift {
        index: usize,
        sample: &'a Lift<5>,
    },
    Local(ShareId, &'a [u64]),
    Encrypted {
        route: Route,
        row: &'a Row<'a>,
        evidence: Evidence<'a>,
    },
}

/// Supply `scratch_words()`, `3*n` and `2*n` elements, respectively.
pub struct DealerWork<'a> {
    pub words: &'a mut [u64],
    pub factors: &'a mut [i64],
    pub errors: &'a mut [i8],
}
impl Drop for DealerWork<'_> {
    fn drop(&mut self) {
        self.words.zeroize();
        self.factors.zeroize();
        self.errors.zeroize();
    }
}

/// C2 recipient root and, for encrypted slots, the C3 commitment.
#[derive(Clone, Copy, Default)]
pub struct Link {
    pub root: Hash,
    pub ciphertext: Option<Hash>,
}

/// Immutable record of one completed public fixture. The document digest
/// binds the whole ordered row and delivery manifest, including both secrets'
/// C2 roots and the RLK ephemeral commitment.
pub struct Contribution<'a> {
    pub(super) view: Hash,
    pub(super) dealer: u8,
    pub(super) document: Hash,
    pub(super) rows: [Hash; 3 * L],
    pub(super) links: &'a [Link],
    roots: [Hash; 2],
    ephemeral: Hash,
}

impl Contribution<'_> {
    pub fn document(&self) -> Hash {
        self.document
    }
    /// Ordered C2a and C2b constants and the common RLK ephemeral.
    pub fn constants(&self) -> [Hash; 3] {
        [self.roots[0], self.roots[1], self.ephemeral]
    }
    /// Ordered generation commitment used as an aggregation input.
    pub fn row(&self, component: Component, index: usize) -> Result<Hash, Error> {
        Ok(self.rows[component.position(index)?])
    }
    /// Ordered C2/C3 bindings. The original recipient index is retained
    /// even when the corresponding row is a proof-only placeholder.
    pub fn link(&self, id: ShareId) -> Result<Link, Error> {
        let parties = self.links.len() / (2 * L);
        let lane = match id.kind {
            Sharing::Key => 0,
            Sharing::Noise(0) => 1,
            _ => return Err(Error::InvalidShare),
        };
        if id.dealer != self.dealer
            || usize::from(id.recipient) >= parties
            || usize::from(id.limb) >= L
        {
            return Err(Error::InvalidShare);
        }
        Ok(self.links[(lane * parties + usize::from(id.recipient)) * L + usize::from(id.limb)])
    }
}

impl Fixture<'_> {
    pub(super) fn chunk(&self) -> usize {
        if self.profile.sizes().0 <= 4 {
            8192
        } else {
            2048
        }
    }

    pub(super) fn row_commitment(
        &self,
        component: Component,
        index: usize,
        words: &[u64],
    ) -> Result<Hash, Error> {
        let pk = component == Component::B;
        let kind = match component {
            Component::B => 1,
            Component::D0 => 2,
            Component::D2 => 3,
        };
        let limb_domain: &[u8] = if pk {
            b"PK_GENERATION_LIMB_V1"
        } else {
            b"RLK_GENERATION_LIMB_V1"
        };
        let row_domain = if pk { limb_domain } else { b"RLK_GENERATION" };
        let ring = self.profile.threshold();
        let poly = ring.import_coeffs(words)?;
        let packing = Basis::Threshold.packing(ring)?;
        let mut row = self
            .hashes
            .sponge(row_domain, if pk { 3 + L } else { 4 + L })?;
        if !pk {
            row.push(Fr::from(3u64))?
        }
        for x in [if pk { 2 } else { kind }, index as u64, L as u64] {
            row.push(Fr::from(x))?;
        }
        for i in 0..L {
            let mut limb = self.hashes.sponge(limb_domain, 5 + packing.count(N))?;
            for x in [1, kind, index as u64, i as u64, N as u64] {
                limb.push(Fr::from(x))?;
            }
            packing.absorb(&mut limb, poly.centered_limb(i)?.rev().map(i128::from))?;
            row.push(limb.finish()?)?;
        }
        Ok(encode(row.finish()?))
    }

    fn secret_root(&self, noise: bool, constant: &[u64]) -> Result<Hash, Error> {
        let poly = self.profile.threshold().import_coeffs(constant)?;
        let size = self.chunk();
        let limbs = if noise { L } else { 1 };
        let packing = Packing::new(if noise { 53 } else { 1 });
        let domain = b"SHARE_COMPUTATION_CHUNK";
        let mut parent = self.hashes.sponge(domain, 4 + N / size)?;
        for x in [1, u64::from(noise), N as u64, size as u64] {
            parent.push(Fr::from(x))?;
        }
        for j in 0..N / size {
            let mut leaf = self
                .hashes
                .sponge(domain, 5 + limbs * packing.count(size))?;
            for x in [0, u64::from(noise), j as u64, N as u64, size as u64] {
                leaf.push(Fr::from(x))?;
            }
            for i in 0..limbs {
                packing.absorb(
                    &mut leaf,
                    poly.centered_limb(i)?
                        .skip(j * size)
                        .take(size)
                        .rev()
                        .map(i128::from),
                )?;
            }
            parent.push(leaf.finish()?)?;
        }
        Ok(encode(parent.finish()?))
    }
}

impl View<'_> {
    /// Replay one labelled, entirely public contribution. The recipient
    /// vector affects transport coins only; the committee fixes all shares.
    /// Supply the independently saved view ID before drawing any samples.
    pub fn replay<'b>(
        &self,
        pinned: Hash,
        dealer: u8,
        work: DealerWork<'_>,
        links: &'b mut [Link],
        emit: impl FnMut(Event<'_>) -> Result<(), Error>,
    ) -> Result<Contribution<'b>, Error> {
        self.deal(pinned, dealer, work, links, |_, _| Ok(draw), emit)
    }

    // Keep acquisition private. Only the public fixture source is available
    // outside tests. A live ceremony would need an approved setup, exclusive
    // durable ownership and replay of the saved contribution without drawing.
    fn deal<'b, D: FnMut(&[u8; 64], &mut [u64]) -> bool>(
        &self,
        pinned: Hash,
        dealer: u8,
        work: DealerWork<'_>,
        links: &'b mut [Link],
        acquire: impl FnOnce(Hash, u8) -> Result<D, Error>,
        mut emit: impl FnMut(Event<'_>) -> Result<(), Error>,
    ) -> Result<Contribution<'b>, Error> {
        self.check(pinned)?;
        self.route(dealer, dealer)?;
        let f = self.fixture;
        if work.words.len() < f.scratch
            || work.factors.len() != 3 * N
            || work.errors.len() != 2 * N
            || links.len() != self.links()
        {
            return Err(PolyError::WrongLength.into());
        }
        let job = hash(&[&f.context, b"deal", &[dealer]]);
        let mut source = acquire(self.id, dealer)?;
        let (s, rest) = work.factors.split_at_mut(N);
        let (r, u) = rest.split_at_mut(N);
        for j in 0..N {
            s[j] = small(&job, Purpose::Secret, j, &mut source)?;
            r[j] = small(&job, Purpose::Ephemeral, j, &mut source)?;
        }
        let mut manifest = Sha256::new();
        manifest.update(self.id);
        manifest.update([dealer]);
        let packing = Packing::new(1);
        let mut ephemeral = f.hashes.sponge(b"RLK_GENERATION", 1 + packing.count(N))?;
        ephemeral.push(Fr::from(0u64))?;
        packing.absorb(&mut ephemeral, r.iter().rev().copied().map(i128::from))?;
        let ephemeral = encode(ephemeral.finish()?);
        manifest.update(ephemeral);
        let mut rows = [[0; 32]; 3 * L];
        let (constant, rest) = work.words.split_at_mut(W);
        let ring = f.profile.threshold();
        let (e0, e1) = work.errors.split_at_mut(N);
        for component in Component::ORDER {
            let (values, rest) = rest.split_at_mut(W);
            let (quotients, rest) = rest.split_at_mut(W);
            let m = f.threshold.operand_words();
            let (right, left) = rest[..2 * m].split_at_mut(m);
            for index in 0..L {
                let at = component.position(index)?;
                let setup = if component == Component::D0 {
                    Family::Urs
                } else {
                    Family::Crs
                };
                let public = f.setup.row(setup, index, constant)?;
                for (j, e) in e0.iter_mut().enumerate() {
                    *e = small(
                        &job,
                        Purpose::Error(at as u32, Profile::ERROR),
                        j,
                        &mut source,
                    )? as i8;
                }
                let factor = if component == Component::D2 { &*r } else { &*s };
                f.threshold.with_factor(factor, right, |factor| {
                    for (i, q) in ring.moduli().iter().enumerate() {
                        let mut j = 0;
                        factor.multiply_limb(&public, i, left, |x| {
                            // The gadget is 1 on the diagonal, 0 elsewhere.
                            // |x| ≤ n·floor(q/2); the error and gadget add ≤21.
                            let y = match component {
                                Component::B => -x,
                                Component::D0 => -x + i128::from(i == index) * i128::from(r[j]),
                                Component::D2 => x + i128::from(i == index) * i128::from(s[j]),
                            };
                            let (d, h) = q.centered_quotient(y + i128::from(e0[j]))?;
                            values[i * N + j] = (d + i64::from(d < 0) * q.value() as i64) as u64;
                            quotients[i * N + j] = i64::try_from(h)
                                .map_err(|_| PolyError::BoundExceeded)?
                                .cast_unsigned();
                            j += 1;
                            Ok(())
                        })?;
                    }
                    Ok(())
                })?;
                rows[at] = f.row_commitment(component, index, values)?;
                manifest.update(rows[at]);
                emit(Event::Key(KeyRow {
                    component,
                    index,
                    values,
                    commitment: rows[at],
                    secret: s,
                    ephemeral: r,
                    error: e0,
                    quotients,
                }))?;
            }
        }
        let parties = self.recipients.len();
        let (matrix, rest) = work.words.split_at_mut(parties * W);
        let (storage, work) = rest.split_at_mut(f.tx.key_words()?);
        let mut roots = [[0; 32]; 2];
        for (lane, kind) in [Sharing::Key, Sharing::Noise(0)].into_iter().enumerate() {
            // C3 starts only after all limbs have consumed this constant.
            let constant = &mut work[..W];
            for j in 0..N {
                if lane == 0 {
                    for (i, q) in ring.moduli().iter().enumerate() {
                        constant[i * N + j] =
                            (s[j] + i64::from(s[j] < 0) * q.value() as i64) as u64;
                    }
                } else {
                    let lift = sample(
                        &job,
                        Purpose::Smudging(0, f.profile.smudging()),
                        j as u32,
                        &mut source,
                    )?;
                    for (i, q) in ring.moduli().iter().enumerate() {
                        constant[i * N + j] = lift.residue(q);
                    }
                    emit(Event::Lift {
                        index: j,
                        sample: &lift,
                    })?;
                }
            }
            roots[lane] = f.secret_root(lane == 1, constant)?;
            manifest.update(roots[lane]);
            let poly = ring.import_coeffs(constant)?;
            for (i, limb) in matrix.chunks_exact_mut(parties * N).enumerate() {
                f.committee
                    .deal_limb(&poly, i, &job, kind, limb, &mut source)?;
            }
            constant.zeroize();
            for recipient in 0..parties {
                let route = self.route(dealer, recipient as u8)?;
                let key = self.recipients[recipient]
                    .or(self.recipients[usize::from(dealer)])
                    .ok_or(Error::InvalidMembers)?;
                let mut deliver =
                    |prepared: Option<&crate::encryption::PreparedKey<'_>>| -> Result<(), Error> {
                        for i in 0..L {
                            let message = &matrix[(i * parties + recipient) * N..][..N];
                            let id = ShareId {
                                dealer,
                                recipient: recipient as u8,
                                limb: i as u8,
                                kind,
                            };
                            let root = f.hashes.share_root(
                                f.committee,
                                id.recipient,
                                id.limb,
                                message,
                                f.chunk(),
                            )?;
                            let ciphertext = if let Some(pk) = prepared {
                                let stream = hash(&[
                                    &job,
                                    b"C3",
                                    &[id.recipient, route as u8, lane as u8, id.limb],
                                    &key.record.commitment,
                                ]);
                                for j in 0..N {
                                    u[j] = small(&stream, Purpose::Ephemeral, j, &mut source)?;
                                    e0[j] = small(
                                        &stream,
                                        Purpose::Error(0, Profile::ERROR),
                                        j,
                                        &mut source,
                                    )? as i8;
                                    e1[j] = small(
                                        &stream,
                                        Purpose::Error(1, Profile::ERROR),
                                        j,
                                        &mut source,
                                    )? as i8;
                                }
                                let row = Row {
                                    id,
                                    level: 0,
                                    key: key.key,
                                    message,
                                    u,
                                    e0,
                                    e1,
                                };
                                Some(pk.encrypt(
                                    self.id,
                                    &row,
                                    work,
                                    |actual| {
                                        actual.id == id
                                            && actual.message == message
                                            && actual.key == key.key
                                    },
                                    |evidence| {
                                        let ring = f.profile.transport();
                                        let (a, b) = evidence.ciphertext.split_at(2 * N);
                                        let ct = f.hashes.ciphertext(
                                            Basis::Transport,
                                            [&ring.import_coeffs(a)?, &ring.import_coeffs(b)?],
                                        )?;
                                        emit(Event::Encrypted {
                                            route,
                                            row: &row,
                                            evidence,
                                        })?;
                                        Ok(ct)
                                    },
                                )?)
                            } else {
                                emit(Event::Local(id, message))?;
                                None
                            };
                            links[(lane * parties + recipient) * L + i] = Link { root, ciphertext };
                            manifest.update([route as u8]);
                            manifest.update(root);
                            if let Some(ct) = ciphertext {
                                manifest.update(ct);
                            }
                        }
                        Ok(())
                    };
                if route == Route::Local {
                    deliver(None)?;
                } else {
                    f.tx.with_key(
                        self.id,
                        recipient as u8,
                        key.key,
                        storage,
                        |view, to, actual| {
                            view == self.id && usize::from(to) == recipient && actual == key.key
                        },
                        |pk| deliver(Some(pk)),
                    )?;
                }
            }
        }
        Ok(Contribution {
            view: self.id,
            dealer,
            document: manifest.finalize().into(),
            rows,
            links,
            roots,
            ephemeral,
        })
    }
}
