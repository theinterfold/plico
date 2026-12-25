// SPDX-License-Identifier: LGPL-3.0-only

use super::{Component, Contribution, Fixture, Hash, L, Link, N, Route, View, W, small};
use crate::{
    Error,
    encryption::ShareId,
    sampling::Purpose,
    sharing::Sharing,
    v1::{
        Basis, CommitteeKey, Packing, Publication, Session, encode_words,
        key::{pack, write_envelope},
    },
};
use plico_math::rns::{PolyError, with_temporary_residues};
use sha2::{Digest, Sha256};

/// One verified public fixture roster. Original IDs determine every fold.
pub struct Accepted<'a> {
    view: &'a View<'a>,
    dealers: &'a [Contribution<'a>],
    session: Session<'a>,
    id: Hash,
}

impl View<'_> {
    /// Verify the signed document and proof joins for every named dealer.
    /// The callback owns authentication, including the frozen recipient view.
    pub fn accept<'a>(
        &'a self,
        session: Session<'a>,
        dealers: &'a [Contribution<'a>],
        mut verify: impl FnMut(u8, Hash) -> Result<(), Error>,
    ) -> Result<Accepted<'a>, Error> {
        if session.profile != self.fixture.profile
            || session.request != self.fixture.request
            || dealers.len() != session.roster.len()
        {
            return Err(Error::InvalidContext);
        }
        let mut h = Sha256::new();
        h.update(self.id);
        for &id in session.roster {
            let record = dealers
                .iter()
                .find(|r| r.dealer == id)
                .ok_or(Error::InvalidMembers)?;
            self.check(record.view)?;
            verify(id, record.document)?;
            h.update([id]);
            h.update(record.document);
        }
        Ok(Accepted {
            view: self,
            dealers,
            session,
            id: h.finalize().into(),
        })
    }
}

/// Publication candidate, still subject to external proof and publication checks.
pub struct Candidate<'a> {
    accepted: &'a Accepted<'a>,
    publication: Publication<'a>,
    rows: [Hash; 3 * L],
}

impl Accepted<'_> {
    /// Digest of the frozen recipient view and the H contributions in committee order.
    pub fn id(&self) -> Hash {
        self.id
    }

    fn ordered(&self) -> impl Iterator<Item = &Contribution<'_>> {
        // The exact roster and length check in accept guarantees one match.
        self.session
            .roster
            .iter()
            .map(|&id| self.dealers.iter().find(|d| d.dealer == id).unwrap())
    }

    /// Read one authenticated row into the provided polynomial at a time.
    /// Supply at least [`Fixture::AGGREGATE_WORDS`] scratch words.
    /// The caller discards the entire envelope if any read or check fails.
    pub fn aggregate<'a>(
        &'a self,
        envelope: &mut [u8],
        scratch: &mut [u64],
        mut read: impl FnMut(u8, Component, usize, &mut [u64]) -> Result<(), Error>,
    ) -> Result<Candidate<'a>, Error> {
        if scratch.len() < Fixture::AGGREGATE_WORDS {
            return Err(PolyError::WrongLength.into());
        }
        let f = self.view.fixture;
        let ring = f.profile.threshold();
        with_temporary_residues(scratch, |work| {
            let (total, row) = work[..Fixture::AGGREGATE_WORDS].split_at_mut(W);
            write_envelope(envelope, |family, i, out| {
                let component = Component::ORDER[family];
                total.fill(0);
                let mut sum = ring.import_coeffs_mut(total)?;
                for d in self.ordered() {
                    row.fill(u64::MAX);
                    read(d.dealer, component, i, row)?;
                    if f.row_commitment(component, i, row)? != d.row(component, i)? {
                        return Err(Error::InvalidShare);
                    }
                    sum.try_add_assign(&ring.import_coeffs(row)?)?;
                }
                pack::<53>(sum.residues().iter().copied(), out);
                Ok(())
            })?;
            let checked = f.hashes.key_hashes(f.setup, envelope, work)?;
            let mut rows = [[0; 32]; 3 * L];
            rows[..2 * L].copy_from_slice(&checked.switching);
            rows[2 * L..].copy_from_slice(&checked.rows.map(|r| r.0));
            Ok(Candidate {
                accepted: self,
                rows,
                publication: Publication {
                    session: self.session,
                    envelope: checked.envelope,
                },
            })
        })
    }
}

/// C4 material for exactly one recipient, including a single noise slot.
/// The consumer clears any copies and separately authenticates these anchors.
pub struct Recovered<'a> {
    pub member: u8,
    pub roster: Hash,
    pub key: &'a [u64],
    pub noise: &'a [u64],
    pub anchors: [(Sharing, Hash); 2],
}

/// Original party and the saved public-fixture C0 secret. The caller
/// retains the secret and clears it after recovery.
pub struct Recipient<'a> {
    pub member: u8,
    pub secret: &'a [i64],
}

/// One verified row for the C4 witness. Clear all staged copies on error.
pub struct RecoveredRow<'a> {
    pub id: ShareId,
    pub link: Link,
    pub message: &'a [u64],
}

impl RecoveredRow<'_> {
    /// C4 reverses the complete polynomial, then packs four shifted
    /// native residues per field. The 240-bit integer is already canonical.
    /// The callback owns and clears each big-endian carrier it receives.
    pub fn carriers(&self, mut emit: impl FnMut(Hash) -> Result<(), Error>) -> Result<(), Error> {
        Packing::new(53).for_each(self.message.iter().rev().copied().map(i128::from), |word| {
            emit(encode_words(&word.0))
        })
    }
}

impl<'a> Candidate<'a> {
    /// Output commitment for the exact aggregate. D0 and D2 use separate
    /// positions in the RLK fold; each B entry includes the matching CRS row.
    pub fn row(&self, component: Component, index: usize) -> Result<Hash, Error> {
        Ok(self.rows[component.position(index)?])
    }
    pub fn publication(&self) -> Publication<'a> {
        self.publication
    }

    /// Local rows have n words. Other accepted senders supply 4n transport
    /// words. An outside recipient can hold a point without opening authority.
    /// Supply at least [`Fixture::recovery_words`] scratch words.
    pub fn recover<R>(
        &self,
        key: &CommitteeKey<'_>,
        recipient: Recipient<'_>,
        scratch: &mut [u64],
        mut read: impl FnMut(ShareId, &mut [u64]) -> Result<(), Error>,
        mut stage: impl FnMut(RecoveredRow<'_>) -> Result<(), Error>,
        consume: impl FnOnce(Recovered<'_>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        key.check(self.publication)?;
        let view = self.accepted.view;
        let f = view.fixture;
        let Recipient { member, secret } = recipient;
        let Some(Some(local)) = view.recipients.get(usize::from(member)) else {
            return Err(Error::InvalidMembers);
        };
        if secret.len() != N {
            return Err(Error::InvalidMembers);
        }
        if scratch.len() < f.recovery_words() {
            return Err(PolyError::WrongLength.into());
        }
        let job = f.c0_job(member);
        let ring = f.profile.threshold();
        let transport = f.profile.transport();
        with_temporary_residues(scratch, |work| {
            if local.seed != super::hash(&[&job, b"a"]) {
                return Err(Error::InvalidShare);
            }
            let mut matching = true;
            f.c0_coefficients(&job, secret, local.key[1], work, |i, x| {
                matching &= x == local.key[0][i]
            })?;
            if !matching {
                return Err(Error::InvalidShare);
            }
            let (key, work) = work.split_at_mut(W);
            let (noise, work) = work.split_at_mut(W);
            let (sk, work) = work.split_at_mut(2 * N);
            let (ct, work) = work.split_at_mut(4 * N);
            let (message, work) = work.split_at_mut(N);
            for (j, &x) in secret.iter().enumerate() {
                if x != small(&job, Purpose::Secret, j, super::draw)? {
                    return Err(Error::InvalidShare);
                }
                for (i, q) in transport.moduli().iter().enumerate() {
                    sk[i * N + j] = (x + i64::from(x < 0) * q.value() as i64) as u64;
                }
            }
            let sk = transport.import_coeffs(sk)?;
            let mut anchors = [(Sharing::Key, [0; 32]), (Sharing::Noise(0), [0; 32])];
            for (lane, total) in [&mut *key, &mut *noise].into_iter().enumerate() {
                total.fill(0);
                for d in self.accepted.ordered() {
                    let route = view.route(d.dealer, member)?;
                    for (i, q) in ring.moduli().iter().enumerate() {
                        let id = ShareId {
                            dealer: d.dealer,
                            recipient: member,
                            limb: i as u8,
                            kind: anchors[lane].0,
                        };
                        let link = d.link(id)?;
                        let check = |m: &[u64]| {
                            f.hashes
                                .share_root(f.committee, member, i as u8, m, f.chunk())
                                == Ok(link.root)
                        };
                        match (route, link.ciphertext) {
                            (Route::Local, None) => {
                                message.fill(u64::MAX);
                                read(id, message)?;
                                if !check(message) {
                                    return Err(Error::InvalidShare);
                                }
                            }
                            (Route::Remote, Some(expected)) => {
                                ct.fill(u64::MAX);
                                read(id, ct)?;
                                let (a, b) = ct.split_at(2 * N);
                                let actual = f.hashes.ciphertext(
                                    Basis::Transport,
                                    [&transport.import_coeffs(a)?, &transport.import_coeffs(b)?],
                                )?;
                                if actual != expected {
                                    return Err(Error::InvalidShare);
                                }
                                f.tx.decrypt(
                                    id,
                                    ct,
                                    &sk,
                                    message,
                                    &mut work[..f.tx.decrypt_words()],
                                    |actual, m| actual == id && check(m),
                                )?;
                            }
                            _ => return Err(Error::InvalidShare),
                        }
                        stage(RecoveredRow { id, link, message })?;
                        for (dst, &x) in total[i * N..][..N].iter_mut().zip(message.iter()) {
                            // Both terms are canonical, so their sum is below 2q.
                            *dst = q.reduce(u128::from(*dst + x)).into_u64();
                        }
                    }
                }
                anchors[lane].1 = f.hashes.aggregate(&ring.import_coeffs(total)?)?;
            }
            consume(Recovered {
                member,
                roster: self.accepted.id,
                key,
                noise,
                anchors,
            })
        })
    }
}
