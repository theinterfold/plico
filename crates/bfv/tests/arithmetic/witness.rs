// SPDX-License-Identifier: LGPL-3.0-only

use super::fixtures::{Basis, primes};
use allocation_counter::measure;
use plico_bfv::{
    Error,
    decryption::Decryption,
    encryption::{Evidence, Row, ShareId, Transport},
    opening::Slot,
    sampling::{Purpose, sample},
    sharing::{Committee, Sharing},
    v1::{Basis as Context, Commitments, Output, Profile},
};
use sha2::{Digest, Sha256};
use std::{fmt::Write, hint::black_box};
use zeroize::Zeroize;

const PROFILE: Profile = Profile::Small;
const WIDTH: usize = Profile::WIDTH;

pub(super) fn measure_rows(observed: &mut String) {
    let (members, h, k) = PROFILE.sizes();
    let coordinates: Vec<_> = (1..=members as u8).collect();
    let ring = PROFILE.threshold();
    let n = ring.degree();
    let group = Committee::new(ring, &coordinates, h, k).unwrap();
    let qs: Vec<_> = PROFILE
        .transport()
        .moduli()
        .iter()
        .map(|q| q.value())
        .collect();
    let mut dkg = Basis::new(n, &qs);
    let mut aux = Basis::new(n, &primes(n, 62, 2));
    let (dkg, aux) = (dkg.transform(), aux.transform());
    let hashes = Commitments::default();
    let tx = Transport::new(group, &dkg, &ring.moduli()[0], &aux, Profile::ERROR).unwrap();
    let dec = Decryption::new(group, &aux, WIDTH).unwrap();
    c3(observed, group, &tx, &hashes);
    c6(observed, &dec, &hashes);
}

fn c3(observed: &mut String, group: Committee<'_>, tx: &Transport<'_>, hashes: &Commitments) {
    let ring = PROFILE.transport();
    let n = ring.degree();
    let keys = [1, -1].map(|sign| {
        let mut v = vec![0; ring.residue_count()];
        for (row, q) in v.chunks_exact_mut(n).zip(ring.moduli()) {
            row[0] = sign * (q.value() / 2) as i64;
        }
        v
    });
    let key = keys.each_ref().map(Vec::as_slice);
    let pin = hashes.transport_key(ring, key).unwrap();
    let mut table = vec![91; tx.key_words().unwrap()];
    let mut work = vec![92; tx.scratch_words()];
    let (mut u, mut e0, mut e1) = (vec![0; n], vec![0; n], vec![0; n]);
    let mut message = vec![0; n];
    for cancel in [false, true] {
        table.fill(91);
        work.fill(92);
        let session = [1 + u8::from(cancel); 32];
        let (mut authenticated, mut delivered) = (0, 0);
        let mut prepared = false;
        let count = measure(|| {
            let result = tx.with_key(
                session,
                0,
                key,
                &mut table,
                |s, to, k| {
                    prepared = s == session && to == 0 && hashes.transport_key(ring, k) == Ok(pin);
                    prepared
                },
                |pk| {
                    for (i, q) in PROFILE.threshold().moduli().iter().enumerate() {
                        let id = ShareId {
                            dealer: 18,
                            recipient: 0,
                            limb: i as u8,
                            kind: Sharing::Key,
                        };
                        let job =
                            Sha256::digest([session[0], id.dealer, id.recipient, id.limb]).into();
                        // Public per-row stream. Each coefficient gets three distinct draw IDs.
                        for j in 0..n {
                            message[j] = q.value() - 1 - j as u64;
                            let coin = |purpose: Purpose<1>| {
                                sample(&job, purpose, j as u32, |label, out| {
                                    out[0] = u64::from_le_bytes(
                                        Sha256::digest(label)[..8].try_into().unwrap(),
                                    );
                                    true
                                })
                                .unwrap()
                                .offset()[0] as i64
                            };
                            u[j] = coin(Purpose::Ephemeral) - 1;
                            e0[j] = coin(Purpose::Error(0, 20)) as i8 - 20;
                            e1[j] = coin(Purpose::Error(1, 20)) as i8 - 20;
                        }
                        let root = hashes.share_root(group, 0, id.limb, &message, 2048)?;
                        let row = Row {
                            id,
                            level: 0,
                            key,
                            message: &message,
                            u: &u,
                            e0: &e0,
                            e1: &e1,
                        };
                        pk.encrypt(
                            session,
                            &row,
                            &mut work,
                            |r| {
                                authenticated += 1;
                                r.id == id
                                    && r.key == key
                                    && hashes.share_root(group, 0, r.id.limb, r.message, 2048)
                                        == Ok(root)
                            },
                            |ev| {
                                check_row(&row, &ev);
                                let (a, b) = ev.ciphertext.split_at(ring.residue_count());
                                black_box(hashes.ciphertext(
                                    Context::Transport,
                                    [&ring.import_coeffs(a)?, &ring.import_coeffs(b)?],
                                )?);
                                delivered += 1;
                                if cancel && i == 5 {
                                    return Err(Error::Unavailable);
                                }
                                Ok(())
                            },
                        )?;
                        assert!(work.iter().all(|&x| x == 0));
                    }
                    Ok(())
                },
            );
            assert_eq!(
                result,
                if cancel {
                    Err(Error::Unavailable)
                } else {
                    Ok(())
                }
            );
            message.as_mut_slice().zeroize();
            u.as_mut_slice().zeroize();
            e0.as_mut_slice().zeroize();
            e1.as_mut_slice().zeroize();
        });
        assert!(prepared);
        assert_eq!((authenticated, delivered), (6, 6));
        assert!(table.iter().chain(&work).all(|&x| x == 0));
        let path = if cancel { "cancel" } else { "pass" };
        writeln!(observed, "small-c3-{path}.requests {}", count.count_total).unwrap();
    }
    writeln!(observed, "small-c3.scratch-bytes {}", work.len() * 8).unwrap();
    writeln!(observed, "small-c3.key-bytes {}", table.len() * 8).unwrap();
}

fn check_row(row: &Row<'_>, ev: &Evidence<'_>) {
    // Constant keys make each product a scalar times u. Check the carry,
    // leg, centered lift and quotient sign independently at every position.
    let t = i128::from(PROFILE.threshold().moduli()[0].value());
    let d = PROFILE.transport();
    let scale = d
        .moduli()
        .iter()
        .map(|q| i128::from(q.value()))
        .product::<i128>()
        % t;
    let n = d.degree();
    assert_eq!((ev.k1.len(), ev.z.len()), (n, n));
    for (j, &msg) in row.message.iter().enumerate() {
        let digit = i128::from(ev.k1[j]);
        assert!(digit < t);
        assert_eq!(digit + t * i128::from(ev.z[j]), scale * i128::from(msg));
    }
    let mut quotients = ev.quotients();
    for (leg, err) in [row.e0, row.e1].into_iter().enumerate() {
        for (i, q) in d.moduli().iter().enumerate() {
            let q = i128::from(q.value());
            let inv = [1520638158375659_i128, 12755536391619882][i];
            assert_eq!((t * inv + 1) % q, 0);
            for (j, &e) in err.iter().enumerate() {
                let digit = i128::from(ev.k1[j]);
                let x = i128::from(row.key[leg][i * n]) * i128::from(row.u[j])
                    + i128::from(e)
                    + if leg == 0 { inv * digit } else { 0 };
                let c = i128::from(ev.ciphertext[(2 * leg + i) * n + j]);
                assert_eq!(
                    x + q * i128::from(quotients.next().unwrap()),
                    if c > q / 2 { c - q } else { c }
                );
            }
        }
    }
    assert_eq!(quotients.len(), 0);
}

fn digest(rows: &[&[u64]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for row in rows {
        for x in *row {
            h.update(x.to_le_bytes());
        }
    }
    h.finalize().into()
}

fn c6(observed: &mut String, dec: &Decryption<'_>, hashes: &Commitments) {
    let ring = PROFILE.threshold();
    let n = ring.degree();
    let dense: Vec<_> = ring
        .moduli()
        .iter()
        .flat_map(|q| std::iter::repeat_n(q.value() / 2, n))
        .collect();
    let c0 = vec![1; dense.len()];
    let sk = ring.import_coeffs(&dense).unwrap();
    let ct = [&c0, &dense].map(|v| ring.import_coeffs(v).unwrap());
    let mut work = vec![93; dec.scratch_words()];
    for cancel in [false, true] {
        work.fill(93);
        let tag = 3 + u8::from(cancel);
        let slot = Slot {
            member: 0,
            index: 0,
            key: [tag; 32],
        };
        let mut noise = vec![u64::from(tag); dense.len()];
        // The synthetic application supplies these records before admission.
        let anchors = [
            (Sharing::Key, hashes.aggregate(&sk).unwrap()),
            (
                Sharing::Noise(0),
                hashes
                    .aggregate(&ring.import_coeffs(&noise).unwrap())
                    .unwrap(),
            ),
        ];
        let record = Output {
            key: slot.key,
            target: [tag + 2; 32],
            digest: digest(&[&c0, &dense]),
            commitment: hashes
                .ciphertext(Context::Threshold, [&ct[0], &ct[1]])
                .unwrap(),
            width: WIDTH,
        };
        let mut reserved = false;
        let mut delivered = false;
        let count = measure(|| {
            let sk = ring.import_coeffs(&dense).unwrap();
            let ct = [&c0, &dense].map(|v| ring.import_coeffs(v).unwrap());
            let output = hashes
                .check_output(record, [&ct[0], &ct[1]], |rows| Ok(digest(&rows)))
                .unwrap();
            let shares = hashes
                .check_aggregates(slot, &sk, &mut noise, |s, a| s == slot && a == anchors)
                .unwrap();
            let result = dec.open_checked(
                shares,
                &output,
                &mut work,
                |s, r| s == slot && r == record && !std::mem::replace(&mut reserved, true),
                |ev| {
                    // j+1 positive and n−1−j wrapped terms. A 64-bit truncation
                    // of the signed quotient fails at the dense endpoints.
                    let mut r = ev.quotients();
                    for (i, q) in ring.moduli().iter().enumerate() {
                        let q = i128::from(q.value());
                        for (j, d) in ev.share().centered_limb(i)?.enumerate() {
                            let x = (2 * j as i128 + 2 - n as i128) * (q / 2).pow(2)
                                + 1
                                + i128::from(tag);
                            assert_eq!(x + q * r.next().unwrap(), i128::from(d));
                        }
                    }
                    assert_eq!(r.len(), 0);
                    black_box(digest(&[ev.share().residues()]));
                    black_box(hashes.decryption_share(ring, WIDTH, ev.prefix())?);
                    delivered = true;
                    if cancel {
                        return Err(Error::Unavailable);
                    }
                    Ok(())
                },
            );
            assert_eq!(
                result,
                if cancel {
                    Err(Error::Unavailable)
                } else {
                    Ok(())
                }
            );
        });
        assert!(reserved && delivered);
        assert!(work.iter().chain(&noise).all(|&x| x == 0));
        let path = if cancel { "cancel" } else { "open" };
        writeln!(observed, "small-c6-{path}.requests {}", count.count_total).unwrap();
    }
    writeln!(observed, "small-c6.scratch-bytes {}", work.len() * 8).unwrap();
}
