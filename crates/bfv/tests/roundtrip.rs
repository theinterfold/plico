// SPDX-License-Identifier: LGPL-3.0-only

#[path = "../../../testing/fixtures.rs"]
mod fixtures;
use fixtures::{Basis, degrees, modulus, primes};
use plico_bfv::{
    encryption::{Row, ShareId, Transport},
    sampling::{Purpose, sample},
    sharing::{Committee, Member, Share, Sharing},
};
use plico_math::rns::Ring;

// Public test words only. Addressing by logical draw lets us deal limbs
// backwards without moving a coefficient when another draw is rejected.
fn draw(id: &[u8; 64], words: &mut [u64]) -> bool {
    let mix = |a: u64, &b: &u8| {
        a.rotate_left(13)
            .wrapping_add(u64::from(b))
            .wrapping_mul(257)
    };
    // Mix the attempt bytes first so each retry changes even a short draw.
    let mut x = id.iter().rev().fold(0, mix);
    for w in words {
        x = mix(x, &1);
        *w = x
    }
    true
}

// For recipient i, s=Xⁱ and pk₀=−s·pk₁. Form the key by shifting
// coefficients directly so a transform error cannot cancel in key generation.
fn recipient(ring: Ring<'_>, id: u8) -> (Vec<u64>, [Vec<i64>; 2]) {
    let n = ring.degree();
    let shift = id as usize % n;
    let mut secret = vec![0; ring.residue_count()];
    let mut key = [vec![0; secret.len()], vec![0; secret.len()]];
    for (i, q) in ring.moduli().iter().enumerate() {
        secret[i * n + shift] = 1;
        for j in 0..n {
            let a = (q.value() / 2 - j as u64) as i64;
            key[1][i * n + j] = a;
            key[0][i * n + (j + shift) % n] = if j + shift >= n { a } else { -a };
        }
    }
    (secret, key)
}

pub fn roundtrip<const W: usize>(
    n: usize,
    [total, h, k]: [usize; 3],
    qs: &[u64],
    ds: &[u64],
    t: u64,
    bound: [u64; W],
) {
    let q: Vec<_> = qs.iter().copied().map(modulus).collect();
    let ring = Ring::new(n, &q).unwrap();
    let mut xs: Vec<_> = (1..=total as u8).collect();
    xs.rotate_left(k - 1);
    let group = Committee::new(ring, &xs, h, k).unwrap();
    let mut d = Basis::new(n, ds);
    let mut aux = Basis::new(n, &primes(n, 62, 2));
    let (ntt, aux, t) = (d.transform(), aux.transform(), modulus(t));
    let tx = Transport::new(group, &ntt, &t, &aux, 1).unwrap();
    let mut scratch = vec![0; tx.scratch_words()];
    let mut dealt = vec![0; total * ring.residue_count()];
    let mut received = vec![vec![0; ring.residue_count()]; total];
    for (purpose, kind) in [
        (Purpose::Secret, Sharing::Key),
        (Purpose::Smudging(1, bound), Sharing::Noise(1)),
    ] {
        let mut input = vec![0; ring.residue_count()];
        for j in 0..n {
            let lift = sample(&[0; 32], purpose, j as u32, draw).unwrap();
            for (i, m) in q.iter().enumerate() {
                input[i * n + j] = lift.residue(m)
            }
        }
        let a = ring.import_coeffs(&input).unwrap();
        for (i, limb) in dealt.chunks_exact_mut(total * n).enumerate().rev() {
            group.deal_limb(&a, i, &[0; 32], kind, limb, draw).unwrap();
        }
        for (row, &x) in xs.iter().enumerate() {
            let who = x - 1;
            let (sk, keys) = recipient(ntt.ring(), who);
            let secret = ntt.ring().import_coeffs(&sk).unwrap();
            let key = keys.each_ref().map(Vec::as_slice);
            for (i, out) in received[who as usize].chunks_exact_mut(n).enumerate() {
                let message = &dealt[(i * total + row) * n..][..n];
                if who == 0 {
                    out.copy_from_slice(message);
                    continue;
                }
                let id = ShareId {
                    dealer: 0,
                    recipient: who,
                    limb: i as u8,
                    kind,
                };
                let mut job = [0; 32];
                job[..3].copy_from_slice(&[who, i as u8, u8::from(kind == Sharing::Key)]);
                let coins = |p| {
                    (0..n)
                        .map(|j| {
                            sample::<1>(&job, p, j as u32, draw).unwrap().offset()[0] as i8 - 1
                        })
                        .collect::<Vec<_>>()
                };
                let u: Vec<_> = coins(Purpose::Ephemeral)
                    .into_iter()
                    .map(i64::from)
                    .collect();
                let send = Row {
                    id,
                    level: 0,
                    key,
                    message,
                    u: &u,
                    e0: &coins(Purpose::Error(0, 1)),
                    e1: &coins(Purpose::Error(1, 1)),
                };
                let ct = tx
                    .encrypt(
                        &send,
                        &mut scratch,
                        |r| r.id == id && r.key == key && r.message == message,
                        |w| Ok(w.ciphertext.to_vec()),
                    )
                    .unwrap();
                tx.decrypt(id, &ct, &secret, out, &mut scratch, |tag, v| {
                    tag == id && v == message
                })
                .unwrap();
                assert_eq!(out, message);
            }
        }
        // Drop the first h−k responders and reverse arrival. Recover from
        // recipient outputs only, comparing against the original sampled lift.
        let roster: Vec<_> = (0..h).map(|i| (i * total / h) as u8).collect();
        let chosen: Vec<_> = roster[h - k..]
            .iter()
            .map(|&id| Member {
                id,
                anchor: [id; 32],
            })
            .collect();
        let mut weights = vec![0; k * q.len()];
        let selection = group.select(&roster, &chosen, &mut weights).unwrap();
        let shares: Vec<_> = chosen
            .iter()
            .rev()
            .map(|m| Share {
                id: m.id,
                values: ring.import_coeffs(&received[m.id as usize]).unwrap(),
            })
            .collect();
        let mut phase = vec![0; input.len()];
        selection
            .recover(&shares, &mut phase, |m, v| {
                let row = xs.iter().position(|&x| x == m.id + 1).unwrap();
                v.chunks_exact(n)
                    .zip(dealt.chunks_exact(total * n))
                    .all(|(got, limb)| got == &limb[row * n..][..n])
            })
            .unwrap();
        assert_eq!(phase, input);
    }
}

#[test]
fn every_recipient_opens_the_dealt_key_and_noise() {
    let q = primes(16, 16, 2);
    roundtrip(16, [6, 4, 3], &q, &primes(16, 22, 2), q[0], [q[1] / 2]);
}

#[test]
#[ignore = "large committees and full-degree rows"]
fn full_deals() {
    for n in degrees() {
        let q = primes(n, 53, n.ilog2() as usize / 2);
        let d = primes(n, 60, 2);
        for power in 2..=6 {
            let total = 1 << power;
            let mut bound = [0; 6];
            let bit = q.len() * 52 - power - 3;
            bound[bit / 64] = 1 << (bit % 64);
            roundtrip(n, [total, 3 * total / 4, total / 2], &q, &d, q[0], bound);
        }
    }
}
