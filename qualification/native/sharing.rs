// SPDX-License-Identifier: LGPL-3.0-only

use crate::{
    Implementation::{Plico, Reference},
    PRE, SIZE, m,
    profile::{N, Q, ROSTER, SELECT},
    recovery::{binding, import_shares, members},
};
use e3_fhe_params::calculate_smudging_bound;
use e3_polynomial::{CrtPolynomial, Polynomial};
use e3_zk_config::threshold::pk_generation::ESmSplit;
use e3_zk_witness::dkg::share_computation::e_sm_split_lift;
use fhe::bfv::{BfvParameters, SecretKey};
use fhe::trbfv::ShareManager;
use num_bigint::BigInt;
use plico_bfv::{
    sampling::{Purpose, SMUDGING_BOUND, USER_BOUND, sample},
    sharing::{Selection, Sharing, Small},
};
use plico_math::rns::{Modulus, Ring, with_temporary_residues};
use rand::{RngCore, SeedableRng, rngs::StdRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use std::{hint::black_box, sync::Arc};

fn crt(words: &[u64]) -> CrtPolynomial {
    CrtPolynomial::new(
        words
            .chunks_exact(N)
            .map(|a| Polynomial::new(a.iter().map(|&x| x.into()).collect()))
            .collect(),
    )
}

fn words(x: &[u64]) -> BigInt {
    x.iter().rev().fold(BigInt::from(0), |a, &w| (a << 64) + w)
}

// Cache one stream per degree, in a single limb. Bind the retry number
// separately so a rejected word cannot move the next sample.
pub(super) fn coins() -> impl FnMut(&[u8; 64], &mut [u64]) -> bool {
    let mut streams: [Option<([u8; 64], ChaCha20Rng)>; 10] = std::array::from_fn(|_| None);
    move |id, words| {
        let mut key = *id;
        let j = u32::from_le_bytes(key[54..58].try_into().unwrap());
        key[54..58].fill(0);
        let start = 2 * u128::from(j) * words.len() as u128;
        let seed = || ChaCha20Rng::from_seed(Sha256::digest(key).into());
        let mut retry;
        let rng = if key[60..] == [0; 4] {
            let (cached, rng) = streams[key[59] as usize].get_or_insert_with(|| (key, seed()));
            assert_eq!(cached, &key);
            rng
        } else {
            retry = seed();
            &mut retry
        };
        if rng.get_word_pos() != start {
            rng.set_word_pos(start);
        }
        for w in words {
            *w = rng.next_u64();
        }
        true
    }
}

fn horner(small: &Small<'_>, matrix: &mut [u64]) {
    Plico.run("Horner only", || {
        for (i, q) in Q.into_iter().enumerate() {
            for j in 0..N {
                let mut a = [q - 1; 10];
                a[0] = j as u64;
                black_box(small.evaluate(i, black_box(&a)).unwrap());
            }
        }
    });
    Plico.run("Horner + writes", || {
        for (i, out) in matrix.chunks_exact_mut(19 * N).enumerate() {
            for j in 0..N {
                let mut a = [Q[i] - 1; 10];
                a[0] = j as u64;
                let mut values = small.evaluate(i, black_box(&a)).unwrap();
                for (k, &x) in values.iter().enumerate() {
                    out[k * N + j] = x;
                }
                with_temporary_residues(&mut values, |_| ());
            }
        }
        black_box(&matrix);
    });
}

pub(super) fn generate(q: &[Modulus], noise: bool, secret: &mut [u64], evidence: &mut [u64]) {
    let mut draw = coins();
    let purpose = if noise {
        Purpose::Smudging(0)
    } else {
        Purpose::Secret
    };
    for j in 0..N {
        let lift = sample(&[9; 32], purpose, j as u32, &mut draw).unwrap();
        for (i, m) in q.iter().enumerate() {
            secret[i * N + j] = lift.residue(m);
        }
        if noise {
            let w = lift.split().unwrap();
            let buf = &mut evidence[j * 31..][..31];
            buf[..6].copy_from_slice(w.plus().as_flattened());
            buf[6..12].copy_from_slice(w.minus().as_flattened());
            buf[12] = w.carry();
            for (dst, m) in buf[13..].chunks_exact_mut(3).zip(q) {
                dst.copy_from_slice(&w.quotient(m).unwrap());
            }
        }
    }
}

fn wipe(secret: &mut [u64], matrix: &mut [u64], evidence: &mut [u64]) {
    for buffer in [secret, matrix, evidence] {
        with_temporary_residues(buffer, |_| ());
    }
}

fn deal(
    ring: Ring<'_>,
    small: &Small<'_>,
    kind: Sharing,
    name: &str,
    matrix: &mut [u64],
) -> (Vec<u64>, Vec<u64>) {
    let noise = matches!(kind, Sharing::Noise(_));
    let mut secret = vec![0; SIZE];
    let mut evidence = vec![0; if noise { N * 31 } else { 0 }];
    let distribute = |secret: &[u64], matrix: &mut [u64]| {
        let a = ring.import_coeffs(secret).unwrap();
        for (i, out) in matrix.chunks_exact_mut(19 * N).enumerate() {
            small
                .deal_limb(&a, i, &[9; 32], kind, out, coins())
                .unwrap();
        }
    };
    Plico.run(&format!("local {name} deal"), || {
        generate(ring.moduli(), noise, &mut secret, &mut evidence);
        distribute(&secret, matrix);
        black_box((&secret, &matrix, &evidence));
        wipe(&mut secret, matrix, &mut evidence);
    });
    Plico.run(&format!("{name} sample + evidence"), || {
        generate(ring.moduli(), noise, &mut secret, &mut evidence);
        black_box((&secret, &evidence));
    });
    Plico.run(&format!("{name} masks + Horner + write"), || {
        distribute(&secret, matrix);
        black_box(&matrix);
    });
    (secret, evidence)
}

fn check_deal(
    ring: Ring<'_>,
    small: &Small<'_>,
    kind: Sharing,
    name: &str,
    secret: &[u64],
    matrix: &[u64],
) {
    // Check worker independence outside the one-worker timing. Each
    // worker starts from the same public job and its own logical limb.
    let mut parallel = vec![0; matrix.len()];
    let constant = ring.import_coeffs(secret).unwrap();
    std::thread::scope(|s| {
        for (i, row) in parallel.chunks_exact_mut(19 * N).enumerate().rev() {
            let constant = &constant;
            s.spawn(move || {
                small
                    .deal_limb(constant, i, &[9; 32], kind, row, coins())
                    .unwrap()
            });
        }
    });
    assert!(matrix == parallel);
    println!(
        "{name}: {} serial and parallel residues matched",
        matrix.len()
    );
    drop(parallel);
    let mut phase = vec![0; SIZE];
    // This fixture deals in coordinate order, so row id has coordinate id+1.
    let rows = SELECT.map(|id| {
        matrix
            .chunks_exact(19 * N)
            .flat_map(|x| &x[id as usize * N..(id as usize + 1) * N])
            .copied()
            .collect::<Vec<_>>()
    });
    let shares = import_shares(ring, &rows);
    Selection::new(ring, &ROSTER, &members())
        .unwrap()
        .recover(&shares, &mut phase, binding(&rows))
        .unwrap();
    assert_eq!(phase, secret);
}

fn check_split(secret: &[u64], split: &ESmSplit, evidence: &[u64]) {
    let w = e_sm_split_lift(&crt(secret), &Q, split).unwrap();
    assert_eq!(evidence.len(), 31 * N);
    for (j, buf) in evidence.chunks_exact(31).enumerate() {
        assert_eq!(words(&buf[..3]), w.plus_low[j]);
        assert_eq!(words(&buf[3..6]), w.plus_high[j]);
        assert_eq!(words(&buf[6..9]), w.minus_low[j]);
        assert_eq!(words(&buf[9..12]), w.minus_high[j]);
        assert_eq!(BigInt::from(buf[12]), w.carry[j]);
        for (i, v) in buf[13..].chunks_exact(3).enumerate() {
            let signed = words(v) - (BigInt::from(v[2] >> 63) << 192);
            assert_eq!(signed, w.quotients[i][j]);
        }
    }
    println!("C2b matched {N} splits + {SIZE} signed quotients");
}

fn reference_deal(
    params: &Arc<BfvParameters>,
    name: &str,
    noise: bool,
    split: &ESmSplit,
    bound: &BigInt,
) {
    let mut manager = ShareManager::new(19, 9, params.clone()).unwrap();
    let reference_sample = |manager: &ShareManager| {
        let mut rng = StdRng::seed_from_u64(if noise { 3 } else { 2 });
        let poly = if noise {
            let signed = fhe_math::rq::sample_uniform_coefficients_bigint(bound, N, &mut rng);
            manager.bigints_to_poly(&signed).unwrap()
        } else {
            let sk = SecretKey::random(params, &mut rng);
            manager.coeffs_to_poly_level0(sk.coeffs.as_ref()).unwrap()
        };
        if noise {
            black_box(
                e_sm_split_lift(&crt(poly.coefficients().as_slice().unwrap()), &Q, split).unwrap(),
            );
        }
        (poly, rng)
    };
    let clear_rows = |rows: &mut [ndarray::Array2<u64>]| {
        assert_eq!(rows.len(), 6);
        for row in rows {
            assert_eq!(row.dim(), (19, N));
            with_temporary_residues(row.as_slice_memory_order_mut().unwrap(), |_| ());
        }
    };
    Reference.run(&format!("reference {name} deal"), || {
        let (poly, mut rng) = reference_sample(&manager);
        let mut rows = manager
            .generate_secret_shares_from_poly(poly, &mut rng)
            .unwrap();
        black_box(&rows);
        clear_rows(&mut rows);
    });
    let (poly, rng) = Reference.run(&format!("reference {name} sample + evidence"), || {
        reference_sample(&manager)
    });
    // The full run consumes the original. Only this stage needs a copy.
    let mut rows = Reference.run(&format!("reference {name} split + write"), || {
        manager
            .generate_secret_shares_from_poly(poly.clone(), &mut rng.clone())
            .unwrap()
    });
    Reference.run(&format!("reference {name} clear"), || clear_rows(&mut rows));
}

pub(super) fn compare(params: &Arc<BfvParameters>, fixture: &str) {
    let q = Q.map(m);
    let ring = Ring::new(N, &q).unwrap();
    let small = Small::new(ring, core::array::from_fn(|i| i as u8 + 1)).unwrap();
    let b =
        calculate_smudging_bound(PRE, params.clone(), 19, 5000, 3, PRE.lambda().unwrap()).unwrap();
    assert_eq!(b.to_u64_digits(), SMUDGING_BOUND);
    assert_eq!(
        fhe_math::rq::variance_to_uniform_bound(params.get_error1_variance()).unwrap(),
        BigInt::from(USER_BOUND)
    );
    let split = ESmSplit::new(&b, &Q).unwrap();
    assert_eq!(split.split_bits, 145);
    let bound = BigInt::from(b);
    let mut matrix = vec![0; 19 * SIZE];
    horner(&small, &mut matrix);
    for (name, kind) in [("SK", Sharing::Key), ("noise", Sharing::Noise(0))] {
        let noise = matches!(kind, Sharing::Noise(_));
        if (fixture == "sharing.key" && noise) || (fixture == "sharing.noise" && !noise) {
            continue;
        }
        let (mut secret, mut evidence) = deal(ring, &small, kind, name, &mut matrix);
        check_deal(ring, &small, kind, name, &secret, &matrix);
        if noise {
            check_split(&secret, &split, &evidence);
        }
        Plico.run(&format!("{name} clear"), || {
            wipe(&mut secret, &mut matrix, &mut evidence)
        });
        reference_deal(params, name, noise, &split, &bound);
    }
}
