// SPDX-License-Identifier: LGPL-3.0-only

use crate::{
    Implementation::{Plico, Reference},
    SIZE, m, poly,
    profile::{self, N, Q, ROSTER, SELECT},
    residue,
};
use fhe::bfv::{BfvParameters, Ciphertext, Encoding};
use fhe::trbfv::{SsSmudgingDecryptionConfig, SsSmudgingDecryptionShare, SsSmudgingDecryptor};
use fhe_traits::FheDecoder;
use num_bigint::BigInt;
use plico_bfv::{
    decode,
    sharing::{Member, Selection, Share},
};
use plico_math::rns::{Ring, with_temporary_residues};
use std::{hint::black_box, sync::Arc};

pub(super) fn members() -> [Member; 10] {
    SELECT.map(|id| Member {
        id,
        anchor: [id + 5; 32],
    })
}

pub(super) fn import_shares<'a>(ring: Ring<'a>, rows: &'a [Vec<u64>; 10]) -> [Share<'a>; 10] {
    std::array::from_fn(|i| Share {
        id: SELECT[i],
        values: ring.import_coeffs(&rows[i]).unwrap(),
    })
}

// Fixture equality only. The application must authenticate the selected
// publications and their context before using the production binding.
pub(super) fn binding(rows: &[Vec<u64>; 10]) -> impl Fn(&Member, &[u64]) -> bool + Copy {
    move |m, words| {
        m.anchor == [m.id + 5; 32]
            && words == rows[SELECT.iter().position(|&id| id == m.id).unwrap()]
    }
}

fn recovery_inputs() -> (Vec<u64>, [Vec<u64>; 10]) {
    let delta = Q.into_iter().map(BigInt::from).product::<BigInt>() / 65537u64;
    let ds = Q.map(|q| residue(&delta, q));
    let secret: Vec<_> = Q
        .iter()
        .zip(ds)
        .flat_map(|(&q, d)| (0..N).map(move |j| ((d as u128 * j as u128) % q as u128) as u64))
        .collect();
    // At x=0 the degree-nine polynomial gives j·floor(Q/t). All ten
    // original x coordinates are needed to recover j after decoding.
    let rows = SELECT.map(|id| {
        let mut r = secret.clone();
        for (i, v) in r.chunks_mut(N).enumerate() {
            for (j, y) in v.iter_mut().enumerate() {
                let mut sum = (j + 5) as u128;
                for _ in 0..8 {
                    sum = sum * (id + 1) as u128 + (j + 6) as u128;
                }
                *y = ((sum * (id + 1) as u128 + *y as u128) % u128::from(Q[i])) as u64;
            }
        }
        r
    });
    (secret, rows)
}

fn fork_decode(
    params: &Arc<BfvParameters>,
    phase: &[u64],
    rows: [&[u64]; 10],
    label: &str,
) -> Vec<u64> {
    let decryptor =
        SsSmudgingDecryptor::new(SsSmudgingDecryptionConfig::new(19, 9, params.clone()).unwrap());
    let partials = rows.map(|v| SsSmudgingDecryptionShare::from_parts(poly(params, v)));
    let ct = Ciphertext::new(vec![poly(params, phase).into_ntt(); 2], params).unwrap();
    Reference.run(label, || {
        let pt = decryptor
            .decrypt_from_shares(&partials, &SELECT.map(|x| x as usize + 1), &ct)
            .unwrap();
        Vec::<u64>::try_decode(&pt, Encoding::poly()).unwrap()
    })
}

pub(super) fn compare(params: &Arc<BfvParameters>) {
    let q = Q.map(m);
    let ring = Ring::new(N, &q).unwrap();
    let t = m(65537);
    let members = members();
    let (secret, rows) = recovery_inputs();
    let shares = import_shares(ring, &rows);
    let authenticated = rows.clone();
    let check = binding(&authenticated);
    let selection = Plico.run("weight setup", || {
        Selection::new(ring, &ROSTER, &members).unwrap()
    });
    let mut phase = vec![0; SIZE];
    let mut out = vec![0; N];
    let mut work = vec![0; SIZE + 34];
    Plico.run("interpolate + bind", || {
        selection.recover(&shares, &mut phase, check).unwrap()
    });
    assert_eq!(phase, secret);
    Plico.run("decode", || {
        decode(
            &ring.import_coeffs(&phase).unwrap(),
            &t,
            &mut out,
            &mut work,
        )
        .unwrap()
    });
    assert!(out.iter().copied().eq(0..N as u64));
    Plico.run("recover + decode", || {
        let shares = import_shares(ring, &rows);
        Selection::new(ring, &ROSTER, &members)
            .unwrap()
            .recover(&shares, &mut phase, check)
            .unwrap();
        decode(
            &ring.import_coeffs(&phase).unwrap(),
            &t,
            &mut out,
            &mut work,
        )
        .unwrap();
        black_box(&out);
        with_temporary_residues(&mut phase, |_| ());
    });
    assert!(out.iter().copied().eq(0..N as u64));
    let result = fork_decode(
        params,
        &secret,
        rows.each_ref().map(Vec::as_slice),
        "fork recover + decode",
    );
    assert_eq!(result, out);
}

pub(super) fn decode_midpoint(params: &Arc<BfvParameters>) {
    let q = Q.map(m);
    let ring = Ring::new(N, &q).unwrap();
    let t = m(65537);
    let (mut out, mut work) = (vec![0; N], vec![0; SIZE + 34]);
    // Constant sharing polynomials isolate the decoder. A rounding check on
    // multiples of floor(Q/t) alone misses the midpoint of the full basis.
    let mut boundary = vec![0; SIZE];
    profile::midpoint(&mut boundary);
    Plico.run("decode midpoint", || {
        decode(
            &ring.import_coeffs(&boundary).unwrap(),
            &t,
            &mut out,
            &mut work,
        )
        .unwrap()
    });
    assert_eq!(out[..5], profile::MIDPOINT_EXACT);
    assert!(out[5..].iter().all(|&x| x == 0));
    let got = fork_decode(
        params,
        &boundary,
        [&boundary; 10],
        "fork midpoint recover + decode",
    );
    assert_eq!(got[..5], [0, 32769, 32769, 32769, 0]);
    assert_eq!(got[5..], out[5..]);
    println!(
        "C7 0,b-1,b,b+1,Q-1: exact {:?}, reference {:?}",
        &out[..5],
        &got[..5]
    );
}
