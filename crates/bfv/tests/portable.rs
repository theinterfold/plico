// SPDX-License-Identifier: LGPL-3.0-only

//! Public vectors shared by native, browser and guest drivers.
extern crate alloc;
use alloc::vec;
use core::hint::black_box;
use plico_bfv::{Tensor, decode};
use plico_math::rns::{Modulus, NegacyclicNtt, Projection, Ring};
#[path = "../src/tests/profile.rs"]
#[allow(dead_code)]
mod profile;
use profile::{AUX_ROOTS, N, P, Q, ROOTS, check_extreme_tensor};

#[test]
fn portable_answers() {
    // The setup sentinel and the count must agree with the guest and browser.
    assert_eq!([0, 1, 2].map(run), [0, 0xc095c001, 524288]);
}

/// 0: setup. 1: setup and one tensor. 2: include the independent checks.
pub fn run(mode: u8) -> u32 {
    assert!(mode <= 2);
    let m = |x| Modulus::new(x).unwrap();
    let (qs, ps, t) = (Q.map(m), P.map(m), m(65537));
    let (q, p) = (Ring::new(N, &qs).unwrap(), Ring::new(N, &ps).unwrap());
    let size = q.residue_count();
    let (mut qt, mut pt) = (vec![0; size], vec![0; size]);
    let qntt = NegacyclicNtt::new(q, &ROOTS, &mut qt).unwrap();
    let pntt = NegacyclicNtt::new(p, &AUX_ROOTS, &mut pt).unwrap();
    let ctx = Tensor::new(&qntt, &pntt, &t).unwrap();
    let mut scratch = vec![0; ctx.scratch_words()];
    let mut out = vec![0; 3 * size];
    let mut src = vec![0; size];
    for (v, q) in src.chunks_exact_mut(N).zip(Q) {
        v.fill(q / 2);
    }
    let a = q.import_coeffs(&src).unwrap();
    black_box((&ctx, &a, &out, &scratch));
    if mode == 0 {
        return 0;
    }
    ctx.multiply([&a, &a], [&a, &a], &mut out, &mut scratch)
        .unwrap();
    black_box(&out);
    // At j=n−1 the middle component rounds to nt(Q−2)/2, i.e. −nt mod q.
    let sentinel = out[7 * N - 1];
    assert_eq!(sentinel, Q[0] - N as u64 * 65537);
    if mode == 1 {
        return sentinel as u32;
    }

    check_extreme_tensor(&out, 1);
    assert!(scratch.iter().all(|&x| x == 0));
    profile::midpoint(&mut src);
    let mid = q.import_coeffs(&src).unwrap();
    decode(&mid, &t, &mut out[..N], &mut scratch).unwrap();
    assert_eq!(out[..5], profile::MIDPOINT_EXACT);
    assert!(out[5..N].iter().all(|&x| x == 0));
    for (row, modulus) in src.chunks_exact_mut(N).zip(Q) {
        row.fill(modulus / 2 + 1);
    }
    let b = q.import_coeffs(&src).unwrap();
    decode(&b, &t, &mut out[..N], &mut scratch).unwrap();
    assert!(out[..N].iter().all(|&x| x == 32769));
    // M+1 in [0,Q) is −M centered. Multiplication mod 2p keeps the half bit.
    let mut table = [0; 63];
    let proj = Projection::new(q, p, &mut table).unwrap();
    let (canonical, centered) = out[..2 * size].split_at_mut(size);
    proj.canonical(&b, canonical, &mut scratch[..6]).unwrap();
    proj.centered(&b, centered, &mut scratch[..6]).unwrap();
    for ((a, b), p) in canonical
        .chunks_exact(N)
        .zip(centered.chunks_exact(N))
        .zip(P)
    {
        let m = Q
            .iter()
            .fold(1_u128, |x, &v| x * u128::from(v) % u128::from(2 * p)) as u64
            / 2;
        assert!(a.iter().all(|&x| x == (m + 1) % p));
        assert!(b.iter().all(|&x| x == (p - m) % p));
    }
    (3 * size + 2 * size + 2 * N) as u32
}
