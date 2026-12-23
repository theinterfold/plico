// SPDX-License-Identifier: LGPL-3.0-only

//! Public inputs only. `bash qualify` builds this outside the workspace.
#![forbid(unsafe_code)]

mod encryption;
#[cfg(diff)]
mod keys;
mod products;
#[allow(dead_code)]
mod profile;
mod recovery;
#[allow(dead_code)]
mod reference_product;
mod sharing;

use e3_fhe_params::BfvPreset;
use fhe::bfv::BfvParameters;
use fhe_math::rq::{Poly, PowerBasis};
use num_bigint::BigInt;
use num_traits::ToPrimitive;
use plico_math::rns::Modulus;
use profile::{N, P, Q, ROSTER, SELECT};
use std::{hint::black_box, sync::Arc};

const SIZE: usize = N * Q.len();
const PRE: BfvPreset = BfvPreset::SecureThreshold16384;

enum Implementation {
    Plico,
    Reference,
}

impl Implementation {
    // All modes check the same outputs. Only bench reads a clock, and
    // only alloc links the host allocator counter.
    fn run<T>(self, name: &str, mut f: impl FnMut() -> T) -> T {
        let first = black_box(f());
        #[cfg(diff)]
        println!("ran {name}");
        #[cfg(alloc)]
        {
            let (calls, bytes) = requests::snapshot();
            let start = requests::start_peak();
            drop(black_box(f()));
            let peak = requests::peak_since(start);
            let (a, b) = requests::snapshot();
            println!(
                "{name}: {} requests, {} bytes, peak +{peak} live bytes",
                a - calls,
                b - bytes
            );
            if matches!(self, Self::Plico) {
                assert_eq!((calls, bytes), (a, b), "allocation in {name}");
            }
        }
        #[cfg(bench)]
        {
            let mut times = [0; 5];
            for tm in &mut times {
                let start = std::time::Instant::now();
                drop(black_box(f()));
                *tm = start.elapsed().as_nanos();
            }
            times.sort_unstable();
            println!("{name:25} {:12.6} ms {times:?}", times[2] as f64 / 1e6);
        }
        first
    }
}

fn m(x: u64) -> Modulus {
    Modulus::new(x).unwrap()
}

fn poly(params: &Arc<BfvParameters>, v: &[u64]) -> Poly<PowerBasis> {
    let mut result = Poly::zero(params.context_at_level(0).unwrap());
    result.set_coefficients(ndarray::Array2::from_shape_vec((6, N), v.to_vec()).unwrap());
    result
}

fn residue(x: &BigInt, m: u64) -> u64 {
    ((x % m).to_i128().unwrap().rem_euclid(i128::from(m))) as u64
}

fn main() {
    assert_eq!(std::env::var("RAYON_NUM_THREADS").unwrap(), "1");
    #[cfg(alloc)]
    {
        let start = requests::snapshot();
        let initial = requests::start_peak();
        let mut a = black_box(vec![0u8; 1024]);
        a.reserve_exact(1024);
        drop(black_box(vec![1u8; 512]));
        drop(black_box(a));
        assert_eq!(requests::peak_since(initial), 2560);
        assert_eq!(requests::start_peak(), initial);
        let end = requests::snapshot();
        assert!(
            end.0 > start.0 && end.1 >= start.1 + 1024,
            "allocator control missed"
        );
    }
    let (params, transport) = PRE.build_pair().unwrap();
    assert_eq!(params.moduli(), Q);
    assert_eq!(params.plaintext(), 65537);
    assert_eq!(params.degree(), N);
    let fixture = std::env::args().nth(1).unwrap();
    println!("case={fixture} n={N} Q={Q:?} t=65537 P={P:?}");
    println!("public job=[9;32] slot=0 reference seeds=2,3 roster={ROSTER:?} selected={SELECT:?}");
    let run = |op| fixture == "all" || fixture == op;
    #[cfg(diff)]
    if run("keys") {
        keys::check(&params);
    }
    if run("projection") {
        products::projection();
    }
    if run("tensor") {
        products::tensor(&params, false);
    }
    if run("tensor") || run("tensor.midpoint") {
        products::tensor(&params, true);
    }
    if run("product") || fixture.starts_with("product.") {
        products::bounded(&fixture);
    }
    if run("sharing") || fixture.starts_with("sharing.") {
        sharing::compare(&params, &fixture);
    }
    if run("encryption") || fixture == "encryption.dealer" {
        encryption::compare(&transport, fixture == "encryption.dealer");
    }
    if run("recovery") {
        recovery::compare(&params);
    }
    if run("decode.midpoint") {
        recovery::decode_midpoint(&params);
    }
}
