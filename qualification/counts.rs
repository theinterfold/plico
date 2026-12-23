// SPDX-License-Identifier: LGPL-3.0-only

// Appended only to the instrumented copy of rns/projection.rs.
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};
static EVAL: AtomicUsize = AtomicUsize::new(0);
static TERMS: AtomicUsize = AtomicUsize::new(0);
static GROUPS: AtomicUsize = AtomicUsize::new(0);
static DIGITS: AtomicUsize = AtomicUsize::new(0);

#[test]
fn count_schedule() {
    extern crate std;
    use crate::rns::tests::{AUXILIARY, THRESHOLD};
    const N: usize = 16384;
    let m = |(q, _)| Modulus::new(q).unwrap();
    let (q, p) = (THRESHOLD.map(m), AUXILIARY.map(m));
    let a = Ring::new(N, &q).unwrap();
    let b = Ring::new(N, &p).unwrap();
    let mut table = [0; 63];
    let proj = Projection::new(a, b, &mut table).unwrap();
    let mut input = std::vec![0; 6 * N];
    let mut out = input.clone();
    for case in ["zero", "last", "midpoint", "above", "sparse"] {
        for (row, (m, _)) in input.chunks_exact_mut(N).zip(THRESHOLD) {
            for (j, w) in row.iter_mut().enumerate() {
                *w = match case {
                    "zero" => 0,
                    "last" => m - 1,
                    "midpoint" => m / 2,
                    "above" => m / 2 + 1,
                    _ => u64::from(j == N - 1),
                };
            }
        }
        let x = a.import_coeffs(&input).unwrap();
        for centered in [false, true] {
            proj.project(&x, &mut out, &mut [0; 6], centered).unwrap();
            std::hint::black_box(&out);
            let counts = [&EVAL, &TERMS, &GROUPS, &DIGITS].map(|x| x.swap(0, Relaxed));
            std::println!("{case} centered={centered}: {counts:?}");
            // Six digits (0+...+5 products), six targets (6 each).
            // Only the first digit has no group to reduce.
            assert_eq!(counts, [12 * N, 51 * N, 11 * N, 6 * N]);
        }
    }
}
