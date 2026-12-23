// SPDX-License-Identifier: LGPL-3.0-only

use crate::{
    Implementation::{Plico, Reference},
    SIZE, m, poly,
    profile::{AUX_ROOTS, N, P, Q, ROOTS},
    reference_product, residue,
};
use e3_polynomial::Polynomial;
use fhe::bfv::{BfvParameters, Ciphertext};
use num_bigint::BigInt;
use num_traits::ToPrimitive;
use plico_bfv::Tensor;
use plico_math::rns::{BoundedProduct, NegacyclicNtt, PreparedFactor, Projection, Ring};
use std::{hint::black_box, sync::Arc};

fn constant(x: &BigInt, basis: [u64; 6]) -> Vec<u64> {
    basis
        .into_iter()
        .flat_map(|q| std::iter::repeat_n(residue(x, q), N))
        .collect()
}

pub(super) fn projection() {
    let (q, p) = (Q.map(m), P.map(m));
    let (src, dst) = (Ring::new(N, &q).unwrap(), Ring::new(N, &p).unwrap());
    let modulus = Q.into_iter().map(BigInt::from).product::<BigInt>();
    let value = -(&modulus / 7u64);
    let input = constant(&value, Q);
    let b = src.import_coeffs(&input).unwrap();
    let mut output = vec![0; SIZE];
    let mut table = [0; 63];
    Plico.run("projection setup", || {
        black_box(Projection::new(src, dst, &mut table).unwrap());
    });
    let project = Projection::new(src, dst, &mut table).unwrap();
    Plico.run("Q -> P centered", || {
        project.centered(&b, &mut output, &mut [0; 6]).unwrap();
        black_box(&output);
    });
    assert!(output == constant(&value, P));
    Plico.run("Q -> P canonical", || {
        project.canonical(&b, &mut output, &mut [0; 6]).unwrap();
        black_box(&output);
    });
    assert!(output == constant(&(value + modulus), P));
}

// At coefficient j there are j+1 positive products and N-1-j wrapped
// products. Combine the two cross terms before rounding.
fn dense_tensor() -> ([Vec<u64>; 4], Vec<u64>) {
    let modulus = Q.into_iter().map(BigInt::from).product::<BigInt>();
    let values = [
        &modulus / 5u64,
        -(&modulus / 7u64),
        &modulus / 9u64,
        &modulus / 11u64,
    ];
    let [a, b, c, d] = &values;
    let mut expected = vec![0; SIZE * 3];
    for (i, k) in [a * c, a * d + b * c, b * d].into_iter().enumerate() {
        for j in 0..N {
            let x = &k * (2 * j as i64 + 2 - N as i64) * 65537u64;
            let h = if x >= 0.into() {
                (&x + &modulus / 2u64) / &modulus
            } else {
                -((-&x + &modulus / 2u64) / &modulus)
            };
            for (l, q) in Q.into_iter().enumerate() {
                expected[i * SIZE + l * N + j] = residue(&h, q);
            }
        }
    }
    (values.each_ref().map(|x| constant(x, Q)), expected)
}

fn tensor_midpoint() -> ([Vec<u64>; 4], Vec<u64>) {
    // Multiplication by 1 probes scaling independently of decryption.
    // The full-level lift at b+1 is −b, even though b+1 is canonical.
    let mut operands = [(); 4].map(|_| vec![0; SIZE]);
    let mut expected = vec![0; SIZE * 3];
    for (i, q) in Q.into_iter().enumerate() {
        operands[0][i * N] = 1;
        operands[2][i * N..][..2].copy_from_slice(&[q / 2, q / 2 + 1]);
        expected[i * N..][..2].copy_from_slice(&[32768, q - 32768]);
    }
    (operands, expected)
}

fn check_tensor(name: &str, actual: &[u64], expected: &[u64], fork_midpoint: bool) {
    assert_eq!(actual.len(), expected.len());
    let mut differences = 0;
    for (i, (&x, &y)) in actual.iter().zip(expected).enumerate() {
        // Only the fork changes the constant of component zero, once per limb.
        if fork_midpoint && i < SIZE && i % N == 0 {
            assert_eq!((x, y), (Q[i / N] - 32768, 32768));
            differences += 1;
        } else {
            assert_eq!(x, y, "{name} tensor word {i}");
        }
    }
    println!(
        "{name} tensor differences from exact {differences}/{}",
        expected.len()
    );
}

fn reference_tensor(
    params: &Arc<BfvParameters>,
    arrays: &[Vec<u64>; 4],
    expected: &[u64],
    midpoint: bool,
) {
    let ct = |parts: &[Vec<u64>]| {
        Ciphertext::new(
            parts.iter().map(|v| poly(params, v).into_ntt()).collect(),
            params,
        )
        .unwrap()
    };
    let coeffs = |r: &Ciphertext| {
        let mut result = Vec::with_capacity(SIZE * 3);
        for component in r.iter() {
            result.extend_from_slice(
                component
                    .to_power_basis()
                    .coefficients()
                    .as_slice()
                    .unwrap(),
            );
        }
        result
    };
    if !midpoint {
        let (a, b) = (ct(&arrays[..2]), ct(&arrays[2..]));
        let r = Reference.run("fork NTT tensor", || &a * &b);
        check_tensor("fork NTT", &coeffs(&r), expected, false);
    }
    let label = if midpoint {
        "fork coeff midpoint"
    } else {
        "fork coeff tensor"
    };
    let result = Reference.run(label, || coeffs(&(&ct(&arrays[..2]) * &ct(&arrays[2..]))));
    check_tensor("fork", &result, expected, midpoint);
}

pub(super) fn tensor(params: &Arc<BfvParameters>, midpoint: bool) {
    let (q, p) = (Q.map(m), P.map(m));
    let (src, dst) = (Ring::new(N, &q).unwrap(), Ring::new(N, &p).unwrap());
    let t = m(65537);
    let (mut qt, mut pt) = (vec![0; SIZE], vec![0; SIZE]);
    if !midpoint {
        Plico.run("tensor setup", || {
            let qntt = NegacyclicNtt::new(src, &ROOTS, &mut qt).unwrap();
            let pntt = NegacyclicNtt::new(dst, &AUX_ROOTS, &mut pt).unwrap();
            black_box(Tensor::new(&qntt, &pntt, &t).unwrap());
        });
    }
    let qntt = NegacyclicNtt::new(src, &ROOTS, &mut qt).unwrap();
    let pntt = NegacyclicNtt::new(dst, &AUX_ROOTS, &mut pt).unwrap();
    let tensor = Tensor::new(&qntt, &pntt, &t).unwrap();
    let (arrays, expected) = if midpoint {
        tensor_midpoint()
    } else {
        dense_tensor()
    };
    let [a, b, c, d] = arrays.each_ref().map(|v| src.import_coeffs(v).unwrap());
    let mut scratch = vec![0; tensor.scratch_words()];
    let mut output = vec![0; 3 * SIZE];
    let label = if midpoint {
        "tensor midpoint"
    } else {
        "tensor"
    };
    Plico.run(label, || {
        tensor
            .multiply([&a, &b], [&c, &d], &mut output, &mut scratch)
            .unwrap();
        black_box(&output);
    });
    assert!(scratch.iter().all(|x| *x == 0));
    check_tensor("Plico", &output, &expected, false);
    reference_tensor(params, &arrays, &expected, midpoint);
}

fn reference_product_check(role: &str, q: u64, av: &[i64], bv: &[i64], result: &[(i64, i128)]) {
    let convert = |a: &[i64]| Polynomial::new(a.iter().rev().map(|x| (*x).into()).collect());
    let (lhs, rhs) = (convert(av), convert(bv));
    let modulus = BigInt::from(q);
    for method in ["exact", "quadratic"] {
        let values = Reference.run(&format!("{role} V1 {method} + quotient"), || {
            let product = if method == "quadratic" {
                reference_product::fold_negacyclic(
                    &reference_product::product_for_fold(&lhs, &rhs, N),
                    N,
                )
            } else {
                reference_product::negacyclic_mul_exact(&lhs, &rhs, N)
            };
            let mut d = product.clone();
            d.reduce(&modulus);
            d.center(&modulus);
            let r = d.sub(&product).div_exact(&modulus).unwrap();
            (d, r)
        });
        assert!(
            values
                .0
                .coefficients()
                .iter()
                .zip(values.1.coefficients())
                .rev()
                .map(|(d, r)| (d.to_i64().unwrap(), r.to_i128().unwrap()))
                .eq(result.iter().copied())
        );
    }
}

pub(super) fn bounded(fixture: &str) {
    let p = P.map(m);
    let aux = Ring::new(N, &p[..2]).unwrap();
    let mut table = vec![0; 2 * N];
    let mut work = vec![0; 2 * N];
    let mut right = work.clone();
    let mut result = vec![(0_i64, 0_i128); N];
    Plico.run("two-prime setup", || {
        black_box(NegacyclicNtt::new(aux, &AUX_ROOTS[..2], &mut table).unwrap());
    });
    let ntt = NegacyclicNtt::new(aux, &AUX_ROOTS[..2], &mut table).unwrap();
    for (role, q, b) in [("C3", 18014398511382529, 1), ("C6", Q[0], Q[0] / 2)] {
        if fixture.contains('.') && !fixture.ends_with(&role.to_lowercase()) {
            continue;
        }
        let basis = [m(q)];
        let ring = Ring::new(N, &basis).unwrap();
        let a = q / 2;
        let av = vec![a as i64; N];
        let bv = vec![b as i64; N];
        Plico.run(&format!("{role} 1000 admissions"), || {
            for _ in 0..1000 {
                black_box(BoundedProduct::new(black_box(ring), black_box(&ntt), a, b).unwrap());
            }
        });
        let exact = BoundedProduct::new(ring, &ntt, a, b).unwrap();
        Plico.run(&format!("{role} prepare and clear"), || {
            exact
                .with_factor(&bv, &mut right, |factor| {
                    black_box(factor);
                    Ok(())
                })
                .unwrap()
        });
        let mut multiply = |factor: &PreparedFactor<'_>| {
            let mut j = 0;
            factor.multiply(&av, &mut work, |x| {
                result[j] = basis[0].centered_quotient(x)?;
                j += 1;
                Ok(())
            })?;
            assert_eq!(j, N);
            black_box(&result);
            Ok(())
        };
        Plico.run(&format!("{role} exact + quotient"), || {
            exact.with_factor(&bv, &mut right, &mut multiply).unwrap()
        });
        exact
            .with_factor(&bv, &mut right, |factor| {
                Plico.run(&format!("{role} prepared + quotient"), || {
                    multiply(factor).unwrap()
                });
                Ok(())
            })
            .unwrap();
        reference_product_check(role, q, &av, &bv, &result);
    }
}
