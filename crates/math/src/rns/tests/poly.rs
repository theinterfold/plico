// SPDX-License-Identifier: LGPL-3.0-only

//! Coefficients and evaluations cannot be combined, even within a ring.
//! ```compile_fail
//! use plico_math::rns::{Coeff, Ntt, Poly};
//! fn mixed(a: &mut Poly<'_,Coeff,&mut [u64]>, b: &Poly<'_,Ntt<'_>,&mut [u64]>) {
//!     a.try_add_assign(b).unwrap();
//! }
//! ```
//! ```compile_fail
//! use plico_math::rns::{Coeff, Ntt, Poly};
//! fn mixed(a: &mut Poly<'_,Ntt<'_>,&mut [u64]>, b: &Poly<'_,Coeff,&mut [u64]>) {
//!     a.try_mul_assign(b).unwrap();
//! }
//! ```
//! Scratch must be disjoint, and borrows must end before cleanup.
//! ```compile_fail,E0499
//! use plico_math::rns::{Ntt, PolyError};
//! fn overlap(t: Ntt<'_>, r: &mut [u64]) -> Result<(), PolyError> {
//!     t.with_temporary_product(r, r, |_, _| Ok(()), |_| Ok(()))
//! }
//! ```
//! ```compile_fail
//! use plico_math::rns::{Ntt, PolyError};
//! fn escape<'a>(t: Ntt<'_>, a: &'a mut [u64], b: &'a mut [u64]) -> Result<&'a [u64], PolyError> {
//!     t.with_temporary_product(a, b, |_, _| Ok(()), |p| Ok(p.residues()))
//! }
//! ```
//! ```compile_fail
//! use plico_math::rns::with_temporary_bytes;
//! let escaped = with_temporary_bytes(&mut [0; 8], |b| &b[..]);
//! ```
//! ```compile_fail
//! use plico_math::rns::with_temporary_residues;
//! let escaped = with_temporary_residues(&mut [7], |r| &r[0]);
//! ```

extern crate alloc;
use crate::rns::{PolyError::*, tests::modulus as m, *};
use alloc::{vec, vec::Vec};

fn forward<'r, 'a>(t: Ntt<'r>, residues: &'a mut [u64]) -> Poly<'r, Ntt<'r>, &'a mut [u64]> {
    let poly = t.ring().import_coeffs_mut(residues).unwrap();
    poly.into_ntt(t).unwrap()
}

#[test]
fn ring_dimensions_include_the_byte_limit() {
    let basis = [17, 97, 17].map(m);
    for n in [0, 3, 12] {
        assert_eq!(Ring::new(n, &basis[..2]).err(), Some(InvalidDegree));
    }
    assert_eq!(Ring::new(8, &[]).err(), Some(EmptyBasis));
    assert_eq!(Ring::new(8, &basis).err(), Some(DuplicateModulus));
    assert!(Ring::new(8, &[17, 17 + (1 << 32)].map(m)).is_ok());
    // At 2^(w−4) words, bytes fit usize but exceed isize::MAX.
    let limit = 1usize << (usize::BITS - 4);
    assert_eq!(
        Ring::new(limit / 2, &basis[..1]).unwrap().byte_len(),
        4 * limit
    );
    for (n, k) in [(limit, 1), (limit / 2, 2), (limit * 2, 1), (limit * 8, 2)] {
        assert_eq!(Ring::new(n, &basis[..k]).err(), Some(CapacityExceeded));
    }
}

#[test]
fn import_scans_the_whole_basis_without_normalizing() {
    let basis = [17, 97].map(m);
    let ring = Ring::new(2, &basis).unwrap();
    for len in [0, 3, 5] {
        assert_eq!(ring.import_coeffs(&[0; 5][..len]).err(), Some(WrongLength));
        assert_eq!(
            ring.import_coeffs_mut(&mut [0; 5][..len]).err(),
            Some(WrongLength)
        );
    }
    // Replacing a comparison by a u32 comparison would lose 2³².
    for (input, count) in [
        ([16, 0, 17, 96], 0),
        ([17, 0, 17, 96], 1),
        ([0, 1 << 32, 0, 97], 2),
        ([u64::MAX; 4], 4),
    ] {
        let mut copy = input;
        assert_eq!(ring.noncanonical_count(&input), count);
        let error = (count != 0).then_some(NonCanonicalResidue);
        assert_eq!(ring.import_coeffs(&input).err(), error);
        assert_eq!(ring.import_coeffs_mut(&mut copy).err(), error);
        assert_eq!(copy, input);
    }
}

#[test]
fn addition_uses_every_residue_and_needs_no_inverses() {
    // 9 and 15 share a factor. Independently restore the same ordered ring
    // and force a carry on both sides of index eight in every limb.
    let qs = [2, 9, 15, (1 << 62) - 1];
    let (a, b) = (qs.map(m), qs.map(m));
    let mut dst: [u64; 64] = core::array::from_fn(|i| qs[i / 16] - 1);
    let rhs: [u64; 64] = core::array::from_fn(|i| i as u64 % qs[i / 16]);
    let ptr = dst.as_ptr();
    let mut sum = Ring::new(16, &a)
        .unwrap()
        .import_coeffs_mut(&mut dst)
        .unwrap();
    sum.try_add_assign(&Ring::new(16, &b).unwrap().import_coeffs(&rhs).unwrap())
        .unwrap();
    assert_eq!(sum.residues().as_ptr(), ptr);
    for (i, &x) in dst.iter().enumerate() {
        let q = qs[i / 16];
        assert_eq!(x, (q - 1 + rhs[i]) % q);
    }
}

#[test]
fn mismatches_reject_before_the_first_write() {
    let basis = [17, 97].map(m);
    let ring = Ring::new(8, &basis).unwrap();
    let mut table = [0; 16];
    let t = NegacyclicNtt::new(ring, &[3, 18], &mut table).unwrap();
    // The last case preserves payload length while changing degree.
    for (n, qs, roots) in [
        (8, &[97, 17][..], &[18, 3][..]),
        (8, &[17, 113], &[3, 35]),
        (8, &[17], &[3]),
        (16, &[97], &[55]),
    ] {
        let b: Vec<_> = qs.iter().copied().map(m).collect();
        let other = Ring::new(n, &b).unwrap();
        let mut table = vec![0; other.residue_count()];
        let u = NegacyclicNtt::new(other, roots, &mut table).unwrap();
        let mut dst = [1; 16];
        let mut a = ring.import_coeffs_mut(&mut dst).unwrap();
        let mut src = vec![2; other.residue_count()];
        assert_eq!(
            a.try_add_assign(&other.import_coeffs(&src).unwrap()),
            Err(RingMismatch)
        );
        assert_eq!(a.into_ntt(&u).err(), Some(RingMismatch));
        assert_eq!(dst, [1; 16]);
        let mut a = forward(&t, &mut dst);
        let b = forward(&u, &mut src);
        let before = a.residues().to_vec();
        assert_eq!(a.try_mul_assign(&b), Err(RingMismatch));
        assert_eq!(a.try_add_evaluations(&b), Err(RingMismatch));
        let (mut c, mut d) = ([3; 16], [4; 16]);
        let mut c = forward(&t, &mut c);
        let mut d = forward(&t, &mut d);
        let saved = [c.residues().to_vec(), d.residues().to_vec()];
        assert_eq!(a.try_mul_linear(&mut c, &mut d, &b), Err(RingMismatch));
        assert_eq!(c.residues(), saved[0]);
        assert_eq!(d.residues(), saved[1]);
        assert_eq!(a.residues(), before);
    }
}

#[test]
fn linear_products_match_the_same_points_before_overwriting_inputs() {
    let basis = [17, 97].map(m);
    let ring = Ring::new(8, &basis).unwrap();
    let mut table = [0; 16];
    let t = NegacyclicNtt::new(ring, &[3, 18], &mut table).unwrap();
    let mut other = [0; 16];
    // Both 18 and −18 have order 16. The same modulus is insufficient:
    // mixing either evaluation order would change a cross term.
    let u = NegacyclicNtt::new(ring, &[3, 97 - 18], &mut other).unwrap();
    let mut changed = [0; 16];
    let v = NegacyclicNtt::new(Ring::new(8, &basis).unwrap(), &[3, 18], &mut changed).unwrap();
    for bad in 0..=4 {
        let mut words: [[u64; 16]; 4] =
            core::array::from_fn(|i| core::array::from_fn(|j| ((5 * i + j) % 17) as u64));
        let [a, b, c, d] = &mut words;
        let plan = |i| if i == bad { &u } else { &t };
        let mut a = forward(plan(0), a);
        let mut b = forward(plan(1), b);
        let mut c = forward(plan(2), c);
        let d = forward(if bad == 3 { &u } else { &v }, d);
        let [x, y, z, w] = [&a, &b, &c, &d].map(|p| p.residues().to_vec());
        let result = a.try_mul_linear(&mut b, &mut c, &d);
        assert_eq!(d.residues(), w);
        if bad < 4 {
            assert_eq!(result, Err(OrderMismatch));
            assert_eq!(a.residues(), x);
            assert_eq!(b.residues(), y);
            assert_eq!(c.residues(), z);
            continue;
        }
        result.unwrap();
        // (x+yZ)(z+wZ) = xz + (xw+yz)Z + ywZ² at every slot.
        // Read old values: using a freshly written xz in xw would fail.
        for i in 0..16 {
            let q = basis[i / 8].value();
            assert_eq!(a.residues()[i], x[i] * z[i] % q);
            assert_eq!(b.residues()[i], (x[i] * w[i] + y[i] * z[i]) % q);
            assert_eq!(c.residues()[i], y[i] * w[i] % q);
        }
    }
}

#[test]
fn reject_bad_transforms_before_filling_tables() {
    let reject = |n, q, roots: &[u64], len, expected| {
        let b = [17, q].map(m);
        let r = Ring::new(n, &b).unwrap();
        let mut table = vec![u64::MAX; len];
        assert_eq!(
            NegacyclicNtt::new(r, roots, &mut table).err(),
            Some(expected)
        );
        assert!(table.iter().all(|&x| x == u64::MAX));
    };
    reject(4, 97, &[9, 33], 8, UnsupportedDegree);
    for len in [0, 8, 15, 17, 24] {
        reject(8, 97, &[3, 18], len, WrongLength)
    }
    for roots in [&[3][..], &[3, 18, 18]] {
        reject(8, 97, roots, 16, WrongLength)
    }
    for root in [0, 1, 96, 18 * 18 % 97, 97, 115, u64::MAX] {
        reject(8, 97, &[3, root], 16, InvalidRoot)
    }
    // 40⁸ ≡ −1 mod 17²: order alone would accept a composite.
    for (q, root) in [(2, 1), (19, 3), (289, 40)] {
        reject(8, q, &[3, root], 16, InvalidNttModulus)
    }
}

#[test]
fn interpolate_public_samples_in_the_declared_order() {
    // At n=8 the points are ψ^(1,9,5,13,3,11,7,15). Sampling the
    // points themselves must recover X, independently of our forward NTT.
    const PRIME: Modulus = match Modulus::new(17) {
        Ok(q) => q,
        Err(_) => panic!(),
    };
    let mut table = [0; 8];
    let basis = [PRIME];
    let plan = NegacyclicNtt::new(Ring::new(8, &basis).unwrap(), &[3], &mut table).unwrap();
    let mut x = [3, 14, 5, 12, 10, 7, 11, 6];
    let saved = x;
    assert!(matches!(
        plan.interpolate(&[10], &mut x),
        Err(OrderMismatch)
    ));
    assert!(matches!(
        plan.interpolate(&[3], &mut x[..7]),
        Err(WrongLength)
    ));
    assert_eq!(x, saved);
    x[7] = 17;
    assert!(matches!(
        plan.interpolate(&[3], &mut x),
        Err(NonCanonicalResidue)
    ));
    assert_eq!(x, [3, 14, 5, 12, 10, 7, 11, 17]);
    x[7] = 6;
    assert_eq!(
        plan.interpolate(&[3], &mut x).unwrap().residues(),
        [0, 1, 0, 0, 0, 0, 0, 0]
    );
}

#[test]
fn evaluations_and_copies_bind_every_root() {
    let (a, b) = ([17, 97].map(m), [17, 97].map(m));
    let (mut t, mut u) = ([0; 16], [0; 16]);
    let first = NegacyclicNtt::new(Ring::new(8, &a).unwrap(), &[3, 18], &mut t).unwrap();
    let mut input = [1; 16];
    let x = forward(&first, &mut input);
    let mut copy = [9; 16];
    assert!(x.copy_to(&mut copy[..15]).is_err());
    assert_eq!(copy, [9; 16]);
    // Cubing a primitive root still gives a valid transform, but permutes slots.
    for roots in [[10, 18], [3, 12], [3, 18]] {
        let other = NegacyclicNtt::new(Ring::new(8, &b).unwrap(), &roots, &mut u).unwrap();
        let mut rhs = [2; 16];
        let y = forward(&other, &mut rhs);
        let mut z = x.copy_to(&mut copy).unwrap();
        if roots == [3, 18] {
            z.try_add_evaluations(&y).unwrap();
            assert_eq!(z.into_coeffs().residues(), [3; 16]);
        } else {
            assert_eq!(z.try_mul_assign(&y), Err(OrderMismatch));
            assert_eq!(z.try_add_evaluations(&y), Err(OrderMismatch));
            assert_eq!(z.residues(), x.residues());
        }
    }
}

#[test]
fn ordered_evaluations_and_signed_convolution() {
    for (n, q, root) in [(8, 17, 3), (8, 17, 12), (16, 97, 55), (32, 193, 87)] {
        let (basis, roots) = ([m(q)], [root]);
        let mut table = vec![0; n];
        let t = NegacyclicNtt::new(Ring::new(n, &basis).unwrap(), &roots, &mut table).unwrap();
        let b: Vec<_> = (0..n).map(|j| [q - 1, 1, q / 2, 2][j % 4]).collect();
        let mut rhs = b.clone();
        let y = forward(&t, &mut rhs);
        for i in 0..=n {
            // Every monomial and one dense input. Evaluating at the ordered
            // odd powers catches permutations invisible to a round trip.
            let a: Vec<_> = (0..n)
                .map(|j| {
                    if i == n {
                        (7 * j as u64 + 13) % q
                    } else {
                        u64::from(i == j)
                    }
                })
                .collect();
            let mut input = a.clone();
            let mut x = forward(&t, &mut input);
            let mut point = root;
            for exponent in 0..n {
                let slot = exponent.reverse_bits() >> (usize::BITS - n.ilog2());
                assert_eq!(
                    x.residues()[slot],
                    a.iter().rev().fold(0, |v, c| (v * point + c) % q)
                );
                point = point * root * root % q;
            }
            x.try_mul_assign(&y).unwrap();
            let mut expected = vec![0_i64; n];
            for (j, &v) in a.iter().enumerate() {
                for (k, &w) in b.iter().enumerate() {
                    // Xⁿ = −1, including the boundary j+k=n.
                    expected[(j + k) % n] += (v * w) as i64 * if j + k < n { 1 } else { -1 };
                }
            }
            assert!(
                x.into_coeffs()
                    .residues()
                    .iter()
                    .copied()
                    .eq(expected.iter().map(|x| x.rem_euclid(q as i64) as u64))
            );
        }
        assert_eq!(y.into_coeffs().residues(), b);
    }
}

#[test]
fn independent_inverse_and_canonical_squares() {
    // Inject evaluations directly. Coefficient j = 8⁻¹ Σ (i+1) pointᵢ^(−j).
    let basis = [m(17)];
    let ring = Ring::new(8, &basis).unwrap();
    let mut table = [0; 8];
    let t = NegacyclicNtt::new(ring, &[3], &mut table).unwrap();
    let mut values = [1, 2, 3, 4, 5, 6, 7, 8];
    let y = Poly {
        ring,
        form: &t,
        residues: &mut values[..],
    };
    assert_eq!(y.into_coeffs().residues(), [13, 10, 12, 15, 9, 15, 12, 10]);
    assert_eq!(table, [15, 13, 9, 15, 3, 5, 10, 11]);
    // At full width a lazy square can have an extra q before inversion.
    for (q, root) in [
        (113, 35),
        (4_611_686_018_427_322_369, 134_280_192_806_676_741),
    ] {
        let (b, r) = ([m(q)], [root]);
        let t = NegacyclicNtt::new(Ring::new(8, &b).unwrap(), &r, &mut table).unwrap();
        let mut a = [0, 1, 0, 2, 0, 4, 0, 1];
        let mut copy = a;
        let mut square = forward(&t, &mut a);
        let x = forward(&t, &mut copy);
        square.try_mul_assign(&x).unwrap();
        for (&v, &w) in square.residues().iter().zip(x.residues()) {
            assert_eq!(u128::from(v), u128::from(w).pow(2) % u128::from(q));
        }
        assert_eq!(
            square.into_coeffs().residues(),
            [q - 18, 0, q - 19, 0, q - 4, 0, 11, 0]
        );
    }
}

#[test]
fn temporary_products_check_sizes_then_clear_even_on_late_failure() {
    let b = [17, 97].map(m);
    let mut table = [0; 16];
    let t = NegacyclicNtt::new(Ring::new(8, &b).unwrap(), &[3, 18], &mut table).unwrap();
    let (mut left, mut right) = ([99; 17], [99; 19]);
    for (a, b) in [(15, 16), (16, 15), (0, 0)] {
        let result: Result<(), PolyError> = t.with_temporary_product(
            &mut left[..a],
            &mut right[..b],
            |_, _| panic!(),
            |_| panic!(),
        );
        assert_eq!(result, Err(WrongLength));
        assert_eq!((left, right), ([99; 17], [99; 19]));
    }
    // X⁷·X = −1 in both limbs. A rejected fill, a bad last residue
    // and a conversion failure must leave no input or staging bytes behind.
    for stop in ["fill", "left", "right", "convert", "success"] {
        left.fill(99);
        right.fill(99);
        let mut bytes = [42; 19];
        let result = t.with_temporary_product(
            &mut left,
            &mut right,
            |a, b| {
                assert_eq!(a, [0; 16]);
                assert_eq!(b, [0; 16]);
                if stop == "fill" {
                    return Err(WrongLength);
                }
                a[7] = 1;
                a[15] = if stop == "left" { 97 } else { 1 };
                b[1] = 1;
                b[9] = if stop == "right" { 97 } else { 1 };
                Ok(())
            },
            |p| {
                with_temporary_bytes(&mut bytes[1..18], |buf| {
                    for (d, &x) in buf.iter_mut().zip(p.residues()) {
                        *d = x as u8
                    }
                    if stop == "convert" {
                        return Err(WrongLength);
                    }
                    Ok([buf[0], buf[8]])
                })
            },
        );
        let expected = match stop {
            "success" => Ok([16, 96]),
            "left" | "right" => Err(NonCanonicalResidue),
            _ => Err(WrongLength),
        };
        assert_eq!(result, expected);
        assert_eq!((left, right), ([0; 17], [0; 19]));
        assert_eq!([bytes[0], bytes[18]], [42; 2]);
        if matches!(stop, "convert" | "success") {
            assert_eq!(bytes[1..18], [0; 17])
        }
    }
}

#[cfg(panic = "unwind")]
#[test]
fn unwinding_clears_nested_storage() {
    extern crate std;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let (mut words, mut bytes) = ([7; 16], [3; 12]);
    let result = catch_unwind(AssertUnwindSafe(|| {
        with_temporary_residues(&mut words, |_| {
            with_temporary_bytes(&mut bytes, |_| panic!("cancelled"));
        })
    }));
    assert!(result.is_err());
    assert_eq!((words, bytes), ([0; 16], [0; 12]));
}
