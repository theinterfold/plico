// SPDX-License-Identifier: LGPL-3.0-only

//! Changing only the right operand from `Coeff` to `Ntt` must fail to compile.
//!
//! ```rust
//! use plico_math::rns::{self, Poly};
//! type Left = Poly<'static, rns::Coeff, &'static mut [u64]>;
//! type Right = Poly<'static, rns::Coeff, &'static [u64]>;
//! let _: fn(&mut Left, &Right) -> _ = Poly::try_add_assign;
//! ```
//!
//! ```compile_fail
//! use plico_math::rns::{self, Poly};
//! type Left = Poly<'static, rns::Coeff, &'static mut [u64]>;
//! type Right = Poly<'static, rns::Ntt<'static>, &'static [u64]>;
//! let _: fn(&mut Left, &Right) -> _ = Poly::try_add_assign;
//! ```
//!
//! Pointwise multiplication requires both operands in evaluation form.
//!
//! ```rust
//! use plico_math::rns::{Ntt, Poly};
//! type Evaluations = Poly<'static, Ntt<'static>, &'static mut [u64]>;
//! let _: fn(&mut Evaluations, &Evaluations) -> _ = Poly::try_mul_assign;
//! ```
//!
//! ```compile_fail
//! use plico_math::rns::{Coeff, Ntt, Poly};
//! type Evaluations = Poly<'static, Ntt<'static>, &'static mut [u64]>;
//! type Coefficients = Poly<'static, Coeff, &'static mut [u64]>;
//! let _: fn(&mut Evaluations, &Coefficients) -> _ = Poly::try_mul_assign;
//! ```
//!
//! A temporary buffer may produce a value, but its borrow must end before cleanup.
//!
//! ```rust
//! use plico_math::rns::with_temporary_residues;
//! let mut residues = [7];
//! assert_eq!(with_temporary_residues(&mut residues, |r| r[0]), 7);
//! assert_eq!(residues, [0]);
//! ```
//!
//! ```compile_fail
//! use plico_math::rns::with_temporary_residues;
//! let mut residues = [7];
//! let escaped = with_temporary_residues(&mut residues, |r| &r[0]);
//! assert_eq!(*escaped, 7);
//! ```
//!
//! A consumer can keep an explicit output, but cannot keep the product's storage.
//!
//! ```rust
//! use plico_math::rns::{NegacyclicNtt, PolyError};
//! fn first(t: &NegacyclicNtt<'_>, a: &mut [u64], b: &mut [u64]) -> Result<u64, PolyError> {
//!     t.with_temporary_product(a, b, |_, _| Ok(()), |p| Ok(p.residues()[0]))
//! }
//! ```
//!
//! ```compile_fail
//! use plico_math::rns::{NegacyclicNtt, PolyError};
//! fn escape<'a>(t: &NegacyclicNtt<'_>, a: &'a mut [u64], b: &'a mut [u64]) -> Result<&'a [u64], PolyError> {
//!     t.with_temporary_product(a, b, |_, _| Ok(()), |p| Ok(p.residues()))
//! }
//! ```
//!
//! The two operands must be disjoint.
//!
//! ```compile_fail,E0499
//! use plico_math::rns::{NegacyclicNtt, PolyError};
//! fn overlap(t: &NegacyclicNtt<'_>, r: &mut [u64]) -> Result<(), PolyError> {
//!     t.with_temporary_product(r, r, |_, _| Ok(()), |_| Ok(()))
//! }
//! ```
//!
//! Conversion storage has the same lifetime restriction.
//!
//! ```compile_fail
//! use plico_math::rns::with_temporary_bytes;
//! let mut storage = [0; 8];
//! let escaped = with_temporary_bytes(&mut storage, |bytes| &bytes[..]);
//! ```

extern crate alloc;

use crate::rns::{
    Modulus, NegacyclicNtt, Ntt, Poly, PolyError, Ring,
    tests::{AUXILIARY, THRESHOLD, TRANSPORT},
    with_temporary_bytes, with_temporary_residues,
};
use alloc::{vec, vec::Vec};

const LEFT: [u64; 16] = [16, 0, 0, 0, 0, 0, 0, 15, 14, 0, 0, 0, 0, 0, 0, 13];
const RIGHT: [u64; 16] = [2, 0, 0, 0, 0, 0, 0, 4, 6, 0, 0, 0, 0, 0, 0, 9];
// The constant and X⁷ terms sum to 18 and 19 (1 and 2 mod 17), then 20 and 22 mod 97.
const SUM: [u64; 16] = [1, 0, 0, 0, 0, 0, 0, 2, 20, 0, 0, 0, 0, 0, 0, 22];

fn modulus(q: u64) -> Modulus {
    Modulus::new(q).unwrap()
}

fn forward<'r, 'a>(
    ring: Ring<'r>,
    transform: Ntt<'r>,
    residues: &'a mut [u64],
) -> Poly<'r, Ntt<'r>, &'a mut [u64]> {
    ring.import_coeffs_mut(residues)
        .unwrap()
        .into_ntt(transform)
        .unwrap()
}

fn mul_mod(a: u64, b: u64, q: u64) -> u64 {
    (u128::from(a) * u128::from(b) % u128::from(q)) as u64
}

// Generate the odd powers in exponent order, then look up each evaluation slot.
fn points(n: usize, q: u64, root: u64) -> Vec<u64> {
    let step = mul_mod(root, root, q);
    let mut powers = vec![root; n];
    for i in 1..n {
        powers[i] = mul_mod(powers[i - 1], step, q);
    }
    (0..n)
        .map(|j| powers[j.reverse_bits() >> (usize::BITS - n.ilog2())])
        .collect()
}

fn signed_product(a: &[u64], b: &[u64], q: u64) -> Vec<u64> {
    let n = a.len();
    let mut product = vec![0_i128; n];
    for (i, &x) in a.iter().enumerate() {
        for (j, &y) in b.iter().enumerate() {
            // Reduce each term: a single product fits in i128 even at 62 bits.
            let term = i128::from(x) * i128::from(y) % i128::from(q);
            product[(i + j) % n] += if i + j < n { term } else { -term };
        }
    }
    product
        .iter()
        .map(|x| x.rem_euclid(i128::from(q)) as u64)
        .collect()
}

fn reject_transform(ring: Ring<'_>, roots: &[u64], len: usize, expected: PolyError) {
    let mut table = vec![u64::MAX; len];
    let error = NegacyclicNtt::new(ring, roots, &mut table).err();
    assert_eq!(error, Some(expected), "roots={roots:?}, table length={len}");

    let unchanged = table.iter().all(|&x| x == u64::MAX);
    assert!(unchanged, "table modified: len={len}, roots={roots:?}");
}

#[test]
fn addition_reuses_storage_across_independently_restored_rings() {
    let basis = [17, 97].map(modulus);
    let restored = [17, 97].map(modulus);
    let mut dst = LEFT;
    let src = RIGHT;
    let ptr = dst.as_ptr();
    let ring = Ring::new(8, &basis).unwrap();
    let other = Ring::new(8, &restored).unwrap();
    let mut a = ring.import_coeffs_mut(&mut dst).unwrap();
    let b = other.import_coeffs(&src).unwrap();

    assert_eq!(a.residues().as_ptr(), ptr);
    assert_eq!(b.residues().as_ptr(), src.as_ptr());
    a.try_add_assign(&b).unwrap();
    assert_eq!(a.ring().degree(), 8);
    assert!(a.ring().moduli() == basis);
    assert_eq!(a.residues(), SUM);
    assert_eq!(a.residues().as_ptr(), ptr);
    assert_eq!(dst, SUM);
}

#[test]
fn ring_checks_degree_and_distinct_moduli() {
    let basis = [17, 97, 17].map(modulus);
    for n in [0, 3, 12] {
        assert!(matches!(
            Ring::new(n, &basis[..2]),
            Err(PolyError::InvalidDegree)
        ));
    }
    assert!(matches!(Ring::new(8, &[]), Err(PolyError::EmptyBasis)));
    for repeated in [basis, [17, 97, 97].map(modulus)] {
        assert!(matches!(
            Ring::new(8, &repeated),
            Err(PolyError::DuplicateModulus)
        ));
    }
    let wide = [17, (1 << 32) + 17].map(modulus);
    assert!(Ring::new(8, &wide).is_ok());
}

#[test]
fn addition_needs_no_inverse_between_limbs() {
    let basis = [9, 15].map(modulus);
    let ring = Ring::new(1, &basis).unwrap();
    let mut dst = [8, 14];
    let mut a = ring.import_coeffs_mut(&mut dst).unwrap();
    a.try_add_assign(&ring.import_coeffs(&[2, 2]).unwrap())
        .unwrap();
    assert_eq!(dst, [1, 1]);
}

#[test]
fn payload_size_is_exact_and_fits_a_slice_on_this_target() {
    let basis = [17, 97, 113, 193, 241, 257].map(modulus);
    let six = Ring::new(16_384, &basis).unwrap();
    assert_eq!(six.residue_count(), 98_304);
    assert_eq!(six.byte_len(), 786_432);
    assert_eq!(Ring::new(16_384, &basis[..2]).unwrap().byte_len(), 262_144);

    // At 2^(w-4) residues, the bytes fit usize but exceed isize::MAX.
    // Twice that overflows the byte count; 2^(w-1) × 2 overflows the residue count.
    let limit = 1usize << (usize::BITS - 4);
    assert_eq!(
        Ring::new(limit / 2, &basis[..1]).unwrap().residue_count(),
        limit / 2
    );
    for (n, limbs) in [(limit, 1), (limit / 2, 2), (limit * 2, 1), (limit * 8, 2)] {
        assert!(matches!(
            Ring::new(n, &basis[..limbs]),
            Err(PolyError::CapacityExceeded)
        ));
    }
}

#[test]
fn imports_require_exact_length_and_canonical_residues_in_each_limb() {
    let basis = [17, 97].map(modulus);
    let ring = Ring::new(2, &basis).unwrap();
    let valid = [0, 16, 17, 96];
    assert_eq!(ring.import_coeffs(&valid).unwrap().residues(), valid);
    for invalid in [&[][..], &[0, 0, 0], &[0, 0, 0, 0, 0]] {
        assert!(matches!(
            ring.import_coeffs(invalid),
            Err(PolyError::WrongLength)
        ));
    }
    assert!(matches!(
        ring.import_coeffs_mut(&mut [0; 3]),
        Err(PolyError::WrongLength)
    ));
    for (i, value) in [(0, 17), (1, 1 << 32), (2, u64::MAX), (3, 97)] {
        let mut input = valid;
        input[i] = value;
        let before = input;
        assert!(matches!(
            ring.import_coeffs(&input),
            Err(PolyError::NonCanonicalResidue)
        ));
        assert!(matches!(
            ring.import_coeffs_mut(&mut input),
            Err(PolyError::NonCanonicalResidue)
        ));
        assert_eq!(input, before);
    }
}

#[test]
fn addition_matches_integer_arithmetic_in_each_limb() {
    let moduli = [2, 17, THRESHOLD[0].0, (1 << 62) - 1];
    let basis = moduli.map(modulus);
    let ring = Ring::new(8, &basis).unwrap();
    let mut dst = [0; 32];
    let mut src = [0; 32];
    let mut expected = [0; 32];
    for (i, &q) in moduli.iter().enumerate() {
        for j in 0..8 {
            let index = 8 * i + j;
            let a = [0, 1, q / 2, q - 1][j % 4];
            let b = if j < 4 { 1 } else { q - 1 };
            dst[index] = a;
            src[index] = b;
            expected[index] = ((u128::from(a) + u128::from(b)) % u128::from(q)) as u64;
        }
    }
    let mut a = ring.import_coeffs_mut(&mut dst).unwrap();
    a.try_add_assign(&ring.import_coeffs(&src).unwrap())
        .unwrap();
    assert_eq!(dst, expected);
}

#[test]
fn addition_checks_the_high_bits_of_each_modulus() {
    let moduli = [17, 97, 113, 193];
    let basis = moduli.map(modulus);
    let ring = Ring::new(1, &basis).unwrap();
    for i in 0..moduli.len() {
        let mut changed = moduli;
        changed[i] += 1 << 32;
        let other_basis = changed.map(modulus);
        let other = Ring::new(1, &other_basis).unwrap();
        let mut dst = [1, 2, 3, 4];
        let mut a = ring.import_coeffs_mut(&mut dst).unwrap();
        let b = other.import_coeffs(&[1; 4]).unwrap();
        assert_eq!(a.try_add_assign(&b), Err(PolyError::RingMismatch));
        assert_eq!(dst, [1, 2, 3, 4]);
    }
}

#[test]
fn incompatible_rings_reject_before_writing_even_the_first_limb() {
    let basis = [17, 97].map(modulus);
    let ring = Ring::new(8, &basis).unwrap();
    // All the input residues are valid under every modulus. Only the ring differs.
    for (n, moduli) in [
        (8, &[97, 17].map(modulus)[..]),
        (8, &[17, 113].map(modulus)),
        (8, &[modulus(17)]),
        (4, &basis),
        (4, &[17, 97, 113, 193].map(modulus)),
    ] {
        let other = Ring::new(n, moduli).unwrap();
        let b = other
            .import_coeffs(&RIGHT[..other.residue_count()])
            .unwrap();
        let mut dst = LEFT;
        let mut a = ring.import_coeffs_mut(&mut dst).unwrap();
        assert_eq!(a.try_add_assign(&b), Err(PolyError::RingMismatch));
        assert_eq!(dst, LEFT);
    }
}

#[test]
fn transform_setup_checks_all_public_parameters_before_filling_the_table() {
    use PolyError::*;
    let basis = [17, 97].map(modulus);
    let ring = Ring::new(8, &basis).unwrap();
    // 9 is a primitive eighth root mod 17. Degree four is valid but unsupported.
    let small = Ring::new(4, &basis[..1]).unwrap();
    reject_transform(small, &[9], 4, UnsupportedDegree);

    for roots in [&[3][..], &[3, 18, 18]] {
        reject_transform(ring, roots, 16, WrongLength);
    }
    // Two limbs require exactly 16 words. Checking only divisibility by
    // the degree would also accept a missing or extra limb.
    for len in [0, 8, 15, 17, 24] {
        reject_transform(ring, &[3, 18], len, WrongLength);
    }

    for root in [0, 1, 96, 18 * 18 % 97, 97, 97 + 18, u64::MAX] {
        reject_transform(ring, &[3, root], 16, InvalidRoot);
    }
    // 40⁸ ≡ −1 mod 17²: order alone would accept this composite.
    // 341550071728321 is a strong pseudoprime to the first eight prime bases.
    for (q, root) in [(2, 1), (19, 3), (289, 40), (341_550_071_728_321, 1)] {
        let basis = [17, q].map(modulus);
        reject_transform(
            Ring::new(8, &basis).unwrap(),
            &[3, root],
            16,
            InvalidNttModulus,
        );
    }
}

#[test]
fn multiplication_wraps_with_a_minus_sign_in_the_original_buffer() {
    let basis = [modulus(17)];
    let ring = Ring::new(8, &basis).unwrap();
    let mut table = [0; 8];
    let transform = NegacyclicNtt::new(ring, &[3], &mut table).unwrap();
    for (mut a, mut b, expected) in [
        ([0; 8], [16; 8], [0; 8]),
        // X⁷ · X = X⁸ = −1.
        (
            [0, 0, 0, 0, 0, 0, 0, 1],
            [0, 1, 0, 0, 0, 0, 0, 0],
            [16, 0, 0, 0, 0, 0, 0, 0],
        ),
        // (2 + 3X⁷)(4 + 5X) = 8 − 15 + 10X + 12X⁷.
        (
            [2, 0, 0, 0, 0, 0, 0, 3],
            [4, 5, 0, 0, 0, 0, 0, 0],
            [10, 10, 0, 0, 0, 0, 0, 12],
        ),
    ] {
        let ptr = a.as_ptr();
        let mut left = forward(ring, &transform, &mut a);
        let right = forward(ring, &transform, &mut b);
        assert_eq!(left.residues().as_ptr(), ptr);
        left.try_mul_assign(&right).unwrap();
        let product = left.into_coeffs();
        assert_eq!(product.residues().as_ptr(), ptr);
        assert_eq!(a, expected);
    }
}

#[test]
fn ordered_evaluations_and_independent_inverse_pin_the_convention() {
    let basis = [modulus(17)];
    let ring = Ring::new(8, &basis).unwrap();
    let mut table = [0; 8];
    let transform = NegacyclicNtt::new(ring, &[3], &mut table).unwrap();
    // X evaluated at powers 1, 9, 5, 13, 3, 11, 7, 15 of 3.
    let mut x = [0, 1, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        forward(ring, &transform, &mut x).residues(),
        [3, 14, 5, 12, 10, 7, 11, 6]
    );
    let mut dense = [1, 4, 2, 0, 8, 7, 16, 10];
    assert_eq!(
        forward(ring, &transform, &mut dense).residues(),
        [10, 2, 14, 3, 16, 7, 3, 4]
    );

    // Inject known evaluations without calling forward or exposing raw import.
    // Coefficient j = 15 · Σᵢ (i+1) · pointᵢ^(−j) mod 17.
    let mut evaluations = [1, 2, 3, 4, 5, 6, 7, 8];
    let supplied = Poly {
        ring,
        form: &transform,
        residues: &mut evaluations[..],
    };
    assert_eq!(
        supplied.into_coeffs().residues(),
        [13, 10, 12, 15, 9, 15, 12, 10]
    );
    // 8⁻¹ followed by powers 4, 2, 6, 1, 5, 3, 7 of 3.
    assert_eq!(table, [15, 13, 9, 15, 3, 5, 10, 11]);
}

#[test]
fn independently_restored_transforms_compose_but_order_changes_reject() {
    let basis = [17, 97].map(modulus);
    let restored = [17, 97].map(modulus);
    let ring = Ring::new(8, &basis).unwrap();
    let other = Ring::new(8, &restored).unwrap();
    let mut table = [0; 16];
    let transform = NegacyclicNtt::new(ring, &[3, 18], &mut table).unwrap();
    let mut a = LEFT;
    let mut left = forward(ring, &transform, &mut a);
    let before = left.residues().to_vec();
    // Cubing a primitive root still gives a primitive root but permutes the points.
    for roots in [[10, 18], [3, 12], [3, 18]] {
        let mut table = [0; 16];
        let t = NegacyclicNtt::new(other, &roots, &mut table).unwrap();
        let mut b = RIGHT;
        let right = forward(other, &t, &mut b);
        if roots == [3, 18] {
            left.try_mul_assign(&right).unwrap();
        } else {
            assert_eq!(left.try_mul_assign(&right), Err(PolyError::OrderMismatch));
            assert_eq!(left.residues(), before);
        }
        assert_eq!(right.into_coeffs().residues(), RIGHT);
    }
    let product = left.into_coeffs();
    for (i, q) in [17, 97].into_iter().enumerate() {
        let limb = i * 8..(i + 1) * 8;
        assert_eq!(
            product.residues()[limb.clone()],
            signed_product(&LEFT[limb.clone()], &RIGHT[limb], q)
        );
    }
}

#[test]
fn both_forward_and_pointwise_multiplication_check_the_entire_ring_before_writing() {
    let basis = [17, 97].map(modulus);
    let ring = Ring::new(8, &basis).unwrap();
    let mut table = [0; 16];
    let transform = NegacyclicNtt::new(ring, &[3, 18], &mut table).unwrap();
    for (n, qs, roots) in [
        (8, &[97, 17][..], &[18, 3][..]),
        (8, &[17, 113], &[3, 35]),
        (8, &[17], &[3]),
        (16, &[97], &[55]),
    ] {
        let basis: Vec<_> = qs.iter().copied().map(modulus).collect();
        let other = Ring::new(n, &basis).unwrap();
        let mut table = vec![0; other.residue_count()];
        let t = NegacyclicNtt::new(other, roots, &mut table).unwrap();
        let mut a = LEFT;
        let coeffs = ring.import_coeffs_mut(&mut a).unwrap();
        assert_eq!(coeffs.into_ntt(&t).err(), Some(PolyError::RingMismatch));
        assert_eq!(a, LEFT);

        let mut b = RIGHT;
        let mut left = forward(ring, &transform, &mut a);
        let right = forward(other, &t, &mut b[..other.residue_count()]);
        let before = left.residues().to_vec();
        assert_eq!(left.try_mul_assign(&right), Err(PolyError::RingMismatch));
        assert_eq!(left.residues(), before);
    }
}

#[test]
fn small_transforms_match_direct_evaluation_and_signed_convolution() {
    for (n, q, root) in [
        (8, 17, 3),
        (8, 17, 12),
        (8, 97, 18),
        (16, 97, 55),
        (32, 193, 87),
    ] {
        let basis = [modulus(q)];
        let ring = Ring::new(n, &basis).unwrap();
        let mut table = vec![0; n];
        let roots = [root];
        let transform = NegacyclicNtt::new(ring, &roots, &mut table).unwrap();
        let points = points(n, q, root);
        let mut b: Vec<_> = (0..n).map(|j| [q - 1, 1, q / 2, 2][j % 4]).collect();
        let original = b.clone();
        let right = forward(ring, &transform, &mut b);
        for index in 0..=n {
            let mut a = vec![0; n];
            if index < n {
                a[index] = 1;
            } else {
                for (j, x) in a.iter_mut().enumerate() {
                    *x = (7 * j as u64 + 13) % q;
                }
            }
            let product = signed_product(&a, &original, q);
            let mut input = a.clone();
            let mut left = forward(ring, &transform, &mut input);
            for (&x, &value) in points.iter().zip(left.residues()) {
                let expected = a.iter().rev().fold(0, |acc, &c| (acc * x + c) % q);
                assert_eq!(value, expected);
            }
            left.try_mul_assign(&right).unwrap();
            assert!(left.residues().iter().all(|&x| x < q));
            assert_eq!(left.into_coeffs().residues(), product);
        }
        assert_eq!(right.into_coeffs().residues(), original);
    }
}

#[test]
fn profile_and_auxiliary_transforms_match_the_ordered_points_and_dense_products() {
    // Changing the primitive root permutes the evaluation slots
    // while leaving coefficient products unchanged.
    // Include the largest primes ≡ 1 mod 32768 below 2⁶².
    let wide = [
        (4_611_686_018_427_322_369, 2_345_371_300_585_259_610),
        (4_611_686_018_427_289_601, 2_639_596_955_355_902_086),
        (4_611_686_018_425_815_041, 3_059_549_900_497_604_997),
    ];

    let n = 16_384;
    for params in [&THRESHOLD[..], &TRANSPORT, &AUXILIARY, &wide] {
        let basis: Vec<_> = params.iter().map(|&(q, _)| modulus(q)).collect();
        let roots: Vec<_> = params.iter().map(|&(_, root)| root).collect();
        let ring = Ring::new(n, &basis).unwrap();
        let mut table = vec![0; ring.residue_count()];
        let transform = NegacyclicNtt::new(ring, &roots, &mut table).unwrap();
        let mut x = vec![0; ring.residue_count()];
        for limb in x.chunks_exact_mut(n) {
            limb[1] = 1;
        }
        let image = forward(ring, &transform, &mut x);
        for (&(q, root), limb) in params.iter().zip(image.residues().chunks_exact(n)) {
            assert_eq!(limb, points(n, q, root));
        }

        // Supply an impulse at slot zero independently of forward. Its inverse
        // has coefficient cⱼ = n⁻¹ ψ⁻ʲ, so n·cⱼ·ψʲ must be 1 in every limb.
        let mut impulse = vec![0; ring.residue_count()];
        for limb in impulse.chunks_exact_mut(n) {
            limb[0] = 1;
        }
        let supplied = Poly {
            ring,
            form: &transform,
            residues: &mut impulse[..],
        };
        let inverse = supplied.into_coeffs();
        for (&(q, root), limb) in params.iter().zip(inverse.residues().chunks_exact(n)) {
            let mut factor = n as u64;
            for &value in limb {
                assert!(value < q);
                assert_eq!(mul_mod(value, factor, q), 1);
                factor = mul_mod(factor, root, q);
            }
        }

        let mut a = Vec::new();
        let mut b = Vec::new();
        let mut expected = Vec::new();
        for &(q, _) in params {
            a.resize(a.len() + n, q - 1);
            let limb: Vec<_> = (1..=n as u64)
                .map(|j| if j % 2 == 1 { q - j } else { j })
                .collect();
            // All aᵢ = −1. At coefficient j, terms b₀..bⱼ enter negatively;
            // the rest wrap and enter positively. The sum fits in 76 bits.
            let mut sum: i128 = limb.iter().copied().map(i128::from).sum();
            for &value in &limb {
                sum -= 2 * i128::from(value);
                expected.push(sum.rem_euclid(i128::from(q)) as u64);
            }
            b.extend(limb);
        }
        let original = b.clone();
        let mut left = forward(ring, &transform, &mut a);
        let right = forward(ring, &transform, &mut b);
        left.try_mul_assign(&right).unwrap();
        assert_eq!(left.into_coeffs().residues(), expected);
        assert_eq!(right.into_coeffs().residues(), original);
        for (&(q, _), limb) in params.iter().zip(table.chunks_exact(n)) {
            assert_eq!(mul_mod(n as u64, limb[0], q), 1);
            assert!(limb.iter().all(|&x| x < q));
        }
    }
}

#[test]
fn import_counts_invalid_residues_across_the_entire_basis() {
    let basis = [17, 97].map(modulus);
    let ring = Ring::new(2, &basis).unwrap();
    for (input, invalid) in [
        ([16, 0, 17, 96], 0),
        ([17, 0, 17, 96], 1),
        ([16, 0, 17, 97], 1),
        ([17, 18, 96, 97], 3),
        ([u64::MAX; 4], 4),
    ] {
        assert_eq!(ring.noncanonical_count(&input), invalid);
        assert_eq!(ring.import_coeffs(&input).is_ok(), invalid == 0);
    }
}

#[test]
fn temporary_residues_clear_both_operands_and_unused_words_after_a_product() {
    let basis = [modulus(17)];
    let ring = Ring::new(8, &basis).unwrap();
    let mut table = [0; 8];
    let transform = NegacyclicNtt::new(ring, &[3], &mut table).unwrap();
    let mut buffer = [u64::MAX; 20];
    for (a, b) in [
        ([0; 8], [16; 8]),
        ([0, 0, 0, 0, 0, 0, 0, 1], [0, 1, 0, 0, 0, 0, 0, 0]),
        ([16; 8], [16; 8]),
        ([1, 2, 3, 4, 5, 6, 7, 8], [16; 8]),
    ] {
        let expected = signed_product(&a, &b, 17);
        for (lhs, rhs) in [(a, b), (b, a)] {
            buffer.fill(u64::MAX);
            with_temporary_residues(&mut buffer[1..19], |residues| {
                let (left, right) = residues[..16].split_at_mut(8);
                left.copy_from_slice(&lhs);
                right.copy_from_slice(&rhs);
                let mut x = forward(ring, &transform, left);
                let y = forward(ring, &transform, right);
                x.try_mul_assign(&y).unwrap();
                assert_eq!(x.into_coeffs().residues(), expected);
            });
            assert_eq!(buffer[1..19], [0; 18]);
            assert_eq!([buffer[0], buffer[19]], [u64::MAX; 2]);
        }
    }
}

#[test]
fn temporary_residues_clear_on_rejection_and_late_cancellation() {
    let basis = [17, 97].map(modulus);
    let ring = Ring::new(8, &basis).unwrap();
    for len in [15, 16, 17] {
        let mut residues = vec![u64::MAX; len];
        let result =
            with_temporary_residues(&mut residues, |r| ring.import_coeffs_mut(r).map(|_| ()));
        let error = if len == 16 {
            PolyError::NonCanonicalResidue
        } else {
            PolyError::WrongLength
        };
        assert_eq!(result, Err(error));
        assert_eq!(residues, vec![0; len]);
    }

    let mut table = [0; 16];
    let transform = NegacyclicNtt::new(ring, &[3, 18], &mut table).unwrap();
    for (roots, cancel, expected) in [
        ([3, 12], false, Err(PolyError::OrderMismatch)),
        ([3, 18], true, Ok(None)),
        // The first limb's constant term is 16·2 = 15 mod 17.
        ([3, 18], false, Ok(Some(15))),
    ] {
        let mut other_table = [0; 16];
        let other = NegacyclicNtt::new(ring, &roots, &mut other_table).unwrap();
        let mut a = LEFT;
        let mut b = RIGHT;
        let result = with_temporary_residues(&mut a, |lhs| {
            with_temporary_residues(&mut b, |rhs| {
                let mut x = ring.import_coeffs_mut(lhs)?.into_ntt(&transform)?;
                let y = ring.import_coeffs_mut(rhs)?.into_ntt(&other)?;
                x.try_mul_assign(&y)?;
                if cancel {
                    return Ok(None);
                }
                Ok(Some(x.into_coeffs().residues()[0]))
            })
        });
        assert_eq!(result, expected);
        assert_eq!(a, [0; 16]);
        assert_eq!(b, [0; 16]);
    }
}

#[cfg(panic = "unwind")]
#[test]
fn temporary_residues_clear_during_unwinding() {
    extern crate std;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let mut residues = LEFT;
    let result = catch_unwind(AssertUnwindSafe(|| {
        with_temporary_residues(&mut residues, |r| {
            r.fill(42);
            panic!("cancelled");
        });
    }));
    assert!(result.is_err());
    assert_eq!(residues, [0; 16]);
}

#[test]
fn temporary_product_checks_both_capacities_before_filling() {
    let basis = [17, 97].map(modulus);
    let ring = Ring::new(8, &basis).unwrap();
    let mut table = [0; 16];
    let transform = NegacyclicNtt::new(ring, &[3, 18], &mut table).unwrap();
    let mut left = [u64::MAX; 18];
    let mut right = [u64::MAX; 20];
    for (a, b) in [(15, 16), (16, 15), (0, 0)] {
        let result = transform.with_temporary_product(
            &mut left[..a],
            &mut right[..b],
            |_, _| panic!("short operand was filled"),
            |_| -> Result<(), PolyError> { panic!("short operand was used") },
        );
        assert_eq!(result, Err(PolyError::WrongLength));
        assert_eq!(left, [u64::MAX; 18]);
        assert_eq!(right, [u64::MAX; 20]);
    }

    for extra in [0, 2] {
        right.fill(u64::MAX);
        let start = left[1..].as_ptr();
        let result: Result<_, PolyError> = transform.with_temporary_product(
            &mut left[1..17],
            &mut right[1..17 + extra],
            |a, b| {
                assert_eq!(a, [0; 16]);
                assert_eq!(b, [0; 16]);
                for i in [0, 8] {
                    a[i + 7] = 1;
                    b[i + 1] = 1;
                }
                Ok(())
            },
            |product| {
                assert_eq!(product.residues().as_ptr(), start);
                // X⁷ · X = −1 in each limb.
                let mut expected = [0; 16];
                expected[0] = 16;
                expected[8] = 96;
                assert_eq!(product.residues(), expected);
                Ok(product.residues()[8])
            },
        );
        assert_eq!(result, Ok(96));
        assert_eq!(left[1..17], [0; 16]);
        assert!(right[1..17 + extra].iter().all(|&x| x == 0));
        assert_eq!(
            [left[0], left[17], right[0], right[17 + extra]],
            [u64::MAX; 4]
        );
    }
}

#[test]
fn temporary_product_clears_failed_inputs_and_partial_conversions_before_reuse() {
    #[derive(PartialEq)]
    enum Stop {
        Fill,
        BadLeft,
        BadRight,
        Product,
        Conversion,
        Success,
    }
    use Stop::*;

    #[derive(Debug, PartialEq, Eq)]
    enum Error {
        Arithmetic(PolyError),
        Cancelled,
        Conversion,
    }

    impl From<PolyError> for Error {
        fn from(error: PolyError) -> Self {
            Self::Arithmetic(error)
        }
    }

    let basis = [17, 97].map(modulus);
    let ring = Ring::new(8, &basis).unwrap();
    let mut table = [0; 16];
    let transform = NegacyclicNtt::new(ring, &[3, 18], &mut table).unwrap();
    let mut left = [0; 17];
    let mut right = [0; 19];
    let mut staging = [0xa5; 21];
    for stop in [Fill, BadLeft, BadRight, Product, Conversion, Success] {
        left.fill(u64::MAX);
        right.fill(u64::MAX);
        staging.fill(0xa5);
        let mut output = [0xff; 16];
        let result = transform.with_temporary_product(
            &mut left,
            &mut right,
            |a, b| {
                a.copy_from_slice(&LEFT);
                if stop == Fill {
                    return Err(Error::Cancelled);
                }
                b.copy_from_slice(&RIGHT);
                if stop == BadLeft {
                    a[15] = 97;
                }
                if stop == BadRight {
                    b[15] = 97;
                }
                Ok(())
            },
            |product| {
                if stop == Product {
                    return Err(Error::Cancelled);
                }
                // Test conversion only: both primes fit in one byte. Publish
                // the caller-owned output only after the final byte succeeds.
                with_temporary_bytes(&mut staging[1..20], |bytes| {
                    for (i, &x) in product.residues().iter().enumerate() {
                        bytes[i] = u8::try_from(x).map_err(|_| Error::Conversion)?;
                        if stop == Conversion && i == 14 {
                            return Err(Error::Conversion);
                        }
                    }
                    output.copy_from_slice(&bytes[..16]);
                    Ok(())
                })
            },
        );
        let expected = match stop {
            Fill | Product => Err(Error::Cancelled),
            BadLeft | BadRight => Err(Error::Arithmetic(PolyError::NonCanonicalResidue)),
            Conversion => Err(Error::Conversion),
            Success => Ok(()),
        };
        assert_eq!(result, expected);
        assert_eq!(left, [0; 17]);
        assert_eq!(right, [0; 19]);
        assert_eq!([staging[0], staging[20]], [0xa5; 2]);
        if matches!(stop, Conversion | Success) {
            assert_eq!(staging[1..20], [0; 19]);
        } else {
            assert_eq!(staging[1..20], [0xa5; 19]);
        }
        if stop == Success {
            // Only degrees 0, 7 and 14 occur. X¹⁴ = −X⁶ gives −60 and −117.
            assert_eq!(output, [15, 0, 0, 0, 0, 0, 8, 9, 84, 0, 0, 0, 0, 0, 77, 10]);
        } else {
            assert_eq!(output, [0xff; 16]);
        }
    }
}

#[cfg(panic = "unwind")]
#[test]
fn temporary_product_clears_during_unwinding() {
    extern crate std;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let basis = [modulus(17)];
    let ring = Ring::new(8, &basis).unwrap();
    let mut table = [0; 8];
    let transform = NegacyclicNtt::new(ring, &[3], &mut table).unwrap();
    for during_fill in [true, false] {
        let mut left = [u64::MAX; 9];
        let mut right = [u64::MAX; 9];
        let mut staging = [0xa5; 10];
        let result = catch_unwind(AssertUnwindSafe(|| {
            transform.with_temporary_product(
                &mut left,
                &mut right,
                |a, b| {
                    a.fill(2);
                    b.fill(3);
                    if during_fill {
                        panic!("fill cancelled");
                    }
                    Ok(())
                },
                |_| -> Result<(), PolyError> {
                    with_temporary_bytes(&mut staging, |bytes| {
                        bytes[..8].fill(42);
                        panic!("conversion cancelled");
                    })
                },
            )
        }));
        assert!(result.is_err());
        assert_eq!(left, [0; 9]);
        assert_eq!(right, [0; 9]);
        assert_eq!(staging, if during_fill { [0xa5; 10] } else { [0; 10] });
    }
}

#[test]
fn addition_reaches_the_second_half_of_every_limb() {
    // Adding the index to 492 puts 500 and 501 on either side of Q/2.
    // A loop capped at eight words would miss both.
    let moduli = [7, 11, 13];
    let basis = moduli.map(modulus);
    let ring = Ring::new(16, &basis).unwrap();
    let mut dst: [u64; 48] = core::array::from_fn(|i| 492 % moduli[i / 16]);
    let src: [u64; 48] = core::array::from_fn(|i| (i % 16) as u64 % moduli[i / 16]);
    let mut sum = ring.import_coeffs_mut(&mut dst).unwrap();
    sum.try_add_assign(&ring.import_coeffs(&src).unwrap())
        .unwrap();

    for (limb, q) in sum.residues().chunks_exact(16).zip(moduli) {
        for (j, &value) in limb.iter().enumerate() {
            assert_eq!(value, (492 + j as u64) % q, "q={q}, j={j}");
        }
    }
}

#[test]
fn pointwise_squares_are_canonical_before_inversion() {
    // Set Y = X² so Y⁴ = −1. For A(Y) = 1 + 2Y + 4Y² + Y³,
    // X·A(Y) takes opposite values at x and −x, so their squares agree.
    // The roots are 6⁷ mod 113 and 7^((q−1)/16) mod the wide prime.
    for (q, root) in [
        (113, 35),
        (4_611_686_018_427_322_369, 134_280_192_806_676_741),
    ] {
        let basis = [modulus(q)];
        let ring = Ring::new(8, &basis).unwrap();
        let mut table = [0; 8];
        let roots = [root];
        let transform = NegacyclicNtt::new(ring, &roots, &mut table).unwrap();
        let mut a = [0, 1, 0, 2, 0, 4, 0, 1];
        let mut b = a;
        let mut square = forward(ring, &transform, &mut a);
        let rhs = forward(ring, &transform, &mut b);
        square.try_mul_assign(&rhs).unwrap();

        // The inverse would accept an extra q in slot 1 of the wide case.
        for (j, (&value, &x)) in square.residues().iter().zip(rhs.residues()).enumerate() {
            assert_eq!(value, mul_mod(x, x, q), "q={q}, slot={j}");
        }
        // A² = −19 − 4Y + 11Y² + 18Y³, so Y·A² has constant term −18.
        assert_eq!(
            square.into_coeffs().residues(),
            [q - 18, 0, q - 19, 0, q - 4, 0, 11, 0]
        );
    }
}

#[test]
fn a_copied_evaluation_keeps_its_order_when_adding() {
    // Both roots satisfy ψ⁸ = −1 but 3³ changes which evaluations get paired.
    // An orderless copy would allow the wrong sum to reach interpolation.
    let basis = [modulus(17)];
    let ring = Ring::new(8, &basis).unwrap();
    let (mut t, mut u) = ([0; 8], [0; 8]);
    let first = NegacyclicNtt::new(ring, &[3], &mut t).unwrap();
    let other = NegacyclicNtt::new(ring, &[10], &mut u).unwrap();
    let mut a = [1; 8];
    let mut b = [2; 8];
    let x = forward(ring, &first, &mut a);
    let y = forward(ring, &other, &mut b);
    let mut copy = [9; 8];
    assert!(x.copy_to(&mut copy[..7]).is_err());
    assert_eq!(copy, [9; 8]);
    let mut z = x.copy_to(&mut copy).unwrap();
    assert!(z.try_add_evaluations(&y).is_err());
    assert_eq!(z.residues(), x.residues());
    z.try_add_evaluations(&x).unwrap();
    assert_eq!(z.into_coeffs().residues(), [2; 8]);
}
