// SPDX-License-Identifier: LGPL-3.0-only

use crate::rns::{Modulus, PolyError, Ring};

const LEFT: [u64; 16] = [16, 0, 0, 0, 0, 0, 0, 15, 14, 0, 0, 0, 0, 0, 0, 13];
const RIGHT: [u64; 16] = [2, 0, 0, 0, 0, 0, 0, 4, 6, 0, 0, 0, 0, 0, 0, 9];
// The constant and X⁷ terms sum to 18 and 19 (1 and 2 mod 17), then 20 and 22 mod 97.
const SUM: [u64; 16] = [1, 0, 0, 0, 0, 0, 0, 2, 20, 0, 0, 0, 0, 0, 0, 22];

fn modulus(p: u64) -> Modulus {
    Modulus::new(p).unwrap()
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
    assert_eq!(a.into_residues().as_ptr(), ptr);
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
    assert_eq!(six.word_len(), 98_304);
    assert_eq!(six.byte_len(), 786_432);
    assert_eq!(Ring::new(16_384, &basis[..2]).unwrap().byte_len(), 262_144);

    // At 2^(w-4) words, the bytes fit usize but exceed isize::MAX.
    // Twice that overflows the byte count; 2^(w-1) × 2 overflows the word count.
    let limit = 1usize << (usize::BITS - 4);
    assert_eq!(
        Ring::new(limit / 2, &basis[..1]).unwrap().word_len(),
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
fn every_sum_matches_integer_arithmetic_at_its_own_modulus() {
    let moduli = [2, 17, 4_503_599_637_200_897, (1 << 62) - 1];
    let basis = moduli.map(modulus);
    let ring = Ring::new(8, &basis).unwrap();
    let mut dst = [0; 32];
    let mut src = [0; 32];
    let mut expected = [0; 32];
    for (i, &p) in moduli.iter().enumerate() {
        for j in 0..8 {
            let k = 8 * i + j;
            let a = [0, 1, p / 2, p - 1][j % 4];
            let b = if j < 4 { 1 } else { p - 1 };
            dst[k] = a;
            src[k] = b;
            expected[k] = ((u128::from(a) + u128::from(b)) % u128::from(p)) as u64;
        }
    }
    let mut a = ring.import_coeffs_mut(&mut dst).unwrap();
    a.try_add_assign(&ring.import_coeffs(&src).unwrap())
        .unwrap();
    assert_eq!(dst, expected);
}

#[cfg(feature = "alloc")]
#[test]
fn owned_import_returns_the_same_buffer_on_success_and_failure() {
    use alloc::vec::Vec;

    let basis = [17, 97].map(modulus);
    let ring = Ring::new(8, &basis).unwrap();
    let mut input = Vec::with_capacity(32);
    input.extend_from_slice(&LEFT);
    let ptr = input.as_ptr();
    let capacity = input.capacity();
    let mut a = ring.import_coeffs_owned(input).unwrap();
    assert_eq!(a.residues().as_ptr(), ptr);
    a.try_add_assign(&ring.import_coeffs(&RIGHT).unwrap())
        .unwrap();
    let mut output = a.into_residues();
    assert_eq!(output, SUM);
    assert_eq!(output.as_ptr(), ptr);
    assert_eq!(output.capacity(), capacity);

    output[15] = 97;
    let mut invalid = SUM;
    invalid[15] = 97;
    let rejected = ring.import_coeffs_owned(output).err().unwrap();
    assert_eq!(rejected.kind, PolyError::NonCanonicalResidue);
    assert_eq!(alloc::format!("{rejected:?}"), "NonCanonicalResidue");
    assert_eq!(rejected.residues.as_ptr(), ptr);
    assert_eq!(rejected.residues.capacity(), capacity);
    assert_eq!(rejected.residues, invalid);

    let mut short = rejected.residues;
    short.pop();
    let rejected = ring.import_coeffs_owned(short).err().unwrap();
    assert_eq!(rejected.kind, PolyError::WrongLength);
    assert_eq!(rejected.residues.as_ptr(), ptr);
    assert_eq!(rejected.residues, SUM[..15]);
}

#[test]
fn addition_checks_all_64_bits_of_every_modulus() {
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
        let b = other.import_coeffs(&RIGHT[..other.word_len()]).unwrap();
        let mut dst = LEFT;
        let mut a = ring.import_coeffs_mut(&mut dst).unwrap();
        assert_eq!(a.try_add_assign(&b), Err(PolyError::RingMismatch));
        assert_eq!(dst, LEFT);
    }
}
