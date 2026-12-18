// SPDX-License-Identifier: LGPL-3.0-only

use crate::rns::{ModularError::*, Modulus};

#[test]
fn unsupported_moduli_are_rejected_before_setup() {
    for p in [0, 1, 1 << 62, (1 << 62) + 1, u64::MAX] {
        assert!(matches!(Modulus::new(p), Err(InvalidModulus)));
    }
}

#[test]
fn import_rejects_a_second_encoding_of_zero() {
    let p = Modulus::new(17).unwrap();
    assert_eq!(p.import(16).unwrap().into_u64(), 16);
    for value in [17, 18, 1 << 32, u64::MAX] {
        assert!(matches!(p.import(value), Err(NonCanonicalResidue)));
        assert!(matches!(
            p.prepare_public_multiplier(value),
            Err(NonCanonicalResidue)
        ));
    }
    assert_eq!(p.reduce(17).into_u64(), 0);
}

#[test]
fn equal_moduli_can_be_restored_independently() {
    let p = Modulus::new(17).unwrap();
    let restored = Modulus::new(17).unwrap();
    let a = p.import(16).unwrap();
    let b = restored.import(3).unwrap();
    let factor = restored.prepare_public_multiplier(3).unwrap();
    assert_eq!(a.try_add(&b).unwrap().into_u64(), 2);
    assert_eq!(a.try_sub(&b).unwrap().into_u64(), 13);
    assert_eq!(a.try_mul(&b).unwrap().into_u64(), 14);
    assert_eq!(a.try_mul_shoup(&factor).unwrap().into_u64(), 14);
}

#[test]
fn equal_values_in_different_moduli_cannot_mix() {
    for (p, other) in [(17, 97), (97, 17), (17, (1 << 32) + 17)] {
        let p = Modulus::new(p).unwrap();
        let other = Modulus::new(other).unwrap();
        let a = p.import(16).unwrap();
        let b = other.import(16).unwrap();
        let factor = other.prepare_public_multiplier(16).unwrap();
        assert!(matches!(a.try_add(&b), Err(ModulusMismatch)));
        assert!(matches!(a.try_sub(&b), Err(ModulusMismatch)));
        assert!(matches!(a.try_mul(&b), Err(ModulusMismatch)));
        assert!(matches!(a.try_mul_shoup(&factor), Err(ModulusMismatch)));
    }
}

#[test]
fn multiplication_keeps_the_full_product() {
    for p in [17, 4_503_599_637_200_897, (1 << 62) - 1] {
        let modulus = Modulus::new(p).unwrap();
        let x = modulus.import(p - 1).unwrap();
        assert_eq!(x.try_mul(&x).unwrap().into_u64(), 1);
    }
}

fn check_arithmetic(p: u64, values: impl IntoIterator<Item = u64> + Clone) {
    let modulus = Modulus::new(p).unwrap();
    let remainder = |x: i128| x.rem_euclid(i128::from(p)) as u64;
    for b in values.clone() {
        let factor = modulus.prepare_public_multiplier(b).unwrap();
        let y = modulus.import(b).unwrap();
        let b = i128::from(b);
        assert_eq!(y.negate().into_u64(), remainder(-b));
        for a in values.clone() {
            let x = modulus.import(a).unwrap();
            let a = i128::from(a);
            assert_eq!(x.try_add(&y).unwrap().into_u64(), remainder(a + b));
            assert_eq!(x.try_sub(&y).unwrap().into_u64(), remainder(a - b));
            assert_eq!(x.try_mul(&y).unwrap().into_u64(), remainder(a * b));
            assert_eq!(
                x.try_mul_shoup(&factor).unwrap().into_u64(),
                remainder(a * b)
            );
        }
    }
}

#[test]
fn reduction_of_word_products_matches_integer_arithmetic() {
    for p in 2..=64 {
        let modulus = Modulus::new(p).unwrap();
        for a in 0..p {
            for b in 0..p {
                let product = a * b;
                assert_eq!(modulus.reduce(u128::from(product)).into_u64(), product % p);
            }
        }
    }
}

#[test]
fn every_pair_of_small_residues_matches_integer_arithmetic() {
    for p in 2..=64 {
        check_arithmetic(p, 0..p);
        check_reduction(p);
    }
}

#[test]
fn profile_and_near_limit_moduli_match_integer_arithmetic() {
    for p in [
        65_537,
        0x0010_0000_0096_0001,
        0x0010_0000_007e_0001,
        0x0010_0000_006f_0001,
        0x0010_0000_006e_0001,
        0x0010_0000_0065_0001,
        0x0010_0000_0050_0001,
        0x0040_0000_0012_0001,
        0x0040_0000_001d_0001,
        1 << 61,
        (1 << 62) - 2,
        (1 << 62) - 1,
    ] {
        check_arithmetic(p, [0, 1, 2, p / 2, p / 2 + 1, p - 2, p - 1]);
        check_reduction(p);
    }
}

fn check_reduction(p: u64) {
    let modulus = Modulus::new(p).unwrap();
    let p = u128::from(p);
    let boundary = 1_u128 << 64;
    for x in [
        0,
        p - 1,
        p,
        p + 1,
        p * p - 1,
        p * p,
        boundary - 1,
        boundary,
        boundary + 1,
        p * (boundary - 1),
        p * (boundary + 1), // At p = 17, dropping the carry leaves 17 instead of 0.
        u128::MAX / p * p,
        u128::MAX,
    ] {
        assert_eq!(modulus.reduce(x).into_u64(), (x % p) as u64, "{x} mod {p}");
    }
}
