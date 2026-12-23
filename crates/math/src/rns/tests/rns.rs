// SPDX-License-Identifier: LGPL-3.0-only

use crate::rns::{ModularError::*, Modulus};

#[test]
fn prime_fields_include_small_primes_and_exclude_pseudoprimes() {
    // The transform used to establish q≥17 and odd before this check. Sharing
    // also needs a field when no transform is present.
    for q in 2..512 {
        assert_eq!(
            Modulus::new(q).unwrap().is_prime(),
            (2..q).all(|d| q % d != 0)
        );
    }
    assert!(!Modulus::new(341550071728321).unwrap().is_prime());
}

pub(super) fn modulus(q: u64) -> Modulus {
    Modulus::new(q).unwrap()
}

fn check_arithmetic(q: u64, values: impl IntoIterator<Item = u64> + Clone) {
    let modulus = Modulus::new(q).unwrap();
    let q = i128::from(q);
    let remainder = |x: i128| x.rem_euclid(q) as u64;
    for b in values.clone() {
        let y = modulus.import(b).unwrap();
        let b = i128::from(b);
        assert_eq!(y.negate().into_u64(), remainder(-b));
        for a in values.clone() {
            let x = modulus.import(a).unwrap();
            let a = i128::from(a);
            assert_eq!(x.try_add(&y).unwrap().into_u64(), remainder(a + b));
            assert_eq!(x.try_sub(&y).unwrap().into_u64(), remainder(a - b));
            let k = i128::from(modulus.estimate_product_quotient(x.value, y.value));
            assert!((0..2 * q).contains(&(a * b - k * q)), "a={a}, b={b}, q={q}");
            let expected = remainder(a * b);
            assert_eq!(x.try_mul(&y).unwrap().into_u64(), expected);
            assert_eq!(modulus.reduce((a * b) as u128).into_u64(), expected);
        }
    }
}

fn check_reduction(q: u64) {
    let modulus = Modulus::new(q).unwrap();
    let q = u128::from(q);
    let boundary = 1_u128 << 64;
    for x in [
        0,
        q - 1,
        q,
        q + 1,
        q * q - 1,
        q * q,
        boundary - 1,
        boundary,
        boundary + 1,
        q * (boundary - 1),
        q * (boundary + 1), // At q = 17, dropping the carry leaves 17 instead of 0.
        u128::MAX / q * q,
        u128::MAX,
    ] {
        // A reciprocal estimate can be one short at an exact multiple.
        // Correcting only the remainder preserves the message but loses z.
        assert_eq!(modulus.div_rem(x), (x / q, (x % q) as u64));
        assert_eq!(modulus.reduce(x).into_u64(), (x % q) as u64, "{x} mod {q}");
    }
}

#[test]
fn unsupported_moduli_are_rejected_before_setup() {
    for q in [0, 1, 1 << 62, (1 << 62) + 1, u64::MAX] {
        assert!(matches!(Modulus::new(q), Err(InvalidModulus)));
    }
}

#[test]
fn barrett_reciprocal_matches_floor_division() {
    for exponent in 1..62 {
        let q = 1_u64 << exponent;
        let modulus = Modulus::new(q).unwrap();
        let expected = 1_u128 << (128 - exponent);
        assert_eq!(modulus.barrett_reciprocal, expected, "q = {q}");
    }

    // 2¹²⁸ = 4⁶⁴ leaves remainder 4 modulo 6, so 6·floor(2¹²⁸/6) = 2¹²⁸ − 4.
    let modulus = Modulus::new(6).unwrap();
    assert_eq!(6 * modulus.barrett_reciprocal, u128::MAX - 3);
}

#[test]
fn import_accepts_only_canonical_residues() {
    let modulus = Modulus::new(17).unwrap();
    assert_eq!(modulus.import(0).unwrap().into_u64(), 0);
    assert_eq!(modulus.import(16).unwrap().into_u64(), 16);
    for value in [17, 18, 1 << 32, u64::MAX] {
        assert!(matches!(modulus.import(value), Err(NonCanonicalResidue)));
    }
    assert_eq!(modulus.reduce(17).into_u64(), 0);
}

#[test]
fn binary_operations_accept_independently_restored_equal_moduli() {
    let modulus = Modulus::new(17).unwrap();
    let restored = Modulus::new(17).unwrap();
    let a = modulus.import(16).unwrap();
    let b = restored.import(3).unwrap();
    assert_eq!(a.try_add(&b).unwrap().into_u64(), 2);
    assert_eq!(a.try_sub(&b).unwrap().into_u64(), 13);
    assert_eq!(a.try_mul(&b).unwrap().into_u64(), 14);
}

#[test]
fn equal_values_still_require_the_same_modulus() {
    for (q, other_q) in [(17, 97), (97, 17), (17, (1 << 32) + 17)] {
        let modulus = Modulus::new(q).unwrap();
        let other = Modulus::new(other_q).unwrap();
        let a = modulus.import(16).unwrap();
        let b = other.import(16).unwrap();
        assert!(matches!(a.try_add(&b), Err(ModulusMismatch)));
        assert!(matches!(a.try_sub(&b), Err(ModulusMismatch)));
        assert!(matches!(a.try_mul(&b), Err(ModulusMismatch)));
    }
}

#[test]
fn generalized_shoup_can_underestimate_the_quotient_by_one() {
    // At q = 6, 3·floor(2¹²⁸/6) = 2¹²⁷ − 2. Its high word is 2⁶³ − 1,
    // so multiplying by 4 estimates 1 instead of the exact quotient 2.
    let modulus = Modulus::new(6).unwrap();
    let a = modulus.import(4).unwrap();
    let b = modulus.import(3).unwrap();
    assert_eq!(modulus.estimate_product_quotient(4, 3), 1);
    assert_eq!(a.try_mul(&b).unwrap().into_u64(), 0);

    // W = 2⁶⁴ = 4(q+1), so μ = 4W + 16 and floor((q−1)μ/W) = W−5.
    // The estimate q−3 leaves q+1 because (q−1)² = (q−2)q + 1.
    let q = (1_u64 << 62) - 1;
    let modulus = Modulus::new(q).unwrap();
    let x = modulus.import(q - 1).unwrap();
    assert_eq!(modulus.estimate_product_quotient(q - 1, q - 1), q - 3);
    assert_eq!(x.try_mul(&x).unwrap().into_u64(), 1);
}

#[test]
fn every_pair_of_small_residues_matches_integer_arithmetic() {
    for q in 2..=64 {
        check_arithmetic(q, 0..q);
        check_reduction(q);
    }
}

#[test]
fn word_boundaries_match_integer_arithmetic() {
    // Include (q−1)² at every width: for q>2³² keeping only the low word
    // before reduction can change the expected remainder of one.
    for q in (7..62)
        .flat_map(|b| [(1 << b) - 1, 1 << b, (1 << b) + 1])
        .chain([(1 << 62) - 2, (1 << 62) - 1])
    {
        check_arithmetic(q, [0, 1, 2, q / 2, q / 2 + 1, q - 2, q - 1]);
        check_reduction(q);
    }
}

#[test]
fn lazy_products_allow_one_unreduced_operand() {
    for q in (2..=64).chain([1 << 53, (1 << 62) - 1]) {
        let modulus = Modulus::new(q).unwrap();
        for a in [q, q + 1, q + q / 2, 2 * q - 2, 2 * q - 1] {
            for b in [0, 1, q / 2, q - 2, q - 1] {
                let product = u128::from(a) * u128::from(b);
                let k = modulus.estimate_product_quotient(a, b);
                let lazy = modulus.mul_lazy(a, b);
                assert!(lazy < 2 * q);
                assert_eq!(u128::from(lazy) + u128::from(k) * u128::from(q), product);
                assert_eq!(lazy % q, (product % u128::from(q)) as u64);
            }
        }
    }
}

#[test]
fn one_subtraction_covers_both_correction_ranges() {
    for q in [2, 17, 1 << 61, (1 << 62) - 1] {
        for bound in [q, 2 * q] {
            for x in [0, bound - 1, bound, bound + 1, 2 * bound - 1] {
                assert_eq!(super::subtract_once(x, bound), x % bound);
            }
        }
    }
}

#[test]
fn dropping_a_scalar_requires_cleanup_even_after_import() {
    assert!(core::mem::needs_drop::<crate::rns::Residue<'_>>());
    let modulus = Modulus::new(17).unwrap();
    let x = modulus.import(16).unwrap();
    assert_eq!(x.into_u64(), 16);
}

#[test]
fn barrett_reduces_products_of_full_words() {
    let q = (1_u64 << 62) - 1;
    let modulus = Modulus::new(q).unwrap();
    let word = u128::from(u64::MAX);
    // 2⁶⁴ − 1 = 4q + 3. Keeping only the low word of the square gives 1.
    assert_eq!(modulus.reduce(word * word).into_u64(), 9);
    assert_eq!(modulus.reduce(word * u128::from(q - 1)).into_u64(), q - 3);
}

#[test]
fn public_inverses_exist_exactly_for_units() {
    // Enumerate possible inverses, including even and composite moduli.
    // Nonzero is insufficient: e.g. 3 has no inverse modulo 15.
    for q in 2..80 {
        let m = Modulus::new(q).unwrap();
        for x in 0..2 * q {
            assert_eq!(m.invert_public(x), (1..q).find(|y| x * y % q == 1));
        }
    }
    // The unreduced input 4q+3 exceeds the signed word range. Since
    // q ≡ 2 mod 3, (q+1)/3 is an integer and inverts 3 modulo q.
    let q = (1_u64 << 62) - 2;
    assert_eq!(
        Modulus::new(q).unwrap().invert_public(4 * q + 3),
        Some((q + 1) / 3)
    );
}
