// SPDX-License-Identifier: LGPL-3.0-only

use super::{Q, modulus};
use crate::sampling::{Lift, Opening, Purpose, SMUDGING_BOUND, Slot, Split, USER_BOUND, sample};
use plico_math::rns::Ring;
use std::vec::Vec;

fn direct(words: &[u64], q: u64) -> u64 {
    // Bit-at-a-time long division, independent of limb multiplication.
    let mut r = 0;
    for &w in words.iter().rev() {
        for i in (0..64).rev() {
            r = (2 * r + ((w >> i) & 1)) % q;
        }
    }
    r
}

// Reassemble by setting individual bits to catch a shifted split boundary.
fn join([low, high]: &[[u64; 3]; 2]) -> [u64; 5] {
    let mut result = [0; 5];
    for (index, half) in [low, high].into_iter().enumerate() {
        assert!(half[2] < 1 << 17);
        for i in 0..145 {
            let j = 145 * index + i;
            result[j / 64] |= ((half[i / 64] >> (i % 64)) & 1) << (j % 64);
        }
    }
    result
}

// Choose B+j directly, so the signed value has to be j in every field.
// On odd indices reject once. An attempt must not shift another coefficient.
fn smudging_at(j: u32) -> [u64; 6] {
    let lift = sample(&[42; 32], Purpose::Smudging(3), j, |id, out| {
        let index = u32::from_le_bytes(id[54..58].try_into().unwrap());
        if index % 2 == 1 && id[60..] == [0; 4] {
            out.fill(u64::MAX);
        } else {
            out.copy_from_slice(&SMUDGING_BOUND);
            out[0] = u64::from(index);
        }
        true
    })
    .unwrap();
    Q.map(|q| lift.residue(&modulus(q)))
}

#[test]
fn wide_draws_ignore_only_unused_bits() {
    // 2B needs 70 or 290 bits. Leave its highest usable bit set,
    // plus every unused bit. Masking too much changes the accepted
    // offset; masking too little requests a second draw.
    for (purpose, words, bits) in [(Purpose::UserError, 2, 6), (Purpose::Smudging(2), 5, 34)] {
        let mut expected = [0; 5];
        expected[0] = 37;
        expected[words - 1] = 1 << (bits - 1);
        let lift = sample(&[9; 32], purpose, 3, |label, out| {
            assert_eq!(label[60..], [0; 4]);
            out.copy_from_slice(&expected[..words]);
            out[words - 1] |= u64::MAX << bits;
            true
        })
        .unwrap();
        assert_eq!(lift.offset(), &expected);
    }
}

#[test]
fn sampled_offsets_and_splits_require_drop() {
    // These are inline words. Removing the destructor would leave the
    // entire value live; the separate optimized store check covers its body.
    assert!(core::mem::needs_drop::<Lift>());
    assert!(core::mem::needs_drop::<Split>());
}

#[test]
fn rejected_draws_are_local_to_each_worker_and_coefficient() {
    let serial = core::array::from_fn::<_, 32, _>(|j| smudging_at(j as u32));
    let mut reversed = [[0; 6]; 32];
    std::thread::scope(|s| {
        for (i, batch) in reversed.chunks_mut(8).enumerate().rev() {
            s.spawn(move || {
                for (j, out) in batch.iter_mut().enumerate().rev() {
                    *out = smudging_at((8 * i + j) as u32);
                }
            });
        }
    });
    for (j, row) in serial.iter().enumerate() {
        assert_eq!(*row, [j as u64; 6]);
    }
    assert_eq!(reversed, serial);
}

#[test]
fn wide_signed_endpoints_keep_the_integer_and_carry() {
    let mods = Q.map(modulus);
    let small = [
        757878688597980,
        2152400933373332,
        76846116375022,
        1312329270946319,
        338059196710920,
        3324267166445401,
    ];
    let twice = core::array::from_fn::<_, 5, _>(|i| {
        SMUDGING_BOUND[i] << 1
            | if i == 0 {
                0
            } else {
                SMUDGING_BOUND[i - 1] >> 63
            }
    });
    let mut carry = false;
    for words in [
        [0; 5],
        twice,
        SMUDGING_BOUND,
        [1, 0, 0, 0, 0],
        // The low 17 bits of word 2 sum to 65536 + 53405, below 2^17.
        // Reading word 1 on either side would introduce a false carry.
        [0, 131071, 65536, 0, 0],
        // Now 131071 + 118942 carries. Both word-zero values are zero,
        // so substituting either would hide that carry.
        [0, 0, 131071, 0, 0],
        [u64::MAX, u64::MAX, 131071, 0, 0],
    ] {
        let mut calls = 0;
        let x = sample(&[2; 32], Purpose::Smudging(12), 25, |_, out| {
            if calls == 0 {
                out.fill(u64::MAX);
            } else {
                out.copy_from_slice(&words);
            }
            calls += 1;
            true
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(x.offset(), &words);
        let split = x.split().unwrap();
        assert_eq!(join(split.plus()), words);
        let minus = join(split.minus());
        let [low, high] = split.plus();
        assert!(split.quotient(&modulus(97)).is_err());
        // Adding both halves must reproduce 2B across the 145-bit boundary.
        let mut c = 0;
        for (i, &w) in twice.iter().enumerate() {
            let sum = u128::from(words[i]) + u128::from(minus[i]) + c;
            assert_eq!(sum as u64, w);
            c = sum >> 64;
        }
        assert_eq!(c, 0);
        // Subtracting B+e from 2B borrows at bit 145 exactly when adding
        // the two low halves carries. Compare most significant words first.
        let low145 = |w: &[u64; 5]| (w[2] & 131071, w[1], w[0]);
        assert_eq!(split.carry(), u64::from(low145(&words) > low145(&twice)));
        carry |= split.carry() == 1;
        for (i, m) in mods.iter().enumerate() {
            let q = m.value();
            let expected = (direct(&words, q) + q - small[i]) % q;
            assert_eq!(x.residue(m), expected);
            // Check h·(2^145 mod q)+l−(B mod q)−center(e) = q·quotient.
            // Both halves are below 2^145, so −1 ≤ quotient < 2^146.
            // After checking the width, the difference fits in 201 bits;
            // these coprime test moduli have a 224-bit product.
            let r = if expected > q / 2 {
                expected as i128 - q as i128
            } else {
                expected as i128
            };
            let quotient = split.quotient(m).unwrap();
            assert!(quotient == [u64::MAX; 3] || quotient[2] < 1 << 18);
            if words == [0; 5] && small[i] > q / 2 {
                // At −B the centered residue is q−(B mod q) in this limb.
                assert_eq!(quotient, [u64::MAX; 3]);
            }
            for f in [
                1000000007, 1000000009, 2147483647, 998244353, 65537, 167772161, 469762049,
                2013265921,
            ] {
                let lhs = i128::from(direct(high, f)) * i128::from(direct(&[0, 0, 1 << 17], q))
                    + i128::from(direct(low, f))
                    - i128::from(small[i])
                    - r;
                let rhs = i128::from(q) * i128::from(direct(&quotient, f))
                    - i128::from(quotient[2] >> 63)
                        * i128::from(q)
                        * i128::from(direct(&[0, 0, 0, 1], f));
                assert_eq!((lhs - rhs).rem_euclid(i128::from(f)), 0);
            }
        }
    }
    assert!(carry);
}

#[test]
fn user_error_endpoints_include_negative_multiples() {
    // At −q₀ the first residue must be zero, even though the other five
    // residues need the full signed value. The endpoints also pin B.
    let mods = Q.map(modulus);
    assert_eq!(USER_BOUND, 438110171750601850880);
    for signed in [
        -438110171750601850880_i128,
        -i128::from(Q[0]),
        0,
        438110171750601850880,
    ] {
        let shifted = (signed + 438110171750601850880) as u128;
        let lift = sample(&[1; 32], Purpose::UserError, 0, |_, w| {
            w[0] = shifted as u64;
            w[1] = (shifted >> 64) as u64;
            true
        })
        .unwrap();
        assert!(lift.split().is_err());
        for m in &mods {
            assert_eq!(
                lift.residue(m),
                signed.rem_euclid(i128::from(m.value())) as u64
            );
        }
    }
}

#[test]
fn rejected_wide_draws_advance_only_the_retry_number() {
    // The first unsupported offset differs from 2B only in its low bit.
    // A sampler checking just the top word accepts it.
    let excess = 2 * USER_BOUND + 1;
    let mut calls = 0_u32;
    let err = sample(&[42; 32], Purpose::UserError, 513, |id, out| {
        assert_eq!(&id[..14], b"plico/draw/v1\x04");
        assert_eq!(&id[14..46], &[42; 32]);
        assert_eq!(&id[46..60], &[0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0]);
        assert_eq!(&id[60..], &calls.to_le_bytes());
        calls += 1;
        out.copy_from_slice(&[excess as u64, (excess >> 64) as u64]);
        true
    });
    assert!(matches!(err, Err(crate::Error::Unavailable)));
    assert_eq!(calls, 128);
}

#[test]
fn independent_labels_and_exact_small_support() {
    for (p, tag, slot, n) in [
        (Purpose::Secret, 1, 0_u64, 1),
        (Purpose::UserU, 2, 0, 1),
        (Purpose::SmallError(0), 3, 0, 20),
        (Purpose::SmallError(1), 3, 1, 20),
    ] {
        for expected in -n..=n {
            // Take k set bits in exactly one of the two populations. All
            // 2n+1 signed integers must occur, including the negative endpoint.
            let bits = ((1_u64 << i32::abs(expected)) - 1) << if expected < 0 { n } else { 0 };
            let lift = sample(&[3; 32], p, 4, |label, out| {
                // Distinct labels alone would miss a renumbered stream.
                assert_eq!(label[13], tag);
                assert_eq!(label[46..54], slot.to_le_bytes());
                out[0] = bits;
                true
            })
            .unwrap();
            // A changed bound cancels in (B+e)−B but changes the witness.
            assert_eq!(lift.offset(), &[(n + expected) as u64, 0, 0, 0, 0]);
            assert_eq!(lift.residue(&modulus(97)), (97 + expected) as u64 % 97);
        }
    }
    assert!(sample(&[0; 32], Purpose::Secret, 0, |_, _| false).is_err());
}

#[test]
fn dealer_job_and_noise_slot_are_part_of_the_draw() {
    // Two jobs must separate even the secret stream. A slot identifies the
    // pre-dealt coefficient before there is a ciphertext to open.
    let draw = |job, purpose, j| {
        let mut label = [0; 64];
        sample(&[job; 32], purpose, j, |id, out| {
            label = *id;
            out.fill(0);
            true
        })
        .unwrap();
        label
    };
    assert_ne!(draw(1, Purpose::Secret, 0), draw(2, Purpose::Secret, 0));
    let a = draw(1, Purpose::Smudging(0), 0);
    assert_eq!(a[13], 5);
    assert_ne!(a, draw(1, Purpose::Secret, 0));
    assert_ne!(a, draw(1, Purpose::Smudging(0), 1));
    let b = draw(1, Purpose::Smudging(1 << 56), 0);
    assert_eq!(b[53], 1);
    assert_ne!(a, b);
}

#[test]
fn malformed_context_cannot_reserve_a_slot() {
    // Preflight rejects before ownership transfers. Once reserved, even an
    // unused owner clears its input when the operation is cancelled.
    let basis = Q.map(modulus);
    let ring = Ring::new(1, &basis).unwrap();
    let slot = Slot {
        key: [3; 32],
        member: 18,
        index: 0,
    };
    let mut noise = [1; 6];
    for (s, r, len) in [
        (Slot { member: 19, ..slot }, ring, 6),
        (slot, ring, 5),
        (slot, Ring::new(1, &basis[..5]).unwrap(), 5),
    ] {
        assert!(
            Opening::reserve(s, [4; 32], r, &mut noise[..len], |_, _| panic!(
                "premature reservation"
            ))
            .is_err()
        );
    }
    assert_eq!(noise, [1; 6]);
    drop(Opening::reserve(slot, [4; 32], ring, &mut noise, |_, _| true).unwrap());
    assert_eq!(noise, [0; 6]);
}

#[test]
fn successful_opening_returns_the_exact_result_once() {
    let basis = Q.map(modulus);
    let ring = Ring::new(1, &basis).unwrap();
    let slot = Slot {
        key: [8; 32],
        member: 0,
        index: 17,
    };
    let target = [4; 32];
    let mut available = true;
    let mut reserve = |s, t| {
        assert_eq!((s, t), (slot, target));
        core::mem::take(&mut available)
    };
    // The result belongs to the application even after the share is cleared.
    // A duplicate must leave the restored buffer with the caller for cleanup.
    let mut noise = [1, 2, 3, 4, 5, 6];
    let saved = Opening::reserve(slot, target, ring, &mut noise, &mut reserve)
        .unwrap()
        .consume(|s, t, a| {
            assert_eq!((s, t), (slot, target));
            assert_eq!(a.residues(), [1, 2, 3, 4, 5, 6]);
            Ok([0_u8, 8, 0, 7, 0])
        })
        .unwrap();
    assert_eq!(noise, [0; 6]);
    noise.fill(9);
    assert!(matches!(
        Opening::reserve(slot, target, ring, &mut noise, &mut reserve),
        Err(crate::Error::Unavailable)
    ));
    assert_eq!(noise, [9; 6]);
    assert_eq!(saved, [0, 8, 0, 7, 0]);
}

#[test]
fn a_second_slot_needs_its_own_authenticated_share() {
    let basis = Q.map(modulus);
    let ring = Ring::new(1, &basis).unwrap();
    let slot = Slot {
        key: [3; 32],
        member: 1,
        index: 0,
    };
    let mut noise = [5; 6];
    Opening::reserve(slot, [4; 32], ring, &mut noise, |_, _| true)
        .unwrap()
        .consume(|_, _, _| Ok(()))
        .unwrap();
    // A cleared buffer has the right shape and canonical residues. The
    // caller must compare it with the authenticated record before reserving.
    let next = Slot { index: 1, ..slot };
    let saved = [6; 6];
    let authenticated = noise == saved;
    assert!(matches!(
        Opening::reserve(next, [7; 32], ring, &mut noise, |_, _| authenticated),
        Err(crate::Error::Unavailable)
    ));
    noise = saved;
    let authenticated = noise == saved;
    Opening::reserve(next, [7; 32], ring, &mut noise, |s, _| {
        authenticated && s == next
    })
    .unwrap()
    .consume(|_, _, a| {
        assert_eq!(a.residues(), saved);
        Ok(())
    })
    .unwrap();
    assert_eq!(noise, [0; 6]);
}

#[test]
fn reservation_survives_worker_failure() {
    let basis = Q.map(modulus);
    let ring = Ring::new(1, &basis).unwrap();
    let slot = Slot {
        key: [1; 32],
        member: 3,
        index: 9,
    };
    let target = [7; 32];
    let mut held: Vec<(Slot, [u8; 32])> = Vec::new();
    // The application keeps both directions, including after a worker error.
    let mut reserve = |s, t| {
        if held
            .iter()
            .any(|&(a, b)| a == s || (a.key == s.key && a.member == s.member && b == t))
        {
            return false;
        }
        held.push((s, t));
        true
    };
    let mut noise = [1; 6];
    let opening = Opening::reserve(slot, target, ring, &mut noise, &mut reserve).unwrap();
    let result = opening.consume(|s, t, a| {
        assert_eq!((s, t), (slot, target));
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    assert_eq!(a.residues(), &[1; 6]);
                    Err::<(), _>(crate::Error::Unavailable)
                })
                .join()
                .unwrap()
        })
    });
    assert!(result.is_err());
    assert_eq!(noise, [0; 6]);
    for (s, t) in [
        (slot, target),
        (slot, [8; 32]),
        (Slot { index: 10, ..slot }, target),
    ] {
        assert!(Opening::reserve(s, t, ring, &mut noise, &mut reserve).is_err());
    }
    // A second member must be able to contribute to the same target. Even
    // malformed restored data consumes that member's successful reservation.
    let next = Slot { member: 4, ..slot };
    noise[5] = Q[5];
    assert!(matches!(
        Opening::reserve(next, target, ring, &mut noise, &mut reserve),
        Err(crate::Error::Arithmetic(_))
    ));
    assert_eq!(noise, [0; 6]);
    assert!(Opening::reserve(next, target, ring, &mut noise, &mut reserve).is_err());
    assert_eq!(held, [(slot, target), (next, target)]);
}
