// SPDX-License-Identifier: LGPL-3.0-only

use plico_bfv::sampling::{Lift, Purpose::*, Split, sample};
use plico_math::rns::Modulus;

#[test]
fn split_tracks_the_bound_across_word_boundaries() {
    // Both owners hold independent copies that require drop glue.
    assert!(core::mem::needs_drop::<Lift<6>>());
    assert!(core::mem::needs_drop::<Split<6>>());
    // B=2^b. Choosing offset one makes the low halves carry at the
    // derived cut, even when it falls exactly on a word boundary.
    for b in [
        1, 62, 63, 64, 125, 126, 127, 128, 253, 254, 255, 256, 317, 382,
    ] {
        let mut bound = [0; 6];
        bound[b / 64] = 1 << (b % 64);
        let lift = sample(&[0; 32], Smudging(2, bound), 3, |_, w| {
            w.fill(0);
            w[0] = 1;
            true
        })
        .unwrap();
        let split = lift.split().unwrap();
        assert_eq!(split.bits(), (b + 2).div_ceil(2));
        assert_eq!(split.carry(), 1);
        assert_eq!(split.plus()[0][0], 1);
        assert_eq!(split.plus()[1], [0; 6]);
        // 2B−1 has every bit below b+1 set, no others.
        for (i, half) in split.minus().iter().enumerate() {
            for bit in 0..384 {
                let expected = bit < split.bits() && i * split.bits() + bit <= b;
                assert_eq!((half[bit / 64] >> (bit % 64)) & 1, u64::from(expected));
            }
        }
        for q in [3, 97, 257] {
            let m = Modulus::new(q).unwrap();
            let r = (0..b).fold(1, |v, _| (v * 2) % q);
            assert_eq!(lift.residue(&m), (q + 1 - r) % q);
            // At offset one the signed numerator is 1−(B mod q).
            let k = if r > 1 + q / 2 { u64::MAX } else { 0 };
            assert_eq!(split.quotient(&m).unwrap(), [k; 6]);
        }
    }
}

#[test]
fn largest_offset_needs_two_quotient_words() {
    // B=e=2^190, K=96. Modulo three the numerator is 2^95−1
    // and the centered residue is one. Truncating h loses its upper word.
    let lift = sample(&[0; 32], Smudging(1, [0, 0, 1 << 62]), 0, |_, w| {
        w[2] = 1 << 63;
        true
    })
    .unwrap();
    let h = ((1_u128 << 95) - 2) / 3;
    let split = lift.split().unwrap();
    let got = split.quotient(&Modulus::new(3).unwrap()).unwrap();
    assert_eq!(got, [h as u64, (h >> 64) as u64, 0]);
}

#[test]
fn labels_and_population_counts() {
    // Place all set bits in one population to reach either signed endpoint.
    for (p, tag, slot, b) in [
        (Secret, 1, 0_u64, 1),
        (Ephemeral, 2, 0, 1),
        (Error(513, 32), 3, 513, 32),
    ] {
        for e in -b..=b {
            let lift = sample::<1>(&[7; 32], p, 512, |id, w| {
                assert_eq!(&id[..13], b"plico/draw/v1");
                assert_eq!(id[13], tag);
                assert_eq!(id[14..46], [7; 32]);
                assert_eq!(id[46..54], slot.to_le_bytes());
                assert_eq!(id[54..], [0, 2, 0, 0, 0, 0, 0, 0, 0, 0]);
                w[0] = ((1_u64 << i32::abs(e)) - 1) << if e < 0 { b } else { 0 };
                true
            })
            .unwrap();
            assert_eq!(lift.offset()[0], (b + e) as u64);
            assert!(lift.split().is_err());
        }
    }
}

#[test]
fn inclusive_offsets_and_independent_retry_counters() {
    // B=17: offsets 0,17,34 all vanish mod 17 but represent different
    // integers. A forced rejection at 35 must advance only this attempt.
    for (p, tag, slot) in [(Smudging(257, [17]), 5, 257_u64), (UserError([17]), 4, 0)] {
        for x in 0..=34 {
            let mut attempts = 0_u32;
            let v = sample(&[0; 32], p, x, |id, w| {
                // A new attempt must not lend the rejected offset to the source.
                assert_eq!(w, &[0]);
                assert_eq!(id[13], tag);
                assert_eq!(id[46..54], slot.to_le_bytes());
                assert_eq!(id[54..58], x.to_le_bytes());
                assert_eq!(id[60..], attempts.to_le_bytes());
                w[0] = if attempts == 0 { 35 } else { 64 + u64::from(x) };
                attempts += 1;
                true
            })
            .unwrap();
            assert_eq!(attempts, 2);
            assert_eq!(v.residue(&Modulus::new(17).unwrap()), u64::from(x) % 17);
            if tag == 5 {
                let s = v.split().unwrap();
                let x = i64::from(x);
                assert_eq!(s.plus(), &[[(x % 8) as u64], [(x / 8) as u64]]);
                assert_eq!(
                    s.quotient(&Modulus::new(5).unwrap()).unwrap()[0] as i64,
                    (x / 8 * 3 + x % 8) / 5
                );
                assert!(s.quotient(&Modulus::new(4).unwrap()).is_err());
            }
        }
    }
    for p in [
        Smudging(0, [0]),
        UserError([1 << 63]),
        Error(0, 0),
        Error(0, 33),
    ] {
        assert!(sample(&[0; 32], p, 0, |_, _| panic!()).is_err());
    }
    let mut calls = 0;
    assert!(
        sample(&[0; 32], UserError([1]), 0, |_, w| {
            calls += 1;
            w[0] = 3;
            true
        })
        .is_err()
    );
    assert_eq!(calls, 128);
}

#[test]
fn division_carries_across_wide_split_words() {
    // B = 2^126, K = 64. Use both words of B+e independently. A missing
    // carry between long-division steps changes the quotient for q near 2^62.
    let b = 1_u128 << 126;
    for offset in [0, 1, b - 1, b, b + u128::from(u64::MAX), 2 * b] {
        let lift = sample(&[3; 32], Smudging(0, [0, 1 << 62]), 0, |_, w| {
            w.copy_from_slice(&[offset as u64, (offset >> 64) as u64]);
            true
        })
        .unwrap();
        let split = lift.split().unwrap();
        for q in [3_i128, 97, (1 << 62) - 57] {
            let x = (offset >> 64) as i128 * ((1_i128 << 64) % q) + i128::from(offset as u64)
                - (b as i128 % q);
            let h = (x + q / 2).div_euclid(q);
            assert_eq!(
                split.quotient(&Modulus::new(q as u64).unwrap()).unwrap(),
                [h as u64, (h >> 64) as u64]
            );
        }
    }
}
