// SPDX-License-Identifier: LGPL-3.0-only

use plico_bfv::sharing::{Committee, Member, Share, Sharing};
use plico_math::rns::{Modulus, Ring};

#[test]
fn reject_inconsistent_fields_coordinates_and_rosters() {
    // x=3 vanishes in F₃ and 9 is composite. A degree-zero polynomial
    // discloses the constant directly, regardless of the field.
    for q in [3, 9] {
        let basis = [Modulus::new(q).unwrap()];
        assert!(Committee::new(Ring::new(1, &basis).unwrap(), &[1, 2, 3], 3, 2).is_err());
    }
    let basis = [Modulus::new(17).unwrap()];
    let ring = Ring::new(1, &basis).unwrap();
    for xs in [[0, 2, 3], [1, 1, 3], [1, 2, 4]] {
        assert!(Committee::new(ring, &xs, 3, 2).is_err());
    }
    for (h, k) in [(3, 1), (2, 3), (4, 2)] {
        assert!(Committee::new(ring, &[1, 2, 3], h, k).is_err());
    }
    let g = Committee::new(ring, &[1, 2, 3, 4], 3, 2).unwrap();
    let select = |roster: &[u8], ids: [u8; 2]| {
        let members = ids.map(|id| Member {
            id,
            anchor: [id; 32],
        });
        g.select(roster, &members, &mut [0; 2]).is_ok()
    };
    for roster in [&[0, 2][..], &[0, 2, 2], &[0, 2, 1], &[0, 2, 4]] {
        assert!(!select(roster, [0, 2]))
    }
    for ids in [[2, 0], [2, 2], [0, 3]] {
        assert!(!select(&[0, 1, 2], ids))
    }
}

#[test]
fn mask_labels_and_exact_cutoff() {
    // q=7, 2^64 mod q=2. Force low product 1, then 2. At the cutoff
    // the accepted high word is 6, so the polynomial is −x−x².
    let basis = [11, 7].map(|q| Modulus::new(q).unwrap());
    let ring = Ring::new(1, &basis).unwrap();
    let g = Committee::new(ring, &[1, 2, 3], 3, 3).unwrap();
    let zero = ring.import_coeffs(&[0, 0]).unwrap();
    let mut rows = [0; 3];
    // A reordered basis changes the field for limb 1. Reject invalid
    // requests before consuming a single mask, even for an all-zero input.
    let reversed = [7, 11].map(|q| Modulus::new(q).unwrap());
    let foreign = Ring::new(1, &reversed).unwrap();
    let other = foreign.import_coeffs(zero.residues()).unwrap();
    let job = &[3; 32];
    let skip = |_: &[u8; 64], _: &mut [u64]| panic!();
    for (p, i, len) in [(&other, 1, 3), (&zero, 2, 3), (&zero, 1, 2)] {
        let result = g.deal_limb(p, i, job, Sharing::Key, &mut rows[..len], skip);
        assert_eq!(result, Err(plico_bfv::Error::InvalidContext));
    }
    for (kind, tag, slot) in [(Sharing::Key, 6, 0_u64), (Sharing::Noise(513), 7, 513)] {
        let mut calls = 0;
        g.deal_limb(&zero, 1, job, kind, &mut rows, |id, w| {
            assert_eq!(w, &[0], "mask from an earlier attempt");
            assert_eq!(id[13], tag);
            assert_eq!(id[46..54], slot.to_le_bytes());
            assert_eq!(id[54..], [0, 0, 0, 0, 1, 1 + calls / 2, calls % 2, 0, 0, 0]);
            let inverse = ((3_u128 << 64) + 1) / 7;
            w[0] = (inverse * u128::from(1 + calls % 2)) as u64;
            calls += 1;
            true
        })
        .unwrap();
        assert_eq!((calls, rows), (4, [5, 1, 2]));
    }
}

#[test]
fn failed_mask_draw_discards_the_entire_admitted_limb() {
    // The first polynomial is 2−x mod 17. The source must see a fresh
    // zero word for the second polynomial even though the first draw succeeded.
    let basis = [Modulus::new(17).unwrap()];
    let ring = Ring::new(2, &basis).unwrap();
    let g = Committee::new(ring, &[1, 2, 3], 3, 2).unwrap();
    let constant = ring.import_coeffs(&[2, 4]).unwrap();
    for unwind in [false, true] {
        let mut rows = [91; 6];
        let mut calls = 0;
        let mut prior = 0;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            g.deal_limb(
                &constant,
                0,
                &[7; 32],
                Sharing::Key,
                &mut rows,
                |_, word| {
                    prior |= word[0];
                    word[0] = u64::MAX;
                    calls += 1;
                    if calls == 2 && unwind {
                        panic!("entropy unavailable");
                    }
                    calls == 1
                },
            )
        }));
        assert_eq!(calls, 2);
        if unwind {
            assert!(result.is_err());
        } else {
            assert_eq!(result.unwrap(), Err(plico_bfv::Error::Unavailable));
        }
        assert_eq!(rows, [0; 6]);
        assert_eq!(prior, 0);
    }
}

#[test]
fn large_permuted_deal_recovers_with_late_replacements() {
    // At x=64 the unreduced leading term alone needs over 200 bits.
    // All maximal draws give q−1, so a separate sum of powers checks every row.
    let fields = [257, (1 << 61) - 1].map(|q| Modulus::new(q).unwrap());
    let ring = Ring::new(2, &fields).unwrap();
    let mut xs: Vec<_> = (1..=64).collect();
    xs.rotate_left(11);
    let group = Committee::new(ring, &xs, 48, 32).unwrap();
    let input = ring.import_coeffs(&[1, 0, 3, 5]).unwrap();
    let mut rows = vec![[0; 4]; xs.len()];
    for (i, field) in fields.iter().enumerate() {
        let q = u128::from(field.value());
        let mut limb = vec![0; xs.len() * 2];
        group
            .deal_limb(&input, i, &[1; 32], Sharing::Key, &mut limb, |_, w| {
                w.fill(u64::MAX);
                true
            })
            .unwrap();
        for (&x, pair) in xs.iter().zip(limb.chunks_exact(2)) {
            let mut power = 1;
            let mut sum = 0;
            for _ in 1..32 {
                power = power * u128::from(x) % q;
                sum = (sum + power) % q;
            }
            for (j, &got) in pair.iter().enumerate() {
                let expected = (u128::from(input.residues()[2 * i + j]) + q - sum) % q;
                assert_eq!(u128::from(got), expected);
            }
            rows[usize::from(x - 1)][2 * i..2 * i + 2].copy_from_slice(pair);
        }
    }
    let roster: Vec<_> = (0..64).filter(|i| i % 4 != 2).collect();
    let chosen: Vec<_> = roster[16..]
        .iter()
        .map(|&id| Member {
            id,
            anchor: [id; 32],
        })
        .collect();
    let mut weights = [0; 64];
    let selected = group.select(&roster, &chosen, &mut weights).unwrap();
    let mut shares: Vec<_> = chosen
        .iter()
        .rev()
        .map(|m| Share {
            id: m.id,
            values: ring.import_coeffs(&rows[m.id as usize]).unwrap(),
        })
        .collect();
    let verify = |m: &Member, v: &[u64]| m.anchor == [m.id; 32] && v == rows[m.id as usize];
    let mut phase = [99; 4];
    selected.recover(&shares, &mut phase, verify).unwrap();
    assert_eq!(phase, input.residues());
    // A valid residue from another member still fails its binding before any write.
    phase.fill(99);
    shares[0].id = shares[1].id;
    assert!(selected.recover(&shares, &mut phase, verify).is_err());
    shares[0].id = chosen.last().unwrap().id;
    shares[0].values = ring.import_coeffs(&rows[0]).unwrap();
    assert!(selected.recover(&shares, &mut phase, verify).is_err());
    assert!(selected.recover(&shares[1..], &mut phase, verify).is_err());
    // Even zeros need the same ordered fields as the interpolation weights.
    let reversed = [(1 << 61) - 1, 257].map(|q| Modulus::new(q).unwrap());
    shares[0].values = Ring::new(2, &reversed)
        .unwrap()
        .import_coeffs(&[0; 4])
        .unwrap();
    assert!(selected.recover(&shares, &mut phase, |_, _| true).is_err());
    assert_eq!(phase, [99; 4]);
}
