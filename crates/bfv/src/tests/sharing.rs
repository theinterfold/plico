// SPDX-License-Identifier: LGPL-3.0-only

use super::{
    N, Q, modulus,
    profile::{ROSTER, SELECT},
};
use crate::Error;
use crate::sharing::{Member, Selection, Share, Sharing, Small};
use plico_math::rns::Ring;
use std::{vec, vec::Vec};

fn ids() -> [u8; 19] {
    core::array::from_fn(|i| i as u8 + 1)
}

fn member(id: u8) -> Member {
    Member {
        id,
        anchor: [id + 5; 32],
    }
}

fn direct(a: &[u64], x: u64, q: u64) -> u64 {
    // Separate powers with reduction after each multiplication.
    let mut p = 1_u128;
    let mut sum = 0;
    for &c in a {
        sum = (sum + p * u128::from(c)) % u128::from(q);
        p = p * u128::from(x) % u128::from(q);
    }
    sum as u64
}

// Independent interpolation: keep the small signed factors in the integers
// and invert by Fermat's theorem at the end of each term. Products of nine
// coordinate differences fit in 39 bits and all field products fit in 106.
fn interpolate(members: &[Member], rows: &[[u64; 6]; 19], limb: usize) -> u64 {
    let q = i128::from(Q[limb]);
    let mut sum = 0;
    for m in members {
        let (mut num, mut den) = (1_i128, 1_i128);
        for other in members.iter().filter(|o| o.id != m.id) {
            num *= -1 - i128::from(other.id);
            den *= i128::from(m.id) - i128::from(other.id);
        }
        let mut inv = 1;
        for i in (0..53).rev() {
            inv = inv * inv % q;
            if (q - 2) >> i & 1 != 0 {
                inv = inv * den % q;
            }
        }
        sum += (num * inv % q) * i128::from(rows[usize::from(m.id)][limb]) % q;
    }
    sum.rem_euclid(q) as u64
}

#[test]
fn small_horner_uses_all_ten_terms_and_original_coordinates() {
    let basis = Q.map(modulus);
    let ring = Ring::new(1, &basis).unwrap();
    let mut coords = ids();
    coords.rotate_left(7);
    let small = Small::new(ring, coords).unwrap();
    // All q−1 at coordinate 19 attains the largest intermediate. Checking
    // against powers at every position also detects sorting the recipients.
    for (i, q) in Q.into_iter().enumerate() {
        for a in [
            [0; 10],
            [q - 1; 10],
            [5, 4, 3, 2, 1, 0, 100, 10000, q - 1, 77],
        ] {
            assert_eq!(
                small.evaluate(i, &a).unwrap(),
                coords.map(|x| direct(&a, x.into(), q))
            );
        }
        assert!(small.evaluate(i, &[q; 10]).is_err());
    }
    for x in [0, 2, 20] {
        let mut bad = ids();
        bad[0] = x;
        assert!(Small::new(ring, bad).is_err());
    }
    let mut bad = Q.map(modulus);
    bad[1] = modulus(17);
    assert!(Small::new(Ring::new(1, &bad).unwrap(), coords).is_err());
    assert!(Small::new(Ring::new(32768, &basis).unwrap(), coords).is_err());
}

#[test]
fn delayed_reduction_depends_on_the_threshold() {
    // At x=19 all q−1 coefficients attain the geometric sum. Reusing the
    // Small loop for a 19-of-19 deal would overflow before the reduction.
    let largest = u128::from(*Q.iter().max().unwrap() - 1);
    let bound = |degree: u32| largest.checked_mul((19_u128.pow(degree + 1) - 1) / 18);
    assert_eq!(bound(9).unwrap().ilog2() + 1, 91);
    assert_eq!(bound(18), None);
}

#[test]
fn same_deal_in_any_worker_order_includes_self() {
    // One label per limb and coefficient must give the same entire matrix
    // in reverse worker order. Changing the role or noise slot must change it.
    let basis = Q.map(modulus);
    let n = 16;
    let ring = Ring::new(n, &basis).unwrap();
    let small = Small::new(ring, ids()).unwrap();
    let a = ring.import_coeffs(&[2; 96]).unwrap();
    let coins = |label: &[u8; 64], out: &mut [u64]| {
        out[0] = label
            .iter()
            .fold(37_u64, |x, &v| x.wrapping_mul(137).wrapping_add(v.into()));
        true
    };
    let mut previous = vec![];
    for kind in [Sharing::Key, Sharing::Noise(3), Sharing::Noise(4)] {
        let mut serial = vec![0; 6 * 19 * n];
        let mut parallel = serial.clone();
        for (i, out) in serial.chunks_mut(19 * n).enumerate() {
            small.deal_limb(&a, i, &[8; 32], kind, out, coins).unwrap();
        }
        std::thread::scope(|s| {
            for (i, out) in parallel.chunks_mut(19 * n).enumerate().rev() {
                let (small, a) = (&small, &a);
                s.spawn(move || small.deal_limb(a, i, &[8; 32], kind, out, coins).unwrap());
            }
        });
        assert_eq!(serial, parallel);
        assert_ne!(serial, previous);
        assert_ne!(serial[..n], serial[19 * n..20 * n]);
        previous = serial;
    }
    assert!(
        small
            .deal_limb(&a, 6, &[0; 32], Sharing::Key, &mut vec![0; 19 * n], coins)
            .is_err()
    );
    assert!(
        small
            .deal_limb(&a, 0, &[0; 32], Sharing::Key, &mut vec![0; 18 * n], coins)
            .is_err()
    );
}

#[test]
fn each_mask_has_a_distinct_label_and_one_value_for_all_recipients() {
    let basis = Q.map(modulus);
    let ring = Ring::new(2, &basis).unwrap();
    let coords = ids();
    let small = Small::new(ring, coords).unwrap();
    let constant = ring.import_coeffs(&[1; 12]).unwrap();
    for (kind, tag, slot) in [(Sharing::Key, 6, 0_u64), (Sharing::Noise(513), 7, 513)] {
        for (i, q) in Q.into_iter().enumerate() {
            let mut out = [0; 38];
            let mut count = 0;
            small
                .deal_limb(&constant, i, &[42; 32], kind, &mut out, |id, w| {
                    let j = count / 18;
                    let power = count / 2 % 9 + 1;
                    let attempt = count % 2;
                    assert_eq!(id[13], tag);
                    assert_eq!(id[14..46], [42; 32]);
                    assert_eq!(id[46..54], slot.to_le_bytes());
                    assert_eq!(id[54..58], (j as u32).to_le_bytes());
                    assert_eq!(id[58..60], [i as u8, power as u8]);
                    assert_eq!(id[60..], (attempt as u32).to_le_bytes());
                    count += 1;
                    // Zero must reject. floor((k+1)·2^64/q) gives high word k
                    // with a low word within q of 2^64, hence is always accepted.
                    let k = power + j;
                    w[0] = if attempt == 0 {
                        0
                    } else {
                        ((((k + 1) as u128) << 64) / u128::from(q)) as u64
                    };
                    true
                })
                .unwrap();
            assert_eq!(count, 36);
            for (dst, x) in out.chunks_exact(2).zip(coords) {
                for (j, &y) in dst.iter().enumerate() {
                    let a =
                        core::array::from_fn::<_, 10, _>(
                            |k| if k == 0 { 1 } else { (k + j) as u64 },
                        );
                    assert_eq!(y, direct(&a, x.into(), q));
                }
            }
        }
    }
    let mut out = [99; 38];
    assert!(
        small
            .deal_limb(&constant, 0, &[42; 32], Sharing::Key, &mut out, |_, w| {
                w.fill(0);
                true
            })
            .is_err()
    );
    assert_eq!(out, [99; 38]);
}

#[test]
fn mask_cutoff_is_inclusive_in_every_limb() {
    let basis = Q.map(modulus);
    let ring = Ring::new(N, &basis).unwrap();
    let small = Small::new(ring, ids()).unwrap();
    let zero = vec![0; ring.residue_count()];
    let constant = ring.import_coeffs(&zero).unwrap();
    let mut out = vec![0; 19 * N];
    for (i, q) in Q.into_iter().enumerate() {
        // Zero and a large low word cannot distinguish the cutoff from 1.
        // Force t−1 and t: q is odd, so setting bit j of a draw
        // toggles bit j of its product without changing any lower bit.
        let t = ((1_u128 << 64) % u128::from(q)) as u64;
        let draws = [t - 1, t].map(|low| {
            let mut word = 0_u64;
            for j in 0..64 {
                word |= (word.wrapping_mul(q) ^ low) & (1 << j);
            }
            assert_eq!((u128::from(word) * u128::from(q)) as u64, low);
            word
        });
        let mut calls = 0;
        small
            .deal_limb(&constant, i, &[3; 32], Sharing::Key, &mut out, |id, w| {
                assert_eq!(usize::from(id[60]), calls % 2);
                w[0] = draws[calls % 2];
                calls += 1;
                true
            })
            .unwrap();
        assert_eq!(calls, 2 * 9 * N);
        // (2^64−floor(2^64/q))·q = (q−1)·2^64 + t, so each accepted
        // high word is q−1. Check all 19 rows through the last coefficient.
        let mut a = [q - 1; 10];
        a[0] = 0;
        for (row, x) in out.chunks_exact(N).zip(ids()) {
            let expected = direct(&a, x.into(), q);
            assert!(row.iter().all(|&y| y == expected));
        }
    }
}

#[test]
fn a_failed_limb_leaves_only_complete_columns_to_discard() {
    let basis = Q.map(modulus);
    let ring = Ring::new(2, &basis).unwrap();
    let small = Small::new(ring, ids()).unwrap();
    let mut out = [u64::MAX; 38];
    let other = Ring::new(2, &basis[..5])
        .unwrap()
        .import_coeffs(&[1; 10])
        .unwrap();
    assert!(
        small
            .deal_limb(&other, 0, &[0; 32], Sharing::Key, &mut out, |_, _| panic!(
                "draw before admission"
            ))
            .is_err()
    );
    assert_eq!(out, [u64::MAX; 38]);

    // Fail on the last mask of the second polynomial. Every recipient
    // should have f(0)=1 extended with nine q−1 masks for the first one.
    let constant = ring.import_coeffs(&[1; 12]).unwrap();
    let result = small.deal_limb(&constant, 0, &[0; 32], Sharing::Key, &mut out, |id, w| {
        w[0] = u64::MAX;
        id[54] != 1 || id[59] != 9
    });
    assert_eq!(result, Err(crate::Error::Unavailable));
    let mut a = [Q[0] - 1; 10];
    a[0] = 1;
    for (row, x) in out.chunks_exact(2).zip(ids()) {
        assert_eq!(row, [direct(&a, x.into(), Q[0]), u64::MAX]);
    }
}

#[test]
fn permuted_deal_recovers_by_member_id() {
    let basis = Q.map(modulus);
    let ring = Ring::new(2, &basis).unwrap();
    let mut coordinates = ids();
    coordinates.rotate_left(7);
    let small = Small::new(ring, coordinates).unwrap();
    let constant = Q.map(|q| [q - 1, q / 2]);
    let input = ring.import_coeffs(constant.as_flattened()).unwrap();
    let mut rows = [[0; 12]; 19];
    // MAX maps to q−1. Every row must evaluate the same polynomial
    // with nine coefficients −1, at its original x even across the wrap.
    for (i, q) in Q.into_iter().enumerate() {
        let mut limb = [0; 38];
        small
            .deal_limb(&input, i, &[1; 32], Sharing::Key, &mut limb, |_, w| {
                w.fill(u64::MAX);
                true
            })
            .unwrap();
        for (&x, pair) in coordinates.iter().zip(limb.chunks_exact(2)) {
            let mut a = [q - 1; 10];
            for j in 0..2 {
                a[0] = constant[i][j];
                assert_eq!(pair[j], direct(&a, x.into(), q));
                rows[usize::from(x - 1)][2 * i + j] = pair[j];
            }
        }
    }
    let selection = Selection::new(ring, &ROSTER, &SELECT.map(member)).unwrap();
    let shares = SELECT.map(|id| Share {
        id,
        values: ring.import_coeffs(&rows[id as usize]).unwrap(),
    });
    let mut phase = [0; 12];
    selection
        .recover(&shares, &mut phase, |m, v| v == rows[m.id as usize])
        .unwrap();
    assert_eq!(phase, input.residues());
}

#[test]
fn all_late_quorums_recover_the_same_phase() {
    let basis = Q.map(modulus);
    let ring = Ring::new(1, &basis).unwrap();
    let polynomials = Q.map(|q| [q / 2, 1, 2, q - 1, 7, 8, 4, 1024, 99, q / 2 - 3]);
    let rows =
        ids().map(|x| core::array::from_fn::<_, 6, _>(|i| direct(&polynomials[i], x.into(), Q[i])));
    let mut count = 0;
    // Original member IDs are zero-based. The absent IDs leave holes:
    // renumbering a non-prefix selection changes the constant term.
    for bits in (0_u16..1 << 14).filter(|x| x.count_ones() == 10) {
        let members: Vec<_> = ROSTER
            .iter()
            .enumerate()
            .filter(|(i, _)| bits >> i & 1 == 1)
            .map(|(_, x)| member(*x))
            .collect();
        let selection = Selection::new(ring, &ROSTER, &members).unwrap();
        let shares: Vec<_> = members
            .iter()
            .rev()
            .map(|m| Share {
                id: m.id,
                values: ring.import_coeffs(&rows[m.id as usize]).unwrap(),
            })
            .collect();
        let mut phase = [0; 6];
        selection
            .recover(&shares, &mut phase, |m, v| {
                m.anchor == member(m.id).anchor && v == rows[m.id as usize]
            })
            .unwrap();
        assert_eq!(phase, Q.map(|q| q / 2));
        assert_eq!(
            phase,
            core::array::from_fn(|i| interpolate(&members, &rows, i))
        );
        let mut out = [0];
        crate::decode(
            &ring.import_coeffs(&phase).unwrap(),
            &modulus(65537),
            &mut out,
            &mut [0; 40],
        )
        .unwrap();
        assert_eq!(out, [32768]);
        count += 1;
    }
    assert_eq!(count, 1001);
}

#[test]
fn withholding_and_invalid_shares_require_verified_replacements() {
    let basis = Q.map(modulus);
    let ring = Ring::new(1, &basis).unwrap();
    // Member 0 withholds and member 1 fails verification. Only after these
    // events does the application take the next ten in committee order.
    let selected = ROSTER
        .into_iter()
        .filter(|&id| id != 0 && id != 1)
        .take(10)
        .map(member)
        .collect::<Vec<_>>();
    let mut bad = selected.clone();
    assert!(Selection::new(ring, &ROSTER, &bad[..9]).is_err());
    assert!(Selection::new(ring, &ROSTER[..13], &bad).is_err());
    let mut roster = ROSTER;
    roster[13] = roster[12];
    assert!(Selection::new(ring, &roster, &bad).is_err());
    roster[13] = 19;
    assert!(Selection::new(ring, &roster, &bad).is_err());
    bad.swap(0, 1);
    assert!(Selection::new(ring, &ROSTER, &bad).is_err());
    bad.swap(0, 1);
    for id in [2, 19, selected[1].id] {
        bad[0] = member(id);
        assert!(Selection::new(ring, &ROSTER, &bad).is_err());
    }
    let plan = Selection::new(ring, &ROSTER, &selected).unwrap();
    let rows = ids().map(|x| [u64::from(x); 6]);
    let mut shares: Vec<_> = selected
        .iter()
        .map(|m| Share {
            id: m.id,
            values: ring.import_coeffs(&rows[m.id as usize]).unwrap(),
        })
        .collect();
    let verify =
        |m: &Member, v: &[u64]| m.anchor == member(m.id).anchor && v == rows[m.id as usize];
    let mut out = [777; 6];
    plan.recover(&shares, &mut out, verify).unwrap();
    assert_eq!(out, [0; 6]);
    out.fill(777);
    let stale_basis = Q.map(modulus);
    let foreign = Ring::new(1, &stale_basis[..5]).unwrap();
    // A five-prime selection would silently omit the last weight row.
    assert!(matches!(
        Selection::new(foreign, &ROSTER, &selected),
        Err(Error::InvalidContext)
    ));
    shares[0].values = foreign
        .import_coeffs(&rows[usize::from(selected[0].id)][..5])
        .unwrap();
    assert!(plan.recover(&shares, &mut out, |_, _| true).is_err());
    shares[0].values = ring
        .import_coeffs(&rows[usize::from(selected[0].id)])
        .unwrap();
    assert!(plan.recover(&shares, &mut out[..5], verify).is_err());
    assert!(plan.recover(&shares[..9], &mut out, verify).is_err());
    // Even a full matching subset cannot authorize an eleventh share.
    shares.push(Share {
        id: 0,
        values: ring.import_coeffs(&rows[0]).unwrap(),
    });
    assert_eq!(
        plan.recover(&shares, &mut out, verify),
        Err(Error::InvalidContext)
    );
    shares.pop();
    for id in [shares[1].id, 0, 2, 19] {
        shares[0].id = id;
        assert!(plan.recover(&shares, &mut out, verify).is_err());
    }
    shares[0].id = selected[0].id;
    let mut stale = selected.clone();
    stale[0].anchor = [255; 32];
    assert!(
        Selection::new(ring, &ROSTER, &stale)
            .unwrap()
            .recover(&shares, &mut out, verify)
            .is_err()
    );
    shares.swap(0, 1);
    shares[0].id = selected[0].id;
    shares[1].id = selected[1].id;
    assert!(plan.recover(&shares, &mut out, verify).is_err());
    assert_eq!(out, [777; 6]);
}
