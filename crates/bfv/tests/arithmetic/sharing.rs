// SPDX-License-Identifier: LGPL-3.0-only

use allocation_counter::measure;
use plico_bfv::{
    Error, decode, decode_words,
    sharing::{Committee, Member, Share, Sharing},
    v1::Profile,
};
use std::fmt::Write;
use zeroize::Zeroize;

pub(super) fn measure_distributions(observed: &mut String) {
    let ring = Profile::Small.threshold();
    let (parties, h, k) = Profile::Small.sizes();
    let n = ring.degree();
    let coordinates: Vec<_> = (1..=parties as u8).collect();
    let group = Committee::new(ring, &coordinates, h, k).unwrap();
    let mut matrix = vec![0; parties * ring.residue_count()];
    let mut constant = vec![0; ring.residue_count()];
    let mut calls = 0;
    for (lane, kind) in [Sharing::Key, Sharing::Noise(0)].into_iter().enumerate() {
        for (row, q) in constant.chunks_exact_mut(n).zip(ring.moduli()) {
            for (j, c) in row.iter_mut().enumerate() {
                *c = q.value() / 2 + ((j ^ lane) & 1) as u64;
            }
        }
        let split = measure(|| {
            let input = ring.import_coeffs(&constant).unwrap();
            for (i, dst) in matrix.chunks_exact_mut(parties * n).enumerate() {
                group
                    .deal_limb(&input, i, &[7; 32], kind, dst, |_, word| {
                        word[0] = u64::MAX >> lane;
                        true
                    })
                    .unwrap();
            }
        });
        calls += split.count_total;
        // The fixed draws give −1 and −1/2 mod q. Their low products,
        // 2^64−q and 2^63−q, exceed the rejection cutoff (<q). Check every
        // original position by direct powers, including rows outside the quorum.
        for (i, limb) in matrix.chunks_exact(parties * n).enumerate() {
            let q = ring.moduli()[i].value();
            for (&x, row) in coordinates.iter().zip(limb.chunks_exact(n)) {
                // At x=19 the sum through degree nine is 340,614,792,099 < q.
                let sum: u64 = (1..k as u32).map(|p| u64::from(x).pow(p)).sum();
                for (j, &y) in row.iter().enumerate() {
                    let c = constant[i * n + j];
                    assert!(y < q && ((y << lane) + sum) % q == (c << lane) % q);
                }
            }
        }
    }
    writeln!(observed, "small-split.requests {calls}").unwrap();
    writeln!(observed, "small-split.matrix-bytes {}", matrix.len() * 8).unwrap();

    // Interpolate the second distribution. The last ten accepted IDs have
    // gaps. Dense numbering, arrival order or a 50-word prefix loses data.
    let roster = [0, 1, 2, 3, 4, 6, 8, 9, 10, 12, 13, 14, 16, 18];
    let members: [Member; 10] = core::array::from_fn(|i| {
        let id = roster[h - k + i];
        Member {
            id,
            anchor: [id; 32],
        }
    });
    let rows = members.each_ref().map(|m| {
        let start = usize::from(m.id) * n;
        matrix
            .chunks_exact(parties * n)
            .flat_map(|src| &src[start..start + n])
            .copied()
            .collect::<Vec<_>>()
    });
    matrix.as_mut_slice().zeroize();
    let mut phase = vec![91; ring.residue_count()];
    let mut weights = vec![92; k * ring.moduli().len()];
    let mut scratch = vec![93; decode_words(ring).unwrap()];
    let mut out = vec![94; n];
    let t = super::m(Profile::PLAINTEXT);
    let verify = |m: &Member, v: &[u64]| {
        let i = members.iter().position(|x| x.id == m.id).unwrap();
        m.anchor == [m.id; 32] && v == rows[i]
    };
    let reversed = || {
        let mut shares: [Share<'_>; 10] = core::array::from_fn(|i| Share {
            id: members[i].id,
            values: ring.import_coeffs(&rows[i]).unwrap(),
        });
        shares.reverse();
        shares
    };
    let recovery = measure(|| {
        let shares = reversed();
        let selection = group.select(&roster, &members, &mut weights).unwrap();
        selection.recover(&shares, &mut phase, verify).unwrap();
        assert_eq!(phase, constant);
        let p = ring.import_coeffs(&phase).unwrap();
        decode(&p, &t, &mut out, &mut scratch).unwrap();
        phase.as_mut_slice().zeroize();
    });
    // (Q±1)/2 decodes on opposite sides of t/2. Test the final word too.
    for (j, &y) in out.iter().enumerate() {
        assert_eq!(y, 32769 - (j & 1) as u64);
    }
    assert!(phase.iter().chain(&scratch).all(|&x| x == 0));
    // Change only the last residue of the last member verified. A prefix
    // check would miss this. Reject before writing even the first phase word.
    let mut shares = reversed();
    let mut changed = shares[0].values.residues().to_vec();
    *changed.last_mut().unwrap() ^= 1;
    shares[0].values = ring.import_coeffs(&changed).unwrap();
    phase.fill(91);
    let selection = group.select(&roster, &members, &mut weights).unwrap();
    assert_eq!(
        selection.recover(&shares, &mut phase, verify),
        Err(Error::InvalidShare)
    );
    assert!(phase.iter().all(|&x| x == 91));
    writeln!(observed, "small-recover.requests {}", recovery.count_total).unwrap();
    let words = weights.len() + phase.len() + scratch.len();
    writeln!(observed, "small-recover.scratch-bytes {}", words * 8).unwrap();
}
