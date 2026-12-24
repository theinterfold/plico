// SPDX-License-Identifier: LGPL-3.0-only
#![cfg(feature = "v1")]

#[path = "../../../testing/fixtures.rs"]
mod fixtures;

use plico_bfv::{
    Error,
    decryption::Decryption,
    opening::{Opening, Slot},
    sharing::Committee,
    v1::{Bounds, Commitments, Occurrence, Profile, Program},
};
use plico_math::rns::PolyError;

#[test]
fn c6_commits_the_native_prefix_but_computes_the_whole_product() {
    let ring = Profile::Small.threshold();
    let n = ring.degree();
    assert_eq!(n, fixtures::degrees().last().unwrap());
    let coords = core::array::from_fn::<_, 19, _>(|i| i as u8 + 1);
    let group = Committee::new(ring, &coords, 14, 10).unwrap();
    let mut basis = fixtures::Basis::new(n, &fixtures::primes(n, 60, 2));
    let aux = basis.transform();
    let dec = Decryption::new(group, &aux, Profile::WIDTH).unwrap();
    let hashes = Commitments::default();
    let zeros = [[0; 50]; 6];
    let commit = |rows: &[[u64; 50]; 6]| {
        hashes
            .decryption_share(ring, 50, rows.iter().map(|r| r.as_slice()))
            .unwrap()
    };
    let empty = commit(&zeros);
    // The 300 words in a valid prefix cannot enter the full-share path.
    assert!(matches!(
        ring.import_coeffs(zeros.as_flattened()),
        Err(PolyError::WrongLength)
    ));
    let mut work = vec![91; dec.scratch_words()];
    let zero = vec![0; ring.residue_count()];
    let c0 = ring.import_coeffs(&zero).unwrap();
    for (a, b) in [(0, 0), (24, 25), (25, 25), (n - 2, 1)] {
        let monomial = |degree: usize| {
            let mut words = zero.clone();
            for limb in words.chunks_exact_mut(n) {
                limb[degree] = 1;
            }
            words
        };
        let (left, right) = (monomial(a), monomial(b));
        let slot = Slot {
            key: [1; 32],
            member: 0,
            index: (a + b) as u64,
        };
        let mut noise = zero.clone();
        let owner =
            Opening::reserve(group, slot, [(a + b) as u8; 32], &mut noise, |_, _, _| true).unwrap();
        dec.open(
            owner,
            [&c0, &ring.import_coeffs(&left).unwrap()],
            &ring.import_coeffs(&right).unwrap(),
            &mut work,
            |_, _, _| true,
            |e| {
                // c₀=e=0, c₁=Xᵃ, s=Xᵇ. No wrap or reduction: d=Xᵃ⁺ᵇ
                // and r=0, even when the committed coefficients all vanish.
                let degree = a + b;
                assert_eq!(e.share().residues(), monomial(degree));
                assert_eq!(e.quotients().len(), ring.residue_count());
                assert!(e.quotients().all(|v| v == 0));
                let mut expected = zeros;
                if degree < 50 {
                    for row in &mut expected {
                        row[degree] = 1;
                    }
                }
                assert!(e.prefix().eq(expected.iter().map(|r| r.as_slice())));
                let got = hashes.decryption_share(ring, 50, e.prefix())?;
                assert_eq!(got, commit(&expected));
                assert_eq!(got == empty, degree >= 50);
                Ok(())
            },
        )
        .unwrap();
        assert!(work.iter().all(|&x| x == 0));
    }
}

#[test]
fn whole_result_support_stops_at_degree_49() {
    // X²⁴·X²⁵ still fits. X²⁵·X²⁵ has the same 50 low coefficients
    // as zero. Authenticate the support before accepting either product.
    for (a, expected) in [(24, Ok(())), (25, Err(Error::PlaintextRange))] {
        let inputs = [(0, a), (1, 25)].map(|(group, degree)| Occurrence {
            group: Some(group),
            metadata: [group; 32],
            bounds: Bounds {
                width: degree + 1,
                maximum: 1,
            },
        });
        let program = Program {
            image: [1; 32],
            parameters: [2; 32],
            verifiers: [[3; 32], [4; 32]],
            inputs: &inputs,
            sums: 2,
            products: &[[0, 1]],
        };
        assert_eq!(program.validate().map(|_| ()), expected);
    }
}
