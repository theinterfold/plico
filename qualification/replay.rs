// SPDX-License-Identifier: LGPL-3.0-only

//! Standalone public-vector check. See docs/qualification/arithmetic.md.

#[path = "../crates/bfv/src/tests/rows/fixture.rs"]
mod fixture;
#[path = "../crates/bfv/src/tests/profile.rs"]
#[allow(dead_code)]
mod profile;
use e3_fhe_params::{BfvPreset, lbfv_crs_seed, lbfv_urs_seed};
use e3_polynomial::{CrtPolynomial, Polynomial};
use e3_zk_witness::commitments::compute_pk_aggregation_component_commitment as commit;
use fhe::bfv::CommonRandomPolyVec;
use fixture::{Family, uniform, vectors, verify_rows};
use plico_bfv::THRESHOLD;
use plico_math::rns::{Modulus, NegacyclicNtt, Ring};
use profile::{N, ROOTS};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;
use sha2::{Digest, Sha256};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn anchors(a: &[u64]) -> (String, String) {
    let mut hash = Sha256::new();
    let mut row = CrtPolynomial::new(
        a.chunks_exact(N)
            .map(|limb| {
                Polynomial::new(
                    limb.iter()
                        .map(|&x| {
                            hash.update(x.to_le_bytes());
                            x.into()
                        })
                        .collect(),
                )
            })
            .collect(),
    );
    row.reverse();
    row.center(&THRESHOLD).unwrap();
    (hex(&hash.finalize()), commit(&row, 53).to_string())
}

// Slot j at the cubed root is slot k at the original root, where
// 2·rev(k)+1 = 3(2·rev(j)+1) mod 2n.
fn permute(j: usize) -> usize {
    let rev = |i: usize| i.reverse_bits() >> (usize::BITS - N.ilog2());
    rev((3 * rev(j) + 1) % N)
}

// Rejection advances the stream, never the slot. Check the first rejection
// explicitly so a changed uniform sampler cannot shift the rest of the row.
fn expand(family: Family, index: usize, f: &[&str; 8], rng: &mut ChaCha8Rng) -> Vec<u64> {
    let mut sub = [0; 32];
    rng.fill_bytes(&mut sub);
    assert_eq!(hex(&sub), f[2]);
    let hash = Sha256::digest(sub);
    assert_eq!(hex(&hash), f[3]);
    let mut words = ChaCha8Rng::from_seed(hash.into());
    assert_eq!(words.clone().next_u64().to_string(), f[4]);
    let mut rejected = 0;
    let mut slots = Vec::with_capacity(6 * N);
    for (limb, q) in THRESHOLD.into_iter().enumerate() {
        for slot in 0..N {
            let mut attempts = 0;
            loop {
                let word = words.next_u64();
                if matches!(family, Family::Crs) && (index, limb, slot) == (0, 0, 1748) {
                    assert_eq!(word, [17499898129405402858, 1196069055785986940][attempts]);
                }
                if let Some(x) = uniform(q, word) {
                    slots.push(x);
                    break;
                }
                attempts += 1;
                rejected += 1;
            }
        }
    }
    assert_eq!(rejected.to_string(), f[5]);
    slots
}

fn check_cubed_root(
    changed: &NegacyclicNtt<'_>,
    coeffs: &mut [u64],
    slots: &[u64],
    expected: &(String, String),
) {
    // Holding slots fixed under ψ³ interpolates A(X^u), 3u=1 mod 2n.
    let mut wrong = vec![0; coeffs.len()];
    let u = (N * 2 + 1) / 3;
    for ((src, dst), q) in coeffs
        .chunks_exact(N)
        .zip(wrong.chunks_exact_mut(N))
        .zip(THRESHOLD)
    {
        for (j, &x) in src.iter().enumerate() {
            dst[j * u % N] = if (j * u / N) % 2 == 0 { x } else { (q - x) % q };
        }
    }
    let ring = changed.ring();
    let blind = ring
        .import_coeffs_mut(&mut wrong)
        .unwrap()
        .into_ntt(changed)
        .unwrap();
    assert_eq!(blind.residues(), slots);
    let other = anchors(blind.into_coeffs().residues());
    assert_ne!(other.0, expected.0);
    assert_ne!(other.1, expected.1);
    let corrected = ring
        .import_coeffs_mut(coeffs)
        .unwrap()
        .into_ntt(changed)
        .unwrap();
    for (i, &x) in corrected.residues().iter().enumerate() {
        assert_eq!(x, slots[i / N * N + permute(i % N)]);
    }
    assert_eq!(&anchors(corrected.into_coeffs().residues()), expected);
}

fn main() {
    let preset = BfvPreset::SecureThreshold16384;
    let (params, _) = preset.build_pair().unwrap();
    assert_eq!(params.moduli(), THRESHOLD);
    assert_eq!(params.degree(), N);
    assert_eq!(params.plaintext(), 65537);
    let basis = THRESHOLD.map(|q| Modulus::new(q).unwrap());
    let ring = Ring::new(N, &basis).unwrap();
    let mut table = vec![0; ring.residue_count()];
    let ntt = NegacyclicNtt::new(ring, &ROOTS, &mut table).unwrap();
    let cubes = core::array::from_fn::<_, 6, _>(|i| {
        let a = u128::from(ROOTS[i]);
        let q = u128::from(THRESHOLD[i]);
        ((a * a % q) * a % q) as u64
    });
    let mut second = vec![0; ring.residue_count()];
    let changed = NegacyclicNtt::new(ring, &cubes, &mut second).unwrap();
    for (family, configured) in [
        (Family::Crs, lbfv_crs_seed(preset)),
        (Family::Urs, lbfv_urs_seed(preset)),
    ] {
        let seed = family.seed();
        assert_eq!(configured, Some(seed));
        assert_eq!(
            &Sha256::digest(format!("interfold/lbfv/secure-16384/v1/{}", family.name()))[..],
            seed
        );
        let rows = CommonRandomPolyVec::from_seed(&params, seed).unwrap();
        assert_eq!(rows.len(), 6);
        let mut rng = ChaCha8Rng::from_seed(seed);
        let mut checked = vec![];
        for (index, (f, p)) in vectors(family).zip(rows.to_polys()).enumerate() {
            let slots = expand(family, index, &f, &mut rng);
            assert_eq!(slots, p.coefficients().as_slice().unwrap());
            // Check every canonical reference coefficient by evaluating it
            // at all n distinct points. This requires no raw NTT import.
            let mut coeffs = p
                .to_power_basis()
                .coefficients()
                .as_slice()
                .unwrap()
                .to_vec();
            let image = ring
                .import_coeffs_mut(&mut coeffs)
                .unwrap()
                .into_ntt(&ntt)
                .unwrap();
            assert_eq!(image.residues(), slots);
            let expected = anchors(image.into_coeffs().residues());
            assert_eq!((&*expected.0, &*expected.1), (f[6], f[7]));
            check_cubed_root(&changed, &mut coeffs, &slots, &expected);
            checked.push(expected);
        }
        let pairs: Vec<_> = checked
            .iter()
            .map(|(h, c)| (h.as_str(), c.as_str()))
            .collect();
        assert!(verify_rows(family, &pairs));
        println!(
            "{}: {} rows matched, changed under blind root substitution and restored",
            family.name(),
            pairs.len()
        );
    }
}
