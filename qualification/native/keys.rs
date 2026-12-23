// SPDX-License-Identifier: LGPL-3.0-only

//! Public length fixtures only. No key material leaves this process.
use crate::{N, PRE, Q, ROSTER, SIZE, m};
use e3_bfv_client::{
    decode_lbfv_key_envelope, encode_lbfv_key_envelope, lbfv_key_envelope_encryption_key,
};
use e3_fhe_params::{lbfv_crs_seed, lbfv_urs_seed};
use fhe::bfv::{BfvParameters, CommonRandomPolyVec, PublicKey, RelinearizationKey, SecretKey};
use fhe::trbfv::ShareManager;
use fhe::trlbfv::{Aggregate, LBFVPublicKey, PublicKeyShare, RelinKeyShare, aggregate_key_pair};
use fhe_traits::{DeserializeParametrized, Serialize};
use plico_math::rns::{Ring, with_temporary_bytes};
use rand::{SeedableRng, rngs::StdRng};
use std::sync::Arc;

// Each 53-bit limb is packed independently. At this degree protobuf adds
// 2 bytes for representation, 4 for degree and 4 for the coefficient field.
// Embedding a polynomial or ciphertext costs 4 more; a switch key takes 5.
const POLY: usize = SIZE * 53 / 8 + 10;
const FIELD: usize = POLY + 4;
const SEED: usize = 32 + 2;
const ROW: usize = FIELD + SEED + 4;
const SWITCH: usize = Q.len() * FIELD + SEED + 5;

fn bfv(params: &Arc<BfvParameters>) {
    let mut rng = StdRng::seed_from_u64(2);
    let sk = SecretKey::random(params, &mut rng);
    let manager = ShareManager::new(19, 9, params.clone()).unwrap();
    let expanded = manager.coeffs_to_poly_level0(sk.coeffs.as_ref()).unwrap();
    let raw = size_of_val(expanded.coefficients().as_slice().unwrap());
    let basis = Q.map(m);
    let ring = Ring::new(N, &basis).unwrap();
    assert_eq!(raw, ring.residue_count() * size_of::<u64>());
    println!(
        "Plico and fhe.rs residues: {raw} bytes per input or share, {} for 19",
        19 * raw
    );

    // Ternary coefficients take one byte each in packed sint64. C1 uses
    // the expanded polynomial. Mixing the two understates the C1 payload.
    let secret = with_temporary_bytes(&mut sk.to_bytes(), |b| b.len());
    let c1 = with_temporary_bytes(&mut expanded.to_bytes(), |b| b.len());
    assert_eq!((secret, c1), (N + 4, POLY));
    let bytes = size_of_val(&*sk.coeffs);
    assert_eq!(bytes, N * size_of::<i64>());
    println!("fhe.rs ternary coefficient bytes: {bytes}");
    let pk = PublicKey::new(&sk, &mut rng);
    let rlk = RelinearizationKey::new(&sk, &mut rng).unwrap();
    let (p, r) = (pk.to_bytes().len(), rlk.to_bytes().len());
    assert_eq!((p, r), (ROW, SWITCH));
    println!("fhe.rs BFV serialized bytes: secret={secret} C1={c1} PK={p} RLK={r}");
}

pub(super) fn check(params: &Arc<BfvParameters>) {
    bfv(params);
    let mut rng = StdRng::seed_from_u64(14);
    let crs = CommonRandomPolyVec::from_seed(params, lbfv_crs_seed(PRE).unwrap()).unwrap();
    let urs = CommonRandomPolyVec::from_seed(params, lbfv_urs_seed(PRE).unwrap()).unwrap();
    // The full PK adds the row count and master seed. Each dealer wraps
    // its contribution; only the aggregated RLK includes the six b rows.
    let full_pk = Q.len() * ROW + 2 + SEED;
    let (p_len, r_len) = (full_pk + 5, 2 * SWITCH + 5);
    let pairs = ROSTER.map(|_| {
        let sk = SecretKey::random(params, &mut rng);
        let pk = PublicKeyShare::contribute_with_crp(&sk, &crs, &mut rng).unwrap();
        let (rlk, _) =
            RelinKeyShare::contribute_with_crp_and_witness(&sk, &urs, &crs, 0, 0, &mut rng)
                .unwrap();
        let (p, r) = (pk.to_bytes(), rlk.to_bytes());
        assert_eq!((p.len(), r.len()), (p_len, r_len));
        (
            PublicKeyShare::from_bytes(&p, params).unwrap(),
            RelinKeyShare::from_bytes(&r, params).unwrap(),
        )
    });
    println!(
        "fhe.rs ℓ-BFV seed=14: PK share={p_len} RLK share={r_len}, {} bytes for 14 pairs",
        pairs.len() * (p_len + r_len)
    );
    let other = LBFVPublicKey::from_shares([pairs[0].0.clone()])
        .unwrap()
        .to_bytes();
    let (pk, rlk) = aggregate_key_pair(pairs).unwrap();
    let (p, r) = (pk.to_bytes(), rlk.to_bytes());
    assert_eq!((p.len(), r.len()), (full_pk, 2 * SWITCH + Q.len() * FIELD));
    println!("fhe.rs ℓ-BFV bytes: PK={} RLK={}", p.len(), r.len());

    // A valid, equal-size PK from a different contributor set must fail.
    assert_eq!(p.len(), other.len());
    assert!(encode_lbfv_key_envelope(&other, &r, PRE).is_err());
    let v3 = encode_lbfv_key_envelope(&p, &r, PRE).unwrap();
    assert!(v3.get(18..) == Some(r.as_slice()));
    assert!(decode_lbfv_key_envelope(&v3[..v3.len() - 1]).is_err());
    let row = lbfv_key_envelope_encryption_key(&v3, PRE).unwrap();
    let expected = PublicKey {
        params: params.clone(),
        c: pk.c[0].clone(),
    };
    assert!(row == expected.to_bytes());
    assert_eq!(row.len(), ROW);
    println!("V1 v3 bytes: envelope={} row zero={}", v3.len(), row.len());
}
