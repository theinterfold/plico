// SPDX-License-Identifier: LGPL-3.0-only

//! Public C3 fixtures. Use the actual fork's coins once per distinct row.
//! Timed repetitions replay the same operation. No proof or wire adapter.
use crate::{
    Implementation::{self, Plico, Reference},
    N, P, PRE, Q, SIZE, m,
    profile::AUX_ROOTS,
    sharing,
};
use ark_bn254::Fr;
use e3_committee::CiphernodesCommitteeSize;
use e3_polynomial::Polynomial;
use e3_zk_config::{
    chunks::c2_chunk_size,
    dkg::{pk, share_encryption::Configs},
    field::bigint_to_field,
};
use e3_zk_witness::{
    compute_ciphertext_commitment, compute_commitments,
    compute_dkg_pk_commitment_from_public_key_bytes, compute_sc_party_share_root_commitment,
    dkg::share_encryption::{Inputs, ShareEncryptionCircuitData},
    packing::flatten,
};
use fhe::bfv::{BfvParameters, Encoding, Plaintext, PublicKey, SecretKey};
use fhe_math::rq::{Ntt, Poly};
use fhe_traits::{FheEncoder, Serialize};
use num_bigint::{BigInt, Sign};
use num_traits::ToPrimitive;
use plico_bfv::{
    encryption::{Evidence, Label, Row, TRANSPORT},
    sharing::{Sharing, Small},
};
use plico_math::rns::{
    BoundedProduct, NegacyclicNtt, PreparedFactor, Ring, with_temporary_residues,
};
use rand::{SeedableRng, rngs::StdRng};
use std::{hint::black_box, sync::Arc};

const DEALER: u8 = 5;
const CHUNK: usize = 2048;
const DOMAIN: &[u8] = b"SHARE_COMPUTATION_CHUNK";

// Only the allocation build instruments the host adapter and the private
// copy of Plico. Count one SAFE call per digest.
#[cfg(alloc)]
static HASHES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(alloc)]
fn counts() -> [usize; 3] {
    use std::sync::atomic::Ordering::Relaxed;
    [
        plico_math::FORWARD.load(Relaxed),
        plico_math::INVERSE.load(Relaxed),
        HASHES.load(Relaxed),
    ]
}

// Build 240-bit carriers independently from ascending coefficients. Four
// shifted 60-bit digits fit without a field reduction. Both widths (53,54)
// round up to 56. This fixture has no partial carriers.
fn pack<T: Copy + Into<i128>>(out: &mut Vec<Fr>, values: &[T]) {
    assert!(values.len().is_multiple_of(4));
    let digit = |x: T| {
        let d = (x.into() + (1 << 56)) as u128;
        assert!(d < 1 << 60);
        d
    };
    let radix = Fr::from(1u128 << 120);
    out.extend(values.rchunks_exact(4).map(|a| {
        let hi = digit(a[3]) << 60 | digit(a[2]);
        let lo = digit(a[1]) << 60 | digit(a[0]);
        Fr::from(hi) * radix + Fr::from(lo)
    }));
}

// Only the permutation and sponge come from V1. Construct the domains,
// payloads, chunk order and IO lengths separately from Inputs::compute.
fn hash(domain: &[u8], payload: Vec<Fr>) -> Fr {
    #[cfg(alloc)]
    HASHES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut tag = [0; 64];
    tag[..domain.len()].copy_from_slice(domain);
    let io = [0x80000000 | payload.len() as u32, 1];
    compute_commitments(payload, tag, io)[0]
}

fn pk_payload(row: &Row<'_>) -> Vec<Fr> {
    let mut payload = Vec::with_capacity(N);
    for pk in row.key {
        for limb in pk.chunks_exact(N) {
            pack(&mut payload, limb);
        }
    }
    payload
}

fn root(label: Label, message: &[u64]) -> Fr {
    assert_eq!(message.len(), N);
    let party = Fr::from(label.recipient);
    let limb = Fr::from(label.limb);
    let size = [Fr::from(N as u64), Fr::from(CHUNK as u64)];
    let mut parent = Vec::with_capacity(6 + N / CHUNK);
    parent.extend([Fr::from(1u64), Fr::from(2u64), party, limb]);
    parent.extend(size);
    // Leaf zero is the *last* chunk of the reversed polynomial. Reverse
    // within each ascending chunk, without reversing the leaf sequence.
    for (i, chunk) in message.chunks_exact(CHUNK).enumerate() {
        let mut leaf = Vec::with_capacity(7 + CHUNK / 4);
        leaf.extend([
            Fr::from(0u64),
            Fr::from(2u64),
            party,
            limb,
            Fr::from(i as u64),
        ]);
        leaf.extend(size);
        pack(&mut leaf, chunk);
        parent.push(hash(DOMAIN, leaf));
    }
    hash(DOMAIN, parent)
}

// Label each C2 row at dealing, independently of the later C3/C4 lookup.
fn c2(recipient: usize, limb: usize, message: &[u64]) -> Fr {
    let mut p = Polynomial::from_u64_vector(message.to_vec());
    p.reverse();
    let anchor = compute_sc_party_share_root_commitment(recipient, limb, &p, 53, CHUNK).unwrap();
    bigint_to_field(&anchor)
}

fn centered(x: u64, q: u64) -> i64 {
    assert!(x < q);
    x as i64 - i64::from(x > q / 2) * q as i64
}

fn coefficients(poly: &Poly<Ntt>) -> Vec<i64> {
    let power = poly.to_power_basis();
    let a = power.coefficients();
    assert_eq!(a.dim(), (2, N));
    a.iter()
        .enumerate()
        .map(|(i, &x)| centered(x, TRANSPORT[i / N]))
        .collect()
}

fn lift<T: TryFrom<i64>>(poly: &Poly<Ntt>) -> Vec<T> {
    let power = poly.to_power_basis();
    let a = power.coefficients();
    assert_eq!(a.dim(), (2, N));
    (0..N)
        .map(|j| {
            let x = centered(a[(0, j)], TRANSPORT[0]);
            assert_eq!(x, centered(a[(1, j)], TRANSPORT[1]));
            T::try_from(x).ok().unwrap()
        })
        .collect()
}

fn ascending(p: &Polynomial) -> impl Iterator<Item = i64> + '_ {
    assert_eq!(p.coefficients().len(), N);
    p.coefficients().iter().rev().map(|x| x.to_i64().unwrap())
}

// The scaled circuit uses Q0 = r0 + alpha*m - beta*z. Bound the first
// limb and the *difference* to the second, before reduction to the field.
fn scaled(row: &Row<'_>, w: &Evidence<'_>, v: &Inputs) {
    let mut a = ascending(&v.ct0_r.limbs[0]);
    let mut b = ascending(&v.ct0_r.limbs[1]);
    for j in 0..N {
        let m = i128::from(row.message[j]);
        let z = i128::from(w.z[j]);
        assert!(w.k1[j] < Q[0]);
        assert_eq!(
            1427312348430345 * m,
            i128::from(Q[0]) * z + i128::from(w.k1[j])
        );
        let (r, s) = (a.next().unwrap(), b.next().unwrap());
        assert!(r.unsigned_abs() <= 380159540407020);
        assert!(s.unsigned_abs() <= 3188884104537387);
        let x = i128::from(r) + 120482824872527 * m - 380159540398828 * z;
        let y = i128::from(s) + 1010643491155590 * m - 3188884104529195 * z;
        assert!((0..1 << 26).contains(&(x + 8193)));
        assert!((0..1 << 20).contains(&(y - x + 16386)));
    }
    for r in v.ct1_r.limbs.iter().flat_map(ascending) {
        assert!(r.unsigned_abs() <= 8192);
        assert!((0..1 << 15).contains(&(r + 8193)));
    }
}

fn check(row: &Row<'_>, w: Evidence<'_>, v: &Inputs) {
    assert!(v.chunked);
    assert_eq!(v.party_idx, u32::from(row.label.recipient));
    assert_eq!(v.mod_idx, u32::from(row.label.limb));
    assert!(ascending(&v.u).eq(row.u.iter().copied()));
    for (p, a) in [(&v.e0, row.e0), (&v.e1, row.e1)] {
        assert!(ascending(p).eq(a.iter().copied().map(i64::from)));
    }
    assert!(ascending(&v.message).eq(row.message.iter().map(|&x| x as i64)));
    assert_eq!(v.z.limbs.len(), 1);
    assert!(ascending(&v.z.limbs[0]).eq(w.z.iter().map(|&x| x as i64)));
    let mut r = w.quotients();
    let mut children = Vec::with_capacity(2);
    for (leg, pk, ct, quotient) in [
        (0, &v.pk0is, &v.ct0is, &v.ct0_r),
        (1, &v.pk1is, &v.ct1is, &v.ct1_r),
    ] {
        assert_eq!(
            [pk.limbs.len(), ct.limbs.len(), quotient.limbs.len()],
            [2; 3]
        );
        let mut payload = Vec::with_capacity(N / 2);
        for (i, q) in TRANSPORT.into_iter().enumerate() {
            let a = &row.key[leg][i * N..][..N];
            assert!(ascending(&pk.limbs[i]).eq(a.iter().copied()));
            let c = &w.ciphertext[(2 * leg + i) * N..][..N];
            let values: Vec<_> = c.iter().map(|&x| centered(x, q)).collect();
            assert!(ascending(&ct.limbs[i]).eq(values.iter().copied()));
            assert!(ascending(&quotient.limbs[i]).eq(r.by_ref().take(N)));
            pack(&mut payload, &values);
        }
        children.push(hash(b"CIPHERTEXT", payload));
    }
    assert_eq!(r.len(), 0);
    scaled(row, &w, v);
    // The circuit hashes ct0 and ct1 and then their pair. This additional
    // comparison is outside both host preparation timings.
    let ct = compute_ciphertext_commitment(&v.ct0is, &v.ct1is, 54);
    assert_eq!(hash(b"CIPHERTEXT", children), bigint_to_field(&ct));
    let pk = flatten(flatten(Vec::new(), &v.pk0is.limbs, 54), &v.pk1is.limbs, 54);
    assert!(pk_payload(row) == pk);
    for (i, chunk) in row.message.chunks_exact(CHUNK).enumerate() {
        let end = N - i * CHUNK;
        let p = Polynomial::new(v.message.coefficients()[end - CHUNK..end].to_vec());
        let mut payload = Vec::new();
        pack(&mut payload, chunk);
        assert!(payload == flatten(Vec::new(), &[p], 53));
    }
}

fn products(ring: Ring<'_>, aux: &NegacyclicNtt<'_>, row: &Row<'_>) {
    let exact = BoundedProduct::new(ring, aux, TRANSPORT[1] / 2, 1).unwrap();
    let mut right = vec![0; 2 * N];
    let mut work = vec![0; 2 * N];
    let mut apply = |factor: &PreparedFactor<'_>, pk: &[i64]| {
        factor.multiply(pk, &mut work, |x| {
            black_box(x);
            Ok(())
        })
    };
    let limbs = || row.key.into_iter().flat_map(|pk| pk.chunks_exact(N));
    Plico.run("four separate factors", || {
        for pk in limbs() {
            exact
                .with_factor(row.u, &mut right, |f| apply(f, pk))
                .unwrap();
        }
    });
    Plico.run("one shared factor", || {
        exact
            .with_factor(row.u, &mut right, |f| {
                for pk in limbs() {
                    apply(f, pk)?;
                }
                Ok(())
            })
            .unwrap();
    });
}

// A single row uses the normal warmed driver. A dealer pass sees every
// actual V1 witness once; keep sums of individual preparation times.
#[derive(Default)]
struct Pass {
    dealer: bool,
    #[cfg(bench)]
    ns: [u128; 3],
    #[cfg(alloc)]
    peak: [usize; 3],
    #[cfg(alloc)]
    released: usize,
    #[cfg(alloc)]
    work: [usize; 3],
}

impl Pass {
    fn run<T>(&mut self, i: usize, who: Implementation, name: &str, mut f: impl FnMut() -> T) -> T {
        if !self.dealer {
            return who.run(name, f);
        }
        #[cfg(alloc)]
        let (before, live, calls) = (counts(), requests::start_peak(), requests::snapshot());
        #[cfg(bench)]
        let start = std::time::Instant::now();
        let value = black_box(f());
        #[cfg(bench)]
        {
            self.ns[i] += start.elapsed().as_nanos();
        }
        #[cfg(alloc)]
        {
            self.peak[i] = self.peak[i].max(requests::peak_since(live));
            if i == 1 {
                assert_eq!(requests::snapshot(), calls);
            }
            if i != 0 {
                assert_eq!(requests::live(), live, "{name} retained heap storage");
                let after = counts();
                let delta = std::array::from_fn(|j| after[j] - before[j]);
                assert_eq!(delta, [10, 8, if i == 2 { 10 } else { 0 }]);
                if i == 2 {
                    for (n, k) in self.work.iter_mut().zip(delta) {
                        *n += k;
                    }
                }
            }
        }
        #[cfg(diff)]
        let _ = i;
        value
    }

    fn report(&self, sent: usize) {
        if self.dealer && [1, 12, 216].contains(&sent) {
            #[cfg(bench)]
            println!(
                "C3 after {sent} rows: [V1 witness, Plico core, Plico + V1 SAFE] ns {:?}",
                self.ns
            );
            #[cfg(alloc)]
            println!(
                "C3 after {sent} rows: peak additional live bytes [V1 witness, Plico core, Plico + V1 SAFE] {:?}, largest V1 output {} bytes, [forward, inverse, host hashes] {:?}",
                self.peak, self.released, self.work
            );
        }
    }
}

struct Recipient {
    id: u8,
    key: PublicKey,
    centered: [Vec<i64>; 2],
    anchor: Fr,
}

impl Recipient {
    fn new(params: &Arc<BfvParameters>, id: u8) -> Self {
        let mut rng = StdRng::seed_from_u64(100 + u64::from(id));
        let key = PublicKey::new(&SecretKey::random(params, &mut rng), &mut rng);
        let centered = [coefficients(&key.c[0]), coefficients(&key.c[1])];
        let config = pk::Configs::new(params).unwrap();
        let bytes =
            compute_dkg_pk_commitment_from_public_key_bytes(&key.to_bytes(), &config).unwrap();
        let anchor = bigint_to_field(&BigInt::from_bytes_be(Sign::Plus, &bytes));
        Self {
            id,
            key,
            centered,
            anchor,
        }
    }
}

fn reference(label: Label, message: &[u64], key: &PublicKey) -> ShareEncryptionCircuitData {
    // Distinct seeds for all (party, kind, limb) tuples, even across self.
    let slot = 12 * u64::from(label.recipient)
        + 6 * u64::from(label.kind != Sharing::Key)
        + u64::from(label.limb);
    let mut rng = StdRng::seed_from_u64(1000 + slot);
    let plaintext = Plaintext::try_encode(message, Encoding::poly(), &key.params).unwrap();
    let (ciphertext, coins) = key
        .try_encrypt_with_intermediates(&plaintext, &mut rng)
        .unwrap();
    ShareEncryptionCircuitData {
        committee: CiphernodesCommitteeSize::Small.values(),
        party_idx: label.recipient.into(),
        mod_idx: label.limb.into(),
        chunk_size: CHUNK as u32,
        plaintext,
        ciphertext,
        public_key: key.clone(),
        u_rns: coins.randomness().clone(),
        e0_rns: coins.error_0().clone(),
        e1_rns: coins.error_1().clone(),
    }
}

fn prepare(
    pass: &mut Pass,
    config: &Configs,
    aux: &NegacyclicNtt<'_>,
    label: Label,
    (message, expected_root): (&[u64], Fr),
    recipient: &Recipient,
    scratch: &mut [u64],
) {
    assert_eq!(recipient.id, label.recipient);
    let commitments = [recipient.anchor, expected_root];
    let data = reference(label, message, &recipient.key);
    let v = pass.run(0, Reference, "V1 C3 witness", || {
        Inputs::compute(config, &data).unwrap()
    });
    assert_eq!(
        commitments,
        [
            bigint_to_field(&v.pk_commitment),
            bigint_to_field(&v.msg_commitment),
        ]
    );
    let d = TRANSPORT.map(m);
    let ring = Ring::new(N, &d).unwrap();
    let u = lift(&data.u_rns);
    let [e0, e1] = [&data.e0_rns, &data.e1_rns].map(lift);
    let row = || Row {
        label,
        level: 0,
        key: recipient.centered.each_ref().map(Vec::as_slice),
        message,
        u: &u,
        e0: &e0,
        e1: &e1,
    };
    let fixture = |x: &Row<'_>| x.label == label && x.key == row().key && x.message == message;
    let authenticate = |expected: [Fr; 2]| {
        move |x: &Row<'_>| {
            x.label == label && [hash(b"PK", pk_payload(x)), root(x.label, x.message)] == expected
        }
    };
    let consume = |_: &Row<'_>, w: Evidence<'_>| {
        black_box(w);
        Ok(())
    };
    if !pass.dealer {
        products(ring, aux, &row());
        // Time each input commitment separately to locate the cost of
        // repeating it. Every measured row below still checks both bindings.
        let pk = Reference.run("C3 PK commitment", || hash(b"PK", pk_payload(&row())));
        let share = Reference.run("C3 share root", || root(label, message));
        assert_eq!([pk, share], commitments);
        for i in [0, 1] {
            let mut stale = commitments;
            stale[i] += Fr::from(1u64);
            assert_eq!(
                row().encrypt(ring, aux, scratch, authenticate(stale), consume),
                Err(plico_bfv::Error::InvalidShare)
            );
            assert!(scratch.iter().all(|&x| x == 0));
        }
    }
    pass.run(1, Plico, "Plico C3 core", || {
        row().encrypt(ring, aux, scratch, fixture, consume).unwrap()
    });
    pass.run(2, Reference, "Plico C3 + V1 SAFE", || {
        row()
            .encrypt(ring, aux, scratch, authenticate(commitments), consume)
            .unwrap()
    });
    #[cfg(alloc)]
    let before = counts();
    row()
        .encrypt(ring, aux, scratch, fixture, |x, w| {
            check(x, w, &v);
            Ok(())
        })
        .unwrap();
    assert!(scratch.iter().all(|&x| x == 0));
    #[cfg(alloc)]
    let live = requests::live();
    #[cfg(bench)]
    let start = std::time::Instant::now();
    drop(v);
    #[cfg(bench)]
    {
        pass.ns[0] += start.elapsed().as_nanos();
    }
    #[cfg(alloc)]
    {
        pass.released = pass.released.max(live - requests::live());
        let after = counts();
        assert_eq!(std::array::from_fn(|i| after[i] - before[i]), [10, 8, 3]);
    }
}

fn shares(kind: Sharing) -> (Vec<u64>, [[Fr; 6]; 19]) {
    let q = Q.map(m);
    let ring = Ring::new(N, &q).unwrap();
    let small = Small::new(ring, std::array::from_fn(|i| i as u8 + 1)).unwrap();
    let mut constant = vec![0; SIZE];
    let mut split = vec![0; if kind == Sharing::Key { 0 } else { 31 * N }];
    sharing::generate(&q, kind != Sharing::Key, &mut constant, &mut split);
    let mut matrix = vec![0; 19 * SIZE];
    let mut roots = [[Fr::default(); 6]; 19];
    let a = ring.import_coeffs(&constant).unwrap();
    for (i, out) in matrix.chunks_exact_mut(19 * N).enumerate() {
        small
            .deal_limb(&a, i, &[9; 32], kind, out, sharing::coins())
            .unwrap();
        // This fixture deals in coordinate order. Freeze all 19 roots now:
        // hashing the later lookup would also accept row 16 labelled as 17.
        for (id, row) in out.chunks_exact(N).enumerate() {
            roots[id][i] = c2(id, i, row);
        }
    }
    with_temporary_residues(&mut constant, |_| ());
    with_temporary_residues(&mut split, |_| ());
    (matrix, roots)
}

pub(super) fn compare(params: &Arc<BfvParameters>, dealer: bool) {
    assert_eq!(params.moduli(), TRANSPORT);
    assert_eq!(params.plaintext(), Q[0]);
    assert_eq!(c2_chunk_size(N, 19), CHUNK);
    let config = Configs::new(params)
        .unwrap()
        .with_preset(PRE)
        .unwrap()
        .with_chunk_size(CHUNK)
        .unwrap();
    let p = P.map(m);
    let mut table = vec![0; 2 * N];
    let aux =
        NegacyclicNtt::new(Ring::new(N, &p[..2]).unwrap(), &AUX_ROOTS[..2], &mut table).unwrap();
    let mut scratch = vec![0; 14 * N];
    let mut pass = Pass {
        dealer,
        ..Pass::default()
    };
    let kinds = [Sharing::Key, Sharing::Noise(0)];
    let mut matrices = kinds.map(shares);
    let (mut sent, mut kept) = (0, 0);
    for recipient in 0..19u8 {
        if !dealer && recipient != 17 {
            continue;
        }
        let key = (recipient != DEALER).then(|| Recipient::new(params, recipient));
        for (kind, (matrix, roots)) in kinds.into_iter().zip(&matrices) {
            for limb in 0..6u8 {
                if !dealer && (limb != 5 || kind != Sharing::Noise(0)) {
                    continue;
                }
                let label = Label {
                    dealer: DEALER,
                    recipient,
                    limb,
                    kind,
                };
                let at = (19 * usize::from(limb) + usize::from(recipient)) * N;
                let message = &matrix[at..at + N];
                let expected = roots[usize::from(label.recipient)][usize::from(label.limb)];
                if let Some(key) = &key {
                    prepare(
                        &mut pass,
                        &config,
                        &aux,
                        label,
                        (message, expected),
                        key,
                        &mut scratch,
                    );
                    sent += 1;
                    pass.report(sent);
                } else {
                    // The local C4 slot opens its C2 root without a ciphertext.
                    assert_eq!(root(label, message), expected);
                    kept += 1;
                }
            }
        }
    }
    assert_eq!((sent, kept), if dealer { (216, 12) } else { (1, 0) });
    for (matrix, _) in &mut matrices {
        with_temporary_residues(matrix, |_| ());
    }
    println!(
        "C3: {sent} encrypted rows matched, {kept} local roots; key seeds 100+id, coins 1000+12*id+6*kind+limb"
    );
}
