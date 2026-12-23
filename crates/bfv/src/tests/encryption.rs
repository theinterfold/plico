// SPDX-License-Identifier: LGPL-3.0-only

use super::{AUX_ROOTS, N, P, Q, modulus};
use crate::{
    Error,
    encryption::{Label, Row},
    sharing::Sharing,
};
use plico_math::rns::{NegacyclicNtt, Ntt, Ring};
use std::{panic::AssertUnwindSafe, vec, vec::Vec};

const D: [u64; 2] = [18014398510661633, 18014398511382529];
const LABEL: Label = Label {
    dealer: 5,
    recipient: 17,
    limb: 5,
    kind: Sharing::Noise(7),
};
const MESSAGE: [u64; 8] = [4, Q[5] - 1, 0, 3, 42, 8, 1, 0];
const KEY: [[i64; 16]; 2] = [
    [1, -3, 2, 0, 4, 5, 6, 9, -1, 3, 7, 4, 1, 2, 3, 0],
    [2, 7, -1, 5, 1, 0, 8, 2, 4, 5, 6, 7, 9, 0, 1, -8],
];

fn row() -> Row<'static> {
    Row {
        label: LABEL,
        level: 0,
        key: KEY.each_ref().map(|a| a.as_slice()),
        message: &MESSAGE,
        u: &[1, -1, 0, 1, 0, -1, 1, 0],
        e0: &[20, -20, 2, 3, 4, 5, 6, 0],
        e1: &[-20, 20, -3, 0, 7, 2, 3, 9],
    }
}

fn setup(test: impl FnOnce(Ring<'_>, Ntt<'_>)) {
    let d = D.map(modulus);
    let p = [P[0], P[1]].map(modulus);
    let mut table = [0; 16];
    let roots = [196079587913004225, 261926742803208733];
    let aux = NegacyclicNtt::new(Ring::new(8, &p).unwrap(), &roots, &mut table).unwrap();
    test(Ring::new(8, &d).unwrap(), &aux);
}

// Exact public fixtures stand in for the authenticated C0 key and C2 root.
// The role and noise slot are absent from both digests.
fn bound(input: &Row<'_>) -> bool {
    input.label == LABEL && input.key == row().key && input.message == MESSAGE
}

fn invalid(input: Row<'_>, ring: Ring<'_>, aux: Ntt<'_>) {
    let result = input.encrypt(
        ring,
        aux,
        &mut [99; 112],
        |_| panic!("invalid input reached the binding check"),
        |_, _| Ok(()),
    );
    assert!(result.is_err());
}

// Check the ciphertext via Δm+z, independently of k0. For the signed
// identity, use the two fixed solutions of k0*t ≡ −1 and schoolbook sums.
fn valid(input: &Row<'_>, ct: &[u64], r: &[i64], k1: &[u64], z: &[u64]) -> bool {
    assert_eq!([ct.len(), r.len(), k1.len(), z.len()], [32, 32, 8, 8]);
    let big = i128::from(D[0]) * i128::from(D[1]);
    let t = i128::from(Q[0]);
    for (j, &m) in input.message.iter().enumerate() {
        let m = i128::from(m);
        let carry = i128::from(z[j]);
        if i128::from(k1[j]) + t * carry != (big % t) * m || k1[j] >= Q[0] {
            return false;
        }
        for (limb, q) in D.map(i128::from).into_iter().enumerate() {
            let k0 = [1520638158375659_i128, 12755536391619882][limb];
            assert_eq!((k0 * t + 1) % q, 0);
            for (leg, pk) in input.key.iter().enumerate() {
                let mut x = i128::from([input.e0, input.e1][leg][j]);
                for (i, &u) in input.u.iter().enumerate() {
                    let a = i128::from(pk[8 * limb + (8 + j - i) % 8]);
                    x += if i > j { -a } else { a } * i128::from(u);
                }
                let index = 16 * leg + 8 * limb + j;
                let plain = if leg == 0 { big / t * m + carry } else { 0 };
                let c = (x + plain).rem_euclid(q);
                let d = (c + q / 2) % q - q / 2;
                if leg == 0 {
                    x += k0 * i128::from(k1[j]);
                }
                if i128::from(ct[index]) != c || x + q * i128::from(r[index]) != d {
                    return false;
                }
            }
        }
    }
    true
}

#[test]
fn encryption_preserves_both_integer_identities_and_the_carry() {
    setup(|ring, aux| {
        let mut scratch = [37; 14 * 8 + 1];
        row()
            .encrypt(ring, aux, &mut scratch, bound, |input, w| {
                assert!(bound(input));
                let mut r = w.quotients().collect::<Vec<_>>();
                let mut z = w.z.to_vec();
                let check = |r: &[i64], z: &[u64]| valid(input, w.ciphertext, r, w.k1, z);
                assert!(check(&r, &z));
                // 4·(Q mod t) crosses t once. Checking only the reduced
                // ciphertext cannot distinguish a false carry or ±q in a leg.
                assert_eq!((w.k1[0], z[0]), (1205649756520483, 1));
                z[0] -= 1;
                assert!(!check(&r, &z));
                z[0] += 1;
                for i in [0, 8, 16, 31] {
                    r[i] += 1;
                    assert!(!check(&r, &z));
                    r[i] -= 1;
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(scratch, [0; 113]);
    });
}

#[test]
fn encryption_degree_limit_and_last_dealer() {
    let d = D.map(modulus);
    let label = Label {
        dealer: 18,
        ..LABEL
    };
    // Both transforms admit the signed products. For 2N use the roots
    // 3^((q−1)/65536) mod q so only the degree cap can reject the row.
    for (n, primes, roots) in [
        (N, [P[0], P[1]], [AUX_ROOTS[0], AUX_ROOTS[1]]),
        (2 * N, [Q[0], Q[1]], [4360644658814258, 4296470035447613]),
    ] {
        let primes = primes.map(modulus);
        let mut table = vec![0; 2 * n];
        let aux = NegacyclicNtt::new(Ring::new(n, &primes).unwrap(), &roots, &mut table).unwrap();
        let mut key = vec![0; 2 * n];
        key[1] = 1;
        key[n + 1] = 1;
        let mut u = vec![0; n];
        u[n - 1] = 1;
        let input = Row {
            label,
            level: 0,
            key: [&key, &key],
            message: &vec![0; n],
            u: &u,
            e0: &vec![0; n],
            e1: &vec![0; n],
        };
        let mut work = vec![37; 14 * n];
        let ring = Ring::new(n, &d).unwrap();
        let check = |r: &Row<'_>| r.label == label;
        let result = input.encrypt(ring, &aux, &mut work, check, |_, w| {
            // X·X^(n−1) = −1 in all four limbs. Dropping the last
            // ternary coefficient would give an all-zero ciphertext.
            assert_eq!(w.ciphertext.len(), 4 * n);
            for (limb, q) in w.ciphertext.chunks_exact(n).zip(D.into_iter().cycle()) {
                assert_eq!(limb[0], q - 1);
                assert!(limb[1..].iter().all(|&x| x == 0));
            }
            assert!(w.quotients().all(|r| r == 0));
            Ok(())
        });
        if n == N {
            result.unwrap();
        } else {
            assert_eq!(result, Err(Error::InvalidContext));
            assert!(work.iter().all(|&x| x == 37));
        }
    }
}

#[test]
fn encryption_binds_recipient_kind_and_the_entire_preimage() {
    setup(|ring, aux| {
        let mut scratch = [37; 113];
        let mut reject = |input: Row<'_>| {
            scratch.fill(37);
            assert_eq!(
                input.encrypt(ring, aux, &mut scratch, bound, |_, _| Ok(())),
                Err(Error::InvalidShare)
            );
            assert_eq!(scratch, [0; 113]);
        };
        // All of these still fit. A PK commitment alone cannot establish
        // who owns the key; identical shares can occur at different slots.
        let edits: [fn(&mut Label); 5] = [
            |l| l.dealer = 6,
            |l| l.recipient = 18,
            |l| l.limb = 2,
            |l| l.kind = Sharing::Key,
            |l| l.kind = Sharing::Noise(8),
        ];
        for edit in edits {
            let mut input = row();
            edit(&mut input.label);
            reject(input);
        }
        let mut message = MESSAGE;
        message.reverse();
        reject(Row {
            message: &message,
            ..row()
        });
        reject(Row {
            key: [&KEY[1], &KEY[0]],
            ..row()
        });
        let changes: [fn(&mut [i64; 16]); 3] =
            [|a| a[15] += 1, |a| *a = a.map(|x| -x), |a| a.rotate_left(8)];
        for i in [0, 1] {
            for change in changes {
                let mut pk = KEY;
                change(&mut pk[i]);
                reject(Row {
                    key: [&pk[0], &pk[1]],
                    ..row()
                });
            }
        }
        // A stale root fails even if the whole numerical row is unchanged.
        let mut wrong = MESSAGE;
        wrong[7] = 1;
        let stale_root = |input: &Row<'_>| input.label == LABEL && input.message == wrong;
        assert_eq!(
            row().encrypt(ring, aux, &mut scratch, stale_root, |_, _| Ok(())),
            Err(Error::InvalidShare)
        );
    });
}

#[test]
fn encryption_rejects_relabelled_and_misshapen_inputs_before_authentication() {
    setup(|ring, aux| {
        let reject = |input| invalid(input, ring, aux);
        let reversed = [D[1], D[0]].map(modulus);
        invalid(row(), Ring::new(8, &reversed).unwrap(), aux);
        invalid(row(), Ring::new(8, &reversed[..1]).unwrap(), aux);
        // Even a valid transform for 17·97 would wrap the signed products
        // before quotient extraction. Reject the window before reading a key.
        let small = [17, 97].map(modulus);
        let mut table = [0; 16];
        let tiny = NegacyclicNtt::new(Ring::new(8, &small).unwrap(), &[3, 8], &mut table).unwrap();
        invalid(row(), ring, &tiny);
        reject(Row { level: 1, ..row() });
        // The dealer's own row stays local. Member and threshold-limb
        // indices must survive skipping that position without renumbering.
        for (dealer, recipient, limb) in [(19, 17, 5), (5, 19, 5), (5, 5, 5), (5, 17, 6)] {
            let label = Label {
                dealer,
                recipient,
                limb,
                ..LABEL
            };
            reject(Row { label, ..row() });
        }
        // Losing a leading zero or accepting one extra term changes the
        // descending circuit preimage even if a zip would hide the error.
        for n in [7, 9] {
            let message = &[0; 9][..n];
            let u = &[0; 9][..n];
            let e = &[0; 9][..n];
            reject(Row { message, ..row() });
            reject(Row { u, ..row() });
            reject(Row { e0: e, ..row() });
            reject(Row { e1: e, ..row() });
            let k = &[0; 18][..2 * n];
            for key in [[k, &KEY[1]], [&KEY[0], k]] {
                reject(Row { key, ..row() });
            }
        }
    });
}

#[test]
fn encryption_checks_each_bound_before_authentication() {
    setup(|ring, aux| {
        let reject = |input: Row<'_>| invalid(input, ring, aux);
        // q5 itself fits the transport plaintext modulus but cannot be a
        // canonical limb-five share. In limb zero, q0 equals t itself.
        for limb in [0, 5] {
            reject(Row {
                label: Label { limb, ..LABEL },
                message: &[Q[usize::from(limb)]; 8],
                ..row()
            });
        }
        // The two centered windows differ. Check the first excluded
        // coefficient on each side, even in the last slot of a limb.
        for i in [0, 1] {
            for limb in [0, 1] {
                for sign in [-1, 1] {
                    let mut pk = KEY;
                    pk[i][8 * limb + 7] = sign * ((D[limb] / 2) as i64 + 1);
                    let key = [&pk[0][..], &pk[1][..]];
                    reject(Row { key, ..row() });
                }
            }
        }
        // Check both signs and the most negative integer: signed abs
        // would overflow before comparison with the error bound.
        for x in [-21, 21, i8::MIN] {
            let mut e = [0; 8];
            e[7] = x;
            reject(Row { e0: &e, ..row() });
            reject(Row { e1: &e, ..row() });
        }
        for u in [&[-2; 8][..], &[2; 8], &[i64::MIN; 8]] {
            reject(Row { u, ..row() });
        }
    });
}

#[test]
fn encryption_clears_after_late_failure_and_unwind() {
    setup(|ring, aux| {
        let mut scratch = [33; 113];
        assert!(
            row()
                .encrypt(ring, aux, &mut scratch[..111], bound, |_, _| Ok(()))
                .is_err()
        );
        assert_eq!(scratch, [33; 113]);
        // A consumer can fail after inspecting the last quotient. Reusing
        // that worker must expose neither its evidence nor the spare word.
        let result = row().encrypt(ring, aux, &mut scratch, bound, |_, w| {
            assert_eq!(w.quotients().len(), 32);
            Err::<(), _>(Error::Unavailable)
        });
        assert_eq!(result, Err(Error::Unavailable));
        assert_eq!(scratch, [0; 113]);
        scratch.fill(99);
        let unwind = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let _: Result<(), _> = row().encrypt(ring, aux, &mut scratch, bound, |_, _| panic!());
        }));
        assert!(unwind.is_err());
        assert_eq!(scratch, [0; 113]);
    });
}

#[test]
fn zero_products_and_extreme_centered_keys_keep_all_four_limbs() {
    setup(|ring, aux| {
        // t−1 is valid in threshold limb zero. A zero factor still gives
        // n coefficients per product. At X⁷ the dense case attains 8·⌊q/2⌋.
        let pk: [i64; 16] = core::array::from_fn(|i| (D[i / 8] / 2) as i64);
        let neg = pk.map(|x| -x);
        for u in [[0; 8], [1; 8], [-1; 8]] {
            let input = Row {
                label: Label {
                    limb: 0,
                    kind: Sharing::Key,
                    ..LABEL
                },
                key: [&pk, &neg],
                message: &[Q[0] - 1; 8],
                u: &u,
                ..row()
            };
            input
                .encrypt(
                    ring,
                    aux,
                    &mut [77; 112],
                    |_| true,
                    |row, w| {
                        let r = w.quotients().collect::<Vec<_>>();
                        assert!(valid(row, w.ciphertext, &r, w.k1, w.z));
                        Ok(())
                    },
                )
                .unwrap();
        }
    });
}
