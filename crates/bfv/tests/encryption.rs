// SPDX-License-Identifier: LGPL-3.0-only

use plico_bfv::{
    Error,
    encryption::{Evidence, PreparedKey, Row, ShareId, Transport},
    sharing::{Committee, Sharing},
};
use plico_math::rns::{Modulus, NegacyclicNtt, Ring};

fn with_row(test: impl FnOnce(Transport<'_>, Ring<'_>, Row<'_>)) {
    let m = |q| Modulus::new(q).unwrap();
    let (basis, d, p) = ([m(17)], [97, 113].map(m), [193, 241].map(m));
    let group = Committee::new(Ring::new(8, &basis).unwrap(), &[3, 1, 4, 2], 3, 2).unwrap();
    let (mut dt, mut pt) = ([0; 16], [0; 16]);
    let ring = Ring::new(8, &d).unwrap();
    let ntt = NegacyclicNtt::new(ring, &[8, 35], &mut dt).unwrap();
    let aux = NegacyclicNtt::new(Ring::new(8, &p).unwrap(), &[3, 44], &mut pt).unwrap();
    for (t, bound) in [(16, 3), (97, 3), (17, 128)] {
        assert!(Transport::new(group, &ntt, &m(t), &aux, bound).is_err());
    }
    // A plaintext can fit t=19 but exceed the share field F₁₇.
    let t = m(19);
    let larger = Transport::new(group, &ntt, &t, &aux, 3).unwrap();
    let tx = Transport::new(group, &ntt, &basis[0], &aux, 3).unwrap();
    // s=X, pk0=−X·pk1. The wrapped term has the opposite sign.
    let a = [1, -2, 3, 4, 1, 0, 2, -3];
    let b = [-3, -1, 2, -3, -4, -1, 0, -2];
    // Negating both components preserves pk0=−X·pk1. Reading limb zero
    // twice now changes every coefficient of limb one in both components.
    let keys = [b, a].map(|v| [v, v.map(|x| -x)].concat());
    let key = keys.each_ref().map(Vec::as_slice);
    let id = ShareId {
        dealer: 2,
        recipient: 3,
        limb: 0,
        kind: Sharing::Noise(8),
    };
    let message = [16, 0, 2, 7, 5, 8, 1, 0];
    let row = Row {
        id,
        level: 0,
        key,
        message: &message,
        u: &[1, 0, -1, 1, 0, 1, -1, 1],
        e0: &[3; 8],
        e1: &[-3; 8],
    };
    let mut work = vec![0; larger.scratch_words()];
    larger
        .encrypt(
            &row,
            &mut work,
            |_| true,
            |w| {
                // q−1 fits even though the share field ends before t.
                assert_eq!(w.k1[0] + 19 * w.z[0], (97 * 113 % 19) * 16);
                Ok(())
            },
        )
        .unwrap();
    let invalid = Row {
        message: &[17; 8],
        ..row
    };
    assert!(
        larger
            .encrypt::<()>(&invalid, &mut work, |_| panic!(), |_| panic!())
            .is_err()
    );
    // With c₁ = 0 the phase is just c₀. Rounding 19·floor(Q·17/19)/Q
    // gives 17, valid modulo t but outside F₁₇. Never offer it for approval.
    let mut ct = [0; 32];
    let phase = 97 * 113 * 17 / 19;
    ct[7] = phase % 97;
    ct[15] = phase % 113;
    let secret = ring.import_coeffs(&[0; 16]).unwrap();
    let mut out = [91; 8];
    work.fill(92);
    assert_eq!(
        larger.decrypt(id, &ct, &secret, &mut out, &mut work, |_, _| panic!()),
        Err(Error::InvalidShare)
    );
    assert_eq!(out, [91; 8]);
    assert!(work.iter().all(|&x| x == 0));
    test(tx, ring, row)
}

fn check_equations(row: &Row<'_>, w: &Evidence<'_>) {
    let quotients: Vec<_> = w.quotients().collect();
    for (j, &msg) in row.message.iter().enumerate() {
        let scaled = 97 * 113 * msg;
        assert_eq!(w.k1[j] + 17 * w.z[j], (97 * 113 % 17) * msg);
        assert!(w.k1[j] < 17);
        for (leg, pk) in row.key.iter().enumerate() {
            for (i, q) in [97, 113].into_iter().enumerate() {
                let mut sum = i64::from([row.e0, row.e1][leg][j]);
                for (h, &v) in pk[i * 8..][..8].iter().enumerate() {
                    sum += v * row.u[(j + 8 - h) % 8] * if h > j { -1 } else { 1 };
                }
                let at = (leg * 2 + i) * 8 + j;
                // Ciphertext uses floor(Qm/t), independently of the witness encoding.
                let want = sum + if leg == 0 { (scaled / 17) as i64 } else { 0 };
                assert_eq!(w.ciphertext[at], want.rem_euclid(q) as u64);
                let inv = (1..q).find(|v| (17 * v + 1) % q == 0).unwrap();
                let term = if leg == 0 { inv * w.k1[j] as i64 } else { 0 };
                assert_eq!(
                    (want + q / 2).rem_euclid(q) - q / 2,
                    sum + term + q * quotients[at]
                );
            }
        }
    }
}

#[test]
fn transport_sizes_each_component_for_the_auxiliary_basis() {
    with_row(|_, ring, row| {
        let m = |q| Modulus::new(q).unwrap();
        let fields = [m(17)];
        let group = Committee::new(Ring::new(8, &fields).unwrap(), &[3, 1, 4, 2], 3, 2).unwrap();
        let mut dt = [0; 16];
        let ntt = NegacyclicNtt::new(ring, &[8, 35], &mut dt).unwrap();
        // One 1009 prime suffices for 2·8·56. Extra limbs must change the
        // stride of each prepared key component without changing the witness.
        let primes = [1009, 241, 193, 257].map(m);
        for count in [1, 4] {
            let mut table = vec![0; 8 * count];
            let aux = NegacyclicNtt::new(
                Ring::new(8, &primes[..count]).unwrap(),
                &[62, 44, 3, 2][..count],
                &mut table,
            )
            .unwrap();
            let tx = Transport::new(group, &ntt, &fields[0], &aux, 3).unwrap();
            assert_eq!(tx.key_words(), Ok(2 * 16 * count));
            assert_eq!(tx.scratch_words(), 4 * 16 + 2 * 8 + 2 * 8 * count);
            assert_eq!(tx.decrypt_words(), 5 * 8 + 8);
            let mut work = vec![99; tx.scratch_words()];
            let mut key = vec![99; tx.key_words().unwrap() + 1];
            let check = |w: Evidence<'_>| {
                check_equations(&row, &w);
                Ok(())
            };
            tx.encrypt(&row, &mut work, |_| true, check).unwrap();
            tx.with_key(
                [9; 32],
                row.id.recipient,
                row.key,
                &mut key,
                |_, _, _| true,
                |pk| pk.encrypt([9; 32], &row, &mut work, |_| true, check),
            )
            .unwrap();
            assert!(work.iter().chain(&key).all(|&x| x == 0));
        }
    })
}

#[test]
fn prepared_key_checks_each_row_and_clears_on_failure() {
    with_row(|tx, _, row| {
        // −56 fits the second limb (113) but is out of range for the first (97).
        let mut a = row.key[0].to_vec();
        a[15] = -56;
        let row = Row {
            key: [&a, row.key[1]],
            ..row
        };
        let mut work = vec![99; tx.scratch_words() + 1];
        let mut storage = vec![99; tx.key_words().unwrap() + 1];
        let session = [5; 32];
        let bind = |s, recipient, key: [&[i64]; 2]| {
            s == session && recipient == row.id.recipient && key == row.key
        };
        let never = |_: &PreparedKey<'_>| -> Result<(), Error> { panic!() };
        assert!(
            tx.with_key(session, 3, row.key, &mut storage[2..], bind, never)
                .is_err()
        );
        assert!(storage.iter().all(|&v| v == 99));
        for (who, pk) in [(4, row.key), (3, [&[49; 16][..], row.key[1]])] {
            assert!(
                tx.with_key(session, who, pk, &mut storage, |_, _, _| panic!(), never)
                    .is_err()
            );
        }
        assert_eq!(
            tx.with_key(
                session,
                3,
                [row.key[1], row.key[0]],
                &mut storage,
                bind,
                never
            ),
            Err(Error::InvalidShare)
        );
        assert!(storage.iter().all(|&v| v == 0));
        let result = tx.with_key(session, 3, row.key, &mut storage, bind, |key| {
            for kind in [Sharing::Key, Sharing::Noise(8)] {
                let mut next = Row { ..row };
                next.id.kind = kind;
                let u = [0, 1, 0, -1, 0, 0, 0, 0];
                if kind == Sharing::Key {
                    next.u = &u;
                }
                let auth = |r: &Row<'_>| r.id == next.id && r.message == next.message;
                key.encrypt(session, &next, &mut work, auth, |w| {
                    check_equations(&next, &w);
                    Ok(())
                })?;
            }
            let fail = |_: Evidence<'_>| -> Result<(), Error> { panic!() };
            let mut changed = Row { ..row };
            changed.id.recipient = 1;
            for (s, r) in [
                ([6; 32], &row),
                (session, &changed),
                (
                    session,
                    &Row {
                        key: [row.key[1], row.key[0]],
                        ..row
                    },
                ),
                (session, &Row { level: 1, ..row }),
                (session, &Row { u: &[2; 8], ..row }),
            ] {
                assert!(key.encrypt(s, r, &mut work, |_| panic!(), fail).is_err());
            }
            // Same bytes and commitment, different role. A prepared key
            // never substitutes for the caller's row authentication.
            changed.id = ShareId {
                kind: Sharing::Key,
                ..row.id
            };
            assert_eq!(
                key.encrypt(session, &changed, &mut work, |r| r.id == row.id, fail),
                Err(Error::InvalidShare)
            );
            work.fill(99);
            key.encrypt(
                session,
                &row,
                &mut work,
                |_| true,
                |_| Err::<(), _>(Error::Unavailable),
            )
        });
        assert_eq!(result, Err(Error::Unavailable));
        assert!(work.iter().chain(&storage).all(|&v| v == 0));
        storage.fill(99);
        let cancelled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            tx.with_key(session, 3, row.key, &mut storage, bind, never)
        }));
        assert!(cancelled.is_err());
        assert!(storage.iter().all(|&v| v == 0));
    })
}

#[test]
fn encrypt_and_open_the_same_share() {
    with_row(|tx, ring, row| {
        let mut sk = [0; 16];
        sk[1] = 1;
        sk[9] = 1;
        let secret = ring.import_coeffs(&sk).unwrap();
        let mut work = vec![99; tx.scratch_words() + 1];
        let capture = |w: Evidence<'_>| {
            check_equations(&row, &w);
            Ok(w.ciphertext.to_vec())
        };
        let ct = tx.encrypt(&row, &mut work, |_| true, capture).unwrap();
        assert!(work.iter().all(|&x| x == 0));
        let mut out = [0; 8];
        let verify = |tag, v: &[u64]| tag == row.id && v == row.message;
        // Decryption retains an 8-word message and 16-word phase. The
        // transformed key gives way to 16 scaled residues, two digits and
        // six projection weights. The auxiliary encryption basis is idle.
        let words = tx.decrypt_words();
        assert_eq!(words, 8 + 16 + 16 + 2 + 6);
        out.fill(99);
        work.fill(91);
        assert_eq!(
            tx.decrypt(
                row.id,
                &ct,
                &secret,
                &mut out,
                &mut work[..words - 1],
                |_, _| panic!()
            ),
            Err(plico_math::rns::PolyError::WrongLength.into())
        );
        assert!(work.iter().all(|&x| x == 91));
        assert_eq!(out, [99; 8]);
        tx.decrypt(row.id, &ct, &secret, &mut out, &mut work[..words], verify)
            .unwrap();
        assert_eq!(out, row.message);
        assert!(work[..words].iter().all(|&x| x == 0));
        assert!(work[words..].iter().all(|&x| x == 91));
        // Existing callers may supply a shared encryption workspace.
        out.fill(99);
        tx.decrypt(row.id, &ct, &secret, &mut out, &mut work, verify)
            .unwrap();
        assert_eq!(out, row.message);
        assert!(work.iter().all(|&x| x == 0));
        out.fill(99);
        // Even a perfectly decodable ciphertext from another slot must fail.
        let other = ShareId {
            kind: Sharing::Noise(9),
            ..row.id
        };
        let wrong = tx.decrypt(other, &ct, &secret, &mut out, &mut work, verify);
        assert_eq!(wrong, Err(Error::InvalidShare));
        assert!(work.iter().all(|&x| x == 0));
        // The key encodes the same X under both primes. Order must still match.
        let reversed = [113, 97].map(|q| Modulus::new(q).unwrap());
        let foreign = Ring::new(8, &reversed).unwrap().import_coeffs(&sk).unwrap();
        let skip = |_, _: &[u64]| panic!();
        let wrong = tx.decrypt(row.id, &ct, &foreign, &mut out, &mut work, skip);
        assert_eq!(wrong, Err(Error::InvalidContext));
        for i in [15, 31] {
            let mut bad = ct.clone();
            bad[i] = 113;
            let invalid = tx.decrypt(row.id, &bad, &secret, &mut out, &mut work, skip);
            assert!(invalid.is_err());
        }
        assert_eq!(out, [99; 8]);
        assert!(work.iter().all(|&x| x == 0));
    })
}

#[cfg(feature = "v1")]
#[test]
fn one_key_for_twelve_labelled_rows() {
    use plico_bfv::v1::{Basis, Commitments};

    with_row(|_, ring, row| {
        let m = |q| Modulus::new(q).unwrap();
        let fields = [17, 19, 23, 29, 31, 37].map(m);
        let group = Committee::new(Ring::new(8, &fields).unwrap(), &[3, 1, 4, 2], 3, 2).unwrap();
        let aux = [193, 241].map(m);
        let (mut dt, mut pt) = ([0; 16], [0; 16]);
        let ntt = NegacyclicNtt::new(ring, &[8, 35], &mut dt).unwrap();
        let aux = NegacyclicNtt::new(Ring::new(8, &aux).unwrap(), &[3, 44], &mut pt).unwrap();
        let tx = Transport::new(group, &ntt, &fields[5], &aux, 3).unwrap();
        let mut work = vec![0; tx.scratch_words()];
        let mut table = vec![0; tx.key_words().unwrap()];
        let h = Commitments::default();
        let anchor = h.transport_key(ring, row.key).unwrap();
        let session = [7; 32];
        let mut checks = 0;
        tx.with_key(
            session,
            3,
            row.key,
            &mut table,
            |s, r, pk| {
                checks += 1;
                s == session && r == 3 && h.transport_key(ring, pk) == Ok(anchor)
            },
            |key| {
                for i in 0..12 {
                    let limb = i % 6;
                    let kind = if i < 6 {
                        Sharing::Key
                    } else {
                        Sharing::Noise(8)
                    };
                    let id = ShareId {
                        limb: limb as u8,
                        kind,
                        ..row.id
                    };
                    let message = [fields[limb].value() - 1; 8];
                    // Labelled public test coins. Equal messages at a limb give
                    // equal roots across roles, so authenticate the full ID too.
                    let mut u = [0; 8];
                    u[i % 8] = if i < 8 { 1 } else { -1 };
                    let e0 = [i as i8 % 7 - 3; 8];
                    let e1 = [-e0[0]; 8];
                    let input = Row {
                        id,
                        message: &message,
                        u: &u,
                        e0: &e0,
                        e1: &e1,
                        ..row
                    };
                    let root = h.share_root(group, 3, id.limb, &message, 4)?;
                    let bound = |x: &Row<'_>| {
                        x.id == id && h.share_root(group, 3, x.id.limb, x.message, 4) == Ok(root)
                    };
                    let fresh =
                        |x: &Row<'_>| bound(x) && h.transport_key(ring, x.key) == Ok(anchor);
                    let capture = |w: Evidence<'_>| {
                        let [a, b] = [&w.ciphertext[..16], &w.ciphertext[16..]]
                            .map(|x| ring.import_coeffs(x).unwrap());
                        let ct = h.ciphertext(Basis::Transport, [&a, &b])?;
                        Ok((
                            ct,
                            w.ciphertext.to_vec(),
                            w.k1.to_vec(),
                            w.z.to_vec(),
                            w.quotients().collect::<Vec<_>>(),
                        ))
                    };
                    let expected = tx.encrypt(&input, &mut work, fresh, capture)?;
                    let actual = key.encrypt(session, &input, &mut work, bound, capture)?;
                    assert_eq!(actual, expected);
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(checks, 1);
        assert!(table.iter().chain(&work).all(|&x| x == 0));
    })
}

#[test]
fn validate_before_authentication_and_bind_the_whole_row() {
    with_row(|tx, _, row| {
        let mut work = vec![99; tx.scratch_words() + 1];
        let fail = |_: Evidence<'_>| -> Result<(), Error> { panic!() };
        let skip = |_: &Row<'_>| panic!();
        assert!(tx.encrypt(&row, &mut work[2..], skip, fail).is_err());
        assert!(work.iter().all(|&x| x == 99));
        let mut reject = |edit: fn(&mut Row<'_>)| {
            let mut invalid = Row { ..row };
            edit(&mut invalid);
            assert!(tx.encrypt(&invalid, &mut work, skip, fail).is_err());
        };
        reject(|r| r.level = 1);
        reject(|r| r.id.dealer = r.id.recipient);
        reject(|r| r.id.recipient = 4);
        reject(|r| r.id.limb = 1);
        reject(|r| r.key[1] = &r.key[1][1..]);
        reject(|r| r.key[0] = &[49; 16]);
        reject(|r| r.message = &[17; 8]);
        reject(|r| r.u = &[2; 8]);
        reject(|r| r.e0 = &[-4; 8]);
        reject(|r| r.e1 = &[4; 8]);
        // All of these rows are arithmetically valid. Only the application's
        // original record distinguishes the recipient, role, key and message.
        let auth = |r: &Row<'_>| r.id == row.id && r.key == row.key && r.message == row.message;
        let mut unbound = |edit: fn(&mut Row<'_>)| {
            let mut changed = Row { ..row };
            edit(&mut changed);
            assert_eq!(
                tx.encrypt(&changed, &mut work, auth, fail),
                Err(Error::InvalidShare)
            );
        };
        unbound(|r| r.id.recipient = 1);
        unbound(|r| r.id.kind = Sharing::Key);
        unbound(|r| r.key.swap(0, 1));
        unbound(|r| r.message = &[0; 8]);
        work.fill(99);
        let late = tx.encrypt(&row, &mut work, auth, |_| Err::<(), _>(Error::Unavailable));
        assert_eq!(late, Err(Error::Unavailable));
        assert!(work.iter().all(|&x| x == 0));
    })
}

#[path = "../../../testing/fixtures.rs"]
mod fixtures;

#[test]
fn serial_transport_is_independent_of_prepared_key_capacity() {
    use fixtures::{Basis, degrees, modulus, primes};
    use plico_math::rns::PolyError;

    // At n=8192 and k=m=128 the two prepared components would take
    // exactly 2 GiB, one word beyond the wasm32 slice limit. The row
    // needs just 48.125 MiB. At n=16384 even one component is too big.
    let k = 128;
    let fields = [modulus(17)];
    for n in degrees().filter(|&n| n >= 4096) {
        let group = Committee::new(Ring::new(n, &fields).unwrap(), &[1, 2], 2, 2).unwrap();
        let mut transport = Basis::new(n, &primes(n, 30, k));
        let ntt = transport.transform();
        let ps = primes(n, 31, 128);
        for m in [127, 128] {
            let mut basis = Basis::new(n, &ps[..m]);
            let aux = basis.transform();
            let tx = Transport::new(group, &ntt, &fields[0], &aux, 3).unwrap();
            assert_eq!(tx.scratch_words(), 4 * n * k + 2 * n + 2 * n * m);
            let words = 2 * k * m * n;
            let error = if words > isize::MAX as usize / 8 {
                assert_eq!(tx.key_words(), Err(PolyError::CapacityExceeded));
                PolyError::CapacityExceeded
            } else {
                assert_eq!(tx.key_words(), Ok(words));
                PolyError::WrongLength
            };
            // Neither failure admits storage or authenticates a key.
            let mut storage = [99];
            let result = tx.with_key::<()>(
                [0; 32],
                1,
                [&[]; 2],
                &mut storage,
                |_, _, _| panic!(),
                |_| panic!(),
            );
            assert_eq!(result, Err(Error::Arithmetic(error)));
            assert_eq!(storage, [99]);
        }
    }
}
