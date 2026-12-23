// SPDX-License-Identifier: LGPL-3.0-only

use plico_bfv::{
    Error,
    encryption::{Evidence, Row, ShareId, Transport},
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
    let keys = [b.repeat(2), a.repeat(2)];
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
    let invalid = Row {
        message: &[17; 8],
        ..row
    };
    assert!(
        larger
            .encrypt::<()>(&invalid, &mut work, |_| panic!(), |_| panic!())
            .is_err()
    );
    test(tx, ring, row)
}

fn check_equations(row: &Row<'_>, w: &Evidence<'_>) {
    let quotients: Vec<_> = w.quotients().collect();
    for (j, &msg) in row.message.iter().enumerate() {
        let scaled = 97 * 113 * msg;
        assert_eq!(w.k1[j] + 17 * w.z[j], (97 * 113 % 17) * msg);
        assert!(w.k1[j] < 17);
        for (leg, pk) in row.key.iter().enumerate() {
            let mut sum = if leg == 0 { 3 } else { -3 };
            for (i, &v) in pk[..8].iter().enumerate() {
                sum += v * row.u[(j + 8 - i) % 8] * if i > j { -1 } else { 1 };
            }
            for (i, q) in [97, 113].into_iter().enumerate() {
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
        tx.decrypt(row.id, &ct, &secret, &mut out, &mut work, verify)
            .unwrap();
        assert_eq!(out, row.message);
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
