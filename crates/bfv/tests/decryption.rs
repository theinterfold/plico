// SPDX-License-Identifier: LGPL-3.0-only

#[path = "../../../testing/fixtures.rs"]
mod fixtures;
use fixtures::{Basis, degrees, modulus, primes};
use plico_bfv::{
    Error,
    decryption::Decryption,
    opening::{Opening, Slot},
    sharing::Committee,
};
use plico_math::rns::{PolyError, Ring};

const SLOT: Slot = Slot {
    member: 1,
    key: [2; 32],
    index: 3,
};

fn reserve<'a>(group: Committee<'a>, noise: &'a mut [u64]) -> Opening<'a> {
    Opening::reserve(group, SLOT, [4; 32], noise, |_, _, _| true).unwrap()
}

#[test]
fn folded_share_and_native_prefix_use_the_same_coefficients() {
    let fields = [17, 97].map(modulus);
    let ring = Ring::new(8, &fields).unwrap();
    let group = Committee::new(ring, &[1, 2], 2, 2).unwrap();
    let mut basis = Basis::new(8, &[193, 241]);
    let aux = basis.transform();
    for width in [0, 9] {
        assert!(Decryption::new(group, &aux, width).is_err());
    }
    let dec = Decryption::new(group, &aux, 3).unwrap();
    let mut work = vec![99; dec.scratch_words()];
    let [a, b, s, e] = [
        [-1, 0, 1, -8, 2, 0, 2, 7],
        [1, -4, 3, 0, -5, 7, 0, 8],
        [6, 5, -1, 3, -2, 0, 4, -7],
        [2, 7, -5, 1, 0, -1, 3, -8],
    ]
    .map(|row| row.map(i128::from));
    let native = |row: [i128; 8]| {
        [17, 97]
            .into_iter()
            .flat_map(|q| row.map(|x| x.rem_euclid(q) as u64))
            .collect::<Vec<_>>()
    };
    let inputs = [a, b, s].map(native);
    let [c0, c1, key] = inputs.each_ref().map(|x| ring.import_coeffs(x).unwrap());
    let mut noise = native(e);
    let mut sum = core::array::from_fn::<_, 8, _>(|i| a[i] + e[i]);
    // Schoolbook over Z: every term crossing X^8 changes sign exactly once.
    for (i, x) in b.iter().enumerate() {
        for (j, y) in s.iter().enumerate() {
            sum[(i + j) % 8] += x * y * if i + j < 8 { 1 } else { -1 };
        }
    }
    let late = dec.open(
        reserve(group, &mut noise),
        [&c0, &c1],
        &key,
        &mut work,
        |slot, target, p| slot == SLOT && target == [4; 32] && p.residues() == native(e),
        |w| {
            let d = native(sum);
            assert_eq!(w.share().residues(), d);
            assert!(w.prefix().eq([&d[..3], &d[8..11]]));
            assert_eq!(w.noise.residues(), native(e));
            assert_eq!(w.quotients().len(), 16);
            for (i, r) in w.quotients().enumerate() {
                let q = [17, 97][i / 8];
                // Rounding x/q down after adding half a modulus gives −r.
                // A one-unit change is invisible modulo q.
                let x = sum[i % 8];
                assert_eq!(r, -(x + q / 2).div_euclid(q));
                assert!((x + q * r).abs() <= q / 2 && (x + q * (r + 1)).abs() > q / 2);
            }
            Err::<(), _>(Error::Unavailable)
        },
    );
    assert_eq!(late, Err(Error::Unavailable));
    assert_eq!(noise, [0; 16]);
    assert!(work.iter().all(|&x| x == 0));
    let reversed = [97, 17].map(modulus);
    let other = Ring::new(8, &reversed)
        .unwrap()
        .import_coeffs(&[1; 16])
        .unwrap();
    for (ct, k, short, expected) in [
        (
            [&c0, &c1],
            &key,
            1,
            Error::Arithmetic(PolyError::WrongLength),
        ),
        ([&other, &c1], &key, 0, Error::InvalidContext),
        ([&c0, &other], &key, 0, Error::InvalidContext),
        ([&c0, &c1], &other, 0, Error::InvalidContext),
        ([&c0, &c1], &key, 0, Error::InvalidShare),
    ] {
        noise.fill(1);
        work.fill(99);
        let failed = dec.open(
            reserve(group, &mut noise),
            ct,
            k,
            &mut work[short..],
            |_, t, _| t == [5; 32],
            |_| panic!(),
        );
        assert_eq!(failed, Err::<(), _>(expected));
        assert_eq!(noise, [0; 16]);
        assert!(work.iter().all(|&x| x == if short == 1 { 99 } else { 0 }));
    }
}

#[test]
#[ignore = "full-degree partial decryption with both quotient signs"]
fn signed_quotients_cross_the_word_boundary() {
    for n in degrees() {
        let q = primes(n, 53, 1)[0];
        let fields = [modulus(q)];
        let ring = Ring::new(n, &fields).unwrap();
        let group = Committee::new(ring, &[1, 2], 2, 2).unwrap();
        let mut basis = Basis::new(n, &primes(n, 62, 2));
        let aux = basis.transform();
        let dec = Decryption::new(group, &aux, n - 1).unwrap();
        let mut work = vec![0; dec.scratch_words() + 1];
        let zero = vec![0; n];
        let a = vec![q / 2; n];
        let key = ring.import_coeffs(&a).unwrap();
        for sign in [-1_i128, 1] {
            let signed = vec![q / 2 + u64::from(sign < 0); n];
            let ct = [&zero, &signed].map(|v| ring.import_coeffs(v).unwrap());
            dec.open(
                reserve(group, &mut vec![0; n]),
                ct.each_ref(),
                &key,
                &mut work,
                |_, _, _| true,
                |w| {
                    // The last term has n positive products, no wraps. Both
                    // signs would survive a residue check after narrowing r.
                    let x = sign * n as i128 * i128::from(q / 2).pow(2);
                    let r = w.quotients().next_back().unwrap();
                    assert_eq!(x + i128::from(q) * r, sign * n as i128 / 4);
                    if n == 1 << 14 {
                        assert!(r.unsigned_abs() > u128::from(u64::MAX));
                    }
                    Ok(())
                },
            )
            .unwrap();
            assert!(work.iter().all(|&x| x == 0));
        }
    }
}
