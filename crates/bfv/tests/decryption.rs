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
fn insufficient_product_window_fails_before_reservation() {
    let fields = [modulus(257)];
    let ring = Ring::new(8, &fields).unwrap();
    let group = Committee::new(ring, &[1, 2], 2, 2).unwrap();
    // Even 17·97·113 < 2·8·128². Reject before taking a slot.
    // Conversely, a single 20-bit prime already covers the full range.
    for ps in [&[17, 97][..], &[17, 97, 113]] {
        let mut basis = Basis::new(8, ps);
        assert!(matches!(
            Decryption::new(group, &basis.transform(), 3),
            Err(Error::Arithmetic(PolyError::InsufficientWindow))
        ));
    }
    let mut basis = Basis::new(8, &primes(8, 20, 1));
    let aux = basis.transform();
    let dec = Decryption::new(group, &aux, 3).unwrap();
    let key = ring.import_coeffs(&[128; 8]).unwrap();
    let zero = ring.import_coeffs(&[0; 8]).unwrap();
    let mut work = [99; 40];
    dec.open(
        reserve(group, &mut [0; 8]),
        [&zero, &key],
        &key,
        &mut work,
        |_, _, _| true,
        |w| {
            // No wraps at degree 7: 8·128² = 510·257+2.
            assert_eq!(w.quotients().next_back(), Some(-510));
            assert_eq!(w.share().residues()[7], 2);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(work, [0; 40]);
}

#[test]
fn wide_quotients_use_the_current_limb_even_for_a_small_field() {
    let n = 64;
    let qs = [3, primes(n, 62, 1)[0]];
    let fields = qs.map(modulus);
    let ring = Ring::new(n, &fields).unwrap();
    let group = Committee::new(ring, &[1, 2], 2, 2).unwrap();
    // The large limb requires the wide plan for both fields. The small
    // middle radix catches treating a previous digit as reduced modulo 257.
    let mut ps = primes(n, 61, 2);
    ps.insert(1, 257);
    let mut basis = Basis::new(n, &ps);
    let aux = basis.transform();
    let dec = Decryption::new(group, &aux, n).unwrap();
    let mut work = vec![99; dec.scratch_words()];
    let [a, b, s, mut noise] = [3, 5, 7, 11].map(|step| {
        qs.into_iter()
            .flat_map(|q| (0..n as u64).map(move |j| (q / 2 + j * step) % q))
            .collect::<Vec<_>>()
    });
    let [a, b, s] = [&a, &b, &s].map(|v| ring.import_coeffs(v).unwrap());
    dec.open(
        reserve(group, &mut noise),
        [&a, &b],
        &s,
        &mut work,
        |_, _, _| true,
        |w| {
            let mut r = w.quotients();
            for (i, q) in qs.map(i128::from).into_iter().enumerate() {
                let center = |x: i128| (x + q / 2).rem_euclid(q) - q / 2;
                let at = |step, j: usize| center(q / 2 + step * j as i128);
                for (j, d) in w.share().centered_limb(i)?.enumerate() {
                    // Schoolbook over Z, splitting each term before adding.
                    // The unreduced total can exceed i128; either sum fits.
                    let mut low = at(3, j) + at(11, j);
                    let mut whole = 0;
                    for k in 0..n {
                        let term = at(5, k) * at(7, (j + n - k) % n) * if k > j { -1 } else { 1 };
                        low += term % q;
                        whole += term / q;
                    }
                    assert_eq!(i128::from(d), center(low));
                    assert_eq!(r.next(), Some((center(low) - low) / q - whole));
                }
            }
            Ok(())
        },
    )
    .unwrap();
    assert!(noise.iter().chain(&work).all(|&x| x == 0));
}

#[test]
fn split_window_uses_the_balanced_digit_bound() {
    let n = 128;
    let q = primes(n, 62, 1)[0];
    let fields = [modulus(q)];
    let group = Committee::new(Ring::new(n, &fields).unwrap(), &[1, 2], 2, 2).unwrap();
    // At n=128, 2n·⌊q/2⌋·2³⁰ is just below 2⁹⁹. Two 49-bit primes
    // fall short. Two 50-bit primes suffice, but doubling the digit
    // bound would reject them. Neither pair covers the unsplit product.
    let cutoff = 2 * n as u128 * u128::from(q / 2) * (1 << 30);
    for bits in [49, 50] {
        let ps = primes(n, bits, 2);
        let p = u128::from(ps[0]) * u128::from(ps[1]);
        let mut basis = Basis::new(n, &ps);
        let aux = basis.transform();
        let plan = Decryption::new(group, &aux, n);
        if bits == 49 {
            assert!(p < cutoff);
            assert!(matches!(
                plan,
                Err(Error::Arithmetic(PolyError::InsufficientWindow))
            ));
        } else {
            assert!(cutoff < p && p < 2 * cutoff);
            plan.unwrap();
        }
    }
}

#[test]
fn wide_products_keep_the_full_centered_quotient() {
    // Three 62-bit or five 30-bit primes cover the full product. The
    // remaining bases require a split. Four 26-bit primes have less than
    // twice the required capacity, so a doubled digit bound would fail.
    for (bits, count) in [(62, 2), (62, 3), (26, 4), (30, 4), (30, 5)] {
        check_wide_product(bits, count);
    }
}

fn check_wide_product(bits: u32, count: usize) {
    let n = 8192;
    let qs = primes(n, 60, 3);
    let fields = qs.iter().copied().map(modulus).collect::<Vec<_>>();
    let ring = Ring::new(n, &fields).unwrap();
    let group = Committee::new(ring, &[1, 2], 2, 2).unwrap();
    let mut basis = Basis::new(n, &primes(n, bits, count));
    let aux = basis.transform();
    let dec = Decryption::new(group, &aux, 50).unwrap();
    assert_eq!(
        dec.scratch_words(),
        3 * ring.residue_count() + 2 * count * n
    );
    let mut work = vec![99; dec.scratch_words() + 1];
    let native = |f: fn(u64) -> u64| {
        qs.iter()
            .flat_map(|&q| core::iter::repeat_n(f(q), n))
            .collect::<Vec<_>>()
    };
    let half = native(|q| q / 2);
    let negative = native(|q| q / 2 + 1);
    let zero = vec![0; ring.residue_count()];
    let [key, minus, zero] = [&half, &negative, &zero].map(|x| ring.import_coeffs(x).unwrap());
    for (sign, c1) in [(1_i128, &key), (-1, &minus), (0, &zero)] {
        // For b=(q−1)/2 the last dense coefficient ±n·b² exceeds even
        // u128. Nonzero c₀ and e together add q−1, testing the final carry.
        let mut noise = half.clone();
        let result = dec.open(
            reserve(group, &mut noise),
            [&key, c1],
            &key,
            &mut work,
            |_, _, _| true,
            |w| {
                let mut quotients = w.quotients();
                for (i, &q) in qs.iter().enumerate() {
                    let q = i128::from(q);
                    assert!((q / 2).pow(2).checked_mul(n as i128).is_none());
                    for (j, d) in w.share().centered_limb(i)?.enumerate() {
                        // j+1 positive products and n−1−j wraps. Divide b²
                        // by q *before* scaling to avoid forming the wide sum.
                        let count = sign * (2 * (j + 1) as i128 - n as i128);
                        let square = (q / 2).pow(2);
                        let low = count * (square % q) + q - 1;
                        let carry = (low + q / 2).div_euclid(q);
                        let r = quotients.next().unwrap();
                        assert_eq!(i128::from(d), low - q * carry);
                        assert_eq!(r, -count * (square / q) - carry);
                        // A one-unit change preserves the residue but breaks
                        // the integer identity, even after removing whole q's.
                        assert_ne!(i128::from(d), low + (r + count * (square / q) + 1) * q);
                    }
                }
                assert_eq!(quotients.next(), None);
                if sign < 0 {
                    return Err(Error::Unavailable);
                }
                Ok(())
            },
        );
        let expected = if sign < 0 {
            Err(Error::Unavailable)
        } else {
            Ok(())
        };
        assert_eq!(result, expected);
        assert!(noise.iter().chain(&work).all(|&x| x == 0));
    }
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

#[cfg(feature = "v1")]
#[test]
fn checked_inputs_bind_bytes_roles_and_one_reservation() {
    use plico_bfv::{
        sharing::Sharing,
        v1::{self, Output},
    };

    let fields = [17, 97].map(modulus);
    let ring = Ring::new(8, &fields).unwrap();
    let group = Committee::new(ring, &[1, 2], 2, 2).unwrap();
    let mut basis = Basis::new(8, &[193, 241]);
    let aux = basis.transform();
    let dec = Decryption::new(group, &aux, 3).unwrap();
    let mut work = vec![99; dec.scratch_words()];
    let h = v1::Commitments::default();
    // Constant polynomial 2 in each limb. Distinct inputs expose any
    // substitution between the key, noise and ciphertext components.
    let mut twice = [0; 16];
    twice[0] = 2;
    twice[8] = 2;
    let [key, e, c0, c1] =
        [&[3; 16], &[1; 16], &[2; 16], &twice].map(|v| ring.import_coeffs(v).unwrap());
    let ct = [&c0, &c1];
    let anchors = [
        (Sharing::Key, h.aggregate(&key).unwrap()),
        (Sharing::Noise(SLOT.index), h.aggregate(&e).unwrap()),
    ];
    let record = Output {
        key: SLOT.key,
        target: [4; 32],
        digest: [5; 32],
        width: 3,
        commitment: h.ciphertext(v1::Basis::Threshold, ct).unwrap(),
    };
    // The test adapter recognizes exactly one wire encoding. A byte
    // substitution and a changed mathematical commitment fail separately.
    let digest = |words: [&[u64]; 2]| {
        if words == [c0.residues(), c1.residues()] {
            Ok(record.digest)
        } else {
            Err(Error::InvalidShare)
        }
    };
    for fault in 0..5 {
        let mut supplied = record;
        let mut input = ct;
        match fault {
            0 => supplied.digest[0] ^= 1,
            1 => supplied.commitment[0] ^= 1,
            2 => input.swap(0, 1),
            3 => supplied.width = 0,
            _ => supplied.width = 9,
        }
        assert!(h.check_output(supplied, input, digest).is_err());
    }
    // Equal key and noise commitments must still be matched by role.
    let mut noise = [0; 16];
    for fault in 0..6 {
        let mut frozen = anchors;
        noise.fill(1);
        let mut slot = SLOT;
        let mut supplied = &key;
        match fault {
            0 => {
                noise.fill(3);
                frozen[1].1 = frozen[0].1;
                frozen.swap(0, 1);
            }
            1 => slot.index += 1,
            2 => noise[15] = 2,
            3 => noise[15] = 97,
            4 => supplied = &c0,
            _ => frozen[0].1[1] ^= 1,
        }
        assert!(
            h.check_aggregates(slot, supplied, &mut noise, |s, v| s == SLOT && v == frozen)
                .is_err()
        );
        assert_eq!(noise, [0; 16]);
    }
    let verify = |s, v| s == SLOT && v == anchors;
    // Neither a changed ordered basis nor short storage may burn a slot.
    let reversed = [97, 17].map(modulus);
    let other = Ring::new(8, &reversed).unwrap();
    let foreign = other.import_coeffs(key.residues()).unwrap();
    assert!(
        h.check_output(record, [&foreign, &c1], |_| panic!())
            .is_err()
    );
    let output = h.check_output(record, ct, digest).unwrap();
    // Both components and their commitment can be valid in another ring.
    // Deferring the ring check until `open` would spend the reservation.
    let [a, b] = ct.map(|x| other.import_coeffs(x.residues()).unwrap());
    let foreign_ct = [&a, &b];
    let foreign_record = Output {
        commitment: h.ciphertext(v1::Basis::Threshold, foreign_ct).unwrap(),
        ..record
    };
    let foreign_output = h.check_output(foreign_record, foreign_ct, digest).unwrap();
    for (k, ct, short) in [
        (&foreign, &output, 0),
        (&key, &foreign_output, 0),
        (&key, &output, 1),
    ] {
        noise.fill(1);
        let shares = h
            .check_aggregates(SLOT, k, &mut noise, |_, _| true)
            .unwrap();
        let result = dec.open_checked::<()>(
            shares,
            ct,
            &mut work[short..],
            |_, _| panic!(),
            |_| panic!(),
        );
        assert_eq!(
            result,
            Err(if short == 0 {
                Error::InvalidContext
            } else {
                Error::Arithmetic(PolyError::WrongLength)
            })
        );
        assert_eq!(noise, [0; 16]);
        assert!(work.iter().all(|&x| x == 99));
    }
    let mut held = None;
    for fault in 0..6 {
        noise.fill(1);
        let shares = h.check_aggregates(SLOT, &key, &mut noise, verify).unwrap();
        let mut supplied = record;
        match fault {
            0 => supplied.width = 4,
            1 => supplied.key[0] ^= 1,
            2 => supplied.target[0] ^= 1,
            _ => (),
        }
        let output = h.check_output(supplied, ct, digest).unwrap();
        let mut admitted = false;
        let mut delivered = false;
        work.fill(99);
        let result = dec.open_checked(
            shares,
            &output,
            &mut work,
            |s, o| {
                admitted = true;
                if o != record || s != SLOT || held.is_some() {
                    return false;
                }
                held = Some((s, o.target));
                true
            },
            |w| {
                delivered = true;
                // 2 + 2·3 + 1 = 9 centers to −8 mod 17 and 9 mod 97.
                assert_eq!(w.share().residues(), [9; 16]);
                assert!(w.quotients().eq([-1; 8].into_iter().chain([0; 8])));
                let prefix = h.decryption_share(ring, 3, w.prefix())?;
                assert_eq!(prefix, h.decryption_share(ring, 3, [&[9; 3][..]; 2])?);
                if fault == 3 {
                    Err(Error::Unavailable)
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(noise, [0; 16]);
        assert_eq!(admitted, fault >= 2);
        assert_eq!(delivered, fault == 3 || fault == 5);
        if delivered {
            assert!(work.iter().all(|&x| x == 0));
        }
        assert_eq!(
            result,
            match fault {
                0 | 1 => Err(Error::InvalidContext),
                5 => Ok(()),
                _ => Err(Error::Unavailable),
            }
        );
        // Failure after reservation burns the slot, including on restore.
        // Start a separate synthetic ledger only for the final success.
        if fault == 4 {
            assert!(held.take().is_some());
        }
    }
}

#[cfg(feature = "v1")]
#[test]
fn v1_opening_checks_records_and_clears_on_cancelled_hash() {
    use plico_bfv::{sharing::Sharing, v1};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let fields = [17, 97].map(modulus);
    let ring = Ring::new(8, &fields).unwrap();
    let group = Committee::new(ring, &[1, 2], 2, 2).unwrap();
    let mut basis = Basis::new(8, &[193, 241]);
    let aux = basis.transform();
    let dec = Decryption::new(group, &aux, 3).unwrap();
    let mut work = vec![99; dec.scratch_words()];
    // With c₀ = key = noise = 1 at each position, c₁ = −2 (constant)
    // gives exactly zero. Adding q at zero would produce a noncanonical d.
    let key = [1; 16];
    let mut c1 = [0; 16];
    c1[0] = 15;
    c1[8] = 95;
    let [key, c1] = [&key, &c1].map(|row| ring.import_coeffs(row).unwrap());
    let ct = [&key, &c1];
    let v1 = v1::Commitments::default();
    let digest = v1.aggregate(&key).unwrap();
    let target = v1.ciphertext(v1::Basis::Threshold, ct).unwrap();
    // Equal key and noise values have equal digests. The application must
    // match the role and reserved slot even when all digest bytes match.
    let records = [(Sharing::Key, digest), (Sharing::Noise(SLOT.index), digest)];
    // Cancellation on either side of the handoff must clear the noise.
    // Only the delivery side has admitted the scratch.
    let record = v1::Output {
        key: SLOT.key,
        target,
        digest: [3; 32],
        commitment: target,
        width: 3,
    };
    let output = v1.check_output(record, ct, |_| Ok(record.digest)).unwrap();
    for cancel_at_reserve in [true, false] {
        let mut noise = [1; 16];
        work.fill(99);
        let shares = v1
            .check_aggregates(SLOT, &key, &mut noise, |_, a| a == records)
            .unwrap();
        let cancelled = catch_unwind(AssertUnwindSafe(|| {
            dec.open_checked::<()>(
                shares,
                &output,
                &mut work,
                |_, _| {
                    assert!(!cancel_at_reserve, "cancel reservation");
                    true
                },
                |_| panic!("cancel delivery"),
            )
        }));
        assert!(cancelled.is_err());
        assert_eq!(noise, [0; 16]);
        let expected = if cancel_at_reserve { 99 } else { 0 };
        assert!(work.iter().all(|&x| x == expected));
    }
    for fault in 0..6 {
        let mut supplied = records;
        let mut expected = target;
        let mut noise = [1; 16];
        match fault {
            0 => supplied.swap(0, 1),
            1 => supplied[0].1[0] ^= 1,
            2 => noise[15] ^= 1,
            3 => expected[31] ^= 1,
            4 => supplied[1].0 = Sharing::Noise(SLOT.index + 1),
            _ => (),
        }
        work.fill(99);
        let owner = Opening::reserve(group, SLOT, target, &mut noise, |_, _, _| true).unwrap();
        let mut visited = 0;
        let result = catch_unwind(AssertUnwindSafe(|| {
            dec.open(
                owner,
                ct,
                &key,
                &mut work,
                |slot, t, e| {
                    t == expected
                        && supplied
                            == [
                                (Sharing::Key, v1.aggregate(&key).unwrap()),
                                (Sharing::Noise(slot.index), v1.aggregate(e).unwrap()),
                            ]
                },
                |w| {
                    // Simulate cancellation after the first limb has been absorbed.
                    v1.decryption_share(
                        ring,
                        3,
                        w.prefix().inspect(|row| {
                            assert_eq!(*row, [0; 3]);
                            visited += 1;
                            assert_eq!(visited, 1, "cancel");
                        }),
                    )
                },
            )
        }));
        if fault == 5 {
            assert_eq!(visited, 2);
            assert!(result.is_err());
        } else {
            assert_eq!(visited, 0);
            assert_eq!(result.unwrap(), Err(Error::InvalidShare));
        }
        assert_eq!(noise, [0; 16]);
        assert!(work.iter().all(|&x| x == 0));
    }
}
