// SPDX-License-Identifier: LGPL-3.0-only
#![cfg(feature = "v1")]

#[path = "../../../testing/fixtures.rs"]
mod fixtures;
#[path = "../../../testing/seeded.rs"]
mod seeded;
use plico_bfv::v1::{Ciphertext, Client, Coins, Commitments, Profile, Setup};
use plico_math::rns::PolyError;

#[test]
#[cfg_attr(debug_assertions, ignore = "secure-16384 client bounds")]
fn reject_each_invalid_last_coefficient_before_writing() {
    let hashes = Commitments::default();
    let mut table = vec![0; Setup::WORDS];
    let setup = Setup::new(&mut table).unwrap();
    let n = fixtures::degrees().last().unwrap();
    let mut aux = fixtures::Basis::new(n, &fixtures::primes(n, 60, 2));
    let bytes = seeded::envelope();
    let mut retained = vec![0; 2 * Setup::WORDS];
    let mut work = vec![0; 2 * Setup::WORDS];
    let key = hashes
        .bind_key(
            seeded::publication(),
            &setup,
            &bytes,
            &mut retained,
            &mut work,
        )
        .unwrap();
    let pair = aux.transform();
    let client = Client::new(&hashes, &key, &pair).unwrap();
    let mut out = vec![77; Ciphertext::BYTES];
    let mut scratch = vec![0; client.scratch_words(true) + 1];
    // Reduction would turn t into zero and hide an out-of-range lift.
    // Put the only bad value at the end of each distinct input in turn.
    let b = Profile::USER_ERROR as i128;
    let e = Profile::ERROR as i8;
    for (m, u, e0, e1) in [
        (Profile::PLAINTEXT, 1, b, e),
        (0, -2, b, e),
        (0, 1, -b - 1, e),
        (0, 1, b, -e - 1),
    ] {
        let mut message = vec![0; n];
        let mut ephemeral = vec![0; n];
        let mut first = vec![0; n];
        let mut second = vec![0; n];
        message[n - 1] = m;
        ephemeral[n - 1] = u;
        first[n - 1] = e0;
        second[n - 1] = e1;
        let coins = Coins {
            u: &ephemeral,
            e0: &first,
            e1: &second,
        };
        scratch.fill(99);
        assert_eq!(
            client.encrypt(
                &message,
                coins,
                &mut out,
                &mut scratch,
                Some(&mut |_| panic!())
            ),
            Err(PolyError::BoundExceeded.into())
        );
        assert!(out.iter().all(|&x| x == 77));
        assert!(scratch.iter().all(|&x| x == 0));
    }
}
