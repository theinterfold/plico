// SPDX-License-Identifier: LGPL-3.0-only
#![cfg(feature = "v1")]

#[path = "../../../testing/fixtures.rs"]
mod fixtures;

use plico_bfv::{
    Error,
    v1::{Commitments, Profile, Request, Setup, fixture::*},
};
use std::panic::{AssertUnwindSafe, catch_unwind};

#[test]
#[cfg_attr(debug_assertions, ignore = "secure-16384 C0 and dealer callbacks")]
fn transport_secret_transfers_only_after_delivery() {
    let profile = Profile::Minimum;
    let n = fixtures::degrees().last().unwrap();
    let hashes = Commitments::default();
    let mut table = vec![0; Setup::WORDS];
    let setup = Setup::new(&mut table).unwrap();
    let primes: Vec<_> = profile
        .transport()
        .moduli()
        .iter()
        .map(|q| q.value())
        .collect();
    let mut dkg = fixtures::Basis::new(n, &primes);
    let mut aux = fixtures::Basis::new(n, &fixtures::primes(n, 60, 2));
    let (dkg, aux) = (dkg.transform(), aux.transform());
    let request = Request {
        chain: [1; 32],
        contract: [2; 20],
        id: [3; 32],
        committee: [4; 32],
    };
    let fixture = Fixture::new(&hashes, &setup, profile, request, &dkg, &aux).unwrap();
    let words = fixture.scratch_words();
    let mut scratch = vec![91; words + 8];
    let mut key = vec![92; 4 * n];
    let mut secret = vec![93; n + 2];
    // Refusal before the draw leaves all three buffers with their owner.
    assert!(matches!(
        fixture.c0(
            0,
            &mut key,
            &mut secret[1..=n],
            &mut scratch[..words - 1],
            |_| panic!()
        ),
        Err(Error::InvalidContext)
    ));
    assert!(secret.iter().all(|&x| x == 93));
    assert!(key.iter().all(|&x| x == 92));
    assert!(scratch.iter().all(|&x| x == 91));

    // Reject or unwind after b = −as+e and the commitment have been built.
    // Confirm we reached that boundary so an earlier panic cannot pass.
    for unwind in [false, true] {
        secret[1..=n].fill(93);
        scratch.fill(91);
        let mut delivered = false;
        let result = catch_unwind(AssertUnwindSafe(|| {
            fixture
                .c0(0, &mut key, &mut secret[1..=n], &mut scratch[1..], |e| {
                    assert!(e.secret.iter().all(|s| s.unsigned_abs() <= 1));
                    assert!(e.secret.iter().any(|&s| s != 0));
                    delivered = true;
                    assert!(!unwind, "cancel C0 delivery");
                    Err(Error::Unavailable)
                })
                .map(|_| ())
        }));
        assert!(delivered);
        if unwind {
            assert!(result.is_err());
        } else {
            assert_eq!(result.unwrap(), Err(Error::Unavailable));
        }
        assert_eq!((secret[0], secret[n + 1], scratch[0]), (93, 93, 91));
        assert!(scratch[1..].iter().all(|&x| x == 0));
        assert!(secret[1..=n].iter().all(|&s| s == 0));
    }

    // On success the caller retains this exact secret for recipient recovery.
    let mut saved = vec![0; n];
    let first = fixture
        .c0(
            0,
            &mut key,
            &mut secret[1..=n],
            &mut scratch[..words],
            |e| {
                saved.copy_from_slice(e.secret);
                Ok(())
            },
        )
        .unwrap();
    assert!(saved.iter().any(|&s| s != 0));
    assert_eq!(secret[1..=n], saved);
    secret.fill(0);
    saved.fill(0);

    // At cancellation the distribution matrix, prepared recipient key,
    // sampled factors and both error lanes have all been used.
    let mut other = vec![0; 4 * n];
    let second = fixture
        .c0(1, &mut other, &mut saved, &mut scratch, |_| Ok(()))
        .unwrap();
    saved.fill(0);
    let recipients = [Some(first), Some(second), None];
    let view = fixture.freeze(&recipients).unwrap();
    let mut links = vec![Link::default(); view.links()];
    let mut factors = vec![94; 3 * n];
    let mut errors = vec![95; 2 * n];
    scratch.fill(91);
    let mut reached = false;
    let cancelled = catch_unwind(AssertUnwindSafe(|| {
        let job = DealerWork {
            words: &mut scratch[1..],
            factors: &mut factors,
            errors: &mut errors,
        };
        let _ = view.replay(view.id(), 0, job, &mut links, |event| {
            if let Event::Encrypted {
                route,
                row,
                evidence,
            } = event
            {
                assert_eq!(route, Route::Remote);
                assert_eq!(row.id.recipient, 1);
                assert_eq!(evidence.quotients().len(), 4 * n);
                reached = true;
                panic!("cancel C3 handoff");
            }
            Ok(())
        });
    }));
    assert!(reached && cancelled.is_err());
    assert_eq!(scratch[0], 91);
    assert!(scratch[1..].iter().all(|&x| x == 0));
    assert!(factors.iter().all(|&x| x == 0));
    assert!(errors.iter().all(|&x| x == 0));
}
