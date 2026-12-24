// SPDX-License-Identifier: LGPL-3.0-only

extern crate std;

use super::*;
use crate::v1::{Commitments, Request, Setup, release::Stored};
use plico_math::rns::{Modulus, NegacyclicNtt, Ring};
use std::{
    collections::BTreeMap,
    panic::{AssertUnwindSafe, catch_unwind},
    vec,
    vec::Vec,
};

#[test]
#[cfg_attr(debug_assertions, ignore = "secure-16384 public dealer streams")]
fn frozen_deal_uses_one_source_for_every_draw() {
    let profile = Profile::Minimum;
    let hashes = Commitments::default();
    let mut setup_table = vec![0; W];
    let setup = Setup::new(&mut setup_table).unwrap();
    let mut dkg_table = vec![0; 2 * N];
    let dkg = NegacyclicNtt::new(
        profile.transport(),
        &[16914711519538200, 2212550988622070],
        &mut dkg_table,
    )
    .unwrap();
    let moduli = [1152921504606748673, 1152921504606683137].map(|q| Modulus::new(q).unwrap());
    let mut aux_table = vec![0; 2 * N];
    let aux = NegacyclicNtt::new(
        Ring::new(N, &moduli).unwrap(),
        &[678811270598863908, 707348609015414710],
        &mut aux_table,
    )
    .unwrap();
    let request = Request {
        chain: [1; 32],
        contract: [2; 20],
        id: [3; 32],
        committee: [4; 32],
    };
    let f = Fixture::new(&hashes, &setup, profile, request, &dkg, &aux).unwrap();
    let mut words = vec![0; f.scratch_words() + 1];
    let mut keys = [(); 3].map(|_| vec![0; 4 * N]);
    let mut secret = vec![0; N];
    let recipients = keys
        .each_mut()
        .into_iter()
        .enumerate()
        .map(|(i, k)| {
            let key = f
                .c0(i as u8, k, &mut secret, &mut words, |_| Ok(()))
                .unwrap();
            secret.as_mut_slice().zeroize();
            Some(key)
        })
        .collect::<Vec<_>>();
    let view = f.freeze(&recipients).unwrap();
    let missing = [recipients[0], None, recipients[2]];
    let gap = f.freeze(&missing).unwrap();
    assert_eq!(gap.route(2, 2), Ok(Route::Local));
    let pinned = view.id();
    let mut links = vec![Link::default(); view.links()];
    let mut factors = vec![0; 3 * N];
    let mut errors = vec![0; 2 * N];
    // Preserve the original index. A gap at 1 leaves dealer 2 eligible,
    // but neither the gap nor an index beyond the committee can deal.
    // No failed precondition may spend the single grant.
    let mut stale = pinned;
    stale[0] ^= 1;
    let mut streams = BTreeMap::new();
    let mut source = Some(|id: &[u8; 64], out: &mut [u64]| {
        assert_eq!(&id[..13], b"plico/draw/v1");
        let j = u32::from_le_bytes(id[54..58].try_into().unwrap());
        let attempt = u32::from_le_bytes(id[60..].try_into().unwrap());
        let mut channel = *id;
        channel[54..58].fill(0);
        channel[60..].fill(0);
        let next = streams.entry(channel).or_insert((0, 0));
        if attempt == 0 {
            assert_eq!(j, next.0);
            *next = (j + 1, 1);
        } else {
            assert_eq!((j + 1, attempt), *next);
            next.1 += 1;
        }
        assert!(out.iter().all(|&x| x == 0));
        draw(id, out)
    });
    let mut acquire = |v, d| {
        assert_eq!((v, d), (pinned, 2));
        source.take().ok_or(Error::Unavailable)
    };
    let size = (18 * W + 24 * 4 * N) * 8;
    let mut bytes = Vec::with_capacity(size);
    let len = view.links();
    for (active, pin, dealer, count, expected) in [
        (&view, stale, 2, len, Err(Error::InvalidContext)),
        (&gap, gap.id(), 1, len, Err(Error::InvalidMembers)),
        (&view, pinned, 3, len, Err(Error::InvalidMembers)),
        (
            &view,
            pinned,
            2,
            len - 1,
            Err(PolyError::WrongLength.into()),
        ),
        (&view, pinned, 2, len, Ok(())),
        (&view, pinned, 2, len, Err(Error::Unavailable)),
    ] {
        words.fill(91);
        factors.fill(92);
        errors.fill(93);
        let result = active.deal(
            pin,
            dealer,
            DealerWork {
                words: &mut words,
                factors: &mut factors,
                errors: &mut errors,
            },
            &mut links[..count],
            &mut acquire,
            |event| {
                assert!(expected.is_ok());
                // Simulated application bytes: only the public key rows and
                // ciphertexts, in order. Never persist a witness in this record.
                let values = match event {
                    Event::Key(row) => row.values,
                    Event::Encrypted { evidence, .. } => evidence.ciphertext,
                    _ => return Ok(()),
                };
                bytes.extend(values.iter().flat_map(|x| x.to_le_bytes()));
                Ok(())
            },
        );
        assert_eq!(
            result.map(|c| {
                // Dealer 2's complete Minimum manifest from v1_deal.
                let hex = "2d0e0c708318d7d5156fef13c6e9acd48d7e272dc5b9ae0fcf95d97a5556def9";
                let document = c.document();
                assert_eq!(
                    document,
                    core::array::from_fn(
                        |i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()
                    )
                );
                assert_eq!(bytes.len(), size);
                let saved = Stored::bind(document, &bytes).unwrap();
                assert_eq!(saved.replay(document, &bytes).unwrap(), bytes);
                bytes[size - 1] ^= 1;
                assert_eq!(saved.replay(document, &bytes), Err(Error::InvalidShare));
                bytes[size - 1] ^= 1;
                assert!(saved.replay(document, &[]).is_err());
                assert!(saved.replay(stale, &bytes).is_err());
            }),
            expected
        );
        assert!(words.iter().all(|&x| x == 0));
        assert!(factors.iter().all(|&x| x == 0));
        assert!(errors.iter().all(|&x| x == 0));
    }
    // One s, r, 18 generation errors, one lift, 2·6 masks and three
    // distinct coin streams for each of the 24 remote encryptions.
    assert_eq!(streams.len(), 2 + 18 + 1 + 12 + 3 * 24);
    assert!(streams.values().all(|&(n, _)| n == N as u32));
    let mut purposes = [0; 8];
    for channel in streams.keys() {
        purposes[usize::from(channel[13])] += 1;
    }
    assert_eq!(purposes, [0, 1, 25, 66, 0, 1, 6, 6]);

    // Independent fault fixtures. Interrupt after 18 generation rows and
    // one key limb, while factors and a partially filled matrix are live.
    for unwind in [false, true] {
        words.fill(91);
        factors.fill(92);
        errors.fill(93);
        let mut keys = 0;
        let result = catch_unwind(AssertUnwindSafe(|| {
            view.deal(
                pinned,
                0,
                DealerWork {
                    words: &mut words,
                    factors: &mut factors,
                    errors: &mut errors,
                },
                &mut links,
                |_, _| {
                    Ok(|id: &[u8; 64], out: &mut [u64]| {
                        if id[13] == 6 && id[58] == 1 {
                            assert!(!unwind, "stopped after first key limb");
                            return false;
                        }
                        draw(id, out)
                    })
                },
                |event| {
                    assert!(matches!(event, Event::Key(_)));
                    keys += 1;
                    Ok(())
                },
            )
            .map(|_| ())
        }));
        assert_eq!(keys, 18);
        if unwind {
            assert!(result.is_err());
        } else {
            assert_eq!(result.unwrap(), Err(Error::Unavailable));
        }
        assert!(words.iter().all(|&x| x == 0));
        assert!(factors.iter().all(|&x| x == 0));
        assert!(errors.iter().all(|&x| x == 0));
    }
}
