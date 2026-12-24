// SPDX-License-Identifier: LGPL-3.0-only
#![cfg(feature = "v1")]

#[path = "../../../testing/fixtures.rs"]
mod fixtures;
#[path = "../../../testing/seeded.rs"]
mod seeded;

use plico_bfv::{
    Error,
    opening::Slot,
    sharing::{Committee, Member, Share, Sharing},
    v1::{release::*, *},
};
use plico_math::rns::Ring;

const ROSTER: [u8; 14] = [0, 2, 3, 4, 5, 6, 7, 9, 10, 11, 13, 14, 16, 18];

fn full_digest(words: &[u64]) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    let mut signed = Keccak256::new();
    signed.update(b"plico/full-share/v1");
    for x in words {
        signed.update(x.to_le_bytes());
    }
    signed.finalize().into()
}

// For this public fixture every key coefficient is x and every noise
// coefficient is 2x. In c₁·s, terms past j wrap with a minus sign, so
// coefficient j is x times (twice the prefix sum through j minus the total).
// Even 19·16384·max(qᵢ) fits in i128. This also gives a correct point for
// a recipient outside the roster without granting it a permit.
fn partial_at(ciphertext: &[u64], x: i128) -> Vec<u64> {
    let ring = Profile::Small.threshold();
    let (a, b) = ciphertext.split_at(Setup::WORDS);
    let mut out = Vec::with_capacity(a.len());
    let n = ring.degree();
    for ((a, b), q) in a.chunks_exact(n).zip(b.chunks_exact(n)).zip(ring.moduli()) {
        let mut sum = -b.iter().map(|&v| i128::from(v)).sum::<i128>();
        for (&u, &v) in a.iter().zip(b) {
            sum += 2 * i128::from(v);
            out.push((i128::from(u) + x * (sum + 2)).rem_euclid(i128::from(q.value())) as u64);
        }
    }
    out
}

#[test]
fn all_late_small_quorums_recover_the_intercept() {
    // Applying the weights to the monomials 1,x,...,x⁹ tests every
    // degree-nine sharing in each field. Using ranks in the accepted set
    // instead of the original coordinates fails on non-prefix subsets.
    let ring = Ring::new(16, Profile::Small.threshold().moduli()).unwrap();
    let coords = core::array::from_fn::<_, 19, _>(|i| i as u8 + 1);
    let committee = Committee::new(ring, &coords, 14, 10).unwrap();
    let rows = ROSTER.map(|m| {
        let mut row = [0; 96];
        for limb in row.chunks_exact_mut(16) {
            limb[0] = 1;
            for j in 1..10 {
                limb[j] = limb[j - 1] * u64::from(m + 1); // 19⁹ < every qᵢ
            }
        }
        row
    });
    let mut total = 0;
    for mask in (0u16..1 << 14).filter(|m| m.count_ones() == 10) {
        let mut selected = (0..14).filter(|i| (mask >> i) & 1 == 1);
        let indices = core::array::from_fn::<_, 10, _>(|_| selected.next().unwrap());
        let members = indices.map(|i| Member {
            id: ROSTER[i],
            anchor: [0; 32],
        });
        let shares = indices.map(|i| Share {
            id: ROSTER[i],
            values: ring.import_coeffs(&rows[i]).unwrap(),
        });
        let mut phase = [0; 96];
        committee
            .select(&ROSTER, &members, &mut [0; 60])
            .unwrap()
            .recover(&shares, &mut phase, |_, _| true)
            .unwrap();
        assert_eq!(phase, core::array::from_fn(|i| u64::from(i % 16 == 0)));
        total += 1;
    }
    assert_eq!(total, 1001);
}

#[test]
fn retry_requires_the_complete_stored_publication() {
    // The randomized proof and signature are in the publication too. Even a
    // valid prefix, a different dealer or an unknown version must stop replay.
    let bytes = b"key rows, shares, proof and signature";
    let document = [8; 32];
    let saved = Stored::bind(document, bytes).unwrap();
    // Independent Keccak over the V1 tag, instance and complete bytes.
    // A changed layout could otherwise still round-trip in a new binary.
    assert_eq!(
        saved.digest,
        seeded::digest("e3b078b87f0568012365be1c57bc0d5af01c1bbd4f156b71d4bd337244ba432a")
    );
    assert_eq!(saved.replay(document, bytes).unwrap(), bytes);
    assert!(saved.replay(document, &bytes[..bytes.len() - 1]).is_err());
    assert!(saved.replay([9; 32], bytes).is_err());
    assert!(
        Stored {
            version: 0,
            ..saved
        }
        .replay(document, bytes)
        .is_err()
    );
    assert!(Stored::bind(document, &[]).is_err());
}

#[test]
#[cfg_attr(debug_assertions, ignore = "secure-16384 opening")]
fn authorized_product_and_late_replacement() {
    // Public, synthetic zero intercept. Every share below is linear in
    // the original coordinate. Using roster positions changes the constant.
    let profile = Profile::Small;
    let roster = ROSTER;
    let publication = Publication {
        session: Session::new(profile, seeded::request(), &roster).unwrap(),
        ..seeded::publication()
    };
    // Both durable indexes must survive a restart and an upgrade. Independent
    // Keccak over the key tag, statement, profile, request, roster and envelope.
    assert_eq!(
        publication.key_id(),
        seeded::digest("619a830df8a9686db479acb68d63cd185452a685a931546d1b2cf70afb9d6ef3")
    );
    let ring = profile.threshold();
    let (n, w) = (fixtures::degrees().last().unwrap(), Setup::WORDS);
    let h = Commitments::default();
    let mut table = vec![0; w];
    let setup = Setup::new(&mut table).unwrap();
    let mut pair = fixtures::Basis::new(n, &fixtures::primes(n, 60, 2));
    let pair = pair.transform();
    let bytes = seeded::envelope();
    let mut retained = vec![0; 2 * w];
    let mut work = vec![0; 2 * w];
    let key = h
        .bind_key(publication, &setup, &bytes, &mut retained, &mut work)
        .unwrap();
    let mut aux = fixtures::Basis::new(n, &fixtures::primes(n, 60, 6));
    let aux = aux.transform();
    let mut tab = vec![0; setup.product_table_words(&aux).unwrap()];
    let eval = setup.evaluator(&aux, &mut tab).unwrap();
    let client = Client::new(&h, &key, &pair).unwrap();
    let mut inputs = vec![vec![0; Ciphertext::BYTES]; 2];
    let mut signals = Vec::new();
    let mut scratch = vec![0; client.scratch_words(false)];
    for (i, dst) in inputs.iter_mut().enumerate() {
        let mut u = vec![0; n];
        u[i] = 1;
        let coins = Coins {
            u: &u,
            e0: &vec![i as i128; n],
            e1: &vec![1 - i as i8; n],
        };
        signals.push(
            client
                .encrypt(&[2 + i as u64], coins, dst, &mut scratch, None)
                .unwrap(),
        );
    }
    let rules = [0, 1].map(|i| Occurrence {
        group: Some(i),
        metadata: [i; 32],
        bounds: Bounds {
            width: 1,
            maximum: 3,
        },
    });
    let program = Program {
        image: [1; 32],
        parameters: [2; 32],
        verifiers: [[3; 32], [4; 32]],
        inputs: &rules,
        sums: 2,
        products: &[[0, 1]],
    };
    let plan = program.validate().unwrap();
    let mut records = [Ciphertext::default(); 2];
    let mut buffer = vec![0; Ciphertext::BYTES];
    let read = |i: usize, dst: &mut [u8]| {
        dst.copy_from_slice(&inputs[i]);
        Ok(dst.len())
    };
    let run = plan
        .inspect(&h, &key, &mut records, &mut work, &mut buffer, read)
        .unwrap();
    let admit = |run: &Run<'_>, image| {
        run.admit(|i| {
            Ok(ProofInput {
                publication,
                index: i,
                occurrence: rules[i],
                image,
                parameters: program.parameters,
                verifiers: program.verifiers,
                signals: signals[i],
                constrained: signals[i].k1,
            })
        })
        .unwrap()
    };
    let admission = admit(&run, program.image);
    // A different image can compute the same bytes from the same inputs.
    // Its run and its admission must each fail independently below.
    let other = Program {
        image: [8; 32],
        ..program
    };
    let other_plan = other.validate().unwrap();
    let mut other_records = [Ciphertext::default(); 2];
    let other_run = other_plan
        .inspect(&h, &key, &mut other_records, &mut work, &mut buffer, read)
        .unwrap();
    let other_admission = admit(&other_run, other.image);
    let mut scratch = vec![0; eval.scratch_words(&plan).unwrap()];
    let result = eval
        .evaluate(&run, &mut scratch, &mut buffer, read)
        .unwrap();
    let release = Release {
        publication,
        result,
        accepted: [5; 32],
        domain: [6; 32],
        position: 0,
        receipt: [7; 32],
    };
    // Hold the verifier reply equal to the expected record. Otherwise a
    // mismatch there could mask a missing local publication or run check.
    for (execution, admitted, expected) in [
        (&other_run, &admission, release),
        (&run, &other_admission, release),
        (
            &run,
            &admission,
            Release {
                publication: seeded::publication(),
                ..release
            },
        ),
        (
            &run,
            &admission,
            Release {
                position: 1,
                ..release
            },
        ),
    ] {
        assert_eq!(
            execution.with_authorized::<()>(
                admitted,
                expected,
                &buffer,
                &mut work,
                || Ok(expected),
                |_| panic!()
            ),
            Err(Error::InvalidContext)
        );
    }
    // A verified receipt for some other root is not the application verdict.
    // Even another canonical same-key input fails before a reservation.
    for claimed in [
        Release {
            result: ResultBinding {
                root: [0; 32],
                ..result
            },
            ..release
        },
        Release {
            result: ResultBinding {
                output: signals[0].ciphertext,
                ..result
            },
            ..release
        },
        Release {
            position: 1,
            ..release
        },
        Release {
            receipt: [9; 32],
            ..release
        },
        Release {
            domain: [9; 32],
            ..release
        },
        Release {
            accepted: [9; 32],
            ..release
        },
    ] {
        assert!(
            run.with_authorized::<()>(
                &admission,
                release,
                &buffer,
                &mut work,
                || Ok(claimed),
                |_| panic!()
            )
            .is_err()
        );
    }
    assert!(matches!(
        run.with_authorized::<()>(
            &admission,
            release,
            &buffer,
            &mut work,
            || Err(Error::VerifierFailure),
            |_| panic!()
        ),
        Err(Error::VerifierFailure)
    ));
    assert!(
        run.with_authorized::<()>(
            &admission,
            release,
            &inputs[0],
            &mut work,
            || Ok(release),
            |_| panic!()
        )
        .is_err()
    );
    // Both sides agree on a misbound record. Check the digest and the
    // mathematical commitment independently against the actual bytes.
    let mut commitment = release;
    commitment.result.output.commitment = signals[0].ciphertext.commitment;
    let mut digest = release;
    digest.result.output.digest = signals[0].ciphertext.digest;
    for misbound in [commitment, digest] {
        assert!(matches!(
            run.with_authorized::<()>(
                &admission,
                misbound,
                &buffer,
                &mut work,
                || Ok(misbound),
                |_| panic!()
            ),
            Err(Error::InvalidShare)
        ));
    }
    let mut ciphertext = vec![0; 2 * w];
    assert_eq!(h.inspect(&buffer, &mut ciphertext).unwrap(), result.output);
    run.with_authorized(
        &admission,
        release,
        &buffer,
        &mut work,
        || Ok(release),
        |auth| {
            let eligible = &roster[1..]; // party zero was expelled
            let chosen = &roster[4..]; // withhold three more, including the earliest responder
            let mut statements = Vec::new();
            let mut values = Vec::new();
            for &member in chosen {
                let mut interrupted = None;
                let x = u64::from(member) + 1;
                let key = vec![x; w];
                let key = ring.import_coeffs(&key)?;
                let mut noise = vec![2 * x; w];
                let anchors = [
                    (Sharing::Key, h.aggregate(&key)?),
                    (
                        Sharing::Noise(0),
                        h.aggregate(&ring.import_coeffs(&noise)?)?,
                    ),
                ];
                let slot = Slot {
                    member,
                    key: publication.key_id(),
                    index: 0,
                };
                let record = C4 {
                    slot,
                    accepted: release.accepted,
                    anchors,
                };
                if statements.is_empty() {
                    // A second manifest for the same published key cannot
                    // change the slot namespace or authorize a different C4.
                    let mut unrelated = record;
                    unrelated.accepted[0] ^= 1;
                    assert!(matches!(
                        auth.reserve(unrelated, eligible, &pair, |_| panic!()),
                        Err(Error::InvalidContext)
                    ));
                    for bad in [
                        Slot { member: 0, ..slot },
                        Slot { index: 1, ..slot },
                        Slot {
                            key: [0; 32],
                            ..slot
                        },
                    ] {
                        assert!(
                            auth.reserve(
                                C4 {
                                    slot: bad,
                                    ..record
                                },
                                eligible,
                                &pair,
                                |_| panic!()
                            )
                            .is_err()
                        );
                    }
                    // Duplicate and reordered IDs are all in the roster.
                    // A membership check alone would admit both lists.
                    let mut duplicate = eligible.to_vec();
                    duplicate[0] = duplicate[1];
                    let mut reversed = eligible.to_vec();
                    reversed.swap(0, 1);
                    for malformed in [duplicate, reversed] {
                        assert!(matches!(
                            auth.reserve(record, &malformed, &pair, |_| panic!()),
                            Err(Error::InvalidMembers)
                        ));
                    }
                    assert!(
                        auth.reserve(
                            C4 {
                                anchors: [anchors[1], anchors[0]],
                                ..record
                            },
                            eligible,
                            &pair,
                            |_| panic!()
                        )
                        .is_err()
                    );
                    // Simulate a crash after reservation. A stale record cannot
                    // transfer that reservation to a different target.
                    assert!(
                        auth.reserve(record, eligible, &pair, |mut r| {
                            r.output.target[0] ^= 1;
                            Ok(History::Reserved(r))
                        })
                        .is_err()
                    );
                    assert!(
                        auth.reserve(record, eligible, &pair, |_| Err(Error::Unavailable))
                            .is_err()
                    );
                    let Action::Open(first) = auth.reserve(record, eligible, &pair, |r| {
                        // Independent Keccak over the ordered V1 fields for
                        // the output and party 5's reservation. Omitting the
                        // domain or receipt would alias distinct releases.
                        assert_eq!(r.receipt, release.receipt);
                        assert_eq!(
                            r.output.target,
                            seeded::digest(
                                "2e24ee4b3b2efad3d6f58a137421a5537eaa56493e2e059917538ab8f37e5743"
                            )
                        );
                        assert_eq!(
                            r.id(),
                            seeded::digest(
                                "28e89b554bf227a8be482a047b7891ac29a92232e32ab8d112da5628754d6de3"
                            )
                        );
                        Ok(History::Reserved(r))
                    })?
                    else {
                        panic!()
                    };
                    let mut lost = noise.clone();
                    let restored =
                        h.check_aggregates(slot, &key, &mut lost, |_, got| got == anchors)?;
                    assert!(matches!(
                        first.open::<()>(restored, &mut scratch, |claim, _| {
                            interrupted = Some(claim);
                            Err(Error::Unavailable)
                        }),
                        Err(Error::Unavailable)
                    ));
                    let saved = interrupted.unwrap().reservation;
                    assert!(lost.iter().all(|&x| x == 0));
                    assert!(scratch.iter().all(|&x| x == 0));
                    // Recovered history must still name this precise target and
                    // its C4 statements. A valid but unrelated anchor must fail.
                    let mut stale = record;
                    stale.anchors[0].1[0] ^= 1;
                    assert!(
                        auth.reserve(stale, eligible, &pair, |_| Ok(History::Reserved(saved)))
                            .is_err()
                    );
                    // Change just the noise, then restore identical values
                    // under member 6. Matching anchors cannot transfer a slot.
                    for (delta, member) in [(1, member), (0, 6)] {
                        let Action::Open(retry) = auth
                            .reserve(record, eligible, &pair, |_| Ok(History::Reserved(saved)))?
                        else {
                            panic!()
                        };
                        let mut changed = noise.clone();
                        changed[0] += delta;
                        let slot = Slot { member, ..slot };
                        let different =
                            h.check_aggregates(slot, &key, &mut changed, |_, _| true)?;
                        assert!(matches!(
                            retry.open::<()>(different, &mut scratch, |_, _| panic!()),
                            Err(Error::InvalidShare)
                        ));
                        assert!(changed.iter().all(|&x| x == 0));
                    }
                }
                let Action::Open(permit) = auth.reserve(record, eligible, &pair, |r| {
                    Ok(History::Reserved(interrupted.map_or(r, |c| c.reservation)))
                })?
                else {
                    panic!()
                };
                let restored = h.check_aggregates(slot, &key, &mut noise, |s, got| {
                    s == slot && got == anchors
                })?;
                let (statement, words) = permit.open(restored, &mut scratch, |claim, e| {
                    assert_eq!(e.quotients().len(), w);
                    Ok((claim, e.share().residues().to_vec()))
                })?;
                if let Some(first) = interrupted {
                    // Same pinned inputs on unfinished recovery, no new coins.
                    assert_eq!(statement, first);
                }
                assert!(words == partial_at(&ciphertext, i128::from(x)));
                assert!(noise.iter().all(|&x| x == 0));
                // After the durable write the caller only receives the stored
                // bytes. Neither a restored noise buffer nor a new proof is needed.
                let bytes = b"signed C6 with full share and proof";
                let saved = Stored::bind(statement.reservation.id(), bytes)?;
                let published = statement.reservation;
                let Action::Replay(sent) = auth.reserve(record, eligible, &pair, |_| {
                    Ok(History::Published(published, saved, bytes))
                })?
                else {
                    panic!()
                };
                assert_eq!(sent, bytes);
                // Correct reservation and seal, incomplete persisted payload.
                assert!(matches!(
                    auth.reserve(record, eligible, &pair, |_| Ok(History::Published(
                        published,
                        saved,
                        &bytes[..bytes.len() - 1]
                    ))),
                    Err(Error::InvalidShare)
                ));
                // Keep the requested reservation and sealed bytes intact.
                // Matching anchors alone cannot authorize different dealer
                // documents. Check each saved field on both recovery paths.
                let mut other_member = published;
                other_member.c4.slot.member = if member == 5 { 6 } else { 5 };
                let mut other_index = published;
                other_index.c4.slot.index = 1;
                let mut other_key = published;
                other_key.c4.slot.key[0] ^= 1;
                let mut other_documents = published;
                other_documents.c4.accepted[0] ^= 1;
                let mut other_anchor = published;
                other_anchor.c4.anchors[1].1[0] ^= 1;
                let mut other_target = published;
                other_target.output.target[0] ^= 1;
                for alias in [
                    other_member,
                    other_index,
                    other_key,
                    other_documents,
                    other_anchor,
                    other_target,
                    Reservation {
                        receipt: [8; 32],
                        ..published
                    },
                    Reservation {
                        version: 0,
                        ..published
                    },
                ] {
                    for history in [
                        History::Reserved(alias),
                        History::Published(alias, saved, bytes),
                    ] {
                        assert!(matches!(
                            auth.reserve(record, eligible, &pair, |_| Ok(history)),
                            Err(Error::InvalidContext)
                        ));
                    }
                }
                statements.push(statement);
                values.push(words);
            }
            // Party 1 has a valid point at x=2, with its own C4, prefix and
            // full digest. Even a sorted eligible list naming it cannot
            // expand the frozen roster at reservation, arrival or selection.
            let outside = partial_at(&ciphertext, 2);
            let mut shares: Vec<_> = chosen
                .iter()
                .zip(&values)
                .map(|(&id, v)| Share {
                    id,
                    values: ring.import_coeffs(v).unwrap(),
                })
                .collect();
            let mut named = eligible.to_vec();
            named.insert(0, 1);
            let mut claims = statements.clone();
            let c4 = &mut claims[0].reservation.c4;
            c4.slot.member = 1;
            for ((_, anchor), v) in c4.anchors.iter_mut().zip([2, 4]) {
                *anchor = h.aggregate(&ring.import_coeffs(&vec![v; w])?)?;
            }
            assert!(matches!(
                auth.reserve(*c4, &named, &pair, |_| panic!()),
                Err(Error::InvalidMembers)
            ));
            let prefix = outside.chunks_exact(n).map(|row| &row[..Profile::WIDTH]);
            claims[0].commitment = h.decryption_share(ring, Profile::WIDTH, prefix)?;
            claims[0].digest = full_digest(&outside);
            shares[0] = Share {
                id: 1,
                values: ring.import_coeffs(&outside)?,
            };
            assert_eq!(
                auth.check_share(&named, &claims[0], &shares[0]),
                Err(Error::InvalidMembers)
            );
            assert_eq!(
                auth.combine::<()>(
                    &named,
                    &claims,
                    &shares,
                    &mut scratch,
                    |_| panic!(),
                    |_| panic!()
                ),
                Err(Error::InvalidMembers)
            );
            shares[0] = Share {
                id: chosen[0],
                values: ring.import_coeffs(&values[0])?,
            };
            let verify = |i: usize| Ok(statements[i]);
            // A receiver can check one candidate before the other members
            // have responded. Expulsion must still take effect at selection.
            auth.check_share(eligible, &statements[0], &shares[0])?;
            // The six larger auxiliary primes accept the exact same words.
            // The signed bytes and prefix alone cannot identify the ring.
            let wrong_ring = Share {
                id: chosen[0],
                values: aux.ring().import_coeffs(&values[0])?,
            };
            assert_eq!(
                auth.check_share(eligible, &statements[0], &wrong_ring),
                Err(Error::InvalidShare)
            );
            assert_eq!(
                auth.check_share(&chosen[1..], &statements[0], &shares[0]),
                Err(Error::InvalidMembers)
            );
            for error in [
                || Error::InvalidProof,
                || Error::VerifierFailure,
                || Error::Unavailable,
            ] {
                let bad = auth.combine::<()>(
                    eligible,
                    &statements,
                    &shares,
                    &mut scratch,
                    |_| Err(error()),
                    |_| panic!(),
                );
                assert_eq!(bad, Err(error()));
            }
            // Check both lengths before calling the verifier. A zip alone
            // would pass an unchecked eleventh claim through to C7.
            let mut surplus = statements.clone();
            surplus.push(statements[9]);
            for (claims, rows) in [
                (statements.as_slice(), &shares[..9]),
                (&surplus, shares.as_slice()),
            ] {
                assert_eq!(
                    auth.combine::<()>(
                        eligible,
                        claims,
                        rows,
                        &mut scratch,
                        |_| panic!(),
                        |_| panic!()
                    ),
                    Err(Error::InvalidMembers)
                );
            }
            let mut reject = |active: &[u8], claims: &[C6], rows: &[Share<'_>]| {
                auth.combine::<()>(active, claims, rows, &mut scratch, verify, |_| panic!())
                    .unwrap_err()
            };
            assert_eq!(
                reject(&eligible[..eligible.len() - 1], &statements, &shares),
                Error::InvalidMembers
            );
            shares[1].id = shares[0].id;
            assert_eq!(
                reject(eligible, &statements, &shares),
                Error::InvalidMembers
            );
            shares[1].id = chosen[1];
            // Party 4 is eligible and keeps IDs sorted, but the verified
            // record and full share belong to party 5.
            shares[0].id = 4;
            assert_eq!(reject(eligible, &statements, &shares), Error::InvalidShare);
            shares[0].id = chosen[0];
            let mut wrong = statements.clone();
            wrong[0].reservation.c4.anchors[0].1[1] ^= 1;
            assert_eq!(reject(eligible, &wrong, &shares), Error::InvalidShare);
            // The verifier and supplied claim agree. Check the receipt and
            // the actual prefix separately from agreement on the statement.
            let mut receipt = statements.clone();
            receipt[0].reservation.receipt[0] ^= 1;
            let mut prefix = statements.clone();
            prefix[0].commitment[0] ^= 1;
            for claims in [receipt, prefix] {
                assert_eq!(
                    auth.combine::<()>(
                        eligible,
                        &claims,
                        &shares,
                        &mut scratch,
                        |i| Ok(claims[i]),
                        |_| panic!()
                    ),
                    Err(Error::InvalidShare)
                );
            }
            auth.combine(
                eligible,
                &statements,
                &shares,
                &mut scratch,
                verify,
                |witness| {
                    assert_eq!(
                        witness.coordinates,
                        chosen.iter().map(|&id| id + 1).collect::<Vec<_>>()
                    );
                    assert_eq!(witness.message.len(), 50);
                    assert_eq!(witness.message[0], 6);
                    assert!(witness.message[1..].iter().all(|&v| v == 0));
                    assert_eq!(witness.claims, &statements);
                    Ok(())
                },
            )?;
            // Add 1 to the last coefficient of every point in every limb.
            // Interpolation adds 1 to the phase, far below the next rounding
            // boundary. Neither the C6 prefix nor a decoded zero tail can
            // detect this. The signed full-share digest must reject it.
            for row in &mut values {
                for (limb, q) in row.chunks_exact_mut(n).zip(ring.moduli()) {
                    limb[n - 1] = (limb[n - 1] + 1) % q.value();
                }
            }
            let shares: Vec<_> = chosen
                .iter()
                .zip(&values)
                .map(|(&id, v)| Share {
                    id,
                    values: ring.import_coeffs(v).unwrap(),
                })
                .collect();
            assert_eq!(
                auth.check_share(eligible, &statements[0], &shares[0]),
                Err(Error::InvalidShare)
            );
            assert_eq!(
                auth.combine::<()>(
                    eligible,
                    &statements,
                    &shares,
                    &mut scratch,
                    verify,
                    |_| panic!()
                ),
                Err(Error::InvalidShare)
            );
            assert!(scratch.iter().all(|&x| x == 0));
            // A signed full share can still encode a nonzero omitted tail.
            // Every last coefficient is the constant (Q−1)/2 in CRT: qᵢ
            // divides Q and is odd, so each residue is (qᵢ−1)/2. Any
            // quorum interpolates that same constant, which decodes to 32768.
            // Supply matching full digests to reach the independent tail check.
            for (row, claim) in values.iter_mut().zip(&mut statements) {
                for (limb, q) in row.chunks_exact_mut(n).zip(ring.moduli()) {
                    limb[n - 1] = q.value() / 2;
                }
                claim.digest = full_digest(row);
            }
            let tailed: Vec<_> = chosen
                .iter()
                .zip(&values)
                .map(|(&id, row)| Share {
                    id,
                    values: ring.import_coeffs(row).unwrap(),
                })
                .collect();
            assert_eq!(
                auth.combine::<()>(
                    eligible,
                    &statements,
                    &tailed,
                    &mut scratch,
                    |i| Ok(statements[i]),
                    |_| panic!()
                ),
                Err(Error::PlaintextRange)
            );
            assert!(scratch.iter().all(|&x| x == 0));
            Ok(())
        },
    )
    .unwrap();
}
