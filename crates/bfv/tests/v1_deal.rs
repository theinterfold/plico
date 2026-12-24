// SPDX-License-Identifier: LGPL-3.0-only
#![cfg(feature = "v1")]

#[path = "../../../testing/fixtures.rs"]
mod fixtures;
#[path = "../../../testing/seeded.rs"]
mod seeded;
use plico_bfv::{
    Error,
    sharing::Sharing,
    v1::{fixture::*, *},
};
use seeded::digest;

#[test]
#[cfg_attr(debug_assertions, ignore = "secure-16384 public deal")]
fn one_nonprefix_deal_binds_both_keys_and_recovers_both_lanes() {
    let profile = Profile::Minimum;
    let n = fixtures::degrees().last().unwrap();
    let h = Commitments::default();
    let mut table = vec![0; Setup::WORDS];
    let setup = Setup::new(&mut table).unwrap();
    let mut dkg = fixtures::Basis::new(
        n,
        &profile
            .transport()
            .moduli()
            .iter()
            .map(|q| q.value())
            .collect::<Vec<_>>(),
    );
    let mut aux = fixtures::Basis::new(n, &fixtures::primes(n, 60, 2));
    let (dkg, aux) = (dkg.transform(), aux.transform());
    let request = seeded::request();
    let session = seeded::publication().session;
    let fixture = Fixture::new(&h, &setup, profile, request, &dkg, &aux).unwrap();
    let mut words = vec![99; fixture.scratch_words()];
    let mut keys = vec![vec![0; 4 * n]; 3];
    let mut secrets = vec![vec![0; n]; 3];
    let recipients: Vec<_> = keys
        .iter_mut()
        .zip(&mut secrets)
        .enumerate()
        .map(|(i, (key, s))| Some(fixture.c0(i as u8, key, s, &mut words, |_| Ok(())).unwrap()))
        .collect();
    let view = fixture.freeze(&recipients).unwrap();
    // The pinned fork sends just b and the seed for a. Bytes, owner and
    // independently authenticated C0 output must refer to the same pair.
    let c0 = recipients[0].unwrap();
    // Independent seeded-key reader and commitments at 08b4dab. A
    // symmetric packing or root-order error could pass a local round trip.
    assert_eq!(
        c0.record().commitment,
        digest("26a21ca5617cbc2e50cb21971a038398a3d4ce8c3936336277907b6b8328de10")
    );
    let mut wire = vec![0; C0::BYTES];
    c0.write(&mut wire).unwrap();
    let mut restored = vec![0; 4 * n];
    let mut binding = c0.record();
    binding.context[0] ^= 1;
    assert!(
        fixture
            .read_c0(binding, &wire, &mut restored, &mut words)
            .is_err()
    );
    binding.context[0] ^= 1;
    {
        let read = fixture
            .read_c0(binding, &wire, &mut restored, &mut words)
            .unwrap();
        let slots = [Some(read), recipients[1], recipients[2]];
        fixture.freeze(&slots).unwrap().check(view.id()).unwrap();
    }
    binding.commitment[0] ^= 1;
    assert!(
        fixture
            .read_c0(binding, &wire, &mut restored, &mut words)
            .is_err()
    );
    wire[9] ^= 1;
    assert!(
        fixture
            .read_c0(c0.record(), &wire, &mut restored, &mut words)
            .is_err()
    );
    wire[9] ^= 1;
    wire[18..25].fill(255);
    assert!(matches!(
        fixture.read_c0(c0.record(), &wire, &mut restored, &mut words),
        Err(Error::Arithmetic(
            plico_math::rns::PolyError::NonCanonicalResidue
        ))
    ));
    let missing = [recipients[0], None, recipients[2]];
    let gap = fixture.freeze(&missing).unwrap();
    // Every accepted dealer needs its own C0. Fewer than H keys can
    // never produce an accepted roster, even with N explicit positions.
    for incomplete in [&recipients[..2], &[recipients[0], None, None], &[None; 3]] {
        assert!(matches!(
            fixture.freeze(incomplete),
            Err(Error::InvalidMembers)
        ));
    }
    let foreign = Request {
        id: [9; 32],
        ..request
    };
    let other = Fixture::new(&h, &setup, profile, foreign, &dkg, &aux).unwrap();
    assert!(matches!(
        other.freeze(&recipients),
        Err(Error::InvalidContext)
    ));
    // Missing slot 1 uses the dealer key for proof only, never party 2's.
    assert!(gap.check(view.id()).is_err());
    assert_eq!(gap.route(0, 1).unwrap(), Route::Placeholder);
    assert_eq!(gap.route(0, 2).unwrap(), Route::Remote);
    assert!(
        fixture
            .freeze(&[recipients[2], None, recipients[0]])
            .is_err()
    );
    let mut factors = vec![0; 3 * n];
    let mut errors = vec![0; 2 * n];
    let mut links = vec![vec![Link::default(); view.links()]; 2];
    let mut rows = Vec::new();
    let mut delivery = Vec::new();
    let mut secrets_sum = vec![0i64; n];
    let mut noise_sum = vec![0i64; Setup::WORDS];
    let mut public = vec![0; Setup::WORDS];
    let mut common = None;
    let mut dealers = Vec::new();
    for (&dealer, links) in session.roster().iter().zip(&mut links) {
        let job = DealerWork {
            words: &mut words,
            factors: &mut factors,
            errors: &mut errors,
        };
        let record = view
            .replay(view.id(), dealer, job, links, |event| {
                match event {
                    Event::Key(row) => {
                        // Check the ends of each negacyclic convolution directly:
                        // at degree 0 every term except the constant wraps; at n−1 none do.
                        // This also checks the quotient sign and the gadget's diagonal.
                        let (s, r) = common
                            .get_or_insert_with(|| (row.secret.to_vec(), row.ephemeral.to_vec()));
                        assert_eq!(s.as_slice(), row.secret);
                        assert_eq!(r.as_slice(), row.ephemeral);
                        let family = if row.component == Component::D0 {
                            Family::Urs
                        } else {
                            Family::Crs
                        };
                        let a = setup.row(family, row.index, &mut public)?;
                        let scalar = if row.component == Component::D2 {
                            &*r
                        } else {
                            &*s
                        };
                        let mut quotients = row.quotients();
                        for (i, q) in profile.threshold().moduli().iter().enumerate() {
                            let mut ends = [0i128; 2];
                            for (j, x) in a.centered_limb(i)?.enumerate() {
                                ends[0] += i128::from(x)
                                    * i128::from(if j == 0 { scalar[0] } else { -scalar[n - j] });
                                ends[1] += i128::from(x) * i128::from(scalar[n - 1 - j]);
                            }
                            let q = i128::from(q.value());
                            for (j, x) in [0, n - 1].into_iter().zip(ends) {
                                let d = i128::from(row.values[i * n + j]);
                                let z = if row.component == Component::D2 {
                                    x
                                } else {
                                    -x
                                };
                                let g = if i != row.index {
                                    0
                                } else {
                                    match row.component {
                                        Component::D0 => r[j],
                                        Component::D2 => s[j],
                                        Component::B => 0,
                                    }
                                };
                                let quotient = quotients.nth(j.saturating_sub(1)).unwrap();
                                assert_eq!(
                                    z + i128::from(g)
                                        + i128::from(row.error[j])
                                        + q * i128::from(quotient),
                                    if d > q / 2 { d - q } else { d }
                                );
                            }
                        }
                        if row.component == Component::B && row.index == 0 {
                            for (dst, s) in secrets_sum.iter_mut().zip(row.secret) {
                                *dst += s;
                            }
                        }
                        rows.push((dealer, row.component, row.index, row.values.to_vec()));
                    }
                    Event::Local(id, msg) => delivery.push((id, msg.to_vec())),
                    Event::Encrypted {
                        row,
                        evidence,
                        route,
                    } => {
                        assert_eq!(route, Route::Remote);
                        assert_ne!(row.id.dealer, row.id.recipient);
                        delivery.push((row.id, evidence.ciphertext.to_vec()))
                    }
                    Event::Lift { index, sample } => {
                        for (i, q) in profile.threshold().moduli().iter().enumerate() {
                            noise_sum[i * n + index] += sample.residue(q) as i64;
                        }
                    }
                }
                Ok(())
            })
            .unwrap();
        assert!(words.iter().all(|&x| x == 0));
        assert!(factors.iter().all(|&x| x == 0));
        assert!(errors.iter().all(|&x| x == 0));
        common = None;
        dealers.push(record);
    }
    assert_eq!((rows.len(), delivery.len()), (36, 72));
    // Plico public derivation v1. Dropping a coin label or a row from
    // the manifest can preserve all local equations. Pin the frozen keys
    // and both complete documents separately from the V1 commitments.
    assert_eq!(
        view.id(),
        digest("9bc6dbf7830deaa5c54223eed447f1f249265993a1853e7d5b155d63346bde28")
    );
    assert_eq!(
        dealers[0].document(),
        digest("db073cefe441a6817fb7e4b1ee731c4bf659baaec8e82357e54e2c20b3eb0c9d")
    );
    assert_eq!(
        dealers[1].document(),
        digest("2d0e0c708318d7d5156fef13c6e9acd48d7e272dc5b9ae0fcf95d97a5556def9")
    );
    // Independently computed C2a, C2b and r, in that order. The roots
    // include all chunks, so a change to an interior coefficient matters.
    assert_eq!(
        dealers[0].constants(),
        [
            "271970e273c5dc00d7f182fd9a168865b904912caee819f359f2582ee3909d3e",
            "2707c671c5f714272ad7d3f39039191654a969c5bba9e696b1565a652cafcdcd",
            "03713d1e7f6ed21f29e1c7acd657961b7abcdfd407a9c20014b8d51c9d73bf56",
        ]
        .map(digest)
    );
    // Gaps remain at their original coordinates. Restore must check the
    // frozen ID before emitting even the first key row. A separate public
    // fixture with this gap preserves all shares but changes its C3 stream.
    let mut other = vec![Link::default(); view.links()];
    let mut replay = |pin, emit: &mut dyn FnMut(Event<'_>) -> Result<(), Error>| {
        gap.replay(
            pin,
            0,
            DealerWork {
                words: &mut words,
                factors: &mut factors,
                errors: &mut errors,
            },
            &mut other,
            emit,
        )
        .map(|d| d.document())
    };
    assert!(matches!(
        replay(view.id(), &mut |_| panic!()),
        Err(Error::InvalidContext)
    ));
    let mut placeholder = 0;
    let mut real = 0;
    let mut local = 0;
    let changed = replay(gap.id(), &mut |event| {
        match event {
            Event::Key(row) => {
                assert_eq!(row.commitment, dealers[0].row(row.component, row.index)?)
            }
            Event::Lift { .. } => {}
            Event::Local(id, msg) => {
                assert_eq!(id.recipient, 0);
                assert!(msg == delivery.iter().find(|d| d.0 == id).unwrap().1);
                local += 1;
            }
            Event::Encrypted {
                row,
                route,
                evidence,
            } => {
                let i = row.id.recipient;
                let prior = &delivery.iter().find(|d| d.0 == row.id).unwrap().1;
                if i == 1 {
                    assert_eq!(route, Route::Placeholder);
                    assert_eq!(
                        h.transport_key(profile.transport(), row.key)?,
                        c0.record().commitment
                    );
                    assert!(evidence.ciphertext != prior);
                    placeholder += 1;
                } else {
                    assert_eq!((route, i), (Route::Remote, 2));
                    assert!(evidence.ciphertext == prior);
                    real += 1;
                }
            }
        }
        Ok(())
    })
    .unwrap();
    assert_ne!(changed, dealers[0].document());
    assert_eq!((local, placeholder, real), (12, 12, 12));
    for (a, (id, _)) in other.iter().zip(&delivery) {
        assert_eq!(a.root, dealers[0].link(*id).unwrap().root);
    }
    // One missing or relabelled document invalidates all three key families.
    assert!(
        view.accept(session, &dealers, |_, _| Err(Error::InvalidProof))
            .is_err()
    );
    assert!(view.accept(session, &dealers[..1], |_, _| Ok(())).is_err());
    assert!(gap.accept(session, &dealers, |_, _| Ok(())).is_err());
    let wrong = Session::new(profile, foreign, session.roster()).unwrap();
    assert!(matches!(
        view.accept(wrong, &dealers, |_, _| panic!()),
        Err(Error::InvalidContext)
    ));
    // Both rosters have H members. Sorting the documents and pairing them
    // by rank would silently put dealer 2's contribution in dealer 1's slot.
    let replaced = Session::new(profile, request, &[0, 1]).unwrap();
    assert!(matches!(
        view.accept(replaced, &dealers, |_, _| Ok(())),
        Err(Error::InvalidMembers)
    ));
    // The duplicate has a valid document for dealer 0. Silently selecting
    // the first match for each party would lose the extra submission.
    let duplicate = view
        .replay(
            view.id(),
            0,
            DealerWork {
                words: &mut words,
                factors: &mut factors,
                errors: &mut errors,
            },
            &mut other,
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(duplicate.document(), dealers[0].document());
    dealers.push(duplicate);
    assert!(matches!(
        view.accept(session, &dealers, |_, _| panic!()),
        Err(Error::InvalidContext)
    ));
    dealers.pop();
    dealers.reverse();
    let accepted = view.accept(session, &dealers, |_, _| Ok(())).unwrap();
    assert_eq!(
        accepted.id(),
        digest("08f8bda936f1caa2490a1ac791befc127d7097630bc6697ec4b7f000a86f58b4")
    );
    let mut envelope = vec![0; Setup::ENVELOPE_BYTES];
    let read = |id, c, i, out: &mut [u64]| {
        let data = &rows
            .iter()
            .find(|r| (r.0, r.1, r.2) == (id, c, i))
            .unwrap()
            .3;
        out.copy_from_slice(data);
        Ok(())
    };
    assert!(
        accepted
            .aggregate(&mut envelope, &mut words, |id, c, i, out| {
                assert_eq!(c, Component::D0);
                read(id, Component::D2, i, out)
            })
            .is_err()
    );
    let candidate = accepted.aggregate(&mut envelope, &mut words, read).unwrap();
    assert_eq!(
        candidate.publication().envelope.0,
        digest("01894e2330cfc5741a809e03de9693ea0d60c07f8abe7c9e4de4bc328e0d8aa4")
    );
    let mut pair = vec![0; 2 * Setup::WORDS];
    // Same profile, request and roster, independently valid publication.
    // Recovery must stop before reading even the first local share.
    {
        let bytes = seeded::envelope();
        let other = h
            .bind_key(seeded::publication(), &setup, &bytes, &mut pair, &mut words)
            .unwrap();
        assert!(matches!(
            candidate.recover::<()>(
                &other,
                Recipient {
                    member: 0,
                    secret: &secrets[0]
                },
                &mut words,
                |_, _| panic!(),
                |_| panic!(),
                |_| panic!()
            ),
            Err(Error::InvalidContext)
        ));
    }
    let key = h
        .bind_key(
            candidate.publication(),
            &setup,
            &envelope,
            &mut pair,
            &mut words,
        )
        .unwrap();
    for i in 0..6 {
        assert_eq!(candidate.row(Component::B, i).unwrap(), key.rows()[i].0);
        assert_ne!(
            candidate.row(Component::D0, i).unwrap(),
            candidate.row(Component::D2, i).unwrap()
        );
    }
    assert!(candidate.row(Component::B, 6).is_err());
    let mut shares = Vec::new();
    let mut noise = Vec::new();
    let read = |id, buf: &mut [u64]| {
        let data = &delivery.iter().find(|d| d.0 == id).unwrap().1;
        buf.copy_from_slice(data);
        Ok(())
    };
    assert!(
        candidate
            .recover(
                &key,
                Recipient {
                    member: 0,
                    secret: &secrets[2]
                },
                &mut words,
                read,
                |_| panic!(),
                |_| Ok(())
            )
            .is_err()
    );
    // Local and remote messages are equally bound to their lane. A
    // different valid distribution, or incomplete retrieval, must stop C4.
    for member in [0u8, 1] {
        assert!(
            candidate
                .recover::<()>(
                    &key,
                    Recipient {
                        member,
                        secret: &secrets[member as usize]
                    },
                    &mut words,
                    |mut id, out| {
                        id.kind = Sharing::Noise(0);
                        read(id, out)
                    },
                    |_| panic!(),
                    |_| panic!()
                )
                .is_err()
        );
        assert!(matches!(
            candidate.recover::<()>(
                &key,
                Recipient {
                    member,
                    secret: &secrets[member as usize]
                },
                &mut words,
                |_, _| Err(Error::Unavailable),
                |_| panic!(),
                |_| panic!()
            ),
            Err(Error::Unavailable)
        ));
        assert!(words.iter().all(|&x| x == 0));
    }
    // Adding the same unit to c₀ in both transport limbs changes the
    // ciphertext commitment but leaves the decoded share unchanged:
    // one unit is far below the Q_transport / t rounding margin. The
    // plaintext root alone would accept the substituted delivery.
    assert!(matches!(
        candidate.recover::<()>(
            &key,
            Recipient {
                member: 1,
                secret: &secrets[1]
            },
            &mut words,
            |id, out| {
                read(id, out)?;
                for (limb, q) in out[..2 * n]
                    .chunks_exact_mut(n)
                    .zip(profile.transport().moduli())
                {
                    limb[0] = (limb[0] + 1) % q.value();
                }
                Ok(())
            },
            |_| panic!(),
            |_| panic!()
        ),
        Err(Error::InvalidShare)
    ));
    for member in [0u8, 1, 2] {
        let mut count = 0;
        candidate
            .recover(
                &key,
                Recipient {
                    member,
                    secret: &secrets[member as usize],
                },
                &mut words,
                read,
                |row| {
                    assert_eq!(row.id.dealer, [0, 2][count / 6 % 2]);
                    assert_eq!(row.id.recipient, member);
                    assert_eq!(usize::from(row.id.limb), count % 6);
                    // C4 reverses the entire row, unlike the per-chunk C2
                    // traversal. A reversed group puts its first native word
                    // at the low end. Two 120-bit halves fit in u128 each;
                    // check all digits, the unused top bits and the offset.
                    let mut groups = row.message.rchunks_exact(4);
                    row.carriers(|bytes| {
                        let g = groups.next().unwrap();
                        let digit = |x: u64| (1u128 << 56) + u128::from(x);
                        let low = digit(g[0]) + (digit(g[1]) << 60);
                        let high = digit(g[2]) + (digit(g[3]) << 60);
                        assert_eq!(bytes[..16], (high >> 8).to_be_bytes());
                        assert_eq!(bytes[16..], (low | high << 120).to_be_bytes());
                        Ok(())
                    })?;
                    assert_eq!(groups.len(), 0);
                    count += 1;
                    Ok(())
                },
                |recovered| {
                    assert_eq!(recovered.member, member);
                    assert_eq!(recovered.roster, accepted.id());
                    if member == 1 {
                        assert_eq!(
                            recovered.anchors.map(|a| a.1),
                            [
                                "21d0c4df8db2e37b1b50fcdd63e5ca7d4c955d64d132ef289778a04e6d991189",
                                "1603c9c3da290dc9d0f80f1737c7ade03a4437a87928ffff85bd9444fe3f5fd9",
                            ]
                            .map(digest)
                        );
                    }
                    assert_eq!(recovered.anchors[0].0, Sharing::Key);
                    assert_eq!(recovered.anchors[1].0, Sharing::Noise(0));
                    shares.push(recovered.key.to_vec());
                    noise.push(recovered.noise.to_vec());
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(count, 24);
    }
    // At coordinates 1,2 the intercept is 2y₁−y₂. The outside party can
    // recover a point but does not become an authorized opening member.
    for (i, q) in profile.threshold().moduli().iter().enumerate() {
        for (j, &secret) in secrets_sum.iter().enumerate() {
            let pos = i * n + j;
            assert_eq!(
                (2 * noise[0][pos] as i64 - noise[1][pos] as i64 - noise_sum[pos])
                    .rem_euclid(q.value() as i64),
                0
            );
            assert_eq!(
                (2 * shares[0][pos] as i64 - shares[1][pos] as i64 - secret)
                    .rem_euclid(q.value() as i64),
                0
            );
        }
    }
}

#[test]
#[cfg_attr(debug_assertions, ignore = "secure-16384 Micro dealer")]
fn micro_dealer_binds_eight_chunks_per_limb() {
    // Micro and Small use eight 2048-coefficient leaves per limb. The
    // Minimum fixture uses two larger leaves and cannot detect drift here.
    let p = Profile::Micro;
    let n = p.threshold().degree();
    let h = Commitments::default();
    let mut table = vec![0; Setup::WORDS];
    let setup = Setup::new(&mut table).unwrap();
    let mut dkg = fixtures::Basis::new(
        n,
        &p.transport()
            .moduli()
            .iter()
            .map(|q| q.value())
            .collect::<Vec<_>>(),
    );
    let mut aux = fixtures::Basis::new(n, &fixtures::primes(n, 60, 2));
    let (dkg, aux) = (dkg.transform(), aux.transform());
    let f = Fixture::new(&h, &setup, p, seeded::request(), &dkg, &aux).unwrap();
    let mut words = vec![0; f.scratch_words()];
    let mut keys = vec![vec![0; 4 * n]; p.sizes().0];
    let mut secret = vec![0; n];
    let slots: Vec<_> = keys
        .iter_mut()
        .enumerate()
        .map(|(i, k)| {
            Some(
                f.c0(i as u8, k, &mut secret, &mut words, |_| Ok(()))
                    .unwrap(),
            )
        })
        .collect();
    let view = f.freeze(&slots).unwrap();
    let mut links = vec![vec![Link::default(); view.links()]; 2];
    let mut records = Vec::new();
    for (dealer, links) in [0, 3].into_iter().zip(&mut links) {
        let record = view
            .replay(
                view.id(),
                dealer,
                DealerWork {
                    words: &mut words,
                    factors: &mut vec![0; 3 * n],
                    errors: &mut vec![0; 2 * n],
                },
                links,
                |_| Ok(()),
            )
            .unwrap();
        records.push(record);
    }
    assert_eq!(
        records[1].document(),
        digest("e78592ea8c0d9259e11cc592e869debc7f0fb56be444171db9f7c8b4df568fef")
    );
    // Minimum has the same rings and takes two documents. The wrong
    // profile must fail before even asking to authenticate dealer zero.
    assert!(matches!(
        view.accept(seeded::publication().session, &records, |_, _| panic!()),
        Err(Error::InvalidContext)
    ));
}
