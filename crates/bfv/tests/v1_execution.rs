// SPDX-License-Identifier: LGPL-3.0-only
#![cfg(feature = "v1")]

#[path = "../../../testing/fixtures.rs"]
mod fixtures;
#[path = "../../../testing/seeded.rs"]
mod seeded;
use plico_bfv::{Error, decode, decode_words, v1::*};

fn input(group: u8, width: usize, maximum: u64) -> Occurrence {
    Occurrence {
        metadata: [group; 32],
        group: Some(group),
        bounds: Bounds { width, maximum },
    }
}

fn program<'a>(inputs: &'a [Occurrence], sums: u8, products: &'a [[u8; 2]]) -> Program<'a> {
    Program {
        image: [1; 32],
        parameters: [2; 32],
        verifiers: [[3; 32], [4; 32]],
        inputs,
        sums,
        products,
    }
}

#[test]
fn check_the_program_before_reading_any_ciphertext() {
    // Both sums fit, but their product exceeds t. Degree 50 also falls
    // outside a complete 50-coefficient result even at tiny magnitude.
    let units = vec![input(0, 1, 1); 5001];
    assert!(program(&units[..5000], 1, &[]).validate().is_ok());
    assert!(program(&units, 1, &[]).validate().is_err());
    assert!(program(&units[..5000], 1, &[[0, 0]]).validate().is_err());
    // At the middle coefficient 25·51² fits, 25·52² exceeds 65536.
    // A scalar times a vector has just one summand per coefficient.
    for (x, fits) in [(51, true), (52, false)] {
        assert_eq!(
            program(&[input(0, 25, x)], 1, &[[0, 0]]).validate().is_ok(),
            fits
        );
    }
    assert!(
        program(&[input(0, 1, 256), input(1, 50, 255)], 2, &[[0, 1]])
            .validate()
            .is_ok()
    );
    assert!(
        program(&[input(0, 25, 1), input(1, 26, 1)], 2, &[[0, 1]])
            .validate()
            .is_ok()
    );
    assert!(
        program(&[input(0, 26, 1)], 1, &[[0, 0]])
            .validate()
            .is_err()
    );
    // Squares of one cannot overflow the plaintext range. Only depth binds.
    let powers = [[0, 0], [1, 1], [2, 2], [3, 3]];
    assert!(program(&units[..1], 1, &powers[..3]).validate().is_ok());
    assert!(program(&units[..1], 1, &powers).validate().is_err());
    assert!(program(&units[..1], 2, &[[0, 1]]).validate().is_err());
    assert!(program(&[input(0, 1, 65537)], 1, &[]).validate().is_err());
}

#[test]
#[cfg_attr(debug_assertions, ignore = "secure-16384 client and evaluator")]
fn row_zero_to_a_conditional_product() {
    let hashes = Commitments::default();
    let mut table = vec![0; Setup::WORDS];
    let setup = Setup::new(&mut table).unwrap();
    let (n, w) = (fixtures::degrees().last().unwrap(), Setup::WORDS);
    let mut aux = fixtures::Basis::new(n, &fixtures::primes(n, 60, 6));
    let p = aux.transform();
    let mut pair = fixtures::Basis::new(n, &fixtures::primes(n, 60, 2));
    let pair = pair.transform();
    let bytes = seeded::envelope();
    let mut retained = vec![0; 2 * w];
    let mut work = vec![0; 2 * w];
    let key = hashes
        .bind_key(
            seeded::publication(),
            &setup,
            &bytes,
            &mut retained,
            &mut work,
        )
        .unwrap();
    let client = Client::new(&hashes, &key, &pair).unwrap();
    let mut u = vec![0; n];
    let mut e0 = vec![0; n];
    let e1 = vec![1; n];
    let mut scratch = vec![9; client.scratch_words(true) + 1];
    let mut inputs = vec![vec![0; Ciphertext::BYTES]; 4];
    // The full lifted bound matters even when reduction leaves a valid residue.
    e0[0] = Profile::USER_ERROR as i128 + 1;
    let bad = Coins {
        u: &u,
        e0: &e0,
        e1: &e1,
    };
    assert!(
        client
            .encrypt(&[2], bad, &mut inputs[0], &mut scratch, None)
            .is_err()
    );
    let mut signals = Vec::new();
    for (i, dst) in inputs.iter_mut().enumerate() {
        u[i] = 1;
        e0[i] = -(Profile::USER_ERROR as i128);
        let coins = Coins {
            u: &u,
            e0: &e0,
            e1: &e1,
        };
        let message = [2 + i as u64];
        let mut witness = |e: ClientEvidence<'_>| {
            // b₀=13, u is a short prefix of ones. Check the full lifted
            // error: reducing e₀ first changes the quotient but not ct.
            let q = 4503599637200897i128;
            let k0 = i128::from(
                fixtures::modulus(q as u64)
                    .invert_public(q as u64 - 65537)
                    .unwrap(),
            );
            let x = 13 + e0[0] + k0 * i128::from(e.k1[0]);
            assert_eq!(
                x + q * i128::from(e.quotients().next().unwrap()),
                (x + q / 2).rem_euclid(q) - q / 2
            );
            assert_eq!(e.quotients().len(), 2 * w);
            Ok(())
        };
        let s = client
            .encrypt(&message, coins, dst, &mut scratch, Some(&mut witness))
            .unwrap();
        assert!(scratch.iter().all(|&x| x == 0));
        if i == 0 {
            let mut plain = vec![0; dst.len()];
            client
                .encrypt(
                    &message,
                    coins,
                    &mut plain,
                    &mut scratch[..client.scratch_words(false)],
                    None,
                )
                .unwrap();
            assert_eq!(plain, *dst);
            assert!(
                client
                    .encrypt(
                        &message,
                        coins,
                        &mut plain,
                        &mut scratch,
                        Some(&mut |_| Err(Error::Unavailable))
                    )
                    .is_err()
            );
            assert!(scratch.iter().all(|&x| x == 0));
            plain[5] = 3;
            assert!(hashes.inspect(&plain, &mut work).is_err());
        }
        signals.push(s);
    }
    // Independent integer replay of the constant-row fixture and V1 SAFE.
    // The verifier links the encoding of 2 to the same proof as both legs.
    assert_eq!(
        signals[0].k1,
        seeded::digest("00df9c6f782e4b1c20721e100671dabd081021e90fa6933f071d39f4d76e3e01")
    );
    assert_eq!(
        signals[0].ciphertext,
        Ciphertext {
            digest: seeded::digest(
                "b9e0525e32a3997d6018d29393e071bdff15255ffa8d43d11ff5f863c31e6c1e"
            ),
            commitment: seeded::digest(
                "28048b54a4a21a9dc93f97697fe4412ab021b54e10184503bd094fd8a62ab366"
            ),
        }
    );
    let rules = [
        input(0, 1, 3),
        input(0, 1, 3),
        input(1, 1, 5),
        input(1, 1, 5),
    ];
    let plan = program(&rules, 2, &[[0, 1]]).validate().unwrap();
    let mut recorded = [Ciphertext::default(); 4];
    let mut buffer = vec![0; Ciphertext::BYTES];
    let read = |i: usize, dst: &mut [u8]| {
        dst.copy_from_slice(&inputs[i]);
        Ok(dst.len())
    };
    let run = plan
        .inspect(&hashes, &key, &mut recorded, &mut work, &mut buffer, read)
        .unwrap();
    let verify = |index: usize| {
        Ok(ProofInput {
            publication: seeded::publication(),
            index,
            occurrence: rules[index],
            image: [1; 32],
            parameters: [2; 32],
            verifiers: [[3; 32], [4; 32]],
            signals: signals[index],
            constrained: signals[index].k1,
        })
    };
    let accepted = run.admit(verify).unwrap();
    // Each binding can be wrong with a perfectly canonical ciphertext.
    let proof = verify(0).unwrap();
    assert!(matches!(
        run.admit(|_| Err(Error::VerifierFailure)),
        Err(Error::VerifierFailure)
    ));
    for bad in [
        ProofInput {
            publication: Publication {
                envelope: EnvelopeCommitment([9; 32]),
                ..proof.publication
            },
            ..proof
        },
        ProofInput {
            image: [9; 32],
            ..proof
        },
        ProofInput {
            parameters: [9; 32],
            ..proof
        },
        ProofInput {
            constrained: [9; 32],
            ..proof
        },
        ProofInput {
            verifiers: [[9; 32], [4; 32]],
            ..proof
        },
        ProofInput { index: 1, ..proof },
        ProofInput {
            occurrence: input(0, 1, 4),
            ..proof
        },
        ProofInput {
            signals: Signals {
                key: RowCommitment(proof.publication.envelope.0),
                ..proof.signals
            },
            ..proof
        },
    ] {
        assert!(
            run.admit(|i| if i == 0 { Ok(bad) } else { verify(i) })
                .is_err()
        );
    }
    let mut product_table = vec![0; setup.product_table_words(&p).unwrap()];
    let evaluator = setup.evaluator(&p, &mut product_table).unwrap();
    let mut scratch = vec![0; evaluator.scratch_words(&plan).unwrap()];
    let changed = |i: usize, dst: &mut [u8]| read((i + 1) % 4, dst);
    assert!(
        evaluator
            .evaluate(&run, &mut scratch, &mut buffer, changed)
            .is_err()
    );
    let result = evaluator
        .evaluate(&run, &mut scratch, &mut buffer, read)
        .unwrap();
    assert!(accepted.matches(&result));
    // Decoding c₀ alone would miss lost c₁ terms, wrong gadget order or
    // skipping both key switches. Check both components before decoding.
    assert_eq!(
        result.output,
        Ciphertext {
            digest: seeded::digest(
                "64cf048e6ad1d94a7ce99c2c852fd2d7df7db28f64440bf8f9ca1626f3c36b80"
            ),
            commitment: seeded::digest(
                "1333b5d2fc54ed456aeb5de176135a1e091eea8df047692b44ec9860308a4aae"
            ),
        }
    );
    // A serialized product parses, but the original input proof cannot
    // authorize it. The fixture has s=0, so decode the first component.
    assert_eq!(hashes.inspect(&buffer, &mut work).unwrap(), result.output);
    let ring = Profile::Minimum.threshold();
    let phase = ring.import_coeffs(&work[..w]).unwrap();
    let mut values = vec![0; n];
    decode(
        &phase,
        &fixtures::modulus(65537),
        &mut values,
        &mut vec![0; decode_words(ring).unwrap()],
    )
    .unwrap();
    assert_eq!(values[0], 45);
    assert!(values[1..].iter().all(|&x| x == 0));
    let product = buffer.clone();
    let mut other = [Ciphertext::default(); 4];
    let substituted = plan
        .inspect(
            &hashes,
            &key,
            &mut other,
            &mut work,
            &mut buffer,
            read_substitute(&inputs, &product),
        )
        .unwrap();
    assert!(substituted.admit(verify).is_err());
    assert!(
        !accepted.matches(
            &evaluator
                .evaluate(
                    &substituted,
                    &mut scratch,
                    &mut buffer,
                    read_substitute(&inputs, &product)
                )
                .unwrap()
        )
    );
    // An application can skip an invalid occurrence. Its complete bytes
    // still enter the transcript. Pass two and proof admission skip it.
    let rules = [
        rules[0],
        Occurrence {
            group: None,
            ..rules[1]
        },
    ];
    let skipped = program(&rules, 1, &[]).validate().unwrap();
    let mut large = vec![0; Ciphertext::BYTES + 1];
    let mut earlier = None;
    for (length, bad_residue) in [
        (0, false),
        (Ciphertext::BYTES, false),
        (Ciphertext::BYTES, true),
        (Ciphertext::BYTES + 1, false),
    ] {
        let run = skipped
            .inspect(
                &hashes,
                &key,
                &mut recorded[..2],
                &mut work,
                &mut large,
                |i, dst| {
                    if i == 0 {
                        read(0, &mut dst[..Ciphertext::BYTES])
                    } else if bad_residue {
                        // Keep the frame intact but set the first 53 bits to ones.
                        read(1, &mut dst[..length])?;
                        dst[14..21].fill(0xff);
                        Ok(length)
                    } else {
                        dst.fill(1);
                        Ok(length)
                    }
                },
            )
            .unwrap();
        let admission = run
            .admit(|i| {
                assert_eq!(i, 0);
                verify(i)
            })
            .unwrap();
        let result = evaluator
            .evaluate(&run, &mut scratch, &mut buffer, |i, dst| {
                assert_eq!(i, 0);
                read(i, dst)
            })
            .unwrap();
        assert!(admission.matches(&result));
        assert_eq!(result.output, signals[0].ciphertext);
        if length == 0 {
            // Independent Keccak transcript, including the two different tags.
            assert_eq!(
                result.root,
                seeded::digest("1e0b21767d5a02004518b01cd7b7a4338f9454ec85efb540e9cd934c3e3d4b53")
            );
        }
        assert_ne!(earlier, Some(result.root));
        earlier = Some(result.root);
    }
    assert!(
        skipped
            .inspect(
                &hashes,
                &key,
                &mut recorded[..2],
                &mut work,
                &mut large,
                |_, _| Ok(0)
            )
            .is_err()
    );
    // A truncated unselected entry has no trustworthy exact-byte digest.
    assert!(
        skipped
            .inspect(
                &hashes,
                &key,
                &mut recorded[..2],
                &mut work,
                &mut large,
                |i, dst| if i == 0 {
                    read(0, &mut dst[..Ciphertext::BYTES])
                } else {
                    Ok(dst.len() + 1)
                }
            )
            .is_err()
    );
    // Two successive squares require the second product to read the
    // already relinearized previous node. 2⁴ = 16.
    let square = program(&rules[..1], 1, &[[0, 0], [1, 1]])
        .validate()
        .unwrap();
    let run = square
        .inspect(
            &hashes,
            &key,
            &mut recorded[..1],
            &mut work,
            &mut buffer,
            read,
        )
        .unwrap();
    let nested = evaluator
        .evaluate(&run, &mut scratch, &mut buffer, read)
        .unwrap();
    // The small plaintext alone would miss a dropped second key switch.
    assert_eq!(
        nested.output,
        Ciphertext {
            digest: seeded::digest(
                "f4d9cb54b9fa5fc97b45e68472ba910ea16b838b1a48757269ec29113d0ee5bf"
            ),
            commitment: seeded::digest(
                "0e99bc19dfd7c200ef237884c785484743661cdc758cb1b20c56cb2a1beb7682"
            ),
        }
    );
    hashes.inspect(&buffer, &mut work).unwrap();
    decode(
        &ring.import_coeffs(&work[..w]).unwrap(),
        &fixtures::modulus(65537),
        &mut values,
        &mut vec![0; decode_words(ring).unwrap()],
    )
    .unwrap();
    assert_eq!(values[0], 16);
}

fn read_substitute<'a>(
    inputs: &'a [Vec<u8>],
    product: &'a [u8],
) -> impl Fn(usize, &mut [u8]) -> Result<usize, Error> + 'a {
    move |i, dst| {
        dst.copy_from_slice(if i == 0 { product } else { &inputs[i] });
        Ok(dst.len())
    }
}
