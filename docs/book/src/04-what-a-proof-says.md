# 4. What a proof says

Suppose the program multiplied encryptions of 1 and 6. It did the multiplication correctly.
The committee opened the result correctly. Both proofs check. Where should somebody have
noticed that the senders put in 2 and 3?

At the check on the **inputs**. Nobody needs to learn the two numbers to do that check.

## Following the inputs

Interfold's program builds a tree with one leaf for each published input, in order. The root
is a commitment to that list. The application has a root of its own, made as it accepted the
inputs. The two roots have to agree.

Each side of that comparison has a job. If the person running the program could supply the
root separately from the ciphertexts, they could supply the right root and multiply the wrong
pair. If the application accepted any root the program proved, the program could faithfully
report that it multiplied the wrong pair.

In the reference design the OpenVM guest derives the leaves from the ciphertexts it reads.
The proof covers the root it computed. The application checks that root against the one it
expected. That last comparison is the one that catches the substitution.

## Following the key and the answer

There are similar comparisons on either side of the multiplication. These are the checks
that the [first Plico proof experiment][plan] has to exercise.

| Step | What has to agree |
|---|---|
| Making the key | A dealer uses the same secret for its key rows and the shares it deals. The encryption and relinearization keys use the same 14 dealers in the same order. |
| Encrypting | The sender checks the commitment to both keys together. The encryption proof uses row zero of that encryption key. |
| Multiplying | The program uses the relinearization key from that same checked pair, and the inputs the application accepted. |
| Opening | The members open the program's output. The ten shares that passed verification are the ten the aggregator combines, with the same coordinates. |

Why check both keys if the sender only uses one row? Somebody could leave that row alone
and substitute a different relinearization key. A check on the row would still pass.

## What the prover keeps

A **statement** is the claim a verifier checks. A **witness** supplies the values the prover
needs to establish it. To prove a decryption share, a member needs its private key share, its
share of the noise and, among other things, the quotients from [chapter 2](02-the-arithmetic.md).
The member can prove the relation without publishing those values.

There is a useful distinction when a check fails. A signed proof that fails verification is
evidence about the signer. A valid proof attached to the wrong bytes does not make the proof
itself invalid. A verifier that could not run tells us nothing about the signer. Ciphernode V2
keeps the three outcomes apart.

## What it costs

One way to keep the last proof small is to open only part of the polynomial. Interfold calls
the proof of a member's share **C6** and the proof that combines the shares **C7**. In the
reference ℓ-BFV path C7 checks 50 coefficients in ascending order. For our product we expect
6 followed by 49 zeros.

What about coefficient 50, the fifty-first? The Rust code preparing the witness refuses a
nonzero plaintext there. A verifier sees the proof, not a record of which Rust function the
prover ran. The 50 checked coefficients alone cannot tell it that the rest are zero.

## Read the code

- [Interfold: how the key rows are tied to the dealers][dkg] and [how the guest reads the inputs][guest].
- [Interfold: the receipt and the application's root check][receipt].
- [Ciphernode V2: a failed proof, a failed binding or a verifier error][verdict].
- [Interfold: the prefix length][size], [the witness builder's check][tail] and [the circuit's loop][c7].

[plan]: https://github.com/theinterfold/plico/issues/24
[dkg]: https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/docs/architecture/dkg.md#L387-L419
[guest]: https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/program/compute-provider/src/secure_process.rs#L7-L19
[receipt]: https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/docs/architecture/encrypted-computation.md#L50-L68
[verdict]: https://github.com/theinterfold/ciphernode/blob/734f2513f4d1b55ac4bed1daf0422f94499b5255/crates/ciphernode/jobs/src/proofs.rs#L167-L206
[size]: https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/zk/config/src/constants.rs#L8-L9
[tail]: https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/zk/witness/src/threshold/decrypted_shares_aggregation.rs#L78-L94
[c7]: https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/circuits/lib/src/core/threshold/decrypted_shares_aggregation_wide.nr#L80-L121
