# 1. The problem

Two people send in a number each. One sends 2 and the other sends 3. They want the product
published and the two numbers kept private, so they encrypt the numbers before sending them.

The answer comes back: 6.

It is the right answer. It is also the answer to 1 times 6. And anybody who has the public key
can encrypt 6 without doing a multiplication at all. Even a proof that the committee decrypted
the answer correctly leaves us with a question. Who chose the ciphertext that it decrypted?

This book follows those two numbers through the design of Plico. We know the numbers so that
we can check the work as we go. The party doing the multiplication sees only their encryptions.
The code at the end of each chapter is the reference we started from. The examples are small
enough to work by hand. They do not constitute a run of the protocol.

## Three jobs

First we need a way to multiply two ciphertexts. A **ciphertext** is the encrypted form of a
message, the **plaintext**. In BFV somebody with the public keys can multiply the ciphertexts
and get a ciphertext of the product. This is what *homomorphic* means here. The first design
for Plico uses a variant called ℓ-BFV. We will meet its second public key in chapter 3.

Next we have to decide who can open the result. Giving the secret key to one person would let
that person open the inputs too. Instead a committee makes a public key together. Each member
holds a share of the secret key. Enough members can open the result together, even if some
members are missing. This is the *threshold*.

Finally a reader who holds no share at all must be able to check the work. The reader needs to
know which key the senders used, which inputs the program multiplied, and which ciphertext the
committee opened. Each check has to start where the last one left off.

## Where Plico ends

Take the public key. An application reads a commitment to it from the chain. A commitment is a
short value that binds the publisher to a particular key. The application gets the much larger
key from elsewhere. How does it know that it has the right one?

There are two questions here. **Which commitment did the chain accept for this request?**
Interfold answers that one. **Does this key give that commitment?** Plico can answer that one
given the key, the parameters and the expected commitment.

The [proposed division of work][design] follows the same rule throughout:

- **`plico-math`** works on numbers and polynomials. It knows what a remainder is.
- **`plico-bfv`** knows which arithmetic the scheme requires, which values have to stay secret,
  and what evidence a particular operation must leave behind.
- **Interfold** knows the request. It chooses the work, keeps what a node needs after a restart,
  and runs the circuits, provers and verifiers.

If the sender obtains both the key and its supposed commitment from the same untrusted party,
the arithmetic can be perfect and the sender can still encrypt to the wrong key.

## What it costs

A threshold moves the trust we place in one key holder to a group. Enough members acting
together can still open an input. And the published answer can itself give an input away. In
our example the sender who knows 2 can divide 6 by 2 and learn 3. No choice of encryption
prevents that. The application has to decide whether it ought to publish the product.

The next difficulty is smaller. One of the operations in a multiplication throws away a number
that the proof needs. [Chapter 2](02-the-arithmetic.md) finds it.

## Read the code

- [Interfold: checking the key against the expected commitment][key].
- [Interfold: what the program and the scheme verifier each have to check][computation].

[design]: https://github.com/theinterfold/plico/issues/1
[key]: https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/bfv/client/src/lbfv_key_envelope.rs#L131-L155
[computation]: https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/docs/architecture/encrypted-computation.md#L50-L68
