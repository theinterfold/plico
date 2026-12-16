# 3. One computation

The two senders have gone home. The program has finished the multiplication. The committee
member who was first to volunteer to open the result has gone offline.

Does anybody have to start again? That depends on a choice the committee made before either
sender arrived.

## Who can open the result

The first design uses Interfold's **Small** committee. It has three numbers.

| Number | Small | What it counts |
|---|---:|---|
| N | 19 | Members of the original committee |
| H | 14 | Dealers whose contributions make up the published key |
| T + 1 | 10 | Valid shares needed to open the result |

A **dealer** picks a secret of its own. It gives each member a different share of that secret.
The 14 accepted dealers form the **roster**. Each roster member adds the shares it received
from those 14 dealers. It now has a share of the sum of their secrets. Nobody has had to form
the sum itself.

The dealers also share a random value to hide the contribution of the key share when a member
opens a ciphertext. This value is called *smudging noise*. The dealers can share it before the
ciphertext exists. They need a fresh one for each opening.

## From two inputs to one output

The committee publishes two keys together. The senders use the first row of the public
encryption key. The program will need the other key, the **relinearization key**, once.

Each sender puts a number in the constant coefficient of a polynomial and leaves the other
coefficients zero. The first encrypts 2 and the second encrypts 3. Each gets back a pair of
polynomials. Call the pairs `(a, b)` and `(c, d)`.

The first step of the multiplication gives three polynomials:

```text
              ac,   ad + bc,   bd
```

To see where the third one comes from, write the secret key as `s` and multiply
`(a + bs)(c + ds)` on paper. The last term is `bd` times `s²`. The program does not know `s`.
It can still compute all three coefficients of this expression.

BFV has to bring the product back to the scale of a fresh ciphertext. It does so by multiplying
by the plaintext modulus, dividing by the ciphertext modulus and rounding. The choice of
integer in [chapter 2](02-the-arithmetic.md) matters **before** the division. The program then
uses the relinearization key to turn the three components back into two. Now the committee
can open the output in just the form in which it could have opened an input.

## The missing member

Call the output pair `(c₀, c₁)`. A member with key share `sᵢ` and noise share `eᵢ` sends
`c₀ + c₁sᵢ + eᵢ`. Nothing in that expression depends on who else will send a share. If the
first ten shares to arrive include a bad one, the aggregator can verify another. Once it has
ten valid shares it can combine them, using the original coordinates of the members it chose.

Here is why the coordinates matter. Take one coefficient and a small sharing polynomial
`f(x) = 15 + 3x` modulo 17. Two points determine this line. Suppose member 2 is missing, so
we have `(1, 1)` and `(3, 7)`. The line rises by 6 over two steps. Going back one step from 1
gives us −2, or 15 modulo 17. We have recovered `f(0)`.

If we close up the gap and call the second point `(2, 7)`, the line rises by 6 in **one**
step. Going back one step now gives us −5, or 12 modulo 17.

```rust
// In arithmetic modulo 17, multiplying by 9 divides by 2: 2 × 9 = 1 modulo 17.
let (first, third) = (1_i32, 7_i32);
let slope = ((third - first) * 9).rem_euclid(17);
assert_eq!((first - slope).rem_euclid(17), 15);
assert_eq!((first - (third - first)).rem_euclid(17), 12);
```

Small uses a polynomial of degree nine instead of a line. In either case the aggregator
interpolates the **decryption shares**, not the key shares. One step remains: decoding.
With a plaintext modulus of 7 the 15 in our example decodes to 6. The 12 decodes to 5.
[Chapter 4](04-what-a-proof-says.md) asks how a reader can check the opening, and
[chapter 5](05-changing-plico.md) does the last division.

## What it costs

Four roster members can be missing if the other ten supply valid shares. This says nothing
about how quickly ten of them will answer. And the freedom to choose ten members late costs
work up front: the dealers have to share the smudging noise as well as their secrets.

## Read the code

- [Interfold: the three committee numbers][committee], [the noise shares][noise] and [the sender's key][row].
- [The fork: the multiplication][multiply], [the scale factor][scale], [relinearization][relin] and [one decryption share][share].
- [Ciphernode V2: choosing the valid shares in committee order][choose].

[committee]: https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/committee/src/lib.rs#L105-L128
[noise]: https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/bfv/threshold/src/gen_esi_sss.rs#L68-L95
[row]: https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/bfv/client/src/lbfv_key_envelope.rs#L223-L231
[multiply]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/bfv/ops/mod.rs#L259-L357
[scale]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/bfv/parameters.rs#L900-L920
[relin]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/lbfv/keys/relinearization_key.rs#L245-L292
[share]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/trbfv/ss/decryption.rs#L65-L110
[choose]: https://github.com/theinterfold/ciphernode/blob/734f2513f4d1b55ac4bed1daf0422f94499b5255/crates/protocol/src/decryption/mod.rs#L440-L513
