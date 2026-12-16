# 5. Changing Plico

We replace the last division in the opening with a faster one. We encrypt 2 and 3, multiply
them and open the result. We get 6. The old division gave 6 too. Can we take the change?

The two divisions might disagree only very close to a rounding boundary. An encryption that
opens comfortably to 6 is an unlikely place to find out.

## Two neighbouring integers

Call the coefficient the committee recovered `u`. It lies between 0 and `Q − 1`. To decode it,
multiply it by the plaintext modulus `t`, divide by `Q` and round to the nearest integer.
If the answer is `t`, it stands for zero.

Take `Q = 17` and `t = 7`. In [chapter 3](03-one-computation.md) we recovered 15. The fraction
is `105/17`, which rounds to 6. Renumbering the members gave us 12. That makes the fraction
`84/17`, which rounds to 5.

Now try two neighbours. At `u = 8` the fraction is `56/17`, a little less than 3½. At `u = 9`
it is `63/17`, a little more. We want 3 and 4. Since `Q` is odd there is no tie. Adding
`(Q − 1)/2`, here 8, to the numerator and rounding down does exactly what we want.

```rust
let (q, t) = (17, 7);
let decode = |u| ((t * u + (q - 1) / 2) / q) % t;
assert_eq!(decode(8), 3);
assert_eq!(decode(9), 4);
assert_eq!(decode(12), 5);
assert_eq!(decode(15), 6);
assert_eq!(decode(16), 0);
```

The last line checks a different boundary. `112/17` rounds to 7, which has to come back as 0.

## The same check at full size

Take the six primes of `secure-16384` and `t = 65,537`. We need no large numbers to see what
should happen at `u = (Q − 1)/2`. Write the fraction this way:

```text
t × u / Q = t/2 − t/(2Q)
          = 32768½ − a small positive amount
```

The answer is **32768**. In the [arithmetic check that prompted this design][midpoint], the
scaler in the `fhe.rs` fork followed by the secret-shared decoder's final reductions gave
**32769**. The check supplied `u` directly. It did not find an honestly encrypted message
that reaches this value, or a proof that fails.

Now we can say what a test of the new division should compare it with. The reference is the
integer equation in the circuit. Comparing with the old division alone would require us to
repeat its answer at the very point where we want to change it.

## What it costs

The simplest independent check uses integers big enough to hold the whole numerator. There is
no reason to pay that price for every coefficient in the running program. There is a good
reason to pay it in a test: the fast path and the test then have different ways of going wrong.

There is a similar trap in timing the change. The proof in [chapter 4](04-what-a-proof-says.md)
opens 50 coefficients. A full opening decodes 16,384. Replacing the second job with the first
would look like a considerable speedup. To measure a faster division, give both versions the
same job, check the answers, and report how much time and temporary storage each used.

## Read the code

- [Interfold: the integer division that C7 checks][decode].
- [The fork: the scaler][scaler] and [the reductions after scaling][reductions].
- [Plico: the proposed independent reference][oracle] and [what a timing comparison must include][baseline].

[midpoint]: https://github.com/theinterfold/plico/issues/13
[decode]: https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/circuits/lib/src/core/threshold/decrypted_shares_aggregation_wide.nr#L181-L198
[scaler]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/src/rns/scaler.rs#L316-L418
[reductions]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/trbfv/ss/decryption.rs#L239-L276
[oracle]: https://github.com/theinterfold/plico/issues/5
[baseline]: https://github.com/theinterfold/plico/issues/6
