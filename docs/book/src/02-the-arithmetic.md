# 2. The arithmetic

The numbers 16 and −1 are the same number modulo 17. They differ by a multiple of 17.

They are different numbers modulo 13. The first gives 3 and the second gives 12.

Suppose all we kept was the remainder 16. Which of the two answers should a change of modulus
give us? We cannot tell until we know which integer the caller meant.

## What a multiplication loses

BFV works with polynomials. For the next few lines we give ourselves room for four
coefficients, those of 1, X, X² and X³. When we reach X⁴ we replace it with −1. We also take
each coefficient modulo 17. These are the two rules of our small ring.

Multiply two polynomials. We have chosen their coefficients to show both rules at work.
They are not encryptions.

```text
(2 + 7X³)(3 + X) = 6 + 2X + 21X³ + 7X⁴
                 = −1 + 2X + 21X³          after replacing X⁴ with −1
                 = 16 + 2X +  4X³          modulo 17
```

The 7 at degree four came back at degree zero with its sign changed. This is why the product
is called *negacyclic*. The 21 at degree three became 4. We lost one multiple of 17 there.

The last line is enough for the next operation in the ring. Now suppose we have to show how
we got the 4. The equation used in an opening proof has the following sign convention:

```text
result = integer expression + modulus × r
     4 =                 21 +      17 × (−1)
```

The prover needs the signed quotient `r`. The 4 alone cannot tell it whether the expression
was 4, 21 or 38. Keeping the integer product until we have derived the quotient saves doing
the multiplication again.

```rust
let degree_three = 7 * 3;
let result = 4;
let r = (result - degree_three) / 17;
assert_eq!(r, -1);
assert_eq!(result, degree_three + 17 * r);
```

## Which integer to carry over

Return to the constant coefficient. A **canonical** representative is in `0…16`. A **centered**
one is in `−8…8`. Both ranges contain exactly one representative of each remainder. To change
the modulus, take the representative first and reduce it second.

```rust
let canonical: i32 = 16;
let centered = if canonical > 8 { canonical - 17 } else { canonical };
assert_eq!(canonical.rem_euclid(13), 3);
assert_eq!(centered.rem_euclid(13), 12);
```

This is the rule written for a reader with a pencil. On a secret coefficient the implementation
also has to take care that the choice of representative does not reveal which half it was in.

## What it costs

In Interfold's `secure-16384` parameters there are 16,384 coefficients. The threshold ciphertext
modulus, called `Q`, is the product of six primes. It takes 313 bits to write down. We keep
the remainder of a coefficient under each prime. The six remainders together tell us the
coefficient modulo `Q`. This is a **residue number system**, or RNS.

One row of remainders under one prime is called a **limb**. At eight bytes per remainder a
polynomial takes `6 × 16,384 × 8 = 786,432` bytes, or 768 KiB, before any work space. A second
copy costs as much as the first.

Addition and multiplication modulo `Q` can proceed one limb at a time. Choosing the centered
representative modulo `Q` generally needs all six. Centering each remainder separately answers
six different questions. That distinction matters when we [multiply two ciphertexts](03-one-computation.md).

## Read the code

- [Interfold: the six primes and the separate parameters used to send shares][parameters].
- [Interfold: folding the high coefficients and checking the fold by long division][fold].
- [Interfold: the signed quotient in a decryption share][quotient].

[parameters]: https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/bfv/params/src/constants.rs#L109-L139
[fold]: https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/zk/witness/src/negacyclic.rs#L136-L177
[quotient]: https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/zk/witness/src/threshold/share_decryption.rs#L161-L185
