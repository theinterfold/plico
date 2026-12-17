# Changing Plico

Before changing an arithmetic operation, pick a small example that exercises the rule
you might break. Work out the answer by hand. Use it as the first test of the change.

## What a round trip can miss

Suppose you want to speed up polynomial multiplication. Take polynomials with eight
coefficients, from the constant term up to the coefficient of `X⁷`. Work modulo 17
with the rule `X⁸ + 1 = 0`. The first power that wraps back to the constant term
is `X⁸`, so choose two inputs whose product reaches it:

**`X⁷ · X = X⁸ = −1`**, represented by **16** modulo 17.

One way to multiply is to evaluate both polynomials at the same eight points, multiply
the values at each point, then recover the coefficients by interpolation. The first
step is a transform. Interpolation is its inverse.

Try `2⁰` through `2⁷` modulo 17. The points are distinct, so the eight values
determine any polynomial of degree at most seven. Both inputs survive a round trip.
Now look at the product at each point:

```rust
for a in [1_u64, 2, 4, 8, 16, 15, 13, 9] {
    assert_eq!(a.pow(7) * a % 17, 1);
}
```

Interpolation sees eight ones and returns the constant **1**. The points satisfy
`a⁸ = 1`, so multiplication wraps with the wrong sign. The round trip never exercised
that rule: neither input on its own contains `X⁸`.

## Checking the product

In `tests/oracle/arithmetic.py`, `test_negacyclic_wrap` reproduces both round trips and
the wrong product. It gets the expected answer by multiplying over the integers and
dividing by `X⁸ + 1`. The remainder is `−1` regardless of which points the transform uses.

Run the checks from the workspace root:

```sh
python3 -IBS tests/oracle/arithmetic.py -v
```

When you test a new implementation, multiply the same inputs through its public
interface. With the constant term first, the result must be `[16, 0, 0, 0, 0, 0, 0, 0]`.
That assertion catches the sign error even if every round trip passes.

## When a coefficient carries

The oracle can multiply two long polynomials by packing each into an integer, one
128-bit digit per coefficient. For signed inputs it first subtracts each polynomial's
smallest coefficient from all its coefficients. It undoes both shifts after multiplication.

Try `[m, −m]` and `[−m, m]` with `m = 2⁶³`. After shifting, the polynomials are `2⁶⁴`
and `2⁶⁴X`. Their product is `2¹²⁸X`. In the packed integer, that coefficient spills
into the digit for `X²`, changing the answer. `test_signed_dense_carry` checks that
the oracle rejects this input before multiplying.
