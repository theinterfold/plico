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

Try `2⁰` through `2⁷` modulo 17. These eight points are distinct, so the values
at those points determine a unique polynomial of degree at most seven. Both `X⁷`
and `X` survive a round trip.

The product reaches degree eight. At every point `a` we chose, `a⁸ = 1` modulo 17.
Interpolation sees eight ones and returns the constant **1**. The round trip never
tested what happens when a power wraps.

## Checking the product

We need eight points where the product is **16**. Since `3⁸ = 16` modulo 17,
multiplying each point by 3 gives us exactly that: `(3a)⁸ = 3⁸ · a⁸ = 16` modulo 17.

```rust
for a in [1_u64, 2, 4, 8, 16, 15, 13, 9] {
    assert_eq!(a.pow(7) * a % 17, 1);
    let b = 3 * a % 17;
    assert_eq!(b.pow(7) * b % 17, 16);
}
```

Run the example from the workspace root:

```sh
mdbook test docs/book
```

Replace `let b = 3 * a % 17;` with `let b = a;` and run it again. The second assertion
fails with `1` where it expected `16`.

When testing a multiplication routine, pass `X⁷` and `X` through its public interface.
With the constant term first, the result must be `[16, 0, 0, 0, 0, 0, 0, 0]` regardless
of how the routine chooses its evaluation points.
