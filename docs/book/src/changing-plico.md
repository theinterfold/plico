# Changing Plico

Start with a failing test. Derive a small example by hand and check the public result.
If the last step hides a mistake, test the intermediate value too.

## What a round trip can miss

Modulo 17 with `X⁸ + 1 = 0`, the first power that wraps gives a test:
**`X⁷ · X = X⁸ = −1 ≡ 16`**.

The eight points `2⁰, …, 2⁷` are distinct modulo 17, so interpolation recovers
each input from its evaluations. At every point `a`, however, `a⁷·a = a⁸ ≡ 1`.
Interpolating the product returns **1**.

## Checking the product

Multiply each point by 3. Now `(3a)⁸ = 3⁸·a⁸ ≡ 16` modulo 17.

```rust
for a in [1_u64, 2, 4, 8, 16, 15, 13, 9] {
    assert_eq!(a.pow(7) * a % 17, 1);
    let b = 3 * a % 17;
    assert_eq!(b.pow(7) * b % 17, 16);
}
```

With `let b = a;`, the second assertion fails under `mdbook test docs/book`.
For a polynomial multiplier, check all eight coefficients, constant term first:
**`[16, 0, 0, 0, 0, 0, 0, 0]`**.

### Following one product through the transform

The [product test][product] also multiplies `2 + 3X⁷` by `4 + 5X`. Only `15X⁸`
wraps. It contributes `−15` to the constant term, so `8 − 15 ≡ 10` modulo 17.
The answer is **`10 + 10X + 12X⁷`**.

The number-theoretic transform (NTT) evaluates both polynomials at the same eight
points. With root `ψ = 3`, [`into_ntt`][ntt] puts the odd powers of `ψ` in this order:

```rust
let points = [3_u64, 14, 5, 12, 10, 7, 11, 6];
for x in points {
    let a = (2 + 3 * x.pow(7)) % 17;
    let b = (4 + 5 * x) % 17;
    assert_eq!(a * b % 17, (10 + 10 * x + 12 * x.pow(7)) % 17);
}
```

In the first slot, `X = 3` gives `a = 1` and `b = 2`. `try_mul_assign` stores `2`
there. `into_coeffs` interpolates all eight products, including the factor
`8⁻¹ ≡ 15`, and leaves `[10, 10, 0, 0, 0, 0, 0, 12]` in the left buffer.

Cubing the root moves `10` from slot four to slot zero. Both orders work for
multiplication if the operands agree. [Mixing orders][order] pairs values at
different points, so Plico rejects it before writing.

For two moduli, supply two roots. `Ring::residue_count()` is 16 and
`Ring::byte_len()` is 128 for each polynomial. `NegacyclicNtt::new` needs one
separate table of the same size, shared by both directions and both operands.

### Following the buffers through a failure

For the two-modulus example, each worker needs two 128-byte operands. The
workers can share the 128-byte table. With four workers that’s **1,152 bytes**
of table and operand payload. Count input copies, conversions and retained
outputs separately. This calculation gives no estimate of peak process memory.

Ordinary imports leave the caller responsible for cleanup. For a temporary
product, pass two disjoint buffers to [`with_temporary_product`][temporary].
Try [shortening either by one word][capacity]: both stay untouched. With enough
space, `fill` receives two zeroed 16-word slices. Plico clears the right buffer
after pointwise multiplication and lends the result in the left to `consume`.

The [failure test][clear] uses small public residues that each fit in one byte.
Inside `consume`, it calls `with_temporary_bytes` and stops after byte 15 of 16.
The test checks that all 19 conversion bytes and both full operand buffers
are zero, including unused space. The caller’s output still holds its original
pattern because the test copies into it only after conversion succeeds.
Try writing directly to the output to see that check fail.

For a correction at `q` or `2q`, Plico subtracts the bound and selects the
original word on borrow. Review the generated instructions for the target.
Matching coefficients and operation counts alone cannot establish
constant-time execution.

## What a final correction can hide

### Barrett: check the stored reciprocal

`Modulus::new` stores `μ = ⌊2¹²⁸/q⌋` so Barrett’s quotient estimate is exact for
power-of-two moduli. Using `2¹²⁸ − 1` as the numerator also keeps the remainder in
`[0, 2q)` before correction for both Barrett and generalized Shoup.

At `q = 8`, check `μ` directly. Both choices give `reduce(8) = 0`:

| Numerator | Stored `μ` | `k = ⌊8μ/2¹²⁸⌋` | `8 − 8k` | Result |
|---|---|---|---|---|
| `2¹²⁸` | `2¹²⁵` | 1 | 0 | 0 |
| `2¹²⁸ − 1` | `2¹²⁵ − 1` | 0 | 8 | 0 |

### Generalized Shoup: check the remainder bound

`Residue::try_mul` reuses `μ`. For `0 ≤ a,b < q < 2⁶²`, check **`0 ≤ r < 2q`**
before correction. This guarantees at most one subtraction.

```text
s = ⌊b·μ / 2⁶⁴⌋
k = ⌊a·s / 2⁶⁴⌋
r = a·b − k·q
```

For `4 · 3 mod 6`, `3μ = 2¹²⁷ − 2`, so `s = 2⁶³ − 1`. The estimate `k = 1`
is one below the exact quotient. It leaves `r = 12 − 6 = 6`. Subtracting 6 gives **0**.

Plico sets both shifts to 64 bits in Eq. (2) of
[Exploring Generalization of Shoup Modular Multiplier][shoup]
by Mazonka, Thari Moopan and Maniatakos (GLSVLSI 2024).

[shoup]: https://doi.org/10.1145/3649476.3660374
[product]: https://github.com/theinterfold/plico/blob/main/crates/math/src/rns/tests/poly.rs#L359-L389
[ntt]: https://github.com/theinterfold/plico/blob/main/crates/math/src/rns/poly/ntt.rs#L95-L157
[order]: https://github.com/theinterfold/plico/blob/main/crates/math/src/rns/tests/poly.rs#L425-L458
[temporary]: https://github.com/theinterfold/plico/blob/main/crates/math/src/rns/poly/ntt.rs#L57-L92
[capacity]: https://github.com/theinterfold/plico/blob/main/crates/math/src/rns/tests/poly.rs#L741-L794
[clear]: https://github.com/theinterfold/plico/blob/main/crates/math/src/rns/tests/poly.rs#L796-L891
