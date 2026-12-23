# Changing Plico

Start with a failing test. Derive a small example by hand and check the public result.
If the last step hides a mistake, test the intermediate value too.
From the repository root, `bash qualify exact` runs the Rust checks in
debug and release. To follow the first example, run
`bash qualify exact poly.multiplication_wraps`.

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

The [product test][poly] also multiplies `2 + 3X⁷` by `4 + 5X`. Only `15X⁸`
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
multiplication if the operands agree. [Mixing orders][poly] pairs values at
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
product, pass two disjoint buffers to [`with_temporary_product`][ntt].
Try [shortening either by one word][poly]: both stay untouched. With enough
space, `fill` receives two zeroed 16-word slices. Plico clears the right buffer
after pointwise multiplication and lends the result in the left to `consume`.

The [failure test][poly] uses small public residues that each fit in one byte.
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

## What a residue can hide

### Choosing a representative

The residue 16 modulo 17 could mean **16** or **−1**. Copying it into a
shared limb tells you nothing about which integer the caller chose. Add a
limb modulo 13: the [two projections][projection] must give **3** and **12**.

For odd `Q`, let `b=(Q−1)/2`. To select the centered integer, take
`(x+b) mod Q` in `[0,Q)` and subtract `b`. For `Q=17`, 8 stays 8, while
9 becomes `0−8=−8`. `Projection` computes the shift in the source limbs
and subtracts it in each destination. It never has to divide by two in
the destination, which could be even.

Try `Q=7·11·13=1001` with destination 8. The shift is `500 mod 8 = 4`.
Reducing first gives `1001 mod 8 = 1`, which halves to zero. That changes
even the projection of zero. With destination 10 both calculations give
zero, so the mistake goes undetected. Run `bash qualify mutate projection.half`
to check the example.

### Rounding across the last threshold

For `Q=17` and `t=5`, the last threshold is `4.5·17/5=15.3`. Just below it
the answer is 4. Just above it the nearest integer is 5, which wraps to 0.
Try removing `+ 8` to see why [truncation fails][decode].

```rust
let decode = |u: u64| ((5 * u + 8) / 17) % 5;
assert_eq!([decode(15), decode(16)], [4, 0]);
```

In general, `r=center_Q(tu)` has magnitude less than half of `Q`.
The nearest integer is therefore `(tu−r)/Q`. When `Q` is invertible
modulo `t`, `decode` can compute this as `−r·Q⁻¹ mod t`. This checks
the rounding rule for a given phase. Recovering a message also requires
an adequate noise budget.

At full size, `bash qualify exact decode.midpoint` checks the same [five
phases][fixture] as the browser and guest. With `t=65537`, the two integers
on either side of `Q/2` must decode to **32768** and **32769**. Run
`bash qualify mutate decode.midpoint` to see the test catch a canonical
lift substituted for the centered one in a temporary copy.

### Keeping a signed product

Multiply two length-eight arrays filled with 1 and 2. At `X⁷` all eight
products add, so the coefficient is **16**. Its centered residue modulo 17
is **−1**. Both `x=16` and `x=−1` give this residue, but the witness
`−1=x+17r` requires `r=−1` in the first case and `r=0` in the second.

With input magnitudes bounded by `A,B`, each coefficient has magnitude
at most `nAB`, including terms that wrap with a minus sign. An auxiliary
product `P > 2nAB` distinguishes the entire interval. The [boundary
test][bounded] reaches both `824` and `−824` with `P=1649`. Increasing
either bound makes that window too small.

For a signed `i128`, even the largest magnitude is at most `2¹²⁷`.
Rounding the Barrett reciprocal down therefore changes the estimated
quotient by less than `1/2` before flooring. The remainder is below
`3q/2`. For odd `q`, subtract `q` once if it exceeds `⌊q/2⌋`, then
restore the sign. At `q=65` and `x=2¹²⁷−33`, the [test][bounded]
checks that the remainder `95` becomes **30**.

### Sizing the middle component

For two pairs `(a₀,a₁)` and `(b₀,b₁)`, the middle component is
`a₀b₁+a₁b₀`. Fill all four polynomials with `M=(Q−1)/2`.
At `Xⁿ⁻¹` the middle coefficient reaches **`2nM²`**. A check using
only the outer components would miss half the range.

Here we need the rounded value `h=round(tX/Q)` of a signed coefficient `X`.
Rounding adds at most half a unit, so
`2|h| ≤ 4tnM²/Q + 1 = tn(Q−2+1/Q)+1 < tnQ`.
The [tensor test][tensor] uses a 313-bit `Q`, `n=16384` and `t=65537`.
Twice the largest rounded magnitude needs 343 bits. Five primes below
`2⁶²` give fewer than `2³¹⁰` possibilities. The six chosen 60-bit primes
give at least `2³⁵⁴`. Only the temporary calculation uses them. The
published key and all three result polynomials stay in the original basis.

To count the bytes in one such polynomial, multiply `16,384` coefficients
by six residues and eight bytes per `u64`: **768 KiB**. Packing the same
residues at 53 bits each takes **636 KiB** before framing. Run
`bash qualify diff "$V1" keys` to compare the [encoded key sizes][sizes].

## What a label can change

### Sharing a signed coefficient

A sampled `−1` has residues 16 and 96 modulo 17 and 97. Both come from
**one** integer. The [sampling test][sampling] checks the integer even
when its magnitude needs 289 bits. For a sharing polynomial, that integer
supplies the constant. Every other coefficient needs an independent
uniform draw in each field. All recipients in a field see evaluations
of the same polynomial.

For a mask modulo `q`, multiply a uniform 64-bit word by `q`. Keep the
high word if the low word is at least `t=2⁶⁴ mod q`. The [cutoff test][sharing]
forces low words `t−1` and `t` for each prime. Exactly one retry must occur.

For example `f(x)=5+3x` gives `f(2)=11`, `f(5)=20 ≡ 3 mod 17`.
If these are the two responders, the slope is `(3−11)/(5−2) ≡ 3`,
so the constant is **5**. Renumbering them to 1 and 2 gives
`2·11−3 ≡ 2`. Keep the original coordinates when someone is absent.

The [Small tests][sharing] use degree nine and coordinates `1…19`.
If row zero goes to coordinate 8, label it with member ID 7. A responder
with ID 7 still contributes at `x=8`, regardless of arrival order. Try
`bash qualify exact sharing.permuted_deal` to follow a rotated deal.

During Horner evaluation every partial sum is at most
`(q−1)(1+19+…+19⁹)`. This needs 91 bits at the largest admitted prime,
so one `u128` reduction at the end suffices. Keep the same 19 members
but require all of them to respond: degree 18 would need 129 bits.
Recovery for Small computes ten weights per limb after verification
selects the responders.

### What a proof says about one encrypted share

Dealer 5 sends member 17 the last of **six threshold rows** for one noise
slot. Its label retains recipient 17 and limb 5. The dealer keeps its own
share locally. Encrypting the row gives **two ciphertext components**, each
with **two transport limbs**. All four products use the same ternary `u`.
The next row needs fresh `u` and fresh errors.

In the [eight-coefficient test][encryption] the first message coefficient is
`m=4`. Let `Q` be the product of the transport primes and `t` the transport
plaintext modulus. Dividing `(Q mod t)·m` by `t` gives carry `z=1` and
remainder `k1`. For the first prime `q`, choose `k0` so `k0·t ≡ −1 mod q`.
The constant term of `pk0·u` is `1+9−5−2=3` after wrapping. Add error 20:

```rust
let q = 18_014_398_510_661_633_i128;
let t = 4_503_599_637_200_897_i128;
let scaled = (q * 18_014_398_511_382_529 % t) * 4;
let (z, k1) = (scaled / t, scaled % t);
assert_eq!((z, k1), (1, 1_205_649_756_520_483));
let k0 = 1_520_638_158_375_659;
assert_eq!((k0 * t + 1) % q, 0);
let x = 3 + 20 + k0 * k1;
let r = -101_771_759_091_280;
assert_eq!(x + q * r, -598_736_920);
assert_eq!(x % q, 18_014_397_911_924_713);
```

Changing `r` by one leaves the residue unchanged and breaks the integer
equation. Changing `z` alone breaks `k1 + t·z = (Q mod t)·m`. The second
component has no message term: here `10−20=−10`, so its quotient is zero.
Run `bash qualify exact encryption` to check both limbs and both mistakes.

At full size, the [commitment replay][c3] checks the recipient’s key in
component and limb order, with centered coefficients in descending powers.
During dealing, the share root binds `(17, 5)` to eight chunks of 2,048
coefficients each. Chunk zero runs from `X²⁰⁴⁷` down to the constant.
If the dealer later picks member 16’s row and labels it 17, the root
no longer matches. Computing both roots after picking the row would miss
that mistake.

The application must also check the dealer, key owner, role and slot.
The circuit separately commits to the two ciphertext components and then
to their pair. The replay runs no proof.

### Replaying a row or an opening

`bash qualify exact rows` checks the stored digests and commitments against
independent anchors. To replay all twelve [public rows][rows] against a
[pinned checkout][qualification], run `bash qualify diff "$V1" rows`.
The replay requires `git status --porcelain` to succeed and report no changes.

For CRS row zero, start ChaCha8 with the CRS seed. Hash its first 32
output bytes with SHA-256 and use that digest to seed the row’s ChaCha8
stream. Fill the evaluation slots in limb order.
At slot 1748 of the first limb a rejected word consumes a draw and
leaves the slot open. Invert at the agreed points. To check the V1
commitment, reverse the coefficients in each limb, center them and
commit the ordered limbs with width 53 in the `DS_PK_AGGREGATION` domain.
Cubing the root changes which point each slot represents; permuting
the slots to match the points restores the original commitment.

A matching row permits a compatibility check. Generating a new deal
requires separate authorization. After publication, a dealer must resend
the saved bytes on retry. For an opening, reload and authenticate the exact
share for the slot. A cleared buffer has the same residues as a zero share.
Reserve the slot and its authorized target together before starting workers.
If a worker fails, the [owner is consumed][sampling] and the reservation remains.
Replay an already saved result byte for byte. Stop if the application
cannot establish what happened.

[shoup]: https://doi.org/10.1145/3649476.3660374
[poly]: https://github.com/theinterfold/plico/blob/main/crates/math/src/rns/tests/poly.rs
[ntt]: https://github.com/theinterfold/plico/blob/main/crates/math/src/rns/poly/ntt.rs
[projection]: https://github.com/theinterfold/plico/blob/main/crates/math/src/rns/tests/projection.rs
[decode]: https://github.com/theinterfold/plico/blob/main/crates/bfv/src/tests/decode.rs
[fixture]: https://github.com/theinterfold/plico/blob/main/crates/bfv/src/tests/profile.rs
[bounded]: https://github.com/theinterfold/plico/blob/main/crates/math/src/rns/tests/product.rs
[tensor]: https://github.com/theinterfold/plico/blob/main/crates/bfv/src/tests/tensor.rs
[rows]: https://github.com/theinterfold/plico/blob/main/qualification/replay.rs
[qualification]: https://github.com/theinterfold/plico/blob/main/docs/qualification/arithmetic.md#reproduce-the-checks
[sizes]: https://github.com/theinterfold/plico/blob/main/docs/qualification/arithmetic.md#key-sizes
[sampling]: https://github.com/theinterfold/plico/blob/main/crates/bfv/src/tests/sampling.rs
[sharing]: https://github.com/theinterfold/plico/blob/main/crates/bfv/src/tests/sharing.rs
[encryption]: https://github.com/theinterfold/plico/blob/main/crates/bfv/src/tests/encryption.rs
[c3]: https://github.com/theinterfold/plico/blob/main/docs/qualification/arithmetic.md#share-encryption
