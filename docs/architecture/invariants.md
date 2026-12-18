# Plico: invariants

Start with a failing test at the owner's boundary. Removing the check should make it fail
again. The [scalar tests] and [polynomial tests] cover A1–A3 for the implemented operations.
The [compile checks] distinguish coefficient and NTT operands in A4. Transform order remains open.

In CI, test invalid calls at compile time and check arithmetic against independent
calculations. Run tests in debug mode to catch intermediate overflow and in release
mode to check that invalid inputs still fail. Review bounds and secret lifetimes by hand.

Retire an entry when the code and tests express the rule and catch regressions. Update
references in the same change. Never reuse a retired ID. Keep derivations beside the code
that depends on them. Keep obligations that span owners here.

## Arithmetic

`plico-math` owns ring operations and their range checks. `plico-bfv` chooses the lift,
rounding rule and operand bounds required by each statement.

- **A1. One ring per polynomial.** Check the validated degree and ordered basis by value
  before combining operands. At degree 8, accept an independently restored `[17, 97]` and
  reject `[97, 17]` despite the matching shape. Reject `[17, 113]` before writing the first limb.
- **A2. External residues are canonical.** At import require `0 ≤ x < q` before constructing
  a residue. At `q = 17`, accept 16 and reject 17 and `2³²`. Compare all 64 bits of the
  modulus: 17 and `2³² + 17` disagree. Apply the same checks when importing a limb.
- **A3. Every intermediate fits.** Derive widths for products, sums and carries before
  narrowing. For each kernel width, check `(q−1)² mod q = 1` at the largest supported `q`.
  At `q = 4503599637200897`, truncating the product to 64 bits before reduction gives
  `96636764160000`. Dropping the carry between cross-products when reducing `17·(2⁶⁴+1)`
  modulo 17 leaves 17 after one subtraction.
- **A4. Transforms respect the ring and evaluation order.** Distinguish coefficients from
  evaluations by type. Compare the transform of `X` with the ordered evaluation points.
  At degree 8 require `X⁷ · X = −1`. A cyclic transform round-trips but gives `+1`.
- **A5. Conversion preserves the chosen integer.** Require the caller to choose canonical or
  centered projection. Extend `16 mod 17` to `[17, 13]` and drop the new limb. Both lifts
  return 16. Check the new limb directly: `16 mod 13 = 3`, but `−1 mod 13 = 12`.
- **A6. Rounding follows the exact equation.** In `plico-bfv`, check decoding of phase `u`
  for odd `Q` against the integer oracle `floor((t·u + (Q−1)/2)/Q) mod t`. At `Q = 17, t = 5`,
  phases 15 and 16 decode to 4 and 0. Truncation misses the wrap.
- **A7. Signed reconstruction is unique.** Each folded coefficient sums `n` products bounded
  by `AB`. Require auxiliary modulus product `P > 2nAB` for enforced input bounds `A, B`.
  At `n = 8`, set every `aᵢ = 1` and `bᵢ = 2`. The product has 16 at index 7, indistinguishable
  from `−1` modulo 17. Reject `P = 17` even for zero inputs under those bounds.

## Operations

- **A8. Public parameters determine the plan.** In both crates, compare kernel choice and
  scratch size for zero and maximal admissible inputs. Review the kernel for secret-dependent
  fallbacks that the plan cannot reveal. Only public factors may reach Shoup preparation.
- **A9. Witnesses satisfy the integer identity.** `plico-bfv` derives result and witness
  together. In `3 = 17 + 7·r`, change `r` from `−2` to `−1`. A check modulo 7 still passes.
- **A10. Canonical results are reproducible.** Fix inputs and labelled randomness. Reverse
  worker completion order. Compare `plico-bfv` public rows, bytes, statements and commitments
  against the same vectors on every target. Swapping labels alone must fail.
- **A11. Interpolation uses original coordinates.** `plico-bfv` looks up each selected
  party in the authenticated committee. Modulo 17, `f(x) = 5 + 3x` gives shares 11 and 3
  at coordinates 2 and 5. Renumber them 1 and 2 and `g(x) = 2 + 9x` reproduces both shares.
  Check the recovered constant against 5. The renumbered shares give 2.
- **A12. Every secret copy has an owner.** Each crate clears its temporaries on success,
  error and cancellation. Fail a worker late and check that scratch is cleared before
  reuse. Review conversion buffers, witness copies and partial sponge states too.

## Where checks meet

**Operand bounds (A3, A7, A9).** When BFV admits a larger operand, rederive the product
window in math and the signed quotient width in the BFV witness. Update the extremal
product and one-unit quotient tests together.

**Noise budget (A6, A9).** The [profile] must establish `2·(Z + t·N·B_sm) < Q` at each
admitted depth, where `Z` bounds scaled error and `N·B_sm` bounds aggregate smudging.
The [evaluator] enforces the corresponding limits. For sums of up to 5,000 fresh inputs
followed by products to depth 3, independently reject a 5,001st input, depth 4 and addition
after multiplication. Revisit the bound if the lift, sampler, roster or rounding changes.

**Seeded rows (A4, A10).** The [reference sampler][seed] fills evaluation slots directly.
Changing the root can permute them while round trips and products still pass. Match the
images of `X` one-to-one in math. In BFV, compare [rows and commitments][rows] from fixed
seeds. Repeat after any change to the [tables, order or inverse normalization][ntt] or to
how the sampler consumes random words.

**One deal (A9, A10).** The application authenticates contributions and verifies proofs.
Plico matches each dealer's public key and relinearization rows to the same C2a secret commitment.
Use the same `H` ordered contributions for PK, D0, D2 and both share sums. Reject a replaced
D2 document even if the party IDs match.

**One recipient (A10, A12).** The [key commitment][bindings] omits the owner. Plico checks
each C3 row's recipient and transport key against the C0 records frozen by the application.
Change only the recipient: Plico must reject the row before publication. For Small, Plico
can [reuse the checked key][reuse] across six secret rows and six noise rows. Give each
row independent coins and clear its private scratch.

**Authorized output (A9, A10).** At [admission], the application requires proof of plaintext
bounds on the same `k1` as the encryption proof. The guest recomputes the ordered root,
applies the pinned selection and rejects changed bytes on reread. The application checks
the receipt against the pinned program image, admitted set, count and all metadata affecting
selection or evaluation. Change only the image: the application must reject the receipt.

Before the application reserves a slot for [opening], Plico matches the canonical bytes, digest,
commitment, version, session, key, roster, domain, output position and execution limits to
the final authorization. Plico rejects missing authorization or limits outside the profile,
even for the same ciphertext.

**Complete output (A9, A10).** C6 checks the full share relation and C7 opens a prefix.
Neither proves a zero plaintext tail. For a complete result, Plico's evaluator checks the
[output width][width] before publication. The application must withhold authorization without
evidence for that bound. With 50 coefficients, accept `X²⁴ · X²⁵ = X⁴⁹` and reject
`X²⁵ · X²⁵ = X⁵⁰`: its first 50 coefficients are all zero.

**One noise slot (A10, A12).** Before private work, the application durably pairs slot and
target one-to-one per member and key. C4 key and noise commitments share a domain. Plico must
reject a change of role or slot even for identical values. Consume the noise owner before
C6 workers borrow it. A second use must fail to compile. Failure cannot free the reservation.

**Retries (A10, A12).** The application persists publications before sending and replays the
[exact bytes][retry]. Before a result exists, Plico rechecks bindings on any permitted
restore. Reject a new target for the slot and a new slot for the target.

**Late quorum (A11).** Count everyone able to recover a share for confidentiality, including
outsiders and expelled members. After verifying shares, the application selects exactly `T+1`
distinct, non-expelled roster members. Plico uses that exact subset for interpolation and
C7. Plico rejects any share outside it, including an outsider's valid share and an expelled
member's share with a previously valid C4 commitment.

[scalar tests]: ../../crates/math/src/rns/tests/rns.rs
[polynomial tests]: ../../crates/math/src/rns/tests/poly.rs
[compile checks]: ../../crates/math/src/rns/tests/forms.md
[profile]: https://github.com/theinterfold/plico/issues/28
[evaluator]: https://github.com/theinterfold/plico/issues/34
[seed]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/bfv/crp.rs#L59-L67
[rows]: https://github.com/theinterfold/plico/issues/16
[ntt]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/src/ntt/native.rs#L60-L157
[bindings]: https://github.com/theinterfold/plico/issues/44
[reuse]: https://github.com/theinterfold/plico/issues/45
[admission]: https://github.com/theinterfold/plico/issues/32
[opening]: https://github.com/theinterfold/plico/issues/40
[width]: https://github.com/theinterfold/plico/issues/33
[retry]: https://github.com/theinterfold/plico/issues/39
