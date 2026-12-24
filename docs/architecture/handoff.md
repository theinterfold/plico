# Ordered ℓ-BFV proofs: Interfold handoff

This contract covers public fixtures with secret-shared smudging.
Deployment is blocked. The [V1 reference][v1] defines the circuits and
encodings. [Ciphernode V2][v2] still needs the jobs, storage and decision
rules below. Interfold owns each verifier and all durable state.

## Pin the request before setup

Resolve `Profile::resolve(cryptoConfigId, "interfold-bfv-v5")`. Secure-16384
uses six rows, ciphertext and key levels zero, and these `(N,H,T+1)` values:
Minimum `(3,2,2)`, Micro `(9,5,5)`, Small `(19,14,10)`. Pin the chain,
Interfold contract, E3 ID and all N finalized committee addresses in
strictly ascending order. Store the manifest digest with the request.
The manifest covers protocol, statement, configuration,
committee rules, setup derivation and seeds, codecs, circuit and public
input layouts, artifact hashes, guest image, program parameters and
verifier routes (including addresses and code hashes).

Use the [V1 domain functions][domains]. `K` is Keccak-256. Split a digest
into its high then low 128 bits, each right-aligned in a 32-byte field.

- `committee = K(concat(address[20] for each original position))`.
- Proof session `S = K(abi.encode(K("interfold.lbfv.proof-domain:v1"), 1, 11, chainId,
  interfold, e3Id, cryptoConfigId, committee, 1, 0, 0))`. The second `1`
  is the constants version. Protocol 11 matches the pinned key verifier.
- Accepted set `A = K(K("interfold.lbfv.accepted-party-set:v1") || be32(H) ||
  be32(id₀) || … || be32(idₕ₋₁))`, with four-byte integers. Select exactly
  H strictly increasing original zero-based IDs. `Accepted::id()` separately
  binds the frozen view and exact dealer documents. A change to a document
  can leave `A` unchanged.

Freeze N C0 slots before C2/C3. Keep gaps, require at least H keys and
authenticate each row. A dealer's own point is local; an absent recipient
gets a proof placeholder under the sender's key, never a delivery. The
fixture shares one view even outside H. A recipient outside H may recover
a point; that gives no right to open.

The [DKG fold][joins] uses two index spaces. For dealer `ids[i]` and
recipient `ids[j]`, read the dealer's C3 and C2 slots at the original
recipient ID `ids[j]`. Check C3 against node `j`'s C0. Check each C2 limb
against sender column `i` of node `j`'s C4, separately for the secret and
smudging lanes. With `[0,2]`, recipient 2 uses slot 2 and dealer 2 uses
column 1 in each C4 lane.

## Row statements

For each `i = 0..5`, use the corresponding [threshold circuit][rows] and
its pair-specific recursive verification key. Pin the compiled bytecode,
VK, VK hash, proof variant, field layout and tool versions together. Each
entry below is one canonical 32-byte big-endian scalar unless marked as an
array. `S` and `A` each occupy **two** fields. Reject extra fields, high
bits in bounded integers, an out-of-range index and any unexpected signer.

| Family and artifact | Public inputs, then public returns, in order | [Signed instance][signed] |
|---|---|---|
| 11 `lbfv_pk_generation` | `S, dealer, i → sk, Bᵢ` | `i` |
| 12 `rlk_generation` | `S, dealer, i → sk, r, D0ᵢ, D2ᵢ` | `i` |
| 13 `lbfv_pk_aggregation` | `S, aggregator, A, i, Bᵢ[H] → PKᵢ` | `i` |
| 14 `rlk_aggregation` | `S, aggregator, A, i, component, Dᵢ[H] → RLKᵢ` | `6·component + i` |

`sk` is the dealer's C2a constant commitment in **both** generation
families. The same dealer must use one ephemeral commitment `r` across all
six RLK rows. Take each aggregation input from that dealer's generation
return, in the order hashed by `A`. `component` selects D0 (0) or D2 (1);
the two proofs for row zero have instances 0 and 6. `PKᵢ` commits to the
sum and its CRS row. Keep the two RLK output arrays separate.

Verify the ordered generation and aggregation [folds][folds], including
their kernels, predecessor, row count and VK bindings. `node_fold_v2`
joins generation to the dealer's C0 and C2–C4 proofs. `nodes_fold_v2`
and the aggregation fold meet in `dkg_aggregator_v2`. Check the session,
party columns, cross-links, accepted set and every indexed commitment.
There is no mixed C1/C5 route.

The [key router][pk-router] selects by parameter set, length and nodes
fold anchor. Require the pinned [V2 key verifier][pk] and EVM circuit
verifier. The [layout][pk-layout] has `39 + 3H + 18` fields, including
the H IDs, committee, VK bindings, both C4 columns, envelope commitment
at zero-based `21 + 3H`, session, aggregator, accepted set and six outputs
each for PK, D0 and D2. Verify registry root and committee independently.
Bind the exact seeded v3 envelope with `Commitments::bind_key`; check both
seeds because the combined commitment omits `d1`. Reject an RLK swap even
when PK row zero matches.

## From row zero to release

1. At publication, verify the [encryption proof][encryption] and check all
   five returns in order: `ct0_vk_chain` and `ct1_vk_chain` against their
   pinned deployment anchors, the key commitment against `row_zero()`, the
   ciphertext commitment against the submitted ciphertext, and `k1` against
   the application's verified support and magnitude proof. Reject missing
   evidence, including a well-formed product presented as fresh. Admit only
   the intended sender, occurrence, metadata and program.
2. The guest binds all ordered input bytes, selection and bounds. Reject
   changed second reads, excess fan-in or depth, and a third output
   component. Verify the [receipt][vm] for the pinned image and SHA-256
   of the [journal][journal]: chain, calling contract, E3, scheme, committee
   key, ciphertext output hash, ciphertext commitment, parameters hash,
   input root. The application must recompute its own expected root and
   verify its link to the ordered Plico transcript. A receipt for another
   root fails authorization even if the output agrees.
3. `Run::with_authorized` checks the caller's verified release, admission,
   exact bytes and commitment. Atomically reserve position and noise slot
   zero per member and `Publication::key_id()` before restoring C4. Bind
   both C4 roles, accepted documents, receipt and target. An unfinished
   retry needs the identical reservation. After publication replay the
   complete sealed bytes, including proofs and signatures. Quarantine
   stale, ambiguous, conflicting or concurrent history.
4. Bind each C6 proof to the two halves of `K(abi.encode(chainId, interfold,
   e3Id, committee, ciphertextOutputHash, committeePublicKey))`, the
   ciphertext and the signed C4 anchors. Select exactly T+1 eligible,
   non-expelled members late. Use `Authorized::check_share` on receipt
   and `Authorized::combine` with current eligibility at selection.
   Convert original ID to Shamir coordinate
   `id + 1` once. Require the same increasing coordinates and C6 commitments
   in C7. Authenticate every full share; independently require a zero decoded
   tail. The prefix commitment covers only 50 coefficients.
5. Route by parameter set, length and both VK anchors through the
   [opening router][dec-router] to the [decryption verifier][dec] and the
   EVM `decryption_aggregator` verifier. Expect `8 + 3(T+1) + 50` fields:
   C6 fold and C7 VK anchors, committee halves, domain halves, ciphertext
   commitment, recursive key hash, coordinate, key and noise columns, then
   50 coefficients. Check registry anchors and the hash of the 400-byte
   little-endian plaintext. Reject changed domains, duplicates and altered
   output at their first check.

## Retries, fault evidence and upgrades

Use `(pinned request, signer, family, instance)` for dispatch, persistence,
retry and deduplication. Recompute the instance from the verified layout.
Bind each aggregation job to its frozen accepted set. Store the statement
digest separately from the signed payload digest: the latter includes the
proof bytes. Another encoding of a statement earns no second vote. Distinct
statements in one slot require preserving both signed payloads for conflict
resolution. Carry the complete identity and evidence digest through the
accusation, votes and on-chain resolution. Test that dealer 0's family-12
rows 0 and 1 coexist and that retrying row 0 leaves row 1 untouched.

The [V1 attestation][attestation] for families 11–14 carries `proofInstance`
even for zero. Votes bind `K(evidence)` and the accusation ID. Start with
`abi.encodePacked(chainId, e3Id, operator, proofType)` (uint256 integers,
20-byte address). Append the uint256 instance **only if nonzero** before
hashing with `K`. The [slashing manager][slashing] always hashes the shorter
form for replay protection. Preserve each row's evidence and votes, but
expect `DuplicateEvidence` for a second proposal under the same chain,
E3, operator and family after the first consumes that key.

The [V1 signature][signed] covers the chain, E3, family, proof bytes and
public signals (inputs and returns). The circuit label is unsigned.
A bad index alone can [exclude a party before verification][prepare]
without establishing proof failure. If a signed proof fails verification,
its label matches its family and a required row or component index is
missing or out of range, V1
[assigns the accusation to instance zero][invalid]. This shares row zero's
accusation ID. Keep the failed bytes distinct and never admit them as row
zero. The contract rejects instances ≥6 for families 11–13 and ≥12 for
family 14.

Apply the [verdict boundary][verdict]. Check attribution and recover the
exact bytes first. Only a signed proof rejected by the correct verifier
supports a proof-failure accusation. A valid proof over different data is
a binding mismatch. Preserve that evidence separately. Missing bytes require
retrieval; a verifier error requires retry or operator intervention. Neither
establishes misconduct.

For example, changing a family-12 public field while keeping the same primes
requires a new statement, layout, VK bundle and route. Admit new requests
only on the approved manifest. A stored old row 3 finishes with its original
signature, layout and verifier; relaying it into the new job must fail.
The key router takes the first matching parameter set, length and nodes
fold anchor. If all three are unchanged, appending a route cannot select
the new verifier. [Each E3 pins its verifiers at request time][request].
Deploy a new router for new requests or drain old work before switching.
Fail closed on unknown manifests, wrong images and missing historical
artifacts. Rollback stops new admission and preserves reservations, sealed
secrets, original codecs and proof bytes. Never reinterpret an old slot as
unused. Retire a route only after finality, retries and disputes expire;
then apply the owner's erasure policy. Full shares remain required. A
prefix-only codec needs its own version, approval and evidence.

## Reproducible scope and release blockers

Both pull-request CI and `bash testing/test.sh full` run the [row check][test]
in release mode. The [public vector][vector] uses Minimum, chain 31337,
contract `02` repeated
20 times, E3 7, addresses `04`, `05`, `06` each repeated 20 times and
roster `[0,2]`. The first two lines pin `S` (`session`) and `A` (`parties`)
from the [V1 domain functions][domains]. The test reconstructs both and
distinguishes protocol 4 and a same-size replacement roster. Both dealers
use the public fixture derivation. After the view, the dealer lines give
ID, document, C2a, C2b and `r`; `accepted` is the Plico digest.
Each row gives family, index, dealer 0 input, dealer 2
input and aggregate. The final lines give PK, RLK and envelope commitments,
then SHA-256 of the entire envelope. The test checks reversed arrival and
rejects two substitutions.

For example, the six fields for dealer 0's family-11 row 0 are the two
halves of `S`, zero, zero, dealer 0's C2a and the first input on the `B 0`
line. The [sample helper][sample] at this pin uses protocol 4. Its two session
fields must fail against the protocol-11 request, even with identical row
commitments. Interfold must independently test wire identities, signatures,
upgrades, storage and verifier routing.

For [#43](https://github.com/theinterfold/plico/issues/43), record the exact
Small configuration, artifact and deployment hashes, commands, public signals,
real receipts, negative verdicts and costs. Related tickets below identify
the responsible teams. They do not establish that the work is delivered.

| Interfold owner and tracking | Evidence still required |
|---|---|
| Protocol and cryptography [#16](https://github.com/theinterfold/plico/issues/16) | Approve ceremony-separated URS rows, permitted reuse and matching verifiers. No downstream approval ticket identified. New ceremonies stay disabled. |
| Client and application [#2304][client] | Browser proofs for constants 2 and 3, both VK chains checked against deployment anchors, row-zero and `k1` joins, independent constraint and root checks. A production application ticket is missing. |
| Circuit and artifact maintainers [#2214][artifacts] | Versioned profile/committee bundles, hashes, guest image and verified old/new routing, including stale relays and wrong images. A dedicated guest integration ticket is missing. |
| Node proof jobs [#2222][jobs], recursion [#2223][recursion] | All four families, ordered folds, full Small proof trace, signer-specific deduplication and a withheld early opener. A V2 row jobs and folds ticket is missing. |
| Node persistence [#2265][storage], [#2623][restart] | Real-store crash, stale restore, competing lease, cancellation, terminal-state and exact replay tests. A V2 reservation ticket is missing. |
| Protocol and contracts [#2622][conflict] | Distinct row/component IDs in accusations and votes, instance-zero encoding, family-level replay protection and all four verdicts. A V2 row fault and resolution ticket is missing. |
| Deployment and verifier owners [#2303][deploy] | Pin both routers, computation verifier and deployed image. Supply verified key, guest and opening transactions for the same request and late subset. |

[v1]: https://github.com/theinterfold/interfold/tree/08b4dab28fce641dfdf7fe140f335a13436f7c47
[v2]: https://github.com/theinterfold/ciphernode/tree/734f2513f4d1b55ac4bed1daf0422f94499b5255
[domains]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/committee/hash/src/lib.rs
[sample]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/zk/samples/src/lbfv_proof_domain.rs
[signed]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/events/src/interfold_event/signed_proof.rs
[rows]: https://github.com/theinterfold/interfold/tree/08b4dab28fce641dfdf7fe140f335a13436f7c47/circuits/bin/lbfv/threshold
[folds]: https://github.com/theinterfold/interfold/tree/08b4dab28fce641dfdf7fe140f335a13436f7c47/circuits/bin/lbfv/recursive_aggregation
[joins]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/circuits/bin/lbfv/recursive_aggregation/dkg_aggregator_v2/src/main.nr#L181-L233
[encryption]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/circuits/bin/lbfv/threshold/user_data_encryption_chunked/src/main.nr#L7-L16
[attestation]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/packages/interfold-contracts/contracts/lib/SlashingEvidenceLib.sol#L59-L185
[prepare]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/zk/prover/src/share_verification/transitions/prepare.rs#L100-L114
[invalid]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/orchestration/slashing/src/accusation_voting/transitions/initiate_accusation.rs#L24-L56
[slashing]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/packages/interfold-contracts/contracts/slashing/SlashingManager.sol#L642-L650
[request]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/packages/interfold-contracts/contracts/Interfold.sol#L369-L385
[pk-router]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/packages/interfold-contracts/contracts/verifiers/bfv/BfvPkVerifierRouter.sol
[pk]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/packages/interfold-contracts/contracts/verifiers/bfv/BfvPkVerifierV2.sol
[pk-layout]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/packages/interfold-contracts/contracts/lib/BfvPkV2Layout.sol
[dec-router]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/packages/interfold-contracts/contracts/verifiers/bfv/BfvDecryptionVerifierRouter.sol
[dec]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/packages/interfold-contracts/contracts/verifiers/bfv/BfvDecryptionVerifier.sol
[vm]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/packages/interfold-contracts/contracts/verifiers/bfv/OpenVmBfvCiphertextVerifier.sol
[journal]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/packages/interfold-contracts/contracts/lib/OpenVmComputeProof.sol
[verdict]: https://github.com/theinterfold/ciphernode/blob/734f2513f4d1b55ac4bed1daf0422f94499b5255/crates/ciphernode/jobs/src/proofs.rs#L167-L211
[test]: ../../crates/bfv/tests/v1_handoff.rs
[vector]: ../../testing/v1-rows.txt
[client]: https://github.com/theinterfold/interfold/issues/2304
[artifacts]: https://github.com/theinterfold/interfold/issues/2214
[jobs]: https://github.com/theinterfold/interfold/issues/2222
[recursion]: https://github.com/theinterfold/interfold/issues/2223
[storage]: https://github.com/theinterfold/interfold/issues/2265
[restart]: https://github.com/theinterfold/interfold/issues/2623
[conflict]: https://github.com/theinterfold/interfold/issues/2622
[deploy]: https://github.com/theinterfold/interfold/issues/2303
