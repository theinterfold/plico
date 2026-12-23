# Exact arithmetic and Small committee fixtures

These are local measurements on **public inputs** at degree 16,384. They
cover arithmetic, row compatibility and labelled shares. They do not qualify
secrets, authorize a ceremony or establish a noise budget. No proof ran.
See [SECURITY.md](../../SECURITY.md), [invariants A1–A12][invariants] and
[replay commands](#reproduce-the-checks).

## Native benchmarks

The [isolated replay](arithmetic-replay.txt) used an Apple M4 Pro, one worker
on each side (`RAYON_NUM_THREADS=1`), one warm-up and five timed calls per
operation. The table reports medians and divides reference time by Plico
time. Each call includes destruction of returned values. Inputs and caller
storage are prepared outside the timer unless specified. The [original
samples](arithmetic-samples.txt) predate the shared driver and are kept
separately. Both logs give sorted nanoseconds.

| Full-width operation | Plico, ms | Reference, ms | Ratio |
|---|---:|---:|---:|
| Key sharing, all 19 recipients | 34.538 | 942.365 | 27.3× |
| Noise sharing, all 19 recipients | 45.038 | 988.228 | 21.9× |
| Recover ten shares and decode | 1.904 | 1,635.027 | 859× |
| C3 product and quotient | 0.822 | 5.077 | 6.18× |
| C6 product and quotient | 0.796 | 5.472 | 6.88× |
| Two-component tensor, coefficient I/O | 26.293 | 21.732 | 0.83× |

### Dealing and recovery

Both distributions exceeded the 10× target. Each writes 1,867,776 `u64`
residues (14.25 MiB), including self. Evaluating all degree-nine polynomials
with supplied coefficients took **9.973 ms** alone or **10.951 ms** with
recipient writes and clearing of each temporary result. [Small][sharing]
writes directly by limb and recipient. Its largest Horner intermediate needs
91 bits. Raising the degree to 18 with the same coordinates requires 129 bits.

| Independently timed stage, ms | Plico key | Fork key | Plico noise | Fork noise |
|---|---:|---:|---:|---:|
| Sample, project, produce evidence | 1.853 | 0.447 | 12.118 | 45.431 |
| Sample masks, evaluate, write | 33.305 | 939.928 | 33.096 | 939.708 |
| Explicit buffer clearing | 0.063 | 0.078 | 0.112 | 0.088 |

The [dealing fixture][dealing] uses distinct deterministic streams: labelled ChaCha20
for Plico, seeded `StdRng` for the fork. The ratios compare the work of
dealing. Only the serial and reversed six-worker Plico runs use identical coins.
They matched every residue for both distributions. The key run retains the
constant residues. Noise also computes the split and six signed quotients
per coefficient (31 words, 3.875 MiB in Plico). Plico clears the matrix,
constants and retained evidence. The fork consumes its input and drops its
integer evidence; the driver clears its output rows. Only the isolated fork
split timing includes an extra input copy. Neither run produces C2 proofs.

[Recovery][recovery] uses identical full-length degree-nine shares. The [fork][ss]
rebuilds interpolation points per coefficient. Plico computes 60 weights
instead of 983,040; each sum still has ten products and needs at most 108 bits.
Weight setup took **5.667 µs**, interpolation plus fixture binding **0.805 ms**
and decode **0.955 ms**. The combined Plico run also imports every share and
clears the phase. The binding compares the selected identity, fixture anchor
and complete row. Both paths decoded `0…16383` in order. [Tests][quorums]
separately check all 1,001 ten-member subsets of one non-prefix roster of
14 on a one-coefficient phase in six limbs. [#40][join] owns proof-backed
selection and the join to C7. These timings exclude verification and transport.

### Share encryption

The [C3 replay][c3-driver] uses dealer 5 and the [same two deals][dealing].
The single case sends noise slot zero, threshold limb 5, to member 17. The
dealer case sends six key and six noise rows to each of 18 recipients.
All **216 encryptions** matched V1. For the twelve rows in the [local C4
slot][c4] the replay checked the mapping and C2 roots. It ran no C4 decryption.

The [fork][encrypt] generates each transport key with seed `100+id` and
encrypts each row with seed `1000+12·id+6·kind+limb`, `kind=0,1` for key
and noise. These are public test seeds. The driver takes the actual
`u,e0,e1` from that encryption, checks the same signed lift in both limbs
and passes the three arrays to [Plico][row]. Each error has magnitude at
most 20. The 69-bit user error belongs to a different operation.

For `Q` the product of the two [transport primes][dkg], `t=4503599637200897`
and `k0ᵢ=(−t)⁻¹ mod qᵢ`, the [integer checks][encryption] use:

```text
k1 + t·z    = 1427312348430345·m,  0 ≤ k1 < t
center(ct0) = pk0·u + e0 + k0ᵢ·k1 + qᵢ·r0
center(ct1) = pk1·u + e1          + qᵢ·r1
```

The small test uses signed schoolbook multiplication and computes the
ciphertext independently: `k0ᵢ·k1 ≡ floor(Q/t)·m + z mod qᵢ`. It rejects
an altered carry or quotient with the ciphertext held fixed. The native
replay compares all coefficients, including zeros, to [V1][c3-witness] in
descending order.

For `h=⌊qᵢ/2⌋`, the product contributes at most `nh` and the centered
ciphertext at most `h`. Thus `|r1| ≤ ⌊((n+1)h+20)/qᵢ⌋ = 8192`. Adding
`k0ᵢ(t−1)` to the numerator bounds `|r0|` by 380159540407020 and
3188884104537386, within the [V1 bounds][c3-bounds]. The carry fits 51 bits
since `z < Q mod t`. The replay also checks the [scaled form][scaled]:
`r0+αm−βz` in the first limb, the difference between limbs and both `r1`
values fit 26, 20 and 15 bits after their respective offsets.

The driver freezes the [C0 digest][c0] from each serialized key. It records
[C2 roots][root] by member as each limb is dealt, before looking up messages
for C3 and C4. In a separate negative check, selecting member 16’s message
for member 17 left the key digest unchanged and failed the root comparison.
Changing either expected digest alone also rejects the row.

The driver packs four descending coefficients per field element with bias
`2⁵⁶` and radix `2⁶⁰`, compares the carriers with V1 and uses V1’s SAFE
sponge. The PK payload has 16,384 elements, component then limb. Each share
leaf has seven header fields and 512 carriers. Leaf zero covers the last
2,048 descending coefficients. The parent has six header fields and eight
ordered digests.

This replay covers public fixtures. Portable SAFE [#44][safe], recipient
ownership [#35][owner], reuse across rows [#45][reuse] and secret-input
review [#22][secret] remain separate.

#### Preparation time

The [timing runs](encryption-replay.txt) exceeded the 10× preparation target.
The ratio divides V1 time by Plico time **including both commitments**.
The warmed row is the median of five calls for member 17. The last three
lines are cumulative times from a separate pass with no warm-up: the first
row for member 0, all twelve under that key, then the entire dealer.

| Rows | V1 witness, ms | Plico core, ms | Plico + V1 SAFE, ms | Ratio |
|---|---:|---:|---:|---:|
| 1 warmed | 696.951 | 2.854 | 58.397 | 11.93× |
| 1 cold | 696.525 | 2.940 | 57.571 | 12.10× |
| 12 | 8,294.797 | 33.472 | 690.203 | 12.02× |
| 216 | 149,759.734 | 606.199 | 12,505.244 | 11.98× |

For four products alone, preparing `u` once cut the median from **2.976 to
2.276 ms** (23.5%). It saves six forward transforms. The largest cost was
rechecking the PK commitment: **44.229 ms** against **11.125 ms** for the
share root. These stages were timed separately. Each row still uses its
own coins and checks its own label.

The V1 timer covers `Inputs::compute` and dropping the witness. It starts
with the fork’s ciphertext and coins. Plico starts with the centered key,
message and signed coins. It produces the ciphertext and evidence, lends
them to the consumer and clears scratch. The core uses a fixture comparison;
the combined run recomputes both input commitments on every row. The timers
exclude setup, generating the inputs, the separate [ciphertext commitment][ct]
check, circuit encoding and transport. **Proof time: unmeasured.**

#### Live storage and work per batch

The [instrumented build][native] counts Plico’s single-prime transforms and
the adapter’s digests. Each host preparation hashes one PK, eight leaves
and one root. The separate ciphertext check reproduces the circuit’s three
digests. All rows run sequentially with one scratch slice. The peaks are
the largest increase in live heap layouts during any one preparation in
each prefix.

| Rows | Forward / inverse | Host / ciphertext digests | Plico core / with V1 SAFE, bytes | V1 peak, bytes | Largest V1 output, bytes |
|---:|---:|---:|---:|---:|---:|
| 1 | 10 / 8 | 10 / 3 | 0 / 524,288 | 17,517,960 | 9,902,808 |
| 12 | 120 / 96 | 120 / 36 | 0 / 524,288 | 17,517,960 | 9,904,944 |
| 216 | 2,160 / 1,728 | 2,160 / 648 | 0 / 524,288 | 17,517,960 | 9,907,064 |

Add **2,848 KiB** of caller storage for one Plico row: 512 KiB centered key,
128 KiB message, 128 KiB `u`, 32 KiB errors, 256 KiB shared table and
1,792 KiB scratch. With the V1 sponge the row payload peaks at **3,360 KiB**.
With both 14.25 MiB deals resident as in this replay, the 128 KiB message
is part of the 28.5 MiB matrix pair. That brings Plico’s C3 payload to
**31.66 MiB**. The fixture also holds 228 public roots (7,296 bytes).

Scratch includes **1,280 KiB** of ciphertext, signed quotients, `k1` and
`z`. Plico clears it after delivery. No evidence is queued. Retaining those
four arrays would add **1.25, 15 or 270 MiB** for 1, 12 or 216 rows. The
caller owns the borrowed key, message, coins and any copies it retains.

The V1 peak includes the witness freed after comparison. Both measurements
exclude the fixture generator, prebuilt reference inputs, stack, allocator
overhead and verification. The [counter][requests] tracks successful layout
changes, including replacement on realloc. It measures neither allocator
internal copies nor process RSS. On the warmed single row V1 requested
59,847,360 bytes in 437,618 calls, peaking at 17,506,992 additional live
bytes. The Plico core made no requests. The host commitment adapter
requested 657,920 bytes in 20 calls and retained none across rows.

### Key sizes

Plico and [fhe.rs][fork] use **768 KiB** for the same expanded dealing input
or one recipient’s share: `16,384 × 6 × 8` bytes. All 19 shares occupy
**14.25 MiB** per dealer, including self. These are raw residues before
transport encryption. Plico has no standalone key format or serializer.

The [key check][keys] measures the pinned fork’s seeded level-zero encodings
at the same degree, six primes and `t=65537`. The ordinary BFV column uses
one key owner. The ℓ-BFV column aggregates 14 matched contribution pairs.

| Serialized bytes | Ordinary BFV | Threshold ℓ-BFV |
|---|---:|---:|
| Public key | 651,316 | 3,907,932 |
| Relinearization key (RLK) | 3,907,707 | 11,723,082 |
| Encryption key used by the client | 651,316 | 651,316 (row zero) |

The [V1 v3 envelope][header] is **11,723,100 bytes (11.18 MiB)**, 2.57× the
4,559,023 bytes for the ordinary BFV public key and RLK together. Its 18-byte
header precedes just the RLK. The RLK carries the six `b` rows and the seed
for `a`, so the client recovers the public key without a second copy on the
wire. The check compares row zero byte for byte and rejects a truncated
envelope and an equal-size public key from a different dealer set.

The [dealer messages][wire] are separate: 3,907,937 bytes for the public-key
contribution and 7,815,419 for the RLK contribution, **156.52 MiB** for 14
pairs before proofs and transport framing.

The fork’s ternary `SecretKey` uses 128 KiB of `i64` coefficients and
serializes to 16,388 bytes. [V1 C1][c1] stores the expanded polynomial:
six [53-bit limbs][packing] plus ten protobuf bytes give 651,274 bytes
before sealing. In memory, the full ℓ-BFV public key has 12 residue arrays
(9 MiB). Its [RLK][rlk] has 30 arrays for `d0,d1,d2,a,b` and 30 matching
[Shoup tables][shoup] (45 MiB total). These counts exclude metadata,
shared parameters and scratch.

### Products and storage

The C3/C6 baseline above is [V1's exact helper][products] with warm contexts.
Its quadratic product and fold took **157.981 / 158.431 ms**. Both references
start from descending integer polynomials and include signed quotient extraction.
Plico starts from ascending `i64` inputs, converts, transforms, reconstructs,
emits `(d,r)` and clears both scratch buffers. The driver retained all pairs
to compare them. A streaming consumer can discard each pair after use.

- Two-prime transform setup: **0.097 ms**; 1,000 bound admissions:
  **10.50 / 12.42 µs**. Preparing and clearing the right factor took
  **0.246 / 0.240 ms**. With the factor already borrowed, multiply and
  extract took **0.569 / 0.580 ms**. Each of the table, factor and work
  buffer costs 256 KiB. V1 also uses two primes here, with heap-allocated
  conversion, product and integer output buffers.
- Canonical / centered projection: **1.514 / 1.532 ms**. The public table
  needs 63 words and the digit buffer six. Decode uses `6n+34` scratch words.
- Tensor setup: **0.597 ms** for the transforms and capacity checks. Each
  multiplication builds two projection tables and performs four forwards
  and three inverses per prime over `6+6` primes (48 forward, 36 inverse).
  Two shared transform tables cost 1.5 MiB. Five work polynomials cost
  3.75 MiB, plus 132 local table and digit words. Output costs 2.25 MiB.
  The [fork][multiply] extends four inputs to 13 limbs and scales three
  results back to six. Its [scaler][scaler] implies 46 forwards and 63
  inverses for unequal NTT inputs and NTT outputs (**20.690 ms**).
  Coefficient I/O adds 24 forwards and 18 inverses. Exact scaling took
  **21% longer** with coefficient I/O. Neither timing includes relinearization.

A separate [host build][requests] counted allocator requests around one warm
call per case, including zeroed allocations and the entire new size of
reallocations. Plico made zero requests with preallocated caller storage.
The table gives reference counts and cumulative requested bytes. These
exclude allocator overhead and do not measure peak live memory.

| Reference operation | Requests | Bytes |
|---|---:|---:|
| C3 exact / quadratic | 202,806 / 116,786 | 9,404,224 / 7,634,720 |
| C6 exact / quadratic | 213,036 / 131,110 | 9,567,904 / 7,863,904 |
| Tensor, NTT / coefficient I/O | 25 / 39 | 29,362,288 / 40,372,912 |
| Key / noise sharing | 2,358,769 / 3,373,594 | 241,564,064 / 300,391,608 |
| Recovery and decode | 3,150,018 | 331,945,669 |

## Browser and guest

The [shared driver][cases] checked 294,912 tensor residues, 196,608 projections
and 32,768 decoded coefficients on native, both Chrome builds and OpenVM.
The same three modes returned `0`, `0xc095c001` and `524288`. The last mode
checks each answer before reporting the count. The first two isolate setup
and setup plus one extreme square, including buffer creation and a sentinel.

| Chrome build | Module bytes | Seven setup + square samples, ms | Median, ms |
|---|---:|---|---:|
| Default | 1,544,597 | 80.50, 80.80, 81.70, 81.20, 80.70, 80.80, 80.70 | 80.80 |
| SIMD enabled | 1,543,475 | 80.30, 80.60, 80.60, 80.60, 80.60, 80.70, 79.80 | 80.60 |

Both reported 10,092,544 bytes of linear memory after the runs. OpenVM's
guest executable was 1,211,241 bytes. These are execution meter readings:

| Guest mode | Instructions | Cost |
|---|---:|---:|
| Setup | 25,498,712 | 948,662,944 |
| Setup + square | 2,145,303,690 | 77,087,006,103 |
| Full checked fixture | 3,116,365,986 | 114,274,124,707 |

The [full fork guest build](ntt.md#what-matched) stops in `getrandom 0.2.17`.
There is no full fork guest tensor comparison. The portable run omits public
row commitments, dealing, recovery and proofs. [#44][safe] owns portable
commitment replay; [#43][e2e] requires the complete application path.

## Reproduce the checks

Run [qualify][driver] from the repository root with reviewed, cached dependencies.
It runs offline and prints the directory containing the command, revision,
working-tree status and tools (`run.txt`), source hashes (`inputs`) and output
(`run.log`). Keep those together. CI runs the workspace tests in both profiles.
The external comparisons, instrumentation and measurements are manual.

```sh
bash qualify exact                     # workspace tests, debug and release
bash qualify mutate                    # single edits in a private copy
bash qualify counts                    # instrument projection in a private copy
bash qualify noheap aarch64-apple-darwin x86_64-apple-darwin wasm32-unknown-unknown
bash qualify metrics main
bash qualify diff "$V1"                # includes one C3 row, public rows and key sizes
bash qualify diff "$V1" keys           # just the key and envelope lengths
bash qualify diff "$V1" encryption.dealer   # all 216 C3 rows and 12 local roots
bash qualify alloc "$V1"               # separate build with a positive control
bash qualify bench "$V1"               # run alone; retain native.log
bash qualify bench "$V1" encryption    # warmed C3 row and individual stages
bash qualify bench "$V1" encryption.dealer  # one timed pass, all 216 comparisons
bash qualify alloc "$V1" encryption.dealer  # peak live bytes, transforms and hashes
bash qualify portable native
bash qualify portable web "$CHROME"
bash qualify portable guest "$OPENVM"
```

`V1` is a clean checkout at the pin below. `CHROME` and `OPENVM` are absolute
paths to Chrome Headless and `cargo-openvm`. Install the targets being tested.
`bash qualify help` lists case names. For example, `decode.midpoint` after
`exact`, `mutate` or `diff "$V1"` selects the same [full-length phase][params]
and exact answer. Only the [native comparison][recovery] also checks the fork’s
distinct result. `exact rows` checks stored anchors; `diff "$V1" rows` also
reconstructs every row and compares the circuit constants.

In a disposable V1 clone, `diff`, `bench` and `alloc` rejected both a dirty
tree and a one-byte Git index before recording the pin. With the damaged index,
`rev-parse HEAD` still succeeded but `status --porcelain` exited 128 with
empty stdout.

Run `LC_ALL=C sort inputs | shasum -a 256` in the results directory.
Sorting the Git SHA-256 object IDs and paths removes staging order.

- Arithmetic measurements before the key check (47 files):
  `e58353f35b90e945fdc569f7e8640ee2676e51f0f19fcd96e18f3ba09f7dcf81`.
- With the key check (48 files):
  `069d6a8f184465abc41a3822d3bc95128d4e849ce4f59b52cb949e1b49d74424`.
- C3 timings and allocations with C2 roots frozen during dealing (51 files):
  `1386fa71296ff9834634b7145128e9531bb0d80130617cd41b7c1ad6e7746449`.
- V1 and portable replay after simplifying the signed quotient correction (51 files):
  `caa1504452347cc1542fc751c073316371e3597f0dc580864951a7abd469d424`.
- Final Rust and mutation runs, adding only split-carry tests and faults (51 files):
  `17e4651bbceba485af737a2173cdf14a07fe36356376156a191a494b306bd542`.
- V1 checkout checks and twelve-row replay (51 files):
  `5ffa92664f3c6b7cb281fa219553d34b8f388c2890e68cf99d36f12a695df8c7`.

| Input | Pin and scope |
|---|---|
| Plico | Changes on `1d005c6`. Apple M4 Pro, macOS 27.3.1, Rust 1.95.0 (`59807616e`), release, default target CPU. No new workspace dependencies. |
| [V1][v1] | `08b4dab28fce641dfdf7fe140f335a13436f7c47`. The parameters, key envelope, witness code and threshold circuits used here match [the profile pin][profile-pin]. |
| [fhe.rs][fork] | `e454a38f4425176ba828f46682bddf68d86ea45a` from V1's `Cargo.lock`. Native scalar transform. |
| Browser | Chrome Headless 152.0.7977.54. Rust target `wasm32-unknown-unknown`, default flags and `-Ctarget-feature=+simd128`. |
| [OpenVM][vm] | `05f3b73e7294fbb6d38155abafc98f1fe2bcfb73` (2.1.0), `nightly-2026-02-28`, RV32IM and I/O, [guest lock][guest-lock], no default features, fat LTO, one codegen unit. |

[Native][native] records the locked normal, build and feature trees for Plico
and the V1 packages on the host and across reference targets. `diff` also
builds V1’s `e3-bfv-client` to exercise the actual envelope codec. This adds
one reference package and no third-party packages to the existing graph. The
reference uses V1's [LGPL-3.0 witness source][products] directly through a
temporary symlink and the [MIT fork][fork]. C3 uses the existing reference
graph’s `e3-committee` for the Small preset and `ark-bn254` 0.5.0 for field
carriers. These, arbitrary-precision integers, RNGs, SHA-256, array storage
and witness dependencies stay outside Plico.
[Portable][portable] records the trees per target. The two Plico crates use
only the [existing arithmetic and cleanup dependencies][d13]. The guest adds
OpenVM; the browser modules have no imports.

Review lock sources, optional features, ports and notices under [#4][origin]
before changing a pin. The drivers stop on prohibited names in the active
graphs. This guard supplements source review. Neither fork entry point enables
`tfhe-ntt`. No Poulpy implementation, copied accelerator or entropy adapter
enters these runs. Retain the original notices with any distributed reference
materials. Recheck all outputs against the original vectors on upgrades.

## Arithmetic checks

- **[Projection][projection].** Exhaust all 1,001 CRT tuples for `7·11·13`
  with two input and output orders, including shared and even targets. The
  shift `500 mod 8 = 4` catches halving `1001 mod 8`, which gives zero.
  At full level use `Q mod 2m` to compute `(Q−1)/2 mod m` independently.
  A 45-limb case would need 129 bits without intermediate reduction.
  Eight products plus one reduced carry fit: `8·2¹²⁴ + 2⁶² < 2¹²⁸`.
- **[C7][decode].** Exhaust phases at `(Q,t)=(17,5),(1001,8),(35,6)`.
  Check that every short one-limb scratch buffer stays untouched. For each
  `j=0…65536`, test `u−1,u` at `u=ceil((2j+1)Q/(2t))` in all six limbs.
  Reducing the numerator modulo `2tqᵢ` before division preserves the answer
  modulo `qᵢ`. Also check `tu ≡ (Q−1)/2 + δ` for `δ=−2…2`. The [derivation][d14]
  needs an odd, coprime source basis and a unit `Q mod t`.
- **[Tensor][tensor].** Compare every component to signed convolution in a
  small ring. At full level check unequal dense inputs, multiplication by one
  near the rounding threshold, squares and both signed extrema. For constant
  arrays the signed term count at coefficient `j` is `2j+2−n`. The middle
  component has two products. Twice its largest rounded magnitude needs 343
  bits. The [six auxiliary primes][params] give 360 bits; five fail admission.
  All six pass the [ordered transform tests][transforms]. Reversing the
  auxiliary basis together with its roots preserves the result.
- **[Witness products][bounded].** With the first two auxiliary primes,
  `P > 2nAB` for C3's transport operand with `B=1` and C6's two centered
  threshold operands. At the largest threshold prime the ratio is about 8.
  At the largest transport prime two full centered operands would give
  about 0.50 and are rejected. The last C6 coefficient reaches a quotient
  magnitude of `18446744113974865920`. Check `d=x+qr` in the integers;
  changing `r` by one preserves the residue. Compare both `i128` endpoints
  with direct signed division. [C3][c3] uses four such products
  per [encrypted row](#share-encryption). [#21][c6] owns the C6 additions.

### Where the reference differs

The [native comparison][products-driver] matched all **294,912** dense tensor residues
against both signed integer arithmetic and the fork. On the following synthetic
inputs the fork's approximation differs from exact rounding. Let `b=(Q−1)/2`.

| Input | Exact | Pinned fork |
|---|---|---|
| C7 phases `0, b−1, b, b+1, Q−1` | `0, 32768, 32768, 32769, 0` | `0, 32769, 32769, 32769, 0` |
| Tensor `(1,0)·(b+(b+1)X,0)`, component zero | `32768−32768X` | `−32768−32768X` |

Only the constant coefficient differs in the tensor, once per limb. The
driver checks these reference values separately from the integer answers.
The cases do not establish whether an honest encryption reaches these inputs.

## V1 setup and authority

For each of `crs` and `urs`, the [preset seed][seeds] is SHA-256 of the ASCII
string `interfold/lbfv/secure-16384/v1/` followed by the family name. Read
six consecutive 32-byte sub-seeds from ChaCha8. SHA-256 of each sub-seed
initializes a fresh ChaCha8 stream for one row. Visit the [ordered primes
and roots][params], then slots `0…16383`. For a `u64` draw `w`, take the high
word of `wq` only if its low word is at least `2⁶⁴ mod q`. A rejection consumes
the word and retries the same slot. For CRS row 0, limb 0, slot 1748,
`17499898129405402858` rejects; `1196069055785986940` yields `292009047460144`.

Each [vector][vectors] records family, zero-based row, sub-seed, seed digest,
first word, rejection count, coefficient digest and verifier commitment.
Hash canonical `u64` little-endian coefficients, limb first and constant
first. For the [V1 commitment][commitment], reverse coefficient order within
each limb, center and use width 53. [Replay][replay] matched every sampled
slot, all twelve digests and all twelve [circuit constants][anchors].
Slot `j` evaluates at `ψ^(2·rev(j)+1)`. With `ψ³` and unchanged words all
twelve digests and commitments changed. Mapping `j` to `rev((3·rev(j)+1) mod n)`
restored them. The [ordinary tests][rows] pin both seeds, the first rejection
and twelve independent digest/commitment pairs. They reject wrong roles,
duplicate, swapped or shortened rows and changes to either anchor.

**New generation stays disabled.** [Urban, Corollary 28][urban] treats
independent honest contributions sharing a uniform public `(a,d1)` under
[circular security Assumption 42][assumption], with a factor of `M` for `M`
instances. V1 deterministically fixes the same rows by preset. The replay
cannot establish uniform independent setup, an allowed exposure count,
independence of dealer coins, or security with malicious dealers, proofs and
openings. Approval must cover those assumptions, who chooses the setup,
how it is authenticated and how many exposures it permits.

| Boundary | Required decision or evidence |
|---|---|
| [#28][setup] | Pin the authorized derivation, family, version, basis, slot order, ceremony and level. Keep legacy reading separate from writing, proving and admitting new work. |
| [#36][deal] | One fresh summand per dealer operation, shared by its paired PK, RLK and C2a. Keep [disjoint `d1` rows][fresh] across levels and ceremonies. A shared prefix, new encoding or new job name confers no freshness. |
| [#39][restore] | Interfold persists the paired publication and sealed state before sending. On restart retransmit the saved bytes verbatim. Missing or ambiguous history blocks regeneration. Durable retries need a real-store test. |
| [#42][route] | Interfold's protocol and cryptography owners must approve the derivation, reuse scope and verifier route. The [v3 envelope][envelope] commits PK/D0/D2 and separately validates `d1` and `a`. [Generation][generation] checks both row anchors. Changing rows requires authenticated statement and circuit anchors, matching artifacts and an unambiguous contract route. A local seed change is insufficient. |

## Sampling and one-use openings

The [draw labels][sampling] separate purpose, job, slot, coefficient, limb,
power and attempt. The caller supplies independent uniform words and binds
the job before drawing. One signed coefficient supplies **all** its residues.
Each nonconstant Shamir coefficient instead has an independent label per
field and power; the 19 recipients share one polynomial in that field.

| Fixture | Distribution |
|---|---|
| Secret and [row-zero user `u`][user] | Separate differences of two independent bits, probabilities `1/4, 1/2, 1/4` on `−1,0,1`. |
| Small errors, including both [transport errors][dkg] and [user `e₁`][errors] | Difference of two independent 20-bit population counts, support `−20…20`, variance 10. |
| [Row-zero user `e₀`][errors] for `ct₀` | Uniform `−B…B` with `B=438110171750601850880` (69 bits). `B(B+1)` equals three times the preset variance. |
| Small smudging | Uniform `−B…B` with the [289-bit bound][sampling], `B mod q₀=757878688597980`. Split `B±e` at bit 145. |
| Sharing masks | Uniform modulo each threshold prime by the high-word rule above, separate for SK and each noise slot. |

Masking to the bit length of `2B` and rejecting offsets above `2B` leaves
one equally likely offset per signed value. The high-word rule leaves
`floor(2⁶⁴/q)` preimages per field value. With independent draws each attempt
succeeds with probability greater than one half. After 128 failed attempts
the operation fails; there is no modulo fallback. For each prime the [mask
test][quorums] forces low products `t−1` and `t` at `t=2⁶⁴ mod q`. It checks
one retry per mask and all 19 recipient rows. The [endpoint tests][draws]
check the slot bytes, stored `B+e`, a negative exact multiple, unused high
bits and worker order. A borrow at bit 145 in `2B−(B+e)` independently
predicts the carry. V1 agreed on all 16,384 [C2b splits][split]
and 98,304 signed quotients. Retry counts vary and witness division is
unqualified for secrets.

The [calculator][noise] assumes 19 parties, fan-in 5,000, depth three, `λ=45`,
V1's conservative fresh-noise model and all parties in the RLK bound. The
checked-in [V1 threshold split][minimum] corresponds to Minimum (281 bits,
split at 141). Small still requires matching generated circuits and the
independent [noise argument][profile].

| State after interruption | Application action |
|---|---|
| No reservation | Check authorization and history. Reload and authenticate the exact share: a cleared buffer can equal a valid all-zero share. No private worker may have started. |
| Reserved, including worker failure | Keep both directions of the slot ↔ target binding per key and member. `Opening` consumes its borrow once. Block a second reservation. Recovery for the original target requires the pinned restore checks in [#39][restore]. |
| Result persisted | Return the exact saved bytes without reopening the noise. Stop on unknown, conflicting or rolled-back history. |

The [ownership tests][draws] check result delivery, clearing, worker failure
and denial by a local reservation callback. They also show why a second slot
needs its own authenticated share. Concurrent reservations, restart, rollback
and saved-byte replay require the application store.

## Release controls

`bash qualify exact` passed **102 checks per profile**: 49 math tests, 39 BFV
tests, one portable integration test and 13 documentation tests. The [C3
degree test][encryption] encrypts as dealer 18 at degree 16,384 and rejects
32,768 with a valid transform and sufficient scratch.

An [instrumented release copy][counts] counted projection work at six source and six
destination limbs. For zero, `Q−1`, `b`, `b+1` and a single final one, **both**
lifts used 196,608 calls to `evaluate`, 835,584 weighted terms, 180,224 group
reductions and 98,304 digits. Per coefficient these counts are `12`, `15+36`,
`5+6` and `6`. The first digit has an empty sum.

On ARM64 and x86-64 macOS and default WASM, the [allocator controls][controls]
also emit release assembly and LLVM IR for manual review. In `project` and `evaluate`
the loop and dispatch branches followed public sizes, bounds, ring checks
and lift choice. Corrections used `csel`, `cmov` and masks respectively.
A `no_std` static library calling projection, bounded products, tensor, share
encryption and decode built on all three targets without an allocator. Adding
a live `Vec` in the product callback failed all three builds. On all three targets `Lift`
cleared the 40-byte offset and `Split` cleared both 48-byte arrays and the
8-byte carry. This review excludes the browser JIT, compiler runtime helpers,
instruction latency, prior copies and guest codegen.

The [mutation runner][mutate] applies **72 library edits** and **five changes
to the compatibility reader or data** one at a time. Eight edits read the
wrong word when computing the split carry: four possible substitutions for
each of `B+e` and `B−e`. All 77 edits failed their named tests in both profiles.
Compilation errors, empty filters and unexpected failures stop the run.
An earlier review caught 15 of 28 library edits. The revised tests detect
12 of the 13 survivors, including omitted masking, missing cleanup and late
length rejection. The last edit, `P ≤ tnQ` to `P < tnQ`, is equivalent:
`P` is odd and `n` is even. These samples give no overall mutation score.

The review included the [wide C7 boundary tests][wide], the fork's
[scaler][scaler-tests] and [division tests][division], the [release-test
fix][release-fix] and V1's [zero-product and fallback tests][fold-tests].
For sampling and sharing, it covered the [freshness change][fresh-fix],
[encryption noise correction][noise-fix], [draw consumption][deal-tests],
[share import][share-tests] and [interpolation rejection tests][shamir].
Repeat the review on pin changes.

For C3, the review covered [witness tests][c3-tests] for message order, degree,
level and quotient bounds, [circuit cases][c3-circuit] for carries and checked
openings, and [fork tests][pk-tests] for malformed keys and context mismatches.
Relevant fixes cover [C0 bounds and C3 opening][c0-fix], [quotient bounds][bound-fix],
[shared key validation][key-fix] and [encryption intermediates][coins-fix].

## Size and complexity

`bash qualify metrics main` compared `1d005c6` with this change. The
[counter][metrics] groups the portable integration driver with the harness
and excludes the license, raw data and lockfiles. Counts include comments
and blank lines. Function lengths are Rust source lines, including signatures.

| Group | Lines, before → after | Function lengths, p50 / p95 / max | Functions over 50 lines |
|---|---:|---:|---:|
| Libraries | 666 → 2,122 | 6 / 22 / 32 → 8 / 47 / 66 | 0 → 3 |
| Tests | 1,142 → 3,525 | 17 / 53 / 97 → 20 / 76 / 100 | 3 → 11 |
| Harness | 0 → 2,620 | 16 / 64 / 95 | 0 → 7 |

The harness includes 2,042 Rust lines and 578 other source lines. Public
function and type declarations grew from 25 and 9 to 59 and 27. Markdown
grew from 675 lines (5,132 words) to 1,675 lines (13,436 words); local
Rust line references fell from 40 to zero. The longest library function
is `Tensor::multiply`. Maximum block nesting grew from three to five;
the largest count of control-flow keywords grew from seven to eight. These are
trends from formatted source. No size or complexity limit is enforced.

[invariants]: ../architecture/invariants.md
[d13]: ../architecture/decisions.md#d13-corrections-and-cleanup
[d14]: ../architecture/decisions.md#d14-exact-lifts-and-rounding
[origin]: https://github.com/theinterfold/plico/issues/4
[driver]: ../../qualify
[native]: ../../qualification/native.sh
[portable]: ../../qualification/portable.sh
[guest-lock]: ../../qualification/openvm.lock
[products-driver]: ../../qualification/native/products.rs
[dealing]: ../../qualification/native/sharing.rs
[c3-driver]: ../../qualification/native/encryption.rs
[row]: ../../crates/bfv/src/encryption.rs
[encryption]: ../../crates/bfv/src/tests/encryption.rs
[keys]: ../../qualification/native/keys.rs
[recovery]: ../../qualification/native/recovery.rs
[requests]: ../../qualification/requests.rs
[counts]: ../../qualification/counts.rs
[controls]: ../../qualification/controls.sh
[mutate]: ../../qualification/mutate.sh
[metrics]: ../../qualification/metrics.awk
[cases]: ../../crates/bfv/tests/portable.rs
[replay]: ../../qualification/replay.rs
[params]: ../../crates/bfv/src/tests/profile.rs
[projection]: ../../crates/math/src/rns/tests/projection.rs
[transforms]: ../../crates/math/src/rns/tests/poly.rs
[bounded]: ../../crates/math/src/rns/tests/product.rs
[decode]: ../../crates/bfv/src/tests/decode.rs
[tensor]: ../../crates/bfv/src/tests/tensor.rs
[rows]: ../../crates/bfv/src/tests/rows.rs
[vectors]: ../../crates/bfv/src/tests/rows.txt
[sampling]: ../../crates/bfv/src/sampling.rs
[draws]: ../../crates/bfv/src/tests/sampling.rs
[sharing]: ../../crates/bfv/src/sharing.rs
[quorums]: ../../crates/bfv/src/tests/sharing.rs
[c3]: https://github.com/theinterfold/plico/issues/20
[c6]: https://github.com/theinterfold/plico/issues/21
[secret]: https://github.com/theinterfold/plico/issues/22
[owner]: https://github.com/theinterfold/plico/issues/35
[reuse]: https://github.com/theinterfold/plico/issues/45
[profile]: https://github.com/theinterfold/plico/issues/28
[setup]: https://github.com/theinterfold/plico/issues/28#issuecomment-7990692253
[deal]: https://github.com/theinterfold/plico/issues/36#issuecomment-7990692211
[restore]: https://github.com/theinterfold/plico/issues/39#issuecomment-7990692220
[join]: https://github.com/theinterfold/plico/issues/40
[route]: https://github.com/theinterfold/plico/issues/42#issuecomment-7990692156
[e2e]: https://github.com/theinterfold/plico/issues/43
[safe]: https://github.com/theinterfold/plico/issues/44
[v1]: https://github.com/theinterfold/interfold/tree/08b4dab28fce641dfdf7fe140f335a13436f7c47
[profile-pin]: https://github.com/theinterfold/interfold/tree/f9651a2a8286e9f22043233615f53d39f5b93284
[fork]: https://github.com/gnosisguild/fhe.rs/tree/e454a38f4425176ba828f46682bddf68d86ea45a
[vm]: https://github.com/openvm-org/openvm/tree/05f3b73e7294fbb6d38155abafc98f1fe2bcfb73
[products]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/zk/witness/src/negacyclic.rs#L19-L106
[seeds]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/bfv/params/src/lbfv.rs#L67-L77
[commitment]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/zk/witness/src/commitments.rs#L725
[anchors]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/circuits/lib/src/configs/secure_16384/lbfv/mod.nr
[urban]: https://theses.hal.science/tel-04955820v1/document#page=90
[assumption]: https://theses.hal.science/tel-04955820v1/document#page=144
[fresh]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/trlbfv/relin_key_share.rs#L23-L42
[envelope]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/bfv/client/src/lbfv_key_envelope.rs#L172-L272
[header]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/bfv/client/src/lbfv_key_envelope.rs#L31-L85
[wire]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/proto/lbfv/lbfv.proto
[c1]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/bfv/threshold/src/gen_pk_share_and_sk_sss.rs#L224-L231
[packing]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/src/zq/mod.rs#L809-L826
[rlk]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/lbfv/keys/relinearization_key.rs#L37-L56
[shoup]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/src/rq/mod.rs#L271-L286
[generation]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/circuits/lib/src/core/threshold/rlk_generation.nr#L111-L133
[user]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/bfv/keys/public_key.rs#L182-L202
[errors]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/circuits/lib/src/configs/secure_16384/threshold.nr#L98539-L98541
[minimum]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/circuits/lib/src/configs/secure_16384/threshold.nr#L98361-L98393
[split]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/zk/witness/src/dkg/share_computation.rs#L69-L165
[noise]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/trbfv/smudging.rs#L421-L505
[ss]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/trbfv/ss/decryption.rs#L119-L276
[multiply]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/bfv/ops/mod.rs#L306-L356
[scaler]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/src/rq/scaler.rs#L45-L126
[wide]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/circuits/lib/src/core/threshold/decrypted_shares_aggregation_wide.nr#L211-L322
[scaler-tests]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/src/rns/scaler.rs#L505-L576
[division]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/src/zq/mod.rs#L969-L1005
[release-fix]: https://github.com/gnosisguild/fhe.rs/commit/7433ce210d2e025bc4de90142d8570ee37a90c1f
[fold-tests]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/zk/witness/src/negacyclic.rs#L195-L312
[fresh-fix]: https://github.com/gnosisguild/fhe.rs/commit/23535c94860d24da722e319e9300306136c92969
[noise-fix]: https://github.com/gnosisguild/fhe.rs/commit/6d7ef38bcadf19f322413c2f234914fd0acf4e28
[deal-tests]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/trbfv/shares.rs#L332-L382
[share-tests]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/trbfv/shares.rs#L559-L690
[shamir]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/trbfv/shamir.rs#L312-L333
[encrypt]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/bfv/keys/public_key.rs#L170-L224
[dkg]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/circuits/lib/src/configs/secure_16384/dkg.nr#L12-L116
[c0]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/zk/witness/src/commitments.rs#L319-L358
[root]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/zk/witness/src/commitments.rs#L620-L655
[ct]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/zk/witness/src/commitments.rs#L1093-L1151
[c3-witness]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/zk/witness/src/dkg/share_encryption.rs#L89-L360
[c3-bounds]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/zk/config/src/dkg/share_encryption.rs#L313-L379
[c4]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/zk/witness/src/dkg/share_decryption.rs#L98-L194
[scaled]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/circuits/lib/src/core/dkg/share_encryption.nr#L229-L286
[c3-tests]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/zk/witness/tests/dkg_samples.rs#L175-L316
[c3-circuit]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/circuits/lib/src/core/dkg/share_encryption.nr#L619-L952
[pk-tests]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/bfv/keys/public_key.rs#L423-L461
[c0-fix]: https://github.com/theinterfold/interfold/commit/95746910a8ca774302fe54fd2e9662ed2a9746a5
[bound-fix]: https://github.com/theinterfold/interfold/commit/c98b0d1caa31d68d16c61889c9ed9126e07c69e0
[key-fix]: https://github.com/gnosisguild/fhe.rs/commit/313c9f4169b1b3759ac22446956af7860c8fef82
[coins-fix]: https://github.com/gnosisguild/fhe.rs/commit/8f99a2750533d4441f8519f53cea238866511c3e
