# Negacyclic NTT checks

[D12](../architecture/decisions.md#d12-one-table-for-both-directions) uses one
portable kernel. These local runs cover public arithmetic only. No proof ran.

## What matched

The [fork’s native path][fork] supplied ordered images of `X`, dense evaluations
and inverses. The [locked build][lock] had the optional accelerator disabled.
An independent Rust convolution subtracted terms wrapping at `Xⁿ` and checked
every output coefficient. For 60- and 62-bit limbs it reduced each accumulator
every eight rows so `8(q−1)² + q−1 < 2¹²⁷`.

Plico and an isolated copy of the fork’s [scalar butterflies][butterflies] matched
on native, browser WASM and OpenVM. Checks covered every slot, both dense inputs,
pointwise products, signed wrap, inverse normalization and round trips. Changing
only `ψ = 12` to `ψ³ = 11` at `(n,q) = (8,17)` failed the `X` vector on all three.

- Small cases: `(8,17)`, `(8,97)`, `(16,97)`, `(32,193)`. At `n = 16384`:
  [six threshold and two transport primes][v1], plus [six 60-bit and three
  62-bit test primes][tests]. Total: 278,592 product coefficients.
- Per prime, start `s` at 37 and 151 for the two inputs and 331 for independent
  evaluation values. Before each word set `s = 6364136223846793005·s + 1 mod 2⁶⁴`
  and take `s mod q`. The eight V1 products also reproduced [#23][probe]’s
  diagnostic `580e3106016f26af`.
- The full fork ran natively and in Chrome. The browser harness would throw on
  any of its four imports; none ran. Its guest build stopped in `getrandom 0.2.17`.
  The isolated experiment kept the scalar loops and Shoup reduction, supplying
  known roots and local table construction. Both references stayed outside Plico.

## Corrections and cleanup

After [D13](../architecture/decisions.md#d13-corrections-and-cleanup), ten public
fixtures matched on Apple ARM64, x86-64 macOS via Rosetta, Chrome with and
without `+simd128`, and [OpenVM][vm]. Each checked 282,704 product coefficients.
Only macOS ran the unwind tests.

For a full product, count two imports, two forwards, one pointwise multiplication
and one inverse. Exclude public setup.
For `m = n·k` residues and `B = m·log₂(n)/2` butterflies per transform, expect
`2m` import comparisons, `3B + 2m` lazy products and `6B + 4m` corrections.
The extra products are the pointwise step and inverse normalization.

Instrumented copies counted calls to `is_canonical`, `mul_lazy` and
`subtract_once`. Counts matched in both macOS builds and both Chrome Headless
152.0.7977.54 builds. Each ran 48
products over four shapes, including zeros, long zero prefixes, maximal
coefficients and swapped operands. All 16 rejected imports per target scanned
every word. For six primes at `n = 16384` the counts were 196,608, 2,260,992
and 4,521,984 respectively.

Manual review with Rust 1.95.0 (`59807616e`), Cargo release, locked features:
`cargo rustc -p plico-math --locked --release --target <target> -- --emit=asm`.
Both polynomial imports accumulated invalid words before testing the count.
Corrections used `csel` on `aarch64-apple-darwin`, `cmov` on
`x86_64-apple-darwin` and masks on `wasm32-unknown-unknown`. Slice cleanup
retained `bzero` on macOS and stores in WASM. JavaScript checked the slice
and both surrounding words after 92 calls per Chrome build and profile
(debug and release).

`needs_drop` alone still passes with an empty destructor. Compare a release
caller assigning `None` through `&mut Option<Residue>` with that control.
Both wrote the option tag. Only the real destructor also zeroed the scalar
word on macOS, WASM and the two Linux cross-builds (ARM64 and x86-64).

On M4, tests caught six faults in both profiles: skipped cleanup, an uncleared
last word, cleanup only on normal return, a missing scalar destructor,
stopping at the first invalid word and reversing the selection.
Repeat the review after compiler, target, flag, dependency or code changes.
The checks cover the Rust schedule and selected emitted operations. Browser
JIT code, instruction latency and [cleanup of every copy](../../SECURITY.md)
remain unverified.

## Temporary products

For `k` limbs let `P = Ring::byte_len() = 8nk`. With exact buffers and `w`
workers sharing one transform, budget **`P + 2wP` bytes**: one public table
and two operands per worker. The transforms and product overwrite the operands.
There is no extra scratch, padding or alignment beyond that of `u64` slices.
At `n = 16384`, the six-limb table costs 768 KiB and each worker needs 1,536 KiB.
For two limbs the figures are 256 and 512 KiB.

[`Ring::new`][size] checks each payload against the target’s slice limit.
The application must check the aggregate for overflow and budget roots, basis,
excess capacity, input copies, conversions and retained outputs separately.
These are calculated sizes. Peak memory and cleanup time were not measured.

The [scoped product][temporary] matched all ten fixtures, including both
operand wipes, on each target above. Each macOS and Chrome configuration
reused its table and buffers 12 times per fixture; OpenVM ran each once.
A release `no_std` caller with no global allocator built for both macOS and
Linux architectures and both WASM configurations. Adding a `Vec` allocation
to the callback made all six builds fail for lack of an allocator.

In each of four Chrome builds, JavaScript inspected both buffers, a byte
slice and surrounding sentinels after 270 calls. Short inputs left both
buffers intact. After entry, the buffers cleared on success, failed fill,
invalid input, cancellation after inversion and failed conversion. Only an
entered byte scope cleared its slice. The [test conversion][conversion] uses
public one-byte residues; BFV witness conversion remains unimplemented.

## Setup and reuse

These historical measurements at `8257ac8` predate D13.

Apple M4 Pro, macOS 27.3.1, Rust 1.95.0 release, Chrome Headless 152.0.7977.54.
Each cell is **fresh setup / warm forward plus normalized inverse**. Times are
medians of 21 samples, subtracting a zero-iteration run from 12 repetitions and
dividing by 12. Warm runs exclude import and pointwise multiplication.

| Implementation | Limbs | Native ms | Browser ms | Guest instructions, millions | Table KiB |
|---|---:|---:|---:|---:|---:|
| Plico | 6 | 0.272 / 1.025 | 0.567 / 2.692 | 11.04 / 122.40 | 768 |
| Isolated scalar | 6 | 1.876 / 0.583 | 4.142 / 4.783 | 884.93 / 103.08 | 3,072 |
| Full fork | 6 | 3.282 / 0.584 | 9.050 / 8.808 | Build failed | 3,072 |
| Plico | 2 | 0.092 / 0.340 | 0.192 / 0.892 | 3.68 / 40.80 | 256 |
| Isolated scalar | 2 | 0.635 / 0.194 | 1.350 / 1.592 | 294.98 / 34.36 | 1,024 |
| Full fork | 2 | 1.174 / 0.194 | 3.167 / 2.958 | Build failed | 1,024 |

Plico starts with a checked ring, supplied roots and caller storage. Setup checks
primality and root order. Setup and both transforms allocate nothing and require
no scratch buffer. Both references allocate four arrays per prime during setup;
the full fork also selects roots and builds temporary vectors. The extraction
assumes prime inputs and computes Shoup factors by division. Table bytes exclude
inputs, metadata, temporary storage and allocator overhead.

[OpenVM 2.1.0][vm] used `nightly-2026-02-28`, RV32IM and I/O. Counts subtract
the same guest with zero iterations from one iteration. The guest compared
the full vectors internally and returned the coefficient count.

[fork]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/src/ntt/native.rs#L60-L157
[butterflies]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/src/ntt/native.rs#L260-L325
[lock]: https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/Cargo.lock#L5270-L5293
[v1]: https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/bfv/params/src/constants.rs#L119-L139
[tests]: ../../crates/math/src/rns/tests/poly.rs#L532-L629
[size]: ../../crates/math/src/rns/poly.rs#L53-L76
[temporary]: ../../crates/math/src/rns/poly/ntt.rs#L57-L92
[conversion]: ../../crates/math/src/rns/tests/poly.rs#L796-L932
[probe]: https://github.com/theinterfold/plico/issues/23
[vm]: https://github.com/openvm-org/openvm/tree/05f3b73e7294fbb6d38155abafc98f1fe2bcfb73
