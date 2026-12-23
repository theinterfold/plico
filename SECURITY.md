# Security

**Use Plico only with public inputs.** Fixed arithmetic schedules and the
[native and WASM checks](docs/qualification/ntt.md#corrections-and-cleanup)
give no constant-time guarantee. Validation exposes success or failure.
Sampling retries and witness division have no secret-input qualification.
The [public fixtures](docs/qualification/arithmetic.md) authorize no ceremony,
encryption or opening. The application must authenticate inputs and check
proofs, eligibility, execution limits and the noise budget.

`Residue` clears its stored word on drop. `rns::with_temporary_residues` and
`rns::with_temporary_bytes` clear the full supplied slice on return, error or
Rust unwinding. `NegacyclicNtt::with_temporary_product` checks both capacities
first. A short buffer leaves both untouched. Fill operands inside the callback
so cleanup covers both buffers, including unused tails.

Projection, decoding, tensor multiplication and each bounded-product scope
clear admitted scratch, including unused tails. A failed capacity check leaves
cleanup to the caller. `Lift` clears its offset and `Split` clears both halves
of each offset and the carry on drop. Dealing clears local polynomial
coefficients and temporary evaluations.

For share encryption, authenticate the entire label, recipient’s transport key
and share root before accepting a row. A key commitment alone cannot establish
ownership. Supply fresh `u`, `e0` and `e1` per row. After the transport ring
and capacity checks, `Row::encrypt` clears its entire scratch slice, including
ciphertext, quotients and carries. The caller clears the borrowed inputs and
any evidence it copies out. The native commitment replay uses public data only.

Load and authenticate the exact noise share for each slot. A cleared or stale
buffer can pass all residue checks. Before private work, durably reserve the slot
and authorized target one-to-one per key and member. After a successful reservation,
`Opening` clears the supplied share on drop, including after validation or
worker failure. Earlier failures leave the share with the caller. Consuming
one owner cannot prevent a second restore, rollback or concurrent use in a
different process. Persist publications before sending and replay the saved
bytes. Stop if the history is missing or ambiguous.

Callers must clear sampler state, inputs, ordinary polynomial storage, retained
or partial outputs, signed quotients, worker and callback copies, conversion
buffers and spare capacity outside supplied slices. Returning an error cannot
undo writes to caller-owned outputs.

Drop cannot cover an abort, WASM trap, forced termination or a skipped
destructor. Registers, compiler spills and prior locations of moved values
may retain data.

Report security concerns privately to a Plico maintainer. Never include secret material.
