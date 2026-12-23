# Security

**Use Plico only with public inputs.** Fixed arithmetic schedules and the
[native and WASM checks](docs/qualification/ntt.md#corrections-and-cleanup)
give no constant-time guarantee. Validation exposes success or failure.

`Residue` clears its stored word on drop. `rns::with_temporary_residues` and
`rns::with_temporary_bytes` clear the full supplied slice on return, error or
Rust unwinding. `NegacyclicNtt::with_temporary_product` checks both capacities
first. A short buffer leaves both untouched. Fill operands inside the callback
so cleanup covers both buffers, including unused tails.

Callers must clear ordinary polynomial storage, retained outputs, copies made
by callbacks, unguarded conversions and spare capacity outside supplied slices.
Returning an error cannot undo writes to caller-owned outputs.

Drop cannot cover an abort, WASM trap, forced termination or a skipped
destructor. Registers, compiler spills and prior locations of moved values
may retain data.

Report security concerns privately to a Plico maintainer. Never include secret material.
