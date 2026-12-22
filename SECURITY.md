# Security

**Use Plico only with public inputs.** Fixed arithmetic schedules and the
[native and WASM checks](docs/qualification/ntt.md#corrections-and-cleanup)
give no constant-time guarantee. Validation exposes success or failure.

`Residue` clears its stored word on drop. `rns::with_temporary_residues` clears
the supplied slice on return or Rust unwinding. Ordinary polynomial imports
leave storage with the caller. Callers must clear copies, exported values,
conversion buffers and storage outside that slice, including spare capacity.

Drop cannot cover an abort, WASM trap, forced termination or a skipped
destructor. Registers, compiler spills and prior locations of moved values
may retain data.

Report security concerns privately to a Plico maintainer. Never include secret material.
