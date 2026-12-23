# Notes for agents

Keep each change scoped to the agreed task. Hide implementation details behind small interfaces.
Skip pass-through wrappers and abstractions without a second use.

Base design and toolchain choices on Plico's own requirements. Consumer-specific
workarounds belong in the consumer or its adapter.

Keep documentation concise. Describe what Plico provides, its limits and what callers must
supply. Keep details about specific consumers with the relevant integration or test evidence.

- For new behavior, start with a failing test at the owner's boundary. Check arithmetic
  independently and include a rejection case for each binding.
- For each arithmetic issue, review upstream tests and fixes.
  Explain the arithmetic and the mistake each test catches in its comments.
- Keep each operation, its mathematical statement, witness and tests together. Implement each
  binding once.
- Pass context and randomness explicitly. No ambient entropy, clocks, environment reads or
  mutable globals in the libraries.
- Use types to prevent invalid transitions. Check shapes, contexts and residues at entry.
- Document intermediate bounds. Select algorithms and workspace sizes from public parameters.
- Name who clears every secret copy, including scratch and conversion buffers.
- Preserve canonical values and commitments across targets and schedules.
- Justify each dependency or optimization with a concrete need and its cost.
- Check the [origin of dependencies and borrowed code](https://github.com/theinterfold/plico/issues/4)
  before use. Include transitive and optional dependencies, copies and ports. The same rules
  apply to tests, benchmarks and experiments.

Keep public contracts next to the code and proposals in issues. Update an
[invariant](docs/architecture/invariants.md) and its check together.
Record non-obvious tradeoffs and justified exceptions in the
[decision log](docs/architecture/decisions.md).

Run `bash testing/test.sh` for fast checks, including `cargo check --workspace --locked`.
Run `bash testing/test.sh full` before pushing.
