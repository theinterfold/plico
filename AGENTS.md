# Notes for agents

Keep each change scoped to the agreed task. Add dependencies only when the code needs them.

Write the book alongside the implementation. Add or update the relevant section in the same
change as the code it explains. Keep proposals in issues until the code lands.

Run `cargo check --workspace --locked`. For book changes, run `mdbook build docs/book` and
`mdbook test docs/book`.
