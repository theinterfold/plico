# Notes for agents

## Write the book with the code

A change is done when the chapter that explains it agrees with it. Update the example, the
numbers, what the mechanism costs and the links to the code in the same change.

The five chapters in `docs/book/src/SUMMARY.md` each answer one question. Add a section where
the reader first needs it. Start with a difficulty. Work a small example by hand before giving
the general rule. Use `secure-16384` and Small for actual sizes. End with the code to read.

Say which results come from the reference implementations, which are proposals and which have
been measured in Plico. Cite a source for a bound and a test for a claim about the code. Keep
the reason for a decision in the decision log and the check for an invariant in the invariant
register. Link to them from the explanation.

Use plain Markdown and stock mdBook. Run `mdbook build docs/book` and `mdbook test docs/book`.
