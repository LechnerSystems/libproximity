# Design changes

A change to a message or storage format, to the cryptography or to the protocol is written down here before
it is implemented. One file per change, numbered: `NNNN-title.md`.

Each RFC has these sections:

1. **Motivation:** the problem, with the finding or issue it comes from.
2. **Specification:** precise enough that a second implementation gives the same bytes.
3. **Security argument:** why the change holds, and what it does not cover.
4. **Alternatives:** what was considered and why it was not chosen.
5. **Open points:** what the maintainer still has to decide.

The status line at the top is one of `draft`, `accepted`, `implemented` or `rejected`. An accepted RFC
changes the whitepaper in the same pull request as its implementation. The whitepaper stays the
specification; the RFC records how the decision was reached.
