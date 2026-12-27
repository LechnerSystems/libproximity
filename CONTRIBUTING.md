# Contributing to libproximity

libproximity protects people against being located. A small mistake in it can reveal where someone lives.
Contributions are welcome, and the rules below exist so that every change can be checked against the design
before it lands.

Everyone who takes part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security vulnerabilities

Do not report a vulnerability in an issue or a pull request. Follow [SECURITY.md](SECURITY.md).

## Start with an issue

Every contribution starts with an issue, also a small fix. Describe the problem or the proposal and wait
until the maintainer agrees to a solution. A pull request without an issue on which the maintainer agreed
is closed.

[WHITEPAPER.md](WHITEPAPER.md) describes the design, and the code follows it. The maintainer decides on
changes to the protocol, the message and storage formats, the cryptography, the public API and the
whitepaper. If a change alters behaviour that the whitepaper describes, the issue settles the new text and
the pull request changes the whitepaper together with the code.

## Contributor License Agreement

Before a pull request can be merged, every author of its commits accepts the
[Contributor License Agreement](CLA.md) once. Read it, then add this row to the end of the table in
[CLA-SIGNATURES.md](CLA-SIGNATURES.md), in a commit of your own in your first pull request:

```
| your-github-login | Your Name | 1.1 | 2026-12-15 |
```

Use the version at the top of CLA.md and the date of the day you accept it, written as YYYY-MM-DD. Add
nothing else to the file: the check fails on any other added line. The commit must carry the email of
your GitHub account, so that GitHub links it to you. Sign every commit of your pull request with a GPG, SSH or
S/MIME key that is registered with your GitHub account, so that GitHub shows it as "Verified": anyone can write
your email into a commit, so the check counts only commits whose signature GitHub verified for their author.
The check "CLA" fails until every author has a row and every commit carries such a signature.
Someone else cannot sign for you: a pull request counts only the row of its own author. A new version of the
agreement has to be accepted again with a new row.

In short, the agreement says:

- You keep the copyright in your contribution.
- You give Julian Lechner a permanent license to it, including a license to your patents that the
  contribution uses.
- Julian Lechner may license your contribution under any license, also a commercial or proprietary one.
  He always also offers it under the license the project had on the day you submitted it, today MPL-2.0.
- You confirm that you have the right to grant this. If you are employed, your employer has approved it in
  writing.

The agreement keeps the project able to change its license or to offer other terms. The text in
[CLA.md](CLA.md) is what counts, not this summary.

## Work you did not write

Do not submit code, text or data that someone else wrote unless the issue settled it first. Name the
source, its author and its license in the issue. Code from another project keeps its license and its
notices. A patched copy of a dependency goes under `vendor/` with a file that records where it comes from
and what was changed, like `vendor/napi-derive-backend/PATCHED.md`.

## Tools that generate code or text

You may use them. You are the author of what you submit:

- Read, understand and test every line before you submit it.
- Name the tool in the description of the pull request. A `Co-Authored-By:` line in the commit is welcome.
- Do not submit output that reproduces code or text of others, and only output that you may license under
  the CLA.

## Development

The toolchain is pinned in `rust-toolchain.toml`. [README.md](README.md) lists the commands to build and
test every package. This is the list of checks that CI runs (`.github/workflows/build.yml`) and that a pull
request must pass. Run them before you open one:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --exclude libproximity-node --exclude libproximity-wasm --all-features --locked
cargo test -p libproximity --locked
cargo test --release -p libproximity-ffi --test residue --locked
python3 test-vectors/generate.py --check
RUSTDOCFLAGS="-D warnings" cargo doc -p libproximity --all-features --no-deps --locked
cargo build -p libproximity-ffi --features csharp --locked
git diff --exit-code -- bindings/dotnet/LibProximity/NativeMethods.g.cs
cargo build -p libproximity-ffi --no-default-features --locked --target-dir target/no-pairing
cargo deny --locked check
cargo deny --manifest-path fuzz/Cargo.toml --config deny.toml --locked check advisories bans sources
cargo +1.90 check --workspace --all-targets --all-features --locked
cargo +nightly miri test -p libproximity-ffi --locked
cargo +nightly fuzz run parse -- -max_total_time=120 -max_len=16384
cargo +nightly fuzz run -s none sequence -- -max_total_time=120 -max_len=194 -len_control=0
```

`+1.90` is the oldest supported Rust version, `rust-version` in `Cargo.toml`. CI uses the nightly of `NIGHTLY`
in `build.yml`. cargo-fuzz does not run on Windows with the GNU toolchain. The job `constant-time` in
`build.yml` runs the constant-time test, which needs valgrind on x86_64 or arm64 Linux.

Run the smoke tests from the README of every language your change reaches: C, .NET, Node.js and the
browser package. The test command leaves out the Node.js and browser crates; their smoke tests cover them. If
you add a parser, add it to `fuzz/fuzz_targets/parse.rs`.

- New logic comes with a test. A bug fix comes with a test that fails without the fix.
- A changed message or storage format gets a new version byte. It also gets new domain labels whenever the
  derivation of a key or value changes; a format that only adds or moves fields keeps its labels. The tests
  with known answers must fail until it does.
- Every public item of the core crate has a doc comment.
- Do not edit `bindings/dotnet/LibProximity/NativeMethods.g.cs` by hand. Regenerate it with
  `cargo build -p libproximity-ffi --features csharp`.
- A new source file starts with the license notice:

  ```rust
  // Copyright (c) 2026 Julian Lechner
  // This Source Code Form is subject to the terms of the Mozilla Public
  // License, v. 2.0. If a copy of the MPL was not distributed with this
  // file, You can obtain one at https://mozilla.org/MPL/2.0/.
  ```

## Commits and pull requests

Write commit messages in English as [Conventional Commits](https://www.conventionalcommits.org/):
`type(scope): subject`, with the subject in the imperative and without a full stop. The body says what
changed and why. Mark a breaking change with `!` before the colon or with a `BREAKING CHANGE:` footer.
Breaking are a changed public API in any language, a changed C ABI, and a changed message or storage
format. The release workflow reads these marks.

Keep commits small, with one topic each, and make every commit build and pass the tests.

The description of a pull request links the issue, says what changed and why, lists the checks you ran and
names any tool that generated code or text. The maintainer reviews it and may ask for changes.
