# Instructions for AI agents

This file is for AI coding agents that work in this repository. `AGENTS.md` and `CLAUDE.md` point here.
It adds the rules that agents tend to miss. It does not repeat the project documents, so read them first.

## Read first

| File | What it settles |
| --- | --- |
| [README.md](README.md) | What the library does, which layers an app needs, installation and usage per language, versions, repository layout, build and test commands |
| [RELEASING.md](RELEASING.md) | How the maintainer starts a release, marks breaking changes and sets up the release signature |
| [WHITEPAPER.md](WHITEPAPER.md) | The design. The code follows it, not the other way round |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Issue first, checks before a pull request, commit format, license notice for new files |
| [CLA.md](CLA.md) | The contributor license agreement every author accepts before a merge, with a row in [CLA-SIGNATURES.md](CLA-SIGNATURES.md) |
| [SECURITY.md](SECURITY.md) | How vulnerabilities are reported and what is in scope |
| [LICENSE](LICENSE) | Mozilla Public License 2.0 |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Contributor Covenant 2.1 for issues, discussions and reviews |

libproximity protects people against being located. A small mistake can reveal where someone lives. Treat
every change as security relevant.

## Decisions

- The whitepaper is the specification. Implement what it describes.
- Ask the maintainer before you make a decision the whitepaper does not cover: architecture, protocol,
  message or storage format, cryptography, public API, dependencies, CI or release process. Present the
  options with their trade-offs and a recommendation. Do not pick one silently.
- Do not edit WHITEPAPER.md without the maintainer's agreement. When a change alters behaviour the
  whitepaper describes, propose the new text and wait for approval.
- The whitepaper holds technical details only: design, standards, formats, limitations. No roadmap, no
  project status, no release plans.

## Architecture rules

- The library only computes. It has no network, file or database access. The app stores all data.
- Layer 1 (`grid`, `bands`), layer 2 (`limits`) and layer 3 (`pairing`) are described in the README and the
  whitepaper. Layer 3 and the release signature sit behind the Cargo feature `pairing`.
- Every binding calls the C ABI in `crates/libproximity-ffi`. Do not let a binding call the Rust crate
  directly. Keys, messages and stored states cross the boundary as byte arrays in the message format of the
  whitepaper, cells as MGRS references.
- Every exported C function returns 0 or a code of the error model (WHITEPAPER.md, "Error model") and
  catches panics before they cross the boundary. Keep that for new functions.
- A change to the C ABI touches all of these together: `crates/libproximity-ffi/src/lib.rs`, the header
  `crates/libproximity-ffi/include/libproximity.h`, `crates/libproximity-ffi/src/bridge.rs`, the
  regenerated `NativeMethods.g.cs`, the .NET wrapper, the uniffi, Node.js and WASM bindings, every smoke
  test, and the whitepaper section "C ABI".
- Return an error instead of panicking on input from outside. A panic is acceptable only for a state the
  code has already checked, with a message that says where it was checked.

## Cryptography rules

- Do not implement cryptographic primitives. Use the RustCrypto crates the whitepaper names
  ("Implementations in Rust").
- The cryptography crates are pinned to exact versions (`=x.y.z`) in `crates/libproximity/Cargo.toml`.
  Raising one is a maintainer decision.
- Random numbers come from the operating system through `getrandom` (`SysRng`). There is no DRBG in the
  library. Do not add one, and do not seed anything from time or counters.
- Do not enable `hazmat` or similar features of the cryptography crates. ML-DSA signs with
  `sign_randomized`, ML-KEM encapsulates with `encapsulate_with_rng(&mut UnwrapErr(SysRng))`.
- Keep secrets in types that zeroize on drop. Compare secrets in constant time. Never log or print a key,
  a pair key, a chain key or a position.
- A changed message or storage format gets a new version byte. It also gets new domain labels whenever the
  derivation of a key or value changes; a format that only adds or moves fields keeps its labels. The tests
  with known answers in `pairing` must fail until it does. Never "fix" such a test by updating the expected bytes
  alone.

## Building and testing

The toolchain is pinned in `rust-toolchain.toml`. Run what CI runs (`.github/workflows/build.yml`):

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --exclude libproximity-node --exclude libproximity-wasm --all-features --locked
cargo test -p libproximity --locked
cargo test --release -p libproximity-ffi --test residue --locked
python3 test-vectors/generate.py --check
cargo build -p libproximity-ffi --features csharp --locked
git diff --exit-code -- bindings/dotnet/LibProximity/NativeMethods.g.cs
RUSTDOCFLAGS="-D warnings" cargo doc -p libproximity --all-features --no-deps --locked
cargo build -p libproximity-ffi --no-default-features --locked --target-dir target/no-pairing
cargo deny --locked check
cargo deny --manifest-path fuzz/Cargo.toml --config deny.toml --locked check advisories bans sources
cargo +1.90 check --workspace --all-targets --all-features --locked
cargo +nightly miri test -p libproximity-ffi --locked
cargo +nightly fuzz run parse -- -max_total_time=120 -max_len=16384
```

`cargo deny` checks advisories, licenses and sources against `deny.toml`. The `+1.90` line checks the oldest
supported Rust version, `rust-version` in `Cargo.toml`. Raising it is a maintainer decision. On the Windows GNU toolchain the `+1.90` check needs
`--exclude libproximity-node --exclude libproximity-wasm`. Miri looks for
undefined behaviour in the unsafe code of the C ABI. CI uses the nightly date in `NIGHTLY` of
`.github/workflows/build.yml`.

- The core crate warns on missing documentation. Every public item gets a doc comment.
- `crates/libproximity/examples/nearby.rs` and `pairing.rs` show the layers as an application uses them and
  assert their results. CI only compiles them. Run both when you change a layer, and keep them and the usage
  examples of the README in step with the API.
- `fuzz/fuzz_targets/parse.rs` feeds every parser of outside data. A new message type, stored state or other
  `from_bytes` gets a branch there. cargo-fuzz does not run on Windows with the GNU toolchain.

The README lists the smoke tests for C, .NET, Node.js and the browser package. Run those of every language
your change reaches.

- The workspace leaves the Node.js and WASM crates out of `default-members`. Lint them with `-p`.
- The Node.js binding does not link on the Windows GNU toolchain. Check it there with
  `cargo clippy -p libproximity-node --target x86_64-unknown-linux-gnu --all-targets --locked -- -D warnings`.
  Lint the browser binding with `--target wasm32-unknown-unknown`.
- Android, Swift, iOS, Mac Catalyst and the Node.js addon build only in CI on most machines. If you cannot
  build a package locally, say that it is verified only in CI. Never claim a check passed that you did not
  run.
- New logic comes with a test. A bug fix comes with a test that fails without the fix.

## Generated and vendored files

| Path | Rule |
| --- | --- |
| `bindings/dotnet/LibProximity/NativeMethods.g.cs` | Generated by csbindgen from `crates/libproximity-ffi/build.rs`. Never edit by hand |
| Kotlin and Swift sources | Generated by uniffi in CI. Not in the repository |
| `bindings/node/index.js`, `index.d.ts`, `*.node`, `bindings/wasm/pkg/` | Build output, ignored by Git |
| `vendor/napi-derive-backend` | Patched copy under MIT. Keep `PATCHED.md` current when you change it, and do not add the MPL notice |
| `Cargo.lock`, `fuzz/Cargo.lock`, `bindings/node/package-lock.json` | Change only through `cargo` or `npm`, never by hand |

## License notices

The project is under MPL-2.0. Every own source file starts with this notice, in the comment syntax of its
language. Shell scripts put it after the shebang line.

```rust
// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
```

Do not copy code from other projects without the maintainer's agreement. Code from elsewhere keeps its
license and notices. Do not reproduce code or text of others from memory.

## CI and supply chain

- `ci.yml` runs on pushes and pull requests and calls `build.yml`. For pull requests it sets `fast`: the Apple
  job builds without LTO, and the Node.js consumer tests run on one Node.js version. `cd.yml` releases and is started by
  hand on `main`. It stops first if `ci.yml` is not green for that commit. `fuzz.yml` fuzzes for an hour every week.
- `cla.yml` runs `.github/check-cla.sh` on `pull_request`: every commit author needs a row in
  `CLA-SIGNATURES.md`. It runs the script of the base branch and must never check out or run code of the pull
  request. Never add a row for someone else.
- `.github/CODEOWNERS` names the maintainer as reviewer of every change.
- Pin every action to a full commit SHA with the version as a comment. Pin installed tools with
  `--locked --version`.
- Workflows default to `permissions: contents: read` and check out with `persist-credentials: false`. Give a
  job more permissions only where it publishes.
- Never put a token, key or password in a file, a command line, a log or a commit. Read tokens from the
  environment.
- Adding a dependency is a maintainer decision. Prefer the standard library and the crates already in
  `Cargo.lock`. A new license in `deny.toml` or an ignored advisory is a maintainer decision too.
- Dependabot (`.github/dependabot.yml`) proposes updates. Review an update of `geoconvert` or a
  cryptography crate against the whitepaper before it is merged.

## Releases and breaking changes

The README section "Versions" defines the version scheme and what counts as breaking. RELEASING.md describes
the release run. Mark a breaking commit with `!` before the colon or a `BREAKING CHANGE:` footer.
`.github/check-breaking.sh` and `cargo-semver-checks` stop a release that breaks without a raised minor or
major version.

## Git

- Commit and push only when the maintainer asks for it, each time. Do not create branches, tags or pull
  requests on your own.
- Never force-push, rewrite published history, or discard uncommitted work.
- Commits follow CONTRIBUTING.md: Conventional Commits in English, small, one topic each, every commit
  builds and passes the tests. Add a `Co-Authored-By:` line that names the agent.
- The repository uses SHA-256 object names. Some tools that read Git metadata fail on that; the .NET build
  turns its source control queries off in `bindings/dotnet/Directory.Build.props` for this reason.
- The index stores LF line endings. Keep the line endings of a file as they are and do not commit
  whole-file line-ending changes.
- Never commit IDE folders such as `.idea/`, build output or local configuration.

## Writing

- Repository content is in English: code, comments, docs, commit messages.
- Write plain technical prose. Comment the reason the code cannot show, not what it does.
- When a change alters an API, a format or behaviour, update the README, the whitepaper (after approval)
  and the comments it affects in the same change.

## Security

- Report a vulnerability you find as described in SECURITY.md. Never in an issue, a pull request or a
  commit message.
- Run the attack test suite (`harness`) only against your own systems or with the operator's permission.
- The whitepaper section "Limitations and open questions" lists known weaknesses. Do not present them as new
  findings, and do not weaken a limit in `limits.rs` without an approved issue.
