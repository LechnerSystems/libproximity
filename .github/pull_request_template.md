Closes #

## What and why

## Checks

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
- [ ] `cargo test --workspace --exclude libproximity-node --exclude libproximity-wasm --all-features --locked`
- [ ] `cargo deny --locked check`
- [ ] Smoke tests of the affected bindings:
- [ ] Breaking changes are marked with `!` or `BREAKING CHANGE:`
- [ ] README and whitepaper are updated where behaviour changed

## Tools

Tools that generated code or text, if any:

On your first pull request, accept the [CLA](https://github.com/LechnerSystems/libproximity/blob/main/CLA.md) with a row in `CLA-SIGNATURES.md`, as CONTRIBUTING.md describes.
