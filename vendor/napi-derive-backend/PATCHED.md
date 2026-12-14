# Patched copy of napi-derive-backend 9.0.0

This directory is `napi-derive-backend` 9.0.0 from crates.io, unpacked from the `.crate` file whose
SHA-256 matches the checksum in `Cargo.lock` before the patch:
`d5cb00f40ad6d2064ce1c7ea998b17ca082012f2cd7b651f5f187da709516bfb`. The source commit is
`3aec61ffbbb72d9da45dbd2a7b84dfb8aef3836b` of https://github.com/napi-rs/napi-rs, path `crates/backend`.
`LICENSE` is the license file of that commit.

The workspace uses it through `[patch.crates-io]` in the root `Cargo.toml`. It is the code generator behind
`#[napi]`, which the Node.js binding uses for its classes.

## Change

`src/codegen/struct.rs` generates `FromNapiRef` and `FromNapiMutRef` for every class. The generated code
starts with a null pointer, lets `napi_unwrap` fill it, and dereferences it without a check. The patch
rebinds the pointer after `napi_unwrap` and adds `if wrapped_val.is_null()` before both dereferences. In
that case the code returns an `InvalidArg` error. The check runs on the new binding because CodeQL does not
follow a check on a variable whose address went to a C function. The lines carry the comment
`libproximity patch`. Nothing else differs from the published crate.

## Updating napi

`napi-derive` requires an exact version of this crate. When `napi-derive` moves to a new version of
`napi-derive-backend`, replace this directory with the new `.crate` file, check its SHA-256 against the
crates.io index, and apply the change again. Drop the copy and the `[patch.crates-io]` entry once the
published crate checks for null itself.
