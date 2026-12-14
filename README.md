# libproximity

libproximity lets an app show how near two people are without giving away where they are. It snaps
positions to a fixed grid, answers with distance bands, limits what one account can probe, and offers a
private proximity test in which the server learns no position. [WHITEPAPER.md](WHITEPAPER.md) describes the
design and the standards behind it.

The library only computes. It has no network or database access, so the app calls it on the server or the
device and stores all data itself.

The API documentation of the latest release is at https://lechnersystems.github.io/libproximity/.

The code has had no external audit. Do not use layer 3 in production before one.

## Layers

| Layer | Module | What it does |
| --- | --- | --- |
| 1 | `grid`, `bands` | MGRS cells of 10 km or 1 km, distance between cell centres, distance bands |
| 2 | `limits` | Speed rule with lockout, cells per hour, query budget per target, Sybil signal |
| 3 | `pairing` | Hybrid key exchange (P-384 and ML-KEM-1024), hybrid signatures (ECDSA and ML-DSA-87), private equality test |
| | `harness` | Attack test suite that an app runs against its own location API |

Layer 3 and the release signature sit behind the Cargo feature `pairing`.

## Rust

```toml
[dependencies]
libproximity = { git = "https://github.com/LechnerSystems/libproximity", tag = "v<version>" } # replace with the tag of a release
```

```rust
use libproximity::{Bands, Grid, LatLng};

let grid = Grid::default(); // 10 km squares, Grid::mgrs(1000) for 1 km
let a = grid.snap(LatLng { lat: 48.2082, lng: 16.3738 })?;
let b = grid.snap(LatLng { lat: 48.1920, lng: 16.3150 })?;

let bands = Bands::new(&[10_000, 25_000, 50_000, 100_000])?; // limits in metres, chosen by the app
let band = bands.between(&a, &b)?;
```

The app stores only `a.reference()`, for example `33UXP04`.

To run the attack test suite against your own API, implement `harness::Adapter` in a small Rust program and
call `harness::main`. [tests/harness_reference.rs](crates/libproximity/tests/harness_reference.rs) holds a
sample application that passes and a leaky one that fails. Run the suite only against your own systems or
with the operator's permission.

## Packages

Each release is built from one commit. NuGet, Maven and npm packages go to GitHub Packages, which asks for
a GitHub token on every install, also for public packages. The crate file is attached to the GitHub
release. The Swift package lies in the commit of the release tag with its `.xcframework`, so it also
resolves from a private repository.

| Platform | Package | Source |
| --- | --- | --- |
| Rust | `libproximity` | Git dependency on the release tag, or the `.crate` file of the release |
| .NET and MAUI | NuGet `LibProximity` | `https://nuget.pkg.github.com/LechnerSystems/index.json` |
| Android | Maven `at.lechner-systems:libproximity` | `https://maven.pkg.github.com/lechnersystems/libproximity` |
| iOS, Mac Catalyst and macOS | Swift package `LibProximity` | This repository at the release tag |
| Node.js | npm `@lechnersystems/libproximity` | `https://npm.pkg.github.com` |
| Browser | npm `@lechnersystems/libproximity-wasm` | `https://npm.pkg.github.com` |
| C | `libproximity.h` | [crates/libproximity-ffi/include](crates/libproximity-ffi/include/libproximity.h) |

Every file of a GitHub release carries a signed build provenance that names the workflow run and the
commit it was built from. Check a downloaded file with
`gh attestation verify <file> --repo LechnerSystems/libproximity`.

The Linux libraries of the NuGet and the Node.js package run on x64 and arm64 with glibc 2.17 or newer.
The NuGet package also carries the libraries for Android, iOS and Mac Catalyst.

Every binding calls the same C functions. Keys, messages and stored states cross that boundary as byte
arrays in the message format v1, cells as MGRS references.

```csharp
using LibProximity;

var grid = Grid.Default();
var a = grid.Snap(48.2082, 16.3738);
var b = grid.Snap(48.1920, 16.3150);

var bands = new Bands(10000, 25000, 50000, 100000);
var band = bands.Between(a, b);
```

## Repository layout

| Path | Content |
| --- | --- |
| `crates/libproximity` | The Rust crate |
| `crates/libproximity-ffi` | C ABI, header, and the generator for the C# P/Invoke file |
| `bindings/dotnet` | .NET wrapper and a smoke test |
| `bindings/uniffi` | Kotlin and Swift bindings |
| `bindings/android` | Gradle project of the AAR |
| `bindings/swift` | Template of the Swift package manifest |
| `bindings/node`, `bindings/wasm` | Node.js addon and browser package, with one shared smoke test |

## Building and testing

```sh
cargo test --all-features                                    # core, C ABI and uniffi crate
cargo build -p libproximity-ffi --features csharp            # regenerate the C# P/Invoke file
dotnet run --project bindings/dotnet/Smoke -p:NativeLib=<absolute path of the built C library>
wasm-pack build bindings/wasm --target nodejs --out-dir pkg && node bindings/js-smoke.cjs bindings/wasm/pkg/libproximity_wasm.js
cd bindings/node && npm ci && npm run build && npm test
```

`cargo test` at the repository root leaves out the Node.js and browser crates. Build those with `-p`.

## Releases

A version is `MAJOR.MINOR.YYDDDhhmm`, for example `0.1.263450827`. Major and minor are the first two parts
of `version` in `Cargo.toml` and are raised by hand. The patch number is the time of the released commit in
UTC: two digits of the year, the day of the year, hour and minute. All packages of a release carry the same
version. `sh .github/version.sh` prints the version of the commit that is checked out.

To release the newest commit of `main`, start the workflow `Continuous Deployment` on `main`. To raise major
or minor first, change `version` in `Cargo.toml` (keep `.0` as its last part), run `cargo build` so that
`Cargo.lock` follows, and merge both files.

A breaking change raises the minor while the major is 0, and the major after that. A dependency on `^0.1`
accepts every `0.1.x`, so a patch number must never carry one. Breaking are a changed public API in any
language, a changed C ABI, and a changed message or storage format. A changed format also gets a new
version byte and new labels, and the tests with known answers fail until it does. Mark the commit with `!`
before the colon of its subject or with a `BREAKING CHANGE:` footer. The workflow stops if such a commit
lies after the last release and major and minor are still the same (`.github/check-breaking.sh`). It also
compares the public Rust API with the last release through `cargo-semver-checks`. That catches some
breaking changes in a commit without a mark, for example a changed number of parameters or a new variant of
an enum. It does not compare the types of parameters and return values, and it does not cover the C ABI,
the other languages or the formats.

The workflow builds all packages, writes the SHA-384 checksums of the package files to `SHA384SUMS`, creates
the tag `v<version>` and the GitHub release, and publishes to GitHub Packages. The tag points to one commit
on top of `main` that adds the Swift package: `Package.swift`, the generated Swift code and the
`.xcframework`.

If a publish step fails, choose "Re-run failed jobs" on that run. The release job then takes the files the
first attempt built and skips what is already published. A new run of `Continuous Deployment` for the same commit stops when
its Swift binary differs from the one in the tag. In that case release a newer commit.

### Release signature

Every release carries `SHA384SUMS.sig`, an ECDSA P-384 and ML-DSA-87 signature over `SHA384SUMS`. To set it
up once:

```sh
cargo run --example release --features pairing -p libproximity -- keygen <folder>/release-key.pub <folder>/release-key.secret
```

Use a folder outside the repository, so the secret key cannot end up in a commit. Keep a copy of
`release-key.secret` in a password manager or on encrypted offline storage: a lost key means a new one,
and users have to learn to trust it first. Copy `release-key.pub` to the repository root, commit it and
publish its SHA-256 hash in a second place that does not depend on this repository. Create
the environment `release` in the repository settings and give it required reviewers. Under "Deployment
branches and tags", allow only the branch `main`, so that a workflow on another branch cannot ask for the
key. Turn off "Allow administrators to bypass configured protection rules". Store the content of
`release-key.secret` as the secret `LP_RELEASE_KEY` of that environment, and delete the file. Do not store
the key as a repository secret: every job could read it without a review.

With one maintainer the reviewer is the person who starts the release, so the review is a second look by
the same person. Someone with administrator rights on the repository can change these rules.

The release job stops before it tags or publishes anything if the secret or `release-key.pub` is missing,
or if the signature does not verify against `release-key.pub`.

To check a release:

```sh
cargo run --example release --features pairing -p libproximity -- verify SHA384SUMS SHA384SUMS.sig release-key.pub
sha384sum --check SHA384SUMS
```

The signature covers `SHA384SUMS`, which lists the package files attached to the GitHub release. No package
manager checks it: compare the installed package file with `SHA384SUMS` by hand. The Swift package takes the
`.xcframework` from the commit of the release tag and not from the release. To check it, unpack
`LibProximityFFI.xcframework.zip` from the release and compare it with the files in the tag commit.

## License

Copyright (c) 2026 Julian Lechner. Licensed under the [Mozilla Public License, version 2.0](LICENSE) (`MPL-2.0`).
The copyleft applies per file: changed files of the library stay under the MPL, the rest of an application
keeps its own license. For other license terms, write to office@lechner-systems.at.
