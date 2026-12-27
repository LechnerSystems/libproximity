# libproximity

[![Continuous Integration](https://github.com/LechnerSystems/libproximity/actions/workflows/ci.yml/badge.svg)](https://github.com/LechnerSystems/libproximity/actions/workflows/ci.yml)
[![License: MPL-2.0](https://img.shields.io/badge/License-MPL--2.0-blue.svg)](LICENSE)
[![crates.io downloads](https://img.shields.io/crates/d/libproximity?label=crates.io%20downloads)](https://crates.io/crates/libproximity)
[![nuget.org downloads](https://img.shields.io/nuget/dt/LibProximity?label=nuget.org%20downloads)](https://www.nuget.org/packages/LibProximity)
[![npm downloads, Node.js](https://img.shields.io/npm/d18m/@lechnersystems/libproximity?label=npm%20downloads%20%28Node.js%29)](https://www.npmjs.com/package/@lechnersystems/libproximity)
[![npm downloads, browser](https://img.shields.io/npm/d18m/@lechnersystems/libproximity-wasm?label=npm%20downloads%20%28browser%29)](https://www.npmjs.com/package/@lechnersystems/libproximity-wasm)

libproximity reduces what a location feature gives away. Layers 1 and 2 run on the server with positions in
the clear and reveal a fixed cell (10 km or 1 km) to anyone who may query. Layer 3 tells two paired people
whether they are within a set distance. The server does not learn their positions, provided that both have
verified each other's key, the operator controls no account they are paired with, and the app does not react
to a match in a way the server can see. A paired person can always find the other's cell; the library limits
how fine that cell is and how fast it can be found. [WHITEPAPER.md](WHITEPAPER.md) describes the design and
the standards behind it.

The library only computes. It has no network or database access, so the app calls it on the server or the
device and stores all data itself.

The API documentation of the latest release or prerelease is at https://lechnersystems.github.io/libproximity/.

The code has had no external audit. Consider that before you rely on layer 3.

## Which layers you need

| You want to | Layer | Runs on | Your app stores |
| --- | --- | --- | --- |
| Show people nearby with a coarse distance | 1 | Server | One cell reference per account, for example `33UXP04` |
| Stop spoofed positions, query series and fake accounts from narrowing down a position | 2, with 1 | Server | One limit state and one `StickyCell` per account, one Sybil state per target and device or network |
| Let two people learn whether they are close, without the server learning where they are | 3 | Both devices and the server | On each device its secret keys, its server key and one `Client` state per pair. On the server one server key per account, the pair bindings and one state per pair and direction |

Grid and bands limit what one query reveals. The limits restrict how many queries an attacker can combine,
for example by moving the own position step by step around a target. Layer 3 uses a hexagonal grid of its own
and does not need layer 1.

| Layer | Module | What it does |
| --- | --- | --- |
| 1 | `grid`, `bands` | MGRS cells of 10 km or 1 km, distance between cell centres, distance bands |
| 2 | `limits` | Speed rule with lockout, cells per hour, query budget per target, Sybil signal |
| 3 | `pairing` | Hybrid key exchange (P-384 and ML-KEM-1024), hybrid signatures (ECDSA and ML-DSA-87), private equality test |
| | `harness` | Attack test suite that an app runs against its own location API, behind the Cargo feature `harness` |

Layer 3 and the release signature sit behind the Cargo feature `pairing`.

Two programs show the layers the way an application uses them, with comments on what runs where and what
gets stored:

- [examples/nearby.rs](crates/libproximity/examples/nearby.rs): position updates and a "who is nearby" query
  with layers 1 and 2. Run it with `cargo run --example nearby -p libproximity`.
- [examples/pairing.rs](crates/libproximity/examples/pairing.rs): keys, a key exchange with mutually scanned
  QR codes, registration, the private proximity test of layer 3 on the fixed schedule of `Client`, and a
  renewal with pinned keys. Run it with
  `cargo run --example pairing --features pairing -p libproximity`.
- [examples/reference-server](examples/reference-server): a server for layer 3 on SQLite, with the conditional
  writes, role checks and restore handling the whitepaper requires. Copy it with the same care as the library.

The whitepaper sections "Binding to accounts", "Server state" and "Query budget" list what the server must
check around layer 3.

### Using layer 3 safely

A peer that someone pairs with can test any cell, a few guesses per run, and finds that person's cell, a
hexagon of the side length the app sets, within hours. Someone who sees a cell over weeks learns home and
work. No cryptography removes either, so the app decides who may see whom:

- Show a distance or a match only between two people who both agreed to it.
- Before pairing, check the other person's identity key: in person with `Peer::verified_by_qr` and a scanned
  QR code of `IdentityKey::fingerprint`, at a distance with `Peer::verified_by_digits` and the 30 digits the
  other screen shows (`identity::own_digits`). `ChainKey::peer_verified` tells the app whether that happened.
  Keep the key with `identity::check_pin`; after `KeyChanged` only a new check continues the pairing.
- Start the chains with an end at most 30 days ahead. Run a new key exchange before a chain ends: a chain or
  client after its end gives `Expired` and cannot pass its sticky cell on. Delete the old chains only after the
  new exchange is confirmed.
- Use one `side_m` for every pair of the app. Peers who see the same person in cells of different sizes can
  intersect them and get an area smaller than one cell. The library sees one pair at a time and cannot check it.
- Renew a verified pair with `Peer::verified_by_pin`. A new key whose peer was not verified gives `InvalidConfig`
  when the old chain was verified, also with `allow_unverified`.
- Let the client upload (`pet::client::Client` in Rust, `Client` in the bindings, `lp_client` in C): it sends
  the same messages in every slot, with or without a position and with or without a match. After a new key
  exchange, `Client::renew` gives the next client and keeps the schedule; with a
  shorter `min_interval_s` its first tick waits for the end of the old slot. React to a match only on the device, never with a request the server can see.
- An export of a secret, a chain or a client is a copy outside the library. In Kotlin, Swift and JavaScript the
  library cannot erase it: overwrite the returned array or `Buffer` with zeros (`fill(0)` in JavaScript) once it
  is stored, and do not keep it.
- Show a match as "nearby", never as "less than the radius away". It concerns where the other person was at
  their last batch, which can be up to `max_age_s` old. In most places a match can mean up to about the
  radius plus twice the margin plus twice the side length, or 2.7 side lengths for cells of 20 km, which
  always reach a strip edge. Where the grid merges cells it reaches further: about 3.2 side lengths near the
  edge of a one-degree strip of latitude, and about 4.3 near the 180th meridian. The test
  `a_match_stays_within_the_stated_reach` in `pairing/pet/cells.rs` checks the radius plus twice the margin
  plus five side lengths at sampled positions. The bound is measured, not proven.
- `RunTampered` means the server or the peer changed a run. Stop the pairing and offer a new one with a check
  of the keys, without blaming either side.
- Store chains and secret keys on the device only: in the iOS keychain with
  `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, on Android encrypted with a key from the Android
  Keystore and excluded from backups. After a change of device the two pair again.
- In layer 1, use long time slots and the same cell size for everyone who sees a person. A coarser cell only
  around home gives that zone away: its shorter MGRS reference shows when the person is there.

The section "Limitations and open questions" of the whitepaper lists what stays open, including web clients and
an operator that holds accounts of its own.

## Installation

Each release is built from one commit, and all its packages carry the same version. Replace `<version>`
below with the version of a [release](https://github.com/LechnerSystems/libproximity/releases), for example
`0.1.263450827`.

The crate is on crates.io, the .NET package on nuget.org, the npm packages on npmjs.com and the Android package
on Maven Central.

| Platform | Package | Requires |
| --- | --- | --- |
| Rust | `libproximity` | Rust 1.90 or newer |
| .NET and MAUI | NuGet `LibProximity` | .NET 10. Runs on Linux x64 and arm64 with glibc 2.17 or newer, Windows x64, macOS, Android (arm64-v8a, armeabi-v7a and x86_64, not x86), iOS and Mac Catalyst |
| Android | Maven `at.lechner-systems:libproximity` | Android 7.0 (API 24) or newer |
| iOS, Mac Catalyst, macOS | Swift package `LibProximity` | iOS 13, Mac Catalyst 14, macOS 11 |
| Node.js | npm `@lechnersystems/libproximity` | Node.js 22 or later. Ships binaries for Linux (glibc 2.17 or later; x64 and arm64), macOS (x64 and arm64) and Windows (x64). It does not run on Linux with musl, such as Alpine |
| Browser | npm `@lechnersystems/libproximity-wasm` | A browser with WebAssembly |
| C | `libproximity.h` | Built from source |

### Rust

```toml
[dependencies]
libproximity = "<version>"
# with layer 3, add: features = ["pairing"]
```

The `.crate` file of each release is also attached to the GitHub release.

### .NET

```sh
dotnet add package LibProximity --version <version>
```

### Android

The package is on Maven Central. In the `build.gradle.kts` of the app module:

```kotlin
dependencies {
    implementation("at.lechner-systems:libproximity:<version>")
}
```

Give the exact version, not a dynamic one such as `0.1.+` or a range. Gradle and Maven count a version with
the suffix `-pre` as part of such a range, so it could resolve to a prerelease.

The native libraries of the AAR come from NDK 30.0.16248370. The 64-bit libraries are aligned to 16 KB pages.
The AAR works from API 24 on and ships R8 keep rules for JNA and the generated binding
([consumer-rules.pro](bindings/android/consumer-rules.pro)), so an app that shrinks with R8 needs none of its own.

### Swift

The package lies in the commit of the release tag, together with its `.xcframework`. In Xcode,
add the package `https://github.com/LechnerSystems/libproximity`, or in `Package.swift`:

```swift
.package(url: "https://github.com/LechnerSystems/libproximity", .upToNextMinor(from: "<version>"))
```

### Node.js and browser

```sh
npm install @lechnersystems/libproximity@<version>        # Node.js
npm install @lechnersystems/libproximity-wasm@<version>   # browser
```

The browser package has layers 1 and 2 only. In a web page the server delivers the code, so layer 3 could not
protect against that server there.

### C

There is no prebuilt C package. Build the library from a release tag with
`cargo build --release -p libproximity-ffi`. It contains all three layers. Link against `libproximity.so`,
`libproximity.dylib`, `proximity.dll` or the static `libproximity.a` in `target/release`, and include
[libproximity.h](crates/libproximity-ffi/include/libproximity.h).

## Usage

Every binding calls the same C functions. Keys, messages and stored states cross that boundary as byte
arrays in the message format of the whitepaper (every format has its own version byte), cells as MGRS references.
Layer 2 takes a new position only as the stored `StickyCell` of `snap_sticky`, never as a bare reference.
A cell holds until the end of the slot in which it was decided, measured in the interval stored with it. A
changed `interval_s` applies from the next decision on.
Parallel requests of one account start from the same `LimitState`, `SybilState` and `StickyCell`, and the
later write overwrites the earlier one. Read, check and write each state in one transaction or with a
conditional write on a row version, and run the call again on a conflict. Count thresholds of
`LimitPolicy::new` above 65534 are `InvalidConfig`. The examples below snap two positions to 10 km
cells and compute the distance band between them. The distance counts between the centres of the two cells,
so these two neighbouring cells lie in band 1 (up to 25 km).

Errors follow the error model (WHITEPAPER.md, "Error model"). Rust, C, C# and JavaScript give its number,
the same in every language; Kotlin and Swift give the error by name only, without the number.

### Showing a cell on a map

Every language gives the centre of a cell for a pin and its corners for an area, from the reference alone:

| Language | Centre | Corners (SW, SE, NE, NW) | Snap and centre in one call |
| --- | --- | --- | --- |
| Rust | `cell.center_latlng()` | `cell.corners()` | |
| C# | `cell.Center()` | `cell.Corners()` | `grid.SnapCenter(lat, lng)` |
| Kotlin, Swift, Node.js, browser | `cellCenter` | `cellCorners` | `gridSnapCenter` |
| C | `lp_cell_center` | `lp_cell_corners` | `lp_grid_snap_center` |

For `33UXP04` the centre is 48.24951, 16.41444. It is the same for everyone in the cell and says no more than the
reference. It is not the position of a person: with 10 km cells the person is usually kilometres away, and up to
2.5 cell sizes where squares are merged at a zone boundary, also outside of the drawn square. Show it as an
approximate area. A plain pin can point at the home of someone who has nothing to do with it.

### Rust

```rust
use libproximity::{Bands, Grid, LatLng};

let grid = Grid::default(); // 10 km squares, Grid::mgrs(1000) for 1 km
let a = grid.snap(LatLng { lat: 48.2082, lng: 16.3738 })?;
let b = grid.snap(LatLng { lat: 48.1920, lng: 16.3150 })?;

let bands = Bands::new(&[12_000, 25_000, 50_000, 100_000])?; // limits in metres, chosen by the app
let band = bands.between(&a, &b)?; // band.index == 1
```

The app stores only `a.reference()`, here `33UXP04`. Errors are `libproximity::Error`.

`a.center_latlng()` gives the centre of the cell in degrees and `a.corners()` its corners, see
[Showing a cell on a map](#showing-a-cell-on-a-map).

Keep every band limit at least 1 % away from a multiple of the cell size. With 10 km cells a limit of exactly
10,000 m puts the direct neighbours of a cell into band 0 or band 1 depending on the direction: from `33UXP04`
the east neighbour is 9,984 m away and the north neighbour 10,014 m. The examples use 12,000 m for this reason.

### C#

```csharp
using LibProximity;

var grid = Grid.Default();
var a = grid.Snap(48.2082, 16.3738);
var b = grid.Snap(48.1920, 16.3150);

var bands = new Bands(12000, 25000, 50000, 100000);
var band = bands.Between(a, b); // band.Index == 1
```

Errors throw `LibProximityException` with the property `Code`. Secrets, server keys, key exchange states,
chains and clients are `IDisposable`.

### Kotlin

```kotlin
import at.lechnersystems.libproximity.*

val a = gridSnap(48.2082, 16.3738) // "33UXP04", 10 km squares by default
val b = gridSnap(48.1920, 16.3150)
val band = bandsBetween(listOf(12_000u, 25_000u, 50_000u, 100_000u), a, b) // 1
```

Errors throw a subclass of `ProximityException`, for example `ProximityException.InvalidCoordinate`. The
subclass names the error; it carries no number.

### Swift

```swift
import LibProximity

let a = try gridSnap(lat: 48.2082, lng: 16.3738) // "33UXP04", 10 km squares by default
let b = try gridSnap(lat: 48.1920, lng: 16.3150)
let band = try bandsBetween(limitsM: [12_000, 25_000, 50_000, 100_000], cellRefA: a, cellRefB: b) // 1
```

Errors throw `ProximityError`, for example `ProximityError.InvalidCoordinate`. The case names the error; it
carries no number.

### Node.js

```js
const lp = require('@lechnersystems/libproximity');

const a = lp.gridSnap(48.2082, 16.3738); // '33UXP04', 10 km squares by default
const b = lp.gridSnap(48.1920, 16.3150);
const band = lp.bandsBetween([12000, 25000, 50000, 100000], a, b); // 1
```

### Browser

```js
import init, { gridSnap, bandsBetween } from '@lechnersystems/libproximity-wasm';

await init(); // loads the WebAssembly module, once before the first call
const a = gridSnap(48.2082, 16.3738);
const b = gridSnap(48.1920, 16.3150);
const band = bandsBetween([12000, 25000, 50000, 100000], a, b); // 1
```

In both JavaScript packages an error of the library is an `Error` whose property `code` is the number of the
error model. An argument that the runtime cannot convert at all, for example a string where a `Buffer` or
`Uint8Array` belongs, throws an error of the runtime without that number. Counters and times are
`BigInt`. The typings of the Node.js package declare regular enums, not `const enum`, so they also work with
`isolatedModules`. In the browser package a numeric parameter, or a `LimitConfig` field that is set, that is not
a number (`null`, a string) throws `InvalidConfig` (code 2) and does not read as 0. The optional `precisionM` of
`gridSnap` takes its default when it is left out, as `undefined` or `null`.

The C#, Kotlin, Swift and Node.js bindings return the pair key and pair id of a finished key exchange as an
`AkePair`.

### C

```c
#include "libproximity.h"

lp_buffer a = {0}, b = {0};
const uint32_t limits[] = {12000, 25000, 50000, 100000};
uint8_t band = 0;
if (lp_grid_snap(10000, 48.2082, 16.3738, &a) == 0 && lp_grid_snap(10000, 48.1920, 16.3150, &b) == 0) {
    /* a.ptr holds the NUL-terminated reference "33UXP04" */
    lp_bands_between(limits, 4, (const char *)a.ptr, (const char *)b.ptr, &band); /* band == 1 */
}
lp_buffer_free(a);
lp_buffer_free(b);
```

Every function returns 0 or an error code. Free each `lp_buffer` with `lp_buffer_free` and each handle with
its `_free` function.

The smoke tests call every function of their language, layers 2 and 3 included:
[C#](bindings/dotnet/Smoke/Program.cs), [Node.js and browser](bindings/js-smoke.cjs),
[C](crates/libproximity-ffi/tests/smoke.c). CI checks that the C test calls every exported function
(`.github/check-smoke.sh`). CI also loads the built browser and Swift packages in small consumer projects
([tests/consumers](tests/consumers)) and runs a call. On `main` and in a release it does the same with the NuGet,
npm and Android packages on each platform.

To run the attack test suite against your own API, enable the Cargo feature `harness`, implement
`harness::Adapter` in a small Rust program and call `harness::main`. [tests/harness_reference.rs](crates/libproximity/tests/harness_reference.rs) holds a
sample application that passes and a leaky one that fails. Before each scenario the suite checks that a move of
the test account shows in the answers; a scenario whose control fails is reported as inconclusive and counts as
failed. Run the suite only against your own systems or
with the operator's permission.

## Versions

A version is `MAJOR.MINOR.YYDDDhhmm`, for example `0.1.263450827`. The patch number is the time of the
released commit in UTC: two digits of the year, the day of the year, hour and minute. A prerelease carries
the suffix `-pre`, for example `0.1.263450827-pre`. Package managers do not install it by default, and npm
publishes it under the dist-tag `next`. The time stamp counts minutes, so two commits of the same minute get the
same version, and only one of them can be released or prereleased.

A breaking change raises the minor while the major is 0, and the major after that. Breaking are a changed
public API in any language, a changed C ABI, and a changed message or storage format. A patch number never
carries a breaking change, so accept updates of the patch number only: for example `~0.1.263450827` in npm,
`[0.1.263450827,0.2)` in NuGet, or `.upToNextMinor` in Swift. In Gradle and Maven, pin the exact version (see
[Android](#android)).

A new function, type or constant that leaves the existing ones as they are is not a breaking change, in the C
ABI as in every other language. `LP_ABI_VERSION` still rises with it. The packages carry the matching library;
if you ship the C library yourself, take header and library from the same release, because a binding refuses a
library with another `LP_ABI_VERSION`.

A changed message or storage format also gets a new version byte. It also gets new domain labels whenever
the derivation of a key or value changes; a format that only adds or moves fields keeps its labels.

## Verifying a release

Every file of a GitHub release carries a signed build provenance that names the workflow run and the
commit it was built from:

```sh
gh attestation verify <file> --repo LechnerSystems/libproximity \
  --signer-workflow LechnerSystems/libproximity/.github/workflows/cd.yml --source-ref refs/heads/main
```

`SHA384SUMS.sig` carries a build provenance too.

Every release also carries `SHA384SUMS.sig`, an ECDSA P-384 and ML-DSA-87 signature over `SHA384SUMS`, made
with the key in [release-key.pub](release-key.pub). Before you trust that key, compare its SHA-256 hash with
a copy you got from outside this repository. To check a release, run in a clone of this repository:

```sh
cargo run --example release --features pairing -p libproximity -- verify SHA384SUMS SHA384SUMS.sig release-key.pub
sha384sum --check --ignore-missing SHA384SUMS
```

The signature covers `SHA384SUMS`, which lists the package files attached to the GitHub release. No package
manager checks it: compare the installed package file with `SHA384SUMS` by hand. That does not work for a
`.nupkg` from nuget.org, because nuget.org adds its own signature to the file. Compare the `.nupkg` of the GitHub
release instead. The Swift package takes the `.xcframework` from the commit of the release tag and not from the
release. To check it, unpack `LibProximityFFI.xcframework.zip` from the release and compare it with the files in
the tag commit.

## Repository layout

| Path | Content |
| --- | --- |
| `crates/libproximity` | The Rust crate, with the example programs in `examples/` |
| `crates/libproximity-ffi` | C ABI, header, and the generator for the C# P/Invoke file |
| `bindings/dotnet` | .NET wrapper and a smoke test |
| `bindings/uniffi` | Kotlin and Swift bindings |
| `bindings/android` | Gradle project of the AAR |
| `bindings/swift` | Template of the Swift package manifest |
| `bindings/node`, `bindings/wasm` | Node.js addon and browser package, with one shared smoke test |
| `fuzz` | Fuzz targets: every parser of outside data, and sequences of operations of layer 3 checked against a model |
| `examples/reference-server` | Server for layer 3 on SQLite, with the schema for PostgreSQL (not tested) |
| `formal` | Tamarin model of the key exchange, checked by the workflow `formal.yml` |
| `rfcs` | Design changes to formats, cryptography and protocol, written before they are implemented |
| `test-vectors` | Inputs and expected bytes of the layer 3 formats for chains, the key exchange messages, batches, server state and signatures, plus the layer 2 formats they depend on and the cells of layers 1 and 3 next to a boundary, checked by `crates/libproximity/tests/vectors.rs`. `ConfirmMsg`, `SecretBundle` and `PairKey` have no vector of their own |
| `PROOFS.md` | Security arguments for the parts of the design that are the project's own |

## Building and testing

The toolchain is pinned in `rust-toolchain.toml`. The oldest supported Rust version is 1.90.

```sh
cargo test --all-features                                    # core, C ABI and uniffi crate
cargo build -p libproximity-ffi --features csharp            # regenerate the C# P/Invoke file
dotnet run --project bindings/dotnet/Smoke -p:NativeLib=<absolute path of the built C library>
wasm-pack build bindings/wasm --target nodejs --out-dir pkg && node bindings/js-smoke.cjs bindings/wasm/pkg/libproximity_wasm.js
cd bindings/node && npm ci && npm run build && npm test
```

`cargo test` at the repository root leaves out the Node.js and browser crates. Build those with `-p`.
[CONTRIBUTING.md](CONTRIBUTING.md) lists every check a pull request must pass, and
[RELEASING.md](RELEASING.md) describes how a release is made.

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before you open a pull request. Every change starts with an issue,
and every author accepts the [Contributor License Agreement](CLA.md). Report vulnerabilities as
[SECURITY.md](SECURITY.md) describes, never in a public issue. The [Code of Conduct](CODE_OF_CONDUCT.md)
applies to issues, discussions and reviews.

## License

Copyright (c) 2026 Julian Lechner. Licensed under the [Mozilla Public License, version 2.0](LICENSE) (`MPL-2.0`).
The copyleft applies per file: changed files of the library stay under the MPL, the rest of an application
keeps its own license. For other license terms, write to office@lechner-systems.at.
