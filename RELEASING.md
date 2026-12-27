# Releasing

This file is for the maintainer. The README section "Versions" describes the version scheme and what
counts as breaking, and "Verifying a release" how users check a release.

## Starting a release

Wait until `Continuous Integration` is green for the newest commit of `main`. The release run checks this first and
stops if that run failed, was cancelled, is still running or is missing. If only a runner was missing, choose
"Re-run failed jobs" on the CI run.

To release that commit, start the workflow `Continuous Deployment` on `main`, choose
`PreRelease` or `Release` as the release type, and approve the job `Release signature and tag` when it waits
for the review of the environment `release`. That job is the only one that sees the release and commit-signing
keys. It runs no build and no Rust toolchain: it gets the release files, and `Cargo.toml` and `Cargo.lock` with
the release version, from the job `Package` and the signing program from the job `Signing tool`, checks their
hashes, signs the checksums, and creates the signed release commit and tag. The job `Release` then publishes
the GitHub release and the NuGet and npm packages in GitHub Packages, and the job `Maven package` publishes the
AAR with a token that can write packages and nothing else. The jobs `npmjs.com`, `nuget.org`, `crates.io` and
`Maven Central` publish to those registries (see "Public registries").

`PreRelease` is preselected. A prerelease gets the version `MAJOR.MINOR.YYDDDhhmm-pre` in every package and
in its tag, so NuGet, npm, Cargo and Swift Package Manager do not install it by default. Its GitHub release is
marked as a prerelease and not as the latest, and npm publishes it under the dist-tag `next`. The
documentation on GitHub Pages is updated for releases and prereleases alike. Choose `Release` for a release
users get by default. `PRERELEASE=true sh .github/version.sh` prints the version of a prerelease.

Major and minor are the first two parts of `version` in `Cargo.toml` and are raised by hand. The workflow
sets the patch number from the time of the commit. `sh .github/version.sh` prints the version of the commit
that is checked out.

To raise major or minor first, change `version` in `Cargo.toml` (keep `.0` as its last part), run
`cargo build` so that `Cargo.lock` follows, and merge both files.

## Breaking changes

A changed message or storage format gets a new version byte and new labels, and the tests with known answers
fail until it does. Mark a breaking commit with `!` before the colon of its subject or with a
`BREAKING CHANGE:` footer. The workflow stops if such a commit lies after the last release and the version
does not raise the major, or the minor while the major is 0 (`.github/check-breaking.sh`). From 1.0 on, a
raised minor alone does not end the check. The check compares with the last release, never with a
prerelease, so a breaking change shipped in a prerelease still needs a raised major or minor.

It also compares the public Rust API with the last release through `cargo-semver-checks`. That catches some
breaking changes in a commit without a mark, for example a changed number of parameters or a new variant of
an enum. It does not compare the types of parameters and return values, and it does not cover the C ABI,
the other languages or the formats.

## What the workflow does

The workflow builds all packages, writes the SHA-384 checksums of the package files to `SHA384SUMS`, signs
them, creates the tag `v<version>` and the GitHub release, and publishes to GitHub Packages, npmjs.com, nuget.org,
crates.io and Maven Central. The tag points to one commit on top of `main` that adds the Swift package (`Package.swift`, the
generated Swift code and the `.xcframework`) and sets the release version in `Cargo.toml` and `Cargo.lock`, for
users who depend on the tag through git. After the release, a second job publishes the API documentation to GitHub Pages.

The notes of a GitHub release list the pull requests since the last release, those of a prerelease the pull
requests since the last release or prerelease.

Every job that builds an artifact reports its SHA-384 (`.github/tree-hash.sh`), and the job that uses it
checks it. A release build restores no cache of earlier runs: `build.yml` gets `release: true` from
`cd.yml` and turns off the caches of Zig and Gradle.

If a publish step fails, choose "Re-run failed jobs" on that run. The release jobs then take the files the
first attempt built and skip what is already published. The Maven job asks the registry for the POM of the
version first and publishes only if it gets no 200. A new run of `Continuous Deployment` for the same
commit stops when its Swift binary differs from the one in the tag. In that case release a newer commit.

## Public registries

npmjs.com, nuget.org and crates.io accept the packages through trusted publishing: they check that the upload
comes from `cd.yml` of this repository and from the environment `registries`, and issue a token that expires
soon after. No publishing token is stored for them. Maven Central has no trusted publishing and needs stored
secrets, see "Maven Central" below. A version published in any of these registries cannot be replaced.

Set it up once:

1. Create the environment `registries` in the repository settings. Under "Deployment branches and tags", allow
   only the branch `main`. Otherwise a changed `cd.yml` on another branch could publish.
2. nuget.org: under "Trusted Publishing", add a policy with the owner `LechnerSystems`, the repository
   `libproximity`, the workflow file `cd.yml` and the environment `registries`. Its scope must allow new packages.
   Store the nuget.org user name, not the email address, as the variable `NUGET_USER` of the environment.
3. npmjs.com: create the organization `lechnersystems`.
4. Start a prerelease. The jobs `npmjs.com` and `crates.io` fail this time, because both registries accept a
   trusted publisher only for a package that exists. Publish this version by hand as described below.
5. On npmjs.com (for both packages) and on crates.io, add the trusted publisher with the values of step 2. On
   npmjs.com, also allow `npm publish`. A new npm configuration expires if it publishes nothing within two days,
   so add it shortly before the next release.
6. After the first release through the workflow, forbid tokens in the npm packages ("Require two-factor
   authentication and disallow tokens") and delete the crates.io token of step 4.

To publish the first npm version, download both `.tgz` files from the GitHub release, check them against
`SHA384SUMS`, and run for each:

```sh
npm login
npm publish ./<file>.tgz --registry https://registry.npmjs.org --access public --tag next
```

To publish the first crate version, use a fresh clone with LF line endings, on the commit of `main` the prerelease
was built from. `cmp` must report no difference to the `.crate` file of the GitHub release:

```sh
export PRERELEASE=true
version=$(sh .github/version.sh --apply)
python3 .github/third-party-notices.py
cp LICENSE THIRD-PARTY-NOTICES crates/libproximity/
cargo package -p libproximity --locked --allow-dirty
cmp "target/package/libproximity-$version.crate" "<folder>/libproximity-$version.crate"
cargo login
cargo publish -p libproximity --locked --allow-dirty
```

`cargo login` asks for a crates.io token. Create one with the scope `publish-new` and a short expiry.

### Maven Central

The job `Maven Central` signs the AAR, the POM and the sources and Javadoc JARs with an OpenPGP key and uploads
them. It publishes without a further question once they pass the validation, prereleases too. The first
version needs no upload by hand. Set it up once:

1. Sign in at https://central.sonatype.com and add the namespace `at.lechner-systems`. Add the verification key
   shown there as a TXT record of the domain `lechner-systems.at`, wait until DNS returns it, and only then
   click "Verify Namespace".
2. Generate a key only for this purpose. Do not reuse the key of `security-key.asc`.

   ```sh
   gpg --batch --passphrase '' --quick-generate-key "libproximity releases <email>" rsa4096 sign 2y
   gpg --keyserver keyserver.ubuntu.com --send-keys <fingerprint>
   ```

   The name and the email become public. The key has no passphrase, because a passphrase would lie next to it in
   the same environment.
3. Store the output of `gpg --armor --export-secret-keys <fingerprint>` as the secret `MAVEN_GPG_KEY` of the
   environment `registries`, and keep a copy where the copy of `release-key.secret` is.
4. Generate a user token on the account page of central.sonatype.com. Store its two parts as the secrets
   `MAVEN_CENTRAL_USERNAME` and `MAVEN_CENTRAL_PASSWORD` of the same environment.

Extend the key before it expires (`gpg --quick-set-expire <fingerprint> 2y`), send it to the key server again and
replace the secret. If the token or the key may be compromised, revoke the token on the account page, or revoke
the key and send the revocation to the key server, and store a new one.

## Reproducible builds

The job "Reproducible build" of every CI run builds the C library for Linux twice, in two different
directories, and fails if the two files differ. The paths of the checkout and of the Cargo home are
remapped, so they do not end up in the file. The check covers only that library built with cargo. The
published packages come from other tools (cargo-zigbuild, wasm-pack, Xcode, Gradle) and are not compared.

So the check shows that the code builds deterministically. It does not yet let a user rebuild a published
package byte for byte.

The release job also publishes SLSA build provenance for every file, `SHA384SUMS.sig` included. README
"Verifying a release" shows how users check it.

## Versions pinned by hand

Dependabot raises the actions, the Cargo and npm dependencies, the Gradle plugins and `rust-toolchain.toml`.
It does not see the pins below. Raise them by hand and run a prerelease afterwards:

| Pin | Where |
| --- | --- |
| Nightly compiler `NIGHTLY` | `build.yml`, `fuzz.yml` |
| Runner images `ubuntu-24.04`, `windows-2025`, `macos-26-intel` | all workflows |
| .NET SDK `10.0.405` and workload set `10.0.405.2` | `build.yml`, `cd.yml`; the workload set must match the SDK band |
| Node.js `24.24.0` | `build.yml`, `cd.yml` |
| Java (Temurin) `17.0.21` | `build.yml`, `cd.yml` |
| Gradle `9.9.3` | `build.yml`, `cd.yml` |
| Android NDK `30.0.16248370` | `NDK_VERSION` in `build.yml` |
| Zig `0.17.0` | `build.yml` |
| Tools from `cargo install --locked --version`: cargo-deny, cargo-fuzz, cargo-zigbuild, cargo-ndk, wasm-pack, cargo-semver-checks | `build.yml`, `fuzz.yml`, `cd.yml` |
| Tamarin and its SHA-256 | `formal.yml` |

wasm-bindgen-cli follows the version of `wasm-bindgen` in `Cargo.lock` by itself, and CI fails if the two
differ.

## Release signature

Every release carries `SHA384SUMS.sig`, an ECDSA P-384 and ML-DSA-87 signature over `SHA384SUMS`. To set it
up once:

```sh
cargo run --example release --features pairing -p libproximity -- keygen <folder>/release-key.pub <folder>/release-key.secret
```

1. Use a folder outside the repository, so the secret key cannot end up in a commit.
2. Keep a copy of `release-key.secret` in a password manager or on encrypted offline storage. A lost key
   means a new one, and users have to learn to trust it first.
3. Copy `release-key.pub` to the repository root, commit it, and publish its SHA-256 hash in a second place
   that does not depend on this repository.
4. Create the environment `release` in the repository settings and give it required reviewers: at least one
   person besides the one who starts releases, with "Prevent self-review" turned on, so that nobody signs a
   release alone. Under
   "Deployment branches and tags", allow only the branch `main`, so that a workflow on another branch
   cannot ask for the key. Turn off "Allow administrators to bypass configured protection rules".
5. Store the content of `release-key.secret` as the secret `LP_RELEASE_KEY` of that environment, then delete
   the file. Do not store the key as a repository secret: every job could read it without a review.
6. Generate a dedicated, unencrypted Ed25519 SSH signing key for the release commit. Register its public key
   with the GitHub account whose verified email will identify the commit, selecting **Signing key**. Store
   the private key as `LP_RELEASE_COMMIT_SIGNING_KEY`, and that account's name and verified email as
   `LP_RELEASE_COMMIT_SIGNING_NAME` and `LP_RELEASE_COMMIT_SIGNING_EMAIL` in the same `release` environment.
   Do not reuse `release-key.secret`: the SSH key signs the Git commit, while `LP_RELEASE_KEY` signs the
   release checksums.
7. Create the tag ruleset `Release tags` in the repository settings for the release tags, with "Require
   signed commits", so that GitHub accepts a release tag only on a commit it verified.

With one maintainer the reviewer is the person who starts the release, so the review is a second look by
the same person. Someone with administrator rights on the repository can change these rules.

The job `Release signature and tag` fails, and nothing is published, if a required secret or `release-key.pub`
is missing, if the signing program does not match its hash, or if the checksum signature does not verify
against `release-key.pub`. The ruleset `Release tags` also rejects the tag if GitHub does not verify its release
commit with the registered SSH signing key.

## Rotating and revoking keys

The release key has no expiry date. Each release tag holds the `release-key.pub` its checksums were signed
with, so an older release stays verifiable with the key of its own tag after a rotation.

If the release key is lost, nothing published needs to be withdrawn:

1. Generate a new key pair as in "Release signature", steps 1 to 3, and replace `LP_RELEASE_KEY`.
2. Commit the new `release-key.pub` and publish its SHA-256 hash in the second place, with the date from which
   it signs. Users must check the new hash there before they trust a release signed with it.

If the release key or the commit signing key may be compromised, act at once:

1. Delete `LP_RELEASE_KEY`, or the SSH signing key and `LP_RELEASE_COMMIT_SIGNING_KEY`, from the environment
   `release`, and remove the SSH key from the GitHub account. No release can be signed until the new key is in
   place.
2. Generate and publish a new key as for a lost key.
3. Publish a revocation in the second place and as a GitHub security advisory: the SHA-256 hash of the old
   `release-key.pub`, the time from which it may have been misused, and the releases signed since then. Users
   treat those releases as untrusted.
4. Check those releases against their build provenance (README, "Verifying a release"). Release the current
   `main` again with the new key, so users have a trusted version to move to.

The OpenPGP key in `security-key.asc` (SECURITY.md) should carry an expiry date one to two years ahead.
Extend it before it expires and commit the updated public key. For a lost or compromised OpenPGP key, revoke
it, commit the revocation certificate together with the new key, and update the fingerprint in SECURITY.md.

Publishing a hash or a fingerprint in the second place is the maintainer's task. The workflow cannot do it:
that place must not depend on this repository.
