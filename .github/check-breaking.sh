#!/bin/sh
# Copyright (c) 2026 Julian Lechner
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Stops a release that would hide a breaking change behind a new patch number.
#
# The patch number of a release is the time of its commit, so only MAJOR and MINOR can tell a user about a
# breaking change. This script fails if a commit since the last release is marked as breaking, with `!`
# before the colon of its subject or with a `BREAKING CHANGE:` footer, and the version does not raise MAJOR,
# or MINOR while MAJOR is 0, over the last release. Raise the version in Cargo.toml first.
#
# A commit can break the Rust API without such a mark. So cargo-semver-checks also compares the public API
# of the crate with the one of the last release. It finds, for example, a changed number of parameters or a
# new variant of an enum, but it does not compare the types of parameters and return values. It sees the
# Rust API only: the C ABI, the other languages and the message formats still depend on the marks and on
# the tests with known answers.
#
#   sh .github/check-breaking.sh <version>   needs the full history, all tags and cargo-semver-checks,
#                                            and Cargo.toml must already carry <version>
set -eu
cd "$(dirname "$0")/.."

version=$1
# Prereleases are no baseline: the check compares with the last release, so a prerelease cannot hide a
# breaking change from the release after it.
last=$(git tag --list 'v[0-9]*' --sort=-version:refname | grep -v -- '-pre$' | head -n 1 || true)
# The first release has nothing to break, and a re-run of the last release was checked before.
if [ -z "$last" ] || [ "$last" = "v$version" ]; then
  exit 0
fi
base=${last#v}
old_major=${base%%.*}
old_minor=${base#*.}
old_minor=${old_minor%%.*}
new_major=${version%%.*}
new_minor=${version#*.}
new_minor=${new_minor%%.*}
# A breaking change needs a higher major, or a higher minor while the major is 0 (README, "Versions"). Only
# such a raise ends the check; a lower or an equal version, or a higher minor from 1.0 on, does not.
if [ "$new_major" -gt "$old_major" ] ||
  { [ "$new_major" -eq 0 ] && [ "$old_major" -eq 0 ] && [ "$new_minor" -gt "$old_minor" ]; }; then
  exit 0
fi
if [ "$new_major" -eq 0 ]; then
  raise="MINOR"
else
  raise="MAJOR"
fi

# The tag sits one commit above the released commit, so the range holds every commit on main after it.
breaking=$(
  git log --format=%s "$last..HEAD" | grep -E '^[a-z]+(\([^)]*\))?!: ' || true
  git log --format=%b "$last..HEAD" | grep -E '^BREAKING[ -]CHANGE: ' || true
)
if [ -n "$breaking" ]; then
  echo "check-breaking.sh: breaking changes since $last, but the version $new_major.$new_minor does not raise $raise:" >&2
  echo "$breaking" | sed 's/^/  /' >&2
  echo "Raise $raise in Cargo.toml." >&2
  exit 1
fi

cargo semver-checks --package libproximity --baseline-rev "$last"
