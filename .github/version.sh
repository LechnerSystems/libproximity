#!/bin/sh
# Copyright (c) 2026 Julian Lechner
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Release version of the commit that is checked out: MAJOR.MINOR.YYDDDhhmm, and MAJOR.MINOR.YYDDDhhmm-pre for a
# prerelease (PRERELEASE=true in the environment). Package registries treat the suffix as a prerelease.
#
# MAJOR and MINOR come from the version in Cargo.toml and are raised by hand. The patch number is the time of
# the commit in UTC: two digits of the year, the day of the year, hour and minute. Every job and every
# re-run of a workflow gets the same number for the same commit. It stays below 2^31, the limit of NuGet.
#
#   sh .github/version.sh           prints the version
#   sh .github/version.sh --apply   also writes it into Cargo.toml and Cargo.lock, where Cargo reads it
set -eu
cd "$(dirname "$0")/.."

base=$(sed -n 's/^version = "\([0-9][0-9]*\.[0-9][0-9]*\)\..*"$/\1/p' Cargo.toml | head -n 1)
stamp=$(TZ=UTC git log -1 --format=%cd --date=format-local:%y%j%H%M)
case "$base.$stamp" in
  [0-9]*.[0-9]*.[1-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;;
  *) echo "version.sh: cannot build a version from '$base' and '$stamp'" >&2; exit 1 ;;
esac
case ${PRERELEASE:-false} in
  true) suffix=-pre ;;
  false) suffix= ;;
  *) echo "version.sh: PRERELEASE must be true or false, not '$PRERELEASE'" >&2; exit 1 ;;
esac
version="$base.$stamp$suffix"

if [ "${1:-}" = --apply ]; then
  # No sed -i: BSD sed on the macOS runners takes its argument as a backup suffix.
  sed "s/^version = \".*\"$/version = \"$version\"/" Cargo.toml > Cargo.toml.new
  mv Cargo.toml.new Cargo.toml
  # Changes only the entries of the workspace packages in Cargo.lock.
  cargo update --workspace --quiet
fi
echo "$version"
