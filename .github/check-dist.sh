#!/bin/sh
# Copyright (c) 2026 Julian Lechner
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Checks the release folder against its SHA384SUMS: every listed file matches, and the folder holds no other
# file than the listed ones, SHA384SUMS itself and the names given as extra arguments. The jobs that attest,
# upload or push by glob rely on this: sha384sum --check alone ignores a file that SHA384SUMS does not list.
#
#   sh .github/check-dist.sh <folder> [extra file name ...]
set -eu

[ $# -ge 1 ] || { echo "usage: check-dist.sh <folder> [extra file name ...]" >&2; exit 2; }
dir=$1
shift
cd "$dir"

sha384sum --check --strict SHA384SUMS

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# A SHA-384 line is 96 hex digits, two separator characters, then the name.
{ cut -c 99- SHA384SUMS; echo SHA384SUMS; for name in "$@"; do echo "$name"; done; } | LC_ALL=C sort > "$tmp/expected"
ls -A | LC_ALL=C sort > "$tmp/actual"
if ! diff "$tmp/expected" "$tmp/actual" > "$tmp/diff"; then
  echo "::error::The folder $dir does not hold exactly the files of SHA384SUMS:"
  cat "$tmp/diff"
  exit 1
fi
