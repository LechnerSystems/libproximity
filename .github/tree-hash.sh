#!/bin/sh
# Copyright (c) 2026 Julian Lechner
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# SHA-384 over every file below a folder, with its path relative to the folder. A job that uploads an artifact
# reports this hash as an output, and the job that downloads it checks the hash, so an artifact cannot be
# swapped between the jobs. The same output on Linux, macOS and Windows (Git Bash). Hidden files and folders
# are left out, as upload-artifact leaves them out of the artifact.
#
#   sh .github/tree-hash.sh <folder>              prints the hash
#   sh .github/tree-hash.sh <folder> <expected>   fails unless the hash is <expected>
set -eu

if command -v sha384sum > /dev/null; then
  sum() { sha384sum "$@"; }
else
  sum() { shasum -a 384 "$@"; }
fi

hash=$(cd "$1" && find . -type f ! -path '*/.*' | LC_ALL=C sort | while IFS= read -r file; do
  printf '%s  %s\n' "$(sum < "$file" | cut -d ' ' -f 1)" "$file"
done | sum | cut -d ' ' -f 1)

if [ $# -eq 1 ]; then
  echo "$hash"
  exit 0
fi
# A downloaded artifact has no hidden files. One that has them was not made by upload-artifact, and they would
# reach npm pack or Gradle without being covered by the hash.
hidden=$(cd "$1" && find . -path '*/.*' | head -n 1)
if [ -n "$hidden" ]; then
  echo "::error::$1 contains the hidden path $hidden, which no artifact has." >&2
  exit 1
fi
if [ -z "$2" ] || [ "$hash" != "$2" ]; then
  echo "::error::$1 has the hash $hash, but the job that built it reported '${2}'." >&2
  exit 1
fi
