#!/bin/sh
# Copyright (c) 2026 Julian Lechner
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Fails unless the C smoke test calls every function the C library exports. Both the test and the library are
# built from one commit, so a new exported function without a call in smoke.c stops the build.
#
#   sh .github/check-smoke.sh <library> [smoke.c]
#
# <library> is the shared or static library built from libproximity-ffi. A call in a comment does not count: the
# preprocessor drops comments first. Limit: any other mention in smoke.c counts as a call, and smoke.c checks
# the return codes itself.
set -eu

library=$1
smoke=${2:-crates/libproximity-ffi/tests/smoke.c}

# nm prints "<address> T lp_name" on Linux and Windows and "T _lp_name" on macOS.
symbols=$(nm -g --defined-only "$library" | awk '$(NF-1) == "T" { sub(/^_/, "", $NF); if ($NF ~ /^lp_/) print $NF }' | LC_ALL=C sort -u)
if [ -z "$symbols" ]; then
  echo "::error::$library exports no lp_ function." >&2
  exit 1
fi

code=$(${CC:-cc} -fpreprocessed -dD -E -P "$smoke")
missing=0
for symbol in $symbols; do
  if ! printf '%s\n' "$code" | grep -qw "$symbol"; then
    echo "::error::$smoke never calls $symbol."
    missing=1
  fi
done
if [ "$missing" -ne 0 ]; then
  exit 1
fi
echo "$smoke calls all $(printf '%s\n' "$symbols" | wc -l | tr -d ' ') exported functions."
