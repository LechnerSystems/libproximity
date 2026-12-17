#!/bin/sh
# Copyright (c) 2026 Julian Lechner
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Checks that every author of the commits in a pull request has accepted the current version of CLA.md.
#
# A person accepts by adding a row with their GitHub login, name, the version of CLA.md and the date to
# CLA-SIGNATURES.md. A row counts if it is on the base branch already, or if the pull request adds it for its
# own author: nobody signs for someone else. A pull request may not change or remove rows, unless its author
# is in ALLOW.
#
# The workflow runs this script and reads CLA.md and CLA-SIGNATURES.md from the base branch, never from the
# pull request, so a pull request cannot change the check. What the pull request adds comes from its diff.
#
#   sh .github/check-cla.sh   in a checkout of the base branch, with gh logged in and REPO (owner/name),
#                             PR (number), PR_AUTHOR (login) and ALLOW (logins without a CLA, space-separated)
#                             in the environment
set -eu

# The version may be followed by the date: "Version 1.1 - 15.12.2026".
version=$(sed -n 's/^Version \([0-9][0-9.]*\)\( - .*\)\{0,1\}$/\1/p' CLA.md | head -n 1)
if [ -z "$version" ]; then
  echo "check-cla.sh: CLA.md has no line 'Version x.y'" >&2
  exit 1
fi
version_re=$(printf '%s' "$version" | sed 's/\./\\./g')

lower() { tr 'A-Z' 'a-z'; }

# Logins of the rows for the current version: | login | name | version | YYYY-MM-DD |
rows() {
  sed -n 's/^| *\([A-Za-z0-9-]\{1,39\}\) *| *[^| ][^|]* *| *'"$version_re"' *| *[0-9]\{4\}-[0-9]\{2\}-[0-9]\{2\} *|$/\1/p' | lower
}

author=$(printf '%s' "$PR_AUTHOR" | lower)
allow=$(printf '%s\n' $ALLOW | lower)
allowed() { printf '%s\n' "$allow" | grep -Fxq "$1"; }

signed=$(if [ -f CLA-SIGNATURES.md ]; then rows < CLA-SIGNATURES.md; fi)

patch=$(gh api "repos/$REPO/pulls/$PR/files" --paginate \
  --jq '.[] | select(.filename == "CLA-SIGNATURES.md" or .previous_filename == "CLA-SIGNATURES.md")
              | .status + "\n" + (.patch // "")')
if [ -n "$patch" ] && ! allowed "$author"; then
  status=$(printf '%s\n' "$patch" | head -n 1)
  removed=$(printf '%s\n' "$patch" | sed -n '2,$p' | grep -c '^-' || true)
  if [ "$status" != "modified" ] && [ "$status" != "added" ] || [ "$removed" -ne 0 ]; then
    echo "CLA-SIGNATURES.md: a pull request may only add rows, not change, move or remove them." >&2
    exit 1
  fi
fi
# Rows this pull request adds count only for its own author.
if printf '%s\n' "$patch" | sed -n 's/^+//p' | rows | grep -Fxq "$author"; then
  signed=$(printf '%s\n%s\n' "$signed" "$author")
fi

missing=""
for login in $(gh api "repos/$REPO/pulls/$PR/commits" --paginate --jq '.[] | .author.login // ("no-account:" + .sha)' | lower | sort -u); do
  case $login in
    no-account:*)
      echo "Commit ${login#no-account:} has an author email that belongs to no GitHub account." >&2
      missing="$missing ${login#no-account:}"
      continue
      ;;
  esac
  if allowed "$login" || printf '%s\n' "$signed" | grep -Fxq "$login"; then
    continue
  fi
  missing="$missing $login"
done

if [ -n "$missing" ]; then
  echo "Not accepted CLA version $version:$missing" >&2
  echo "Each author adds a row to CLA-SIGNATURES.md in their own pull request, see CONTRIBUTING.md." >&2
  exit 1
fi
echo "All authors accepted CLA version $version."
