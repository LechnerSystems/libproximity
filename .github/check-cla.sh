#!/bin/sh
# Copyright (c) 2026 Julian Lechner
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Checks that every author of the commits in a pull request has accepted the current version of CLA.md. In a pull
# request from someone outside ALLOW, every commit must also carry a signature that GitHub verified for its author.
#
# A person accepts by adding a row with their GitHub login, name, the version of CLA.md and the date to
# CLA-SIGNATURES.md. A row counts if it is on the base branch already, or if the pull request adds it for its
# own author: nobody signs for someone else, and a pull request that adds any other line fails. A pull request
# may not change or remove rows, unless its author is in ALLOW.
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

# The API lists at most 250 commits of a pull request and 3000 files. Each list is compared with the totals
# of the pull request, so a list that the API cut short fails the check instead of passing it.
set -- $(gh api "repos/$REPO/pulls/$PR" --jq '"\(.commits) \(.changed_files) \(.base.sha) \(.head.sha)"')
commit_count=${1:-} file_count=${2:-} base_sha=${3:-} head_sha=${4:-}
case "$commit_count.$file_count.$base_sha.$head_sha" in
  *[!0-9a-f.]* | .* | *..* | *.) echo "check-cla.sh: cannot read pull request $PR" >&2; exit 1 ;;
esac

files=$(gh api "repos/$REPO/pulls/$PR/files" --paginate --jq '.[].filename' | grep -c . || true)
if [ "$files" -ne "$file_count" ]; then
  echo "The API listed $files of the $file_count changed files. Split the pull request." >&2
  exit 1
fi
patch=$(gh api "repos/$REPO/pulls/$PR/files" --paginate \
  --jq '.[] | select(.filename == "CLA-SIGNATURES.md" or .previous_filename == "CLA-SIGNATURES.md")
              | .status + " " + (if .patch == null then "no-patch" else "patch" end) + "\n" + (.patch // "")')
if [ -n "$patch" ] && ! allowed "$author"; then
  status=$(printf '%s\n' "$patch" | head -n 1)
  body=$(printf '%s\n' "$patch" | sed -n '2,$p')
  removed=$(printf '%s\n' "$body" | grep -c '^-' || true)
  # GitHub leaves the patch out of a diff that is too large. Without it the added rows cannot be checked.
  if [ "$status" != "modified patch" ] && [ "$status" != "added patch" ] || [ "$removed" -ne 0 ]; then
    echo "CLA-SIGNATURES.md: a pull request may only add rows, not change, move or remove them." >&2
    exit 1
  fi
  # Every added line is a row of the current version for the author of the pull request: nobody signs for
  # someone else, also not with a row that this check would not count.
  printf '%s\n' "$body" | sed -n 's/^+//p' | while IFS= read -r line; do
    [ -n "$line" ] || continue
    if [ "$(printf '%s\n' "$line" | rows)" != "$author" ]; then
      echo "CLA-SIGNATURES.md: '$line' is not a row of CLA version $version for $PR_AUTHOR." >&2
      echo "Add only your own row: | login | name | version | YYYY-MM-DD |" >&2
      exit 1
    fi
  done || exit 1
fi
# Rows this pull request adds count only for its own author.
if printf '%s\n' "$patch" | sed -n 's/^+//p' | rows | grep -Fxq "$author"; then
  signed=$(printf '%s\n%s\n' "$signed" "$author")
fi

# GitHub maps a commit to an account by its author email, which anyone can write into a commit. In a pull
# request from someone outside ALLOW, a commit therefore counts only if GitHub verified its signature and the
# signer is its author: the committer login equals the author login, or the committer is web-flow, which signs
# only commits GitHub made for the signed-in author. A verified signature names the committer, not the author.
# A commit without an account shows as "-".
# The comparison of base and head pages through all commits, unlike the list of the pull request's commits.
commits=$(gh api "repos/$REPO/compare/$base_sha...$head_sha?per_page=100" --paginate --jq '.commits[] |
  (.author.login // "-") + " " + (.committer.login // "-") + " " + (.commit.verification.verified | tostring) + " " + .sha')
listed=$(printf '%s\n' "$commits" | grep -c . || true)
if [ "$listed" -ne "$commit_count" ]; then
  echo "The API listed $listed of the $commit_count commits of the pull request." >&2
  exit 1
fi
if ! allowed "$author"; then
  unproven=$(printf '%s\n' "$commits" | while read -r a c verified sha; do
    [ -n "$sha" ] || continue
    if [ "$verified" != true ] || [ "$a" = - ] || { [ "$(printf '%s' "$a" | lower)" != "$(printf '%s' "$c" | lower)" ] && [ "$c" != web-flow ]; }; then
      printf ' %s' "$sha"
    fi
  done)
  if [ -n "$unproven" ]; then
    echo "Commits without a verified signature of their author:$unproven" >&2
    echo "Sign your commits (GitHub shows them as Verified), see CONTRIBUTING.md." >&2
    exit 1
  fi
fi

missing=""
for login in $(printf '%s\n' "$commits" | while read -r a c verified sha; do
  [ -n "$sha" ] || continue
  if [ "$a" != - ]; then printf '%s\n' "$a"; else printf 'no-account:%s\n' "$sha"; fi
done | lower | sort -u); do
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
