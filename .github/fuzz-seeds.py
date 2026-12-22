# Copyright (c) 2026 Julian Lechner
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Writes seed inputs for fuzz/fuzz_targets/parse.rs from the test vectors.

Every hex value of test-vectors/**/*.json is a message, stored state or key in its real encoding. The fuzz
target reads one selector byte and then the input, so each value is written once behind every selector.
This lets libFuzzer start from valid encodings instead of guessing their headers.

    python .github/fuzz-seeds.py <corpus folder>
"""

import hashlib
import json
import pathlib
import re
import sys

# Selectors of parse.rs: `which % 21`.
SELECTORS = 21
# The same limit as -max_len in the fuzz runs; a longer seed would only be cut.
MAX_LEN = 16384
HEX = re.compile(r"^(?:[0-9a-f]{2})+$")


def values(node):
    if isinstance(node, dict):
        for child in node.values():
            yield from values(child)
    elif isinstance(node, list):
        for child in node:
            yield from values(child)
    elif isinstance(node, str) and len(node) >= 8 and HEX.match(node):
        yield bytes.fromhex(node)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: fuzz-seeds.py <corpus folder>")
    root = pathlib.Path(__file__).resolve().parent.parent / "test-vectors"
    out = pathlib.Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    found = set()
    for path in sorted(root.rglob("*.json")):
        found.update(values(json.loads(path.read_text(encoding="utf-8"))))
    written = 0
    for value in found:
        for selector in range(SELECTORS):
            seed = bytes([selector]) + value
            if len(seed) <= MAX_LEN:
                # libFuzzer names corpus files by their SHA-1 too, so a seed it already has is not doubled.
                (out / hashlib.sha1(seed).hexdigest()).write_bytes(seed)
                written += 1
    if written == 0:
        sys.exit(f"fuzz-seeds.py: no hex values in {root}")
    print(f"{written} seeds from {len(found)} values")


main()
