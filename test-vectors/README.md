# Test vectors

Known answers for the formats and computations of layer 3 in its second version (RFC 0001), plus the layer 2
formats it depends on, and for the cells of layers 1 and 3 next to a boundary. An independent implementation
can check its outputs against them.

`crates/libproximity/tests/vectors.rs` reads every file in `v2/` and checks that the library reproduces it
byte for byte:

```sh
cargo test -p libproximity --features pairing --test vectors
```

The test fails on a file it does not know and on a missing or extra field, so nothing in these files goes
unchecked.

`generate.py` computes the files from the formulas, with the Python standard library only. The cells come from
`geometry.py`, which it imports:

```sh
python test-vectors/generate.py          # writes the files in v2/
python test-vectors/generate.py --check  # recomputes them, exits with 1 if a file differs
```

The values that need the library (see Sources) are read from the files themselves, so the script updates the
files in place and never creates them from nothing. After a change of the formulas, run it, then run the
test above: the library must reproduce the new files. The folder `v2` names the second version of layer 3,
not the version of a single format.

## Conventions

- Byte strings are lowercase hex. Integers are JSON numbers and are encoded big-endian in the formats.
- Positions are decimal strings (`"48.2082"`), because the files contain no floating-point numbers.
- Times are Unix seconds. The clock of every run is 1,700,000,000, which falls on UTC day 19,675.
- In the run files, `direction` is 0: the device that started the key exchange responds (B), the other one
  asks (A). A chain export carries its role in flag `0x10`, set on the chain in which the device responds.
- The labels of the chains, the equality test and the server key are `libproximity/v5/…`.

## Fixed inputs

The library draws some values at random. The files fix them or record them as described here:

| Value | In the library | In the files |
| --- | --- | --- |
| Pair key `k_AB` | from the key exchange | `0x11` × 32 |
| `pair_id` | from the key exchange | `0x03` × 16, except in `ake.json` |
| `k_C` of A and of B | from the exchange with the server | `0x44` × 32 and `0x22` × 32 |
| Salt of B's batch | random | `0x05` × 16 in `batch_run.json`; recorded from one library run in `position_run.json` |
| Identity secrets | random | P-384 scalar `0x01` × 48 with ML-DSA seed `0x02` × 32, and `0x03` × 48 with `0x04` × 32 |
| KEM key and messages of the key exchange | random | recorded from one library run |
| ML-DSA signatures | hedged, random | left out: only the ECDSA part is fixed |

## Sources

Each value has one of three sources:

- Python: computed by `generate.py` outside the library from the formulas of RFC 0001 and the whitepaper with
  Python's `hashlib`, `hmac` and `decimal`, and equal to the library's output.
- Library: produced only by the library, so a record and not an independent check. These values need
  P-384, ML-DSA-87, ML-KEM-1024 or the bound of the distortion behind `K`, which the Python computation does
  not implement, or they are random. `generate.py` reads them from the existing files.
- Formula: the library function is private, so the test checks the file against the formula instead.

## Files

### `chain.json`: chain keys, `ChainKey` (version 5), `Client` (version 5)

| Field | Meaning | Source |
| --- | --- | --- |
| `k_ab`, `pair_id`, `config`, `now_unix_s` | inputs of `chains` | input |
| `k` | `K` for these settings (`PetConfig::max_candidates`) | Library |
| `c0_dir0`, `c0_dir1` | `c_0` of both directions. Every field of `config` enters it | Python |
| `c1_dir0`, `c2_dir0` | `c_1`, `c_2` of direction 0 | Python |
| `export_dir0_counter0`, `export_dir1_counter0` | exports at counter 0 of the device that started the exchange. Counter 0 belongs to no run, so the spent flag is set; direction 0 is its responding chain, so it has the role flag `0x10` too | Python |
| `export_dir0_counter1`, `export_dir0_counter2` | exports of the responding chain after `advance` (flag `0x10`) | Python |
| `client` | export (type `0x18`, version 5) of the device that started the exchange: both chains at counter 0 and its `ServerKey`, from `k_c` and `peer`. The slot length is the chains' `min_interval_s` | Python |

### `server_key.json`: daily ratchet, `ServerKey` (version 4)

| Field | Meaning | Source |
| --- | --- | --- |
| `k_c`, `day0` | inputs of `ServerKey::new` | input |
| `peer` | fingerprint of the identity the exchange of purpose `Server` authenticated, which the `PairKey` of `k_c` (version 4) carries and the `ServerKey` keeps | input |
| `key_day0`, `export_day0` | day key and export on `day0` | Python |
| `client_advance` | a client at midnight, without grace: key and export of the next day | Python |
| `server_advance` | the server 10 s after midnight with 600 s of grace: the previous key stays until 00:10 | Python |

### `batch_run.json`: one run with cell values given directly, batches (version 3), `PetServerState` (version 4)

B's value is 7 and A's candidates are 7 and 9, so the result is a match. The library makes B's batch only
with a random salt and A's batch only from a position. So this test does not create these two batches. It
passes them to `server_store` and `server_eval`, whose tag checks pass only with the library's day keys, and
then to `finish` on the library's chain. `finish` takes an answer only at a counter at which the chain sent a
batch, so the test first lets the chain send a batch without a position. The unit test `formats_have_known_answers` in
`crates/libproximity/src/pairing/pet/tests.rs` creates the same bytes through the private functions.

| Field | Meaning | Source |
| --- | --- | --- |
| `k_ab`, `pair_id`, `config`, `chain_start_unix_s`, `direction`, `counter`, `k_c_initiator`, `k_c_responder`, `day`, `salt`, `responder_value`, `candidates`, `at_unix_s`, `max_age_s` | inputs | input |
| `intermediate` | canary entries, masks `[k1, k2]`, blinding factors `r`, A's value `a` per entry before masking, and `z = m + k2` (0 means equal). The library does not expose them; the test checks that they agree with the batches. The library pads A's unused entries with random values from `[180 · 2^24, 180 · 2^24 + 2^29)`; the file fixes the `k`-th entry that is not a canary, counted from 0, to `180 · 2^24 + k` | Python |
| `responder_batch`, `initiator_batch` | B's and A's batch | Python |
| `state_after_store`, `server_batch`, `state_after_eval` | server state after B's batch, answer, state after the answer | Python |
| `result`, `initiator_chain_after` | what `finish` returns and A's chain afterwards. A's chain is the asking chain of direction 0, held by the device that did not start the exchange, so it has no role flag | Python |

### `position_run.json`: one run from two positions

The same settings and keys, at counter 1, through `responder_batch` and `initiator_batch`. B's salt is
random, so `recorded_responder_batch` uses the salt of one batch the library made. The test creates a new
batch and checks that it equals the recorded one up to the salt and that B's chain afterwards is the same. A's
padding is random too: the test creates A's batch and checks that it equals the recorded `initiator_batch` in
the header and in every entry that is not padding, and that its padding lies in the padding range. It then
replays both recorded batches.

| Field | Meaning | Source |
| --- | --- | --- |
| `responder_position`, `initiator_position` and the inputs of `batch_run.json` | inputs | input |
| `recorded_responder_batch` | B's batch with the salt of one library run. Python computes it from that salt and B's cell | Python |
| `intermediate.salt` | salt from the batch | Library |
| `intermediate.responder_cell` | B's cell, bytes 57 to 60 of its chain export | Python |
| other `intermediate` fields | as in `batch_run.json`, with A's candidate cells in `a` | Python |
| `responder_chain_after` | B's chain with its last cell, given that cell; flags `0x18` (last cell, responds) | Python |
| `initiator_batch` | A's batch. Python computes it from A's candidate cells and the fixed padding of `batch_run.json` | Python |
| `state_after_store`, `server_batch`, `state_after_eval`, `result`, `initiator_chain_after` | as in `batch_run.json` | Python |

### `ake.json`: key derivation, `pair_id`, `PairRegistration` and `PairClaim` (version 3)

| Field | Meaning | Source |
| --- | --- | --- |
| `kdf` | `KC_Key` and `k_AB` from fixed `K`, `K_A`, `K_B` and transcript hash. The same values as the test `key_derivation_has_a_known_answer` in `ake.rs` | Formula, Python |
| `initiator_identity_secret`, `responder_identity_secret` | fixed identity secrets | input |
| `initiator_identity_key`, `responder_identity_key` | public keys of these secrets | Library |
| `initiator_fingerprint`, `responder_fingerprint` | SHA-384 of the identity keys | Python |
| `init_msg`, `resp_msg` | messages of one key exchange of purpose `Peer` between the two identities | Library |
| `transcript` | transcript hash. The test checks it against the formula; the library exposes only its first 16 bytes | Python, Formula |
| `pair_id` | first 16 bytes of the transcript hash, as `PairRegistration::pair_id` computes it | Python |
| `k_c`, `day` | the server key that tags both messages | input |
| `registration`, `claim` | `PairRegistration` and `PairClaim` of the initiator for this exchange | Python |

### `signatures.json`: ECDSA input of `SignedBundle` and `ReleaseSignature` (version 2)

Version 2 signs `len(context) u8 ‖ context ‖ message` with ECDSA. The test checks the recorded ECDSA
signature against `ecdsa_input` with the P-384 key, which shows that the library signs exactly this input.

| Field | Meaning | Source |
| --- | --- | --- |
| `identity_secret` | signing key (the initiator's in `ake.json`) | input |
| `bundle.public_bundle` | a KEM key | Library |
| `bundle.not_before_unix_s`, `bundle.not_after_unix_s` | validity | input |
| `bundle.context`, `bundle.ecdsa_input` | context and ECDSA input | Python |
| `bundle.signed_prefix` | the `SignedBundle` up to its signatures | Python |
| `bundle.ecdsa_signature` | deterministic ECDSA signature (FIPS 186-5, section 6.3.2) | Library |
| `bundle.id` | `SignedBundle::id`, SHA-384 of `signed_prefix` | Python |
| `release.checksums` | the signed checksum file | input |
| `release.context`, `release.ecdsa_input`, `release.header` | context, ECDSA input, version, suite and type | Python |
| `release.ecdsa_signature` | deterministic ECDSA signature | Library |

### `formats.json`: `StickyCell` (version 2) and `LimitState` (version 2)

| Field | Meaning | Source |
| --- | --- | --- |
| `sticky_cell` inputs | grid, position, margin, time and slot length of `snap_sticky` | input |
| `sticky_cell.reference` | MGRS reference of the cell | Python |
| `sticky_cell.slot`, `sticky_cell.bytes` | slot and encoding, given the reference: version `0x02`, type `0x11`, `interval_s` u32, slot u64, length byte and MGRS reference | Python |
| `limit_state` inputs | settings, one `check_move` with the sticky cell and one `check_query` | input |
| `limit_state.move_decision`, `limit_state.query_decision` | decisions | Library |
| `limit_state.bytes` | the state after both calls, given the reference | Python |

### `boundaries.json`: cells and candidate sets next to a boundary

Positions at which the last digit of `sin`, `cos`, `atan2` and the like could decide, so a run of the test on
another platform shows that its mathematical functions lead to the same cells. Everything is computed by
`geometry.py` with 50 decimal digits from the text of the whitepaper; nothing is recorded from the library. For UTM
it uses the JHS formulas of IOGP 373-7-2, section 3.2.3.1, up to `n^4`, which differ from the exact projection by
0.2 micrometres at most and are not the series `geoconvert` uses. The positions are the exact values of the
binary floating-point numbers the decimal strings stand for.

`edge_m` is a distance in metres: no decision behind the entry changes unless some length in it is wrong by at least
that much. It is `"0"` on an exact tie, where every platform computes the same because the coordinate is exactly 0.
Comparisons of the position with a whole number of degrees, such as the edge of a strip or a zone, are exact in
floating point and not counted. The library rounds by up to about 0.01 micrometres in layer 3, and in layer 1 by
less than the 10 micrometres of the closest vector.

| Field | Meaning | Source |
| --- | --- | --- |
| `grid` | `reference` of the cell `Grid::snap` returns for `position` and `precision_m`. Both sides of the meridians and parallels at which squares are cut and merge, both sides of a grid line at 10 micrometres, points on a grid line, both ends of the range, and the squares next to the corner that lies closest to the edge of its zone of all corners, 12 mm (`no_last_digit_decides_a_merge` in `grid.rs`) | Python |
| `cells` | number of the `cell` of layer 3 for `position` and `side_m`. 1 micrometre on either side of every kind of line between two cells, in complete rows, in the rows cut by the edge of a strip and at the last cell before the 180th meridian; ties at longitude 0; both sides of a strip edge and of the 180th meridian; and the side length and strip at which the meridian comes closest to a hexagon without cutting it differently, 23 mm (`no_last_digit_decides_the_last_column` in `cells.rs`) | Python |
| `candidates` | the candidate set `cells` for `position`, `side_m`, `radius_m` and `margin_m`, ascending. In the entries whose `kind` ends in `reached` the radius ends 0.1 mm beyond a boundary, in those that end in `missed` 3 mm before it, or 0.1 mm before the edge of a strip | Python |

The library exposes neither a cell number nor a candidate set. The test reads B's cell from the export of the
responding chain and takes A's candidates out of its batch with the masks of the run, which it computes from the
chain key. `bindings/js-smoke.cjs` does the same with the Node.js package, and checks `grid` with the browser
package too. The consumer tests for Android and Swift check a few entries.

## Not covered

- The library has no public way to make B's batch with a given salt or A's batch from given cell values, so
  no file shows it creating these batches from fixed inputs.
- The key derivation of the key exchange is private, and every public path through the exchange draws KEM
  randomness. `kdf` is checked against the formula only.
- ML-DSA signatures are hedged and so have no fixed value.
