# Copyright (c) 2026 Julian Lechner
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Computes the files in test-vectors/v2 from the formulas of RFC 0001 and the whitepaper with the Python standard
library. geometry.py next to this script holds the cells of layers 1 and 3.

    python test-vectors/generate.py          writes the files
    python test-vectors/generate.py --check  recomputes them and exits with 1 if a file differs

Some values need P-384, ML-DSA-87, ML-KEM-1024, the bound of the distortion behind K, or randomness, which this
script does not implement. It reads them from the existing files instead; each place is marked "library-only".
Every other value is computed here, so the files must already exist.
"""

import hashlib
import hmac
import json
import os
import sys
from decimal import Decimal

# The import below would otherwise leave a __pycache__ folder in the checkout.
sys.dont_write_bytecode = True
import geometry

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "v2")

P = 2**32 + 15
CAN = 2**32 + 2
# A's padding is random in [PAD_BASE, PAD_BASE + 2^29); every cell lies below PAD_BASE. The files fix the k-th
# entry that is not a canary to PAD_BASE + k.
PAD_BASE = 180 * 2**24

# Domain labels of the chain derivation and of the equality test.
CHAIN_LABEL = b"libproximity/v5/chain"
STEP_LABEL = b"libproximity/v5/step"
PET_LABEL = b"libproximity/v5/pet"
CANARY_LABEL = b"libproximity/v5/canary"
CHAIN_VERSION = 5
CLIENT_VERSION = 5
SERVER_KEY_VERSION = 4
# Batches, PairRegistration and PairClaim, and PetServerState.
MESSAGE_VERSION = 3
STATE_VERSION = 4
# ChainKey flags: 1 spent, 8 has a last cell, 0x10 this side responds in the chain.
SPENT, LAST_CELL, RESPONDS = 1, 8, 0x10


def H(k, *parts):
    return hmac.new(k, b"".join(parts), hashlib.sha256).digest()


def u(v, n):
    return v.to_bytes(n, "big")


def hx(b):
    return b.hex()


def load(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return json.load(f)


old = {name: load(name) for name in ["ake.json", "chain.json", "formats.json", "position_run.json",
                                     "signatures.json"]}
X = bytes.fromhex

AT, DAY = 1_700_000_000, 1_700_000_000 // 86_400
MIDNIGHT = (DAY + 1) * 86_400
k_ab, pair = b"\x11" * 32, b"\x03" * 16
kc_a, kc_b = b"\x44" * 32, b"\x22" * 32
# Fingerprint of the identity key the exchange of purpose Server authenticated, kept in the ServerKey.
peer = b"\x5a" * 48
config = dict(side_m=4000, radius_m=1000, margin_m=500, slot_s=600, canaries=4, not_after_unix_s=AT + 86_400,
              min_interval_s=600)
side, radius, margin, slot_s, C = (config[k] for k in ["side_m", "radius_m", "margin_m", "slot_s", "canaries"])
not_after, interval = config["not_after_unix_s"], config["min_interval_s"]
# library-only: K follows from the bound of the distortion over all strips (PetConfig::max_candidates).
K = old["chain.json"]["k"]
n = K + C


def c0(d):
    return H(k_ab, CHAIN_LABEL, pair, bytes([d]), u(side, 4), u(radius, 4), u(margin, 4), bytes([K, C]),
             u(not_after, 8), u(slot_s, 4), u(interval, 4))


def chain_at(d, ctr):
    c = c0(d)
    for _ in range(ctr):
        c = H(c, STEP_LABEL)
    return c


def export(d, ctr, key, flags, last_sent=0, cell=0, slot=0):
    return (bytes([CHAIN_VERSION, 0x10]) + pair + bytes([d]) + u(side, 4) + u(radius, 4) + u(margin, 4)
            + u(slot_s, 4) + bytes([K, C]) + u(not_after, 8) + u(interval, 4) + u(last_sent, 8) + u(cell, 4)
            + u(slot, 8) + u(ctr, 8) + bytes([flags]) + key)


def server_key_export(day, key, prev=None):
    out = bytes([SERVER_KEY_VERSION, 0x16]) + u(day, 4) + peer + key
    return out + (b"\x00" if prev is None else b"\x01" + prev[0] + u(prev[1], 8))


def day_key(k_c, day0):
    return H(k_c, b"libproximity/v5/server-start", u(day0, 4))


def auth(k):
    return H(k, b"libproximity/v5/pet-auth")


def r_key(k):
    return H(k, b"libproximity/v5/pet-r")


def pet(key, d, ctr, i, salt=b""):
    return H(key, PET_LABEL, pair, bytes([d]), u(ctr, 8), bytes([i]), salt)


def canaries(c, d, ctr):
    h = [H(c, CANARY_LABEL, pair, bytes([d]), u(ctr, 8), bytes([i])) for i in range(n)]
    return sorted(sorted(range(n), key=lambda i: (h[i], i))[:C])


def masks(c, d, ctr):
    return [[int.from_bytes(pet(c, d, ctr, i)[:16], "big") % P, int.from_bytes(pet(c, d, ctr, i)[16:], "big") % P]
            for i in range(n)]


def blinding(kr, d, ctr, salt):
    return [int.from_bytes(pet(kr, d, ctr, i, salt)[:16], "big") % (P - 1) + 1 for i in range(n)]


def values(vs):
    return b"".join(u(v, 5) for v in vs)


def responder(kb, d, ctr, salt, mb):
    body = bytes([MESSAGE_VERSION, 0x12]) + pair + bytes([d]) + u(ctr, 8) + u(DAY, 4) + bytes([n]) + salt + values(mb)
    return body + H(auth(kb), body)


def initiator(ka, d, ctr, ma):
    body = bytes([MESSAGE_VERSION, 0x13]) + pair + bytes([d]) + u(ctr, 8) + u(DAY, 4) + bytes([n]) + values(ma)
    return body + H(auth(ka), body)


def server(d, ctr, m):
    return bytes([MESSAGE_VERSION, 0x14]) + pair + bytes([d]) + u(ctr, 8) + bytes([n]) + values(m)


def state(d, last, rev, pending):
    """PetServerState v4: each pending batch keeps the r_i the server computed when it arrived."""
    out = bytes([STATE_VERSION, 0x0D, 1]) + pair + bytes([d]) + u(last, 8) + u(rev, 8) + bytes([len(pending)])
    for ctr, at, salt, mb in pending:
        out += u(ctr, 8) + u(at, 8) + bytes([n]) + values(mb) + values(blinding(r_key(kb_day), d, ctr, salt))
    return out


def run(ctr, salt, b_value, cands):
    """One run in direction 0: canaries, masks, r, A's values per entry, B's, A's and the server's values, z."""
    c = chain_at(0, ctr)
    can, mk = canaries(c, 0, ctr), masks(c, 0, ctr)
    r = blinding(r_key(kb_day), 0, ctr, salt)
    mb = [(r[i] * ((CAN if i in can else b_value) + mk[i][0]) + mk[i][1]) % P for i in range(n)]
    a, k = [], 0
    for i in range(n):
        if i in can:
            a.append(CAN)
        else:
            a.append(cands[k] if k < len(cands) else PAD_BASE + k)
            k += 1
    ma = [(a[i] + mk[i][0]) % P for i in range(n)]
    m = [(r[i] * ma[i] - mb[i]) % P for i in range(n)]
    z = [(m[i] + mk[i][1]) % P for i in range(n)]
    assert all(z[i] == 0 for i in can)
    result = any(z[i] == 0 for i in range(n) if i not in can)
    return dict(canaries=can, masks=mk, r=r, a=a, z=z), mb, ma, m, result


files = {}
ka_day, kb_day = day_key(kc_a, DAY), day_key(kc_b, DAY)

# chain.json: the side that started the exchange responds in direction 0 and asks in direction 1.
exp0, exp1 = export(0, 0, c0(0), SPENT | RESPONDS), export(1, 0, c0(1), SPENT)
files["chain.json"] = {
    "description": "Chain keys of layer 3 (RFC 0001, 2.4) and the ChainKey (v%d) and Client (v%d) exports"
                   % (CHAIN_VERSION, CLIENT_VERSION),
    "k_ab": hx(k_ab), "pair_id": hx(pair), "config": config, "now_unix_s": AT, "k": K,
    "c0_dir0": hx(c0(0)), "c0_dir1": hx(c0(1)), "c1_dir0": hx(chain_at(0, 1)), "c2_dir0": hx(chain_at(0, 2)),
    "export_dir0_counter0": hx(exp0), "export_dir1_counter0": hx(exp1),
    "export_dir0_counter1": hx(export(0, 1, chain_at(0, 1), RESPONDS)),
    "export_dir0_counter2": hx(export(0, 2, chain_at(0, 2), RESPONDS)),
    "client": {
        "k_c": hx(kc_a), "peer": hx(peer), "day0": DAY,
        "export": hx(bytes([CLIENT_VERSION, 0x18]) + exp0 + exp1 + server_key_export(DAY, ka_day)),
    },
}

# server_key.json
kb_next = H(kb_day, b"libproximity/v5/server-step")
files["server_key.json"] = {
    "description": "Daily ratchet of the server key (RFC 0001, 2.7) and its ServerKey (v%d) export" % SERVER_KEY_VERSION,
    "k_c": hx(kc_b), "peer": hx(peer), "day0": DAY,
    "key_day0": hx(kb_day), "export_day0": hx(server_key_export(DAY, kb_day)),
    "client_advance": {"now_unix_s": MIDNIGHT, "grace_s": 0, "key": hx(kb_next),
                       "export": hx(server_key_export(DAY + 1, kb_next))},
    "server_advance": {"now_unix_s": MIDNIGHT + 10, "grace_s": 600,
                       "export": hx(server_key_export(DAY + 1, kb_next, (kb_day, MIDNIGHT + 600)))},
}

# batch_run.json: B's cell value and A's candidates given directly.
ctr, salt, b_value, cands = 2, b"\x05" * 16, 7, [7, 9]
inter, mb, ma, m, result = run(ctr, salt, b_value, cands)
files["batch_run.json"] = {
    "description": "One run in direction 0 with B's cell value and A's candidates given directly (RFC 0001, 2.5)",
    "k_ab": hx(k_ab), "pair_id": hx(pair), "config": config, "chain_start_unix_s": AT, "direction": 0,
    "counter": ctr, "k_c_initiator": hx(kc_a), "k_c_responder": hx(kc_b), "peer": hx(peer), "day": DAY,
    "salt": hx(salt), "responder_value": b_value, "candidates": cands, "at_unix_s": AT, "max_age_s": 600,
    "intermediate": inter,
    "responder_batch": hx(responder(kb_day, 0, ctr, salt, mb)),
    "initiator_batch": hx(initiator(ka_day, 0, ctr, ma)),
    "state_after_store": hx(state(0, ctr, 1, [(ctr, AT, salt, mb)])),
    "server_batch": hx(server(0, ctr, m)),
    "state_after_eval": hx(state(0, ctr, 2, [])),
    "result": result,
    "initiator_chain_after": hx(export(0, ctr + 1, chain_at(0, ctr + 1), 0)),
}

# position_run.json: positions through the public functions.
pos = old["position_run.json"]["intermediate"]
# library-only: the salt is random, so it is the one of a recorded library run.
salt = X(pos["salt"])
# B's cell and A's candidates, in ascending order as the library lists them.
cell = geometry.hexagon(48.2082, 16.3738, side)[0]
cands = geometry.candidates(48.2150, 16.38, side, radius + margin)[0]
ctr = 1
inter, mb, ma, m, result = run(ctr, salt, cell, cands)
files["position_run.json"] = {
    "description": "One run in direction 0 from two positions through the public functions (RFC 0001, 2.5, 2.6)",
    "k_ab": hx(k_ab), "pair_id": hx(pair), "config": config, "chain_start_unix_s": AT, "direction": 0,
    "counter": ctr, "k_c_initiator": hx(kc_a), "k_c_responder": hx(kc_b), "peer": hx(peer), "day": DAY,
    "responder_position": {"lat": "48.2082", "lng": "16.3738"},
    "initiator_position": {"lat": "48.2150", "lng": "16.38"},
    "at_unix_s": AT, "max_age_s": 600,
    "recorded_responder_batch": hx(responder(kb_day, 0, ctr, salt, mb)),
    "intermediate": {"salt": hx(salt), "responder_cell": cell, **inter},
    "responder_chain_after": hx(export(0, ctr + 1, chain_at(0, ctr + 1), LAST_CELL | RESPONDS, AT, cell, AT // slot_s)),
    "state_after_store": hx(state(0, ctr, 1, [(ctr, AT, salt, mb)])),
    "initiator_batch": hx(initiator(ka_day, 0, ctr, ma)),
    "server_batch": hx(server(0, ctr, m)),
    "state_after_eval": hx(state(0, ctr, 2, [])),
    "result": result,
    "initiator_chain_after": hx(export(0, ctr + 1, chain_at(0, ctr + 1), 0)),
}


# ake.json: key derivation, transcript and pair_id, PairRegistration and PairClaim.
def sha3(*parts):
    return hashlib.sha3_256(b"".join(parts)).digest()


ake = old["ake.json"]
kdf_in = [bytes([i]) * 32 for i in (1, 2, 3, 4)]
sep = b"libproximity/v1/AKE/P384-MLKEM1024/SHA3-256"
kc_key = sha3(u(1, 4), *kdf_in[:3], sep, kdf_in[3])
k_pair = sha3(u(2, 4), *kdf_in[:3], sep, kdf_in[3])
# library-only: the identity keys need P-384 and ML-DSA-87, the messages of the exchange ML-KEM-1024 and
# randomness.
id_a, id_b = X(ake["initiator_identity_key"]), X(ake["responder_identity_key"])
init, resp = X(ake["init_msg"]), X(ake["resp_msg"])
resp_body = resp[:-32]
transcript = sha3(b"libproximity/v1/pair", b"\x01", id_a, id_b, init, resp_body)
pair_id = transcript[:16]


def request(msg_type, *fields):
    body = bytes([MESSAGE_VERSION, 1, msg_type]) + b"".join(fields) + u(DAY, 4)
    return body + H(auth(ka_day), body)


# Inputs such as the fixed identity secrets stay as the file has them; only computed fields are replaced.
files["ake.json"] = ake | {
    "description": "Key derivation and pair_id of the key exchange, and the PairRegistration (v%d) and PairClaim (v%d) "
                   "that carry them to the server" % (MESSAGE_VERSION, MESSAGE_VERSION),
    "kdf": {"k": hx(kdf_in[0]), "k_a": hx(kdf_in[1]), "k_b": hx(kdf_in[2]), "transcript": hx(kdf_in[3]),
            "kc_key": hx(kc_key), "k_ab": hx(k_pair)},
    "initiator_identity_key": hx(id_a), "responder_identity_key": hx(id_b),
    "initiator_fingerprint": hx(hashlib.sha384(id_a).digest()),
    "responder_fingerprint": hx(hashlib.sha384(id_b).digest()),
    "init_msg": hx(init), "resp_msg": hx(resp),
    "transcript": hx(transcript), "pair_id": hx(pair_id),
    "k_c": hx(kc_a), "day": DAY,
    "registration": hx(request(0x15, id_a, id_b, init, resp_body)),
    "claim": hx(request(0x17, id_a, id_b, pair_id)),
}

# signatures.json: ECDSA input layout of SignedBundle (v2) and ReleaseSignature (v2).
sig = old["signatures.json"]
# library-only: the KEM key needs ML-KEM-1024, the deterministic ECDSA signatures P-384.
bundle = X(sig["bundle"]["public_bundle"])
nb, na = AT - 10, AT + 86_400
signed_part = bundle + u(nb, 8) + u(na, 8)
ctx_b, ctx_r = b"libproximity/v2/bundle", b"libproximity/v2/release"
head = bytes([2, 1, 2]) + signed_part
checksums = b"checksums\n"
files["signatures.json"] = sig | {
    "description": "Hybrid signatures in format version 2: ECDSA signs len(context) u8 || context || message",
    "bundle": {
        "public_bundle": hx(bundle), "not_before_unix_s": nb, "not_after_unix_s": na,
        "context": hx(ctx_b), "ecdsa_input": hx(bytes([len(ctx_b)]) + ctx_b + signed_part),
        "signed_prefix": hx(head), "ecdsa_signature": sig["bundle"]["ecdsa_signature"],
        "id": hx(hashlib.sha384(head).digest()),
    },
    "release": {
        "checksums": hx(checksums), "context": hx(ctx_r),
        "ecdsa_input": hx(bytes([len(ctx_r)]) + ctx_r + checksums),
        "header": hx(bytes([2, 1, 0x0A])), "ecdsa_signature": sig["release"]["ecdsa_signature"],
    },
}

# formats.json: layer 2 formats.
fmt = old["formats.json"]
ref = geometry.square(48.2082, 16.3738, 10_000)[0]
# library-only: the two decisions of the limits (move_decision, query_decision).
refb = ref.encode()
cellb = bytes([len(refb)]) + refb
limit = (bytes([2, 0x0B]) + u(0, 8) + b"\x01" + u(1_250, 8) + b"\x01" + cellb + u(1_250, 8)
         + u(1, 2) + cellb + u(1_250, 8) + u(1, 2) + b"\x09" * 16 + cellb + u(1_300, 8))
files["formats.json"] = {
    "description": "StickyCell (v2) and LimitState (v2) of layers 1 and 2",
    "sticky_cell": {"precision_m": 10_000, "position": {"lat": "48.2082", "lng": "16.3738"}, "margin_m": 200,
                    "at_unix_s": 1_250, "interval_s": 600, "reference": ref, "slot": 1_250 // 600,
                    "bytes": hx(bytes([2, 0x11]) + u(600, 4) + u(1_250 // 600, 8) + cellb)},
    "limit_state": {
        "config": {"max_speed_m_s": 70, "lockout_s": 600, "max_cells_per_hour": 3, "max_query_cells_per_target": 2,
                   "query_window_s": 86_400, "max_accounts_per_origin": 2, "sybil_window_s": 3600},
        "move_at_unix_s": 1_250, "move_decision": fmt["limit_state"]["move_decision"],
        "query_target": hx(b"\x09" * 16), "query_at_unix_s": 1_300,
        "query_decision": fmt["limit_state"]["query_decision"],
        "bytes": hx(limit),
    },
}


# boundaries.json: cells next to a boundary, where the last digit of sin, cos and the like decides.
def close(edge, least):
    """The edge of a vector in metres. The rounding of a platform and the end of the UTM series must not reach it."""
    assert edge == 0 or edge >= least, edge
    return f"{edge:.2e}" if edge > Decimal("1e-20") else "0"


def grid_vectors():
    out = []

    def add(kind, size, lat, lng):
        ref, edge = geometry.square(lat, lng, size)
        out.append({"kind": kind, "precision_m": size, "position": {"lat": repr(lat), "lng": repr(lng)},
                    "reference": ref, "edge_m": close(edge, Decimal("9e-6"))})

    def point(zone, north, e, n):
        """The position with these UTM coordinates in binary floating point."""
        lat, offset = geometry.from_utm(Decimal(e), Decimal(n), north)
        return geometry.to_float(lat, offset + 6 * zone - 183)

    below = geometry.before
    for size in (1_000, 10_000):
        # The last position of one zone and the first of the next. Both squares are cut and merge apart.
        for lat, lng in [(48.2, 12.0), (-33.4, -72.0), (0.3, 6.0), (60.3, 3.0), (60.3, 12.0), (76.4, 9.0), (76.4, 21.0),
                         (76.4, 33.0), (76.4, 42.0)]:
            add("zone meridian", size, lat, below(lng))
            add("zone meridian", size, lat, lng)
        add("180th meridian", size, 10.7, below(180.0))
        add("180th meridian", size, 10.7, 180.0)
        add("180th meridian", size, 10.7, -180.0)
        # The parallels at which the zones change, and a corner where a meridian cuts the square too.
        for lat, lng in [(56.0, 4.1), (64.0, 4.1), (72.0, 7.3), (72.0, 10.4), (56.0, 3.0), (64.0, 3.0), (72.0, 9.0),
                         (72.0, 21.0)]:
            add("zone parallel", size, below(lat), lng)
            add("zone parallel", size, lat, lng)
        add("end of the range", size, below(84.0), 20.9)
        add("end of the range", size, -80.0, 20.9)
        # Exact ties: a point on a grid line belongs to the square east or north of it.
        add("grid line, tie", size, 48.2, 15.0)
        add("grid line, tie", size, 0.0, 16.0)
        add("grid line, tie", size, -0.0, 16.0)
        # 10 micrometres on either side of the line between the square that takes the cut ones and the next one,
        # at the western and eastern edge of zones 33 and 19 (south).
        for zone, north, n in [(33, True, 5_344_400), (19, False, 6_303_300)]:
            for east in (False, True):
                e = 210_000 if not east else 790_000
                step = -size if east else size
                lat, offset = geometry.from_utm(Decimal(e), Decimal(n), north)
                while abs(offset) > 3:
                    e += step
                    lat, offset = geometry.from_utm(Decimal(e), Decimal(n), north)
                # e is the first line inside the zone at this northing; the square beyond it is complete.
                for line in (e, e + step):
                    for side_m in ("-0.00001", "0.00001"):
                        add("grid line", size, *point(zone, north, line + Decimal(side_m), n))
        add("grid line", size, *point(31, False, 512_345, 10_000_000 - Decimal("0.00001")))
    # The squares whose merge depends on the smallest distance of all: the corner at 615 km E, 7758 km N lies
    # 12 mm inside the edge of its zone. An exhaustive search over every corner of the 1 km grid found it.
    for north, n in [(True, 7_758_000), (False, 2_242_000)]:
        for zone, e in [(33, 614_500), (33, 615_100), (33, 385_500), (33, 384_900)]:
            for d in (-500, 500):
                add("closest corner", 1_000, *point(zone, north, e, n + d))
    return out


MICRO, TENTH = Decimal("0.000001"), Decimal("0.0001")


def cell_vectors():
    out = []

    def add(kind, side_m, lat, lng):
        number, edge = geometry.hexagon(lat, lng, side_m)
        out.append({"kind": kind, "side_m": side_m, "position": {"lat": repr(lat), "lng": repr(lng)}, "cell": number,
                    "edge_m": close(edge, Decimal("9e-7"))})

    below = geometry.before
    for side_m in (1326, 4321, 20_000):
        for south in (-80, -1, 0, 48, 83):
            strip = geometry.Strip(south, side_m)
            low, high = strip.low, strip.high
            # Lines on which the nearest hexagon changes, 1 micrometre on either side: between two cells of a
            # complete row, in the cut rows at the southern and northern edge, and between two complete rows.
            x = strip.centre(low, 7)[0] + strip.width / 2
            lines = [("row", x, strip.centre(low, 0)[1]), ("cut row, south", x, strip.s / 5),
                     ("cut row, north", strip.centre(high, 7)[0] + strip.width / 2, strip.height - strip.s / 9)]
            for kind, x, y in lines:
                for side_of in (-MICRO, MICRO):
                    add(kind, side_m, *geometry.to_float(*strip.degrees(x + side_of, y)))
            cx, cy = strip.centre(low, 7)
            for side_of in (-MICRO, MICRO):
                # The upper right edge of the hexagon at a quarter of its length.
                add("between rows", side_m, *geometry.to_float(*strip.degrees(
                    cx + strip.width / 8 + side_of / 2,
                    cy + strip.s * 7 / 8 + side_of * Decimal(3).sqrt() / 2)))
            # Exact ties at x = 0, in odd rows: the smaller q wins.
            for row, y in [(low, strip.s / 5), (3, strip.centre(3, 0)[1]),
                           (high, strip.height - strip.s / 9)]:
                if row % 2 and row <= high:
                    add("tie at x = 0", side_m, float(strip.degrees(0, y)[0]), 0.0)
            # The edge of the strip itself.
            if south > -80:
                add("strip edge", side_m, below(float(south)), 16.4)
            add("strip edge", side_m, float(south), 16.4)
            # The 180th meridian: both sides of it in a complete and a cut row, and the line to the next cell.
            for y in (strip.centre(low, 0)[1], strip.s / 5, strip.height - strip.s / 9):
                lat = float(strip.degrees(0, y)[0])
                add("180th meridian", side_m, lat, below(180.0))
                add("180th meridian", side_m, lat, -180.0)
            last = strip.inside(low, 10**6)[0]
            first = strip.inside(low, -10**6)[0]
            for x in (strip.centre(low, last)[0] - strip.width / 2, strip.centre(low, first)[0] + strip.width / 2):
                for y in (strip.centre(low, 0)[1], strip.s / 5):
                    for side_of in (-MICRO, MICRO):
                        add("last cell before 180", side_m, *geometry.to_float(*strip.degrees(x + side_of, y)))
        add("strip edge", side_m, -0.0, 16.4)
        add("end of the range", side_m, below(84.0), 16.4)
        add("180th meridian", side_m, 48.5, 180.0)
    # The strip and side length for which the last column before the 180th meridian is decided most closely of
    # all: a hexagon is cut by 23 mm. An exhaustive search over every strip and side length found it.
    strip = geometry.Strip(-80, 19_703)
    for row in (strip.low, strip.low + 1):
        lat = float(strip.degrees(0, strip.centre(row, 0)[1])[0])
        for lng in (below(180.0), -180.0):
            add("closest column", 19_703, lat, lng)
    return out


def candidate_vectors():
    out = []

    def add(kind, side_m, radius_m, margin_m, lat, lng):
        cells, edge = geometry.candidates(lat, lng, side_m, radius_m + margin_m)
        out.append({"kind": kind, "side_m": side_m, "radius_m": radius_m, "margin_m": margin_m,
                    "position": {"lat": repr(lat), "lng": repr(lng)}, "cells": cells,
                    "edge_m": close(edge, Decimal("9e-5"))})

    # A is as far from a boundary as the radius reaches. "reached": the radius ends 0.1 mm beyond it, so the cell
    # there is in the set. "missed": it ends 3 mm before it, more than the 1 mm against rounding, or, at the edge
    # of a strip, 0.1 mm before it.
    for side_m, radius_m, margin_m in [(1326, 1000, 100), (4321, 1000, 500), (20_000, 12_000, 3000)]:
        rho = Decimal(radius_m + margin_m)
        delta = geometry.deg(rho / geometry.R)
        for south in (-79, 0, 48, 83):
            strip = geometry.Strip(south, side_m)
            for reach, offset in [("reached", TENTH), ("missed", -TENTH)]:
                angle = geometry.deg(offset / geometry.R)
                add(f"strip edge to the south, {reach}", side_m, radius_m, margin_m,
                    float(south + delta - angle), 16.4)
                add(f"strip edge to the north, {reach}", side_m, radius_m, margin_m,
                    float(south - delta + angle), 16.4)
            for kind, row, y in [("row", strip.low, strip.centre(strip.low, 0)[1]),
                                 ("cut row, south", strip.low, strip.s / 5),
                                 ("cut row, north", strip.high, strip.height - strip.s / 9)]:
                lat = strip.degrees(0, y)[0]
                radius_in_plane = geometry.stretch(strip, lat, rho) * rho
                tie = strip.centre(row, 7)[0] + strip.width / 2
                for reach, offset in [("reached", TENTH), ("missed", Decimal("-0.003"))]:
                    add(f"{kind}, {reach}", side_m, radius_m, margin_m,
                        *geometry.to_float(*strip.degrees(tie + radius_in_plane - offset, y)))
            # Both sides of the 180th meridian, in a complete row and at the edge of the strip.
            for y in (strip.centre(strip.low, 0)[1], strip.s / 5):
                lat = float(strip.degrees(0, y)[0])
                add("180th meridian", side_m, radius_m, margin_m, lat, geometry.before(180.0))
                add("180th meridian", side_m, radius_m, margin_m, lat, -180.0)
        add("end of the range", side_m, radius_m, margin_m, geometry.before(84.0), 16.4)
        add("end of the range", side_m, radius_m, margin_m, -80.0, 16.4)
        add("equator, -0.0", side_m, radius_m, margin_m, -0.0, 16.4)
    return out


files["boundaries.json"] = {
    "description": "Cells of layers 1 and 3 and candidate sets next to a boundary (whitepaper, sections Cells at zone "
                   "boundaries, Cells and Candidate set)",
    "grid": grid_vectors(), "cells": cell_vectors(), "candidates": candidate_vectors(),
}


def text(content):
    return json.dumps(content, indent=2) + "\n"


if sys.argv[1:] == ["--check"]:
    differ = []
    for name, content in sorted(files.items()):
        with open(os.path.join(HERE, name), encoding="utf-8", newline="") as f:
            if f.read() != text(content):
                differ.append(name)
    if differ:
        print("differ from the formulas:", ", ".join(differ))
        sys.exit(1)
    print("all", len(files), "files match")
elif sys.argv[1:]:
    sys.exit("usage: generate.py [--check]")
else:
    for name, content in sorted(files.items()):
        with open(os.path.join(HERE, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(text(content))
    print("wrote", ", ".join(sorted(files)))
