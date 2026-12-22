# Copyright (c) 2026 Julian Lechner
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Computes the files in test-vectors/v2 from the formulas of RFC 0001 with Python's hashlib and hmac.

    python test-vectors/generate.py          writes the files
    python test-vectors/generate.py --check  recomputes them and exits with 1 if a file differs

Some values need P-384, ML-DSA-87, ML-KEM-1024, the hexagon or MGRS geometry, or randomness, which this script
does not implement. It reads them from the existing files instead; each place is marked "library-only". Every
other value is computed here, so the files must already exist.
"""

import hashlib
import hmac
import json
import os
import sys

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
# library-only: K follows from the hexagon geometry (PetConfig::max_candidates).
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
# library-only: B's sticky cell and A's candidate cells come from the hexagon geometry. A's cells are the
# entries of `a` below PAD_BASE in entry order, which is the order the library lists them in.
cell = pos["responder_cell"]
cands = [v for v in pos["a"] if v < PAD_BASE]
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
# library-only: the MGRS reference of the cell and the two decisions of the limits.
ref = fmt["sticky_cell"]["reference"]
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
