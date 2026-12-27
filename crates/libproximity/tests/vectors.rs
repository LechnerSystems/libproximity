// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Checks that the library reproduces every file in `test-vectors/v2` byte for byte. The README there says
//! which values were computed independently and which only record the library.

#![cfg(feature = "pairing")]

use hmac::{Hmac, KeyInit, Mac};
use libproximity::pairing::PairKey;
use libproximity::pairing::ake::{InitMsg, RespMsg};
use libproximity::pairing::identity::{self, IdentitySecret};
use libproximity::pairing::kem::PublicBundle;
use libproximity::pairing::pet::client::Client;
use libproximity::pairing::pet::{
    self, ChainKey, InitiatorBatch, PairRegistration, PetConfig, PetServerState, ResponderBatch,
    ServerKey,
};
use libproximity::{
    Cell, Grid, LatLng, LimitConfig, LimitPolicy, LimitState, StickyCell, check_move, check_query,
    release,
};
use p384::ecdsa::signature::Verifier;
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use std::path::PathBuf;

const FILES: [&str; 8] = [
    "ake.json",
    "batch_run.json",
    "boundaries.json",
    "chain.json",
    "formats.json",
    "position_run.json",
    "server_key.json",
    "signatures.json",
];

/// The JSON the vector files use: no floats, negative numbers, null or escapes.
#[derive(Debug)]
enum Json {
    Obj(Vec<(String, Json)>),
    Arr(Vec<Json>),
    Str(String),
    Num(u64),
    Bool(bool),
}

struct Parser<'a> {
    s: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.s.get(self.at).is_some_and(u8::is_ascii_whitespace) {
            self.at += 1;
        }
    }

    fn eat(&mut self, c: u8) {
        self.ws();
        assert_eq!(
            self.s.get(self.at),
            Some(&c),
            "expected {} at {}",
            c as char,
            self.at
        );
        self.at += 1;
    }

    /// Parses a list up to `close`, calling `item` for each element.
    fn list(&mut self, close: u8, mut item: impl FnMut(&mut Self)) {
        self.ws();
        if self.s.get(self.at) == Some(&close) {
            self.at += 1;
            return;
        }
        loop {
            item(self);
            self.ws();
            if self.s.get(self.at) == Some(&close) {
                self.at += 1;
                return;
            }
            self.eat(b',');
        }
    }

    fn string(&mut self) -> String {
        self.eat(b'"');
        let start = self.at;
        while self.s[self.at] != b'"' {
            assert_ne!(self.s[self.at], b'\\', "escapes are not used");
            self.at += 1;
        }
        self.at += 1;
        String::from_utf8(self.s[start..self.at - 1].to_vec()).unwrap()
    }

    fn value(&mut self) -> Json {
        self.ws();
        match self.s[self.at] {
            b'{' => {
                self.at += 1;
                let mut fields = Vec::new();
                self.list(b'}', |p| {
                    let key = p.string();
                    p.eat(b':');
                    fields.push((key, p.value()));
                });
                Json::Obj(fields)
            }
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                self.list(b']', |p| items.push(p.value()));
                Json::Arr(items)
            }
            b'"' => Json::Str(self.string()),
            b't' | b'f' => {
                let word = if self.s[self.at] == b't' {
                    "true"
                } else {
                    "false"
                };
                assert!(self.s[self.at..].starts_with(word.as_bytes()));
                self.at += word.len();
                Json::Bool(word == "true")
            }
            _ => {
                let start = self.at;
                while self.s.get(self.at).is_some_and(u8::is_ascii_digit) {
                    self.at += 1;
                }
                let text = core::str::from_utf8(&self.s[start..self.at]).unwrap();
                Json::Num(text.parse().unwrap_or_else(|_| panic!("number at {start}")))
            }
        }
    }
}

impl core::ops::Index<&str> for Json {
    type Output = Json;

    fn index(&self, key: &str) -> &Json {
        match self {
            Json::Obj(fields) => fields
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v)
                .unwrap_or_else(|| panic!("missing field {key}")),
            _ => panic!("{key} looked up in a non-object"),
        }
    }
}

impl Json {
    /// Fails unless the object has exactly these fields, so no field of a file goes unchecked.
    fn fields(&self, keys: &[&str]) -> &Json {
        let Json::Obj(fields) = self else {
            panic!("not an object")
        };
        let mut have: Vec<&str> = fields.iter().map(|(k, _)| k.as_str()).collect();
        let mut want = keys.to_vec();
        have.sort_unstable();
        want.sort_unstable();
        assert_eq!(have, want);
        self
    }

    fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            _ => panic!("not a string: {self:?}"),
        }
    }

    fn hex(&self) -> Vec<u8> {
        let s = self.str();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn array<const N: usize>(&self) -> [u8; N] {
        self.hex().try_into().unwrap()
    }

    fn u64(&self) -> u64 {
        match self {
            Json::Num(n) => *n,
            _ => panic!("not a number: {self:?}"),
        }
    }

    fn u32(&self) -> u32 {
        self.u64().try_into().unwrap()
    }

    fn bool(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            _ => panic!("not a boolean: {self:?}"),
        }
    }

    fn list(&self) -> &[Json] {
        match self {
            Json::Arr(items) => items,
            _ => panic!("not an array: {self:?}"),
        }
    }

    fn numbers(&self) -> Vec<u64> {
        self.list().iter().map(Json::u64).collect()
    }

    fn position(&self) -> LatLng {
        self.fields(&["lat", "lng"]);
        LatLng {
            lat: self["lat"].str().parse().unwrap(),
            lng: self["lng"].str().parse().unwrap(),
        }
    }

    fn config(&self) -> PetConfig {
        self.fields(&[
            "side_m",
            "radius_m",
            "margin_m",
            "slot_s",
            "canaries",
            "not_after_unix_s",
            "min_interval_s",
        ]);
        PetConfig {
            side_m: self["side_m"].u32(),
            radius_m: self["radius_m"].u32(),
            margin_m: self["margin_m"].u32(),
            slot_s: self["slot_s"].u32(),
            canaries: self["canaries"].u64().try_into().unwrap(),
            not_after_unix_s: self["not_after_unix_s"].u64(),
            min_interval_s: self["min_interval_s"].u32(),
            allow_unverified: true,
        }
    }
}

/// The vectors, or `None` in the packaged crate, which does not ship them. In the Git checkout a missing
/// directory still fails the tests.
fn dir() -> Option<PathBuf> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = root.join("test-vectors/v2");
    if !dir.exists() && !root.join(".git").exists() {
        eprintln!("test-vectors/v2 not found outside the repository, skipped");
        return None;
    }
    Some(dir)
}

fn load(name: &str) -> Option<Json> {
    let bytes = std::fs::read(dir()?.join(name)).unwrap();
    let mut parser = Parser { s: &bytes, at: 0 };
    let json = parser.value();
    parser.ws();
    assert_eq!(parser.at, bytes.len(), "{name}: trailing bytes");
    Some(json)
}

/// The server key from the export of `k_C` (format version 4: purpose `Server`, unverified, initiator) with
/// the fingerprint of its peer.
fn server_key(k_c: &Json, peer: &[u8], day: &Json) -> ServerKey {
    let export = [&[4, 0x19, 2, 0, 1][..], &k_c.array::<32>()[..], peer].concat();
    let key = ServerKey::new(PairKey::from_bytes(&export).unwrap(), day.u32()).unwrap();
    assert_eq!(key.peer()[..], *peer);
    key
}

/// The chains of one side of a vector file, before the first run: the one in which it responds, then the one
/// in which it asks. The initiator responds in direction 0 and asks in direction 1, the other side the other
/// way round. The chain keys do not depend on the role; the exports carry it in flag 0x10.
fn chains_of(v: &Json, start: &str, initiator: bool) -> (ChainKey, ChainKey) {
    let k_ab = PairKey::from_channel(v["k_ab"].array(), initiator);
    pet::chains(
        k_ab,
        v["pair_id"].array(),
        &v["config"].config(),
        v[start].u64(),
        None,
    )
    .unwrap()
}

/// The initiator's chains: direction 0, in which it responds (B), then direction 1.
fn chains(v: &Json, start: &str) -> (ChainKey, ChainKey) {
    chains_of(v, start, true)
}

/// A's chain of direction 0: the side that did not start the exchange asks in it.
fn asking_chain(v: &Json, start: &str) -> ChainKey {
    chains_of(v, start, false).1
}

#[test]
fn every_file_is_checked() {
    let Some(dir) = dir() else { return };
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, FILES);
}

#[test]
fn chain() {
    let Some(v) = load("chain.json") else { return };
    v.fields(&[
        "description",
        "k_ab",
        "pair_id",
        "config",
        "now_unix_s",
        "k",
        "c0_dir0",
        "c0_dir1",
        "c1_dir0",
        "c2_dir0",
        "export_dir0_counter0",
        "export_dir1_counter0",
        "export_dir0_counter1",
        "export_dir0_counter2",
        "client",
    ]);
    assert_eq!(
        u64::from(v["config"].config().max_candidates().unwrap()),
        v["k"].u64()
    );
    let key = |c: &ChainKey| c.export()[ChainKey::LEN - 32..].to_vec();
    let (mut dir0, dir1) = chains(&v, "now_unix_s");
    assert_eq!(*dir0.export(), v["export_dir0_counter0"].hex());
    assert_eq!(*dir1.export(), v["export_dir1_counter0"].hex());
    assert_eq!(key(&dir0), v["c0_dir0"].hex());
    assert_eq!(key(&dir1), v["c0_dir1"].hex());
    dir0.advance(1).unwrap();
    assert_eq!(*dir0.export(), v["export_dir0_counter1"].hex());
    assert_eq!(key(&dir0), v["c1_dir0"].hex());
    dir0.advance(2).unwrap();
    assert_eq!(*dir0.export(), v["export_dir0_counter2"].hex());
    assert_eq!(key(&dir0), v["c2_dir0"].hex());

    let c = v["client"].fields(&["k_c", "peer", "day0", "export"]);
    let key = server_key(&c["k_c"], &c["peer"].hex(), &c["day0"]);
    let client = Client::new(chains(&v, "now_unix_s"), key).unwrap();
    assert_eq!(*client.export(), c["export"].hex());
}

#[test]
fn server_key_ratchet() {
    let Some(v) = load("server_key.json") else {
        return;
    };
    v.fields(&[
        "description",
        "k_c",
        "peer",
        "day0",
        "key_day0",
        "export_day0",
        "client_advance",
        "server_advance",
    ]);
    let key = server_key(&v["k_c"], &v["peer"].hex(), &v["day0"]);
    assert_eq!(*key.export(), v["export_day0"].hex());
    assert_eq!(key.export()[54..86], v["key_day0"].hex());
    let client = v["client_advance"].fields(&["now_unix_s", "grace_s", "key", "export"]);
    let mut moved = ServerKey::from_bytes(&key.export()).unwrap();
    moved
        .advance(client["now_unix_s"].u64(), client["grace_s"].u32())
        .unwrap();
    assert_eq!(*moved.export(), client["export"].hex());
    assert_eq!(moved.export()[54..86], client["key"].hex());
    let server = v["server_advance"].fields(&["now_unix_s", "grace_s", "export"]);
    let mut moved = ServerKey::from_bytes(&key.export()).unwrap();
    moved
        .advance(server["now_unix_s"].u64(), server["grace_s"].u32())
        .unwrap();
    assert_eq!(*moved.export(), server["export"].hex());
}

const P: u64 = (1 << 32) + 15;
/// A's padding lies in `[PAD_BASE, PAD_BASE + 2^29)`, every cell below it.
const PAD_BASE: u64 = 180 << 24;
const PADDING: core::ops::Range<u64> = PAD_BASE..PAD_BASE + (1 << 29);
const CANARY: u64 = (1 << 32) + 2;

/// The `n` values of a batch: `n` sits at `at - 1` or, for B, before the salt.
fn values(bytes: &[u8], at: usize, n: usize) -> Vec<u64> {
    (0..n)
        .map(|i| {
            bytes[at + 5 * i..at + 5 * i + 5]
                .iter()
                .fold(0, |acc, &b| acc << 8 | u64::from(b))
        })
        .collect()
}

/// Checks the intermediate values of a run against its batches: `m_B = r (v + k1) + k2`, `m_A = a + k1`,
/// `m = r m_A - m_B`, `z = m + k2`, zero in every canary. Returns the result.
fn check_run_arithmetic(i: &Json, b_value: u64, b: &[u8], a: &[u8], s: &[u8]) -> bool {
    let canaries = i["canaries"].numbers();
    let masks: Vec<Vec<u64>> = i["masks"].list().iter().map(Json::numbers).collect();
    let (r, a_values, z) = (i["r"].numbers(), i["a"].numbers(), i["z"].numbers());
    let n = masks.len();
    let (m_b, m_a, m) = (values(b, 48, n), values(a, 32, n), values(s, 28, n));
    let md = |x: u128| (x % u128::from(P)) as u64;
    let mut hit = false;
    for e in 0..n {
        let canary = canaries.contains(&(e as u64));
        let (k1, k2) = (u128::from(masks[e][0]), u128::from(masks[e][1]));
        let v = u128::from(if canary { CANARY } else { b_value });
        assert_eq!(m_b[e], md(u128::from(r[e]) * (v + k1) + k2), "m_B {e}");
        assert_eq!(m_a[e], md(u128::from(a_values[e]) + k1), "m_A {e}");
        let expected = md(u128::from(r[e]) * u128::from(m_a[e]) + u128::from(P - m_b[e]));
        assert_eq!(m[e], expected, "m {e}");
        assert_eq!(z[e], md(u128::from(m[e]) + k2), "z {e}");
        if canary {
            assert_eq!((a_values[e], z[e]), (CANARY, 0), "canary {e}");
        } else {
            assert!(a_values[e] < PAD_BASE || PADDING.contains(&a_values[e]));
            hit |= z[e] == 0;
        }
    }
    hit
}

const RUN_FIELDS: [&str; 16] = [
    "description",
    "k_ab",
    "pair_id",
    "config",
    "chain_start_unix_s",
    "direction",
    "counter",
    "k_c_initiator",
    "k_c_responder",
    "peer",
    "day",
    "at_unix_s",
    "max_age_s",
    "intermediate",
    "state_after_store",
    "server_batch",
];

/// The server and A's side of a run, from B's batch and A's batch in the file.
fn server_and_finish(v: &Json, from_b: &ResponderBatch, question: &InitiatorBatch) {
    let (ka, kb) = (
        server_key(&v["k_c_initiator"], &v["peer"].hex(), &v["day"]),
        server_key(&v["k_c_responder"], &v["peer"].hex(), &v["day"]),
    );
    let at = v["at_unix_s"].u64();
    let state = pet::server_store(&kb, &PetServerState::default(), from_b, at).unwrap();
    assert_eq!(*state.to_bytes(), v["state_after_store"].hex());
    let (answer, state) =
        pet::server_eval(&ka, &state, question, at, v["max_age_s"].u32()).unwrap();
    assert_eq!(answer.as_bytes(), v["server_batch"].hex());
    assert_eq!(*state.to_bytes(), v["state_after_eval"].hex());
    let mut a_chain = asking_chain(v, "chain_start_unix_s");
    assert_eq!(u64::from(a_chain.direction()), v["direction"].u64());
    a_chain.advance(v["counter"].u64()).unwrap();
    // finish takes an answer only at a counter at which the chain sent a batch. The batch from the file
    // cannot come from this chain, so a batch without a position spends the counter as sending would.
    assert_eq!(
        pet::finish(
            &mut ChainKey::from_bytes(&a_chain.export()).unwrap(),
            &answer
        ),
        Err(libproximity::Error::StaleCounter)
    );
    pet::initiator_batch(&mut a_chain, &ka, None, at).unwrap();
    assert_eq!(pet::finish(&mut a_chain, &answer), Ok(v["result"].bool()));
    assert_eq!(*a_chain.export(), v["initiator_chain_after"].hex());
}

#[test]
fn batch_run() {
    let Some(v) = load("batch_run.json") else {
        return;
    };
    let mut fields = RUN_FIELDS.to_vec();
    fields.extend([
        "salt",
        "responder_value",
        "candidates",
        "responder_batch",
        "initiator_batch",
        "state_after_eval",
        "result",
        "initiator_chain_after",
    ]);
    v.fields(&fields);
    let i = v["intermediate"].fields(&["canaries", "masks", "r", "a", "z"]);
    let (b, a, s) = (
        v["responder_batch"].hex(),
        v["initiator_batch"].hex(),
        v["server_batch"].hex(),
    );
    assert_eq!(b[32..48], v["salt"].hex());
    let hit = check_run_arithmetic(i, v["responder_value"].u64(), &b, &a, &s);
    assert_eq!(hit, v["result"].bool());
    // A's candidates fill the entries that are not canaries in order, the rest is padding.
    let candidates = v["candidates"].numbers();
    let canaries = i["canaries"].numbers();
    let filled: Vec<u64> = (0..i["a"].list().len() as u64)
        .filter(|e| !canaries.contains(e))
        .map(|e| i["a"].numbers()[e as usize])
        .collect();
    assert!(filled.starts_with(&candidates));
    assert!(
        filled[candidates.len()..]
            .iter()
            .all(|x| PADDING.contains(x))
    );

    let from_b = ResponderBatch::from_bytes(&b).unwrap();
    let question = InitiatorBatch::from_bytes(&a).unwrap();
    assert_eq!(from_b.counter(), v["counter"].u64());
    server_and_finish(&v, &from_b, &question);
}

#[test]
fn position_run() {
    let Some(v) = load("position_run.json") else {
        return;
    };
    let mut fields = RUN_FIELDS.to_vec();
    fields.extend([
        "responder_position",
        "initiator_position",
        "recorded_responder_batch",
        "responder_chain_after",
        "initiator_batch",
        "state_after_eval",
        "result",
        "initiator_chain_after",
    ]);
    v.fields(&fields);
    let i =
        v["intermediate"].fields(&["salt", "responder_cell", "canaries", "masks", "r", "a", "z"]);
    let (ka, kb) = (
        server_key(&v["k_c_initiator"], &v["peer"].hex(), &v["day"]),
        server_key(&v["k_c_responder"], &v["peer"].hex(), &v["day"]),
    );
    let (at, counter) = (v["at_unix_s"].u64(), v["counter"].u64());

    // B's batch has a random salt: a fresh one agrees with the recorded one up to the salt, and the chain
    // after it is fixed.
    let recorded = v["recorded_responder_batch"].hex();
    let mut b_chain = chains(&v, "chain_start_unix_s").0;
    b_chain.advance(counter).unwrap();
    let fresh = pet::responder_batch(
        &mut b_chain,
        &kb,
        Some(v["responder_position"].position()),
        at,
    )
    .unwrap();
    assert_eq!(fresh.as_bytes()[..32], recorded[..32]);
    assert_eq!(fresh.as_bytes().len(), recorded.len());
    let b_after = v["responder_chain_after"].hex();
    assert_eq!(*b_chain.export(), b_after);
    assert_eq!(recorded[32..48], i["salt"].hex());
    let cell = u32::from_be_bytes(b_after[57..61].try_into().unwrap());
    assert_eq!(u64::from(cell), i["responder_cell"].u64());

    let mut a_chain = asking_chain(&v, "chain_start_unix_s");
    a_chain.advance(counter).unwrap();
    let question = pet::initiator_batch(
        &mut a_chain,
        &ka,
        Some(v["initiator_position"].position()),
        at,
    )
    .unwrap();
    // A's padding is random: a fresh batch agrees with the recorded one in the header and in every entry
    // that is not padding, and its padding lies in the padding range.
    let recorded_a = v["initiator_batch"].hex();
    let fresh = question.as_bytes();
    assert_eq!(fresh[..32], recorded_a[..32]);
    assert_eq!(fresh.len(), recorded_a.len());
    let (a_values, masks) = (i["a"].numbers(), i["masks"].list());
    let fresh_values = values(fresh, 32, a_values.len());
    for (e, &a) in a_values.iter().enumerate() {
        if PADDING.contains(&a) {
            let k1 = masks[e].numbers()[0];
            assert!(
                PADDING.contains(&((fresh_values[e] + P - k1) % P)),
                "padding {e}"
            );
        } else {
            assert_eq!(
                fresh[32 + 5 * e..37 + 5 * e],
                recorded_a[32 + 5 * e..37 + 5 * e]
            );
        }
    }
    let hit = check_run_arithmetic(
        i,
        u64::from(cell),
        &recorded,
        &recorded_a,
        &v["server_batch"].hex(),
    );
    assert_eq!(hit, v["result"].bool());
    server_and_finish(
        &v,
        &ResponderBatch::from_bytes(&recorded).unwrap(),
        &InitiatorBatch::from_bytes(&recorded_a).unwrap(),
    );
}

fn sha3(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

#[test]
fn ake_and_registration() {
    let Some(v) = load("ake.json") else { return };
    v.fields(&[
        "description",
        "kdf",
        "initiator_identity_secret",
        "responder_identity_secret",
        "initiator_identity_key",
        "responder_identity_key",
        "initiator_fingerprint",
        "responder_fingerprint",
        "init_msg",
        "resp_msg",
        "transcript",
        "pair_id",
        "k_c",
        "day",
        "registration",
        "claim",
    ]);
    // The key derivation is private; this checks the file against the formula of the whitepaper.
    let kdf = v["kdf"].fields(&["k", "k_a", "k_b", "transcript", "kc_key", "k_ab"]);
    let (k, k_a, k_b, t) = (
        kdf["k"].hex(),
        kdf["k_a"].hex(),
        kdf["k_b"].hex(),
        kdf["transcript"].hex(),
    );
    let sep = b"libproximity/v1/AKE/P384-MLKEM1024/SHA3-256";
    let block = |c: u32| sha3(&[&c.to_be_bytes(), &k, &k_a, &k_b, sep, &t]);
    assert_eq!(block(1).to_vec(), kdf["kc_key"].hex());
    assert_eq!(block(2).to_vec(), kdf["k_ab"].hex());

    let id = |role: &str| {
        let secret = IdentitySecret::from_bytes(&v[&*format!("{role}_identity_secret")].hex());
        let key = secret.unwrap().public_key().unwrap();
        assert_eq!(key.as_bytes(), v[&*format!("{role}_identity_key")].hex());
        assert_eq!(
            key.fingerprint().to_vec(),
            v[&*format!("{role}_fingerprint")].hex()
        );
        key
    };
    let (a, b) = (id("initiator"), id("responder"));
    let init = InitMsg::from_bytes(&v["init_msg"].hex()).unwrap();
    let resp = RespMsg::from_bytes(&v["resp_msg"].hex()).unwrap();
    let resp_body = &resp.as_bytes()[..RespMsg::LEN - 32];
    let transcript = sha3(&[
        b"libproximity/v1/pair",
        &[1],
        a.as_bytes(),
        b.as_bytes(),
        init.as_bytes(),
        resp_body,
    ]);
    assert_eq!(transcript.to_vec(), v["transcript"].hex());
    assert_eq!(transcript[..16], v["pair_id"].hex());

    let key = server_key(&v["k_c"], &a.fingerprint(), &v["day"]);
    let reg = pet::registration(&key, &a, &b, &init, &resp);
    assert_eq!(reg.as_bytes(), v["registration"].hex());
    // The server derives the pair_id from the transcript like the clients.
    let parsed = PairRegistration::from_bytes(reg.as_bytes()).unwrap();
    assert_eq!(parsed.pair_id(), v["pair_id"].array());
    let claim = pet::claim(
        &key,
        &a,
        &b,
        &PairKey::from_channel([0; 32], true),
        &v["pair_id"].array(),
    );
    assert_eq!(claim.as_bytes(), v["claim"].hex());
}

/// Verifies the ECDSA part of a signature over `input` with the P-384 point of `id`.
fn ecdsa_verifies(id: &identity::IdentityKey, input: &[u8], signature: &[u8]) {
    let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(&id.as_bytes()[3..100]).unwrap();
    let signature = p384::ecdsa::Signature::from_slice(signature).unwrap();
    assert!(key.verify(input, &signature).is_ok());
}

#[test]
fn signatures() {
    let Some(v) = load("signatures.json") else {
        return;
    };
    v.fields(&["description", "identity_secret", "bundle", "release"]);
    let secret = IdentitySecret::from_bytes(&v["identity_secret"].hex()).unwrap();
    let id = secret.public_key().unwrap();

    let b = v["bundle"].fields(&[
        "public_bundle",
        "not_before_unix_s",
        "not_after_unix_s",
        "context",
        "ecdsa_input",
        "signed_prefix",
        "ecdsa_signature",
        "id",
    ]);
    let (prefix, context, input) = (
        b["signed_prefix"].hex(),
        b["context"].hex(),
        b["ecdsa_input"].hex(),
    );
    assert_eq!(
        input,
        [&[context.len() as u8], &context[..], &prefix[3..]].concat()
    );
    let bundle = PublicBundle::from_bytes(&b["public_bundle"].hex()).unwrap();
    let not_before = b["not_before_unix_s"].u64();
    let signed =
        identity::sign_bundle(&secret, &bundle, not_before, b["not_after_unix_s"].u64()).unwrap();
    let bytes = signed.as_bytes();
    assert_eq!(bytes[..prefix.len()], prefix);
    // ECDSA is deterministic, ML-DSA is hedged: only the ECDSA part has a fixed value.
    let ecdsa = &bytes[prefix.len()..prefix.len() + 96];
    assert_eq!(ecdsa, b["ecdsa_signature"].hex());
    ecdsa_verifies(&id, &input, ecdsa);
    assert_eq!(signed.id().to_vec(), b["id"].hex());
    assert!(identity::verify_bundle(&id, &signed, not_before).is_ok());

    let r = v["release"].fields(&[
        "checksums",
        "context",
        "ecdsa_input",
        "header",
        "ecdsa_signature",
    ]);
    let (checksums, context, input) = (
        r["checksums"].hex(),
        r["context"].hex(),
        r["ecdsa_input"].hex(),
    );
    assert_eq!(
        input,
        [&[context.len() as u8], &context[..], &checksums[..]].concat()
    );
    let signature = release::sign(&checksums, &secret).unwrap();
    assert_eq!(signature.as_bytes()[..3], r["header"].hex());
    assert_eq!(signature.as_bytes()[3..99], r["ecdsa_signature"].hex());
    ecdsa_verifies(&id, &input, &signature.as_bytes()[3..99]);
    assert!(release::verify(&checksums, &signature, &id).is_ok());
}

#[test]
fn layer_2_formats() {
    let Some(v) = load("formats.json") else {
        return;
    };
    v.fields(&["description", "sticky_cell", "limit_state"]);
    let s = v["sticky_cell"].fields(&[
        "precision_m",
        "position",
        "margin_m",
        "at_unix_s",
        "interval_s",
        "reference",
        "slot",
        "bytes",
    ]);
    let sticky = Grid::mgrs(s["precision_m"].u32())
        .unwrap()
        .snap_sticky(
            None,
            s["position"].position(),
            s["margin_m"].u32(),
            s["at_unix_s"].u64(),
            s["interval_s"].u32(),
        )
        .unwrap();
    assert_eq!(sticky.cell().reference(), s["reference"].str());
    assert_eq!(sticky.slot(), s["slot"].u64());
    // Format v2 carries the interval the slot was counted in.
    assert_eq!(u64::from(sticky.interval_s()), s["interval_s"].u64());
    assert_eq!(sticky.to_bytes(), s["bytes"].hex());
    assert_eq!(StickyCell::from_bytes(&s["bytes"].hex()), Ok(sticky));

    let l = v["limit_state"].fields(&[
        "config",
        "move_at_unix_s",
        "move_decision",
        "query_target",
        "query_at_unix_s",
        "query_decision",
        "bytes",
    ]);
    let c = l["config"].fields(&[
        "max_speed_m_s",
        "lockout_s",
        "max_cells_per_hour",
        "max_query_cells_per_target",
        "query_window_s",
        "max_accounts_per_origin",
        "sybil_window_s",
    ]);
    let set = |key: &str| Some(c[key].u32());
    let policy = LimitPolicy::new(LimitConfig {
        max_speed_m_s: set("max_speed_m_s"),
        lockout_s: set("lockout_s"),
        max_cells_per_hour: set("max_cells_per_hour"),
        max_query_cells_per_target: set("max_query_cells_per_target"),
        query_window_s: set("query_window_s"),
        max_accounts_per_origin: set("max_accounts_per_origin"),
        sybil_window_s: set("sybil_window_s"),
        cold_start_s: None,
    })
    .unwrap();
    let time = |key: &str| i64::try_from(l[key].u64()).unwrap();
    let (moved, state) = check_move(
        &policy,
        &LimitState::default(),
        &sticky,
        time("move_at_unix_s"),
    );
    assert_eq!(format!("{moved:?}"), l["move_decision"].str());
    let (queried, state) = check_query(
        &policy,
        &state,
        l["query_target"].array(),
        time("query_at_unix_s"),
    );
    assert_eq!(format!("{queried:?}"), l["query_decision"].str());
    assert_eq!(state.to_bytes(), l["bytes"].hex());
    assert_eq!(LimitState::from_bytes(&l["bytes"].hex()), Ok(state));
}

/// How far a vector is from the next decision, in metres. The vectors keep away from it by more than the
/// rounding of any platform, or lie on an exact tie.
fn edge(v: &Json) -> f64 {
    let edge = v["edge_m"].str().parse().unwrap();
    assert!(edge == 0.0 || edge > 9e-7, "{v:?}");
    edge
}

/// Both chains of one side for the geometry of a vector, before the first run.
fn boundary_chains(
    side_m: u32,
    radius_m: u32,
    margin_m: u32,
    initiator: bool,
) -> (ChainKey, ChainKey) {
    let config = PetConfig {
        side_m,
        radius_m,
        margin_m,
        slot_s: 600,
        canaries: 7,
        not_after_unix_s: BOUNDARY_TIME + 86_400,
        min_interval_s: 600,
        allow_unverified: true,
    };
    let key = PairKey::from_channel([0x11; 32], initiator);
    pet::chains(key, [3; 16], &config, BOUNDARY_TIME, None).unwrap()
}

const BOUNDARY_TIME: u64 = 1_700_000_000;

/// The candidate cells in a batch of A, unmasked with the chain key the batch was made with:
/// `a_i = m_i - k1_i`. Values from `PAD_BASE` on are padding or a canary.
fn unmask(batch: &InitiatorBatch, chain_key: &[u8]) -> Vec<u64> {
    let bytes = batch.as_bytes();
    let n = usize::from(bytes[31]);
    let mut cells: Vec<u64> = values(bytes, 32, n)
        .into_iter()
        .enumerate()
        .map(|(i, m)| {
            let mut mac = Hmac::<Sha256>::new_from_slice(chain_key).unwrap();
            mac.update(b"libproximity/v5/pet");
            // pair_id, direction and counter as in the batch.
            mac.update(&bytes[2..27]);
            mac.update(&[i as u8]);
            let h = mac.finalize().into_bytes();
            let k1 = u128::from_be_bytes(h[..16].try_into().unwrap()) % u128::from(P);
            (m + P - k1 as u64) % P
        })
        .filter(|&a| a < PAD_BASE)
        .collect();
    cells.sort_unstable();
    cells
}

/// The cells of layers 1 and 3 and the candidate set next to every kind of boundary. `geometry.py` computed them
/// from the whitepaper with 50 digits. Run on another platform, this test shows that its sin, cos and the like
/// lead to the same cells.
#[test]
fn boundaries() {
    let Some(v) = load("boundaries.json") else {
        return;
    };
    v.fields(&["description", "grid", "cells", "candidates"]);
    for g in v["grid"].list() {
        g.fields(&["kind", "precision_m", "position", "reference", "edge_m"]);
        edge(g);
        let grid = Grid::mgrs(g["precision_m"].u32()).unwrap();
        let cell = grid.snap(g["position"].position()).unwrap();
        assert_eq!(cell.reference(), g["reference"].str(), "{g:?}");
        assert_eq!(
            Cell::from_reference(g["reference"].str()),
            Ok(cell),
            "{g:?}"
        );
    }

    let day = Json::Num(BOUNDARY_TIME / 86_400);
    let key = server_key(&Json::Str("44".repeat(32)), &[0x5a; 48], &day);
    for c in v["cells"].list() {
        c.fields(&["kind", "side_m", "position", "cell", "edge_m"]);
        edge(c);
        // The chain keeps the cell of B's last batch, bytes 57 to 60 of its export.
        let mut chain = boundary_chains(c["side_m"].u32(), 1000, 100, true).0;
        chain.advance(1).unwrap();
        let position = Some(c["position"].position());
        pet::responder_batch(&mut chain, &key, position, BOUNDARY_TIME).unwrap();
        let cell = u32::from_be_bytes(chain.export()[57..61].try_into().unwrap());
        assert_eq!(u64::from(cell), c["cell"].u64(), "{c:?}");
    }

    for c in v["candidates"].list() {
        c.fields(&[
            "kind", "side_m", "radius_m", "margin_m", "position", "cells", "edge_m",
        ]);
        // Far enough from every decision that the 1 mm against rounding does not decide either.
        assert!(edge(c) > 9e-5, "{c:?}");
        let mut chain = boundary_chains(
            c["side_m"].u32(),
            c["radius_m"].u32(),
            c["margin_m"].u32(),
            false,
        )
        .1;
        chain.advance(1).unwrap();
        let chain_key = chain.export()[ChainKey::LEN - 32..].to_vec();
        let position = Some(c["position"].position());
        let batch = pet::initiator_batch(&mut chain, &key, position, BOUNDARY_TIME).unwrap();
        assert_eq!(unmask(&batch, &chain_key), c["cells"].numbers(), "{c:?}");
    }
}
