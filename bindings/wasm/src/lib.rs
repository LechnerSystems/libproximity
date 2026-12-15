// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Browser binding. Every function goes through the C ABI of `libproximity-ffi`.
//!
//! Public keys, messages and stored states are `Uint8Array`s in the message format v1. Cells are MGRS
//! references. Secret keys are `Secret` objects: their bytes stay in the memory of the library unless the
//! application exports them.
//!
//! 64-bit numbers are `bigint`. A number that is not a whole number in the range of its parameter throws
//! `InvalidConfig`. A failure throws an `Error` whose `code` is the number from the error model.

use std::cell::RefCell;
use std::rc::Rc;

use js_sys::{BigInt, Error, Reflect, Uint8Array};
use proximity::bridge;
use wasm_bindgen::prelude::*;

#[wasm_bindgen(typescript_custom_section)]
const TYPES: &str = r#"
/** Thresholds of the limits. There are no default values: every field must be larger than 0. */
export interface LimitConfig {
    maxSpeedMS: number;
    lockoutS: number;
    maxCellsPerHour: number;
    maxQueryCellsPerTarget: number;
    queryWindowS: number;
    maxAccountsPerOrigin: number;
    sybilWindowS: number;
}

/** The own signed bundle and identity key, then the identity key and signed bundle of the peer. */
export interface AkeParties {
    ownSigned: Uint8Array;
    ownId: Uint8Array;
    peerId: Uint8Array;
    peerSigned: Uint8Array;
}
"#;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(typescript_type = "LimitConfig")]
    pub type LimitConfig;
    #[wasm_bindgen(typescript_type = "AkeParties")]
    pub type AkeParties;
}

type Result<T> = core::result::Result<T, JsValue>;

const INVALID_CONFIG: i32 = 2;
const MALFORMED: i32 = 3;

/// Builds the JavaScript error for a code of the error model.
fn fail(code: i32) -> JsValue {
    let error = Error::new(&format!(
        "libproximity: {} ({code})",
        bridge::error_name(code)
    ));
    // Setting a property on a fresh Error object does not fail.
    let _ = Reflect::set(&error, &"code".into(), &code.into());
    error.into()
}

fn js<T>(result: bridge::Result<T>) -> Result<T> {
    result.map_err(fail)
}

/// A number as an unsigned integer of the parameter's type. WebAssembly would wrap a value beyond the range
/// and cut off a fraction without a word.
fn whole<T: TryFrom<u32>>(value: f64) -> Result<T> {
    js(bridge::whole(value))
}

/// A `bigint` as a 64-bit number. WebAssembly would wrap a value beyond the range without a word.
fn wide<T: TryFrom<JsValue>>(value: BigInt) -> Result<T> {
    T::try_from(value.into()).map_err(|_| fail(INVALID_CONFIG))
}

fn threshold(config: &JsValue, name: &str) -> Result<u32> {
    // A missing field becomes 0, which the library rejects as a missing threshold.
    let value = Reflect::get(config, &name.into())
        .ok()
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    whole(value)
}

fn limit_config(config: &LimitConfig) -> Result<bridge::LimitConfig> {
    Ok(bridge::LimitConfig {
        max_speed_m_s: threshold(config, "maxSpeedMS")?,
        lockout_s: threshold(config, "lockoutS")?,
        max_cells_per_hour: threshold(config, "maxCellsPerHour")?,
        max_query_cells_per_target: threshold(config, "maxQueryCellsPerTarget")?,
        query_window_s: threshold(config, "queryWindowS")?,
        max_accounts_per_origin: threshold(config, "maxAccountsPerOrigin")?,
        sybil_window_s: threshold(config, "sybilWindowS")?,
    })
}

fn bytes(object: &JsValue, name: &str) -> Result<Vec<u8>> {
    let value = Reflect::get(object, &name.into()).map_err(|_| fail(MALFORMED))?;
    value
        .dyn_into::<Uint8Array>()
        .map(|array| array.to_vec())
        .map_err(|_| fail(MALFORMED))
}

struct Parties([Vec<u8>; 4]);

impl Parties {
    fn read(parties: &AkeParties) -> Result<Parties> {
        Ok(Parties([
            bytes(parties, "ownSigned")?,
            bytes(parties, "ownId")?,
            bytes(parties, "peerId")?,
            bytes(parties, "peerSigned")?,
        ]))
    }

    fn raw<'a>(
        &'a self,
        purpose: f64,
        own_secret: &'a bridge::Secret,
    ) -> Result<bridge::AkeParties<'a>> {
        let [own_signed, own_id, peer_id, peer_signed] = &self.0;
        Ok(bridge::AkeParties {
            purpose: whole(purpose)?,
            own_secret,
            own_signed,
            own_id,
            peer_id,
            peer_signed,
        })
    }
}

/// Kind of a secret for `Secret.fromBytes`.
#[wasm_bindgen]
#[derive(Clone, Copy)]
pub enum SecretKind {
    /// The secret of an identity key.
    Identity = 1,
    /// The secret of a KEM key pair.
    Kem = 2,
    /// A pair key or a server key, 32 bytes.
    Key = 3,
}

/// What a key exchange is for. Both sides must name the same purpose.
#[wasm_bindgen]
#[derive(Clone, Copy)]
pub enum Purpose {
    /// Two parties agree on a pair key.
    Peer = 1,
    /// A client and the server agree on the server key of the equality test.
    Server = 2,
}

/// A secret key in the memory of the library. Objects that came from one call share one key, which is
/// erased when the last of them is freed.
#[wasm_bindgen]
#[derive(Clone)]
pub struct Secret(Rc<RefCell<bridge::Secret>>);

impl From<bridge::Secret> for Secret {
    fn from(secret: bridge::Secret) -> Self {
        Secret(Rc::new(RefCell::new(secret)))
    }
}

#[wasm_bindgen]
impl Secret {
    /// Loads an exported secret and overwrites `bytes` with zeros. `kind` is a value of `SecretKind`.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(kind: f64, bytes: &mut [u8]) -> Result<Secret> {
        let kind = whole(kind);
        // Erased also when the kind is refused.
        let secret = bridge::Secret::import(kind.clone().unwrap_or(0), bytes);
        kind?;
        Ok(js(secret)?.into())
    }

    /// The bytes of the secret, to keep it across restarts. Store them like a key.
    pub fn export(&self) -> Result<Vec<u8>> {
        js(self.0.borrow().export())
    }
}

/// A cell from `gridSnapSticky`. Store `bytes`, pass them as `prev` with the next position and as `to` to
/// `limitsCheckMove`.
#[wasm_bindgen(getter_with_clone)]
pub struct StickyCell {
    pub bytes: Vec<u8>,
    #[wasm_bindgen(js_name = cellRef)]
    pub cell_ref: String,
}

#[wasm_bindgen]
#[derive(Clone, Copy)]
pub enum Decision {
    Allow = 0,
    Degrade = 1,
    Deny = 2,
}

/// The decision and the new state, which the application stores in place of the old one.
#[wasm_bindgen(getter_with_clone)]
pub struct LimitResult {
    pub decision: Decision,
    pub state: Vec<u8>,
}

impl From<(u8, Vec<u8>)> for LimitResult {
    fn from((decision, state): (u8, Vec<u8>)) -> Self {
        let decision = match decision {
            0 => Decision::Allow,
            1 => Decision::Degrade,
            _ => Decision::Deny,
        };
        LimitResult { decision, state }
    }
}

#[wasm_bindgen(getter_with_clone)]
pub struct SybilResult {
    pub signal: bool,
    pub state: Vec<u8>,
}

#[wasm_bindgen(getter_with_clone)]
pub struct KeyPair {
    #[wasm_bindgen(js_name = publicKey)]
    pub public_key: Vec<u8>,
    #[wasm_bindgen(js_name = secretKey)]
    pub secret_key: Secret,
}

impl From<(Vec<u8>, bridge::Secret)> for KeyPair {
    fn from((public_key, secret_key): (Vec<u8>, bridge::Secret)) -> Self {
        KeyPair {
            public_key,
            secret_key: secret_key.into(),
        }
    }
}

#[wasm_bindgen(getter_with_clone)]
pub struct AkeResult {
    /// The agreed key: the pair key, or the server key after an exchange with the server.
    #[wasm_bindgen(js_name = pairKey)]
    pub pair_key: Secret,
    /// Identifier of the pair, 16 bytes. `petChains` takes it.
    #[wasm_bindgen(js_name = pairId)]
    pub pair_id: Vec<u8>,
    #[wasm_bindgen(js_name = confirmMessage)]
    pub confirm_message: Vec<u8>,
}

#[wasm_bindgen(getter_with_clone)]
pub struct Pair {
    /// The agreed key: the pair key, or the server key after an exchange with the server.
    #[wasm_bindgen(js_name = pairKey)]
    pub pair_key: Secret,
    /// Identifier of the pair, 16 bytes. `petChains` takes it.
    #[wasm_bindgen(js_name = pairId)]
    pub pair_id: Vec<u8>,
}

#[wasm_bindgen(getter_with_clone)]
pub struct ServerAnswer {
    pub message: Vec<u8>,
    pub state: Vec<u8>,
}

/// Snaps a position to its cell. `precisionM` is 1000 or 10000 and 10000 if left out.
#[wasm_bindgen(js_name = gridSnap)]
pub fn grid_snap(lat: f64, lng: f64, precision_m: Option<f64>) -> Result<String> {
    js(bridge::grid_snap(
        whole(precision_m.unwrap_or(10_000.0))?,
        lat,
        lng,
    ))
}

/// Snaps a position, but changes the cell only in a new time slot and beyond the margin. `prev` is the stored
/// `bytes` of the previous `StickyCell`, empty for the first position.
#[wasm_bindgen(js_name = gridSnapSticky)]
pub fn grid_snap_sticky(
    precision_m: f64,
    prev: &[u8],
    lat: f64,
    lng: f64,
    margin_m: f64,
    at_unix_s: BigInt,
    interval_s: f64,
) -> Result<StickyCell> {
    let (bytes, cell_ref) = js(bridge::grid_snap_sticky(
        whole(precision_m)?,
        prev,
        lat,
        lng,
        whole(margin_m)?,
        wide(at_unix_s)?,
        whole(interval_s)?,
    ))?;
    Ok(StickyCell { bytes, cell_ref })
}

/// Index of the band between two cells. An index equal to the number of limits means: beyond the largest limit.
#[wasm_bindgen(js_name = bandsBetween)]
pub fn bands_between(limits_m: &[f64], cell_ref_a: &str, cell_ref_b: &str) -> Result<u8> {
    let limits_m = limits_m
        .iter()
        .map(|&limit| whole(limit))
        .collect::<Result<Vec<u32>>>()?;
    js(bridge::bands_between(&limits_m, cell_ref_a, cell_ref_b))
}

/// Checks a new own position, the `bytes` of a `StickyCell`. `state` is empty before the first call.
#[wasm_bindgen(js_name = limitsCheckMove)]
pub fn limits_check_move(
    config: &LimitConfig,
    state: &[u8],
    to: &[u8],
    at_unix_s: BigInt,
) -> Result<LimitResult> {
    Ok(js(bridge::limits_check_move(
        &limit_config(config)?,
        state,
        to,
        wide(at_unix_s)?,
    ))?
    .into())
}

/// Checks a query for a target (16 bytes) from the cell that `limitsCheckMove` accepted last. Without one
/// the decision is deny.
#[wasm_bindgen(js_name = limitsCheckQuery)]
pub fn limits_check_query(
    config: &LimitConfig,
    state: &[u8],
    target: &[u8],
    at_unix_s: BigInt,
) -> Result<LimitResult> {
    Ok(js(bridge::limits_check_query(
        &limit_config(config)?,
        state,
        target,
        wide(at_unix_s)?,
    ))?
    .into())
}

/// Counts the accounts (16 bytes each) of one device or network that query the same target.
#[wasm_bindgen(js_name = limitsCheckSybil)]
pub fn limits_check_sybil(
    config: &LimitConfig,
    state: &[u8],
    account: &[u8],
    at_unix_s: BigInt,
) -> Result<SybilResult> {
    let (signal, state) = js(bridge::limits_check_sybil(
        &limit_config(config)?,
        state,
        account,
        wide(at_unix_s)?,
    ))?;
    Ok(SybilResult { signal, state })
}

#[wasm_bindgen(js_name = identityGenerate)]
pub fn identity_generate() -> Result<KeyPair> {
    Ok(js(bridge::identity_generate())?.into())
}

#[wasm_bindgen(js_name = identitySignBundle)]
pub fn identity_sign_bundle(
    id_secret: &Secret,
    bundle: &[u8],
    not_before_unix_s: BigInt,
    not_after_unix_s: BigInt,
) -> Result<Vec<u8>> {
    js(bridge::identity_sign_bundle(
        &id_secret.0.borrow(),
        bundle,
        wide(not_before_unix_s)?,
        wide(not_after_unix_s)?,
    ))
}

#[wasm_bindgen(js_name = identityVerifyBundle)]
pub fn identity_verify_bundle(
    id_public: &[u8],
    signed_bundle: &[u8],
    now_unix_s: BigInt,
) -> Result<()> {
    js(bridge::identity_verify_bundle(
        id_public,
        signed_bundle,
        wide(now_unix_s)?,
    ))
}

/// SHA-384 of the identity key. Two people compare it over a channel the server does not control.
#[wasm_bindgen(js_name = identityFingerprint)]
pub fn identity_fingerprint(id_public: &[u8]) -> Result<Vec<u8>> {
    Ok(js(bridge::identity_fingerprint(id_public))?.to_vec())
}

/// Safety number of two identity keys: 60 digits, the same whichever key is `own`. Two people compare it
/// at a distance to detect a swapped key.
#[wasm_bindgen(js_name = identitySafetyNumber)]
pub fn identity_safety_number(own: &[u8], peer: &[u8]) -> Result<String> {
    js(bridge::identity_safety_number(own, peer))
}

#[wasm_bindgen(js_name = kemKeypair)]
pub fn kem_keypair() -> Result<KeyPair> {
    Ok(js(bridge::kem_keypair())?.into())
}

/// A running key exchange. Contains secret values.
#[wasm_bindgen]
pub struct AkeState {
    state: bridge::AkeState,
    message: Vec<u8>,
}

#[wasm_bindgen]
impl AkeState {
    /// A, step 2. Send `message` to B. `purpose` is a value of `Purpose`, `ownSecret` the own KEM secret.
    pub fn start(
        purpose: f64,
        own_secret: &Secret,
        parties: &AkeParties,
        now_unix_s: BigInt,
    ) -> Result<AkeState> {
        let (state, message) = js(bridge::ake_start(
            &Parties::read(parties)?.raw(purpose, &own_secret.0.borrow())?,
            wide(now_unix_s)?,
        ))?;
        Ok(AkeState { state, message })
    }

    /// B, step 3. Send `message` to A. `purpose` and `ownSecret` as in `start`.
    pub fn respond(
        purpose: f64,
        own_secret: &Secret,
        parties: &AkeParties,
        init_message: &[u8],
        now_unix_s: BigInt,
    ) -> Result<AkeState> {
        let (state, message) = js(bridge::ake_respond(
            &Parties::read(parties)?.raw(purpose, &own_secret.0.borrow())?,
            init_message,
            wide(now_unix_s)?,
        ))?;
        Ok(AkeState { state, message })
    }

    /// The message this side sends.
    #[wasm_bindgen(getter)]
    pub fn message(&self) -> Vec<u8> {
        self.message.clone()
    }

    /// A, step 4. A message that fits the state uses the state up, also when its confirmation is wrong.
    pub fn finish(&mut self, resp_message: &[u8]) -> Result<AkeResult> {
        let (pair_key, pair_id, confirm_message) = js(self.state.finish(resp_message))?;
        Ok(AkeResult {
            pair_key: pair_key.into(),
            pair_id: pair_id.to_vec(),
            confirm_message,
        })
    }

    /// B, step 5: returns the agreed key and the identifier of the pair. Uses the state up as `finish` does.
    pub fn confirm(&mut self, confirm_message: &[u8]) -> Result<Pair> {
        let (pair_key, pair_id) = js(self.state.confirm(confirm_message))?;
        Ok(Pair {
            pair_key: pair_key.into(),
            pair_id: pair_id.to_vec(),
        })
    }
}

/// Chain key of one direction.
#[wasm_bindgen]
pub struct Chain(bridge::Chain);

/// Starts the chains of direction 0 and 1 and takes the pair key out of `pairKey`, which is used up.
/// `pairId` has 16 bytes and comes from the key exchange. Both sides use the same `sideM`, at least 1000.
/// The chains give no message after `notAfterUnixS`, at most 30 days after `nowUnixS`. B sends at most one
/// message per grid every `minIntervalS` seconds, not 0. On an error the pair key stays in its object.
#[wasm_bindgen(js_name = petChains)]
pub fn pet_chains(
    pair_key: &Secret,
    pair_id: &[u8],
    side_m: f64,
    not_after_unix_s: BigInt,
    min_interval_s: f64,
    now_unix_s: BigInt,
) -> Result<Vec<Chain>> {
    let (dir0, dir1) = js(bridge::pet_chains(
        &mut pair_key.0.borrow_mut(),
        pair_id,
        whole(side_m)?,
        wide(not_after_unix_s)?,
        whole(min_interval_s)?,
        wide(now_unix_s)?,
    ))?;
    Ok(vec![Chain(dir0), Chain(dir1)])
}

#[wasm_bindgen]
impl Chain {
    /// Reads an exported chain.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: &[u8]) -> Result<Chain> {
        Ok(Chain(js(bridge::Chain::import(bytes))?))
    }

    /// Exports the chain so a device can keep it across restarts. Store the bytes like a key.
    pub fn export(&self) -> Result<Vec<u8>> {
        js(self.0.export())
    }

    /// Advances the chain to a larger counter and erases the old chain keys. A step to the current counter
    /// does nothing as long as that counter has not given its message.
    pub fn advance(&mut self, to_ctr: BigInt) -> Result<()> {
        js(self.0.advance(wide(to_ctr)?))
    }

    /// B. Masks the own position, the chain computes its cell. `nowUnixS` is the clock of this device. The
    /// call moves the chain to the next counter and erases the chain key of this run, so the message cannot be
    /// created again: keep it until it is sent. Throws `Expired` after the end of the chain and `TooSoon`
    /// within the minimum interval of the grid.
    #[wasm_bindgen(js_name = responderMsg)]
    pub fn responder_msg(
        &mut self,
        server_key: &Secret,
        grid: f64,
        lat: f64,
        lng: f64,
        now_unix_s: BigInt,
    ) -> Result<Vec<u8>> {
        let (grid, now) = (whole(grid)?, wide(now_unix_s)?);
        js(self
            .0
            .responder_msg(&server_key.0.borrow(), grid, lat, lng, now))
    }

    /// A. Masks the own position. A counter gives one message: a second call at the same counter throws
    /// `StaleCounter`. The chain stays at this counter until `finish` has read the answer. Throws `Expired`
    /// after the end of the chain.
    #[wasm_bindgen(js_name = initiatorMsg)]
    pub fn initiator_msg(
        &mut self,
        grid: f64,
        lat: f64,
        lng: f64,
        now_unix_s: BigInt,
    ) -> Result<Vec<u8>> {
        js(self
            .0
            .initiator_msg(whole(grid)?, lat, lng, wide(now_unix_s)?))
    }

    /// A: true when both sides are in the same cell of this grid. A result moves the chain to the next
    /// counter and erases the chain key of this run.
    pub fn finish(&mut self, grid: f64, server_message: &[u8]) -> Result<bool> {
        js(self.0.finish(whole(grid)?, server_message))
    }
}

/// Server: keeps a message from B and returns the new state. `state` is empty before the first message.
/// `atUnixS` is the server's clock.
#[wasm_bindgen(js_name = petServerStore)]
pub fn pet_server_store(
    state: &[u8],
    responder_message: &[u8],
    at_unix_s: BigInt,
) -> Result<Vec<u8>> {
    js(bridge::pet_server_store(
        state,
        responder_message,
        wide(at_unix_s)?,
    ))
}

/// Server: answers a message from A. A message from B that arrived more than `maxAgeS` seconds before
/// `atUnixS` fails with `Expired`. Save the new state before the answer goes out, and only if the stored
/// state still has the revision of `state` (`petServerRevision`).
#[wasm_bindgen(js_name = petServerEval)]
pub fn pet_server_eval(
    server_key: &Secret,
    state: &[u8],
    initiator_message: &[u8],
    at_unix_s: BigInt,
    max_age_s: f64,
) -> Result<ServerAnswer> {
    let (message, state) = js(bridge::pet_server_eval(
        &server_key.0.borrow(),
        state,
        initiator_message,
        wide(at_unix_s)?,
        whole(max_age_s)?,
    ))?;
    Ok(ServerAnswer { message, state })
}

/// Server: number of changes of a state so far, `0n` for an empty one. Store a new state only if the stored
/// one still has the revision the call started from.
#[wasm_bindgen(js_name = petServerRevision)]
pub fn pet_server_revision(state: &[u8]) -> Result<u64> {
    js(bridge::pet_server_revision(state))
}

/// Verifies the signature file of a release over its checksum file.
#[wasm_bindgen(js_name = releaseVerify)]
pub fn release_verify(checksums: &[u8], signature: &[u8], release_key: &[u8]) -> Result<()> {
    js(bridge::release_verify(checksums, signature, release_key))
}
