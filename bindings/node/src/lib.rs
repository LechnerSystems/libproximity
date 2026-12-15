// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Node.js binding. Every function goes through the C ABI of `libproximity-ffi`.
//!
//! Public keys, messages and stored states are `Buffer`s in the message format v1. Cells are MGRS
//! references. Secret keys are `Secret` objects: their bytes stay in the memory of the library unless the
//! application exports them.
//!
//! 64-bit numbers are `bigint`. A number that is not a whole number in the range of its parameter throws
//! `InvalidConfig`. A failure throws an `Error` whose `code` is the number from the error model.

// The parameter lists are the ones of the C ABI.
#![allow(clippy::too_many_arguments)]

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use napi::bindgen_prelude::*;
use napi_derive::napi;
use proximity::bridge;

/// Builds the JavaScript error for a code of the error model.
fn fail(env: &Env, code: i32) -> Error {
    let name = bridge::error_name(code);
    let thrown = env
        .create_error(Error::from_reason(format!("libproximity: {name} ({code})")))
        .and_then(|mut error| {
            error.set_named_property("code", code)?;
            error.into_unknown(env)
        });
    thrown.map_or_else(|e| e, Error::from)
}

/// Converts a result of the C ABI.
fn js<T>(env: &Env, result: bridge::Result<T>) -> Result<T> {
    result.map_err(|code| fail(env, code))
}

const INVALID_CONFIG: i32 = 2;

/// A number as an unsigned integer of the parameter's type. Node.js would wrap a value beyond the range and
/// cut off a fraction without a word.
fn whole<T: TryFrom<u32>>(env: &Env, value: f64) -> Result<T> {
    js(env, bridge::whole(value))
}

/// A `bigint` as a 64-bit number. A negative value or one beyond the range fails like any other number
/// outside the range of its parameter.
fn unsigned(env: &Env, value: &BigInt) -> Result<u64> {
    match value.get_u64() {
        (_, v, true) => Ok(v),
        _ => Err(fail(env, INVALID_CONFIG)),
    }
}

fn signed(env: &Env, value: &BigInt) -> Result<i64> {
    match value.get_i64() {
        (v, true) => Ok(v),
        _ => Err(fail(env, INVALID_CONFIG)),
    }
}

#[napi(object)]
pub struct StickyCell {
    pub cell_ref: String,
    pub slot: BigInt,
}

/// Thresholds of the limits. There are no default values: every field must be larger than 0.
#[napi(object)]
pub struct LimitConfig {
    pub max_speed_m_s: f64,
    pub lockout_s: f64,
    pub max_cells_per_hour: f64,
    pub max_query_cells_per_target: f64,
    pub query_window_s: f64,
    pub max_accounts_per_origin: f64,
    pub sybil_window_s: f64,
}

impl LimitConfig {
    fn raw(&self, env: &Env) -> Result<bridge::LimitConfig> {
        Ok(bridge::LimitConfig {
            max_speed_m_s: whole(env, self.max_speed_m_s)?,
            lockout_s: whole(env, self.lockout_s)?,
            max_cells_per_hour: whole(env, self.max_cells_per_hour)?,
            max_query_cells_per_target: whole(env, self.max_query_cells_per_target)?,
            query_window_s: whole(env, self.query_window_s)?,
            max_accounts_per_origin: whole(env, self.max_accounts_per_origin)?,
            sybil_window_s: whole(env, self.sybil_window_s)?,
        })
    }
}

#[napi]
pub enum Decision {
    Allow = 0,
    Degrade = 1,
    Deny = 2,
}

/// The decision and the new state, which the application stores in place of the old one.
#[napi(object)]
pub struct LimitResult {
    pub decision: Decision,
    pub state: Buffer,
}

impl From<(u8, Vec<u8>)> for LimitResult {
    fn from((decision, state): (u8, Vec<u8>)) -> Self {
        let decision = match decision {
            0 => Decision::Allow,
            1 => Decision::Degrade,
            _ => Decision::Deny,
        };
        LimitResult {
            decision,
            state: state.into(),
        }
    }
}

#[napi(object)]
pub struct SybilResult {
    pub signal: bool,
    pub state: Buffer,
}

/// Kind of a secret for `Secret.fromBytes`.
#[napi]
pub enum SecretKind {
    /// The secret of an identity key.
    Identity = 1,
    /// The secret of a KEM key pair.
    Kem = 2,
    /// A pair key or a server key, 32 bytes.
    Key = 3,
}

/// What a key exchange is for. Both sides must name the same purpose.
#[napi]
pub enum Purpose {
    /// Two parties agree on a pair key.
    Peer = 1,
    /// A client and the server agree on the server key of the equality test.
    Server = 2,
}

/// A secret key in the memory of the library. Objects that came from one call share one key, which is
/// erased when the last of them is collected.
#[napi]
#[derive(Clone)]
pub struct Secret(Arc<Mutex<bridge::Secret>>);

impl From<bridge::Secret> for Secret {
    fn from(secret: bridge::Secret) -> Self {
        Secret(Arc::new(Mutex::new(secret)))
    }
}

impl Secret {
    /// A panic in another call must not block the secret for good.
    fn get(&self) -> MutexGuard<'_, bridge::Secret> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[napi]
impl Secret {
    /// Loads an exported secret and overwrites `bytes`, a `Buffer`, with zeros. `kind` is a value of
    /// `SecretKind`.
    #[napi(factory)]
    pub fn from_bytes(env: &Env, kind: f64, mut bytes: BufferSlice) -> Result<Secret> {
        let kind = bridge::whole(kind);
        // Erased also when the kind is refused.
        let secret = bridge::Secret::import(kind.unwrap_or(0), &mut bytes);
        js(env, kind)?;
        Ok(js(env, secret)?.into())
    }

    /// The bytes of the secret, to keep it across restarts. Store them like a key.
    #[napi]
    pub fn export(&self, env: &Env) -> Result<Buffer> {
        Ok(js(env, self.get().export())?.into())
    }
}

/// A public key and its secret.
#[napi]
pub struct KeyPair {
    public_key: Vec<u8>,
    secret_key: Secret,
}

impl From<(Vec<u8>, bridge::Secret)> for KeyPair {
    fn from((public_key, secret_key): (Vec<u8>, bridge::Secret)) -> Self {
        KeyPair {
            public_key,
            secret_key: secret_key.into(),
        }
    }
}

#[napi]
impl KeyPair {
    #[napi(getter)]
    pub fn public_key(&self) -> Buffer {
        self.public_key.clone().into()
    }

    #[napi(getter)]
    pub fn secret_key(&self) -> Secret {
        self.secret_key.clone()
    }
}

/// The own signed bundle and identity key, then the identity key and signed bundle of the peer.
#[napi(object)]
pub struct AkeParties {
    pub own_signed: Buffer,
    pub own_id: Buffer,
    pub peer_id: Buffer,
    pub peer_signed: Buffer,
}

impl AkeParties {
    fn raw<'a>(
        &'a self,
        env: &Env,
        purpose: f64,
        own_secret: &'a bridge::Secret,
    ) -> Result<bridge::AkeParties<'a>> {
        Ok(bridge::AkeParties {
            purpose: whole(env, purpose)?,
            own_secret,
            own_signed: &self.own_signed,
            own_id: &self.own_id,
            peer_id: &self.peer_id,
            peer_signed: &self.peer_signed,
        })
    }
}

/// What A has after the exchange.
#[napi]
pub struct AkeResult {
    pair_key: Secret,
    pair_id: Vec<u8>,
    confirm_message: Vec<u8>,
}

#[napi]
impl AkeResult {
    /// The agreed key: the pair key, or the server key after an exchange with the server.
    #[napi(getter)]
    pub fn pair_key(&self) -> Secret {
        self.pair_key.clone()
    }

    /// Identifier of the pair, 16 bytes. `petChains` takes it.
    #[napi(getter)]
    pub fn pair_id(&self) -> Buffer {
        self.pair_id.clone().into()
    }

    #[napi(getter)]
    pub fn confirm_message(&self) -> Buffer {
        self.confirm_message.clone().into()
    }
}

/// What B has after the exchange.
#[napi]
pub struct Pair {
    pair_key: Secret,
    pair_id: Vec<u8>,
}

#[napi]
impl Pair {
    /// The agreed key: the pair key, or the server key after an exchange with the server.
    #[napi(getter)]
    pub fn pair_key(&self) -> Secret {
        self.pair_key.clone()
    }

    /// Identifier of the pair, 16 bytes. `petChains` takes it.
    #[napi(getter)]
    pub fn pair_id(&self) -> Buffer {
        self.pair_id.clone().into()
    }
}

#[napi(object)]
pub struct ServerAnswer {
    pub message: Buffer,
    pub state: Buffer,
}

/// Snaps a position to its cell. `precisionM` is 1000 or 10000 and 10000 if left out.
#[napi]
pub fn grid_snap(env: &Env, lat: f64, lng: f64, precision_m: Option<f64>) -> Result<String> {
    let precision_m = whole(env, precision_m.unwrap_or(10_000.0))?;
    js(env, bridge::grid_snap(precision_m, lat, lng))
}

/// Snaps a position, but changes the cell only in a new time slot and beyond the margin.
#[napi]
pub fn grid_snap_sticky(
    env: &Env,
    precision_m: f64,
    prev_cell_ref: String,
    lat: f64,
    lng: f64,
    margin_m: f64,
    prev_slot: BigInt,
    at_unix_s: BigInt,
    interval_s: f64,
) -> Result<StickyCell> {
    let (prev_slot, at_unix_s) = (unsigned(env, &prev_slot)?, unsigned(env, &at_unix_s)?);
    let (cell_ref, slot) = js(
        env,
        bridge::grid_snap_sticky(
            whole(env, precision_m)?,
            &prev_cell_ref,
            lat,
            lng,
            whole(env, margin_m)?,
            prev_slot,
            at_unix_s,
            whole(env, interval_s)?,
        ),
    )?;
    Ok(StickyCell {
        cell_ref,
        slot: slot.into(),
    })
}

/// Index of the band between two cells. An index equal to the number of limits means: beyond the largest limit.
#[napi]
pub fn bands_between(
    env: &Env,
    limits_m: Vec<f64>,
    cell_ref_a: String,
    cell_ref_b: String,
) -> Result<u8> {
    let limits_m = limits_m
        .into_iter()
        .map(|limit| whole(env, limit))
        .collect::<Result<Vec<u32>>>()?;
    js(
        env,
        bridge::bands_between(&limits_m, &cell_ref_a, &cell_ref_b),
    )
}

/// Checks a new own position. `state` is empty before the first call.
#[napi]
pub fn limits_check_move(
    env: &Env,
    config: LimitConfig,
    state: &[u8],
    to_cell_ref: String,
    at_unix_s: BigInt,
) -> Result<LimitResult> {
    Ok(js(
        env,
        bridge::limits_check_move(
            &config.raw(env)?,
            state,
            &to_cell_ref,
            signed(env, &at_unix_s)?,
        ),
    )?
    .into())
}

/// Checks a query for a target (16 bytes) from the own cell.
#[napi]
pub fn limits_check_query(
    env: &Env,
    config: LimitConfig,
    state: &[u8],
    target: &[u8],
    from_cell_ref: String,
    at_unix_s: BigInt,
) -> Result<LimitResult> {
    Ok(js(
        env,
        bridge::limits_check_query(
            &config.raw(env)?,
            state,
            target,
            &from_cell_ref,
            signed(env, &at_unix_s)?,
        ),
    )?
    .into())
}

/// Counts the accounts (16 bytes each) of one device or network that query the same target.
#[napi]
pub fn limits_check_sybil(
    env: &Env,
    config: LimitConfig,
    state: &[u8],
    account: &[u8],
    at_unix_s: BigInt,
) -> Result<SybilResult> {
    let (signal, state) = js(
        env,
        bridge::limits_check_sybil(&config.raw(env)?, state, account, signed(env, &at_unix_s)?),
    )?;
    Ok(SybilResult {
        signal,
        state: state.into(),
    })
}

#[napi]
pub fn identity_generate(env: &Env) -> Result<KeyPair> {
    Ok(js(env, bridge::identity_generate())?.into())
}

#[napi]
pub fn identity_sign_bundle(
    env: &Env,
    id_secret: &Secret,
    bundle: &[u8],
    not_before_unix_s: BigInt,
    not_after_unix_s: BigInt,
) -> Result<Buffer> {
    let (not_before, not_after) = (
        unsigned(env, &not_before_unix_s)?,
        unsigned(env, &not_after_unix_s)?,
    );
    Ok(js(
        env,
        bridge::identity_sign_bundle(&id_secret.get(), bundle, not_before, not_after),
    )?
    .into())
}

#[napi]
pub fn identity_verify_bundle(
    env: &Env,
    id_public: &[u8],
    signed_bundle: &[u8],
    now_unix_s: BigInt,
) -> Result<()> {
    js(
        env,
        bridge::identity_verify_bundle(id_public, signed_bundle, unsigned(env, &now_unix_s)?),
    )
}

/// SHA-384 of the identity key. Two people compare it over a channel the server does not control.
#[napi]
pub fn identity_fingerprint(env: &Env, id_public: &[u8]) -> Result<Buffer> {
    Ok(js(env, bridge::identity_fingerprint(id_public))?
        .to_vec()
        .into())
}

/// Safety number of two identity keys: 60 digits, the same whichever key is `own`. Two people compare it
/// at a distance to detect a swapped key.
#[napi]
pub fn identity_safety_number(env: &Env, own: &[u8], peer: &[u8]) -> Result<String> {
    js(env, bridge::identity_safety_number(own, peer))
}

#[napi]
pub fn kem_keypair(env: &Env) -> Result<KeyPair> {
    Ok(js(env, bridge::kem_keypair())?.into())
}

/// A running key exchange. Contains secret values.
#[napi]
pub struct AkeState {
    state: bridge::AkeState,
    message: Vec<u8>,
}

#[napi]
impl AkeState {
    /// A, step 2. Send `message` to B. `purpose` is a value of `Purpose`, `ownSecret` the own KEM secret.
    #[napi(factory)]
    pub fn start(
        env: &Env,
        purpose: f64,
        own_secret: &Secret,
        parties: AkeParties,
        now_unix_s: BigInt,
    ) -> Result<AkeState> {
        let (state, message) = js(
            env,
            bridge::ake_start(
                &parties.raw(env, purpose, &own_secret.get())?,
                unsigned(env, &now_unix_s)?,
            ),
        )?;
        Ok(AkeState { state, message })
    }

    /// B, step 3. Send `message` to A. `purpose` and `ownSecret` as in `start`.
    #[napi(factory)]
    pub fn respond(
        env: &Env,
        purpose: f64,
        own_secret: &Secret,
        parties: AkeParties,
        init_message: &[u8],
        now_unix_s: BigInt,
    ) -> Result<AkeState> {
        let (state, message) = js(
            env,
            bridge::ake_respond(
                &parties.raw(env, purpose, &own_secret.get())?,
                init_message,
                unsigned(env, &now_unix_s)?,
            ),
        )?;
        Ok(AkeState { state, message })
    }

    /// The message this side sends.
    #[napi(getter)]
    pub fn message(&self) -> Buffer {
        self.message.clone().into()
    }

    /// A, step 4. A message that fits the state uses the state up, also when its confirmation is wrong.
    #[napi]
    pub fn finish(&mut self, env: &Env, resp_message: &[u8]) -> Result<AkeResult> {
        let (pair_key, pair_id, confirm_message) = js(env, self.state.finish(resp_message))?;
        Ok(AkeResult {
            pair_key: pair_key.into(),
            pair_id: pair_id.to_vec(),
            confirm_message,
        })
    }

    /// B, step 5: returns the agreed key and the identifier of the pair. Uses the state up as `finish` does.
    #[napi]
    pub fn confirm(&mut self, env: &Env, confirm_message: &[u8]) -> Result<Pair> {
        let (pair_key, pair_id) = js(env, self.state.confirm(confirm_message))?;
        Ok(Pair {
            pair_key: pair_key.into(),
            pair_id: pair_id.to_vec(),
        })
    }
}

/// Chain key of one direction.
#[napi]
pub struct Chain(bridge::Chain);

/// Starts the chains of direction 0 and 1 and takes the pair key out of `pairKey`, which is used up.
/// `pairId` has 16 bytes and comes from the key exchange. Both sides use the same `sideM`, at least 1000.
/// The chains give no message after `notAfterUnixS`, at most 30 days after `nowUnixS`. B sends at most one
/// message per grid every `minIntervalS` seconds, not 0. On an error the pair key stays in its object.
#[napi]
pub fn pet_chains(
    env: &Env,
    pair_key: &Secret,
    pair_id: &[u8],
    side_m: f64,
    not_after_unix_s: BigInt,
    min_interval_s: f64,
    now_unix_s: BigInt,
) -> Result<Vec<Chain>> {
    let (dir0, dir1) = js(
        env,
        bridge::pet_chains(
            &mut pair_key.get(),
            pair_id,
            whole(env, side_m)?,
            unsigned(env, &not_after_unix_s)?,
            whole(env, min_interval_s)?,
            unsigned(env, &now_unix_s)?,
        ),
    )?;
    Ok(vec![Chain(dir0), Chain(dir1)])
}

#[napi]
impl Chain {
    /// Reads an exported chain.
    #[napi(factory)]
    pub fn from_bytes(env: &Env, bytes: &[u8]) -> Result<Chain> {
        Ok(Chain(js(env, bridge::Chain::import(bytes))?))
    }

    /// Exports the chain so a device can keep it across restarts. Store the bytes like a key.
    #[napi]
    pub fn export(&self, env: &Env) -> Result<Buffer> {
        Ok(js(env, self.0.export())?.into())
    }

    /// Advances the chain to a larger counter and erases the old chain keys. A step to the current counter
    /// does nothing as long as that counter has not given its message.
    #[napi]
    pub fn advance(&mut self, env: &Env, to_ctr: BigInt) -> Result<()> {
        js(env, self.0.advance(unsigned(env, &to_ctr)?))
    }

    /// B. Masks the own position, the chain computes its cell. `nowUnixS` is the clock of this device. The
    /// call moves the chain to the next counter and erases the chain key of this run, so the message cannot be
    /// created again: keep it until it is sent. Throws `Expired` after the end of the chain and `TooSoon`
    /// within the minimum interval of the grid.
    #[napi]
    pub fn responder_msg(
        &mut self,
        env: &Env,
        server_key: &Secret,
        grid: f64,
        lat: f64,
        lng: f64,
        now_unix_s: BigInt,
    ) -> Result<Buffer> {
        let (grid, now) = (whole(env, grid)?, unsigned(env, &now_unix_s)?);
        Ok(js(
            env,
            self.0.responder_msg(&server_key.get(), grid, lat, lng, now),
        )?
        .into())
    }

    /// A. Masks the own position. A counter gives one message: a second call at the same counter throws
    /// `StaleCounter`. The chain stays at this counter until `finish` has read the answer. Throws `Expired`
    /// after the end of the chain.
    #[napi]
    pub fn initiator_msg(
        &mut self,
        env: &Env,
        grid: f64,
        lat: f64,
        lng: f64,
        now_unix_s: BigInt,
    ) -> Result<Buffer> {
        let (grid, now) = (whole(env, grid)?, unsigned(env, &now_unix_s)?);
        Ok(js(env, self.0.initiator_msg(grid, lat, lng, now))?.into())
    }

    /// A: true when both sides are in the same cell of this grid. A result moves the chain to the next
    /// counter and erases the chain key of this run.
    #[napi]
    pub fn finish(&mut self, env: &Env, grid: f64, server_message: &[u8]) -> Result<bool> {
        js(env, self.0.finish(whole(env, grid)?, server_message))
    }
}

/// Server: keeps a message from B and returns the new state. `state` is empty before the first message.
/// `atUnixS` is the server's clock.
#[napi]
pub fn pet_server_store(
    env: &Env,
    state: &[u8],
    responder_message: &[u8],
    at_unix_s: BigInt,
) -> Result<Buffer> {
    let at_unix_s = unsigned(env, &at_unix_s)?;
    Ok(js(
        env,
        bridge::pet_server_store(state, responder_message, at_unix_s),
    )?
    .into())
}

/// Server: answers a message from A. A message from B that arrived more than `maxAgeS` seconds before
/// `atUnixS` fails with `Expired`. Save the new state before the answer goes out, and only if the stored
/// state still has the revision of `state` (`petServerRevision`).
#[napi]
pub fn pet_server_eval(
    env: &Env,
    server_key: &Secret,
    state: &[u8],
    initiator_message: &[u8],
    at_unix_s: BigInt,
    max_age_s: f64,
) -> Result<ServerAnswer> {
    let (message, state) = js(
        env,
        bridge::pet_server_eval(
            &server_key.get(),
            state,
            initiator_message,
            unsigned(env, &at_unix_s)?,
            whole(env, max_age_s)?,
        ),
    )?;
    Ok(ServerAnswer {
        message: message.into(),
        state: state.into(),
    })
}

/// Server: number of changes of a state so far, `0n` for an empty one. Store a new state only if the stored
/// one still has the revision the call started from.
#[napi]
pub fn pet_server_revision(env: &Env, state: &[u8]) -> Result<BigInt> {
    Ok(js(env, bridge::pet_server_revision(state))?.into())
}

/// Verifies the signature file of a release over its checksum file.
#[napi]
pub fn release_verify(
    env: &Env,
    checksums: &[u8],
    signature: &[u8],
    release_key: &[u8],
) -> Result<()> {
    js(
        env,
        bridge::release_verify(checksums, signature, release_key),
    )
}
