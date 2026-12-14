//! Node.js binding. Every function goes through the C ABI of `libproximity-ffi`.
//!
//! Keys, messages and stored states are `Buffer`s in the message format v1. Cells are MGRS references.
//! 64-bit numbers are `bigint`. A failure throws an `Error` whose `code` is the number from the error model.

// The parameter lists are the ones of the C ABI.
#![allow(clippy::too_many_arguments)]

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

const MALFORMED: i32 = 3;

fn unsigned(env: &Env, value: &BigInt) -> Result<u64> {
    match value.get_u64() {
        (_, v, true) => Ok(v),
        _ => Err(fail(env, MALFORMED)),
    }
}

fn signed(env: &Env, value: &BigInt) -> Result<i64> {
    match value.get_i64() {
        (v, true) => Ok(v),
        _ => Err(fail(env, MALFORMED)),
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
    pub max_speed_m_s: u32,
    pub lockout_s: u32,
    pub max_cells_per_hour: u32,
    pub max_query_cells_per_target: u32,
    pub query_window_s: u32,
    pub max_accounts_per_origin: u32,
    pub sybil_window_s: u32,
}

impl LimitConfig {
    fn raw(&self) -> bridge::LimitConfig {
        bridge::LimitConfig {
            max_speed_m_s: self.max_speed_m_s,
            lockout_s: self.lockout_s,
            max_cells_per_hour: self.max_cells_per_hour,
            max_query_cells_per_target: self.max_query_cells_per_target,
            query_window_s: self.query_window_s,
            max_accounts_per_origin: self.max_accounts_per_origin,
            sybil_window_s: self.sybil_window_s,
        }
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

#[napi(object)]
pub struct KeyPair {
    pub public_key: Buffer,
    pub secret_key: Buffer,
}

impl From<(Vec<u8>, Vec<u8>)> for KeyPair {
    fn from((public_key, secret_key): (Vec<u8>, Vec<u8>)) -> Self {
        KeyPair {
            public_key: public_key.into(),
            secret_key: secret_key.into(),
        }
    }
}

/// The own secret bundle, signed bundle and identity key, then the identity key and signed bundle of the peer.
#[napi(object)]
pub struct AkeParties {
    pub own_secret: Buffer,
    pub own_signed: Buffer,
    pub own_id: Buffer,
    pub peer_id: Buffer,
    pub peer_signed: Buffer,
}

impl AkeParties {
    fn raw(&self) -> bridge::AkeParties<'_> {
        bridge::AkeParties {
            own_secret: &self.own_secret,
            own_signed: &self.own_signed,
            own_id: &self.own_id,
            peer_id: &self.peer_id,
            peer_signed: &self.peer_signed,
        }
    }
}

#[napi(object)]
pub struct AkeResult {
    pub pair_key: Buffer,
    /// Identifier of the pair, 16 bytes. `petChains` takes it.
    pub pair_id: Buffer,
    pub confirm_message: Buffer,
}

#[napi(object)]
pub struct Pair {
    pub pair_key: Buffer,
    /// Identifier of the pair, 16 bytes. `petChains` takes it.
    pub pair_id: Buffer,
}

#[napi(object)]
pub struct ServerAnswer {
    pub message: Buffer,
    pub state: Buffer,
}

/// Snaps a position to its cell. `precisionM` is 1000 or 10000 and 10000 if left out.
#[napi]
pub fn grid_snap(env: &Env, lat: f64, lng: f64, precision_m: Option<u32>) -> Result<String> {
    js(
        env,
        bridge::grid_snap(precision_m.unwrap_or(10_000), lat, lng),
    )
}

/// Snaps a position, but changes the cell only in a new time slot and beyond the margin.
#[napi]
pub fn grid_snap_sticky(
    env: &Env,
    precision_m: u32,
    prev_cell_ref: String,
    lat: f64,
    lng: f64,
    margin_m: u32,
    prev_slot: BigInt,
    at_unix_s: BigInt,
    interval_s: u32,
) -> Result<StickyCell> {
    let (prev_slot, at_unix_s) = (unsigned(env, &prev_slot)?, unsigned(env, &at_unix_s)?);
    let (cell_ref, slot) = js(
        env,
        bridge::grid_snap_sticky(
            precision_m,
            &prev_cell_ref,
            lat,
            lng,
            margin_m,
            prev_slot,
            at_unix_s,
            interval_s,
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
    limits_m: Vec<u32>,
    cell_ref_a: String,
    cell_ref_b: String,
) -> Result<u8> {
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
        bridge::limits_check_move(&config.raw(), state, &to_cell_ref, signed(env, &at_unix_s)?),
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
            &config.raw(),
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
        bridge::limits_check_sybil(&config.raw(), state, account, signed(env, &at_unix_s)?),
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
    id_secret: &[u8],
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
        bridge::identity_sign_bundle(id_secret, bundle, not_before, not_after),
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
    /// A, step 2. Send `message` to B.
    #[napi(factory)]
    pub fn start(env: &Env, parties: AkeParties, now_unix_s: BigInt) -> Result<AkeState> {
        let (state, message) = js(
            env,
            bridge::ake_start(&parties.raw(), unsigned(env, &now_unix_s)?),
        )?;
        Ok(AkeState { state, message })
    }

    /// B, step 3. Send `message` to A.
    #[napi(factory)]
    pub fn respond(
        env: &Env,
        parties: AkeParties,
        init_message: &[u8],
        now_unix_s: BigInt,
    ) -> Result<AkeState> {
        let (state, message) = js(
            env,
            bridge::ake_respond(&parties.raw(), init_message, unsigned(env, &now_unix_s)?),
        )?;
        Ok(AkeState { state, message })
    }

    /// The message this side sends.
    #[napi(getter)]
    pub fn message(&self) -> Buffer {
        self.message.clone().into()
    }

    /// A, step 4. The state is used up.
    #[napi]
    pub fn finish(&mut self, env: &Env, resp_message: &[u8]) -> Result<AkeResult> {
        let (pair_key, pair_id, confirm_message) = js(env, self.state.finish(resp_message))?;
        Ok(AkeResult {
            pair_key: pair_key.to_vec().into(),
            pair_id: pair_id.to_vec().into(),
            confirm_message: confirm_message.into(),
        })
    }

    /// B, step 5: returns the pair key and the identifier of the pair. The state is used up.
    #[napi]
    pub fn confirm(&mut self, env: &Env, confirm_message: &[u8]) -> Result<Pair> {
        let (pair_key, pair_id) = js(env, self.state.confirm(confirm_message))?;
        Ok(Pair {
            pair_key: pair_key.to_vec().into(),
            pair_id: pair_id.to_vec().into(),
        })
    }
}

#[napi]
pub fn pet_cell(env: &Env, grid: u8, side_m: u32, lat: f64, lng: f64) -> Result<u32> {
    js(env, bridge::pet_cell(grid, side_m, lat, lng))
}

/// Chain key of one direction.
#[napi]
pub struct Chain(bridge::Chain);

/// Starts the chains of direction 0 and 1 from the pair key (32 bytes), which is overwritten with zeros.
/// `pairId` has 16 bytes and comes from the key exchange.
#[napi]
pub fn pet_chains(env: &Env, mut pair_key: BufferSlice, pair_id: &[u8]) -> Result<Vec<Chain>> {
    let (dir0, dir1) = js(env, bridge::pet_chains(pair_key.as_mut(), pair_id))?;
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

    /// Advances the chain to a larger counter and erases the old chain key.
    #[napi]
    pub fn advance(&mut self, env: &Env, to_ctr: BigInt) -> Result<()> {
        js(env, self.0.advance(unsigned(env, &to_ctr)?))
    }

    /// B. `serverKey` has 32 bytes. A counter gives one message: a second call at the same counter throws
    /// `StaleCounter`.
    #[napi]
    pub fn responder_msg(
        &mut self,
        env: &Env,
        server_key: &[u8],
        grid: u8,
        cell: u32,
    ) -> Result<Buffer> {
        Ok(js(env, self.0.responder_msg(server_key, grid, cell))?.into())
    }

    /// A. A counter gives one message, as in `responderMsg`.
    #[napi]
    pub fn initiator_msg(&mut self, env: &Env, grid: u8, cell: u32) -> Result<Buffer> {
        Ok(js(env, self.0.initiator_msg(grid, cell))?.into())
    }

    /// A: true when both sides are in the same cell of this grid.
    #[napi]
    pub fn finish(&self, env: &Env, grid: u8, server_message: &[u8]) -> Result<bool> {
        js(env, self.0.finish(grid, server_message))
    }
}

/// Server: keeps a message from B and returns the new state. `state` is empty before the first message.
#[napi]
pub fn pet_server_store(env: &Env, state: &[u8], responder_message: &[u8]) -> Result<Buffer> {
    Ok(js(env, bridge::pet_server_store(state, responder_message))?.into())
}

/// Server: answers a message from A. Save the new state in the same indivisible step.
#[napi]
pub fn pet_server_eval(
    env: &Env,
    server_key: &[u8],
    state: &[u8],
    initiator_message: &[u8],
) -> Result<ServerAnswer> {
    let (message, state) = js(
        env,
        bridge::pet_server_eval(server_key, state, initiator_message),
    )?;
    Ok(ServerAnswer {
        message: message.into(),
        state: state.into(),
    })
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
