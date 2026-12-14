//! Browser binding. Every function goes through the C ABI of `libproximity-ffi`.
//!
//! Keys, messages and stored states are `Uint8Array`s in the message format v1. Cells are MGRS references.
//! 64-bit numbers are `bigint`. A failure throws an `Error` whose `code` is the number from the error model.

use js_sys::{Error, Reflect, Uint8Array};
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

/** The own secret bundle, signed bundle and identity key, then the identity key and signed bundle of the peer. */
export interface AkeParties {
    ownSecret: Uint8Array;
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

fn threshold(config: &JsValue, name: &str) -> Result<u32> {
    // A missing field becomes 0, which the library rejects as a missing threshold.
    let value = Reflect::get(config, &name.into())
        .ok()
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    if value.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&value) {
        Ok(value as u32)
    } else {
        Err(fail(INVALID_CONFIG))
    }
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

struct Parties([Vec<u8>; 5]);

impl Parties {
    fn read(parties: &AkeParties) -> Result<Parties> {
        Ok(Parties([
            bytes(parties, "ownSecret")?,
            bytes(parties, "ownSigned")?,
            bytes(parties, "ownId")?,
            bytes(parties, "peerId")?,
            bytes(parties, "peerSigned")?,
        ]))
    }

    fn raw(&self) -> bridge::AkeParties<'_> {
        let [own_secret, own_signed, own_id, peer_id, peer_signed] = &self.0;
        bridge::AkeParties {
            own_secret,
            own_signed,
            own_id,
            peer_id,
            peer_signed,
        }
    }
}

#[wasm_bindgen(getter_with_clone)]
pub struct StickyCell {
    #[wasm_bindgen(js_name = cellRef)]
    pub cell_ref: String,
    pub slot: u64,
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
    pub secret_key: Vec<u8>,
}

impl From<(Vec<u8>, Vec<u8>)> for KeyPair {
    fn from((public_key, secret_key): (Vec<u8>, Vec<u8>)) -> Self {
        KeyPair {
            public_key,
            secret_key,
        }
    }
}

#[wasm_bindgen(getter_with_clone)]
pub struct AkeResult {
    #[wasm_bindgen(js_name = pairKey)]
    pub pair_key: Vec<u8>,
    /// Identifier of the pair, 16 bytes. `petChains` takes it.
    #[wasm_bindgen(js_name = pairId)]
    pub pair_id: Vec<u8>,
    #[wasm_bindgen(js_name = confirmMessage)]
    pub confirm_message: Vec<u8>,
}

#[wasm_bindgen(getter_with_clone)]
pub struct Pair {
    #[wasm_bindgen(js_name = pairKey)]
    pub pair_key: Vec<u8>,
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
pub fn grid_snap(lat: f64, lng: f64, precision_m: Option<u32>) -> Result<String> {
    js(bridge::grid_snap(precision_m.unwrap_or(10_000), lat, lng))
}

/// Snaps a position, but changes the cell only in a new time slot and beyond the margin.
#[wasm_bindgen(js_name = gridSnapSticky)]
#[allow(clippy::too_many_arguments)]
pub fn grid_snap_sticky(
    precision_m: u32,
    prev_cell_ref: &str,
    lat: f64,
    lng: f64,
    margin_m: u32,
    prev_slot: u64,
    at_unix_s: u64,
    interval_s: u32,
) -> Result<StickyCell> {
    let (cell_ref, slot) = js(bridge::grid_snap_sticky(
        precision_m,
        prev_cell_ref,
        lat,
        lng,
        margin_m,
        prev_slot,
        at_unix_s,
        interval_s,
    ))?;
    Ok(StickyCell { cell_ref, slot })
}

/// Index of the band between two cells. An index equal to the number of limits means: beyond the largest limit.
#[wasm_bindgen(js_name = bandsBetween)]
pub fn bands_between(limits_m: &[u32], cell_ref_a: &str, cell_ref_b: &str) -> Result<u8> {
    js(bridge::bands_between(limits_m, cell_ref_a, cell_ref_b))
}

/// Checks a new own position. `state` is empty before the first call.
#[wasm_bindgen(js_name = limitsCheckMove)]
pub fn limits_check_move(
    config: &LimitConfig,
    state: &[u8],
    to_cell_ref: &str,
    at_unix_s: i64,
) -> Result<LimitResult> {
    Ok(js(bridge::limits_check_move(
        &limit_config(config)?,
        state,
        to_cell_ref,
        at_unix_s,
    ))?
    .into())
}

/// Checks a query for a target (16 bytes) from the own cell.
#[wasm_bindgen(js_name = limitsCheckQuery)]
pub fn limits_check_query(
    config: &LimitConfig,
    state: &[u8],
    target: &[u8],
    from_cell_ref: &str,
    at_unix_s: i64,
) -> Result<LimitResult> {
    Ok(js(bridge::limits_check_query(
        &limit_config(config)?,
        state,
        target,
        from_cell_ref,
        at_unix_s,
    ))?
    .into())
}

/// Counts the accounts (16 bytes each) of one device or network that query the same target.
#[wasm_bindgen(js_name = limitsCheckSybil)]
pub fn limits_check_sybil(
    config: &LimitConfig,
    state: &[u8],
    account: &[u8],
    at_unix_s: i64,
) -> Result<SybilResult> {
    let (signal, state) = js(bridge::limits_check_sybil(
        &limit_config(config)?,
        state,
        account,
        at_unix_s,
    ))?;
    Ok(SybilResult { signal, state })
}

#[wasm_bindgen(js_name = identityGenerate)]
pub fn identity_generate() -> Result<KeyPair> {
    Ok(js(bridge::identity_generate())?.into())
}

#[wasm_bindgen(js_name = identitySignBundle)]
pub fn identity_sign_bundle(
    id_secret: &[u8],
    bundle: &[u8],
    not_before_unix_s: u64,
    not_after_unix_s: u64,
) -> Result<Vec<u8>> {
    js(bridge::identity_sign_bundle(
        id_secret,
        bundle,
        not_before_unix_s,
        not_after_unix_s,
    ))
}

#[wasm_bindgen(js_name = identityVerifyBundle)]
pub fn identity_verify_bundle(
    id_public: &[u8],
    signed_bundle: &[u8],
    now_unix_s: u64,
) -> Result<()> {
    js(bridge::identity_verify_bundle(
        id_public,
        signed_bundle,
        now_unix_s,
    ))
}

/// SHA-384 of the identity key. Two people compare it over a channel the server does not control.
#[wasm_bindgen(js_name = identityFingerprint)]
pub fn identity_fingerprint(id_public: &[u8]) -> Result<Vec<u8>> {
    Ok(js(bridge::identity_fingerprint(id_public))?.to_vec())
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
    /// A, step 2. Send `message` to B.
    pub fn start(parties: &AkeParties, now_unix_s: u64) -> Result<AkeState> {
        let (state, message) = js(bridge::ake_start(
            &Parties::read(parties)?.raw(),
            now_unix_s,
        ))?;
        Ok(AkeState { state, message })
    }

    /// B, step 3. Send `message` to A.
    pub fn respond(parties: &AkeParties, init_message: &[u8], now_unix_s: u64) -> Result<AkeState> {
        let (state, message) = js(bridge::ake_respond(
            &Parties::read(parties)?.raw(),
            init_message,
            now_unix_s,
        ))?;
        Ok(AkeState { state, message })
    }

    /// The message this side sends.
    #[wasm_bindgen(getter)]
    pub fn message(&self) -> Vec<u8> {
        self.message.clone()
    }

    /// A, step 4. The state is used up.
    pub fn finish(&mut self, resp_message: &[u8]) -> Result<AkeResult> {
        let (pair_key, pair_id, confirm_message) = js(self.state.finish(resp_message))?;
        Ok(AkeResult {
            pair_key: pair_key.to_vec(),
            pair_id: pair_id.to_vec(),
            confirm_message,
        })
    }

    /// B, step 5: returns the pair key and the identifier of the pair. The state is used up.
    pub fn confirm(&mut self, confirm_message: &[u8]) -> Result<Pair> {
        let (pair_key, pair_id) = js(self.state.confirm(confirm_message))?;
        Ok(Pair {
            pair_key: pair_key.to_vec(),
            pair_id: pair_id.to_vec(),
        })
    }
}

#[wasm_bindgen(js_name = petCell)]
pub fn pet_cell(grid: u8, side_m: u32, lat: f64, lng: f64) -> Result<u32> {
    js(bridge::pet_cell(grid, side_m, lat, lng))
}

/// Chain key of one direction.
#[wasm_bindgen]
pub struct Chain(bridge::Chain);

/// Starts the chains of direction 0 and 1 from the pair key (32 bytes), which is overwritten with zeros.
/// `pairId` has 16 bytes and comes from the key exchange.
#[wasm_bindgen(js_name = petChains)]
pub fn pet_chains(pair_key: &mut [u8], pair_id: &[u8]) -> Result<Vec<Chain>> {
    let (dir0, dir1) = js(bridge::pet_chains(pair_key, pair_id))?;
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

    /// Advances the chain to a larger counter and erases the old chain key.
    pub fn advance(&mut self, to_ctr: u64) -> Result<()> {
        js(self.0.advance(to_ctr))
    }

    /// B. `serverKey` has 32 bytes. A counter gives one message: a second call at the same counter throws
    /// `StaleCounter`.
    #[wasm_bindgen(js_name = responderMsg)]
    pub fn responder_msg(&mut self, server_key: &[u8], grid: u8, cell: u32) -> Result<Vec<u8>> {
        js(self.0.responder_msg(server_key, grid, cell))
    }

    /// A. A counter gives one message, as in `responderMsg`.
    #[wasm_bindgen(js_name = initiatorMsg)]
    pub fn initiator_msg(&mut self, grid: u8, cell: u32) -> Result<Vec<u8>> {
        js(self.0.initiator_msg(grid, cell))
    }

    /// A: true when both sides are in the same cell of this grid.
    pub fn finish(&self, grid: u8, server_message: &[u8]) -> Result<bool> {
        js(self.0.finish(grid, server_message))
    }
}

/// Server: keeps a message from B and returns the new state. `state` is empty before the first message.
#[wasm_bindgen(js_name = petServerStore)]
pub fn pet_server_store(state: &[u8], responder_message: &[u8]) -> Result<Vec<u8>> {
    js(bridge::pet_server_store(state, responder_message))
}

/// Server: answers a message from A. Save the new state in the same indivisible step.
#[wasm_bindgen(js_name = petServerEval)]
pub fn pet_server_eval(
    server_key: &[u8],
    state: &[u8],
    initiator_message: &[u8],
) -> Result<ServerAnswer> {
    let (message, state) = js(bridge::pet_server_eval(
        server_key,
        state,
        initiator_message,
    ))?;
    Ok(ServerAnswer { message, state })
}

/// Verifies the signature file of a release over its checksum file.
#[wasm_bindgen(js_name = releaseVerify)]
pub fn release_verify(checksums: &[u8], signature: &[u8], release_key: &[u8]) -> Result<()> {
    js(bridge::release_verify(checksums, signature, release_key))
}
