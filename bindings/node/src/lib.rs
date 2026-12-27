// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Node.js binding. Every function goes through the C ABI of `libproximity-ffi`.
//!
//! Public keys, messages and stored states are `Buffer`s in the message format of the whitepaper. Cells are
//! MGRS references. Secret keys are `Secret` objects: their bytes stay in the memory of the library unless
//! the application exports them.
//!
//! 64-bit numbers are `bigint`. A number that is not a whole number in the range of its parameter throws
//! `InvalidConfig`. A failure throws an `Error` whose `code` is the number from the error model.

// The parameter lists are the ones of the C ABI.
#![allow(clippy::too_many_arguments)]

use std::cell::RefCell;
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

/// A point in degrees, WGS 84.
#[napi(object)]
pub struct LatLng {
    pub lat: f64,
    pub lng: f64,
}

impl From<(f64, f64)> for LatLng {
    fn from((lat, lng): (f64, f64)) -> Self {
        LatLng { lat, lng }
    }
}

/// A cell from `gridSnapCenter` with the latitude and longitude of its centre.
#[napi(object)]
pub struct CellCenter {
    pub cell_ref: String,
    pub lat: f64,
    pub lng: f64,
}

/// A cell from `gridSnapSticky`. Store `bytes`, pass them as `prev` with the next position and as `to` to
/// `limitsCheckMove`.
#[napi(object)]
pub struct StickyCell {
    pub bytes: Buffer,
    pub cell_ref: String,
}

/// Thresholds of the limits. There are no default values: every field must be larger than 0, except the
/// optional `coldStartS`. Within `coldStartS` of the first accepted position a query is at most degraded;
/// 0 or a missing value turns that off.
#[napi(object)]
pub struct LimitConfig {
    pub max_speed_m_s: f64,
    pub lockout_s: f64,
    pub max_cells_per_hour: f64,
    pub max_query_cells_per_target: f64,
    pub query_window_s: f64,
    pub max_accounts_per_origin: f64,
    pub sybil_window_s: f64,
    pub cold_start_s: Option<f64>,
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
            cold_start_s: whole(env, self.cold_start_s.unwrap_or(0.0))?,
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
    /// The pair key `k_AB` as its export, 37 bytes. Raw 32 bytes are no export and fail, as a rule with
    /// `UnsupportedVersion`; a key from another channel comes through `Secret.fromChannel`.
    Key = 3,
    /// The daily server key of the equality test, from `petServerKeyNew`.
    ServerKey = 4,
    /// The key `k_C` from a key exchange of purpose `Server` as its export, 85 bytes. Only
    /// `petServerKeyNew` takes it.
    ServerExchangeKey = 5,
}

/// What a key exchange is for. Both sides must name the same purpose.
#[napi]
pub enum Purpose {
    /// Two parties agree on a pair key.
    Peer = 1,
    /// A client and the server agree on the key behind the server key of the equality test.
    Server = 2,
}

/// How the identity key of the peer of a key exchange was checked.
#[napi]
pub enum PeerCheck {
    /// Not at all: the key as the server delivered it. No proof.
    Unverified = 1,
    /// The proof is the 48-byte fingerprint scanned from the peer's QR code.
    Qr = 2,
    /// The proof is the 30-digit block typed from the peer's screen, as UTF-8 bytes. Spaces are ignored.
    Digits = 3,
    /// The proof is the 48-byte fingerprint pinned after an earlier verified exchange with the peer, for the
    /// new key exchange when the chains end.
    Pin = 4,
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

/// Calls `f` with the content of two secrets, which may be the same object.
fn both<T>(a: &Secret, b: &Secret, f: impl FnOnce(&bridge::Secret, &bridge::Secret) -> T) -> T {
    if Arc::ptr_eq(&a.0, &b.0) {
        let guard = a.get();
        f(&guard, &guard)
    } else {
        f(&a.get(), &b.get())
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

    /// The pair key from an existing end-to-end encrypted channel: 32 bytes in `bytes`, a `Buffer`, that one
    /// side drew and sent there. `drewKey` is `true` on that side, which takes the role of the initiator.
    /// Overwrites `bytes` with zeros.
    #[napi(factory)]
    pub fn from_channel(env: &Env, mut bytes: BufferSlice, drew_key: bool) -> Result<Secret> {
        Ok(js(env, bridge::Secret::from_channel(&mut bytes, drew_key))?.into())
    }

    /// The bytes of the secret, to keep it across restarts. Store them like a key. The library erases its
    /// own copies, but the garbage collector frees the returned `Buffer` without erasing it: call
    /// `fill(0)` on it once it is stored, and do not keep it. A runtime that allows no external buffers,
    /// such as Electron, gets a copy, and the bytes it was copied from are freed without being erased.
    #[napi]
    pub fn export(&self, env: &Env) -> Result<Buffer> {
        Ok(js(env, self.get().export())?.to_vec().into())
    }

    /// Server key: moves it to the UTC day of `nowUnixS`. `graceS` is the time after midnight for which the
    /// key of the previous day stays, at most 3600; a client passes 0.
    #[napi]
    pub fn advance_server_key(&self, env: &Env, now_unix_s: BigInt, grace_s: f64) -> Result<()> {
        let (now, grace) = (unsigned(env, &now_unix_s)?, whole(env, grace_s)?);
        js(env, self.get().advance_server_key(now, grace))
    }

    /// Server key: UTC day of the current key.
    #[napi]
    pub fn server_key_day(&self, env: &Env) -> Result<u32> {
        js(env, self.get().server_key_day())
    }

    /// Server key: the 48-byte fingerprint of the identity key the exchange of purpose `Server`
    /// authenticated on the other side. On the server it names the account, and `petServerRegister` and
    /// `petServerClaim` take the sender from it.
    #[napi]
    pub fn server_key_peer(&self, env: &Env) -> Result<Buffer> {
        Ok(js(env, self.get().server_key_peer())?.into())
    }
}

/// Starts the daily server key from the key of an exchange of purpose `Server` and takes that key out of
/// `kC`, which is used up. `day0` is the UTC day of the exchange, the same on client and server. On an error
/// `kC` keeps the key.
#[napi]
pub fn pet_server_key_new(env: &Env, k_c: &Secret, day0: f64) -> Result<Secret> {
    let day0 = whole(env, day0)?;
    Ok(js(env, bridge::pet_server_key(&mut k_c.get(), day0))?.into())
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

/// The peer of a key exchange: how its key was checked (`PeerCheck`), its identity key and the proof. The
/// agreed key and the chains made from it are verified only if the peer is. A proof that does not match the
/// key throws `KeyChanged`.
#[napi(object)]
pub struct Peer {
    // A number, so that 2.9 or 2^32 + 2 is refused instead of cut down to a variant. Typed as the enum.
    #[napi(ts_type = "PeerCheck")]
    pub check: f64,
    pub identity_key: Buffer,
    pub proof: Option<Buffer>,
}

/// The own signed bundle and identity key, then the peer and its signed bundle.
#[napi(object)]
pub struct AkeParties {
    pub own_signed: Buffer,
    pub own_id: Buffer,
    pub peer: Peer,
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
            // The library refuses a value that is not one of the four kinds.
            peer_kind: whole(env, self.peer.check)?,
            peer_id: &self.peer.identity_key,
            peer_proof: self.peer.proof.as_deref().unwrap_or_default(),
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
    /// The agreed key: the pair key, or the key behind the server key after an exchange with the server.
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
pub struct AkePair {
    pair_key: Secret,
    pair_id: Vec<u8>,
}

#[napi]
impl AkePair {
    /// The agreed key: the pair key, or the key behind the server key after an exchange with the server.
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

/// Settings of the chains of a pair. There are no default values. Every field must be the same on both sides; `canaries` equal to `petMaxCandidates` is recommended. The
/// chains give no batch after `notAfterUnixS`, at most 30 days after the start, and B sends at most one
/// batch every `minIntervalS` seconds, a whole multiple of `slotS`. `allowUnverified` lets chains start from a
/// key whose peer was not verified; it is local and need not match. Use one
/// `sideM` for every pair of the application: peers who see a person in cells of different sizes can intersect them.
#[napi(object)]
pub struct PetConfig {
    pub side_m: f64,
    pub radius_m: f64,
    pub margin_m: f64,
    pub slot_s: f64,
    pub canaries: f64,
    pub not_after_unix_s: BigInt,
    pub min_interval_s: f64,
    pub allow_unverified: bool,
}

impl PetConfig {
    fn raw(&self, env: &Env) -> Result<bridge::PetConfig> {
        Ok(bridge::PetConfig {
            side_m: whole(env, self.side_m)?,
            radius_m: whole(env, self.radius_m)?,
            margin_m: whole(env, self.margin_m)?,
            slot_s: whole(env, self.slot_s)?,
            canaries: whole(env, self.canaries)?,
            not_after_unix_s: unsigned(env, &self.not_after_unix_s)?,
            min_interval_s: whole(env, self.min_interval_s)?,
            allow_unverified: self.allow_unverified.into(),
        })
    }
}

/// A position in degrees.
#[napi(object)]
pub struct Position {
    pub lat: f64,
    pub lng: f64,
}

/// What a chain reports about itself. `entries` is `K + C`. `peerVerified`: the key exchange ran with a
/// verified peer. `tampered`: a canary failed, every later call throws `RunTampered`, and the parties need a
/// new key exchange.
#[napi(object)]
pub struct ChainStatus {
    pub counter: BigInt,
    pub direction: u8,
    pub not_after_unix_s: BigInt,
    pub entries: u8,
    pub peer_verified: bool,
    pub tampered: bool,
}

#[napi(object)]
pub struct ServerAnswer {
    pub batch: Buffer,
    pub state: Buffer,
}

/// An earlier registration or claim that the server stored, with the 48-byte fingerprint of its sender
/// (`serverKeyPeer` of the account that sent it).
#[napi(object)]
pub struct EarlierRequest {
    pub message: Buffer,
    pub sender_fingerprint: Buffer,
}

/// A pair bound to two identities, given by the 48-byte fingerprints of their identity keys. In direction 0
/// the initiator of the key exchange responds, in direction 1 the responder.
#[napi(object)]
pub struct PairBinding {
    pub pair_id: Buffer,
    pub initiator: Buffer,
    pub responder: Buffer,
}

/// The version of the C ABI the package was built with.
#[napi]
pub fn abi_version(env: &Env) -> Result<u32> {
    js(env, bridge::abi_version())
}

/// Snaps a position to its cell. `precisionM` is 1000 or 10000 and 10000 if left out.
#[napi]
pub fn grid_snap(env: &Env, lat: f64, lng: f64, precision_m: Option<f64>) -> Result<String> {
    let precision_m = whole(env, precision_m.unwrap_or(10_000.0))?;
    js(env, bridge::grid_snap(precision_m, lat, lng))
}

/// Like `gridSnap`, and also returns the centre of the cell as `cellCenter` does.
#[napi]
pub fn grid_snap_center(
    env: &Env,
    lat: f64,
    lng: f64,
    precision_m: Option<f64>,
) -> Result<CellCenter> {
    let precision_m = whole(env, precision_m.unwrap_or(10_000.0))?;
    let (cell_ref, lat, lng) = js(env, bridge::grid_snap_center(precision_m, lat, lng))?;
    Ok(CellCenter { cell_ref, lat, lng })
}

/// Centre of a cell, for example for a pin on a map. It is the same for everyone in the cell and not the
/// position of a person, who can be up to 2.5 cell sizes away at a zone boundary. Show it as approximate.
#[napi]
pub fn cell_center(env: &Env, cell_ref: String) -> Result<LatLng> {
    Ok(js(env, bridge::cell_center(&cell_ref))?.into())
}

/// Corners of the square of a cell: south-west, south-east, north-east, north-west. At a zone boundary a
/// position of the cell can lie outside of the square.
#[napi]
pub fn cell_corners(env: &Env, cell_ref: String) -> Result<Vec<LatLng>> {
    Ok(js(env, bridge::cell_corners(&cell_ref))?
        .map(LatLng::from)
        .into())
}

/// Snaps a position, but changes the cell only in a new time slot and beyond the margin. `prev` is the stored
/// `bytes` of the previous `StickyCell`, empty for the first position.
#[napi]
pub fn grid_snap_sticky(
    env: &Env,
    precision_m: f64,
    prev: &[u8],
    lat: f64,
    lng: f64,
    margin_m: f64,
    at_unix_s: BigInt,
    interval_s: f64,
) -> Result<StickyCell> {
    let (bytes, cell_ref) = js(
        env,
        bridge::grid_snap_sticky(
            whole(env, precision_m)?,
            prev,
            lat,
            lng,
            whole(env, margin_m)?,
            unsigned(env, &at_unix_s)?,
            whole(env, interval_s)?,
        ),
    )?;
    Ok(StickyCell {
        bytes: bytes.into(),
        cell_ref,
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

/// Checks a new own position, the `bytes` of a `StickyCell`. `state` is empty before the first call.
#[napi]
pub fn limits_check_move(
    env: &Env,
    config: LimitConfig,
    state: &[u8],
    to: &[u8],
    at_unix_s: BigInt,
) -> Result<LimitResult> {
    Ok(js(
        env,
        bridge::limits_check_move(&config.raw(env)?, state, to, signed(env, &at_unix_s)?),
    )?
    .into())
}

/// Checks a query for a target (16 bytes) from the cell that `limitsCheckMove` accepted last. Without one
/// the decision is deny.
#[napi]
pub fn limits_check_query(
    env: &Env,
    config: LimitConfig,
    state: &[u8],
    target: &[u8],
    at_unix_s: BigInt,
) -> Result<LimitResult> {
    Ok(js(
        env,
        bridge::limits_check_query(&config.raw(env)?, state, target, signed(env, &at_unix_s)?),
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

/// The id of a signed bundle, 48 bytes: SHA-384 of the signed key without its two signatures. It names the
/// key, for example in a revocation list. Checks no signature.
#[napi]
pub fn identity_bundle_id(env: &Env, signed_bundle: &[u8]) -> Result<Buffer> {
    Ok(js(env, bridge::identity_bundle_id(signed_bundle))?
        .to_vec()
        .into())
}

/// SHA-384 of the identity key: the content of the QR code that the peer scans.
#[napi]
pub fn identity_fingerprint(env: &Env, id_public: &[u8]) -> Result<Buffer> {
    Ok(js(env, bridge::identity_fingerprint(id_public))?
        .to_vec()
        .into())
}

/// Safety number of two identity keys: 60 digits, the same whichever key is `own`. For display only: it
/// never makes a peer verified.
#[napi]
pub fn identity_safety_number(env: &Env, own: &[u8], peer: &[u8]) -> Result<String> {
    js(env, bridge::identity_safety_number(own, peer))
}

/// The 30-digit block of the own identity key, for display on the own screen. The peer types it in as the
/// proof of `PeerCheck.Digits`.
#[napi]
pub fn identity_own_digits(env: &Env, own: &[u8]) -> Result<String> {
    js(env, bridge::identity_own_digits(own))
}

/// Checks a peer's identity key against the fingerprint pinned at an earlier exchange and returns the
/// fingerprint to store. Without a pin (`null`) the key is pinned now. Throws `KeyChanged` if the key differs.
#[napi]
pub fn identity_check_pin(env: &Env, pinned: Option<Buffer>, peer: &[u8]) -> Result<Buffer> {
    Ok(
        js(env, bridge::identity_check_pin(pinned.as_deref(), peer))?
            .to_vec()
            .into(),
    )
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

    /// A, steps 4 to 6. A message that fits the state uses the state up, also when its confirmation is wrong.
    #[napi]
    pub fn finish(&mut self, env: &Env, resp_message: &[u8]) -> Result<AkeResult> {
        let (pair_key, pair_id, confirm_message) = js(env, self.state.finish(resp_message))?;
        Ok(AkeResult {
            pair_key: pair_key.into(),
            pair_id: pair_id.to_vec(),
            confirm_message,
        })
    }

    /// B, end of step 6: returns the agreed key and the identifier of the pair. Uses the state up as `finish` does.
    #[napi]
    pub fn confirm(&mut self, env: &Env, confirm_message: &[u8]) -> Result<AkePair> {
        let (pair_key, pair_id) = js(env, self.state.confirm(confirm_message))?;
        Ok(AkePair {
            pair_key: pair_key.into(),
            pair_id: pair_id.to_vec(),
        })
    }
}

/// `K`, the largest number of candidate cells of the settings. A batch has `K + canaries` entries.
#[napi]
pub fn pet_max_candidates(env: &Env, config: PetConfig) -> Result<u8> {
    js(env, bridge::pet_max_candidates(&config.raw(env)?))
}

/// Chain key of one direction.
#[napi]
// A cell, so `Client.create` can take two chains by shared reference and refuse one chain passed twice.
pub struct Chain(RefCell<bridge::Chain>);

impl From<bridge::Chain> for Chain {
    fn from(chain: bridge::Chain) -> Self {
        Chain(RefCell::new(chain))
    }
}

/// Starts the chain in which this side responds and the one in which it asks, in this order, and takes the
/// pair key out of `pairKey`, which is used up. The role comes from the key, and each chain keeps it: the
/// asking chain gives no responder batch, the responding one no initiator batch and no `Chain.finish`, with
/// `InvalidConfig`. `pairId` has 16 bytes and comes
/// from the key exchange. `previous` is the old responding chain after a new key exchange of the pair: the
/// new one keeps its sticky cell and the time of its last batch, and the old one is used up and throws
/// `Expired` from then on. A verified `previous` with an unverified `pairKey` throws `InvalidConfig`, also with
/// `allowUnverified`. On an error the pair key stays in its object and `previous` as it was.
#[napi]
pub fn pet_chains(
    env: &Env,
    pair_key: &Secret,
    pair_id: &[u8],
    config: PetConfig,
    now_unix_s: BigInt,
    previous: Option<&mut Chain>,
) -> Result<Vec<Chain>> {
    let (config, now) = (config.raw(env)?, unsigned(env, &now_unix_s)?);
    let (respond, ask) = js(
        env,
        bridge::pet_chains(
            &mut pair_key.get(),
            pair_id,
            &config,
            now,
            previous.map(|c| c.0.get_mut()),
        ),
    )?;
    Ok(vec![respond.into(), ask.into()])
}

fn position(position: Option<Position>) -> Option<(f64, f64)> {
    position.map(|p| (p.lat, p.lng))
}

#[napi]
impl Chain {
    /// Reads an exported chain.
    #[napi(factory)]
    pub fn from_bytes(env: &Env, bytes: &[u8]) -> Result<Chain> {
        Ok(js(env, bridge::Chain::import(bytes))?.into())
    }

    /// Exports the chain so a device can keep it across restarts. It holds the chain key and B's last cell:
    /// store the bytes like a key, on the device only. As with `Secret.export`, call `fill(0)` on the
    /// `Buffer` once it is stored.
    #[napi]
    pub fn export(&self, env: &Env) -> Result<Buffer> {
        Ok(js(env, self.0.borrow().export())?.to_vec().into())
    }

    /// Advances the chain to a larger counter and erases the old chain keys. A step to the current counter
    /// does nothing as long as that counter has not given its batch.
    #[napi]
    pub fn advance(&mut self, env: &Env, to_ctr: BigInt) -> Result<()> {
        js(env, self.0.get_mut().advance(unsigned(env, &to_ctr)?))
    }

    /// What the chain reports about itself.
    #[napi]
    pub fn status(&self, env: &Env) -> Result<ChainStatus> {
        let s = js(env, self.0.borrow().status())?;
        Ok(ChainStatus {
            counter: s.counter.into(),
            direction: s.direction,
            not_after_unix_s: s.not_after_unix_s.into(),
            entries: s.entries,
            peer_verified: s.peer_verified,
            tampered: s.tampered,
        })
    }

    /// B. Masks the own sticky cell of `position`, or without one (`null`) a value that matches nothing.
    /// `serverKey` is B's server key of today. Upload on a fixed schedule, never because the position
    /// changed. The call moves the chain to the next counter, so the batch cannot be created again: keep it
    /// until it is sent. Throws `Expired` after the end of the chain and `TooSoon` within the minimum interval.
    #[napi]
    pub fn responder_batch(
        &mut self,
        env: &Env,
        server_key: &Secret,
        position: Option<Position>,
        now_unix_s: BigInt,
    ) -> Result<Buffer> {
        let now = unsigned(env, &now_unix_s)?;
        let batch =
            self.0
                .get_mut()
                .responder_batch(&server_key.get(), self::position(position), now);
        Ok(js(env, batch)?.into())
    }

    /// A. Masks every cell near `position`, or without one padding only. Advance the chain to B's counter
    /// first. A counter gives one batch: a second call throws `StaleCounter`.
    #[napi]
    pub fn initiator_batch(
        &mut self,
        env: &Env,
        server_key: &Secret,
        position: Option<Position>,
        now_unix_s: BigInt,
    ) -> Result<Buffer> {
        let now = unsigned(env, &now_unix_s)?;
        let batch =
            self.0
                .get_mut()
                .initiator_batch(&server_key.get(), self::position(position), now);
        Ok(js(env, batch)?.into())
    }

    /// A: true if one of A's candidate cells equals B's cell. A result moves the chain to the next counter.
    /// Throws `RunTampered` if a canary failed; the chain then refuses every call, store its export too.
    #[napi]
    pub fn finish(&mut self, env: &Env, server_batch: &[u8]) -> Result<bool> {
        js(env, self.0.get_mut().finish(server_batch))
    }
}

/// The two batches of one slot of a `Client`. Send both, every slot. `candidatesDropped`: the position had
/// more candidate cells than `K`, so `initiator` cannot match; send it all the same.
#[napi(object)]
pub struct Outgoing {
    pub responder: Buffer,
    pub initiator: Buffer,
    pub candidates_dropped: bool,
}

/// Both directions of one pair on a fixed schedule. Slots are `minIntervalS` long and aligned to Unix time;
/// every slot gives one batch in which the device responds and one in which it asks, of fixed sizes, with or
/// without a position and whatever the last result was. Use it instead of the batch methods of `Chain`.
#[napi]
pub struct Client(bridge::Client);

#[napi]
impl Client {
    /// Takes the two chains of `petChains`, in its order, and a copy of the server key, which stays usable.
    /// On success both chains are used up. The same chain twice throws `Malformed`; chains of different pairs
    /// or settings, or swapped chains, throw `InvalidConfig` and stay as they were.
    #[napi(factory)]
    pub fn create(env: &Env, respond: &Chain, ask: &Chain, server_key: &Secret) -> Result<Client> {
        if std::ptr::eq(respond, ask) {
            return Err(fail(env, 3));
        }
        let client = bridge::Client::new(
            &mut respond.0.borrow_mut(),
            &mut ask.0.borrow_mut(),
            &server_key.get(),
        );
        Ok(Client(js(env, client)?))
    }

    /// Reads an exported client.
    #[napi(factory)]
    pub fn from_bytes(env: &Env, bytes: &[u8]) -> Result<Client> {
        Ok(Client(js(env, bridge::Client::import(bytes))?))
    }

    /// Both chains and the server key. It holds keys and the last cell: store it like a key, on the device
    /// only and excluded from backups. As with `Secret.export`, call `fill(0)` on the `Buffer` once it is
    /// stored.
    #[napi]
    pub fn export(&self, env: &Env) -> Result<Buffer> {
        Ok(js(env, self.0.export())?.to_vec().into())
    }

    /// The batches of the slot of `nowUnixS`, with or without a position (`null`). All or nothing: on an
    /// error the client stays as it was. Store `export` before the batches are sent. Throws `TooSoon` before
    /// `nextTickUnixS`, `Expired` after the end of the chains or a renewal, `RunTampered` once a canary
    /// failed.
    #[napi]
    pub fn tick(
        &mut self,
        env: &Env,
        position: Option<Position>,
        now_unix_s: BigInt,
    ) -> Result<Outgoing> {
        let now = unsigned(env, &now_unix_s)?;
        let out = js(env, self.0.tick(self::position(position), now))?;
        Ok(Outgoing {
            responder: out.responder.into(),
            initiator: out.initiator.into(),
            candidates_dropped: out.candidates_dropped,
        })
    }

    /// Reads the server's answer to the own asking batch: true if the two are close. Keep the result on the
    /// device; nothing the server or the network can see may depend on it. Throws `RunTampered` if a canary
    /// failed.
    #[napi]
    pub fn process(&mut self, env: &Env, server_batch: &[u8]) -> Result<bool> {
        js(env, self.0.process(server_batch))
    }

    /// Earliest Unix time of the next `tick`.
    #[napi]
    pub fn next_tick_unix_s(&self, env: &Env) -> Result<BigInt> {
        Ok(js(env, self.0.next_tick_unix_s())?.into())
    }

    /// True once a canary failed. The pair then needs a new key exchange.
    #[napi]
    pub fn tampered(&self, env: &Env) -> Result<bool> {
        js(env, self.0.tampered())
    }

    /// The client after a new key exchange. Takes the pair key out of `pairKey`; the new client keeps the
    /// sticky cell and the time of the last batch. With a shorter `minIntervalS` its first tick waits for the end of
    /// the old slot. On success this client is used up and throws `Expired`;
    /// delete its stored export. An unverified key after a verified one throws `InvalidConfig`. On an error it and the pair key stay as they were.
    #[napi]
    pub fn renew(
        &mut self,
        env: &Env,
        pair_key: &Secret,
        pair_id: &[u8],
        config: PetConfig,
        now_unix_s: BigInt,
    ) -> Result<Client> {
        let (config, now) = (config.raw(env)?, unsigned(env, &now_unix_s)?);
        let renewed = self.0.renew(&mut pair_key.get(), pair_id, &config, now);
        Ok(Client(js(env, renewed)?))
    }
}

/// Server: keeps a batch from B and returns the new state. `bKey` is the server key of the account that holds
/// B's role, advanced to `atUnixS`, the server's clock. `state` is empty before the first batch.
#[napi]
pub fn pet_server_store(
    env: &Env,
    b_key: &Secret,
    state: &[u8],
    responder_batch: &[u8],
    at_unix_s: BigInt,
) -> Result<Buffer> {
    let at_unix_s = unsigned(env, &at_unix_s)?;
    Ok(js(
        env,
        bridge::pet_server_store(&b_key.get(), state, responder_batch, at_unix_s),
    )?
    .into())
}

/// Server: answers a batch from A. `aKey` is the server key of A's account. A batch from B that arrived more
/// than `maxAgeS` seconds before `atUnixS` throws `Expired`. Save the new state before the
/// answer goes out, and only if the stored state still has the revision of `state` (`petServerRevision`).
#[napi]
pub fn pet_server_eval(
    env: &Env,
    a_key: &Secret,
    state: &[u8],
    initiator_batch: &[u8],
    at_unix_s: BigInt,
    max_age_s: f64,
) -> Result<ServerAnswer> {
    let (at, max_age) = (unsigned(env, &at_unix_s)?, whole(env, max_age_s)?);
    let (batch, state) = js(
        env,
        bridge::pet_server_eval(&a_key.get(), state, initiator_batch, at, max_age),
    )?;
    Ok(ServerAnswer {
        batch: batch.into(),
        state: state.into(),
    })
}

/// Server: number of changes of a state so far, `0n` for an empty one. Store a new state only if the stored
/// one still has the revision the call started from.
#[napi]
pub fn pet_server_revision(env: &Env, state: &[u8]) -> Result<BigInt> {
    Ok(js(env, bridge::pet_server_revision(state))?.into())
}

/// Server: the counters of the batches from B that A can still answer. The server tells A these.
#[napi]
pub fn pet_server_pending(env: &Env, state: &[u8]) -> Result<Vec<BigInt>> {
    Ok(js(env, bridge::pet_server_pending(state))?
        .into_iter()
        .map(BigInt::from)
        .collect())
}

/// Client: the registration after a key exchange of purpose `Peer`. `initiatorId` sent `initMessage`,
/// `responderId` sent `respMessage`. `serverKey` is this client's server key of today.
#[napi]
pub fn pet_registration(
    env: &Env,
    server_key: &Secret,
    initiator_id: &[u8],
    responder_id: &[u8],
    init_message: &[u8],
    resp_message: &[u8],
) -> Result<Buffer> {
    let registration = bridge::pet_registration(
        &server_key.get(),
        initiator_id,
        responder_id,
        init_message,
        resp_message,
    );
    Ok(js(env, registration)?.into())
}

/// Client: the claim of a pair whose key came over an existing channel. `ownId` is this client's identity
/// key, `peerId` the other side's; the role of `pairKey`, which stays in its object, puts them in order.
#[napi]
pub fn pet_claim(
    env: &Env,
    server_key: &Secret,
    own_id: &[u8],
    peer_id: &[u8],
    pair_key: &Secret,
    pair_id: &[u8],
) -> Result<Buffer> {
    let claim = both(server_key, pair_key, |k, p| {
        bridge::pet_claim(k, own_id, peer_id, p, pair_id)
    });
    Ok(js(env, claim)?.into())
}

/// Server: the `pairId` under which to store a registration and look up an earlier one.
#[napi]
pub fn pet_registration_pair_id(env: &Env, registration: &[u8]) -> Result<Buffer> {
    Ok(js(env, bridge::pet_registration_pair_id(registration))?
        .to_vec()
        .into())
}

/// Server: the `pairId` a claim names.
#[napi]
pub fn pet_claim_pair_id(env: &Env, claim: &[u8]) -> Result<Buffer> {
    Ok(js(env, bridge::pet_claim_pair_id(claim))?.to_vec().into())
}

fn binding(binding: Option<bridge::PairBinding>) -> Option<PairBinding> {
    binding.map(|b| PairBinding {
        pair_id: b.pair_id.to_vec().into(),
        initiator: b.initiator.to_vec().into(),
        responder: b.responder.to_vec().into(),
    })
}

/// Server: handles a registration from the account whose server key is `serverKey`. The sender is the
/// identity that account's key exchange with the server authenticated (`serverKeyPeer`). Without `earlier`
/// it returns `null`: store the registration and the sender's fingerprint under `petRegistrationPairId`. With the stored registration of that pair it returns the binding once two
/// different named identities sent the same content. Throws `AuthFailed` for a wrong tag, a sender the
/// registration does not name, or a pair that `alreadyBound` says is bound.
#[napi]
pub fn pet_server_register(
    env: &Env,
    server_key: &Secret,
    registration: &[u8],
    at_unix_s: BigInt,
    earlier: Option<EarlierRequest>,
    already_bound: bool,
) -> Result<Option<PairBinding>> {
    let at = unsigned(env, &at_unix_s)?;
    let earlier = earlier
        .as_ref()
        .map(|e| (&e.message[..], &e.sender_fingerprint[..]));
    let bound =
        bridge::pet_server_register(&server_key.get(), registration, at, earlier, already_bound);
    Ok(binding(js(env, bound)?))
}

/// Server: `petServerRegister` for a claim.
#[napi]
pub fn pet_server_claim(
    env: &Env,
    server_key: &Secret,
    claim: &[u8],
    at_unix_s: BigInt,
    earlier: Option<EarlierRequest>,
    already_bound: bool,
) -> Result<Option<PairBinding>> {
    let at = unsigned(env, &at_unix_s)?;
    let earlier = earlier
        .as_ref()
        .map(|e| (&e.message[..], &e.sender_fingerprint[..]));
    let bound = bridge::pet_server_claim(&server_key.get(), claim, at, earlier, already_bound);
    Ok(binding(js(env, bound)?))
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
