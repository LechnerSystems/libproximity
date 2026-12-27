// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Kotlin and Swift bindings. Every function goes through the C ABI of `libproximity-ffi`.
//!
//! Public keys, messages and stored states are byte arrays in the message format of the whitepaper. Cells
//! are MGRS references. Secret keys are `Secret` objects: their bytes stay inside the library unless the
//! application exports them.

// The parameter lists are the ones of the C ABI.
#![allow(clippy::too_many_arguments)]

use std::sync::{Arc, Mutex, MutexGuard};

use proximity::bridge;

uniffi::setup_scaffolding!();

/// The error model of libproximity. The order follows the error codes 1 to 16.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Error)]
pub enum ProximityError {
    InvalidCoordinate,
    InvalidConfig,
    Malformed,
    UnsupportedVersion,
    InvalidKey,
    RandomFailure,
    ConfirmationFailed,
    StaleCounter,
    SignatureInvalid,
    UnsupportedSuite,
    Expired,
    Internal,
    TooSoon,
    KeyChanged,
    AuthFailed,
    RunTampered,
}

impl std::fmt::Display for ProximityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ProximityError {}

impl From<i32> for ProximityError {
    fn from(code: i32) -> Self {
        use ProximityError::*;
        const ALL: [ProximityError; 16] = [
            InvalidCoordinate,
            InvalidConfig,
            Malformed,
            UnsupportedVersion,
            InvalidKey,
            RandomFailure,
            ConfirmationFailed,
            StaleCounter,
            SignatureInvalid,
            UnsupportedSuite,
            Expired,
            Internal,
            TooSoon,
            KeyChanged,
            AuthFailed,
            RunTampered,
        ];
        // The C ABI returns no other codes. `Malformed` is the answer to anything unreadable.
        ALL.get((code - 1) as usize).copied().unwrap_or(Malformed)
    }
}

type Result<T> = std::result::Result<T, ProximityError>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A poisoned lock only means that another thread panicked. The handle itself stays valid.
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A point in degrees, WGS 84.
#[derive(uniffi::Record)]
pub struct LatLng {
    pub lat: f64,
    pub lng: f64,
}

impl From<(f64, f64)> for LatLng {
    fn from((lat, lng): (f64, f64)) -> Self {
        LatLng { lat, lng }
    }
}

/// A cell from `grid_snap_center` with the latitude and longitude of its centre.
#[derive(uniffi::Record)]
pub struct CellCenter {
    pub cell_ref: String,
    pub lat: f64,
    pub lng: f64,
}

/// A cell from `grid_snap_sticky`. Store `bytes`, pass them as `prev` with the next position and as `to` to
/// `limits_check_move`.
#[derive(uniffi::Record)]
pub struct StickyCell {
    pub bytes: Vec<u8>,
    pub cell_ref: String,
}

/// Thresholds of the limits. There are no default values: every field must be larger than 0, except the
/// optional `cold_start_s`. Within `cold_start_s` of the first accepted position a query is at most degraded;
/// 0 turns that off.
#[derive(uniffi::Record)]
pub struct LimitConfig {
    pub max_speed_m_s: u32,
    pub lockout_s: u32,
    pub max_cells_per_hour: u32,
    pub max_query_cells_per_target: u32,
    pub query_window_s: u32,
    pub max_accounts_per_origin: u32,
    pub sybil_window_s: u32,
    #[uniffi(default = 0)]
    pub cold_start_s: u32,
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
            cold_start_s: self.cold_start_s,
        }
    }
}

#[derive(uniffi::Enum)]
pub enum Decision {
    Allow,
    Degrade,
    Deny,
}

/// The decision and the new state, which the application stores in place of the old one.
#[derive(uniffi::Record)]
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

#[derive(uniffi::Record)]
pub struct SybilResult {
    pub signal: bool,
    pub state: Vec<u8>,
}

#[derive(uniffi::Record)]
pub struct KeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: Arc<Secret>,
}

/// A secret key that stays inside the library. It is erased when the object is freed.
#[derive(uniffi::Object)]
pub struct Secret(Mutex<bridge::Secret>);

fn secret(secret: bridge::Secret) -> Arc<Secret> {
    Arc::new(Secret(Mutex::new(secret)))
}

/// Calls `f` with the content of two secrets, which may be the same object. Locks in address order, so two
/// calls with the secrets in opposite order cannot block each other.
fn both<T>(a: &Secret, b: &Secret, f: impl FnOnce(&bridge::Secret, &bridge::Secret) -> T) -> T {
    if std::ptr::eq(a, b) {
        let guard = lock(&a.0);
        return f(&guard, &guard);
    }
    let a_first = std::ptr::from_ref(a) < std::ptr::from_ref(b);
    let (first, second) = if a_first { (a, b) } else { (b, a) };
    let (first, second) = (lock(&first.0), lock(&second.0));
    if a_first {
        f(&first, &second)
    } else {
        f(&second, &first)
    }
}

#[derive(Clone, Copy, uniffi::Enum)]
pub enum SecretKind {
    /// The secret of an identity key.
    Identity,
    /// The secret of a KEM key pair.
    Kem,
    /// The pair key `k_AB` as its export, 37 bytes. Raw 32 bytes are no export and fail, as a rule with
    /// `UnsupportedVersion`; a key from another channel comes through `Secret::from_channel`.
    Key,
    /// The daily server key of the equality test, from `pet_server_key_new`.
    ServerKey,
    /// The key `k_C` from a key exchange of purpose `Server` as its export, 85 bytes. Only
    /// `pet_server_key_new` takes it.
    ServerExchangeKey,
}

/// What a key exchange is for. Both sides must name the same purpose.
#[derive(Clone, Copy, uniffi::Enum)]
pub enum Purpose {
    /// Two parties agree on a pair key.
    Peer,
    /// A client and the server agree on the key behind the server key of the equality test.
    Server,
}

/// The peer of a key exchange: its identity key and how it was checked. The agreed key and the chains made
/// from it are verified only if the peer is. A proof that does not match the key fails with `KeyChanged`.
#[derive(uniffi::Enum)]
pub enum Peer {
    /// The key as the server delivered it.
    Unverified { identity_key: Vec<u8> },
    /// The key checked against the 48-byte fingerprint scanned from the peer's QR code.
    VerifiedByQr {
        identity_key: Vec<u8>,
        scanned_fingerprint: Vec<u8>,
    },
    /// The key checked against the 30 digits typed from the peer's screen. Spaces are ignored.
    VerifiedByDigits {
        identity_key: Vec<u8>,
        typed: String,
    },
    /// The key checked against the 48-byte fingerprint pinned after an earlier verified exchange with the
    /// peer, for the new key exchange when the chains end.
    VerifiedByPin {
        identity_key: Vec<u8>,
        pinned_fingerprint: Vec<u8>,
    },
}

impl Peer {
    /// The kind, the identity key and the proof as the bridge takes them.
    fn raw(&self) -> (u8, &[u8], &[u8]) {
        match self {
            Peer::Unverified { identity_key } => (bridge::PEER_UNVERIFIED, identity_key, &[]),
            Peer::VerifiedByQr {
                identity_key,
                scanned_fingerprint,
            } => (bridge::PEER_QR, identity_key, scanned_fingerprint),
            Peer::VerifiedByDigits {
                identity_key,
                typed,
            } => (bridge::PEER_DIGITS, identity_key, typed.as_bytes()),
            Peer::VerifiedByPin {
                identity_key,
                pinned_fingerprint,
            } => (bridge::PEER_PIN, identity_key, pinned_fingerprint),
        }
    }
}

/// The purpose of the exchange, the own KEM secret, signed bundle and identity key, then the peer and its
/// signed bundle.
#[derive(uniffi::Record)]
pub struct AkeParties {
    pub purpose: Purpose,
    pub own_secret: Arc<Secret>,
    pub own_signed: Vec<u8>,
    pub own_id: Vec<u8>,
    pub peer: Peer,
    pub peer_signed: Vec<u8>,
}

impl AkeParties {
    /// Calls `f` with the parties as the bridge takes them.
    fn with<T>(&self, f: impl FnOnce(&bridge::AkeParties) -> T) -> T {
        let (peer_kind, peer_id, peer_proof) = self.peer.raw();
        f(&bridge::AkeParties {
            purpose: match self.purpose {
                Purpose::Peer => bridge::PURPOSE_PEER,
                Purpose::Server => bridge::PURPOSE_SERVER,
            },
            own_secret: &lock(&self.own_secret.0),
            own_signed: &self.own_signed,
            own_id: &self.own_id,
            peer_kind,
            peer_id,
            peer_proof,
            peer_signed: &self.peer_signed,
        })
    }
}

/// State of a running key exchange. Contains secret values.
#[derive(uniffi::Object)]
pub struct AkeState(Mutex<bridge::AkeState>);

#[derive(uniffi::Record)]
pub struct AkeStep {
    pub state: Arc<AkeState>,
    pub message: Vec<u8>,
}

impl From<(bridge::AkeState, Vec<u8>)> for AkeStep {
    fn from((state, message): (bridge::AkeState, Vec<u8>)) -> Self {
        AkeStep {
            state: Arc::new(AkeState(Mutex::new(state))),
            message,
        }
    }
}

#[derive(uniffi::Record)]
pub struct AkeResult {
    /// The agreed key: the pair key, or the key behind the server key after an exchange with the server.
    pub pair_key: Arc<Secret>,
    /// Identifier of the pair, 16 bytes. `pet_chains` takes it.
    pub pair_id: Vec<u8>,
    pub confirm_message: Vec<u8>,
}

#[derive(uniffi::Record)]
pub struct AkePair {
    /// The agreed key: the pair key, or the key behind the server key after an exchange with the server.
    pub pair_key: Arc<Secret>,
    /// Identifier of the pair, 16 bytes. `pet_chains` takes it.
    pub pair_id: Vec<u8>,
}

/// Settings of the chains of a pair. There are no default values. Every field must be the same on both sides; `canaries` equal to `pet_max_candidates` is recommended. The
/// chains give no batch after `not_after_unix_s`, at most 30 days after the start, and B sends at most one
/// batch every `min_interval_s` seconds, a whole multiple of `slot_s`. `allow_unverified` lets chains start from
/// a key whose peer was not verified; it is local and need not match. Use one
/// `side_m` for every pair of the application: peers who see a person in cells of different sizes can intersect them.
#[derive(Clone, uniffi::Record)]
pub struct PetConfig {
    pub side_m: u32,
    pub radius_m: u32,
    pub margin_m: u32,
    pub slot_s: u32,
    pub canaries: u8,
    pub not_after_unix_s: u64,
    pub min_interval_s: u32,
    pub allow_unverified: bool,
}

impl PetConfig {
    fn raw(&self) -> bridge::PetConfig {
        bridge::PetConfig {
            side_m: self.side_m,
            radius_m: self.radius_m,
            margin_m: self.margin_m,
            slot_s: self.slot_s,
            canaries: self.canaries,
            not_after_unix_s: self.not_after_unix_s,
            min_interval_s: self.min_interval_s,
            allow_unverified: self.allow_unverified.into(),
        }
    }
}

/// Chain key of one direction.
#[derive(uniffi::Object)]
pub struct Chain(Mutex<bridge::Chain>);

#[derive(uniffi::Record)]
pub struct Chains {
    /// The chain in which this side responds.
    pub respond: Arc<Chain>,
    /// The chain in which this side asks.
    pub ask: Arc<Chain>,
}

/// What a chain reports about itself. `entries` is `K + C`. `peer_verified`: the key exchange ran with a
/// verified peer. `tampered`: a canary failed, every later call fails with `RunTampered`, and the parties
/// need a new key exchange.
#[derive(uniffi::Record)]
pub struct ChainStatus {
    pub counter: u64,
    pub direction: u8,
    pub not_after_unix_s: u64,
    pub entries: u8,
    pub peer_verified: bool,
    pub tampered: bool,
}

/// A position in degrees.
#[derive(Clone, Copy, uniffi::Record)]
pub struct Position {
    pub lat: f64,
    pub lng: f64,
}

#[derive(uniffi::Record)]
pub struct ServerAnswer {
    pub batch: Vec<u8>,
    pub state: Vec<u8>,
}

/// An earlier registration or claim that the server stored, with the 48-byte fingerprint of its sender
/// (`server_key_peer` of the account that sent it).
#[derive(uniffi::Record)]
pub struct EarlierRequest {
    pub message: Vec<u8>,
    pub sender_fingerprint: Vec<u8>,
}

/// A pair bound to two identities, given by the 48-byte fingerprints of their identity keys. In direction 0
/// the initiator of the key exchange responds, in direction 1 the responder.
#[derive(uniffi::Record)]
pub struct PairBinding {
    pub pair_id: Vec<u8>,
    pub initiator: Vec<u8>,
    pub responder: Vec<u8>,
}

/// The version of the C ABI the package was built with.
#[uniffi::export]
pub fn abi_version() -> Result<u32> {
    Ok(bridge::abi_version()?)
}

/// Snaps a position to its cell. `precision_m` is 1000 or 10000.
#[uniffi::export(default(precision_m = 10000))]
pub fn grid_snap(lat: f64, lng: f64, precision_m: u32) -> Result<String> {
    Ok(bridge::grid_snap(precision_m, lat, lng)?)
}

/// Like `grid_snap`, and also returns the centre of the cell as `cell_center` does.
#[uniffi::export(default(precision_m = 10000))]
pub fn grid_snap_center(lat: f64, lng: f64, precision_m: u32) -> Result<CellCenter> {
    let (cell_ref, lat, lng) = bridge::grid_snap_center(precision_m, lat, lng)?;
    Ok(CellCenter { cell_ref, lat, lng })
}

/// Centre of a cell, for example for a pin on a map. It is the same for everyone in the cell and not the
/// position of a person, who can be up to 2.5 cell sizes away at a zone boundary. Show it as approximate.
#[uniffi::export]
pub fn cell_center(cell_ref: String) -> Result<LatLng> {
    Ok(bridge::cell_center(&cell_ref)?.into())
}

/// Corners of the square of a cell: south-west, south-east, north-east, north-west. At a zone boundary a
/// position of the cell can lie outside of the square.
#[uniffi::export]
pub fn cell_corners(cell_ref: String) -> Result<Vec<LatLng>> {
    Ok(bridge::cell_corners(&cell_ref)?.map(LatLng::from).into())
}

/// Snaps a position, but changes the cell only in a new time slot and beyond the margin. `prev` is the stored
/// `bytes` of the previous `StickyCell`, empty for the first position.
#[uniffi::export]
pub fn grid_snap_sticky(
    precision_m: u32,
    prev: Vec<u8>,
    lat: f64,
    lng: f64,
    margin_m: u32,
    at_unix_s: u64,
    interval_s: u32,
) -> Result<StickyCell> {
    let (bytes, cell_ref) = bridge::grid_snap_sticky(
        precision_m,
        &prev,
        lat,
        lng,
        margin_m,
        at_unix_s,
        interval_s,
    )?;
    Ok(StickyCell { bytes, cell_ref })
}

/// Index of the band between two cells. An index equal to the number of limits means: beyond the largest limit.
#[uniffi::export]
pub fn bands_between(limits_m: Vec<u32>, cell_ref_a: String, cell_ref_b: String) -> Result<u8> {
    Ok(bridge::bands_between(&limits_m, &cell_ref_a, &cell_ref_b)?)
}

/// Checks a new own position, the `bytes` of a `StickyCell`. `state` is empty before the first call.
#[uniffi::export]
pub fn limits_check_move(
    config: LimitConfig,
    state: Vec<u8>,
    to: Vec<u8>,
    at_unix_s: i64,
) -> Result<LimitResult> {
    Ok(bridge::limits_check_move(&config.raw(), &state, &to, at_unix_s)?.into())
}

/// Checks a query for a target (16 bytes) from the cell that `limits_check_move` accepted last. Without one
/// the decision is deny.
#[uniffi::export]
pub fn limits_check_query(
    config: LimitConfig,
    state: Vec<u8>,
    target: Vec<u8>,
    at_unix_s: i64,
) -> Result<LimitResult> {
    Ok(bridge::limits_check_query(&config.raw(), &state, &target, at_unix_s)?.into())
}

/// Counts the accounts (16 bytes each) of one device or network that query the same target.
#[uniffi::export]
pub fn limits_check_sybil(
    config: LimitConfig,
    state: Vec<u8>,
    account: Vec<u8>,
    at_unix_s: i64,
) -> Result<SybilResult> {
    let (signal, state) = bridge::limits_check_sybil(&config.raw(), &state, &account, at_unix_s)?;
    Ok(SybilResult { signal, state })
}

#[uniffi::export]
impl Secret {
    /// Loads an exported secret. The caller erases its own copy of the bytes.
    #[uniffi::constructor]
    pub fn from_bytes(kind: SecretKind, mut bytes: Vec<u8>) -> Result<Arc<Secret>> {
        let kind = match kind {
            SecretKind::Identity => bridge::SECRET_IDENTITY,
            SecretKind::Kem => bridge::SECRET_KEM,
            SecretKind::Key => bridge::SECRET_KEY,
            SecretKind::ServerKey => bridge::SECRET_SERVER_KEY,
            SecretKind::ServerExchangeKey => bridge::SECRET_SERVER_EXCHANGE_KEY,
        };
        Ok(secret(bridge::Secret::import(kind, &mut bytes)?))
    }

    /// The pair key from an existing end-to-end encrypted channel: 32 bytes that one side drew and sent there.
    /// `drew_key` is `true` on that side, which takes the role of the initiator. The caller erases its own
    /// copy of the bytes.
    #[uniffi::constructor]
    pub fn from_channel(mut bytes: Vec<u8>, drew_key: bool) -> Result<Arc<Secret>> {
        Ok(secret(bridge::Secret::from_channel(&mut bytes, drew_key)?))
    }

    /// The bytes of the secret, to keep it across restarts. Store them like a key. The library erases its
    /// buffer, but uniffi copies the bytes through transfer buffers it frees without erasing, and the
    /// returned `ByteArray` or `Data` stays in memory until the runtime reuses it: overwrite the array with
    /// zeros once it is stored, and do not keep it.
    pub fn export(&self) -> Result<Vec<u8>> {
        Ok(lock(&self.0).export()?.to_vec())
    }

    /// Server key: moves it to the UTC day of `now_unix_s`. `grace_s` is the time after midnight for which the
    /// key of the previous day stays, at most 3600; a client passes 0.
    pub fn advance_server_key(&self, now_unix_s: u64, grace_s: u32) -> Result<()> {
        Ok(lock(&self.0).advance_server_key(now_unix_s, grace_s)?)
    }

    /// Server key: UTC day of the current key.
    pub fn server_key_day(&self) -> Result<u32> {
        Ok(lock(&self.0).server_key_day()?)
    }

    /// Server key: the 48-byte fingerprint of the identity key the exchange of purpose `Server`
    /// authenticated on the other side. On the server it names the account, and `pet_server_register` and
    /// `pet_server_claim` take the sender from it.
    pub fn server_key_peer(&self) -> Result<Vec<u8>> {
        Ok(lock(&self.0).server_key_peer()?)
    }
}

/// Starts the daily server key from the key of an exchange of purpose `Server` and takes that key out of
/// `k_c`, which is used up. `day0` is the UTC day of the exchange, the same on client and server. On an error
/// `k_c` keeps the key.
#[uniffi::export]
pub fn pet_server_key_new(k_c: Arc<Secret>, day0: u32) -> Result<Arc<Secret>> {
    Ok(secret(bridge::pet_server_key(&mut lock(&k_c.0), day0)?))
}

#[uniffi::export]
pub fn identity_generate() -> Result<KeyPair> {
    let (public_key, secret_key) = bridge::identity_generate()?;
    Ok(KeyPair {
        public_key,
        secret_key: secret(secret_key),
    })
}

#[uniffi::export]
pub fn identity_sign_bundle(
    id_secret: Arc<Secret>,
    bundle: Vec<u8>,
    not_before_unix_s: u64,
    not_after_unix_s: u64,
) -> Result<Vec<u8>> {
    Ok(bridge::identity_sign_bundle(
        &lock(&id_secret.0),
        &bundle,
        not_before_unix_s,
        not_after_unix_s,
    )?)
}

#[uniffi::export]
pub fn identity_verify_bundle(
    id_public: Vec<u8>,
    signed_bundle: Vec<u8>,
    now_unix_s: u64,
) -> Result<()> {
    Ok(bridge::identity_verify_bundle(
        &id_public,
        &signed_bundle,
        now_unix_s,
    )?)
}

/// The id of a signed bundle, 48 bytes: SHA-384 of the signed key without its two signatures. It names the
/// key, for example in a revocation list. Checks no signature.
#[uniffi::export]
pub fn identity_bundle_id(signed_bundle: Vec<u8>) -> Result<Vec<u8>> {
    Ok(bridge::identity_bundle_id(&signed_bundle)?.to_vec())
}

/// SHA-384 of the identity key: the content of the QR code that the peer scans.
#[uniffi::export]
pub fn identity_fingerprint(id_public: Vec<u8>) -> Result<Vec<u8>> {
    Ok(bridge::identity_fingerprint(&id_public)?.to_vec())
}

/// Safety number of two identity keys: 60 digits, the same whichever key is `own`. For display only: it never
/// makes a peer verified.
#[uniffi::export]
pub fn identity_safety_number(own: Vec<u8>, peer: Vec<u8>) -> Result<String> {
    Ok(bridge::identity_safety_number(&own, &peer)?)
}

/// The 30-digit block of the own identity key, for display on the own screen. The peer types it into
/// `Peer::VerifiedByDigits`.
#[uniffi::export]
pub fn identity_own_digits(own: Vec<u8>) -> Result<String> {
    Ok(bridge::identity_own_digits(&own)?)
}

/// Checks a peer's identity key against the fingerprint pinned at an earlier exchange and returns the
/// fingerprint to store. Without a pin the key is pinned now. `KeyChanged` if the key differs from the pin.
#[uniffi::export]
pub fn identity_check_pin(pinned: Option<Vec<u8>>, peer: Vec<u8>) -> Result<Vec<u8>> {
    Ok(bridge::identity_check_pin(pinned.as_deref(), &peer)?.to_vec())
}

#[uniffi::export]
pub fn kem_keypair() -> Result<KeyPair> {
    let (public_key, secret_key) = bridge::kem_keypair()?;
    Ok(KeyPair {
        public_key,
        secret_key: secret(secret_key),
    })
}

/// A, step 2.
#[uniffi::export]
pub fn ake_start(parties: AkeParties, now_unix_s: u64) -> Result<AkeStep> {
    Ok(parties.with(|p| bridge::ake_start(p, now_unix_s))?.into())
}

/// B, step 3.
#[uniffi::export]
pub fn ake_respond(parties: AkeParties, init_message: Vec<u8>, now_unix_s: u64) -> Result<AkeStep> {
    Ok(parties
        .with(|p| bridge::ake_respond(p, &init_message, now_unix_s))?
        .into())
}

#[uniffi::export]
impl AkeState {
    /// A, steps 4 to 6. A message that fits the state uses the state up, also when its confirmation is wrong.
    pub fn finish(&self, resp_message: Vec<u8>) -> Result<AkeResult> {
        let (pair_key, pair_id, confirm_message) = lock(&self.0).finish(&resp_message)?;
        Ok(AkeResult {
            pair_key: secret(pair_key),
            pair_id: pair_id.to_vec(),
            confirm_message,
        })
    }

    /// B, end of step 6: returns the agreed key and the identifier of the pair. Uses the state up as `finish` does.
    pub fn confirm(&self, confirm_message: Vec<u8>) -> Result<AkePair> {
        let (pair_key, pair_id) = lock(&self.0).confirm(&confirm_message)?;
        Ok(AkePair {
            pair_key: secret(pair_key),
            pair_id: pair_id.to_vec(),
        })
    }
}

/// `K`, the largest number of candidate cells of the settings. A batch has `K + canaries` entries.
#[uniffi::export]
pub fn pet_max_candidates(config: PetConfig) -> Result<u8> {
    Ok(bridge::pet_max_candidates(&config.raw())?)
}

/// Starts the chain in which this side responds and the one in which it asks, and takes the pair key out of
/// `pair_key`, which is used up. The role comes from the key, and each chain keeps it: the asking chain gives
/// no responder batch, the responding one no initiator batch and no `Chain::finish`, with `InvalidConfig`.
/// `pair_id` has 16 bytes and comes from the key
/// exchange. `previous` is the old responding chain after a new key exchange of the pair: the new one keeps
/// its sticky cell and the time of its last batch, and the old one is used up and fails with `Expired` from
/// then on. A verified `previous` with an unverified `pair_key` gives `InvalidConfig`, also with
/// `allow_unverified`. On an error the pair key stays in its object and `previous` as it was.
#[uniffi::export]
pub fn pet_chains(
    pair_key: Arc<Secret>,
    pair_id: Vec<u8>,
    config: PetConfig,
    now_unix_s: u64,
    previous: Option<Arc<Chain>>,
) -> Result<Chains> {
    let mut previous = previous.as_ref().map(|c| lock(&c.0));
    let (respond, ask) = bridge::pet_chains(
        &mut lock(&pair_key.0),
        &pair_id,
        &config.raw(),
        now_unix_s,
        previous.as_deref_mut(),
    )?;
    Ok(Chains {
        respond: Arc::new(Chain(Mutex::new(respond))),
        ask: Arc::new(Chain(Mutex::new(ask))),
    })
}

fn position(position: Option<Position>) -> Option<(f64, f64)> {
    position.map(|p| (p.lat, p.lng))
}

#[uniffi::export]
impl Chain {
    /// Reads an exported chain.
    #[uniffi::constructor]
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Arc<Chain>> {
        Ok(Arc::new(Chain(Mutex::new(bridge::Chain::import(&bytes)?))))
    }

    /// Exports the chain so a device can keep it across restarts. It holds the chain key and B's last cell:
    /// store the bytes like a key, on the device only. As with `Secret::export`, overwrite the returned array
    /// with zeros once it is stored.
    pub fn export(&self) -> Result<Vec<u8>> {
        Ok(lock(&self.0).export()?.to_vec())
    }

    /// Advances the chain to a larger counter and erases the old chain keys. A step to the current counter
    /// does nothing as long as that counter has not given its batch.
    pub fn advance(&self, to_ctr: u64) -> Result<()> {
        Ok(lock(&self.0).advance(to_ctr)?)
    }

    /// What the chain reports about itself.
    pub fn status(&self) -> Result<ChainStatus> {
        let s = lock(&self.0).status()?;
        Ok(ChainStatus {
            counter: s.counter,
            direction: s.direction,
            not_after_unix_s: s.not_after_unix_s,
            entries: s.entries,
            peer_verified: s.peer_verified,
            tampered: s.tampered,
        })
    }

    /// B. Masks the own sticky cell of `position`, or without one a value that matches nothing. `server_key`
    /// is B's server key of today. Upload on a fixed schedule, never because the position changed. The call
    /// moves the chain to the next counter, so the batch cannot be created again: keep it until it is sent.
    /// `Expired` after the end of the chain, `TooSoon` within the minimum interval.
    pub fn responder_batch(
        &self,
        server_key: Arc<Secret>,
        position: Option<Position>,
        now_unix_s: u64,
    ) -> Result<Vec<u8>> {
        Ok(lock(&self.0).responder_batch(
            &lock(&server_key.0),
            self::position(position),
            now_unix_s,
        )?)
    }

    /// A. Masks every cell near `position`, or without one padding only. Advance the chain to B's counter
    /// first. A counter gives one batch: a second call fails with `StaleCounter`.
    pub fn initiator_batch(
        &self,
        server_key: Arc<Secret>,
        position: Option<Position>,
        now_unix_s: u64,
    ) -> Result<Vec<u8>> {
        Ok(lock(&self.0).initiator_batch(
            &lock(&server_key.0),
            self::position(position),
            now_unix_s,
        )?)
    }

    /// A: true if one of A's candidate cells equals B's cell. A result moves the chain to the next counter.
    /// `RunTampered` if a canary failed; the chain then refuses every call, store its export too.
    pub fn finish(&self, server_batch: Vec<u8>) -> Result<bool> {
        Ok(lock(&self.0).finish(&server_batch)?)
    }
}

/// Both directions of one pair on a fixed schedule. Slots are `min_interval_s` long and aligned to Unix
/// time; every slot gives one batch in which the device responds and one in which it asks, of fixed sizes,
/// with or without a position and whatever the last result was. Use it instead of the batch methods of
/// `Chain`. It is erased when the object is freed.
#[derive(uniffi::Object)]
pub struct Client(Mutex<bridge::Client>);

/// The two batches of one slot. Send both, every slot. `candidates_dropped`: the position had more
/// candidate cells than `K`, so `initiator` cannot match; send it all the same.
#[derive(uniffi::Record)]
pub struct Outgoing {
    pub responder: Vec<u8>,
    pub initiator: Vec<u8>,
    pub candidates_dropped: bool,
}

#[uniffi::export]
impl Client {
    /// Takes the two chains of `pet_chains` and a copy of the server key, which stays usable. On success both
    /// chains are used up. The same chain twice gives `Malformed`; chains of different pairs or settings, or
    /// swapped chains, give `InvalidConfig` and stay as they were.
    #[uniffi::constructor]
    pub fn new(
        respond: Arc<Chain>,
        ask: Arc<Chain>,
        server_key: Arc<Secret>,
    ) -> Result<Arc<Client>> {
        if Arc::ptr_eq(&respond, &ask) {
            return Err(ProximityError::from(3));
        }
        // Locked in address order, so two calls with the chains in opposite order cannot block each other.
        let respond_first = Arc::as_ptr(&respond) < Arc::as_ptr(&ask);
        let (first, second) = if respond_first {
            (&respond, &ask)
        } else {
            (&ask, &respond)
        };
        let (mut first, mut second) = (lock(&first.0), lock(&second.0));
        let (respond, ask) = if respond_first {
            (&mut *first, &mut *second)
        } else {
            (&mut *second, &mut *first)
        };
        let client = bridge::Client::new(respond, ask, &lock(&server_key.0))?;
        Ok(Arc::new(Client(Mutex::new(client))))
    }

    /// Reads an exported client.
    #[uniffi::constructor]
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Arc<Client>> {
        Ok(Arc::new(Client(Mutex::new(bridge::Client::import(
            &bytes,
        )?))))
    }

    /// Both chains and the server key. It holds keys and the last cell: store it like a key, on the device
    /// only and excluded from backups. As with `Secret::export`, overwrite the returned array with zeros once
    /// it is stored.
    pub fn export(&self) -> Result<Vec<u8>> {
        Ok(lock(&self.0).export()?.to_vec())
    }

    /// The batches of the slot of `now_unix_s`, with or without a position. All or nothing: on an error the
    /// client stays as it was. Store `export` before the batches are sent. `TooSoon` before
    /// `next_tick_unix_s`, `Expired` after the end of the chains or a renewal, `RunTampered` once a canary
    /// failed.
    pub fn tick(&self, position: Option<Position>, now_unix_s: u64) -> Result<Outgoing> {
        let out = lock(&self.0).tick(self::position(position), now_unix_s)?;
        Ok(Outgoing {
            responder: out.responder,
            initiator: out.initiator,
            candidates_dropped: out.candidates_dropped,
        })
    }

    /// Reads the server's answer to the own asking batch: true if the two are close. Keep the result on the
    /// device; nothing the server or the network can see may depend on it. `RunTampered` if a canary failed.
    pub fn process(&self, server_batch: Vec<u8>) -> Result<bool> {
        Ok(lock(&self.0).process(&server_batch)?)
    }

    /// Earliest Unix time of the next `tick`.
    pub fn next_tick_unix_s(&self) -> Result<u64> {
        Ok(lock(&self.0).next_tick_unix_s()?)
    }

    /// True once a canary failed. The pair then needs a new key exchange.
    pub fn tampered(&self) -> Result<bool> {
        Ok(lock(&self.0).tampered()?)
    }

    /// The client after a new key exchange. Takes the pair key out of `pair_key`; the new client keeps the
    /// sticky cell and the time of the last batch. With a shorter `min_interval_s` its first tick waits for the end of
    /// the old slot. On success this client is used up and fails with
    /// `Expired`; delete its stored export. An unverified key after a verified one gives `InvalidConfig`. On an error it and the pair key stay as they were.
    pub fn renew(
        &self,
        pair_key: Arc<Secret>,
        pair_id: Vec<u8>,
        config: PetConfig,
        now_unix_s: u64,
    ) -> Result<Arc<Client>> {
        let renewed =
            lock(&self.0).renew(&mut lock(&pair_key.0), &pair_id, &config.raw(), now_unix_s)?;
        Ok(Arc::new(Client(Mutex::new(renewed))))
    }
}

/// Server: keeps a batch from B and returns the new state. `b_key` is the server key of the account that
/// holds B's role, advanced to `at_unix_s`, the server's clock. `state` is empty before the first batch.
#[uniffi::export]
pub fn pet_server_store(
    b_key: Arc<Secret>,
    state: Vec<u8>,
    responder_batch: Vec<u8>,
    at_unix_s: u64,
) -> Result<Vec<u8>> {
    Ok(bridge::pet_server_store(
        &lock(&b_key.0),
        &state,
        &responder_batch,
        at_unix_s,
    )?)
}

/// Server: answers a batch from A. `a_key` is the server key of A's account. A batch from B that arrived more than `max_age_s` seconds before `at_unix_s` fails with `Expired`. Save the new state
/// before the answer goes out, and only if the stored state still has the revision of `state`
/// (`pet_server_revision`).
#[uniffi::export]
pub fn pet_server_eval(
    a_key: Arc<Secret>,
    state: Vec<u8>,
    initiator_batch: Vec<u8>,
    at_unix_s: u64,
    max_age_s: u32,
) -> Result<ServerAnswer> {
    let (batch, state) = bridge::pet_server_eval(
        &lock(&a_key.0),
        &state,
        &initiator_batch,
        at_unix_s,
        max_age_s,
    )?;
    Ok(ServerAnswer { batch, state })
}

/// Server: number of changes of a state so far, 0 for an empty one. Store a new state only if the stored
/// one still has the revision the call started from.
#[uniffi::export]
pub fn pet_server_revision(state: Vec<u8>) -> Result<u64> {
    Ok(bridge::pet_server_revision(&state)?)
}

/// Server: the counters of the batches from B that A can still answer. The server tells A these.
#[uniffi::export]
pub fn pet_server_pending(state: Vec<u8>) -> Result<Vec<u64>> {
    Ok(bridge::pet_server_pending(&state)?)
}

/// Client: the registration after a key exchange of purpose `Peer`. `initiator_id` sent `init_message`,
/// `responder_id` sent `resp_message`. `server_key` is this client's server key of today.
#[uniffi::export]
pub fn pet_registration(
    server_key: Arc<Secret>,
    initiator_id: Vec<u8>,
    responder_id: Vec<u8>,
    init_message: Vec<u8>,
    resp_message: Vec<u8>,
) -> Result<Vec<u8>> {
    Ok(bridge::pet_registration(
        &lock(&server_key.0),
        &initiator_id,
        &responder_id,
        &init_message,
        &resp_message,
    )?)
}

/// Client: the claim of a pair whose key came over an existing channel. `own_id` is this client's identity
/// key, `peer_id` the other side's; the role of `pair_key`, which stays in its object, puts them in order.
#[uniffi::export]
pub fn pet_claim(
    server_key: Arc<Secret>,
    own_id: Vec<u8>,
    peer_id: Vec<u8>,
    pair_key: Arc<Secret>,
    pair_id: Vec<u8>,
) -> Result<Vec<u8>> {
    Ok(both(&server_key, &pair_key, |k, p| {
        bridge::pet_claim(k, &own_id, &peer_id, p, &pair_id)
    })?)
}

/// Server: the `pair_id` under which to store a registration and look up an earlier one.
#[uniffi::export]
pub fn pet_registration_pair_id(registration: Vec<u8>) -> Result<Vec<u8>> {
    Ok(bridge::pet_registration_pair_id(&registration)?.to_vec())
}

/// Server: the `pair_id` a claim names.
#[uniffi::export]
pub fn pet_claim_pair_id(claim: Vec<u8>) -> Result<Vec<u8>> {
    Ok(bridge::pet_claim_pair_id(&claim)?.to_vec())
}

fn binding(binding: Option<bridge::PairBinding>) -> Option<PairBinding> {
    binding.map(|b| PairBinding {
        pair_id: b.pair_id.to_vec(),
        initiator: b.initiator.to_vec(),
        responder: b.responder.to_vec(),
    })
}

/// Server: handles a registration from the account whose server key is `server_key`. The sender is the
/// identity that account's key exchange with the server authenticated (`server_key_peer`). Without `earlier`
/// it returns nothing: store the registration and the sender's fingerprint under `pet_registration_pair_id`. With the stored registration of that pair it returns the binding once two
/// different named identities sent the same content. `AuthFailed` for a wrong tag, a sender the registration
/// does not name, or a pair that `already_bound` says is bound.
#[uniffi::export]
pub fn pet_server_register(
    server_key: Arc<Secret>,
    registration: Vec<u8>,
    at_unix_s: u64,
    earlier: Option<EarlierRequest>,
    already_bound: bool,
) -> Result<Option<PairBinding>> {
    Ok(binding(bridge::pet_server_register(
        &lock(&server_key.0),
        &registration,
        at_unix_s,
        earlier
            .as_ref()
            .map(|e| (&e.message[..], &e.sender_fingerprint[..])),
        already_bound,
    )?))
}

/// Server: `pet_server_register` for a claim.
#[uniffi::export]
pub fn pet_server_claim(
    server_key: Arc<Secret>,
    claim: Vec<u8>,
    at_unix_s: u64,
    earlier: Option<EarlierRequest>,
    already_bound: bool,
) -> Result<Option<PairBinding>> {
    Ok(binding(bridge::pet_server_claim(
        &lock(&server_key.0),
        &claim,
        at_unix_s,
        earlier
            .as_ref()
            .map(|e| (&e.message[..], &e.sender_fingerprint[..])),
        already_bound,
    )?))
}

/// Verifies the signature file of a release over its checksum file.
#[uniffi::export]
pub fn release_verify(checksums: Vec<u8>, signature: Vec<u8>, release_key: Vec<u8>) -> Result<()> {
    Ok(bridge::release_verify(
        &checksums,
        &signature,
        &release_key,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_map_in_order() {
        assert_eq!(ProximityError::from(1), ProximityError::InvalidCoordinate);
        assert_eq!(ProximityError::from(11), ProximityError::Expired);
        assert_eq!(ProximityError::from(12), ProximityError::Internal);
        assert_eq!(ProximityError::from(13), ProximityError::TooSoon);
        assert_eq!(ProximityError::from(14), ProximityError::KeyChanged);
        assert_eq!(ProximityError::from(15), ProximityError::AuthFailed);
        assert_eq!(ProximityError::from(16), ProximityError::RunTampered);
        assert_eq!(ProximityError::from(17), ProximityError::Malformed);
        assert_eq!(
            grid_snap(91.0, 0.0, 10_000),
            Err(ProximityError::InvalidCoordinate)
        );
        assert_eq!(grid_snap(48.2082, 16.3738, 10_000).unwrap(), "33UXP04");
    }

    #[test]
    fn a_cell_has_a_centre_and_corners() {
        let center = cell_center("33UXP04".into()).unwrap();
        assert!((center.lat - 48.249511414).abs() < 1e-8);
        assert!((center.lng - 16.414441404).abs() < 1e-8);
        let snapped = grid_snap_center(48.2082, 16.3738, 10_000).unwrap();
        assert_eq!(snapped.cell_ref, "33UXP04");
        assert_eq!((snapped.lat, snapped.lng), (center.lat, center.lng));
        let corners = cell_corners("33UXP04".into()).unwrap();
        assert_eq!(corners.len(), 4);
        assert!(corners[0].lat < center.lat && corners[2].lng > center.lng);
        assert!(matches!(
            cell_center("Vienna".into()),
            Err(ProximityError::Malformed)
        ));
    }

    /// The same secret as server key and pair key must not lock its mutex twice.
    #[test]
    fn one_secret_for_both_keys_does_not_block() {
        let key = |byte| {
            let k_c = Secret::from_bytes(
                SecretKind::ServerExchangeKey,
                [vec![4, 0x19, 2, 0, 1], vec![byte; 32], vec![0x5a; 48]].concat(),
            )
            .unwrap();
            pet_server_key_new(k_c, 19_675).unwrap()
        };
        let (a, b) = (key(1), key(2));
        for (x, y) in [(&a, &a), (&a, &b), (&b, &a)] {
            assert!(pet_claim(x.clone(), vec![1], vec![1], y.clone(), vec![0; 16]).is_err());
        }
    }

    /// One chain as both chains of a client is refused instead of locking its mutex twice, and the order of
    /// two chains does not matter for the locks.
    #[test]
    fn one_chain_for_both_chains_of_a_client_does_not_block() {
        let k_c = Secret::from_bytes(
            SecretKind::ServerExchangeKey,
            [vec![4, 0x19, 2, 0, 1], vec![1; 32], vec![0x5a; 48]].concat(),
        )
        .unwrap();
        let server_key = pet_server_key_new(k_c, 19_675).unwrap();
        let mut config = PetConfig {
            side_m: 4000,
            radius_m: 1000,
            margin_m: 500,
            slot_s: 60,
            canaries: 0,
            not_after_unix_s: 1_700_086_400,
            min_interval_s: 300,
            allow_unverified: true,
        };
        config.canaries = pet_max_candidates(config.clone()).unwrap();
        let chains = pet_chains(
            Secret::from_channel(vec![5; 32], true).unwrap(),
            vec![9; 16],
            config,
            1_700_000_000,
            None,
        )
        .unwrap();
        let same = Client::new(
            chains.respond.clone(),
            chains.respond.clone(),
            server_key.clone(),
        );
        assert!(matches!(same, Err(ProximityError::Malformed)));
        assert!(
            Client::new(
                chains.ask.clone(),
                chains.respond.clone(),
                server_key.clone()
            )
            .is_err()
        );
        let client = Client::new(chains.respond, chains.ask, server_key).unwrap();
        assert_eq!(client.export().unwrap().len(), 309);
    }
}
