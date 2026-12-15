// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Kotlin and Swift bindings. Every function goes through the C ABI of `libproximity-ffi`.
//!
//! Public keys, messages and stored states are byte arrays in the message format v1. Cells are MGRS
//! references. Secret keys are `Secret` objects: their bytes stay inside the library unless the
//! application exports them.

// The parameter lists are the ones of the C ABI.
#![allow(clippy::too_many_arguments)]

use std::sync::{Arc, Mutex, MutexGuard};

use proximity::bridge;

uniffi::setup_scaffolding!();

/// The error model of libproximity. The order follows the error codes 1 to 13.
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
        const ALL: [ProximityError; 13] = [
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

/// A cell from `grid_snap_sticky`. Store `bytes`, pass them as `prev` with the next position and as `to` to
/// `limits_check_move`.
#[derive(uniffi::Record)]
pub struct StickyCell {
    pub bytes: Vec<u8>,
    pub cell_ref: String,
}

/// Thresholds of the limits. There are no default values: every field must be larger than 0.
#[derive(uniffi::Record)]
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

#[derive(Clone, Copy, uniffi::Enum)]
pub enum SecretKind {
    /// The secret of an identity key.
    Identity,
    /// The secret of a KEM key pair.
    Kem,
    /// A pair key or a server key, 32 bytes.
    Key,
}

/// What a key exchange is for. Both sides must name the same purpose.
#[derive(Clone, Copy, uniffi::Enum)]
pub enum Purpose {
    /// Two parties agree on a pair key.
    Peer,
    /// A client and the server agree on the server key of the equality test.
    Server,
}

/// The purpose of the exchange, the own KEM secret, signed bundle and identity key, then the identity key
/// and signed bundle of the peer.
#[derive(uniffi::Record)]
pub struct AkeParties {
    pub purpose: Purpose,
    pub own_secret: Arc<Secret>,
    pub own_signed: Vec<u8>,
    pub own_id: Vec<u8>,
    pub peer_id: Vec<u8>,
    pub peer_signed: Vec<u8>,
}

impl AkeParties {
    /// Calls `f` with the parties as the bridge takes them.
    fn with<T>(&self, f: impl FnOnce(&bridge::AkeParties) -> T) -> T {
        f(&bridge::AkeParties {
            purpose: match self.purpose {
                Purpose::Peer => bridge::PURPOSE_PEER,
                Purpose::Server => bridge::PURPOSE_SERVER,
            },
            own_secret: &lock(&self.own_secret.0),
            own_signed: &self.own_signed,
            own_id: &self.own_id,
            peer_id: &self.peer_id,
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
    /// The agreed key: the pair key, or the server key after an exchange with the server.
    pub pair_key: Arc<Secret>,
    /// Identifier of the pair, 16 bytes. `pet_chains` takes it.
    pub pair_id: Vec<u8>,
    pub confirm_message: Vec<u8>,
}

#[derive(uniffi::Record)]
pub struct Pair {
    /// The agreed key: the pair key, or the server key after an exchange with the server.
    pub pair_key: Arc<Secret>,
    /// Identifier of the pair, 16 bytes. `pet_chains` takes it.
    pub pair_id: Vec<u8>,
}

/// Chain key of one direction.
#[derive(uniffi::Object)]
pub struct Chain(Mutex<bridge::Chain>);

#[derive(uniffi::Record)]
pub struct Chains {
    pub dir0: Arc<Chain>,
    pub dir1: Arc<Chain>,
}

#[derive(uniffi::Record)]
pub struct ServerAnswer {
    pub message: Vec<u8>,
    pub state: Vec<u8>,
}

/// Snaps a position to its cell. `precision_m` is 1000 or 10000.
#[uniffi::export(default(precision_m = 10000))]
pub fn grid_snap(lat: f64, lng: f64, precision_m: u32) -> Result<String> {
    Ok(bridge::grid_snap(precision_m, lat, lng)?)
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
        };
        Ok(secret(bridge::Secret::import(kind, &mut bytes)?))
    }

    /// The bytes of the secret, to keep it across restarts. Store them like a key.
    pub fn export(&self) -> Result<Vec<u8>> {
        Ok(lock(&self.0).export()?)
    }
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

/// SHA-384 of the identity key. Two people compare it over a channel the server does not control.
#[uniffi::export]
pub fn identity_fingerprint(id_public: Vec<u8>) -> Result<Vec<u8>> {
    Ok(bridge::identity_fingerprint(&id_public)?.to_vec())
}

/// Safety number of two identity keys: 60 digits, the same whichever key is `own`. Two people compare it
/// at a distance to detect a swapped key.
#[uniffi::export]
pub fn identity_safety_number(own: Vec<u8>, peer: Vec<u8>) -> Result<String> {
    Ok(bridge::identity_safety_number(&own, &peer)?)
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
    /// A, step 4. A message that fits the state uses the state up, also when its confirmation is wrong.
    pub fn finish(&self, resp_message: Vec<u8>) -> Result<AkeResult> {
        let (pair_key, pair_id, confirm_message) = lock(&self.0).finish(&resp_message)?;
        Ok(AkeResult {
            pair_key: secret(pair_key),
            pair_id: pair_id.to_vec(),
            confirm_message,
        })
    }

    /// B, step 5: returns the agreed key and the identifier of the pair. Uses the state up as `finish` does.
    pub fn confirm(&self, confirm_message: Vec<u8>) -> Result<Pair> {
        let (pair_key, pair_id) = lock(&self.0).confirm(&confirm_message)?;
        Ok(Pair {
            pair_key: secret(pair_key),
            pair_id: pair_id.to_vec(),
        })
    }
}

/// Starts one chain per direction and takes the pair key out of `pair_key`, which is used up. `pair_id`
/// has 16 bytes and comes from the key exchange. Both sides use the same `side_m`, at least 1000. The chains
/// give no message after `not_after_unix_s`, at most 30 days after `now_unix_s`. B sends at most one message
/// per grid every `min_interval_s` seconds, not 0. On an error the pair key stays in its object.
#[uniffi::export]
pub fn pet_chains(
    pair_key: Arc<Secret>,
    pair_id: Vec<u8>,
    side_m: u32,
    not_after_unix_s: u64,
    min_interval_s: u32,
    now_unix_s: u64,
) -> Result<Chains> {
    let (dir0, dir1) = bridge::pet_chains(
        &mut lock(&pair_key.0),
        &pair_id,
        side_m,
        not_after_unix_s,
        min_interval_s,
        now_unix_s,
    )?;
    Ok(Chains {
        dir0: Arc::new(Chain(Mutex::new(dir0))),
        dir1: Arc::new(Chain(Mutex::new(dir1))),
    })
}

#[uniffi::export]
impl Chain {
    /// Reads an exported chain.
    #[uniffi::constructor]
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Arc<Chain>> {
        Ok(Arc::new(Chain(Mutex::new(bridge::Chain::import(&bytes)?))))
    }

    /// Exports the chain so a device can keep it across restarts. Store the bytes like a key.
    pub fn export(&self) -> Result<Vec<u8>> {
        Ok(lock(&self.0).export()?)
    }

    /// Advances the chain to a larger counter and erases the old chain keys. A step to the current counter
    /// does nothing as long as that counter has not given its message.
    pub fn advance(&self, to_ctr: u64) -> Result<()> {
        Ok(lock(&self.0).advance(to_ctr)?)
    }

    /// B. Masks the own position, the chain computes its cell. `now_unix_s` is the clock of this device. The
    /// call moves the chain to the next counter and erases the chain key of this run, so the message cannot be
    /// created again: keep it until it is sent. `Expired` after the end of the chain, `TooSoon` within the
    /// minimum interval of the grid.
    pub fn responder_msg(
        &self,
        server_key: Arc<Secret>,
        grid: u8,
        lat: f64,
        lng: f64,
        now_unix_s: u64,
    ) -> Result<Vec<u8>> {
        Ok(lock(&self.0).responder_msg(&lock(&server_key.0), grid, lat, lng, now_unix_s)?)
    }

    /// A. Masks the own position. A counter gives one message: a second call at the same counter fails with
    /// `StaleCounter`. The chain stays at this counter until `finish` has read the answer. `Expired` after
    /// the end of the chain.
    pub fn initiator_msg(&self, grid: u8, lat: f64, lng: f64, now_unix_s: u64) -> Result<Vec<u8>> {
        Ok(lock(&self.0).initiator_msg(grid, lat, lng, now_unix_s)?)
    }

    /// A: true when both sides are in the same cell of this grid. A result moves the chain to the next
    /// counter and erases the chain key of this run.
    pub fn finish(&self, grid: u8, server_message: Vec<u8>) -> Result<bool> {
        Ok(lock(&self.0).finish(grid, &server_message)?)
    }
}

/// Server: keeps a message from B and returns the new state. `state` is empty before the first message.
/// `at_unix_s` is the server's clock.
#[uniffi::export]
pub fn pet_server_store(
    state: Vec<u8>,
    responder_message: Vec<u8>,
    at_unix_s: u64,
) -> Result<Vec<u8>> {
    Ok(bridge::pet_server_store(
        &state,
        &responder_message,
        at_unix_s,
    )?)
}

/// Server: answers a message from A. A message from B that arrived more than `max_age_s` seconds before
/// `at_unix_s` fails with `Expired`. Save the new state before the answer goes out, and only if the stored
/// state still has the revision of `state` (`pet_server_revision`).
#[uniffi::export]
pub fn pet_server_eval(
    server_key: Arc<Secret>,
    state: Vec<u8>,
    initiator_message: Vec<u8>,
    at_unix_s: u64,
    max_age_s: u32,
) -> Result<ServerAnswer> {
    let (message, state) = bridge::pet_server_eval(
        &lock(&server_key.0),
        &state,
        &initiator_message,
        at_unix_s,
        max_age_s,
    )?;
    Ok(ServerAnswer { message, state })
}

/// Server: number of changes of a state so far, 0 for an empty one. Store a new state only if the stored
/// one still has the revision the call started from.
#[uniffi::export]
pub fn pet_server_revision(state: Vec<u8>) -> Result<u64> {
    Ok(bridge::pet_server_revision(&state)?)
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
        assert_eq!(
            grid_snap(91.0, 0.0, 10_000),
            Err(ProximityError::InvalidCoordinate)
        );
        assert_eq!(grid_snap(48.2082, 16.3738, 10_000).unwrap(), "33UXP04");
    }
}
