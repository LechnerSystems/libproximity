// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Layer 3 and the release signature through the C ABI. Only with the Cargo feature `pairing`.

use core::ptr::null_mut;

use zeroize::Zeroizing;

use super::{Result, check, empty, fixed, take, take_text};
use crate::*;

/// `take` for a buffer that holds a secret. The copy is erased when it is dropped; a binding that must hand
/// out a plain copy makes it from this one at the last moment.
fn take_secret(buf: lp_buffer) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(take(buf))
}

pub use crate::lp_pet_config as PetConfig;
pub use crate::{
    LP_PEER_DIGITS as PEER_DIGITS, LP_PEER_PIN as PEER_PIN, LP_PEER_QR as PEER_QR,
    LP_PEER_UNVERIFIED as PEER_UNVERIFIED, LP_PURPOSE_PEER as PURPOSE_PEER,
    LP_PURPOSE_SERVER as PURPOSE_SERVER, LP_SECRET_IDENTITY as SECRET_IDENTITY,
    LP_SECRET_KEM as SECRET_KEM, LP_SECRET_KEY as SECRET_KEY,
    LP_SECRET_SERVER_EXCHANGE_KEY as SECRET_SERVER_EXCHANGE_KEY,
    LP_SECRET_SERVER_KEY as SECRET_SERVER_KEY,
};

/// A secret key that stays inside the library: an identity secret, the secret of a KEM key pair, a key from
/// a key exchange, or a server key. Erased when dropped.
pub struct Secret(*mut lp_secret);

// Reads go through `&self` and do not change the secret. Calls that change or empty it need `&mut`.
unsafe impl Send for Secret {}
unsafe impl Sync for Secret {}

impl Drop for Secret {
    fn drop(&mut self) {
        unsafe { lp_secret_free(self.0) }
    }
}

impl Secret {
    /// Loads an exported secret and overwrites `bytes` with zeros. `kind` is one of the `SECRET_` values.
    pub fn import(kind: u8, bytes: &mut [u8]) -> Result<Secret> {
        let mut secret = null_mut();
        let code = unsafe { lp_secret_import(kind, bytes.as_ptr(), bytes.len(), &mut secret) };
        bytes.zeroize();
        check(code)?;
        Ok(Secret(secret))
    }

    /// The pair key from another channel: 32 bytes that one side drew and sent. `drew_key` is `true` on that
    /// side, which takes the role of the initiator. Overwrites `bytes` with zeros.
    pub fn from_channel(bytes: &mut [u8], drew_key: bool) -> Result<Secret> {
        let mut secret = null_mut();
        let code = fixed::<32>(bytes)
            .map(|key| unsafe { lp_secret_from_channel(key, u8::from(drew_key), &mut secret) });
        bytes.zeroize();
        check(code?)?;
        Ok(Secret(secret))
    }

    /// The bytes of the secret, to keep it across restarts. Store them like a key. Erased when dropped.
    pub fn export(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = empty();
        check(unsafe { lp_secret_export(self.0, &mut out) })?;
        Ok(take_secret(out))
    }

    /// Server key: moves it to the UTC day of `now_unix_s`. `grace_s` is 0 on a client.
    pub fn advance_server_key(&mut self, now_unix_s: u64, grace_s: u32) -> Result<()> {
        check(unsafe { lp_pet_server_key_advance(self.0, now_unix_s, grace_s) })
    }

    /// Server key: UTC day of the current key.
    pub fn server_key_day(&self) -> Result<u32> {
        let mut day = 0;
        check(unsafe { lp_pet_server_key_day(self.0, &mut day) })?;
        Ok(day)
    }

    /// Server key: fingerprint of the identity key the exchange of purpose `Server` authenticated on the
    /// other side. On the server it names the account.
    pub fn server_key_peer(&self) -> Result<Vec<u8>> {
        let mut out = vec![0; 48];
        check(unsafe { lp_pet_server_key_peer(self.0, out.as_mut_ptr()) })?;
        Ok(out)
    }
}

/// Starts the server key from the key of an exchange of purpose `PURPOSE_SERVER` and takes that key out of
/// `k_c`. `day0` is the UTC day of the exchange. On an error `k_c` keeps the key.
pub fn pet_server_key(k_c: &mut Secret, day0: u32) -> Result<Secret> {
    let mut key = null_mut();
    check(unsafe { lp_pet_server_key_new(k_c.0, day0, &mut key) })?;
    Ok(Secret(key))
}

/// Returns the public identity key and the secret.
pub fn identity_generate() -> Result<(Vec<u8>, Secret)> {
    let (mut public, mut secret) = (empty(), null_mut());
    check(unsafe { lp_identity_generate(&mut public, &mut secret) })?;
    Ok((take(public), Secret(secret)))
}

pub fn identity_sign_bundle(
    id_secret: &Secret,
    bundle: &[u8],
    not_before_unix_s: u64,
    not_after_unix_s: u64,
) -> Result<Vec<u8>> {
    let mut out = empty();
    check(unsafe {
        lp_identity_sign_bundle(
            id_secret.0,
            bundle.as_ptr(),
            bundle.len(),
            not_before_unix_s,
            not_after_unix_s,
            &mut out,
        )
    })?;
    Ok(take(out))
}

pub fn identity_verify_bundle(
    id_public: &[u8],
    signed_bundle: &[u8],
    now_unix_s: u64,
) -> Result<()> {
    check(unsafe {
        lp_identity_verify_bundle(
            id_public.as_ptr(),
            id_public.len(),
            signed_bundle.as_ptr(),
            signed_bundle.len(),
            now_unix_s,
        )
    })
}

/// The id of a signed bundle: SHA-384 of the signed key without its signatures. Checks no signature.
pub fn identity_bundle_id(signed_bundle: &[u8]) -> Result<[u8; 48]> {
    let mut out = [0; 48];
    check(unsafe {
        lp_identity_bundle_id(
            signed_bundle.as_ptr(),
            signed_bundle.len(),
            out.as_mut_ptr(),
        )
    })?;
    Ok(out)
}

/// SHA-384 of the identity key: the content of its QR code.
pub fn identity_fingerprint(id_public: &[u8]) -> Result<[u8; 48]> {
    let mut out = [0; 48];
    check(unsafe {
        lp_identity_fingerprint(id_public.as_ptr(), id_public.len(), out.as_mut_ptr())
    })?;
    Ok(out)
}

/// Safety number of two identity keys: 60 digits, the same whichever key is `own`. For display only.
pub fn identity_safety_number(own: &[u8], peer: &[u8]) -> Result<String> {
    let mut out = empty();
    check(unsafe {
        lp_identity_safety_number(own.as_ptr(), own.len(), peer.as_ptr(), peer.len(), &mut out)
    })?;
    Ok(take_text(out))
}

/// The 30-digit block of the own identity key, which the peer types in.
pub fn identity_own_digits(own: &[u8]) -> Result<String> {
    let mut out = empty();
    check(unsafe { lp_identity_own_digits(own.as_ptr(), own.len(), &mut out) })?;
    Ok(take_text(out))
}

/// Checks a peer's identity key against the pinned fingerprint (48 bytes) and returns the fingerprint to
/// store. Without a pin the key is pinned now. `KeyChanged` (14) if the key differs.
pub fn identity_check_pin(pinned: Option<&[u8]>, peer: &[u8]) -> Result<[u8; 48]> {
    let pinned = pinned.map(fixed::<48>).transpose()?;
    let mut out = [0; 48];
    check(unsafe {
        lp_identity_check_pin(
            u8::from(pinned.is_some()),
            pinned.unwrap_or(core::ptr::null()),
            peer.as_ptr(),
            peer.len(),
            out.as_mut_ptr(),
        )
    })?;
    Ok(out)
}

/// Returns the public bundle and the secret.
pub fn kem_keypair() -> Result<(Vec<u8>, Secret)> {
    let (mut public, mut secret) = (empty(), null_mut());
    check(unsafe { lp_kem_keypair(&mut public, &mut secret) })?;
    Ok((take(public), Secret(secret)))
}

/// State of a running key exchange.
pub struct AkeState(*mut lp_ake_state);

// The state is only reached through `&mut self`, and the library keeps no thread-bound data in it.
unsafe impl Send for AkeState {}

impl Drop for AkeState {
    fn drop(&mut self) {
        unsafe { lp_ake_state_free(self.0) }
    }
}

/// The purpose of the exchange (`PURPOSE_PEER` or `PURPOSE_SERVER`), the own KEM secret, signed bundle and
/// identity key, then the peer: how its key was checked (`PEER_UNVERIFIED`, `PEER_QR` or `PEER_DIGITS`),
/// its identity key, the proof (empty, the scanned fingerprint, or the typed digits as UTF-8) and its signed
/// bundle.
pub struct AkeParties<'a> {
    pub purpose: u8,
    pub own_secret: &'a Secret,
    pub own_signed: &'a [u8],
    pub own_id: &'a [u8],
    pub peer_kind: u8,
    pub peer_id: &'a [u8],
    pub peer_proof: &'a [u8],
    pub peer_signed: &'a [u8],
}

/// A, step 2: returns the state and the first message.
pub fn ake_start(p: &AkeParties, now_unix_s: u64) -> Result<(AkeState, Vec<u8>)> {
    let (mut state, mut msg) = (null_mut(), empty());
    check(unsafe {
        lp_ake_start(
            p.purpose,
            p.own_secret.0,
            p.own_signed.as_ptr(),
            p.own_signed.len(),
            p.own_id.as_ptr(),
            p.own_id.len(),
            p.peer_kind,
            p.peer_id.as_ptr(),
            p.peer_id.len(),
            p.peer_proof.as_ptr(),
            p.peer_proof.len(),
            p.peer_signed.as_ptr(),
            p.peer_signed.len(),
            now_unix_s,
            &mut state,
            &mut msg,
        )
    })?;
    Ok((AkeState(state), take(msg)))
}

/// B, step 3: returns the state and the second message.
pub fn ake_respond(
    p: &AkeParties,
    init_msg: &[u8],
    now_unix_s: u64,
) -> Result<(AkeState, Vec<u8>)> {
    let (mut state, mut msg) = (null_mut(), empty());
    check(unsafe {
        lp_ake_respond(
            p.purpose,
            p.own_secret.0,
            p.own_signed.as_ptr(),
            p.own_signed.len(),
            p.own_id.as_ptr(),
            p.own_id.len(),
            p.peer_kind,
            p.peer_id.as_ptr(),
            p.peer_id.len(),
            p.peer_proof.as_ptr(),
            p.peer_proof.len(),
            p.peer_signed.as_ptr(),
            p.peer_signed.len(),
            init_msg.as_ptr(),
            init_msg.len(),
            now_unix_s,
            &mut state,
            &mut msg,
        )
    })?;
    Ok((AkeState(state), take(msg)))
}

impl AkeState {
    /// A, steps 4 to 6: returns the agreed key, the identifier of the pair and the confirmation message.
    /// A message that fits the state uses the state up, also when its confirmation is wrong.
    pub fn finish(&mut self, resp_msg: &[u8]) -> Result<(Secret, [u8; 16], Vec<u8>)> {
        let (mut key, mut pair_id, mut confirm) = (null_mut(), [0; 16], empty());
        check(unsafe {
            lp_ake_finish(
                self.0,
                resp_msg.as_ptr(),
                resp_msg.len(),
                &mut key,
                pair_id.as_mut_ptr(),
                &mut confirm,
            )
        })?;
        Ok((Secret(key), pair_id, take(confirm)))
    }

    /// B, end of step 6: returns the agreed key and the identifier of the pair. Uses the state up as `finish` does.
    pub fn confirm(&mut self, confirm_msg: &[u8]) -> Result<(Secret, [u8; 16])> {
        let (mut key, mut pair_id) = (null_mut(), [0; 16]);
        check(unsafe {
            lp_ake_confirm(
                self.0,
                confirm_msg.as_ptr(),
                confirm_msg.len(),
                &mut key,
                pair_id.as_mut_ptr(),
            )
        })?;
        Ok((Secret(key), pair_id))
    }
}

/// `K`, the largest number of candidate cells of the settings. `canaries = K` is recommended.
pub fn pet_max_candidates(config: &PetConfig) -> Result<u8> {
    let mut k = 0;
    check(unsafe { lp_pet_max_candidates(config, &mut k) })?;
    Ok(k)
}

/// Starts the chain in which this side responds and the one in which it asks, and takes the pair key out of
/// `k_ab`, which is used up. `pair_id` has 16 bytes and comes from the key exchange. `previous` is the old
/// responding chain after a new key exchange of the pair; on success it is used up and gives `Expired`
/// from then on. On an error `k_ab` keeps the key and `previous` stays as it was.
pub fn pet_chains(
    k_ab: &mut Secret,
    pair_id: &[u8],
    config: &PetConfig,
    now_unix_s: u64,
    previous: Option<&mut Chain>,
) -> Result<(Chain, Chain)> {
    let (mut respond, mut ask) = (null_mut(), null_mut());
    check(unsafe {
        lp_pet_chains(
            k_ab.0,
            fixed::<16>(pair_id)?,
            config,
            now_unix_s,
            previous.map_or(null_mut(), |c| c.0),
            &mut respond,
            &mut ask,
        )
    })?;
    Ok((Chain(respond), Chain(ask)))
}

/// Chain key of one direction.
pub struct Chain(*mut lp_chain);

// As for `AkeState`: changes need `&mut self`, reads do not change the chain. A batch or a result changes it.
unsafe impl Send for Chain {}
unsafe impl Sync for Chain {}

impl Drop for Chain {
    fn drop(&mut self) {
        unsafe { lp_pet_chain_free(self.0) }
    }
}

/// What a chain reports about itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainStatus {
    pub counter: u64,
    pub direction: u8,
    pub not_after_unix_s: u64,
    /// Entries `K + C` of a batch.
    pub entries: u8,
    /// The key exchange ran with a peer verified by QR code or digits.
    pub peer_verified: bool,
    /// A canary failed. Every later call fails with `RunTampered`.
    pub tampered: bool,
}

impl Chain {
    pub fn import(bytes: &[u8]) -> Result<Chain> {
        let mut chain = null_mut();
        check(unsafe { lp_pet_chain_import(bytes.as_ptr(), bytes.len(), &mut chain) })?;
        Ok(Chain(chain))
    }

    /// Holds the chain key and B's last cell. Erased when dropped.
    pub fn export(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = empty();
        check(unsafe { lp_pet_chain_export(self.0, &mut out) })?;
        Ok(take_secret(out))
    }

    pub fn advance(&mut self, to_ctr: u64) -> Result<()> {
        check(unsafe { lp_pet_chain_advance(self.0, to_ctr) })
    }

    pub fn status(&self) -> Result<ChainStatus> {
        let mut s = ChainStatus {
            counter: 0,
            direction: 0,
            not_after_unix_s: 0,
            entries: 0,
            peer_verified: false,
            tampered: false,
        };
        check(unsafe {
            lp_pet_chain_status(
                self.0,
                &mut s.counter,
                &mut s.direction,
                &mut s.not_after_unix_s,
                &mut s.entries,
                &mut s.peer_verified,
                &mut s.tampered,
            )
        })?;
        Ok(s)
    }

    /// B. `server_key` is B's server key of today, `position` the own latitude and longitude or `None`.
    /// The call moves the chain to the next counter, so the batch cannot be created again.
    pub fn responder_batch(
        &mut self,
        server_key: &Secret,
        position: Option<(f64, f64)>,
        now_unix_s: u64,
    ) -> Result<Vec<u8>> {
        let (lat, lng) = position.unwrap_or_default();
        let mut out = empty();
        check(unsafe {
            lp_pet_responder_batch(
                self.0,
                server_key.0,
                u8::from(position.is_some()),
                lat,
                lng,
                now_unix_s,
                &mut out,
            )
        })?;
        Ok(take(out))
    }

    /// A. Advance to B's counter first. A counter gives one batch.
    pub fn initiator_batch(
        &mut self,
        server_key: &Secret,
        position: Option<(f64, f64)>,
        now_unix_s: u64,
    ) -> Result<Vec<u8>> {
        let (lat, lng) = position.unwrap_or_default();
        let mut out = empty();
        check(unsafe {
            lp_pet_initiator_batch(
                self.0,
                server_key.0,
                u8::from(position.is_some()),
                lat,
                lng,
                now_unix_s,
                &mut out,
            )
        })?;
        Ok(take(out))
    }

    /// A: true if one of A's candidate cells equals B's cell. `RunTampered` (16) if a canary failed.
    pub fn finish(&mut self, server_batch: &[u8]) -> Result<bool> {
        let mut close = false;
        check(unsafe {
            lp_pet_finish(
                self.0,
                server_batch.as_ptr(),
                server_batch.len(),
                &mut close,
            )
        })?;
        Ok(close)
    }
}

/// Both chains of one pair and the device's server key, on the fixed schedule of `pet::client`. Erased when
/// dropped.
pub struct Client(*mut lp_client);

// As for `Chain`: a tick, an answer and a renewal need `&mut self`, reads do not change the client.
unsafe impl Send for Client {}
unsafe impl Sync for Client {}

impl Drop for Client {
    fn drop(&mut self) {
        unsafe { lp_pet_client_free(self.0) }
    }
}

/// The two batches of one slot. Send both, every slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outgoing {
    /// The batch in which this device responds.
    pub responder: Vec<u8>,
    /// The batch in which this device asks.
    pub initiator: Vec<u8>,
    /// The position had more candidate cells than `K`: `initiator` cannot match, but is sent all the same.
    pub candidates_dropped: bool,
}

impl Client {
    /// Takes the two chains of `pet_chains`, in its order, and a copy of the server key. On success both
    /// chains are used up; on an error they stay as they were.
    pub fn new(respond: &mut Chain, ask: &mut Chain, server_key: &Secret) -> Result<Client> {
        let mut client = null_mut();
        check(unsafe { lp_pet_client_new(respond.0, ask.0, server_key.0, &mut client) })?;
        Ok(Client(client))
    }

    pub fn import(bytes: &[u8]) -> Result<Client> {
        let mut client = null_mut();
        check(unsafe { lp_pet_client_import(bytes.as_ptr(), bytes.len(), &mut client) })?;
        Ok(Client(client))
    }

    /// Store it like a key, on the device only. Erased when dropped.
    pub fn export(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = empty();
        check(unsafe { lp_pet_client_export(self.0, &mut out) })?;
        Ok(take_secret(out))
    }

    /// The batches of the slot of `now_unix_s`. `position` is the own latitude and longitude or `None`.
    pub fn tick(&mut self, position: Option<(f64, f64)>, now_unix_s: u64) -> Result<Outgoing> {
        let (lat, lng) = position.unwrap_or_default();
        let (mut responder, mut initiator, mut dropped) = (empty(), empty(), false);
        check(unsafe {
            lp_pet_client_tick(
                self.0,
                u8::from(position.is_some()),
                lat,
                lng,
                now_unix_s,
                &mut responder,
                &mut initiator,
                &mut dropped,
            )
        })?;
        Ok(Outgoing {
            responder: take(responder),
            initiator: take(initiator),
            candidates_dropped: dropped,
        })
    }

    /// Reads the server's answer: true if the two are close. Keep the result on the device.
    pub fn process(&mut self, server_batch: &[u8]) -> Result<bool> {
        let mut close = false;
        check(unsafe {
            lp_pet_client_process(
                self.0,
                server_batch.as_ptr(),
                server_batch.len(),
                &mut close,
            )
        })?;
        Ok(close)
    }

    /// Earliest Unix time of the next tick.
    pub fn next_tick_unix_s(&self) -> Result<u64> {
        let mut next = 0;
        check(unsafe { lp_pet_client_next_tick(self.0, &mut next) })?;
        Ok(next)
    }

    /// A canary failed. The pair needs a new key exchange.
    pub fn tampered(&self) -> Result<bool> {
        let mut tampered = false;
        check(unsafe { lp_pet_client_tampered(self.0, &mut tampered) })?;
        Ok(tampered)
    }

    /// The client after a new key exchange. Takes the pair key out of `k_ab`. On success this client is used
    /// up; on an error it and `k_ab` stay as they were.
    pub fn renew(
        &mut self,
        k_ab: &mut Secret,
        pair_id: &[u8],
        config: &PetConfig,
        now_unix_s: u64,
    ) -> Result<Client> {
        let mut client = null_mut();
        check(unsafe {
            lp_pet_client_renew(
                self.0,
                k_ab.0,
                fixed::<16>(pair_id)?,
                config,
                now_unix_s,
                &mut client,
            )
        })?;
        Ok(Client(client))
    }
}

/// Server: returns the new state. `b_key` is the server key of B's account, `at_unix_s` the server's clock.
pub fn pet_server_store(
    b_key: &Secret,
    state: &[u8],
    b_batch: &[u8],
    at_unix_s: u64,
) -> Result<Vec<u8>> {
    let mut out = empty();
    check(unsafe {
        lp_pet_server_store(
            b_key.0,
            state.as_ptr(),
            state.len(),
            b_batch.as_ptr(),
            b_batch.len(),
            at_unix_s,
            &mut out,
        )
    })?;
    Ok(take(out))
}

/// Server: returns the answer for A and the new state. `a_key` is the server key of A's account. A batch
/// from B that arrived more than `max_age_s` seconds before `at_unix_s` gives `Expired`.
pub fn pet_server_eval(
    a_key: &Secret,
    state: &[u8],
    a_batch: &[u8],
    at_unix_s: u64,
    max_age_s: u32,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let (mut answer, mut out) = (empty(), empty());
    check(unsafe {
        lp_pet_server_eval(
            a_key.0,
            state.as_ptr(),
            state.len(),
            a_batch.as_ptr(),
            a_batch.len(),
            at_unix_s,
            max_age_s,
            &mut answer,
            &mut out,
        )
    })?;
    Ok((take(answer), take(out)))
}

/// Server: number of changes of a state so far.
pub fn pet_server_revision(state: &[u8]) -> Result<u64> {
    let mut revision = 0;
    check(unsafe { lp_pet_server_revision(state.as_ptr(), state.len(), &mut revision) })?;
    Ok(revision)
}

/// Server: the counters of the batches from B that A can still answer.
pub fn pet_server_pending(state: &[u8]) -> Result<Vec<u64>> {
    let mut out = empty();
    check(unsafe { lp_pet_server_pending(state.as_ptr(), state.len(), &mut out) })?;
    Ok(take(out)
        .as_chunks::<8>()
        .0
        .iter()
        .map(|&c| u64::from_be_bytes(c))
        .collect())
}

/// Client: the registration after a key exchange of purpose `PURPOSE_PEER`.
pub fn pet_registration(
    server_key: &Secret,
    initiator_id: &[u8],
    responder_id: &[u8],
    init_msg: &[u8],
    resp_msg: &[u8],
) -> Result<Vec<u8>> {
    let mut out = empty();
    check(unsafe {
        lp_pet_registration(
            server_key.0,
            initiator_id.as_ptr(),
            initiator_id.len(),
            responder_id.as_ptr(),
            responder_id.len(),
            init_msg.as_ptr(),
            init_msg.len(),
            resp_msg.as_ptr(),
            resp_msg.len(),
            &mut out,
        )
    })?;
    Ok(take(out))
}

/// Client: the claim of a pair whose key came over an existing channel. The role of `k_ab` puts `own_id` and
/// `peer_id` in order; the key stays in its handle.
pub fn pet_claim(
    server_key: &Secret,
    own_id: &[u8],
    peer_id: &[u8],
    k_ab: &Secret,
    pair_id: &[u8],
) -> Result<Vec<u8>> {
    let mut out = empty();
    check(unsafe {
        lp_pet_claim(
            server_key.0,
            own_id.as_ptr(),
            own_id.len(),
            peer_id.as_ptr(),
            peer_id.len(),
            k_ab.0,
            fixed::<16>(pair_id)?,
            &mut out,
        )
    })?;
    Ok(take(out))
}

/// Server: the `pair_id` of a registration.
pub fn pet_registration_pair_id(registration: &[u8]) -> Result<[u8; 16]> {
    let mut out = [0; 16];
    check(unsafe {
        lp_pet_registration_pair_id(registration.as_ptr(), registration.len(), out.as_mut_ptr())
    })?;
    Ok(out)
}

/// Server: the `pair_id` of a claim.
pub fn pet_claim_pair_id(claim: &[u8]) -> Result<[u8; 16]> {
    let mut out = [0; 16];
    check(unsafe { lp_pet_claim_pair_id(claim.as_ptr(), claim.len(), out.as_mut_ptr()) })?;
    Ok(out)
}

/// A pair bound to two identities, given by the fingerprints of their identity keys. In direction 0 the
/// initiator responds, in direction 1 the responder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairBinding {
    pub pair_id: [u8; 16],
    pub initiator: [u8; 48],
    pub responder: [u8; 48],
}

type Register = unsafe extern "C" fn(
    *const lp_secret,
    *const u8,
    usize,
    u64,
    u8,
    *const u8,
    usize,
    *const u8,
    u8,
    *mut bool,
    *mut u8,
    *mut u8,
    *mut u8,
) -> i32;

fn bind(
    register: Register,
    server_key: &Secret,
    message: &[u8],
    at_unix_s: u64,
    earlier: Option<(&[u8], &[u8])>,
    already_bound: bool,
) -> Result<Option<PairBinding>> {
    let (earlier_msg, earlier_sender) = match earlier {
        Some((m, sender)) => (m, fixed::<48>(sender)?),
        None => (&[][..], core::ptr::null()),
    };
    let mut bound = false;
    let mut b = PairBinding {
        pair_id: [0; 16],
        initiator: [0; 48],
        responder: [0; 48],
    };
    check(unsafe {
        register(
            server_key.0,
            message.as_ptr(),
            message.len(),
            at_unix_s,
            u8::from(earlier.is_some()),
            earlier_msg.as_ptr(),
            earlier_msg.len(),
            earlier_sender,
            u8::from(already_bound),
            &mut bound,
            b.pair_id.as_mut_ptr(),
            b.initiator.as_mut_ptr(),
            b.responder.as_mut_ptr(),
        )
    })?;
    Ok(bound.then_some(b))
}

/// Server: handles a registration from the account whose server key is `server_key`; the sender is the
/// identity its exchange with the server authenticated (`Secret::server_key_peer`). `earlier` is the stored
/// registration of the same `pair_id` and the 48-byte fingerprint of its sender. Returns the binding once two
/// different named identities sent the same registration.
pub fn pet_server_register(
    server_key: &Secret,
    registration: &[u8],
    at_unix_s: u64,
    earlier: Option<(&[u8], &[u8])>,
    already_bound: bool,
) -> Result<Option<PairBinding>> {
    bind(
        lp_pet_server_register,
        server_key,
        registration,
        at_unix_s,
        earlier,
        already_bound,
    )
}

/// Server: `pet_server_register` for a claim.
pub fn pet_server_claim(
    server_key: &Secret,
    claim: &[u8],
    at_unix_s: u64,
    earlier: Option<(&[u8], &[u8])>,
    already_bound: bool,
) -> Result<Option<PairBinding>> {
    bind(
        lp_pet_server_claim,
        server_key,
        claim,
        at_unix_s,
        earlier,
        already_bound,
    )
}

pub fn release_verify(checksums: &[u8], signature: &[u8], release_key: &[u8]) -> Result<()> {
    check(unsafe {
        lp_release_verify(
            checksums.as_ptr(),
            checksums.len(),
            signature.as_ptr(),
            signature.len(),
            release_key.as_ptr(),
            release_key.len(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::super::error_name;
    use super::*;

    const NOW: u64 = 1_700_000_000;
    const DAY: u32 = (NOW / 86_400) as u32;
    const HERE: (f64, f64) = (48.2082, 16.3738);
    const GRAZ: (f64, f64) = (47.0707, 15.4395);

    /// The settings of the example. `canaries` is set to `K` by `config`.
    fn config() -> PetConfig {
        let mut c = PetConfig {
            side_m: 4000,
            radius_m: 1000,
            margin_m: 500,
            slot_s: 60,
            canaries: 0,
            not_after_unix_s: NOW + 86_400,
            min_interval_s: 300,
            // The keys of this test are loaded from bytes and therefore unverified.
            allow_unverified: 1,
        };
        c.canaries = pet_max_candidates(&c).unwrap();
        c
    }

    /// The export of a key: version 4, type 0x19, purpose, unverified, the initiator's role, the key filled
    /// with `byte`, and for a `Server` key (purpose 2) the fingerprint of its peer, here `0x5a` bytes.
    fn key_export(purpose: u8, byte: u8) -> Zeroizing<Vec<u8>> {
        let mut out = vec![byte; 37];
        out[..5].copy_from_slice(&[4, 0x19, purpose, 0, 1]);
        if purpose == 2 {
            out.extend([0x5a; 48]);
        }
        Zeroizing::new(out)
    }

    /// The exports of secrets reach the bindings in memory that is erased when dropped.
    #[test]
    fn exports_of_secrets_are_erased_on_drop() {
        let _: fn(&Secret) -> Result<Zeroizing<Vec<u8>>> = Secret::export;
        let _: fn(&Chain) -> Result<Zeroizing<Vec<u8>>> = Chain::export;
        let _: fn(&Client) -> Result<Zeroizing<Vec<u8>>> = Client::export;
    }

    /// The server key from `k_C` filled with `byte`, bound to the identity with the fingerprint `peer`.
    fn bound_key(byte: u8, peer: &[u8; 48]) -> Secret {
        let mut export = key_export(2, byte);
        export[37..].copy_from_slice(peer);
        let mut k_c = Secret::import(SECRET_SERVER_EXCHANGE_KEY, &mut export).unwrap();
        pet_server_key(&mut k_c, DAY).unwrap()
    }

    fn server_key(byte: u8) -> Secret {
        bound_key(byte, &[0x5a; 48])
    }

    /// The handles, buffers and error paths of layer 3 and one run of the equality test, without key
    /// generation, signatures or the key exchange, so that Miri can check the unsafe code quickly. Both sides
    /// load the same pair key, which a real pair gets from the key exchange.
    #[test]
    fn layer_3_handles_and_errors_through_the_c_abi() {
        // A key from another channel is copied in, the caller's bytes are wiped, and the export gives the
        // key with its role back.
        let mut bytes = [5u8; 32];
        let mut k_ab = Secret::from_channel(&mut bytes, true).unwrap();
        assert_eq!(bytes, [0; 32]);
        assert_eq!(Secret::from_channel(&mut [5; 31], true).err(), Some(3));
        assert_eq!(k_ab.export().unwrap(), key_export(1, 5));
        let mut again = k_ab.export().unwrap();
        assert_eq!(
            Secret::import(SECRET_KEY, &mut again)
                .unwrap()
                .export()
                .unwrap(),
            key_export(1, 5)
        );
        // The kind must name the purpose of the export, and k_C has no raw form.
        assert_eq!(
            Secret::import(SECRET_SERVER_EXCHANGE_KEY, &mut key_export(1, 5)).err(),
            Some(5)
        );
        assert_eq!(
            Secret::import(SECRET_KEY, &mut key_export(2, 5)).err(),
            Some(5)
        );
        assert!(Secret::import(SECRET_SERVER_EXCHANGE_KEY, &mut [5; 32]).is_err());
        // Raw bytes are no export, and an export without the role (version 2) is no longer read.
        assert_eq!(Secret::import(SECRET_KEY, &mut [5; 32]).err(), Some(4));
        let mut old = key_export(1, 5);
        old[0] = 3;
        assert_eq!(Secret::import(SECRET_KEY, &mut old).err(), Some(4));
        let mut role = key_export(1, 5);
        role[4] = 2;
        assert_eq!(Secret::import(SECRET_KEY, &mut role).err(), Some(3));
        assert_eq!(Secret::import(6, &mut [0; 32]).err(), Some(2));
        assert_eq!(Secret::import(SECRET_KEY, &mut [0; 31]).err(), Some(4));
        assert_eq!(Secret::import(SECRET_KEY, &mut [4; 36]).err(), Some(3));
        assert_eq!(Secret::import(SECRET_IDENTITY, &mut []).err(), Some(3));
        assert_eq!(
            Secret::import(SECRET_SERVER_KEY, &mut [0; 87]).err(),
            Some(4)
        );

        // A key keeps its purpose: the server key refuses a pair key and the chains refuse k_C, and both
        // leave the key in its handle.
        let mut wrong = Secret::from_channel(&mut [7; 32], true).unwrap();
        assert_eq!(pet_server_key(&mut wrong, DAY).err(), Some(2));
        assert_eq!(wrong.export().unwrap(), key_export(1, 7));
        let mut wrong = Secret::import(SECRET_SERVER_EXCHANGE_KEY, &mut key_export(2, 5)).unwrap();
        assert_eq!(
            pet_chains(&mut wrong, &[0; 16], &config(), NOW, None).err(),
            Some(2)
        );
        assert_eq!(wrong.export().unwrap(), key_export(2, 5));

        // The server key takes the key out of its handle and survives an export.
        let mut k_c = Secret::import(SECRET_SERVER_EXCHANGE_KEY, &mut key_export(2, 7)).unwrap();
        let mut a_srv = pet_server_key(&mut k_c, DAY).unwrap();
        assert_eq!(k_c.export().err(), Some(3));
        assert_eq!(pet_server_key(&mut k_c, DAY).err(), Some(3));
        assert_eq!(pet_server_key(&mut a_srv, DAY).err(), Some(5));
        assert_eq!(a_srv.server_key_day(), Ok(DAY));
        assert_eq!(k_ab.server_key_day().err(), Some(5));
        assert_eq!(a_srv.advance_server_key(NOW, 3601).err(), Some(2));
        assert_eq!(a_srv.server_key_peer(), Ok(vec![0x5a; 48]));
        let mut exported = a_srv.export().unwrap();
        let a_srv = Secret::import(SECRET_SERVER_KEY, &mut exported).unwrap();
        let b_srv = server_key(8);

        // Chains that cannot start leave the key in its handle. Chains that start take it out.
        let config = config();
        let k = config.canaries;
        assert!(k > 0);
        assert_eq!(
            pet_chains(&mut k_ab, &[0; 15], &config, NOW, None).err(),
            Some(3)
        );
        for bad in [
            PetConfig {
                side_m: 999,
                ..config
            },
            PetConfig {
                min_interval_s: 0,
                ..config
            },
            PetConfig {
                min_interval_s: 299,
                ..config
            },
            PetConfig {
                not_after_unix_s: NOW,
                ..config
            },
            PetConfig {
                canaries: 17,
                ..config
            },
            PetConfig {
                canaries: 0,
                ..config
            },
            // The key is unverified, and allow_unverified takes only 0 and 1.
            PetConfig {
                allow_unverified: 0,
                ..config
            },
            PetConfig {
                allow_unverified: 2,
                ..config
            },
        ] {
            assert_eq!(
                pet_chains(&mut k_ab, &[9; 16], &bad, NOW, None).err(),
                Some(2)
            );
        }
        assert_eq!(k_ab.export().unwrap(), key_export(1, 5));
        let (mut b_chain, _) = pet_chains(&mut k_ab, &[9; 16], &config, NOW, None).unwrap();
        assert_eq!(k_ab.export().err(), Some(3));
        // The side that received the key asks in direction 0, in which the other side responds.
        let (_, mut a_chain) = pet_chains(
            &mut Secret::from_channel(&mut [5; 32], false).unwrap(),
            &[9; 16],
            &config,
            NOW,
            None,
        )
        .unwrap();
        assert_eq!(
            a_chain.status(),
            Ok(ChainStatus {
                counter: 0,
                direction: 0,
                not_after_unix_s: NOW + 86_400,
                entries: 2 * k,
                // A loaded key carries no verification.
                peer_verified: false,
                tampered: false,
            })
        );
        b_chain.advance(1).unwrap();
        a_chain.advance(1).unwrap();
        assert_eq!(a_chain.advance(0), Err(8));

        // The checks of a batch run before it uses up the counter.
        let before = b_chain.export().unwrap();
        let t = NOW + 60;
        assert_eq!(
            b_chain.responder_batch(&b_srv, Some((91.0, 0.0)), t).err(),
            Some(1)
        );
        assert_eq!(
            b_chain
                .responder_batch(&b_srv, Some(HERE), NOW + 86_401)
                .err(),
            Some(11)
        );
        assert_eq!(
            b_chain
                .responder_batch(&b_srv, Some(HERE), t + 86_400)
                .err(),
            Some(11)
        );
        assert_eq!(
            b_chain.responder_batch(&a_chain_key(), Some(HERE), t).err(),
            Some(5)
        );
        assert_eq!(b_chain.export().unwrap(), before);

        // One run: B close to A. A tag that does not match is refused.
        let from_b = b_chain.responder_batch(&b_srv, Some(HERE), t).unwrap();
        let mut forged = from_b.clone();
        *forged.last_mut().unwrap() ^= 1;
        assert_eq!(pet_server_store(&b_srv, &[], &forged, t).err(), Some(15));
        assert_eq!(error_name(15), "AuthFailed");
        assert_eq!(pet_server_store(&a_srv, &[], &from_b, t).err(), Some(15));
        let state = pet_server_store(&b_srv, &[], &from_b, t).unwrap();
        assert_eq!(pet_server_pending(&state), Ok(vec![1]));
        assert_eq!(pet_server_revision(&state), Ok(1));
        assert_eq!(
            b_chain.responder_batch(&b_srv, Some(HERE), t + 59).err(),
            Some(13)
        );
        let from_a = a_chain.initiator_batch(&a_srv, Some(HERE), t).unwrap();
        assert_eq!(
            a_chain.initiator_batch(&a_srv, Some(HERE), t).err(),
            Some(8)
        );
        let (answer, state) = pet_server_eval(&a_srv, &state, &from_a, t + 1, 600).unwrap();
        assert_eq!(pet_server_pending(&state), Ok(vec![]));
        assert_eq!(pet_server_revision(&state), Ok(2));
        assert_eq!(a_chain.finish(&answer), Ok(true));

        // New chains after a new key exchange take over the time of B's last batch from the old one, which
        // is used up. A copy of B's chain stands in for it, so the run below can go on.
        let mut old = Chain::import(&b_chain.export().unwrap()).unwrap();
        let (mut renewed, _) = pet_chains(
            &mut Secret::from_channel(&mut [6; 32], true).unwrap(),
            &[9; 16],
            &config,
            NOW,
            Some(&mut old),
        )
        .unwrap();
        renewed.advance(1).unwrap();
        assert_eq!(
            renewed.responder_batch(&b_srv, Some(HERE), t + 1).err(),
            Some(13)
        );
        old.advance(2).unwrap();
        assert_eq!(
            old.responder_batch(&b_srv, Some(HERE), t + 300).err(),
            Some(11)
        );

        // A second run without a position for A. The server changes every entry of its answer, so the
        // canaries fail: the chain refuses every later call.
        let from_b = b_chain
            .responder_batch(&b_srv, Some(HERE), t + 300)
            .unwrap();
        let state = pet_server_store(&b_srv, &state, &from_b, t + 300).unwrap();
        a_chain.advance(2).unwrap();
        let from_a = a_chain.initiator_batch(&a_srv, None, t + 300).unwrap();
        let (mut answer, _) = pet_server_eval(&a_srv, &state, &from_a, t + 300, 600).unwrap();
        // The values start after version, type, pair, direction, counter and n: 28 bytes, 5 bytes each.
        for value in answer[28..].as_chunks_mut::<5>().0 {
            value[4] ^= 1;
        }
        let saved = a_chain.export().unwrap();
        assert_eq!(a_chain.finish(&answer), Err(16));
        assert_eq!(error_name(16), "RunTampered");
        assert!(a_chain.status().unwrap().tampered);
        assert_eq!(a_chain.advance(3), Err(16));
        let mut tampered = Chain::import(&a_chain.export().unwrap()).unwrap();
        assert_eq!(tampered.advance(3), Err(16));
        // The chain before the answer still reads the true answer: no match without a position.
        let (answer, _) = pet_server_eval(&a_srv, &state, &from_a, t + 300, 600).unwrap();
        assert_eq!(Chain::import(&saved).unwrap().finish(&answer), Ok(false));
        assert_eq!(Chain::import(&saved[..saved.len() - 1]).err(), Some(3));
        assert_eq!(Chain::import(&[]).err(), Some(3));

        // Messages, states and keys that cannot be read are refused with an error code.
        assert_eq!(pet_server_revision(&[]), Ok(0));
        assert_eq!(pet_server_pending(&[]), Ok(vec![]));
        for garbage in [&[][..], &[1], &[1, 1, 1], &[0; 64]] {
            assert!(identity_fingerprint(garbage).is_err());
            assert!(identity_safety_number(garbage, garbage).is_err());
            assert!(identity_own_digits(garbage).is_err());
            assert!(identity_check_pin(None, garbage).is_err());
            assert!(identity_verify_bundle(garbage, garbage, 0).is_err());
            assert!(pet_server_revision(garbage).is_err() || garbage.is_empty());
            assert!(pet_server_store(&b_srv, &[], garbage, t).is_err());
            assert!(pet_server_eval(&a_srv, &[], garbage, t, 600).is_err());
            assert!(tampered.finish(garbage).is_err());
            assert!(pet_registration_pair_id(garbage).is_err());
            assert!(pet_claim_pair_id(garbage).is_err());
            assert!(pet_registration(&a_srv, garbage, garbage, garbage, garbage).is_err());
            assert!(pet_claim(&a_srv, garbage, garbage, &a_chain_key(), &[1; 16]).is_err());
            assert!(pet_server_register(&a_srv, garbage, t, None, false).is_err());
            assert!(pet_server_claim(&a_srv, garbage, t, Some((garbage, garbage)), false).is_err());
            assert!(release_verify(b"checksums", garbage, garbage).is_err());
        }
        assert_eq!(identity_check_pin(Some(&[0; 47]), &[]), Err(3));
    }

    /// The client handle through the C ABI, without the cryptography of the key exchange, so Miri covers its
    /// unsafe code: two devices on the schedule, an answer, export and import, a renewal and the errors.
    #[test]
    fn the_client_through_the_c_abi() {
        assert_eq!(super::super::abi_version(), Ok(LP_ABI_VERSION));
        // Chains that end 30 days ahead start their counters at the current slot. An earlier end would make
        // the first tick skip thousands of chain steps, which Miri takes hours over.
        let config = PetConfig {
            not_after_unix_s: NOW + 30 * 86_400,
            ..config()
        };
        let start = |drew| {
            pet_chains(
                &mut Secret::from_channel(&mut [5; 32], drew).unwrap(),
                &[9; 16],
                &config,
                NOW,
                None,
            )
            .unwrap()
        };
        // x drew the key: it responds in direction 0 and asks in direction 1.
        let (x_key, y_key) = (server_key(8), server_key(9));
        let (mut respond, mut ask) = start(true);
        // Swapped chains are refused and stay in their handles.
        assert_eq!(Client::new(&mut ask, &mut respond, &x_key).err(), Some(2));
        let mut x = Client::new(&mut respond, &mut ask, &x_key).unwrap();
        assert_eq!(respond.export().err(), Some(3));
        assert_eq!(ask.status().err(), Some(3));
        // The server key stays usable in its handle.
        assert_eq!(x_key.server_key_day(), Ok(DAY));
        let (mut respond, mut ask) = start(false);
        let mut y = Client::new(&mut respond, &mut ask, &y_key).unwrap();

        let slot = |i: u64| (NOW / 300 + 1 + i) * 300 + 7;
        let mut states = [Vec::new(), Vec::new()];
        let mut results = Vec::new();
        for i in 0..2 {
            let t = slot(i);
            // Without positions, which Miri would take hours over. The core tests and the smoke tests run
            // the match.
            let (from_x, from_y) = (x.tick(None, t).unwrap(), y.tick(None, t).unwrap());
            assert_eq!(from_x.responder.len(), from_y.responder.len());
            assert!(!from_x.candidates_dropped);
            states[0] = pet_server_store(&x_key, &states[0], &from_x.responder, t).unwrap();
            states[1] = pet_server_store(&y_key, &states[1], &from_y.responder, t).unwrap();
            // The first slot has no batch of the peer to ask about.
            if let Ok((answer, next)) =
                pet_server_eval(&x_key, &states[1], &from_x.initiator, t + 1, 600)
            {
                states[1] = next;
                results.push(x.process(&answer).unwrap());
            }
        }
        assert_eq!(results, [false]);
        assert_eq!(x.process(&[1, 2, 3]).err(), Some(4));
        assert_eq!(x.tick(None, slot(1) + 1).err(), Some(13));
        assert_eq!(x.next_tick_unix_s(), Ok(slot(2) - 7));
        assert_eq!(x.tampered(), Ok(false));

        let bytes = x.export().unwrap();
        assert_eq!(bytes.len(), 309);
        let mut restored = Client::import(&bytes).unwrap();
        assert_eq!(restored.export().unwrap(), bytes);
        assert_eq!(Client::import(&bytes[..308]).err(), Some(3));
        assert_eq!(Client::import(&[]).err(), Some(3));

        // A renewal keeps the schedule and uses up the old client. A failed one changes nothing.
        let mut k_ab = Secret::from_channel(&mut [6; 32], true).unwrap();
        let other = PetConfig {
            side_m: 2000,
            ..config
        };
        assert_eq!(
            restored
                .renew(&mut k_ab, &[9; 16], &other, slot(1) + 9)
                .err(),
            Some(2)
        );
        assert_eq!(restored.export().unwrap(), bytes);
        let mut renewed = restored
            .renew(&mut k_ab, &[9; 16], &config, slot(1) + 9)
            .unwrap();
        assert_eq!(k_ab.export().err(), Some(3));
        assert_eq!(renewed.next_tick_unix_s(), Ok(slot(2) - 7));
        assert!(renewed.tick(None, slot(2)).is_ok());
        assert_eq!(restored.tick(None, slot(2)).err(), Some(11));
        // A used-up client renews no more; it and the pair key stay as they were.
        let used_up = restored.export().unwrap();
        let mut k_ab = Secret::from_channel(&mut [7; 32], true).unwrap();
        let key_bytes = k_ab.export().unwrap();
        assert_eq!(
            restored
                .renew(&mut k_ab, &[9; 16], &config, slot(2) + 9)
                .err(),
            Some(11)
        );
        assert_eq!(restored.export().unwrap(), used_up);
        assert_eq!(k_ab.export().unwrap(), key_bytes);
    }

    /// A key that is not a server key.
    fn a_chain_key() -> Secret {
        Secret::from_channel(&mut [1; 32], true).unwrap()
    }

    // Key generation, signatures and the key exchange take hours under Miri. The test above covers the
    // unsafe code of layer 3 for Miri.
    #[test]
    #[cfg_attr(miri, ignore = "the cryptography takes hours under Miri")]
    fn layer_3_through_the_c_abi() {
        struct Side {
            id: Vec<u8>,
            secret: Secret,
            signed: Vec<u8>,
        }
        let side = || {
            let (id, id_secret) = identity_generate().unwrap();
            let (bundle, secret) = kem_keypair().unwrap();
            let signed = identity_sign_bundle(&id_secret, &bundle, NOW - 10, NOW + 10).unwrap();
            Side { id, secret, signed }
        };
        let (a, b) = (side(), side());
        assert_eq!(identity_verify_bundle(&a.id, &a.signed, NOW), Ok(()));
        assert_eq!(identity_verify_bundle(&a.id, &a.signed, NOW + 11), Err(11));
        assert_eq!(identity_verify_bundle(&b.id, &a.signed, NOW), Err(9));
        assert_eq!(identity_fingerprint(&a.id[1..]), Err(3));

        // A secret of the wrong kind is refused, and a secret survives an export.
        let (_, id_secret) = identity_generate().unwrap();
        let (bundle, _) = kem_keypair().unwrap();
        assert_eq!(
            identity_sign_bundle(&a.secret, &bundle, NOW - 10, NOW + 10),
            Err(5)
        );
        let mut exported = id_secret.export().unwrap();
        let restored = Secret::import(SECRET_IDENTITY, &mut exported).unwrap();
        assert!(exported.iter().all(|&b| b == 0));
        assert!(identity_sign_bundle(&restored, &bundle, NOW - 10, NOW + 10).is_ok());

        // The peer checks: a scanned fingerprint, typed digits, a pin.
        let (a_print, b_print) = (
            identity_fingerprint(&a.id).unwrap(),
            identity_fingerprint(&b.id).unwrap(),
        );
        let digits = identity_own_digits(&a.id).unwrap();
        assert_eq!(digits.len(), 30);
        // The safety number is a hash over both keys and holds neither block.
        let number = identity_safety_number(&a.id, &b.id).unwrap();
        assert_eq!(number.len(), 60);
        assert!(!number.contains(&digits));
        assert_eq!(identity_check_pin(None, &a.id), Ok(a_print));
        assert_eq!(identity_check_pin(Some(&a_print), &a.id), Ok(a_print));
        assert_eq!(identity_check_pin(Some(&b_print), &a.id), Err(14));
        assert_eq!(error_name(14), "KeyChanged");

        fn parties<'a>(
            purpose: u8,
            own: &'a Side,
            peer: &'a Side,
            peer_kind: u8,
            peer_proof: &'a [u8],
        ) -> AkeParties<'a> {
            AkeParties {
                purpose,
                own_secret: &own.secret,
                own_signed: &own.signed,
                own_id: &own.id,
                peer_kind,
                peer_id: &peer.id,
                peer_proof,
                peer_signed: &peer.signed,
            }
        }
        assert_eq!(
            ake_start(&parties(3, &a, &b, PEER_QR, &b_print), NOW).err(),
            Some(2)
        );
        assert_eq!(
            ake_start(&parties(PURPOSE_PEER, &a, &b, 5, &[]), NOW).err(),
            Some(2)
        );
        // A pin from an earlier verified exchange verifies a renewal, and only for the pinned key.
        assert!(ake_start(&parties(PURPOSE_PEER, &a, &b, PEER_PIN, &b_print), NOW).is_ok());
        assert_eq!(
            ake_start(&parties(PURPOSE_PEER, &a, &b, PEER_PIN, &a_print), NOW).err(),
            Some(14)
        );
        assert_eq!(
            ake_start(&parties(PURPOSE_PEER, &a, &b, PEER_QR, &a_print), NOW).err(),
            Some(14)
        );
        assert_eq!(
            ake_start(&parties(PURPOSE_PEER, &a, &b, PEER_QR, &b_print[1..]), NOW).err(),
            Some(3)
        );
        assert_eq!(
            ake_start(
                &parties(PURPOSE_PEER, &a, &b, PEER_UNVERIFIED, &b_print),
                NOW
            )
            .err(),
            Some(3)
        );
        assert_eq!(
            ake_start(
                &parties(PURPOSE_PEER, &a, &b, PEER_DIGITS, digits.as_bytes()),
                NOW
            )
            .err(),
            Some(14)
        );
        // The two sides must name the same purpose.
        let (mut a_state, init) =
            ake_start(&parties(PURPOSE_PEER, &a, &b, PEER_QR, &b_print), NOW).unwrap();
        let (_, resp) = ake_respond(
            &parties(PURPOSE_SERVER, &b, &a, PEER_UNVERIFIED, &[]),
            &init,
            NOW,
        )
        .unwrap();
        assert_eq!(a_state.finish(&resp).err(), Some(7));

        // A scans B's QR code, B types A's digits.
        let (mut a_state, init) =
            ake_start(&parties(PURPOSE_PEER, &a, &b, PEER_QR, &b_print), NOW).unwrap();
        let (mut b_state, resp) = ake_respond(
            &parties(PURPOSE_PEER, &b, &a, PEER_DIGITS, digits.as_bytes()),
            &init,
            NOW,
        )
        .unwrap();
        // A call for the other role or a message that cannot be read leaves the state as it was.
        assert!(a_state.confirm(&resp).is_err());
        assert_eq!(a_state.finish(&resp[..resp.len() - 1]).err(), Some(3));
        assert_eq!(b_state.finish(&resp).err(), Some(3));
        let (mut a_key, pair_id, confirm) = a_state.finish(&resp).unwrap();
        let (mut b_key, b_pair_id) = b_state.confirm(&confirm).unwrap();
        assert_eq!(pair_id, b_pair_id);
        assert_eq!(a_state.finish(&resp).err(), Some(3));

        // Both register the pair with their server keys. The server binds it once both sent the same.
        // The server's key of each account names the identity its exchange with the server authenticated.
        let (a_srv, b_srv) = (bound_key(1, &a_print), bound_key(2, &b_print));
        assert_eq!(a_srv.server_key_peer(), Ok(a_print.to_vec()));
        let from_a = pet_registration(&a_srv, &a.id, &b.id, &init, &resp).unwrap();
        let from_b = pet_registration(&b_srv, &a.id, &b.id, &init, &resp).unwrap();
        assert_eq!(pet_registration_pair_id(&from_a), Ok(pair_id));
        assert_eq!(
            pet_server_register(&a_srv, &from_a, NOW, None, false),
            Ok(None)
        );
        // A tag of another account's key, and an account whose identity the registration does not name.
        assert_eq!(
            pet_server_register(&a_srv, &from_b, NOW, None, false),
            Err(15)
        );
        let (stranger, _) = identity_generate().unwrap();
        let stranger = identity_fingerprint(&stranger).unwrap();
        assert_eq!(
            pet_server_register(&bound_key(2, &stranger), &from_b, NOW, None, false),
            Err(15)
        );
        // A stored sender must be a fingerprint.
        assert_eq!(
            pet_server_register(&b_srv, &from_b, NOW, Some((&from_a, &a.id)), false),
            Err(3)
        );
        let binding = pet_server_register(&b_srv, &from_b, NOW, Some((&from_a, &a_print)), false)
            .unwrap()
            .unwrap();
        assert_eq!(
            binding,
            PairBinding {
                pair_id,
                initiator: a_print,
                responder: b_print
            }
        );
        assert_eq!(
            pet_server_register(&b_srv, &from_b, NOW, Some((&from_a, &a_print)), true),
            Err(15)
        );
        // A pair key from an existing channel is claimed instead. A drew it, so A is the initiator.
        let channel_a = Secret::from_channel(&mut [9; 32], true).unwrap();
        let channel_b = Secret::from_channel(&mut [9; 32], false).unwrap();
        let claim_a = pet_claim(&a_srv, &a.id, &b.id, &channel_a, &[3; 16]).unwrap();
        let claim_b = pet_claim(&b_srv, &b.id, &a.id, &channel_b, &[3; 16]).unwrap();
        assert_eq!(pet_claim_pair_id(&claim_a), Ok([3; 16]));
        assert!(
            pet_server_claim(&b_srv, &claim_b, NOW, Some((&claim_a, &a_print)), false)
                .unwrap()
                .is_some()
        );

        // A started the exchange, so B responds in direction 1 and A asks in it. Each side gets its
        // responding chain first.
        let config = config();
        let (_, mut a_chain) = pet_chains(&mut a_key, &pair_id, &config, NOW, None).unwrap();
        let (mut b_chain, _) = pet_chains(&mut b_key, &pair_id, &config, NOW, None).unwrap();
        assert_eq!(a_key.export().err(), Some(3));
        assert!(a_chain.status().unwrap().peer_verified && b_chain.status().unwrap().peer_verified);
        b_chain.advance(1).unwrap();
        let mut state = Vec::new();
        let mut t = NOW;
        for (position, expected) in [(HERE, true), (GRAZ, false)] {
            t += 300;
            let from_b = b_chain.responder_batch(&b_srv, Some(HERE), t).unwrap();
            state = pet_server_store(&b_srv, &state, &from_b, t).unwrap();
            for counter in pet_server_pending(&state).unwrap() {
                a_chain.advance(counter).unwrap();
                let from_a = a_chain.initiator_batch(&a_srv, Some(position), t).unwrap();
                let (answer, next) = pet_server_eval(&a_srv, &state, &from_a, t, 600).unwrap();
                state = next;
                assert_eq!(a_chain.finish(&answer), Ok(expected));
            }
        }
        assert_eq!(pet_server_revision(&state), Ok(4));
        // A truncated signature file of version 2, and one of version 1, which receivers no longer accept.
        assert_eq!(release_verify(b"checksums", &[2, 1, 0x0A], &a.id), Err(3));
        assert_eq!(release_verify(b"checksums", &[1, 1, 0x0A], &a.id), Err(4));
    }
}
