// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Layer 3 and the release signature. These functions exist only with the Cargo feature `pairing`.

use core::mem::MaybeUninit;
use core::ptr;

use libproximity::pairing::PairKey;
use libproximity::pairing::ake::{
    self, ConfirmMsg, InitMsg, InitState, Purpose, RespMsg, RespState,
};
use libproximity::pairing::identity::{self, IdentityKey, IdentitySecret, Peer, SignedBundle};
use libproximity::pairing::kem::{self, PublicBundle, SecretBundle};
use libproximity::pairing::pet::client::Client;
use libproximity::pairing::pet::{
    self, ChainKey, InitiatorBatch, PairBinding, PairClaim, PairRegistration, PetConfig,
    PetServerState, ResponderBatch, ServerBatch, ServerKey,
};
use libproximity::release::{self, ReleaseSignature};
use libproximity::{Error, LatLng};

use crate::{array, buffer, bytes, lp_buffer, required, run, text_buffer};

/// State of a running key exchange. Opaque, contains secret values.
pub struct lp_ake_state(Option<Side>);

enum Side {
    Init(Box<InitState>),
    Resp(RespState),
}

impl Drop for lp_ake_state {
    // An exchange that never finished still holds A's state in its own block, whose padding `Box::new` filled
    // from the stack. A plain drop would free that block unerased.
    fn drop(&mut self) {
        if let Some(Side::Init(init)) = take_erased(&mut self.0) {
            drop(unbox_erased(init));
        }
    }
}

/// Chain key of one direction. Opaque.
pub struct lp_chain(Option<ChainKey>);

/// A secret key of one of the five `LP_SECRET_` kinds below. Opaque, erased when freed.
pub struct lp_secret(Secret);

/// Both chains of one pair and the device's server key on the fixed schedule of `pet::client`. Opaque,
/// erased when freed.
pub struct lp_client(Client);

enum Secret {
    Identity(IdentitySecret),
    Kem(SecretBundle),
    /// `k_AB` or `k_C`, kinds 3 and 5. Empty once `lp_pet_chains`, `lp_pet_client_renew` or
    /// `lp_pet_server_key_new` took the key.
    Key(Option<PairKey>),
    Server(ServerKey),
}

/// Kind of a secret: the secret of an identity key.
pub const LP_SECRET_IDENTITY: u8 = 1;
/// Kind of a secret: the secret of a KEM key pair.
pub const LP_SECRET_KEM: u8 = 2;
/// Kind of a secret: the pair key `k_AB` from a key exchange of purpose `LP_PURPOSE_PEER` (its export, 37
/// bytes) or from another channel (32 bytes, through `lp_secret_from_channel`).
pub const LP_SECRET_KEY: u8 = 3;
/// Kind of a secret: the daily server key of the equality test.
pub const LP_SECRET_SERVER_KEY: u8 = 4;
/// Kind of a secret: the key `k_C` from a key exchange of purpose `LP_PURPOSE_SERVER`, its export, 85 bytes.
pub const LP_SECRET_SERVER_EXCHANGE_KEY: u8 = 5;

/// Purpose of a key exchange: two parties agree on a pair key.
pub const LP_PURPOSE_PEER: u8 = 1;
/// Purpose of a key exchange: a client and the server agree on the key behind the server key.
pub const LP_PURPOSE_SERVER: u8 = 2;

/// How the peer's identity key was checked: not at all, the key as the server delivered it. No proof.
pub const LP_PEER_UNVERIFIED: u8 = 1;
/// How the peer's identity key was checked: the proof is the 48-byte fingerprint scanned from its QR code.
pub const LP_PEER_QR: u8 = 2;
/// How the peer's identity key was checked: the proof is the 30-digit block typed from its screen, UTF-8.
pub const LP_PEER_DIGITS: u8 = 3;
/// How the peer's identity key was checked: the proof is the 48-byte fingerprint pinned after an earlier
/// exchange with this peer that was itself verified. For the new key exchange when the chains end.
pub const LP_PEER_PIN: u8 = 4;

/// Settings of the chains of a pair. There are no default values. Every field but `allow_unverified` enters the
/// chain keys and must be the same on both sides. `min_interval_s` is a whole multiple of `slot_s`. `allow_unverified` is
/// 1 to start chains with an unverified peer, otherwise 0; any other value gives `InvalidConfig` (2). Use one
/// `side_m` for every pair of the application: peers who see a person in cells of different sizes can intersect them.
#[repr(C)]
pub struct lp_pet_config {
    pub side_m: u32,
    pub radius_m: u32,
    pub margin_m: u32,
    pub slot_s: u32,
    pub canaries: u8,
    pub not_after_unix_s: u64,
    pub min_interval_s: u32,
    pub allow_unverified: u8,
}

/// The content of a secret handle. A null pointer is `Malformed`.
unsafe fn secret<'a>(secret: *const lp_secret) -> Result<&'a Secret, Error> {
    unsafe { secret.as_ref() }
        .map(|s| &s.0)
        .ok_or(Error::Malformed)
}

unsafe fn identity_secret<'a>(handle: *const lp_secret) -> Result<&'a IdentitySecret, Error> {
    match unsafe { secret(handle) }? {
        Secret::Identity(key) => Ok(key),
        _ => Err(Error::InvalidKey),
    }
}

unsafe fn kem_secret<'a>(handle: *const lp_secret) -> Result<&'a SecretBundle, Error> {
    match unsafe { secret(handle) }? {
        Secret::Kem(key) => Ok(key),
        _ => Err(Error::InvalidKey),
    }
}

unsafe fn server_key<'a>(handle: *const lp_secret) -> Result<&'a ServerKey, Error> {
    match unsafe { secret(handle) }? {
        Secret::Server(key) => Ok(key),
        _ => Err(Error::InvalidKey),
    }
}

/// Hands a copy of the key in `handle` to `f` and empties the handle only if `f` succeeds, so a failed call
/// leaves the key where it was. `PairKey` cannot be cloned, so the copy goes through its export, which erases
/// its heap buffer; reading it back may leave the 32 key bytes on the stack. A handle whose key was already
/// taken is `Malformed`.
unsafe fn take_key<T>(
    handle: *mut lp_secret,
    f: impl FnOnce(PairKey) -> Result<T, Error>,
) -> Result<T, Error> {
    let slot = match unsafe { handle.as_mut() }.map(|s| &mut s.0) {
        Some(Secret::Key(slot)) => slot,
        Some(_) => return Err(Error::InvalidKey),
        None => return Err(Error::Malformed),
    };
    let out = f(PairKey::from_bytes(
        &slot.as_ref().ok_or(Error::Malformed)?.export(),
    )?)?;
    // Drops the key in place, which erases it. `Option::take` would move it out and leave the bytes behind.
    *slot = None;
    Ok(out)
}

/// Moves the value out of `slot` and erases the bytes it leaves behind. `Option::take` copies the value and
/// only writes the tag, so the secret would stay in the handle's memory.
fn take_erased<T>(slot: &mut Option<T>) -> Option<T> {
    let p: *mut Option<T> = slot;
    // SAFETY: `p` comes from a unique reference. The value is read once, the old bytes are overwritten as
    // `MaybeUninit`, for which zeroes are valid, and `None` is written before `slot` is used again, so the
    // value is never dropped twice.
    unsafe {
        let value = ptr::read(p);
        zeroize::zeroize_flat_type(p.cast::<MaybeUninit<Option<T>>>());
        ptr::write(p, None);
        value
    }
}

/// Drops the value of a handle and erases the whole heap block before it is freed. Dropping erases the secret
/// fields, but the block also holds the padding of the enum, into which `Box::new` copied whatever stood on the
/// stack next to the value, older copies of the secret among them.
///
/// # Safety
///
/// `p` comes from `Box::into_raw` and is not used afterwards.
unsafe fn free_erased<T>(p: *mut T) {
    // SAFETY: the caller hands over the box. The value is dropped once, then the block is treated as
    // `MaybeUninit<T>`, which has the layout of `T` and allows zeroes, erased and freed without a second drop.
    unsafe {
        ptr::drop_in_place(p);
        let p = p.cast::<MaybeUninit<T>>();
        zeroize::zeroize_flat_type(p);
        drop(Box::from_raw(p));
    }
}

/// Moves the value out of `boxed` and erases the heap block before it is freed. `*boxed` would free it with
/// the secret still in it.
fn unbox_erased<T>(boxed: Box<T>) -> T {
    let p = Box::into_raw(boxed);
    // SAFETY: `p` owns an initialized `T`. After the read the block is treated as `MaybeUninit<T>`, which has
    // the layout of `T`, is erased and freed without dropping the value a second time.
    unsafe {
        let value = ptr::read(p);
        let p = p.cast::<MaybeUninit<T>>();
        zeroize::zeroize_flat_type(p);
        drop(Box::from_raw(p));
        value
    }
}

unsafe fn pair_key<'a>(handle: *const lp_secret) -> Result<&'a PairKey, Error> {
    match unsafe { secret(handle) }? {
        Secret::Key(Some(key)) => Ok(key),
        Secret::Key(None) => Err(Error::Malformed),
        _ => Err(Error::InvalidKey),
    }
}

fn key_handle(key: PairKey) -> *mut lp_secret {
    handle(lp_secret(Secret::Key(Some(key))))
}

unsafe fn chain_key<'a>(chain: *const lp_chain) -> Result<&'a ChainKey, Error> {
    unsafe { chain.as_ref() }
        .and_then(|c| c.0.as_ref())
        .ok_or(Error::Malformed)
}

unsafe fn chain_key_mut<'a>(chain: *mut lp_chain) -> Result<&'a mut ChainKey, Error> {
    unsafe { chain.as_mut() }
        .and_then(|c| c.0.as_mut())
        .ok_or(Error::Malformed)
}

fn handle<T>(value: T) -> *mut T {
    Box::into_raw(Box::new(value))
}

unsafe fn identity_key(id: *const u8, len: usize) -> Result<IdentityKey, Error> {
    IdentityKey::from_bytes(unsafe { bytes(id, len) }?)
}

/// A flag of the C ABI: 0 or 1. Any other byte is `InvalidConfig`. The ABI takes no `bool`, because a C
/// `bool` with another bit pattern would be undefined behaviour in Rust.
fn flag(value: u8) -> Result<bool, Error> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::InvalidConfig),
    }
}

fn position(has_position: u8, lat: f64, lng: f64) -> Result<Option<LatLng>, Error> {
    Ok(flag(has_position)?.then_some(LatLng { lat, lng }))
}

unsafe fn pet_config(config: *const lp_pet_config) -> Result<PetConfig, Error> {
    let c = unsafe { config.as_ref() }.ok_or(Error::Malformed)?;
    Ok(PetConfig {
        side_m: c.side_m,
        radius_m: c.radius_m,
        margin_m: c.margin_m,
        slot_s: c.slot_s,
        canaries: c.canaries,
        not_after_unix_s: c.not_after_unix_s,
        min_interval_s: c.min_interval_s,
        allow_unverified: flag(c.allow_unverified)?,
    })
}

unsafe fn client_ref<'a>(client: *const lp_client) -> Result<&'a Client, Error> {
    unsafe { client.as_ref() }
        .map(|c| &c.0)
        .ok_or(Error::Malformed)
}

unsafe fn client_mut<'a>(client: *mut lp_client) -> Result<&'a mut Client, Error> {
    unsafe { client.as_mut() }
        .map(|c| &mut c.0)
        .ok_or(Error::Malformed)
}

// secrets

/// Loads a secret that [`lp_secret_export`] returned. `kind` is one of the `LP_SECRET_` values, any other
/// value gives `InvalidConfig` (2). An exported key (37 bytes, 85 for `k_C`) carries its purpose, whether its peer was
/// verified and its role; `kind` must name the same purpose, `LP_SECRET_KEY` for `k_AB` and
/// `LP_SECRET_SERVER_EXCHANGE_KEY` for `k_C`, otherwise `InvalidKey` (5). A pair key from another channel
/// comes in through [`lp_secret_from_channel`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_secret_import(
    kind: u8,
    secret: *const u8,
    secret_len: usize,
    secret_out: *mut *mut lp_secret,
) -> i32 {
    run(|| unsafe {
        required(&[secret_out.cast()])?;
        let data = bytes(secret, secret_len)?;
        let secret = match kind {
            LP_SECRET_IDENTITY => Secret::Identity(IdentitySecret::from_bytes(data)?),
            LP_SECRET_KEM => Secret::Kem(SecretBundle::from_bytes(data)?),
            // An export carries its purpose; the kind must name the same one.
            LP_SECRET_KEY | LP_SECRET_SERVER_EXCHANGE_KEY => {
                let key = PairKey::from_bytes(data)?;
                let expected = if kind == LP_SECRET_KEY {
                    Purpose::Peer
                } else {
                    Purpose::Server
                };
                if key.purpose() != expected {
                    return Err(Error::InvalidKey);
                }
                Secret::Key(Some(key))
            }
            LP_SECRET_SERVER_KEY => Secret::Server(ServerKey::from_bytes(data)?),
            _ => return Err(Error::InvalidConfig),
        };
        secret_out.write(handle(lp_secret(secret)));
        Ok(())
    })
}

/// The pair key `k_AB` from an existing end-to-end encrypted channel: 32 random bytes that one side drew and
/// sent to the other there. `drew_key` is 1 on that side, which takes the role of the initiator, and 0 on
/// the receiving side; another value gives `InvalidConfig` (2). The key has the kind `LP_SECRET_KEY` and
/// counts as unverified.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_secret_from_channel(
    key: *const u8,
    drew_key: u8,
    secret_out: *mut *mut lp_secret,
) -> i32 {
    run(|| unsafe {
        let drew_key = flag(drew_key)?;
        required(&[secret_out.cast()])?;
        secret_out.write(key_handle(PairKey::from_channel(*array(key)?, drew_key)));
        Ok(())
    })
}

/// Exports a secret so the application can keep it across restarts. Store the bytes like a key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_secret_export(
    secret: *const lp_secret,
    secret_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[secret_out.cast()])?;
        secret_out.write(match self::secret(secret)? {
            Secret::Identity(key) => buffer(&key.export()),
            Secret::Kem(key) => buffer(&key.export()),
            Secret::Key(key) => buffer(&key.as_ref().ok_or(Error::Malformed)?.export()[..]),
            Secret::Server(key) => buffer(&key.export()),
        });
        Ok(())
    })
}

/// Erases and frees a secret.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_secret_free(secret: *mut lp_secret) {
    if !secret.is_null() {
        unsafe { free_erased(secret) };
    }
}

// identity and KEM keys

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_identity_generate(
    public_out: *mut lp_buffer,
    secret_out: *mut *mut lp_secret,
) -> i32 {
    run(|| unsafe {
        required(&[public_out.cast(), secret_out.cast()])?;
        let (key, secret) = identity::generate()?;
        public_out.write(buffer(key.as_bytes()));
        secret_out.write(handle(lp_secret(Secret::Identity(secret))));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_identity_sign_bundle(
    id_secret: *const lp_secret,
    bundle: *const u8,
    bundle_len: usize,
    not_before_unix_s: u64,
    not_after_unix_s: u64,
    signed_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[signed_out.cast()])?;
        let secret = identity_secret(id_secret)?;
        let bundle = PublicBundle::from_bytes(bytes(bundle, bundle_len)?)?;
        signed_out.write(buffer(
            identity::sign_bundle(secret, &bundle, not_before_unix_s, not_after_unix_s)?.as_bytes(),
        ));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_identity_verify_bundle(
    id_public: *const u8,
    id_len: usize,
    signed_bundle: *const u8,
    signed_len: usize,
    now_unix_s: u64,
) -> i32 {
    run(|| unsafe {
        identity::verify_bundle(
            &identity_key(id_public, id_len)?,
            &SignedBundle::from_bytes(bytes(signed_bundle, signed_len)?)?,
            now_unix_s,
        )
        .map(drop)
    })
}

/// The id of a signed bundle, 48 bytes: SHA-384 of the signed key without its two signatures. It names the
/// key, for example in a revocation list. The call reads only the format and checks no signature.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_identity_bundle_id(
    signed_bundle: *const u8,
    signed_len: usize,
    id_out: *mut u8,
) -> i32 {
    run(|| unsafe {
        required(&[id_out.cast_const().cast()])?;
        let id = SignedBundle::from_bytes(bytes(signed_bundle, signed_len)?)?.id();
        ptr::copy_nonoverlapping(id.as_ptr(), id_out, id.len());
        Ok(())
    })
}

/// SHA-384 of the identity key, 48 bytes. The content of the QR code that the peer scans.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_identity_fingerprint(
    id_public: *const u8,
    id_len: usize,
    fingerprint_out: *mut u8,
) -> i32 {
    run(|| unsafe {
        required(&[fingerprint_out.cast_const().cast()])?;
        let key = identity_key(id_public, id_len)?;
        ptr::copy_nonoverlapping(key.fingerprint().as_ptr(), fingerprint_out, 48);
        Ok(())
    })
}

/// Safety number of two identity keys: 60 digits, the same whichever key is `own_id`. For display only: it
/// never makes a peer verified.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_identity_safety_number(
    own_id: *const u8,
    own_len: usize,
    peer_id: *const u8,
    peer_len: usize,
    number_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[number_out.cast_const().cast()])?;
        let own = identity_key(own_id, own_len)?;
        let peer = identity_key(peer_id, peer_len)?;
        number_out.write(text_buffer(&identity::safety_number(&own, &peer)));
        Ok(())
    })
}

/// The 30-digit block of the own identity key, for display on the own screen. The peer types it in as the
/// proof of `LP_PEER_DIGITS`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_identity_own_digits(
    own_id: *const u8,
    own_len: usize,
    digits_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[digits_out.cast_const().cast()])?;
        digits_out.write(text_buffer(&identity::own_digits(&identity_key(
            own_id, own_len,
        )?)));
        Ok(())
    })
}

/// Checks a peer's identity key against the fingerprint pinned at an earlier exchange and writes the
/// fingerprint to store. Without a pin (`has_pinned` 0, `pinned` may then be null) the key is pinned
/// now. `has_pinned` is 0 or 1, another value gives `InvalidConfig` (2). Gives `KeyChanged` (14) if the key
/// differs from the pin.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_identity_check_pin(
    has_pinned: u8,
    pinned: *const u8,
    peer_id: *const u8,
    peer_len: usize,
    fingerprint_out: *mut u8,
) -> i32 {
    run(|| unsafe {
        let has_pinned = flag(has_pinned)?;
        required(&[fingerprint_out.cast_const().cast()])?;
        let pinned = if has_pinned {
            Some(*array::<48>(pinned)?)
        } else {
            None
        };
        let fingerprint = identity::check_pin(pinned, &identity_key(peer_id, peer_len)?)?;
        ptr::copy_nonoverlapping(fingerprint.as_ptr(), fingerprint_out, 48);
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_kem_keypair(
    public_out: *mut lp_buffer,
    secret_out: *mut *mut lp_secret,
) -> i32 {
    run(|| unsafe {
        required(&[public_out.cast(), secret_out.cast()])?;
        let (public, secret) = kem::keypair()?;
        public_out.write(buffer(public.as_bytes()));
        secret_out.write(handle(lp_secret(Secret::Kem(secret))));
        Ok(())
    })
}

// authenticated key exchange

struct Parties<'a> {
    purpose: Purpose,
    own: &'a SecretBundle,
    own_signed: SignedBundle,
    own_id: IdentityKey,
    peer: Peer,
    peer_signed: SignedBundle,
}

/// The peer as `peer_kind` says it was checked. An unknown kind is `InvalidConfig`; a QR or pin proof that is
/// not 48 bytes, a digits proof that is not UTF-8, or a proof for an unverified peer, is `Malformed`. A proof
/// that does not match the key, and digits of the wrong length, are `KeyChanged`. Nothing falls back to
/// unverified.
unsafe fn peer(
    kind: u8,
    id: *const u8,
    id_len: usize,
    proof: *const u8,
    proof_len: usize,
) -> Result<Peer, Error> {
    let key = unsafe { identity_key(id, id_len) }?;
    let proof = unsafe { bytes(proof, proof_len) }?;
    match kind {
        LP_PEER_UNVERIFIED if proof.is_empty() => Ok(Peer::unverified(key)),
        LP_PEER_UNVERIFIED => Err(Error::Malformed),
        LP_PEER_QR => Peer::verified_by_qr(key, proof.try_into().map_err(|_| Error::Malformed)?),
        LP_PEER_PIN => Peer::verified_by_pin(key, proof.try_into().map_err(|_| Error::Malformed)?),
        LP_PEER_DIGITS => Peer::verified_by_digits(
            key,
            core::str::from_utf8(proof).map_err(|_| Error::Malformed)?,
        ),
        _ => Err(Error::InvalidConfig),
    }
}

unsafe fn parties<'a>(
    purpose: u8,
    own_secret: *const lp_secret,
    own_signed: *const u8,
    own_signed_len: usize,
    own_id: *const u8,
    own_id_len: usize,
    peer_kind: u8,
    peer_id: *const u8,
    peer_id_len: usize,
    peer_proof: *const u8,
    peer_proof_len: usize,
    peer_signed: *const u8,
    peer_signed_len: usize,
) -> Result<Parties<'a>, Error> {
    unsafe {
        Ok(Parties {
            purpose: Purpose::try_from(purpose)?,
            own: kem_secret(own_secret)?,
            own_signed: SignedBundle::from_bytes(bytes(own_signed, own_signed_len)?)?,
            own_id: identity_key(own_id, own_id_len)?,
            peer: peer(peer_kind, peer_id, peer_id_len, peer_proof, peer_proof_len)?,
            peer_signed: SignedBundle::from_bytes(bytes(peer_signed, peer_signed_len)?)?,
        })
    }
}

/// A, step 2. `purpose` is one of the `LP_PURPOSE_` values, any other value gives `InvalidConfig` (2). Both
/// sides must name the same purpose, or the exchange fails with `ConfirmationFailed` (7). `peer_kind` is one
/// of the `LP_PEER_` values with its proof; the agreed key and the chains from it are verified if the peer
/// is.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_ake_start(
    purpose: u8,
    own_secret: *const lp_secret,
    own_signed: *const u8,
    own_signed_len: usize,
    own_id: *const u8,
    own_id_len: usize,
    peer_kind: u8,
    peer_id: *const u8,
    peer_id_len: usize,
    peer_proof: *const u8,
    peer_proof_len: usize,
    peer_signed: *const u8,
    peer_signed_len: usize,
    now_unix_s: u64,
    state_out: *mut *mut lp_ake_state,
    init_msg_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[state_out.cast(), init_msg_out.cast()])?;
        let p = parties(
            purpose,
            own_secret,
            own_signed,
            own_signed_len,
            own_id,
            own_id_len,
            peer_kind,
            peer_id,
            peer_id_len,
            peer_proof,
            peer_proof_len,
            peer_signed,
            peer_signed_len,
        )?;
        let (state, msg) = ake::start(
            p.purpose,
            p.own,
            &p.own_signed,
            &p.own_id,
            &p.peer,
            &p.peer_signed,
            now_unix_s,
        )?;
        state_out.write(handle(lp_ake_state(Some(Side::Init(Box::new(state))))));
        init_msg_out.write(buffer(msg.as_bytes()));
        Ok(())
    })
}

/// B, step 3. `purpose` and the peer as in `lp_ake_start`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_ake_respond(
    purpose: u8,
    own_secret: *const lp_secret,
    own_signed: *const u8,
    own_signed_len: usize,
    own_id: *const u8,
    own_id_len: usize,
    peer_kind: u8,
    peer_id: *const u8,
    peer_id_len: usize,
    peer_proof: *const u8,
    peer_proof_len: usize,
    peer_signed: *const u8,
    peer_signed_len: usize,
    init_msg: *const u8,
    init_len: usize,
    now_unix_s: u64,
    state_out: *mut *mut lp_ake_state,
    resp_msg_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[state_out.cast(), resp_msg_out.cast()])?;
        let p = parties(
            purpose,
            own_secret,
            own_signed,
            own_signed_len,
            own_id,
            own_id_len,
            peer_kind,
            peer_id,
            peer_id_len,
            peer_proof,
            peer_proof_len,
            peer_signed,
            peer_signed_len,
        )?;
        let init = InitMsg::from_bytes(bytes(init_msg, init_len)?)?;
        let (state, msg) = ake::respond(
            p.purpose,
            p.own,
            &p.own_signed,
            &p.own_id,
            &p.peer,
            &p.peer_signed,
            &init,
            now_unix_s,
        )?;
        state_out.write(handle(lp_ake_state(Some(Side::Resp(state)))));
        resp_msg_out.write(buffer(msg.as_bytes()));
        Ok(())
    })
}

/// A, steps 4 to 6. `key_out` receives the agreed key as a secret of the kind `LP_SECRET_KEY`, or
/// `LP_SECRET_SERVER_EXCHANGE_KEY` for the purpose `LP_PURPOSE_SERVER`, `pair_id_out` the
/// 16 bytes of the identifier of the pair.
///
/// A state of the other role and a message of the wrong length or type give `Malformed` (3) and leave the
/// state as it was. Any other message uses up the state, which must still be freed: after
/// `ConfirmationFailed` (7) the exchange starts again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_ake_finish(
    state: *mut lp_ake_state,
    resp_msg: *const u8,
    resp_len: usize,
    key_out: *mut *mut lp_secret,
    pair_id_out: *mut u8,
    confirm_msg_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[key_out.cast(), pair_id_out.cast(), confirm_msg_out.cast()])?;
        let resp = RespMsg::from_bytes(bytes(resp_msg, resp_len)?)?;
        let state = state.as_mut().ok_or(Error::Malformed)?;
        if !matches!(state.0, Some(Side::Init(_))) {
            return Err(Error::Malformed);
        }
        let Some(Side::Init(init)) = take_erased(&mut state.0) else {
            return Err(Error::Malformed);
        };
        let (key, pair_id, confirm) = ake::finish(unbox_erased(init), &resp)?;
        key_out.write(key_handle(key));
        ptr::copy_nonoverlapping(pair_id.as_ptr(), pair_id_out, 16);
        confirm_msg_out.write(buffer(confirm.as_bytes()));
        Ok(())
    })
}

/// B, end of step 6. `key_out`, `pair_id_out` and the use of the state as in `lp_ake_finish`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_ake_confirm(
    state: *mut lp_ake_state,
    confirm_msg: *const u8,
    confirm_len: usize,
    key_out: *mut *mut lp_secret,
    pair_id_out: *mut u8,
) -> i32 {
    run(|| unsafe {
        required(&[key_out.cast(), pair_id_out.cast()])?;
        let confirm = ConfirmMsg::from_bytes(bytes(confirm_msg, confirm_len)?)?;
        let state = state.as_mut().ok_or(Error::Malformed)?;
        if !matches!(state.0, Some(Side::Resp(_))) {
            return Err(Error::Malformed);
        }
        let Some(Side::Resp(resp)) = take_erased(&mut state.0) else {
            return Err(Error::Malformed);
        };
        let (key, pair_id) = ake::confirm(resp, &confirm)?;
        key_out.write(key_handle(key));
        ptr::copy_nonoverlapping(pair_id.as_ptr(), pair_id_out, 16);
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_ake_state_free(state: *mut lp_ake_state) {
    if !state.is_null() {
        unsafe { free_erased(state) };
    }
}

// server key

/// Starts the daily server key from the key of an exchange of purpose `LP_PURPOSE_SERVER` and takes that
/// key out of `k_c`: the handle is used up and must still be freed. `day0` is the UTC day of the exchange,
/// `floor(unix_s / 86400)`, the same on client and server. `server_key_out` is a secret of the kind
/// `LP_SECRET_SERVER_KEY`. A key of purpose `LP_PURPOSE_PEER` gives `InvalidConfig` (2) and stays in `k_c`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_server_key_new(
    k_c: *mut lp_secret,
    day0: u32,
    server_key_out: *mut *mut lp_secret,
) -> i32 {
    run(|| unsafe {
        required(&[server_key_out.cast()])?;
        let key = take_key(k_c, |k| ServerKey::new(k, day0))?;
        server_key_out.write(handle(lp_secret(Secret::Server(key))));
        Ok(())
    })
}

/// Moves the server key to the UTC day of `now_unix_s` and erases the keys of the days before. `grace_s` is
/// the time after midnight UTC for which the key of the previous day stays, at most 3600: a client passes 0,
/// the server its setting. Gives `InvalidConfig` (2) for a larger `grace_s` and `Expired` (11) more than 400
/// days ahead. On an error the key stays as it was.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_server_key_advance(
    server_key: *mut lp_secret,
    now_unix_s: u64,
    grace_s: u32,
) -> i32 {
    run(|| unsafe {
        match server_key.as_mut().map(|s| &mut s.0) {
            Some(Secret::Server(key)) => key.advance(now_unix_s, grace_s),
            Some(_) => Err(Error::InvalidKey),
            None => Err(Error::Malformed),
        }
    })
}

/// UTC day of the current server key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_server_key_day(
    server_key: *const lp_secret,
    day_out: *mut u32,
) -> i32 {
    run(|| unsafe {
        required(&[day_out.cast_const().cast()])?;
        day_out.write(self::server_key(server_key)?.day());
        Ok(())
    })
}

/// The SHA-384 fingerprint of the identity key that the exchange of purpose `LP_PURPOSE_SERVER` authenticated
/// on the other side: on the server the client's. The server stores the account under it, and
/// `lp_pet_server_register` and `lp_pet_server_claim` take the sender from it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_server_key_peer(
    server_key: *const lp_secret,
    fingerprint_out: *mut u8,
) -> i32 {
    run(|| unsafe {
        required(&[fingerprint_out.cast_const().cast()])?;
        let peer = self::server_key(server_key)?.peer();
        core::ptr::copy_nonoverlapping(peer.as_ptr(), fingerprint_out, peer.len());
        Ok(())
    })
}

// private equality test

/// `K`, the largest number of candidate cells for `side_m`, `radius_m` and `margin_m`. A batch has
/// `K + canaries` entries; `canaries = K` is recommended. Gives `InvalidConfig` (2) for settings out of range.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_max_candidates(
    config: *const lp_pet_config,
    k_out: *mut u8,
) -> i32 {
    run(|| unsafe {
        required(&[k_out.cast_const().cast()])?;
        k_out.write(pet_config(config)?.max_candidates()?);
        Ok(())
    })
}

/// Starts the chain in which this side responds and the one in which it asks; the role comes from the key.
/// Takes the pair key out of `k_ab`: the handle is used up and must still be freed. `pair_id` has 16 bytes
/// and comes from the key exchange. The chains are verified if the key exchange ran with a verified peer.
/// `previous` is the chain in which this side responded under the pair's key before, after a new key
/// exchange, or null: the new responding chain keeps its sticky cell and the time of its last batch, cut
/// back to `now_unix_s`; pass it at every renewal. On success `previous` is used up for
/// good: every later call on it gives `Expired` (11), also if the clock goes back. Delete its stored export
/// too. A
/// `previous` that is an asking chain, never sent a batch or has another `side_m` or `slot_s`, and a key of
/// purpose `LP_PURPOSE_SERVER` give `InvalidConfig` (2), as does a verified `previous` with a `k_ab` whose peer
/// was not verified, also with `allow_unverified` 1. Each chain keeps its role: `lp_pet_responder_batch`
/// refuses the asking chain, `lp_pet_initiator_batch` and `lp_pet_finish` the responding one, with
/// `InvalidConfig` (2). On an error, for example
/// `InvalidConfig` (2), `k_ab` keeps the key and `previous` stays as it was. A `previous` after its end, from
/// an earlier renewal or its own end, gives `Expired` (11): run the new key exchange before the end of the
/// chains.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_chains(
    k_ab: *mut lp_secret,
    pair_id: *const u8,
    config: *const lp_pet_config,
    now_unix_s: u64,
    previous: *mut lp_chain,
    respond_out: *mut *mut lp_chain,
    ask_out: *mut *mut lp_chain,
) -> i32 {
    run(|| unsafe {
        required(&[respond_out.cast(), ask_out.cast()])?;
        let pair_id = *array(pair_id)?;
        let config = pet_config(config)?;
        let previous = if previous.is_null() {
            None
        } else {
            Some(chain_key_mut(previous)?)
        };
        let (respond, ask) = take_key(k_ab, |k| {
            pet::chains(k, pair_id, &config, now_unix_s, previous)
        })?;
        respond_out.write(handle(lp_chain(Some(respond))));
        ask_out.write(handle(lp_chain(Some(ask))));
        Ok(())
    })
}

/// Advances the chain to a larger counter and erases the old chain keys. A step to the current counter does
/// nothing as long as that counter has not given its batch. `RunTampered` (16) on a tampered chain. On an
/// error the chain stays as it was.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_chain_advance(chain: *mut lp_chain, to_ctr: u64) -> i32 {
    run(|| unsafe { chain_key_mut(chain)?.advance(to_ctr) })
}

/// What the chain reports about itself: the counter, the direction (0 or 1), the end of the chain, the number
/// of entries `K + C` of a batch, whether the key exchange ran with a verified peer, and whether a canary
/// failed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_chain_status(
    chain: *const lp_chain,
    counter_out: *mut u64,
    direction_out: *mut u8,
    not_after_unix_s_out: *mut u64,
    entries_out: *mut u8,
    peer_verified_out: *mut bool,
    tampered_out: *mut bool,
) -> i32 {
    run(|| unsafe {
        required(&[
            counter_out.cast_const().cast(),
            direction_out.cast_const().cast(),
            not_after_unix_s_out.cast_const().cast(),
            entries_out.cast_const().cast(),
            peer_verified_out.cast_const().cast(),
            tampered_out.cast_const().cast(),
        ])?;
        let chain = chain_key(chain)?;
        counter_out.write(chain.counter());
        direction_out.write(chain.direction());
        not_after_unix_s_out.write(chain.not_after_unix_s());
        // At most 32 entries.
        entries_out.write(chain.entries() as u8);
        peer_verified_out.write(chain.peer_verified());
        tampered_out.write(chain.tampered());
        Ok(())
    })
}

/// Exports the chain so a device can keep it across restarts. It holds B's last cell: store the bytes like a
/// key, on the device only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_chain_export(
    chain: *const lp_chain,
    chain_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[chain_out.cast()])?;
        chain_out.write(buffer(&chain_key(chain)?.export()));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_chain_import(
    chain_bytes: *const u8,
    chain_len: usize,
    chain_out: *mut *mut lp_chain,
) -> i32 {
    run(|| unsafe {
        required(&[chain_out.cast()])?;
        chain_out.write(handle(lp_chain(Some(ChainKey::from_bytes(bytes(
            chain_bytes,
            chain_len,
        )?)?))));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_chain_free(chain: *mut lp_chain) {
    if !chain.is_null() {
        unsafe { free_erased(chain) };
    }
}

/// B. `server_key` is B's server key of today. With `has_position` 1 the batch holds the own sticky cell of
/// `lat` and `lng`, with 0 a value that matches nothing; another value gives `InvalidConfig` (2). Upload on a fixed schedule, never because the
/// position changed. The call moves the chain to the next counter and erases the chain key of this run, so
/// the batch cannot be created again: keep it until it is sent. `RunTampered` (16) on a tampered chain,
/// `InvalidConfig` (2) for an asking chain, `Expired` (11) after the end of the chain or with a key of another day, `TooSoon` (13) within the minimum
/// interval. On an error the chain stays as it was.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_responder_batch(
    chain: *mut lp_chain,
    server_key: *const lp_secret,
    has_position: u8,
    lat: f64,
    lng: f64,
    now_unix_s: u64,
    batch_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        let p = position(has_position, lat, lng)?;
        required(&[batch_out.cast()])?;
        let batch = pet::responder_batch(
            chain_key_mut(chain)?,
            self::server_key(server_key)?,
            p,
            now_unix_s,
        )?;
        batch_out.write(buffer(batch.as_bytes()));
        Ok(())
    })
}

/// A. Advance the chain to B's counter first. `server_key` is A's server key of today. With `has_position`
/// 0 the batch holds padding only and has the same size; `has_position` as in `lp_pet_responder_batch`. A counter gives one batch: a second
/// call gives `StaleCounter` (8). The chain stays at this counter until `lp_pet_finish` has read the answer.
/// `InvalidConfig` (2) for a responding chain, `RunTampered` (16) and `Expired` (11) as in
/// `lp_pet_responder_batch`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_initiator_batch(
    chain: *mut lp_chain,
    server_key: *const lp_secret,
    has_position: u8,
    lat: f64,
    lng: f64,
    now_unix_s: u64,
    batch_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        let p = position(has_position, lat, lng)?;
        required(&[batch_out.cast()])?;
        let batch = pet::initiator_batch(
            chain_key_mut(chain)?,
            self::server_key(server_key)?,
            p,
            now_unix_s,
        )?;
        batch_out.write(buffer(batch.as_bytes()));
        Ok(())
    })
}

/// Server: keeps a batch from B. `b_key` is the server key of the account that holds B's role, advanced to
/// `at_unix_s`, the server's clock. `state` is empty before the first batch. `AuthFailed` (15) for a wrong
/// tag, `Expired` (11) for a key day that is neither today, nor yesterday within the grace, nor tomorrow within
/// the last 300 s before midnight UTC (a device clock that runs ahead), `StaleCounter` (8) for a counter that is
/// not larger.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_server_store(
    b_key: *const lp_secret,
    state: *const u8,
    state_len: usize,
    b_batch: *const u8,
    b_len: usize,
    at_unix_s: u64,
    state_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[state_out.cast()])?;
        let state = PetServerState::from_bytes(bytes(state, state_len)?)?;
        let batch = ResponderBatch::from_bytes(bytes(b_batch, b_len)?)?;
        let next = pet::server_store(server_key(b_key)?, &state, &batch, at_unix_s)?;
        state_out.write(buffer(&next.to_bytes()));
        Ok(())
    })
}

/// Server: answers a batch from A and uses up the batch from B. `a_key` is the server key of A's account,
/// advanced to `at_unix_s`; the state holds the `r_i` of B's batch from `lp_pet_server_store`. A batch from B
/// that arrived more than `max_age_s` seconds before gives `Expired` (11); an answer also drops every other
/// batch of B older than that. Save `state_out` before the answer goes out, and only if the stored state still
/// has the revision of `state` (`lp_pet_server_revision`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_server_eval(
    a_key: *const lp_secret,
    state: *const u8,
    state_len: usize,
    a_batch: *const u8,
    a_len: usize,
    at_unix_s: u64,
    max_age_s: u32,
    batch_out: *mut lp_buffer,
    state_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[batch_out.cast(), state_out.cast()])?;
        let state = PetServerState::from_bytes(bytes(state, state_len)?)?;
        let (answer, next) = pet::server_eval(
            server_key(a_key)?,
            &state,
            &InitiatorBatch::from_bytes(bytes(a_batch, a_len)?)?,
            at_unix_s,
            max_age_s,
        )?;
        batch_out.write(buffer(answer.as_bytes()));
        state_out.write(buffer(&next.to_bytes()));
        Ok(())
    })
}

/// Server: number of changes of a state so far, 0 for an empty one. Store a new state only if the stored one
/// still has the revision the call started from.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_server_revision(
    state: *const u8,
    state_len: usize,
    revision_out: *mut u64,
) -> i32 {
    run(|| unsafe {
        required(&[revision_out.cast_const().cast()])?;
        revision_out.write(PetServerState::from_bytes(bytes(state, state_len)?)?.revision());
        Ok(())
    })
}

/// Server: the counters of the batches from B that A can still answer, 8 bytes each, big-endian. The server
/// tells A these.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_server_pending(
    state: *const u8,
    state_len: usize,
    counters_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[counters_out.cast()])?;
        let pending = PetServerState::from_bytes(bytes(state, state_len)?)?.pending();
        let encoded: Vec<u8> = pending.iter().flat_map(|c| c.to_be_bytes()).collect();
        counters_out.write(buffer(&encoded));
        Ok(())
    })
}

/// A: `close_out` is true if one of A's candidate cells equals B's cell. A result moves the chain to the next
/// counter. A failed canary gives `RunTampered` (16), erases the chain key and marks the chain, so every later
/// call fails the same way: store its export then too. `InvalidConfig` (2) for a responding chain,
/// `Malformed` (3) and `StaleCounter` (8) leave the chain as it was.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_finish(
    chain: *mut lp_chain,
    server_batch: *const u8,
    len: usize,
    close_out: *mut bool,
) -> i32 {
    run(|| unsafe {
        required(&[close_out.cast()])?;
        let answer = ServerBatch::from_bytes(bytes(server_batch, len)?)?;
        close_out.write(pet::finish(chain_key_mut(chain)?, &answer)?);
        Ok(())
    })
}

// client on a fixed schedule

/// Makes a client from the two chains of `lp_pet_chains`, in the order it returns them, and a copy of the
/// device's server key, which stays in `server_key`. The client keeps its own copy up to date. On success the
/// chains move into the client: both handles are used up and must still be freed. The same handle twice, or
/// chains that do not belong to one pair and settings or are swapped, give `Malformed` (3) or
/// `InvalidConfig` (2), and a `server_key` handle that holds no server key gives `InvalidKey` (5); each
/// leaves both handles as they were. An app that uploads uses the client; the chain functions stay exported
/// for tests and other channels.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_client_new(
    respond: *mut lp_chain,
    ask: *mut lp_chain,
    server_key: *const lp_secret,
    client_out: *mut *mut lp_client,
) -> i32 {
    run(|| unsafe {
        required(&[client_out.cast()])?;
        // One handle twice would give two mutable references to one chain below.
        if ptr::eq(respond, ask) {
            return Err(Error::Malformed);
        }
        let copy = |chain| ChainKey::from_bytes(&chain_key(chain)?.export());
        let chains = (copy(respond)?, copy(ask)?);
        let key = ServerKey::from_bytes(&self::server_key(server_key)?.export())?;
        let client = Client::new(chains, key)?;
        // Dropped in place, which erases them, only once the client exists.
        drop(take_erased(&mut (*respond).0));
        drop(take_erased(&mut (*ask).0));
        client_out.write(handle(lp_client(client)));
        Ok(())
    })
}

/// The batches of the slot of `now_unix_s`: `responder_out` the batch in which this device responds,
/// `initiator_out` the one in which it asks. Send both, every slot. `has_position` is 1 with a position in
/// `lat` and `lng` and 0 without one, another value gives `InvalidConfig` (2); the batches have the same
/// sizes either way. `candidates_dropped_out` is true if the position had more candidate cells than `K`:
/// the asking batch then holds padding only and cannot match, but must be sent all the same.
///
/// The call is all or nothing: on an error the client stays as it was. Store `lp_pet_client_export` before
/// the batches are sent. `RunTampered` (16) once a canary failed, `Expired` (11) after the end of the chains
/// or after `lp_pet_client_renew`, also within the slot of the last batch, `TooSoon` (13) before
/// `lp_pet_client_next_tick` (also for a second call in the same slot).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_client_tick(
    client: *mut lp_client,
    has_position: u8,
    lat: f64,
    lng: f64,
    now_unix_s: u64,
    responder_out: *mut lp_buffer,
    initiator_out: *mut lp_buffer,
    candidates_dropped_out: *mut bool,
) -> i32 {
    run(|| unsafe {
        let p = position(has_position, lat, lng)?;
        required(&[
            responder_out.cast(),
            initiator_out.cast(),
            candidates_dropped_out.cast_const().cast(),
        ])?;
        let out = client_mut(client)?.tick(p, now_unix_s)?;
        responder_out.write(buffer(out.responder.as_bytes()));
        initiator_out.write(buffer(out.initiator.as_bytes()));
        candidates_dropped_out.write(out.candidates_dropped);
        Ok(())
    })
}

/// Reads the server's answer to the own asking batch. `close_out` is true if one of the own candidate cells
/// equals the peer's cell. Keep the result on the device: nothing the server or the network can see may
/// depend on it. `RunTampered` (16) if a canary failed: the client refuses every later slot, also after an
/// export and import. `StaleCounter` (8) for an answer of an earlier slot and `Malformed` (3) for one of
/// another pair leave the client as it was.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_client_process(
    client: *mut lp_client,
    server_batch: *const u8,
    len: usize,
    close_out: *mut bool,
) -> i32 {
    run(|| unsafe {
        required(&[close_out.cast()])?;
        let answer = ServerBatch::from_bytes(bytes(server_batch, len)?)?;
        let mut close = false;
        client_mut(client)?.process(&answer, |c| close = c)?;
        close_out.write(close);
        Ok(())
    })
}

/// Earliest Unix time at which `lp_pet_client_tick` gives the batches of the next slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_client_next_tick(
    client: *const lp_client,
    next_unix_s_out: *mut u64,
) -> i32 {
    run(|| unsafe {
        required(&[next_unix_s_out.cast_const().cast()])?;
        next_unix_s_out.write(client_ref(client)?.next_tick_unix_s());
        Ok(())
    })
}

/// `tampered_out` is true once a canary failed. The pair then needs a new key exchange.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_client_tampered(
    client: *const lp_client,
    tampered_out: *mut bool,
) -> i32 {
    run(|| unsafe {
        required(&[tampered_out.cast()])?;
        tampered_out.write(client_ref(client)?.tampered());
        Ok(())
    })
}

/// The client of the pair after a new key exchange. Takes the pair key out of `k_ab` as `lp_pet_chains`
/// does, with the responding chain of `client` as `previous`, and copies the client's server key. The new
/// client keeps the sticky cell and the time of the last batch. With a shorter `min_interval_s` its first tick
/// waits for the end of the old slot. On success `client` is used up: every later
/// `lp_pet_client_tick` on it gives `Expired` (11); free it and delete its stored export. A client after its
/// end, renewed already or with ended chains, gives `Expired` (11): renew before the end. A client that
/// never sent a batch, another `side_m` or `slot_s`, and the other errors of `lp_pet_chains` give their code
/// and leave `client` and `k_ab` as they were; start a client that never sent a batch with
/// `lp_pet_chains` and `lp_pet_client_new` instead.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_client_renew(
    client: *mut lp_client,
    k_ab: *mut lp_secret,
    pair_id: *const u8,
    config: *const lp_pet_config,
    now_unix_s: u64,
    client_out: *mut *mut lp_client,
) -> i32 {
    run(|| unsafe {
        required(&[client_out.cast()])?;
        let pair_id = *array(pair_id)?;
        let config = pet_config(config)?;
        let client = client_mut(client)?;
        let renewed = take_key(k_ab, |k| client.renew(k, pair_id, &config, now_unix_s))?;
        client_out.write(handle(lp_client(renewed)));
        Ok(())
    })
}

/// Exports the client for the device's key store: both chains and the server key, 309 or 349 bytes. It
/// holds keys and the device's last cell: store it like a key, on the device only and excluded from backups.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_client_export(
    client: *const lp_client,
    client_bytes_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[client_bytes_out.cast()])?;
        client_bytes_out.write(buffer(&client_ref(client)?.export()));
        Ok(())
    })
}

/// Loads an exported client. The checks of `lp_pet_client_new` apply and give `Malformed` (3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_client_import(
    client_bytes: *const u8,
    client_len: usize,
    client_out: *mut *mut lp_client,
) -> i32 {
    run(|| unsafe {
        required(&[client_out.cast()])?;
        let client = Client::from_bytes(bytes(client_bytes, client_len)?)?;
        client_out.write(handle(lp_client(client)));
        Ok(())
    })
}

/// Erases and frees a client.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_client_free(client: *mut lp_client) {
    if !client.is_null() {
        unsafe { free_erased(client) };
    }
}

// binding a pair to its identities on the server

/// Client: the registration after a key exchange of purpose `LP_PURPOSE_PEER`. `initiator_id` sent
/// `init_msg`, `responder_id` sent `resp_msg`. `server_key` is this client's server key of today.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_registration(
    server_key: *const lp_secret,
    initiator_id: *const u8,
    initiator_len: usize,
    responder_id: *const u8,
    responder_len: usize,
    init_msg: *const u8,
    init_len: usize,
    resp_msg: *const u8,
    resp_len: usize,
    registration_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[registration_out.cast()])?;
        let registration = pet::registration(
            self::server_key(server_key)?,
            &identity_key(initiator_id, initiator_len)?,
            &identity_key(responder_id, responder_len)?,
            &InitMsg::from_bytes(bytes(init_msg, init_len)?)?,
            &RespMsg::from_bytes(bytes(resp_msg, resp_len)?)?,
        );
        registration_out.write(buffer(registration.as_bytes()));
        Ok(())
    })
}

/// Client: the claim of a pair whose key came over an existing channel. `own_id` is this client's identity
/// key, `peer_id` the other side's; the role of `k_ab`, which stays in its handle, puts them in order. If
/// both sides took the same role, their claims differ and the server never binds the pair.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_claim(
    server_key: *const lp_secret,
    own_id: *const u8,
    own_len: usize,
    peer_id: *const u8,
    peer_len: usize,
    k_ab: *const lp_secret,
    pair_id: *const u8,
    claim_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[claim_out.cast()])?;
        let claim = pet::claim(
            self::server_key(server_key)?,
            &identity_key(own_id, own_len)?,
            &identity_key(peer_id, peer_len)?,
            pair_key(k_ab)?,
            array(pair_id)?,
        );
        claim_out.write(buffer(claim.as_bytes()));
        Ok(())
    })
}

/// Server: the `pair_id` a registration names, computed from its transcript. The server looks up an earlier
/// registration with it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_registration_pair_id(
    registration: *const u8,
    len: usize,
    pair_id_out: *mut u8,
) -> i32 {
    run(|| unsafe {
        required(&[pair_id_out.cast_const().cast()])?;
        let pair_id = PairRegistration::from_bytes(bytes(registration, len)?)?.pair_id();
        ptr::copy_nonoverlapping(pair_id.as_ptr(), pair_id_out, 16);
        Ok(())
    })
}

/// Server: the `pair_id` a claim names.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_claim_pair_id(
    claim: *const u8,
    len: usize,
    pair_id_out: *mut u8,
) -> i32 {
    run(|| unsafe {
        required(&[pair_id_out.cast_const().cast()])?;
        let pair_id = PairClaim::from_bytes(bytes(claim, len)?)?.pair_id();
        ptr::copy_nonoverlapping(pair_id.as_ptr(), pair_id_out, 16);
        Ok(())
    })
}

/// Writes a binding: `bound_out` true and its fields, or false and zeros.
unsafe fn write_binding(
    binding: Option<PairBinding>,
    bound_out: *mut bool,
    pair_id_out: *mut u8,
    initiator_out: *mut u8,
    responder_out: *mut u8,
) {
    let (pair_id, initiator, responder) = binding.map_or(([0; 16], [0; 48], [0; 48]), |b| {
        (b.pair_id, b.initiator, b.responder)
    });
    unsafe {
        bound_out.write(binding.is_some());
        ptr::copy_nonoverlapping(pair_id.as_ptr(), pair_id_out, 16);
        ptr::copy_nonoverlapping(initiator.as_ptr(), initiator_out, 48);
        ptr::copy_nonoverlapping(responder.as_ptr(), responder_out, 48);
    }
}

/// An optional earlier message with its sender. Without `has_earlier` both pointers may be null.
unsafe fn earlier<T>(
    has_earlier: bool,
    message: *const u8,
    message_len: usize,
    sender: *const u8,
    parse: fn(&[u8]) -> Result<T, Error>,
) -> Result<Option<(T, [u8; 48])>, Error> {
    if !has_earlier {
        return Ok(None);
    }
    unsafe {
        Ok(Some((
            parse(bytes(message, message_len)?)?,
            *array(sender)?,
        )))
    }
}

/// Server: handles a registration that arrived from the account whose server key is `server_key`, advanced
/// to `at_unix_s`. The sender is the identity the account's exchange of purpose `LP_PURPOSE_SERVER`
/// authenticated (`lp_pet_server_key_peer`).
///
/// `has_earlier` and `already_bound` are 0 or 1, another value gives `InvalidConfig` (2). Without an
/// earlier registration (`has_earlier` 0) `bound_out` is false: store the registration and the
/// sender's fingerprint under its `pair_id` (`lp_pet_registration_pair_id`). With the stored registration of
/// that `pair_id` and that 48-byte fingerprint (`earlier_sender`), `bound_out` is true once the two senders differ and sent the same content; the other
/// outputs then hold the `pair_id` and the fingerprints of initiator and responder, otherwise zeros. In
/// direction 0 the initiator responds, in direction 1 the responder. `already_bound` tells whether this
/// `pair_id` is bound.
///
/// `Expired` (11) for a key day out of grace, `AuthFailed` (15) for a wrong tag, a sender the registration
/// does not name, one identity in both roles or a bound `pair_id`, `Malformed` (3) for other content.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_server_register(
    server_key: *const lp_secret,
    registration: *const u8,
    registration_len: usize,
    at_unix_s: u64,
    has_earlier: u8,
    earlier_registration: *const u8,
    earlier_len: usize,
    earlier_sender: *const u8,
    already_bound: u8,
    bound_out: *mut bool,
    pair_id_out: *mut u8,
    initiator_out: *mut u8,
    responder_out: *mut u8,
) -> i32 {
    run(|| unsafe {
        let (has_earlier, already_bound) = (flag(has_earlier)?, flag(already_bound)?);
        required(&[
            bound_out.cast_const().cast(),
            pair_id_out.cast_const().cast(),
            initiator_out.cast_const().cast(),
            responder_out.cast_const().cast(),
        ])?;
        let earlier = earlier(
            has_earlier,
            earlier_registration,
            earlier_len,
            earlier_sender,
            PairRegistration::from_bytes,
        )?;
        let binding = pet::server_register(
            self::server_key(server_key)?,
            &PairRegistration::from_bytes(bytes(registration, registration_len)?)?,
            at_unix_s,
            earlier.as_ref().map(|(r, s)| (r, s)),
            already_bound,
        )?;
        write_binding(
            binding,
            bound_out,
            pair_id_out,
            initiator_out,
            responder_out,
        );
        Ok(())
    })
}

/// Server: `lp_pet_server_register` for a claim of a pair key from an existing channel.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_server_claim(
    server_key: *const lp_secret,
    claim: *const u8,
    claim_len: usize,
    at_unix_s: u64,
    has_earlier: u8,
    earlier_claim: *const u8,
    earlier_len: usize,
    earlier_sender: *const u8,
    already_bound: u8,
    bound_out: *mut bool,
    pair_id_out: *mut u8,
    initiator_out: *mut u8,
    responder_out: *mut u8,
) -> i32 {
    run(|| unsafe {
        let (has_earlier, already_bound) = (flag(has_earlier)?, flag(already_bound)?);
        required(&[
            bound_out.cast_const().cast(),
            pair_id_out.cast_const().cast(),
            initiator_out.cast_const().cast(),
            responder_out.cast_const().cast(),
        ])?;
        let earlier = earlier(
            has_earlier,
            earlier_claim,
            earlier_len,
            earlier_sender,
            PairClaim::from_bytes,
        )?;
        let binding = pet::server_claim(
            self::server_key(server_key)?,
            &PairClaim::from_bytes(bytes(claim, claim_len)?)?,
            at_unix_s,
            earlier.as_ref().map(|(c, s)| (c, s)),
            already_bound,
        )?;
        write_binding(
            binding,
            bound_out,
            pair_id_out,
            initiator_out,
            responder_out,
        );
        Ok(())
    })
}

// release

/// Verifies the signature file of a release over its checksum file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_release_verify(
    checksums: *const u8,
    checksums_len: usize,
    signature: *const u8,
    signature_len: usize,
    release_key: *const u8,
    key_len: usize,
) -> i32 {
    run(|| unsafe {
        release::verify(
            bytes(checksums, checksums_len)?,
            &ReleaseSignature::from_bytes(bytes(signature, signature_len)?)?,
            &identity_key(release_key, key_len)?,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The helpers move a value that owns heap memory out exactly once, so Miri sees no double drop or leak.
    #[test]
    fn erased_moves_keep_the_value() {
        let mut slot = Some(vec![7u8; 3]);
        assert_eq!(take_erased(&mut slot), Some(vec![7; 3]));
        assert_eq!(slot, None);
        assert_eq!(take_erased(&mut slot), None);
        assert_eq!(unbox_erased(Box::new(vec![1u8, 2])), vec![1, 2]);
        unsafe { free_erased(Box::into_raw(Box::new(Some(vec![3u8; 4])))) };
    }

    /// A flag of the C ABI is 0 or 1. Any other byte is refused before a pointer is read, so a C caller
    /// cannot hand in a `bool` that Rust would not accept.
    #[test]
    fn a_flag_other_than_0_or_1_is_refused() {
        let null = ptr::null();
        let mut buf = lp_buffer {
            ptr: ptr::null_mut(),
            len: 0,
        };
        let (mut out, mut flag) = ([0u8; 48], false);
        let (mut id, mut first, mut second) = ([0u8; 16], [0u8; 48], [0u8; 48]);
        unsafe {
            assert_eq!(lp_identity_check_pin(2, null, null, 0, out.as_mut_ptr()), 2);
            for batch in [lp_pet_responder_batch, lp_pet_initiator_batch] {
                assert_eq!(
                    batch(ptr::null_mut(), ptr::null(), 2, 0.0, 0.0, 0, &mut buf),
                    2
                );
            }
            for register in [lp_pet_server_register, lp_pet_server_claim] {
                for (has_earlier, already_bound) in [(2, 0), (0, 2), (255, 1)] {
                    let code = register(
                        ptr::null(),
                        null,
                        0,
                        0,
                        has_earlier,
                        null,
                        0,
                        null,
                        already_bound,
                        &mut flag,
                        id.as_mut_ptr(),
                        first.as_mut_ptr(),
                        second.as_mut_ptr(),
                    );
                    assert_eq!(code, 2);
                }
            }
            let mut client = ptr::null_mut();
            assert_eq!(
                lp_pet_client_tick(
                    ptr::null_mut(),
                    2,
                    0.0,
                    0.0,
                    0,
                    &mut buf,
                    &mut buf,
                    &mut flag
                ),
                2
            );
            assert_eq!(lp_pet_client_import(null, 0, &mut client), 3);
        }
        assert!(buf.ptr.is_null() && !flag);
    }

    /// The id of a signed bundle is the SHA-384 of the signed part, without the two signatures.
    #[test]
    fn the_bundle_id_leaves_out_the_signatures() {
        let mut bundle = vec![0x11u8; SignedBundle::LEN];
        bundle[..3].copy_from_slice(&[2, 1, 2]);
        let mut id = [0u8; 48];
        assert_eq!(
            unsafe { lp_identity_bundle_id(bundle.as_ptr(), bundle.len(), id.as_mut_ptr()) },
            0
        );
        assert_eq!(id, SignedBundle::from_bytes(&bundle).unwrap().id());
        // Another signature, the same id.
        *bundle.last_mut().unwrap() ^= 1;
        let mut again = [0u8; 48];
        unsafe { lp_identity_bundle_id(bundle.as_ptr(), bundle.len(), again.as_mut_ptr()) };
        assert_eq!(again, id);
        let mut untouched = [7u8; 48];
        assert_eq!(
            unsafe { lp_identity_bundle_id(bundle.as_ptr(), 10, untouched.as_mut_ptr()) },
            3
        );
        assert_eq!(untouched, [7; 48]);
        assert_eq!(
            unsafe { lp_identity_bundle_id(bundle.as_ptr(), bundle.len(), ptr::null_mut()) },
            3
        );
    }

    /// A client cannot be made from one chain handle passed twice: that would give two mutable references
    /// to one chain. Null handles are refused, and the chains stay in their handles on an error.
    #[test]
    fn a_client_needs_two_distinct_chains() {
        let mut chain = lp_chain(None);
        let key = lp_secret(Secret::Key(None));
        let mut client = ptr::null_mut();
        unsafe {
            assert_eq!(
                lp_pet_client_new(&mut chain, &mut chain, &key, &mut client),
                3
            );
            assert_eq!(
                lp_pet_client_new(ptr::null_mut(), &mut chain, &key, &mut client),
                3
            );
            let mut other = lp_chain(None);
            assert_eq!(
                lp_pet_client_new(&mut chain, &mut other, &key, ptr::null_mut()),
                3
            );
        }
        assert!(client.is_null());
    }
}
