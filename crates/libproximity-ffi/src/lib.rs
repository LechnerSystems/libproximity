// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Stable C ABI of libproximity. All bindings call these functions.
//!
//! Every function returns 0 on success or the code of the error model. A null pointer, a text that is not
//! UTF-8 and a handle that was already used give `Malformed` (3). On an error no output is written.
//!
//! Secret keys stay inside the library. A function that creates one returns an `lp_secret` handle, and a
//! function that needs one takes the handle. A handle of the wrong kind gives `InvalidKey` (5). The bytes
//! of a secret leave the library only through [`lp_secret_export`].
//!
//! A panic inside the library gives `Internal` (12) where the target can unwind. Free the handles that
//! such a call used: their content may be half updated.
//!
//! A handle must not be used by two threads at the same time. The library does not lock it. Two concurrent
//! calls on one `lp_chain` are a data race, and both could get a message for the same counter. Different
//! handles can be used from different threads, and functions without a handle share no state.
//!
//! Output buffers belong to the library. Return each one with [`lp_buffer_free`], which erases it first.
//! A cell reference or a safety number in a buffer ends with a NUL byte that `len` counts, so `ptr` is a C
//! string.
//!
//! Safety: every pointer must be valid for the length given with it, a `[16]` or `[32]` parameter for that
//! many bytes, and every text must end with a NUL byte.
#![allow(non_camel_case_types)]
#![allow(clippy::missing_safety_doc, clippy::too_many_arguments)]

pub mod bridge;

use core::ffi::{CStr, c_char};
use core::{ptr, slice};

use libproximity::pairing::PairKey;
use libproximity::pairing::ake::{
    self, ConfirmMsg, InitMsg, InitState, Purpose, RespMsg, RespState,
};
use libproximity::pairing::identity::{self, IdentityKey, IdentitySecret, SignedBundle};
use libproximity::pairing::kem::{self, PublicBundle, SecretBundle};
use libproximity::pairing::pet::{
    self, ChainKey, InitiatorMsg, PetServerState, ResponderMsg, ServerMsg,
};
use libproximity::release::{self, ReleaseSignature};
use libproximity::{
    Bands, Cell, Error, Grid, LatLng, LimitConfig, LimitPolicy, LimitState, StickyCell, SybilState,
};
use zeroize::Zeroize;

/// Bytes allocated by the library.
#[repr(C)]
pub struct lp_buffer {
    pub ptr: *mut u8,
    pub len: usize,
}

/// State of a running key exchange. Opaque, contains secret values.
pub struct lp_ake_state(Option<Side>);

enum Side {
    Init(Box<InitState>),
    Resp(RespState),
}

/// Chain key of one direction. Opaque.
pub struct lp_chain(Option<ChainKey>);

/// A secret key of one of the three kinds below. Opaque, erased when freed.
pub struct lp_secret(Secret);

enum Secret {
    Identity(IdentitySecret),
    Kem(SecretBundle),
    /// Empty once `lp_pet_chains` took the key.
    Key(Option<PairKey>),
}

/// Kind of a secret: the secret of an identity key.
pub const LP_SECRET_IDENTITY: u8 = 1;
/// Kind of a secret: the secret of a KEM key pair.
pub const LP_SECRET_KEM: u8 = 2;
/// Kind of a secret: a pair key or a server key, 32 bytes.
pub const LP_SECRET_KEY: u8 = 3;

/// Purpose of a key exchange: two parties agree on a pair key.
pub const LP_PURPOSE_PEER: u8 = 1;
/// Purpose of a key exchange: a client and the server agree on the server key of the equality test.
pub const LP_PURPOSE_SERVER: u8 = 2;

/// Thresholds of the limits. There are no default values: a field with the value 0 counts as missing.
#[repr(C)]
pub struct lp_limit_config {
    pub max_speed_m_s: u32,
    pub lockout_s: u32,
    pub max_cells_per_hour: u32,
    pub max_query_cells_per_target: u32,
    pub query_window_s: u32,
    pub max_accounts_per_origin: u32,
    pub sybil_window_s: u32,
}

type Res = Result<(), Error>;

/// Runs the body of a C function. A panic becomes `Internal`, so a defect in the library does not end the
/// process that loaded it.
fn run(f: impl FnOnce() -> Res) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .unwrap_or(Err(Error::Internal))
        .map_or_else(Error::code, |()| 0)
}

fn required(pointers: &[*const ()]) -> Res {
    if pointers.iter().any(|p| p.is_null()) {
        Err(Error::Malformed)
    } else {
        Ok(())
    }
}

unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], Error> {
    match (len, ptr.is_null()) {
        (0, _) => Ok(&[]),
        (_, true) => Err(Error::Malformed),
        (_, false) => Ok(unsafe { slice::from_raw_parts(ptr, len) }),
    }
}

unsafe fn array<'a, const N: usize>(ptr: *const u8) -> Result<&'a [u8; N], Error> {
    unsafe { ptr.cast::<[u8; N]>().as_ref() }.ok_or(Error::Malformed)
}

unsafe fn cell(reference: *const c_char) -> Result<Cell, Error> {
    required(&[reference.cast()])?;
    Cell::from_reference(
        unsafe { CStr::from_ptr(reference) }
            .to_str()
            .map_err(|_| Error::Malformed)?,
    )
}

fn buffer(data: &[u8]) -> lp_buffer {
    let data: Box<[u8]> = data.into();
    lp_buffer {
        len: data.len(),
        ptr: Box::into_raw(data).cast(),
    }
}

fn cell_buffer(cell: &Cell) -> lp_buffer {
    buffer(&[cell.reference().as_bytes(), &[0]].concat())
}

unsafe fn policy(config: *const lp_limit_config) -> Result<LimitPolicy, Error> {
    let c = unsafe { config.as_ref() }.ok_or(Error::Malformed)?;
    LimitPolicy::new(LimitConfig {
        max_speed_m_s: Some(c.max_speed_m_s),
        lockout_s: Some(c.lockout_s),
        max_cells_per_hour: Some(c.max_cells_per_hour),
        max_query_cells_per_target: Some(c.max_query_cells_per_target),
        query_window_s: Some(c.query_window_s),
        max_accounts_per_origin: Some(c.max_accounts_per_origin),
        sybil_window_s: Some(c.sybil_window_s),
    })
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

/// A pair key or server key. A handle whose key `lp_pet_chains` took is `Malformed`.
unsafe fn key<'a>(handle: *const lp_secret) -> Result<&'a PairKey, Error> {
    match unsafe { secret(handle) }? {
        Secret::Key(key) => key.as_ref().ok_or(Error::Malformed),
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

// grid and bands

/// Snaps a position to its cell. `precision_m` is 1000 or 10000. The bindings use 10000 by default.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_grid_snap(
    precision_m: u32,
    lat: f64,
    lng: f64,
    cell_ref_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[cell_ref_out.cast()])?;
        let cell = Grid::mgrs(precision_m)?.snap(LatLng { lat, lng })?;
        cell_ref_out.write(cell_buffer(&cell));
        Ok(())
    })
}

/// Snaps a position, but changes the cell only in a new time slot and beyond the margin. `prev` is the
/// `sticky_out` of the previous call, empty for the first position. Store `sticky_out` and pass it to
/// `lp_limits_check_move`. `cell_ref_out` is its cell, for example for `lp_bands_between`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_grid_snap_sticky(
    precision_m: u32,
    prev: *const u8,
    prev_len: usize,
    lat: f64,
    lng: f64,
    margin_m: u32,
    at_unix_s: u64,
    interval_s: u32,
    sticky_out: *mut lp_buffer,
    cell_ref_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[sticky_out.cast(), cell_ref_out.cast()])?;
        let prev = match bytes(prev, prev_len)? {
            [] => None,
            prev => Some(StickyCell::from_bytes(prev)?),
        };
        let next = Grid::mgrs(precision_m)?.snap_sticky(
            prev.as_ref(),
            LatLng { lat, lng },
            margin_m,
            at_unix_s,
            interval_s,
        )?;
        sticky_out.write(buffer(&next.to_bytes()));
        cell_ref_out.write(cell_buffer(next.cell()));
        Ok(())
    })
}

/// Index of the band between two cells. An index equal to `n` means: beyond the largest limit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_bands_between(
    limits_m: *const u32,
    n: usize,
    cell_ref_a: *const c_char,
    cell_ref_b: *const c_char,
    band_out: *mut u8,
) -> i32 {
    run(|| unsafe {
        required(&[limits_m.cast(), band_out.cast()])?;
        let bands = Bands::new(slice::from_raw_parts(limits_m, n))?;
        band_out.write(bands.between(&cell(cell_ref_a)?, &cell(cell_ref_b)?)?.index);
        Ok(())
    })
}

// limits: `state` is the state the application stored, empty before the first call. Decision: 0 allow,
// 1 degrade, 2 deny.

/// Checks a new own position, the `sticky_out` of `lp_grid_snap_sticky`. A bare cell reference is refused.
/// Store `state_out` in place of `state`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_limits_check_move(
    config: *const lp_limit_config,
    state: *const u8,
    state_len: usize,
    to: *const u8,
    to_len: usize,
    at_unix_s: i64,
    decision_out: *mut u8,
    state_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[decision_out.cast(), state_out.cast()])?;
        let state = LimitState::from_bytes(bytes(state, state_len)?)?;
        let to = StickyCell::from_bytes(bytes(to, to_len)?)?;
        let (decision, next) = libproximity::check_move(&policy(config)?, &state, &to, at_unix_s);
        decision_out.write(decision as u8);
        state_out.write(buffer(&next.to_bytes()));
        Ok(())
    })
}

/// Checks a query for a target from the cell that `lp_limits_check_move` accepted last. Without one the
/// decision is deny. Store `state_out` in place of `state`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_limits_check_query(
    config: *const lp_limit_config,
    state: *const u8,
    state_len: usize,
    target: *const u8,
    at_unix_s: i64,
    decision_out: *mut u8,
    state_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[decision_out.cast(), state_out.cast()])?;
        let state = LimitState::from_bytes(bytes(state, state_len)?)?;
        let (decision, next) =
            libproximity::check_query(&policy(config)?, &state, *array(target)?, at_unix_s);
        decision_out.write(decision as u8);
        state_out.write(buffer(&next.to_bytes()));
        Ok(())
    })
}

/// Counts the accounts of one device or network that query the same target. `signal_out` is true when
/// there are more than the configured number. `state` is stored per target and device or network.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_limits_check_sybil(
    config: *const lp_limit_config,
    state: *const u8,
    state_len: usize,
    account: *const u8,
    at_unix_s: i64,
    signal_out: *mut bool,
    state_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[signal_out.cast(), state_out.cast()])?;
        let state = SybilState::from_bytes(bytes(state, state_len)?)?;
        let (signal, next) =
            libproximity::check_sybil(&policy(config)?, &state, *array(account)?, at_unix_s);
        signal_out.write(signal);
        state_out.write(buffer(&next.to_bytes()));
        Ok(())
    })
}

// secrets

/// Loads a secret that [`lp_secret_export`] returned. `kind` is one of the `LP_SECRET_` values, any other
/// value gives `InvalidConfig` (2). A pair key or server key from another channel is loaded as 32 bytes
/// with `LP_SECRET_KEY`.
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
            LP_SECRET_KEY => {
                let key = <[u8; 32]>::try_from(data).map_err(|_| Error::Malformed)?;
                Secret::Key(Some(PairKey::from_bytes(key)))
            }
            _ => return Err(Error::InvalidConfig),
        };
        secret_out.write(handle(lp_secret(secret)));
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
        });
        Ok(())
    })
}

/// Erases and frees a secret.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_secret_free(secret: *mut lp_secret) {
    if !secret.is_null() {
        drop(unsafe { Box::from_raw(secret) });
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
        let key = IdentityKey::from_bytes(bytes(id_public, id_len)?)?;
        identity::verify_bundle(
            &key,
            &SignedBundle::from_bytes(bytes(signed_bundle, signed_len)?)?,
            now_unix_s,
        )
        .map(drop)
    })
}

/// SHA-384 of the identity key, 48 bytes. Two people compare it over a channel the server does not control.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_identity_fingerprint(
    id_public: *const u8,
    id_len: usize,
    fingerprint_out: *mut u8,
) -> i32 {
    run(|| unsafe {
        required(&[fingerprint_out.cast_const().cast()])?;
        let key = IdentityKey::from_bytes(bytes(id_public, id_len)?)?;
        ptr::copy_nonoverlapping(key.fingerprint().as_ptr(), fingerprint_out, 48);
        Ok(())
    })
}

/// Safety number of two identity keys: 60 digits, the same whichever key is `own_id`. Two people compare it
/// at a distance to detect a swapped key.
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
        let own = IdentityKey::from_bytes(bytes(own_id, own_len)?)?;
        let peer = IdentityKey::from_bytes(bytes(peer_id, peer_len)?)?;
        let number = identity::safety_number(&own, &peer);
        number_out.write(buffer(&[number.as_bytes(), &[0]].concat()));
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
    peer_id: IdentityKey,
    peer: SignedBundle,
}

unsafe fn parties<'a>(
    purpose: u8,
    own_secret: *const lp_secret,
    own_signed: *const u8,
    own_signed_len: usize,
    own_id: *const u8,
    own_id_len: usize,
    peer_id: *const u8,
    peer_id_len: usize,
    peer_signed: *const u8,
    peer_signed_len: usize,
) -> Result<Parties<'a>, Error> {
    unsafe {
        Ok(Parties {
            purpose: Purpose::try_from(purpose)?,
            own: kem_secret(own_secret)?,
            own_signed: SignedBundle::from_bytes(bytes(own_signed, own_signed_len)?)?,
            own_id: IdentityKey::from_bytes(bytes(own_id, own_id_len)?)?,
            peer_id: IdentityKey::from_bytes(bytes(peer_id, peer_id_len)?)?,
            peer: SignedBundle::from_bytes(bytes(peer_signed, peer_signed_len)?)?,
        })
    }
}

/// A, step 2. `purpose` is one of the `LP_PURPOSE_` values, any other value gives `InvalidConfig` (2). Both
/// sides must name the same purpose, or the exchange fails with `ConfirmationFailed` (7).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_ake_start(
    purpose: u8,
    own_secret: *const lp_secret,
    own_signed: *const u8,
    own_signed_len: usize,
    own_id: *const u8,
    own_id_len: usize,
    peer_id: *const u8,
    peer_id_len: usize,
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
            peer_id,
            peer_id_len,
            peer_signed,
            peer_signed_len,
        )?;
        let (state, msg) = ake::start(
            p.purpose,
            p.own,
            &p.own_signed,
            &p.own_id,
            &p.peer_id,
            &p.peer,
            now_unix_s,
        )?;
        state_out.write(handle(lp_ake_state(Some(Side::Init(Box::new(state))))));
        init_msg_out.write(buffer(msg.as_bytes()));
        Ok(())
    })
}

/// B, step 3. `purpose` as in `lp_ake_start`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_ake_respond(
    purpose: u8,
    own_secret: *const lp_secret,
    own_signed: *const u8,
    own_signed_len: usize,
    own_id: *const u8,
    own_id_len: usize,
    peer_id: *const u8,
    peer_id_len: usize,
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
            peer_id,
            peer_id_len,
            peer_signed,
            peer_signed_len,
        )?;
        let init = InitMsg::from_bytes(bytes(init_msg, init_len)?)?;
        let (state, msg) = ake::respond(
            p.purpose,
            p.own,
            &p.own_signed,
            &p.own_id,
            &p.peer_id,
            &p.peer,
            &init,
            now_unix_s,
        )?;
        state_out.write(handle(lp_ake_state(Some(Side::Resp(state)))));
        resp_msg_out.write(buffer(msg.as_bytes()));
        Ok(())
    })
}

/// A, step 4. `key_out` receives the agreed key as a secret of the kind `LP_SECRET_KEY`, `pair_id_out` the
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
        let Some(Side::Init(init)) = state.0.take() else {
            return Err(Error::Malformed);
        };
        let (key, pair_id, confirm) = ake::finish(*init, &resp)?;
        key_out.write(key_handle(key));
        ptr::copy_nonoverlapping(pair_id.as_ptr(), pair_id_out, 16);
        confirm_msg_out.write(buffer(confirm.as_bytes()));
        Ok(())
    })
}

/// B, step 5. `key_out`, `pair_id_out` and the use of the state as in `lp_ake_finish`.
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
        let Some(Side::Resp(resp)) = state.0.take() else {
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
        drop(unsafe { Box::from_raw(state) });
    }
}

// private equality test

/// Starts one chain per direction. Takes the pair key out of `k_ab`: the handle is used up and must still
/// be freed. `pair_id` has 16 bytes and comes from the key exchange. Both sides use the same `side_m`, at
/// least 1000. The chains give no message after `not_after_unix_s`, which lies after `now_unix_s` and at
/// most 30 days later. B sends at most one message per grid every `min_interval_s` seconds, not 0. On an
/// error, for example `InvalidConfig` (2), `k_ab` keeps the key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_chains(
    k_ab: *mut lp_secret,
    pair_id: *const u8,
    side_m: u32,
    not_after_unix_s: u64,
    min_interval_s: u32,
    now_unix_s: u64,
    dir0_out: *mut *mut lp_chain,
    dir1_out: *mut *mut lp_chain,
) -> i32 {
    run(|| unsafe {
        required(&[dir0_out.cast(), dir1_out.cast()])?;
        let pair_id = *array(pair_id)?;
        let slot = match k_ab.as_mut().map(|s| &mut s.0) {
            Some(Secret::Key(slot)) => slot,
            Some(_) => return Err(Error::InvalidKey),
            None => return Err(Error::Malformed),
        };
        // A clone goes into the chains, so the handle keeps the key if they cannot start. The clone avoids
        // the plain `[u8; 32]` copy that `export` and `from_bytes` would leave on the stack.
        let copy = slot.as_ref().ok_or(Error::Malformed)?.clone();
        let (dir0, dir1) = pet::chains(
            copy,
            pair_id,
            side_m,
            not_after_unix_s,
            min_interval_s,
            now_unix_s,
        )?;
        drop(slot.take());
        dir0_out.write(handle(lp_chain(Some(dir0))));
        dir1_out.write(handle(lp_chain(Some(dir1))));
        Ok(())
    })
}

/// Advances the chain to a larger counter and erases the old chain keys. A step to the current counter does
/// nothing as long as that counter has not given its message. On an error the chain stays as it was.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_chain_advance(chain: *mut lp_chain, to_ctr: u64) -> i32 {
    run(|| unsafe {
        let chain = chain.as_mut().ok_or(Error::Malformed)?;
        chain.0.as_mut().ok_or(Error::Malformed)?.advance(to_ctr)
    })
}

/// Exports the chain so a device can keep it across restarts. Store the bytes like a key.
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
        drop(unsafe { Box::from_raw(chain) });
    }
}

/// B. `k_srv` is the server key, a secret of the kind `LP_SECRET_KEY`. `lat` and `lng` are the own
/// position, the chain computes its cell. `now_unix_s` is the clock of this device. The call moves the chain
/// to the next counter and erases the chain key of this run, so the message cannot be created again: keep
/// it until it is sent. Gives `Expired` (11) after the end of the chain and `TooSoon` (13) within the
/// minimum interval of the grid. On an error the chain stays as it was.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_responder_msg(
    chain: *mut lp_chain,
    k_srv: *const lp_secret,
    grid: u8,
    lat: f64,
    lng: f64,
    now_unix_s: u64,
    msg_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[msg_out.cast()])?;
        let p = LatLng { lat, lng };
        let msg = pet::responder_msg(chain_key_mut(chain)?, key(k_srv)?, grid, p, now_unix_s)?;
        msg_out.write(buffer(msg.as_bytes()));
        Ok(())
    })
}

/// A. `lat` and `lng` are the own position, `now_unix_s` the clock of this device. A counter gives one
/// message: a second call at the same counter gives `StaleCounter` (8). The chain stays at this counter until
/// `lp_pet_finish` has read the answer. Gives `Expired` (11) after the end of the chain.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_initiator_msg(
    chain: *mut lp_chain,
    grid: u8,
    lat: f64,
    lng: f64,
    now_unix_s: u64,
    msg_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[msg_out.cast()])?;
        let p = LatLng { lat, lng };
        let msg = pet::initiator_msg(chain_key_mut(chain)?, grid, p, now_unix_s)?;
        msg_out.write(buffer(msg.as_bytes()));
        Ok(())
    })
}

/// Server: keeps a message from B. `state` is empty before the first message. Rejects old counters.
/// `at_unix_s` is the server's clock.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_server_store(
    state: *const u8,
    state_len: usize,
    b_msg: *const u8,
    b_len: usize,
    at_unix_s: u64,
    state_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[state_out.cast()])?;
        let state = PetServerState::from_bytes(bytes(state, state_len)?)?;
        state_out.write(buffer(
            &pet::server_store(
                &state,
                &ResponderMsg::from_bytes(bytes(b_msg, b_len)?)?,
                at_unix_s,
            )?
            .to_bytes(),
        ));
        Ok(())
    })
}

/// Server: answers a message from A and uses up the message from B. Gives `Expired` if the message from B
/// arrived more than `max_age_s` seconds before `at_unix_s`, the server's clock. Save `state_out` before
/// the answer goes out, and only if the stored state still has the revision of `state`
/// (`lp_pet_server_revision`). `k_srv` is the server key of B, a secret of the kind `LP_SECRET_KEY`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_server_eval(
    k_srv: *const lp_secret,
    state: *const u8,
    state_len: usize,
    a_msg: *const u8,
    a_len: usize,
    at_unix_s: u64,
    max_age_s: u32,
    msg_out: *mut lp_buffer,
    state_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[msg_out.cast(), state_out.cast()])?;
        let state = PetServerState::from_bytes(bytes(state, state_len)?)?;
        let (msg, next) = pet::server_eval(
            key(k_srv)?,
            &state,
            &InitiatorMsg::from_bytes(bytes(a_msg, a_len)?)?,
            at_unix_s,
            max_age_s,
        )?;
        msg_out.write(buffer(msg.as_bytes()));
        state_out.write(buffer(&next.to_bytes()));
        Ok(())
    })
}

/// Server: number of changes of a state so far, 0 for an empty one. Each store and each answer returns a
/// state with the next revision. Store a state only if the stored one still has the revision the call
/// started from.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_server_revision(
    state: *const u8,
    state_len: usize,
    revision_out: *mut u64,
) -> i32 {
    run(|| unsafe {
        required(&[revision_out.cast()])?;
        revision_out.write(PetServerState::from_bytes(bytes(state, state_len)?)?.revision());
        Ok(())
    })
}

/// A: reads the result. A result moves the chain to the next counter and erases the chain key of this run.
/// On an error the chain stays as it was.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_finish(
    chain: *mut lp_chain,
    grid: u8,
    server_msg: *const u8,
    len: usize,
    equal_out: *mut bool,
) -> i32 {
    run(|| unsafe {
        required(&[equal_out.cast()])?;
        equal_out.write(pet::finish(
            chain_key_mut(chain)?,
            grid,
            &ServerMsg::from_bytes(bytes(server_msg, len)?)?,
        )?);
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
        let key = IdentityKey::from_bytes(bytes(release_key, key_len)?)?;
        release::verify(
            bytes(checksums, checksums_len)?,
            &ReleaseSignature::from_bytes(bytes(signature, signature_len)?)?,
            &key,
        )
    })
}

/// Erases and frees a buffer of the library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_buffer_free(buf: lp_buffer) {
    if !buf.ptr.is_null() {
        let mut data = unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(buf.ptr, buf.len)) };
        data.zeroize();
    }
}
