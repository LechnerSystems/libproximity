//! Stable C ABI of libproximity. All bindings call these functions.
//!
//! Every function returns 0 on success or the code of the error model. A null pointer, a text that is not
//! UTF-8 and a handle that was already used give `Malformed` (3). On an error no output is written.
//!
//! A panic inside the library gives `Internal` (12) where the target can unwind. Free the handles that
//! such a call used: their content may be half updated.
//!
//! A handle must not be used by two threads at the same time. The library does not lock it. Two concurrent
//! calls on one `lp_chain` are a data race, and both could get a message for the same counter. Different
//! handles can be used from different threads, and functions without a handle share no state.
//!
//! Output buffers belong to the library. Return each one with [`lp_buffer_free`], which erases it first.
//! A cell reference in a buffer ends with a NUL byte that `len` counts, so `ptr` is a C string.
//!
//! Safety: every pointer must be valid for the length given with it, a `[16]` or `[32]` parameter for that
//! many bytes, and every text must end with a NUL byte.
#![allow(non_camel_case_types)]
#![allow(clippy::missing_safety_doc, clippy::too_many_arguments)]

pub mod bridge;

use core::ffi::{CStr, c_char};
use core::{ptr, slice};

use libproximity::pairing::PairKey;
use libproximity::pairing::ake::{self, ConfirmMsg, InitMsg, InitState, RespMsg, RespState};
use libproximity::pairing::identity::{self, IdentityKey, IdentitySecret, SignedBundle};
use libproximity::pairing::kem::{self, PublicBundle, SecretBundle};
use libproximity::pairing::pet::{
    self, ChainKey, InitiatorMsg, PetServerState, ResponderMsg, ServerMsg,
};
use libproximity::release::{self, ReleaseSignature};
use libproximity::{
    Bands, Cell, Error, Grid, LatLng, LimitConfig, LimitPolicy, LimitState, SybilState,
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

unsafe fn pair_key(key: *const u8) -> Result<PairKey, Error> {
    Ok(PairKey::from_bytes(*unsafe { array(key) }?))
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

/// Snaps a position, but changes the cell only in a new time slot and beyond the margin.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_grid_snap_sticky(
    precision_m: u32,
    prev_cell_ref: *const c_char,
    lat: f64,
    lng: f64,
    margin_m: u32,
    prev_slot: u64,
    at_unix_s: u64,
    interval_s: u32,
    cell_ref_out: *mut lp_buffer,
    slot_out: *mut u64,
) -> i32 {
    run(|| unsafe {
        required(&[cell_ref_out.cast(), slot_out.cast()])?;
        let prev = cell(prev_cell_ref)?;
        let (next, slot) = Grid::mgrs(precision_m)?.snap_sticky(
            &prev,
            prev_slot,
            LatLng { lat, lng },
            margin_m,
            at_unix_s,
            interval_s,
        )?;
        cell_ref_out.write(cell_buffer(&next));
        slot_out.write(slot);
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

/// Checks a new own position. Store `state_out` in place of `state`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_limits_check_move(
    config: *const lp_limit_config,
    state: *const u8,
    state_len: usize,
    to_cell_ref: *const c_char,
    at_unix_s: i64,
    decision_out: *mut u8,
    state_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[decision_out.cast(), state_out.cast()])?;
        let state = LimitState::from_bytes(bytes(state, state_len)?)?;
        let (decision, next) =
            libproximity::check_move(&policy(config)?, &state, &cell(to_cell_ref)?, at_unix_s);
        decision_out.write(decision as u8);
        state_out.write(buffer(&next.to_bytes()));
        Ok(())
    })
}

/// Checks a query for a target from the own cell. Store `state_out` in place of `state`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_limits_check_query(
    config: *const lp_limit_config,
    state: *const u8,
    state_len: usize,
    target: *const u8,
    from_cell_ref: *const c_char,
    at_unix_s: i64,
    decision_out: *mut u8,
    state_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[decision_out.cast(), state_out.cast()])?;
        let state = LimitState::from_bytes(bytes(state, state_len)?)?;
        let (decision, next) = libproximity::check_query(
            &policy(config)?,
            &state,
            *array(target)?,
            &cell(from_cell_ref)?,
            at_unix_s,
        );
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

// identity and KEM keys

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_identity_generate(
    public_out: *mut lp_buffer,
    secret_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[public_out.cast(), secret_out.cast()])?;
        let (key, secret) = identity::generate()?;
        public_out.write(buffer(key.as_bytes()));
        secret_out.write(buffer(&secret.export()));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_identity_sign_bundle(
    id_secret: *const u8,
    id_len: usize,
    bundle: *const u8,
    bundle_len: usize,
    not_before_unix_s: u64,
    not_after_unix_s: u64,
    signed_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[signed_out.cast()])?;
        let secret = IdentitySecret::from_bytes(bytes(id_secret, id_len)?)?;
        let bundle = PublicBundle::from_bytes(bytes(bundle, bundle_len)?)?;
        signed_out.write(buffer(
            identity::sign_bundle(&secret, &bundle, not_before_unix_s, not_after_unix_s)?
                .as_bytes(),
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_kem_keypair(
    public_out: *mut lp_buffer,
    secret_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[public_out.cast(), secret_out.cast()])?;
        let (public, secret) = kem::keypair()?;
        public_out.write(buffer(public.as_bytes()));
        secret_out.write(buffer(&secret.export()));
        Ok(())
    })
}

// authenticated key exchange

struct Parties {
    own: SecretBundle,
    own_signed: SignedBundle,
    own_id: IdentityKey,
    peer_id: IdentityKey,
    peer: SignedBundle,
}

unsafe fn parties(
    own_secret: *const u8,
    own_secret_len: usize,
    own_signed: *const u8,
    own_signed_len: usize,
    own_id: *const u8,
    own_id_len: usize,
    peer_id: *const u8,
    peer_id_len: usize,
    peer_signed: *const u8,
    peer_signed_len: usize,
) -> Result<Parties, Error> {
    unsafe {
        Ok(Parties {
            own: SecretBundle::from_bytes(bytes(own_secret, own_secret_len)?)?,
            own_signed: SignedBundle::from_bytes(bytes(own_signed, own_signed_len)?)?,
            own_id: IdentityKey::from_bytes(bytes(own_id, own_id_len)?)?,
            peer_id: IdentityKey::from_bytes(bytes(peer_id, peer_id_len)?)?,
            peer: SignedBundle::from_bytes(bytes(peer_signed, peer_signed_len)?)?,
        })
    }
}

/// A, step 2.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_ake_start(
    own_secret: *const u8,
    own_secret_len: usize,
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
            own_secret,
            own_secret_len,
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
            &p.own,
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

/// B, step 3.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_ake_respond(
    own_secret: *const u8,
    own_secret_len: usize,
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
            own_secret,
            own_secret_len,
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
            &p.own,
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

/// A, step 4. Uses up the state, which must still be freed. `key_out` receives the 32 bytes of the pair key,
/// `pair_id_out` the 16 bytes of the identifier of the pair.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_ake_finish(
    state: *mut lp_ake_state,
    resp_msg: *const u8,
    resp_len: usize,
    key_out: *mut u8,
    pair_id_out: *mut u8,
    confirm_msg_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[key_out.cast(), pair_id_out.cast(), confirm_msg_out.cast()])?;
        let Some(Side::Init(init)) = state.as_mut().and_then(|s| s.0.take()) else {
            return Err(Error::Malformed);
        };
        let (key, pair_id, confirm) =
            ake::finish(*init, &RespMsg::from_bytes(bytes(resp_msg, resp_len)?)?)?;
        ptr::copy_nonoverlapping(key.export().as_ptr(), key_out, 32);
        ptr::copy_nonoverlapping(pair_id.as_ptr(), pair_id_out, 16);
        confirm_msg_out.write(buffer(confirm.as_bytes()));
        Ok(())
    })
}

/// B, step 5. Uses up the state, which must still be freed. `key_out` receives the 32 bytes of the pair key,
/// `pair_id_out` the 16 bytes of the identifier of the pair.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_ake_confirm(
    state: *mut lp_ake_state,
    confirm_msg: *const u8,
    confirm_len: usize,
    key_out: *mut u8,
    pair_id_out: *mut u8,
) -> i32 {
    run(|| unsafe {
        required(&[key_out.cast(), pair_id_out.cast()])?;
        let Some(Side::Resp(resp)) = state.as_mut().and_then(|s| s.0.take()) else {
            return Err(Error::Malformed);
        };
        let (key, pair_id) = ake::confirm(
            resp,
            &ConfirmMsg::from_bytes(bytes(confirm_msg, confirm_len)?)?,
        )?;
        ptr::copy_nonoverlapping(key.export().as_ptr(), key_out, 32);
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_cell(
    grid: u8,
    side_m: u32,
    lat: f64,
    lng: f64,
    cell_out: *mut u32,
) -> i32 {
    run(|| unsafe {
        required(&[cell_out.cast()])?;
        cell_out.write(pet::cell(grid, side_m, LatLng { lat, lng })?);
        Ok(())
    })
}

/// Starts one chain per direction. Overwrites the 32 bytes of `k_ab` with
/// zeros. `pair_id` has 16 bytes and comes from the key exchange.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_chains(
    k_ab: *mut u8,
    pair_id: *const u8,
    dir0_out: *mut *mut lp_chain,
    dir1_out: *mut *mut lp_chain,
) -> i32 {
    run(|| unsafe {
        required(&[k_ab.cast_const().cast(), dir0_out.cast(), dir1_out.cast()])?;
        let pair_id = *array(pair_id)?;
        let key = pair_key(k_ab)?;
        slice::from_raw_parts_mut(k_ab, 32).zeroize();
        let (dir0, dir1) = pet::chains(key, pair_id);
        dir0_out.write(handle(lp_chain(Some(dir0))));
        dir1_out.write(handle(lp_chain(Some(dir1))));
        Ok(())
    })
}

/// Advances the chain to a larger counter and erases the old chain key. On an error the chain stays as it was.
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

/// B. `k_srv` has 32 bytes. A counter gives one message: a second call at the same counter gives
/// `StaleCounter` (8). Send the first message again instead.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_responder_msg(
    chain: *mut lp_chain,
    k_srv: *const u8,
    grid: u8,
    cell: u32,
    msg_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[msg_out.cast()])?;
        msg_out.write(buffer(
            pet::responder_msg(chain_key_mut(chain)?, &pair_key(k_srv)?, grid, cell)?.as_bytes(),
        ));
        Ok(())
    })
}

/// A. A counter gives one message, as in `lp_pet_responder_msg`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_initiator_msg(
    chain: *mut lp_chain,
    grid: u8,
    cell: u32,
    msg_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[msg_out.cast()])?;
        msg_out.write(buffer(
            pet::initiator_msg(chain_key_mut(chain)?, grid, cell)?.as_bytes(),
        ));
        Ok(())
    })
}

/// Server: keeps a message from B. `state` is empty before the first message. Rejects old counters.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_server_store(
    state: *const u8,
    state_len: usize,
    b_msg: *const u8,
    b_len: usize,
    state_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[state_out.cast()])?;
        let state = PetServerState::from_bytes(bytes(state, state_len)?)?;
        state_out.write(buffer(
            &pet::server_store(&state, &ResponderMsg::from_bytes(bytes(b_msg, b_len)?)?)?
                .to_bytes(),
        ));
        Ok(())
    })
}

/// Server: answers a message from A and uses up the message from B. Save `state_out` in the same
/// indivisible step. `k_srv` has 32 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_server_eval(
    k_srv: *const u8,
    state: *const u8,
    state_len: usize,
    a_msg: *const u8,
    a_len: usize,
    msg_out: *mut lp_buffer,
    state_out: *mut lp_buffer,
) -> i32 {
    run(|| unsafe {
        required(&[msg_out.cast(), state_out.cast()])?;
        let state = PetServerState::from_bytes(bytes(state, state_len)?)?;
        let (msg, next) = pet::server_eval(
            &pair_key(k_srv)?,
            &state,
            &InitiatorMsg::from_bytes(bytes(a_msg, a_len)?)?,
        )?;
        msg_out.write(buffer(msg.as_bytes()));
        state_out.write(buffer(&next.to_bytes()));
        Ok(())
    })
}

/// A: reads the result.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_pet_finish(
    chain: *const lp_chain,
    grid: u8,
    server_msg: *const u8,
    len: usize,
    equal_out: *mut bool,
) -> i32 {
    run(|| unsafe {
        required(&[equal_out.cast()])?;
        equal_out.write(pet::finish(
            chain_key(chain)?,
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
