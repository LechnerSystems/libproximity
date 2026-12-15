// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Safe Rust calls into the C functions, for the binding crates (uniffi, napi-rs, wasm-pack).
//! This way every binding goes through the same C ABI. An error is the code of the error model.

use core::ptr::null_mut;
use std::ffi::CString;

use crate::*;

/// Error code for arguments that cannot be passed on: wrong length or a NUL byte in a text.
const MALFORMED: i32 = 3;
/// Error code for a number that is not a whole number in the range of its parameter.
const INVALID_CONFIG: i32 = 2;

pub type Result<T> = core::result::Result<T, i32>;
pub use crate::lp_limit_config as LimitConfig;

/// Name of an error code as in the error model.
pub fn error_name(code: i32) -> &'static str {
    const NAMES: [&str; 13] = [
        "InvalidCoordinate",
        "InvalidConfig",
        "Malformed",
        "UnsupportedVersion",
        "InvalidKey",
        "RandomFailure",
        "ConfirmationFailed",
        "StaleCounter",
        "SignatureInvalid",
        "UnsupportedSuite",
        "Expired",
        "Internal",
        "TooSoon",
    ];
    usize::try_from(code - 1)
        .ok()
        .and_then(|i| NAMES.get(i))
        .copied()
        .unwrap_or("Unknown")
}

fn check(code: i32) -> Result<()> {
    if code == 0 { Ok(()) } else { Err(code) }
}

fn empty() -> lp_buffer {
    lp_buffer {
        ptr: null_mut(),
        len: 0,
    }
}

/// Copies a buffer of the library and returns it. Only called after a function succeeded.
fn take(buf: lp_buffer) -> Vec<u8> {
    let data = unsafe { core::slice::from_raw_parts(buf.ptr, buf.len) }.to_vec();
    unsafe { lp_buffer_free(buf) };
    data
}

fn take_text(buf: lp_buffer) -> String {
    let mut data = take(buf);
    data.pop();
    String::from_utf8(data).expect("a cell reference or a safety number is ASCII")
}

fn text(s: &str) -> Result<CString> {
    CString::new(s).map_err(|_| MALFORMED)
}

/// A JavaScript number as an unsigned integer of the parameter's type. JavaScript would wrap a value
/// beyond the range and cut off a fraction without a word, so both fail here, as do a negative value and
/// NaN.
pub fn whole<T: TryFrom<u32>>(value: f64) -> Result<T> {
    if value.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&value) {
        T::try_from(value as u32).map_err(|_| INVALID_CONFIG)
    } else {
        Err(INVALID_CONFIG)
    }
}

fn fixed<const N: usize>(data: &[u8]) -> Result<*const u8> {
    if data.len() == N {
        Ok(data.as_ptr())
    } else {
        Err(MALFORMED)
    }
}

pub fn grid_snap(precision_m: u32, lat: f64, lng: f64) -> Result<String> {
    let mut out = empty();
    check(unsafe { lp_grid_snap(precision_m, lat, lng, &mut out) })?;
    Ok(take_text(out))
}

/// Returns the bytes to store and pass to `limits_check_move`, and the reference of their cell. `prev` is
/// empty for the first position.
pub fn grid_snap_sticky(
    precision_m: u32,
    prev: &[u8],
    lat: f64,
    lng: f64,
    margin_m: u32,
    at_unix_s: u64,
    interval_s: u32,
) -> Result<(Vec<u8>, String)> {
    let (mut sticky, mut cell_ref) = (empty(), empty());
    check(unsafe {
        lp_grid_snap_sticky(
            precision_m,
            prev.as_ptr(),
            prev.len(),
            lat,
            lng,
            margin_m,
            at_unix_s,
            interval_s,
            &mut sticky,
            &mut cell_ref,
        )
    })?;
    Ok((take(sticky), take_text(cell_ref)))
}

pub fn bands_between(limits_m: &[u32], cell_ref_a: &str, cell_ref_b: &str) -> Result<u8> {
    let (a, b, mut band) = (text(cell_ref_a)?, text(cell_ref_b)?, 0);
    check(unsafe {
        lp_bands_between(
            limits_m.as_ptr(),
            limits_m.len(),
            a.as_ptr(),
            b.as_ptr(),
            &mut band,
        )
    })?;
    Ok(band)
}

/// Returns the decision (0 allow, 1 degrade, 2 deny) and the new state. `to` comes from `grid_snap_sticky`.
pub fn limits_check_move(
    config: &LimitConfig,
    state: &[u8],
    to: &[u8],
    at_unix_s: i64,
) -> Result<(u8, Vec<u8>)> {
    let (mut decision, mut out) = (0, empty());
    check(unsafe {
        lp_limits_check_move(
            config,
            state.as_ptr(),
            state.len(),
            to.as_ptr(),
            to.len(),
            at_unix_s,
            &mut decision,
            &mut out,
        )
    })?;
    Ok((decision, take(out)))
}

/// Returns the decision (0 allow, 1 degrade, 2 deny) and the new state. `target` has 16 bytes. The query
/// counts from the cell that `limits_check_move` accepted last.
pub fn limits_check_query(
    config: &LimitConfig,
    state: &[u8],
    target: &[u8],
    at_unix_s: i64,
) -> Result<(u8, Vec<u8>)> {
    let (mut decision, mut out) = (0, empty());
    check(unsafe {
        lp_limits_check_query(
            config,
            state.as_ptr(),
            state.len(),
            fixed::<16>(target)?,
            at_unix_s,
            &mut decision,
            &mut out,
        )
    })?;
    Ok((decision, take(out)))
}

/// Returns the signal and the new state. `account` has 16 bytes.
pub fn limits_check_sybil(
    config: &LimitConfig,
    state: &[u8],
    account: &[u8],
    at_unix_s: i64,
) -> Result<(bool, Vec<u8>)> {
    let (mut signal, mut out) = (false, empty());
    check(unsafe {
        lp_limits_check_sybil(
            config,
            state.as_ptr(),
            state.len(),
            fixed::<16>(account)?,
            at_unix_s,
            &mut signal,
            &mut out,
        )
    })?;
    Ok((signal, take(out)))
}

/// A secret key that stays inside the library: an identity secret, the secret of a KEM key pair, or a pair
/// key or server key. Erased when dropped.
pub struct Secret(*mut lp_secret);

// Reads go through `&self` and do not change the secret. `pet_chains` empties it and needs `&mut`.
unsafe impl Send for Secret {}
unsafe impl Sync for Secret {}

impl Drop for Secret {
    fn drop(&mut self) {
        unsafe { lp_secret_free(self.0) }
    }
}

pub use crate::{
    LP_PURPOSE_PEER as PURPOSE_PEER, LP_PURPOSE_SERVER as PURPOSE_SERVER,
    LP_SECRET_IDENTITY as SECRET_IDENTITY, LP_SECRET_KEM as SECRET_KEM,
    LP_SECRET_KEY as SECRET_KEY,
};

impl Secret {
    /// Loads an exported secret and overwrites `bytes` with zeros. `kind` is one of the `SECRET_` values.
    pub fn import(kind: u8, bytes: &mut [u8]) -> Result<Secret> {
        let mut secret = null_mut();
        let code = unsafe { lp_secret_import(kind, bytes.as_ptr(), bytes.len(), &mut secret) };
        bytes.zeroize();
        check(code)?;
        Ok(Secret(secret))
    }

    /// The bytes of the secret, to keep it across restarts. Store them like a key.
    pub fn export(&self) -> Result<Vec<u8>> {
        let mut out = empty();
        check(unsafe { lp_secret_export(self.0, &mut out) })?;
        Ok(take(out))
    }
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

/// SHA-384 of the identity key.
pub fn identity_fingerprint(id_public: &[u8]) -> Result<[u8; 48]> {
    let mut out = [0; 48];
    check(unsafe {
        lp_identity_fingerprint(id_public.as_ptr(), id_public.len(), out.as_mut_ptr())
    })?;
    Ok(out)
}

/// Safety number of two identity keys: 60 digits, the same whichever key is `own`.
pub fn identity_safety_number(own: &[u8], peer: &[u8]) -> Result<String> {
    let mut out = empty();
    check(unsafe {
        lp_identity_safety_number(own.as_ptr(), own.len(), peer.as_ptr(), peer.len(), &mut out)
    })?;
    Ok(take_text(out))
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
/// identity key, then the identity key and signed bundle of the peer.
pub struct AkeParties<'a> {
    pub purpose: u8,
    pub own_secret: &'a Secret,
    pub own_signed: &'a [u8],
    pub own_id: &'a [u8],
    pub peer_id: &'a [u8],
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
            p.peer_id.as_ptr(),
            p.peer_id.len(),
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
            p.peer_id.as_ptr(),
            p.peer_id.len(),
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
    /// A, step 4: returns the agreed key, the identifier of the pair and the confirmation message.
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

    /// B, step 5: returns the agreed key and the identifier of the pair. Uses the state up as `finish` does.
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

/// Chain key of one direction.
pub struct Chain(*mut lp_chain);

// As for `AkeState`: changes need `&mut self`, reads do not change the chain. A message or a result changes it.
unsafe impl Send for Chain {}
unsafe impl Sync for Chain {}

impl Drop for Chain {
    fn drop(&mut self) {
        unsafe { lp_pet_chain_free(self.0) }
    }
}

/// Starts one chain per direction and takes the pair key out of `k_ab`, which is used up. `pair_id` has
/// 16 bytes and comes from the key exchange. Both sides use the same `side_m`. The chains end at
/// `not_after_unix_s`, at most 30 days after `now_unix_s`, and B sends at most one message per grid every
/// `min_interval_s` seconds. On an error `k_ab` keeps the key.
pub fn pet_chains(
    k_ab: &mut Secret,
    pair_id: &[u8],
    side_m: u32,
    not_after_unix_s: u64,
    min_interval_s: u32,
    now_unix_s: u64,
) -> Result<(Chain, Chain)> {
    let (mut dir0, mut dir1) = (null_mut(), null_mut());
    check(unsafe {
        lp_pet_chains(
            k_ab.0,
            fixed::<16>(pair_id)?,
            side_m,
            not_after_unix_s,
            min_interval_s,
            now_unix_s,
            &mut dir0,
            &mut dir1,
        )
    })?;
    Ok((Chain(dir0), Chain(dir1)))
}

impl Chain {
    pub fn import(bytes: &[u8]) -> Result<Chain> {
        let mut chain = null_mut();
        check(unsafe { lp_pet_chain_import(bytes.as_ptr(), bytes.len(), &mut chain) })?;
        Ok(Chain(chain))
    }

    pub fn export(&self) -> Result<Vec<u8>> {
        let mut out = empty();
        check(unsafe { lp_pet_chain_export(self.0, &mut out) })?;
        Ok(take(out))
    }

    pub fn advance(&mut self, to_ctr: u64) -> Result<()> {
        check(unsafe { lp_pet_chain_advance(self.0, to_ctr) })
    }

    /// B. `k_srv` is the server key, `lat` and `lng` the own position, `now_unix_s` the clock of this device.
    /// The call moves the chain to the next counter, so the message cannot be created again. 11 after the end
    /// of the chain, 13 within the minimum interval of the grid.
    pub fn responder_msg(
        &mut self,
        k_srv: &Secret,
        grid: u8,
        lat: f64,
        lng: f64,
        now_unix_s: u64,
    ) -> Result<Vec<u8>> {
        let mut out = empty();
        check(unsafe {
            lp_pet_responder_msg(self.0, k_srv.0, grid, lat, lng, now_unix_s, &mut out)
        })?;
        Ok(take(out))
    }

    /// A. A counter gives one message: a second call at the same counter fails with 8. 11 after the end of
    /// the chain.
    pub fn initiator_msg(
        &mut self,
        grid: u8,
        lat: f64,
        lng: f64,
        now_unix_s: u64,
    ) -> Result<Vec<u8>> {
        let mut out = empty();
        check(unsafe { lp_pet_initiator_msg(self.0, grid, lat, lng, now_unix_s, &mut out) })?;
        Ok(take(out))
    }

    /// A: true when both sides are in the same cell of this grid. A result moves the chain to the next counter.
    pub fn finish(&mut self, grid: u8, server_msg: &[u8]) -> Result<bool> {
        let mut equal = false;
        check(unsafe {
            lp_pet_finish(
                self.0,
                grid,
                server_msg.as_ptr(),
                server_msg.len(),
                &mut equal,
            )
        })?;
        Ok(equal)
    }
}

/// Server: returns the new state. `at_unix_s` is the server's clock.
pub fn pet_server_store(state: &[u8], b_msg: &[u8], at_unix_s: u64) -> Result<Vec<u8>> {
    let mut out = empty();
    check(unsafe {
        lp_pet_server_store(
            state.as_ptr(),
            state.len(),
            b_msg.as_ptr(),
            b_msg.len(),
            at_unix_s,
            &mut out,
        )
    })?;
    Ok(take(out))
}

/// Server: returns the answer for A and the new state. `k_srv` is the server key of B. A message from B
/// that arrived more than `max_age_s` seconds before `at_unix_s` gives `Expired`.
pub fn pet_server_eval(
    k_srv: &Secret,
    state: &[u8],
    a_msg: &[u8],
    at_unix_s: u64,
    max_age_s: u32,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let (mut msg, mut out) = (empty(), empty());
    check(unsafe {
        lp_pet_server_eval(
            k_srv.0,
            state.as_ptr(),
            state.len(),
            a_msg.as_ptr(),
            a_msg.len(),
            at_unix_s,
            max_age_s,
            &mut msg,
            &mut out,
        )
    })?;
    Ok((take(msg), take(out)))
}

/// Server: number of changes of a state so far. Store a new state only if the stored one still has the
/// revision the call started from.
pub fn pet_server_revision(state: &[u8]) -> Result<u64> {
    let mut revision = 0;
    check(unsafe { lp_pet_server_revision(state.as_ptr(), state.len(), &mut revision) })?;
    Ok(revision)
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
    use super::*;

    const CONFIG: LimitConfig = LimitConfig {
        max_speed_m_s: 70,
        lockout_s: 3600,
        max_cells_per_hour: 6,
        max_query_cells_per_target: 3,
        query_window_s: 86_400,
        max_accounts_per_origin: 2,
        sybil_window_s: 86_400,
    };

    #[test]
    fn a_number_outside_the_range_is_refused() {
        assert_eq!(whole::<u32>(10_000.0), Ok(10_000));
        assert_eq!(whole::<u32>(4_294_967_295.0), Ok(u32::MAX));
        assert_eq!(whole::<u8>(2.0), Ok(2));
        for bad in [
            -1.0,
            1000.9,
            4_294_967_296.0,
            4_294_977_296.0,
            f64::NAN,
            f64::INFINITY,
        ] {
            assert_eq!(whole::<u32>(bad), Err(2), "{bad}");
        }
        assert_eq!(whole::<u8>(256.0), Err(2));
    }

    /// A defect in the library must not end the process that loaded it.
    #[test]
    fn a_panic_becomes_an_error_code() {
        assert_eq!(crate::run(|| panic!("defect")), 12);
        assert_eq!(error_name(12), "Internal");
        assert_eq!(crate::run(|| Ok(())), 0);
    }

    #[test]
    fn layers_1_and_2_through_the_c_abi() {
        let vienna = grid_snap(10_000, 48.2082, 16.3738).unwrap();
        assert_eq!(vienna, "33UXP04");
        assert_eq!(grid_snap(500, 48.2082, 16.3738), Err(2));
        assert_eq!(grid_snap(10_000, 91.0, 0.0), Err(1));

        let (at_vienna, cell_ref) =
            grid_snap_sticky(10_000, &[], 48.2082, 16.3738, 200, 1_700_000_000, 600).unwrap();
        assert_eq!(cell_ref, vienna);
        // A later position in the same slot keeps the cell.
        let (same, cell_ref) = grid_snap_sticky(
            10_000,
            &at_vienna,
            47.0707,
            15.4395,
            200,
            1_700_000_060,
            600,
        )
        .unwrap();
        assert_eq!(
            (same.as_slice(), cell_ref.as_str()),
            (&at_vienna[..], "33UXP04")
        );
        assert_eq!(
            grid_snap_sticky(10_000, b"33UXP04", 48.2, 16.3, 200, 0, 600),
            Err(4)
        );
        let (at_graz, _) =
            grid_snap_sticky(10_000, &[], 47.0707, 15.4395, 200, 1_700_000_060, 600).unwrap();

        let graz = grid_snap(10_000, 47.0707, 15.4395).unwrap();
        assert_eq!(
            bands_between(&[10_000, 25_000, 50_000, 100_000], &vienna, &vienna),
            Ok(0)
        );
        assert_eq!(
            bands_between(&[10_000, 25_000, 50_000, 100_000], &vienna, &graz),
            Ok(4)
        );
        assert_eq!(bands_between(&[25_000, 10_000], &vienna, &graz), Err(2));

        // No accepted position yet: the query is denied.
        assert_eq!(limits_check_query(&CONFIG, &[], &[7; 16], 0).unwrap().0, 2);
        // A bare cell reference is refused.
        assert_eq!(
            limits_check_move(&CONFIG, &[], vienna.as_bytes(), 1_700_000_000),
            Err(4)
        );
        let (decision, state) = limits_check_move(&CONFIG, &[], &at_vienna, 1_700_000_000).unwrap();
        assert_eq!(decision, 0);
        // 145 km in one minute.
        let (decision, state) =
            limits_check_move(&CONFIG, &state, &at_graz, 1_700_000_060).unwrap();
        assert_eq!(decision, 2);
        assert_eq!(
            limits_check_query(&CONFIG, &state, &[7; 16], 1_700_000_100)
                .unwrap()
                .0,
            0
        );
        assert_eq!(
            limits_check_query(&CONFIG, &state, &[7; 15], 1_700_000_100),
            Err(3)
        );
        assert_eq!(
            limits_check_move(
                &LimitConfig {
                    lockout_s: 0,
                    ..CONFIG
                },
                &[],
                &at_vienna,
                0
            ),
            Err(2)
        );

        let mut sybil = Vec::new();
        let mut signals = Vec::new();
        for account in 1..=3u8 {
            let (signal, next) =
                limits_check_sybil(&CONFIG, &sybil, &[account; 16], 1_700_000_000).unwrap();
            signals.push(signal);
            sybil = next;
        }
        assert_eq!(signals, [false, false, true]);
    }

    /// The handles, buffers and error paths of layer 3 without key generation, signatures or the key
    /// exchange, so that Miri can check the unsafe code in seconds instead of hours.
    #[test]
    fn layer_3_handles_and_errors_through_the_c_abi() {
        // A secret is copied in, the caller's bytes are wiped, and the export gives the same bytes back.
        let mut bytes = [5u8; 32];
        let mut k_ab = Secret::import(SECRET_KEY, &mut bytes).unwrap();
        assert_eq!(bytes, [0; 32]);
        assert_eq!(k_ab.export().unwrap(), [5; 32]);
        assert_eq!(Secret::import(4, &mut [0; 32]).err(), Some(2));
        assert_eq!(Secret::import(SECRET_KEY, &mut [0; 31]).err(), Some(3));
        assert_eq!(Secret::import(SECRET_IDENTITY, &mut []).err(), Some(3));

        // Chains that cannot start leave the key in its handle. Chains that start take it out and survive an
        // export.
        let now = 1_700_000_000;
        let end = now + 86_400;
        assert_eq!(
            pet_chains(&mut k_ab, &[0; 15], 1000, end, 60, now).err(),
            Some(3)
        );
        for (side, end, interval) in [(999, end, 60), (1000, end, 0), (1000, now, 60)] {
            assert_eq!(
                pet_chains(&mut k_ab, &[9; 16], side, end, interval, now).err(),
                Some(2)
            );
        }
        assert_eq!(k_ab.export().unwrap(), [5; 32]);
        let (mut chain, other) = pet_chains(&mut k_ab, &[9; 16], 1000, end, 60, now).unwrap();
        assert_eq!(k_ab.export().err(), Some(3));
        drop(other);
        chain.advance(2).unwrap();
        assert_eq!(chain.advance(1), Err(8));

        // The checks of a message run before it uses up the counter.
        let k_srv = Secret::import(SECRET_KEY, &mut [7; 32]).unwrap();
        let before = chain.export().unwrap();
        assert_eq!(
            chain.responder_msg(&k_srv, 0, 91.0, 0.0, now).err(),
            Some(1)
        );
        assert_eq!(
            chain.responder_msg(&k_srv, 3, 48.2, 16.3, now).err(),
            Some(2)
        );
        assert_eq!(
            chain.responder_msg(&k_srv, 0, 48.2, 16.3, end + 1).err(),
            Some(11)
        );
        assert_eq!(chain.initiator_msg(0, 48.2, 16.3, end + 1).err(), Some(11));
        assert_eq!(chain.export().unwrap(), before);
        assert_eq!(
            chain
                .responder_msg(&k_srv, 0, 48.2, 16.3, now)
                .unwrap()
                .len(),
            49
        );
        chain.advance(3).unwrap();
        assert_eq!(
            chain.responder_msg(&k_srv, 0, 48.2, 16.3, now + 59).err(),
            Some(13)
        );
        assert_eq!(error_name(13), "TooSoon");
        let exported = chain.export().unwrap();
        assert_eq!(
            Chain::import(&exported).unwrap().export().unwrap(),
            exported
        );
        assert_eq!(
            Chain::import(&exported[..exported.len() - 1]).err(),
            Some(3)
        );
        assert_eq!(Chain::import(&[]).err(), Some(3));

        // Messages, states and keys that cannot be read are refused with an error code.
        assert_eq!(pet_server_revision(&[]), Ok(0));
        for garbage in [&[][..], &[1], &[1, 1, 1], &[0; 64]] {
            assert!(identity_fingerprint(garbage).is_err());
            assert!(identity_safety_number(garbage, garbage).is_err());
            assert!(identity_verify_bundle(garbage, garbage, 0).is_err());
            assert!(pet_server_revision(garbage).is_err() || garbage.is_empty());
            assert!(pet_server_store(&[], garbage, 0).is_err());
            assert!(pet_server_eval(&k_srv, &[], garbage, 0, 600).is_err());
            assert!(chain.finish(0, garbage).is_err());
            assert!(release_verify(b"checksums", garbage, garbage).is_err());
        }
    }

    // Key generation, signatures and the key exchange take hours under Miri. The test above covers the
    // unsafe code of layer 3 for Miri.
    #[test]
    #[cfg_attr(miri, ignore = "the cryptography takes hours under Miri")]
    fn layer_3_through_the_c_abi() {
        let now = 1_700_000_000;
        let side = || {
            let (id, id_secret) = identity_generate().unwrap();
            let (bundle, secret) = kem_keypair().unwrap();
            let signed = identity_sign_bundle(&id_secret, &bundle, now - 10, now + 10).unwrap();
            (id, secret, signed)
        };
        let (a_id, a_secret, a_signed) = side();
        let (b_id, b_secret, b_signed) = side();
        assert_eq!(identity_verify_bundle(&a_id, &a_signed, now), Ok(()));
        assert_eq!(identity_verify_bundle(&a_id, &a_signed, now + 11), Err(11));
        assert_eq!(identity_verify_bundle(&b_id, &a_signed, now), Err(9));
        assert_ne!(identity_fingerprint(&a_id), identity_fingerprint(&b_id));
        assert_eq!(identity_fingerprint(&a_id[1..]), Err(3));

        // A secret of the wrong kind is refused, and a secret survives an export.
        let (_, id_secret) = identity_generate().unwrap();
        let (bundle, _) = kem_keypair().unwrap();
        assert_eq!(
            identity_sign_bundle(&a_secret, &bundle, now - 10, now + 10),
            Err(5)
        );
        let mut exported = id_secret.export().unwrap();
        let restored = Secret::import(SECRET_IDENTITY, &mut exported).unwrap();
        assert!(exported.iter().all(|&b| b == 0));
        assert!(identity_sign_bundle(&restored, &bundle, now - 10, now + 10).is_ok());
        assert_eq!(Secret::import(4, &mut [0; 32]).err(), Some(2));
        assert_eq!(Secret::import(SECRET_KEY, &mut [0; 31]).err(), Some(3));

        let parties = |purpose| {
            (
                AkeParties {
                    purpose,
                    own_secret: &a_secret,
                    own_signed: &a_signed,
                    own_id: &a_id,
                    peer_id: &b_id,
                    peer_signed: &b_signed,
                },
                AkeParties {
                    purpose,
                    own_secret: &b_secret,
                    own_signed: &b_signed,
                    own_id: &b_id,
                    peer_id: &a_id,
                    peer_signed: &a_signed,
                },
            )
        };
        let (a, b) = parties(PURPOSE_PEER);
        assert_eq!(ake_start(&parties(3).0, now).err(), Some(2));
        // The two sides must name the same purpose.
        let (mut a_state, init) = ake_start(&a, now).unwrap();
        let (_, resp) = ake_respond(&parties(PURPOSE_SERVER).1, &init, now).unwrap();
        assert_eq!(a_state.finish(&resp).err(), Some(7));

        let (mut a_state, init) = ake_start(&a, now).unwrap();
        let (mut b_state, resp) = ake_respond(&b, &init, now).unwrap();
        // A call for the other role or a message that cannot be read leaves the state as it was.
        assert!(a_state.confirm(&resp).is_err());
        assert_eq!(a_state.finish(&resp[..resp.len() - 1]).err(), Some(3));
        assert_eq!(b_state.finish(&resp).err(), Some(3));
        let (mut a_key, pair_id, confirm) = a_state.finish(&resp).unwrap();
        assert_eq!(
            b_state.confirm(&confirm[..confirm.len() - 1]).err(),
            Some(3)
        );
        let (mut b_key, b_pair_id) = b_state.confirm(&confirm).unwrap();
        assert_eq!(pair_id, b_pair_id);
        assert_eq!(a_key.export(), b_key.export());
        assert_ne!(pair_id, [0; 16]);
        // A used state gives no second key.
        assert_eq!(a_state.finish(&resp).err(), Some(3));

        // A asks, B responds. Both use the chain of direction 0.
        let chains = |key: &mut Secret| pet_chains(key, &pair_id, 1000, now + 86_400, 60, now);
        let (mut a_chain, _) = chains(&mut a_key).unwrap();
        let (mut b_chain, _) = chains(&mut b_key).unwrap();
        // The pair key is gone from its handle.
        assert_eq!(a_key.export().err(), Some(3));
        assert_eq!(chains(&mut a_key).err(), Some(3));
        let k_srv = Secret::import(SECRET_KEY, &mut [5u8; 32]).unwrap();
        let here = (48.2082, 16.3738);
        assert_eq!(
            b_chain
                .responder_msg(&a_secret, 0, here.0, here.1, now)
                .err(),
            Some(5)
        );
        let elsewhere = (48.3, 16.5);
        let mut state = Vec::new();
        b_chain.advance(1).unwrap();
        a_chain.advance(1).unwrap();
        // Each run leaves both chains at the next counter, so no further step is needed. B waits the minimum
        // interval between two messages in the same grid.
        let mut t = now;
        for ((lat, lng), expected) in [(here, true), (elsewhere, false)] {
            t += 60;
            let from_b = b_chain.responder_msg(&k_srv, 0, here.0, here.1, t).unwrap();
            state = pet_server_store(&state, &from_b, 1000).unwrap();
            let from_a = a_chain.initiator_msg(0, lat, lng, t).unwrap();
            let (answer, next) = pet_server_eval(&k_srv, &state, &from_a, 1600, 600).unwrap();
            state = next;
            assert_eq!(a_chain.finish(0, &answer), Ok(expected));
        }
        // Two stores and two answers, and a message from B that is too old gets no answer.
        assert_eq!(pet_server_revision(&state), Ok(4));
        assert_eq!(pet_server_revision(&[]), Ok(0));
        let from_b = b_chain
            .responder_msg(&k_srv, 0, here.0, here.1, t + 60)
            .unwrap();
        state = pet_server_store(&state, &from_b, 1000).unwrap();
        let from_a = a_chain.initiator_msg(0, here.0, here.1, t).unwrap();
        assert_eq!(
            pet_server_eval(&k_srv, &state, &from_a, 1601, 600).err(),
            Some(11)
        );
        // A counter gives one message to A, and the chain does not go back.
        assert_eq!(a_chain.initiator_msg(0, here.0, here.1, t), Err(8));
        assert_eq!(a_chain.advance(3), Err(8));
        assert_eq!(a_chain.advance(2), Err(8));
        // The chain survives the failed step and an export.
        let mut restored = Chain::import(&a_chain.export().unwrap()).unwrap();
        assert_eq!(restored.initiator_msg(0, here.0, here.1, t), Err(8));
        restored.advance(4).unwrap();
        a_chain.advance(4).unwrap();
        assert_eq!(
            restored.initiator_msg(0, here.0, here.1, t),
            a_chain.initiator_msg(0, here.0, here.1, t)
        );

        // Both sides see the same safety number.
        let number = identity_safety_number(&a_id, &b_id).unwrap();
        assert_eq!(number.len(), 60);
        assert_eq!(identity_safety_number(&b_id, &a_id), Ok(number));

        assert_eq!(release_verify(b"checksums", &[1, 1, 0x0A], &a_id), Err(3));
    }
}
