//! Safe Rust calls into the C functions, for the binding crates (uniffi, napi-rs, wasm-pack).
//! This way every binding goes through the same C ABI. An error is the code of the error model.

use core::ptr::null_mut;
use std::ffi::CString;

use crate::*;

/// Error code for arguments that cannot be passed on: wrong length or a NUL byte in a text.
const MALFORMED: i32 = 3;

pub type Result<T> = core::result::Result<T, i32>;
pub use crate::lp_limit_config as LimitConfig;

/// Name of an error code as in the error model.
pub fn error_name(code: i32) -> &'static str {
    const NAMES: [&str; 12] = [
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
    String::from_utf8(data).expect("a cell reference is ASCII")
}

fn text(s: &str) -> Result<CString> {
    CString::new(s).map_err(|_| MALFORMED)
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

pub fn grid_snap_sticky(
    precision_m: u32,
    prev_cell_ref: &str,
    lat: f64,
    lng: f64,
    margin_m: u32,
    prev_slot: u64,
    at_unix_s: u64,
    interval_s: u32,
) -> Result<(String, u64)> {
    let (prev, mut out, mut slot) = (text(prev_cell_ref)?, empty(), 0);
    check(unsafe {
        lp_grid_snap_sticky(
            precision_m,
            prev.as_ptr(),
            lat,
            lng,
            margin_m,
            prev_slot,
            at_unix_s,
            interval_s,
            &mut out,
            &mut slot,
        )
    })?;
    Ok((take_text(out), slot))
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

/// Returns the decision (0 allow, 1 degrade, 2 deny) and the new state.
pub fn limits_check_move(
    config: &LimitConfig,
    state: &[u8],
    to_cell_ref: &str,
    at_unix_s: i64,
) -> Result<(u8, Vec<u8>)> {
    let (to, mut decision, mut out) = (text(to_cell_ref)?, 0, empty());
    check(unsafe {
        lp_limits_check_move(
            config,
            state.as_ptr(),
            state.len(),
            to.as_ptr(),
            at_unix_s,
            &mut decision,
            &mut out,
        )
    })?;
    Ok((decision, take(out)))
}

/// Returns the decision (0 allow, 1 degrade, 2 deny) and the new state. `target` has 16 bytes.
pub fn limits_check_query(
    config: &LimitConfig,
    state: &[u8],
    target: &[u8],
    from_cell_ref: &str,
    at_unix_s: i64,
) -> Result<(u8, Vec<u8>)> {
    let (from, mut decision, mut out) = (text(from_cell_ref)?, 0, empty());
    check(unsafe {
        lp_limits_check_query(
            config,
            state.as_ptr(),
            state.len(),
            fixed::<16>(target)?,
            from.as_ptr(),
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

/// Returns the public identity key and the secret.
pub fn identity_generate() -> Result<(Vec<u8>, Vec<u8>)> {
    let (mut public, mut secret) = (empty(), empty());
    check(unsafe { lp_identity_generate(&mut public, &mut secret) })?;
    Ok((take(public), take(secret)))
}

pub fn identity_sign_bundle(
    id_secret: &[u8],
    bundle: &[u8],
    not_before_unix_s: u64,
    not_after_unix_s: u64,
) -> Result<Vec<u8>> {
    let mut out = empty();
    check(unsafe {
        lp_identity_sign_bundle(
            id_secret.as_ptr(),
            id_secret.len(),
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

/// Returns the public bundle and the secret.
pub fn kem_keypair() -> Result<(Vec<u8>, Vec<u8>)> {
    let (mut public, mut secret) = (empty(), empty());
    check(unsafe { lp_kem_keypair(&mut public, &mut secret) })?;
    Ok((take(public), take(secret)))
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

/// The own secret bundle, signed bundle and identity key, then the identity key and signed bundle of the peer.
pub struct AkeParties<'a> {
    pub own_secret: &'a [u8],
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
            p.own_secret.as_ptr(),
            p.own_secret.len(),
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
            p.own_secret.as_ptr(),
            p.own_secret.len(),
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
    /// A, step 4: returns the pair key, the identifier of the pair and the confirmation message.
    /// The state is used up.
    pub fn finish(&mut self, resp_msg: &[u8]) -> Result<([u8; 32], [u8; 16], Vec<u8>)> {
        let (mut key, mut pair_id, mut confirm) = ([0; 32], [0; 16], empty());
        check(unsafe {
            lp_ake_finish(
                self.0,
                resp_msg.as_ptr(),
                resp_msg.len(),
                key.as_mut_ptr(),
                pair_id.as_mut_ptr(),
                &mut confirm,
            )
        })?;
        Ok((key, pair_id, take(confirm)))
    }

    /// B, step 5: returns the pair key and the identifier of the pair. The state is used up.
    pub fn confirm(&mut self, confirm_msg: &[u8]) -> Result<([u8; 32], [u8; 16])> {
        let (mut key, mut pair_id) = ([0; 32], [0; 16]);
        check(unsafe {
            lp_ake_confirm(
                self.0,
                confirm_msg.as_ptr(),
                confirm_msg.len(),
                key.as_mut_ptr(),
                pair_id.as_mut_ptr(),
            )
        })?;
        Ok((key, pair_id))
    }
}

pub fn pet_cell(grid: u8, side_m: u32, lat: f64, lng: f64) -> Result<u32> {
    let mut cell = 0;
    check(unsafe { lp_pet_cell(grid, side_m, lat, lng, &mut cell) })?;
    Ok(cell)
}

/// Chain key of one direction.
pub struct Chain(*mut lp_chain);

// As for `AkeState`: changes need `&mut self`, reads do not change the chain. A message changes it.
unsafe impl Send for Chain {}
unsafe impl Sync for Chain {}

impl Drop for Chain {
    fn drop(&mut self) {
        unsafe { lp_pet_chain_free(self.0) }
    }
}

/// Starts one chain per direction and overwrites `k_ab` with zeros. `pair_id` has 16 bytes and comes from
/// the key exchange.
pub fn pet_chains(k_ab: &mut [u8], pair_id: &[u8]) -> Result<(Chain, Chain)> {
    fixed::<32>(k_ab)?;
    let (mut dir0, mut dir1) = (null_mut(), null_mut());
    check(unsafe {
        lp_pet_chains(
            k_ab.as_mut_ptr(),
            fixed::<16>(pair_id)?,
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

    /// B. `k_srv` has 32 bytes. A counter gives one message: a second call at the same counter fails with 8.
    pub fn responder_msg(&mut self, k_srv: &[u8], grid: u8, cell: u32) -> Result<Vec<u8>> {
        let mut out = empty();
        check(unsafe { lp_pet_responder_msg(self.0, fixed::<32>(k_srv)?, grid, cell, &mut out) })?;
        Ok(take(out))
    }

    /// A. A counter gives one message, as in `responder_msg`.
    pub fn initiator_msg(&mut self, grid: u8, cell: u32) -> Result<Vec<u8>> {
        let mut out = empty();
        check(unsafe { lp_pet_initiator_msg(self.0, grid, cell, &mut out) })?;
        Ok(take(out))
    }

    /// A: true when both sides are in the same cell of this grid.
    pub fn finish(&self, grid: u8, server_msg: &[u8]) -> Result<bool> {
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

/// Server: returns the new state.
pub fn pet_server_store(state: &[u8], b_msg: &[u8]) -> Result<Vec<u8>> {
    let mut out = empty();
    check(unsafe {
        lp_pet_server_store(
            state.as_ptr(),
            state.len(),
            b_msg.as_ptr(),
            b_msg.len(),
            &mut out,
        )
    })?;
    Ok(take(out))
}

/// Server: returns the answer for A and the new state. `k_srv` has 32 bytes.
pub fn pet_server_eval(k_srv: &[u8], state: &[u8], a_msg: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let (mut msg, mut out) = (empty(), empty());
    check(unsafe {
        lp_pet_server_eval(
            fixed::<32>(k_srv)?,
            state.as_ptr(),
            state.len(),
            a_msg.as_ptr(),
            a_msg.len(),
            &mut msg,
            &mut out,
        )
    })?;
    Ok((take(msg), take(out)))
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

        let (same, slot) = grid_snap_sticky(
            10_000,
            &vienna,
            48.2082,
            16.3738,
            200,
            0,
            1_700_000_000,
            600,
        )
        .unwrap();
        assert_eq!(
            (same.as_str(), slot),
            (vienna.as_str(), 1_700_000_000 / 600)
        );
        assert_eq!(
            grid_snap_sticky(10_000, "nonsense", 48.2, 16.3, 200, 0, 0, 600),
            Err(3)
        );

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

        let (decision, state) = limits_check_move(&CONFIG, &[], &vienna, 1_700_000_000).unwrap();
        assert_eq!(decision, 0);
        // 145 km in one minute.
        let (decision, state) = limits_check_move(&CONFIG, &state, &graz, 1_700_000_060).unwrap();
        assert_eq!(decision, 2);
        assert_eq!(
            limits_check_query(&CONFIG, &state, &[7; 16], &vienna, 1_700_000_100)
                .unwrap()
                .0,
            0
        );
        assert_eq!(
            limits_check_query(&CONFIG, &state, &[7; 15], &vienna, 1_700_000_100),
            Err(3)
        );
        assert_eq!(
            limits_check_move(
                &LimitConfig {
                    lockout_s: 0,
                    ..CONFIG
                },
                &[],
                &vienna,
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

    #[test]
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

        let a = AkeParties {
            own_secret: &a_secret,
            own_signed: &a_signed,
            own_id: &a_id,
            peer_id: &b_id,
            peer_signed: &b_signed,
        };
        let b = AkeParties {
            own_secret: &b_secret,
            own_signed: &b_signed,
            own_id: &b_id,
            peer_id: &a_id,
            peer_signed: &a_signed,
        };
        let (mut a_state, init) = ake_start(&a, now).unwrap();
        let (mut b_state, resp) = ake_respond(&b, &init, now).unwrap();
        let (mut a_key, pair_id, confirm) = a_state.finish(&resp).unwrap();
        let (mut b_key, b_pair_id) = b_state.confirm(&confirm).unwrap();
        assert_eq!((a_key, pair_id), (b_key, b_pair_id));
        assert_ne!(pair_id, [0; 16]);
        // A used state gives no second key.
        assert_eq!(a_state.finish(&resp).err(), Some(3));

        // A asks, B responds. Both use the chain of direction 0.
        let (mut a_chain, _) = pet_chains(&mut a_key, &pair_id).unwrap();
        let (mut b_chain, _) = pet_chains(&mut b_key, &pair_id).unwrap();
        assert_eq!(a_key, [0; 32]);
        let k_srv = [5u8; 32];
        let here = pet_cell(0, 1000, 48.2082, 16.3738).unwrap();
        let elsewhere = pet_cell(0, 1000, 48.3, 16.5).unwrap();
        let mut state = Vec::new();
        for (counter, a_cell, expected) in [(1, here, true), (2, elsewhere, false)] {
            b_chain.advance(counter).unwrap();
            a_chain.advance(counter).unwrap();
            state =
                pet_server_store(&state, &b_chain.responder_msg(&k_srv, 0, here).unwrap()).unwrap();
            let (answer, next) =
                pet_server_eval(&k_srv, &state, &a_chain.initiator_msg(0, a_cell).unwrap())
                    .unwrap();
            state = next;
            assert_eq!(a_chain.finish(0, &answer), Ok(expected));
        }
        // A counter gives one message.
        assert_eq!(a_chain.initiator_msg(0, here), Err(8));
        assert_eq!(b_chain.responder_msg(&k_srv, 0, here), Err(8));
        assert_eq!(a_chain.advance(2), Err(8));
        // The chain survives the failed step and an export.
        let mut restored = Chain::import(&a_chain.export().unwrap()).unwrap();
        assert_eq!(restored.initiator_msg(0, here), Err(8));
        restored.advance(3).unwrap();
        a_chain.advance(3).unwrap();
        assert_eq!(
            restored.initiator_msg(0, here),
            a_chain.initiator_msg(0, here)
        );

        assert_eq!(release_verify(b"checksums", &[1, 1, 0x0A], &a_id), Err(3));
    }
}
