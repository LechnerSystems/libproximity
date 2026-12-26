// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Safe Rust calls into the C functions, for the binding crates (uniffi, napi-rs, wasm-pack).
//! This way every binding goes through the same C ABI. An error is the code of the error model.
//!
//! Layer 3 and the release signature are in `bridge/pairing.rs` and exist only with the Cargo feature
//! `pairing`.

use core::ptr::null_mut;
use std::ffi::CString;

use crate::*;

#[cfg(feature = "pairing")]
mod pairing;
#[cfg(feature = "pairing")]
pub use pairing::*;

/// Error code for arguments that cannot be passed on: wrong length or a NUL byte in a text.
const MALFORMED: i32 = 3;
/// Error code for a number that is not a whole number in the range of its parameter.
const INVALID_CONFIG: i32 = 2;

pub type Result<T> = core::result::Result<T, i32>;
pub use crate::lp_limit_config as LimitConfig;

/// Name of an error code as in the error model.
pub fn error_name(code: i32) -> &'static str {
    const NAMES: [&str; 16] = [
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
        "KeyChanged",
        "AuthFailed",
        "RunTampered",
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
    String::from_utf8(data).expect("a cell reference, a safety number or digits are ASCII")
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

/// The version of the C ABI. The binding crates link this crate in, so it always matches theirs; a
/// binding that loads the library at run time compares it with [`LP_ABI_VERSION`].
pub fn abi_version() -> Result<u32> {
    let mut version = 0;
    check(unsafe { lp_abi_version(&mut version) })?;
    Ok(version)
}

pub fn grid_snap(precision_m: u32, lat: f64, lng: f64) -> Result<String> {
    let mut out = empty();
    check(unsafe { lp_grid_snap(precision_m, lat, lng, &mut out) })?;
    Ok(take_text(out))
}

/// Returns the reference of the cell and its centre as latitude and longitude.
pub fn grid_snap_center(precision_m: u32, lat: f64, lng: f64) -> Result<(String, f64, f64)> {
    let (mut out, mut center_lat, mut center_lng) = (empty(), 0.0, 0.0);
    check(unsafe {
        lp_grid_snap_center(
            precision_m,
            lat,
            lng,
            &mut out,
            &mut center_lat,
            &mut center_lng,
        )
    })?;
    Ok((take_text(out), center_lat, center_lng))
}

/// Latitude and longitude of the centre of a cell.
pub fn cell_center(cell_ref: &str) -> Result<(f64, f64)> {
    let (cell_ref, mut lat, mut lng) = (text(cell_ref)?, 0.0, 0.0);
    check(unsafe { lp_cell_center(cell_ref.as_ptr(), &mut lat, &mut lng) })?;
    Ok((lat, lng))
}

/// Latitude and longitude of the corners of a cell: south-west, south-east, north-east, north-west.
pub fn cell_corners(cell_ref: &str) -> Result<[(f64, f64); 4]> {
    let (cell_ref, mut out) = (text(cell_ref)?, [0.0; 8]);
    check(unsafe { lp_cell_corners(cell_ref.as_ptr(), out.as_mut_ptr()) })?;
    let [a, b, c, d, e, f, g, h] = out;
    Ok([(a, b), (c, d), (e, f), (g, h)])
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
        cold_start_s: 0,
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
        assert_eq!(error_name(16), "RunTampered");
        assert_eq!(error_name(17), "Unknown");
        assert_eq!(crate::run(|| Ok(())), 0);
    }

    #[test]
    fn layers_1_and_2_through_the_c_abi() {
        let vienna = grid_snap(10_000, 48.2082, 16.3738).unwrap();
        assert_eq!(vienna, "33UXP04");
        assert_eq!(grid_snap(500, 48.2082, 16.3738), Err(2));
        assert_eq!(grid_snap(10_000, 91.0, 0.0), Err(1));

        let (lat, lng) = cell_center(&vienna).unwrap();
        assert!((lat - 48.249511414).abs() < 1e-8 && (lng - 16.414441404).abs() < 1e-8);
        // Not compared bit by bit: Miri varies the last digits of `sin` and similar functions from call to call.
        let (cell_ref, snap_lat, snap_lng) = grid_snap_center(10_000, 48.2082, 16.3738).unwrap();
        assert_eq!(cell_ref, vienna);
        assert!((snap_lat - lat).abs() < 1e-8 && (snap_lng - lng).abs() < 1e-8);
        assert_eq!(grid_snap_center(500, 48.2082, 16.3738), Err(2));
        assert_eq!(grid_snap_center(10_000, 91.0, 0.0), Err(1));
        let [sw, se, ne, nw] = cell_corners(&vienna).unwrap();
        assert!((sw.0 - 48.205348408).abs() < 1e-8 && (sw.1 - 16.345926960).abs() < 1e-8);
        assert!(se.1 > lng && ne.0 > lat && ne.1 > lng && nw.0 > lat && nw.1 < lng);
        for bad in ["", "33UXP0", "33UXP04\0", "Vienna"] {
            assert_eq!(cell_center(bad), Err(3));
            assert_eq!(cell_corners(bad), Err(3));
        }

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
        // A new account within the cold start gets degraded answers.
        let cold = LimitConfig {
            cold_start_s: 3600,
            ..CONFIG
        };
        assert_eq!(
            limits_check_query(&cold, &state, &[7; 16], 1_700_000_100)
                .unwrap()
                .0,
            1
        );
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
}
