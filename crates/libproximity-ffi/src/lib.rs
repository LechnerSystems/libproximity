// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Stable C ABI of libproximity. All bindings call these functions.
//!
//! Every function returns 0 on success or the code of the error model. A null pointer, a text that is not
//! UTF-8 and a handle that was already used give `Malformed` (3). On an error no output is written.
//!
//! Layers 1 and 2 are in this file. Layer 3 and the release signature are in `pairing.rs` and exist only with
//! the Cargo feature `pairing`, which is on by default. The browser package is built without it.
//!
//! Secret keys stay inside the library. A function that creates one returns an `lp_secret` handle, and a
//! function that needs one takes the handle. A handle of the wrong kind gives `InvalidKey` (5). The bytes
//! of a secret leave the library only through `lp_secret_export`.
//!
//! A panic inside the library gives `Internal` (12) where the target can unwind. Free the handles that
//! such a call used: their content may be half updated.
//!
//! No handle is thread-safe. A handle must not be used by two threads at the same time, and must not be
//! freed while another call uses it. The library does not lock it. Two concurrent calls on one `lp_chain`
//! or `lp_client` are a data race, and both could get a batch for the same counter. Different handles can
//! be used from different threads, and functions without a handle share no state.
//!
//! Output buffers belong to the library. Return each one with [`lp_buffer_free`], which erases it first.
//! A cell reference, a safety number or a block of digits in a buffer ends with a NUL byte that `len`
//! counts, so `ptr` is a C string. An empty output buffer has `len` 0 and a `ptr` that is not null but must
//! not be read; free it like any other. An input of length 0 is empty whatever its pointer, null included.
//! A length above `isize::MAX` gives `Malformed`. A flag parameter of type `u8` is 0 or 1; any other value
//! gives `InvalidConfig` (2).
//!
//! [`lp_abi_version`] reports [`LP_ABI_VERSION`]. It is raised by one with every change of a function, a
//! type or a constant of the header.
//!
//! Safety: every pointer must be valid for the length given with it, a `[16]`, `[32]` or `[48]` parameter
//! for that many bytes, and every text must end with a NUL byte.
#![allow(non_camel_case_types)]
#![allow(clippy::missing_safety_doc, clippy::too_many_arguments)]

pub mod bridge;
#[cfg(feature = "pairing")]
mod pairing;
#[cfg(feature = "pairing")]
pub use pairing::*;

use core::ffi::{CStr, c_char};
use core::{ptr, slice};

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

/// Thresholds of the limits. There are no default values: a field with the value 0 counts as missing,
/// except the optional `cold_start_s`.
#[repr(C)]
pub struct lp_limit_config {
    pub max_speed_m_s: u32,
    pub lockout_s: u32,
    pub max_cells_per_hour: u32,
    pub max_query_cells_per_target: u32,
    pub query_window_s: u32,
    pub max_accounts_per_origin: u32,
    pub sybil_window_s: u32,
    /// Optional: 0 turns the cold start off.
    pub cold_start_s: u32,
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
        // No allocation is that large, and a slice of it would be undefined behaviour.
        _ if len > isize::MAX as usize => Err(Error::Malformed),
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

/// A text with the NUL byte at its end, so `ptr` is a C string.
fn text_buffer(text: &str) -> lp_buffer {
    buffer(&[text.as_bytes(), &[0]].concat())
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
        cold_start_s: Some(c.cold_start_s),
    })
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
        cell_ref_out.write(text_buffer(&cell.reference()));
        Ok(())
    })
}

/// Like [`lp_grid_snap`], and also writes the centre of the cell as [`lp_cell_center`] does.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_grid_snap_center(
    precision_m: u32,
    lat: f64,
    lng: f64,
    cell_ref_out: *mut lp_buffer,
    center_lat_out: *mut f64,
    center_lng_out: *mut f64,
) -> i32 {
    run(|| unsafe {
        required(&[
            cell_ref_out.cast(),
            center_lat_out.cast(),
            center_lng_out.cast(),
        ])?;
        let cell = Grid::mgrs(precision_m)?.snap(LatLng { lat, lng })?;
        let center = cell.center_latlng()?;
        cell_ref_out.write(text_buffer(&cell.reference()));
        center_lat_out.write(center.lat);
        center_lng_out.write(center.lng);
        Ok(())
    })
}

/// Centre of a cell in degrees, WGS 84. It is the same for everyone in the cell and not the position of a
/// person, who can be up to 2.5 cell sizes away at a zone boundary. Show it on a map as approximate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_cell_center(
    cell_ref: *const c_char,
    lat_out: *mut f64,
    lng_out: *mut f64,
) -> i32 {
    run(|| unsafe {
        required(&[lat_out.cast(), lng_out.cast()])?;
        let center = cell(cell_ref)?.center_latlng()?;
        lat_out.write(center.lat);
        lng_out.write(center.lng);
        Ok(())
    })
}

/// Corners of the square of a cell in degrees, WGS 84: south-west, south-east, north-east, north-west, each
/// as latitude and longitude. `lat_lng_out` has room for 8 numbers. At a zone boundary a position of the
/// cell can lie outside of the square.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_cell_corners(cell_ref: *const c_char, lat_lng_out: *mut f64) -> i32 {
    run(|| unsafe {
        required(&[lat_lng_out.cast()])?;
        let [sw, se, ne, nw] = cell(cell_ref)?.corners()?;
        lat_lng_out.cast::<[f64; 8]>().write([
            sw.lat, sw.lng, se.lat, se.lng, ne.lat, ne.lng, nw.lat, nw.lng,
        ]);
        Ok(())
    })
}

/// Snaps a position, but changes the cell only in a new time slot and beyond the margin. `prev` is the
/// `sticky_out` of the previous call, empty for the first position. Store `sticky_out` and pass it to
/// `lp_limits_check_move`. `sticky_out` (format version 2) holds the cell, its slot and the `interval_s` the
/// slot was counted in. A cell holds until the end of the slot in which it was decided, measured in the interval
/// stored with it. A changed `interval_s` applies from the next decision on. `cell_ref_out` is its cell, for
/// example for `lp_bands_between`.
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
        cell_ref_out.write(text_buffer(&next.cell().reference()));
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
        if !limits_m.is_aligned() {
            return Err(Error::Malformed);
        }
        // `Bands::new` takes 1 to 255 limits. Checked here, before a slice of `n` is made.
        if n == 0 || n > usize::from(u8::MAX) {
            return Err(Error::InvalidConfig);
        }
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
/// decision is deny. Within `cold_start_s` of the first accepted position it is at most degrade. Store
/// `state_out` in place of `state`.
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

/// Erases and frees a buffer of the library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_buffer_free(buf: lp_buffer) {
    if !buf.ptr.is_null() {
        let mut data = unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(buf.ptr, buf.len)) };
        data.zeroize();
    }
}

/// Version of this C ABI. It is raised by one with every change of a function, a type or a constant of the
/// header, so a binding can refuse a library it was not built for.
pub const LP_ABI_VERSION: u32 = 2;

/// Writes [`LP_ABI_VERSION`]. A binding calls it once at load and compares the value with the version it was
/// built for.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_abi_version(version_out: *mut u32) -> i32 {
    run(|| unsafe {
        required(&[version_out.cast_const().cast()])?;
        version_out.write(LP_ABI_VERSION);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lengths that no slice can have and unaligned arrays are refused before a slice is made from them.
    #[test]
    fn impossible_lengths_and_unaligned_arrays_are_refused() {
        let dangling = ptr::NonNull::<u8>::dangling().as_ptr();
        assert_eq!(
            unsafe { bytes(dangling, usize::MAX) },
            Err(Error::Malformed)
        );
        assert_eq!(
            unsafe { bytes(dangling, isize::MAX as usize + 1) },
            Err(Error::Malformed)
        );
        let mut sticky = lp_buffer {
            ptr: ptr::null_mut(),
            len: 0,
        };
        let mut cell_ref = lp_buffer {
            ptr: ptr::null_mut(),
            len: 0,
        };
        let code = unsafe {
            lp_grid_snap_sticky(
                10_000,
                dangling,
                usize::MAX,
                48.2,
                16.3,
                200,
                1_700_000_000,
                600,
                &mut sticky,
                &mut cell_ref,
            )
        };
        assert_eq!(code, 3);

        let (a, b) = (c"33UXP04".as_ptr(), c"33UXP04".as_ptr());
        let mut band = 9;
        let limits = [10_000u32, 25_000, 50_000];
        let unaligned = unsafe { limits.as_ptr().cast::<u8>().add(1) }.cast::<u32>();
        assert_eq!(
            unsafe { lp_bands_between(unaligned, 2, a, b, &mut band) },
            3
        );
        let aligned = ptr::NonNull::<u32>::dangling().as_ptr();
        assert_eq!(unsafe { lp_bands_between(aligned, 0, a, b, &mut band) }, 2);
        assert_eq!(
            unsafe { lp_bands_between(aligned, 256, a, b, &mut band) },
            2
        );
        assert_eq!(
            unsafe { lp_bands_between(aligned, usize::MAX, a, b, &mut band) },
            2
        );
        assert_eq!(band, 9);
        assert_eq!(
            unsafe { lp_bands_between(limits.as_ptr(), 3, a, b, &mut band) },
            0
        );
        assert_eq!(band, 0);
    }

    #[test]
    fn a_failed_cell_call_writes_no_output() {
        let (mut lat, mut lng, mut corners) = (9.0, 9.0, [9.0; 8]);
        let vienna = c"33UXP04".as_ptr();
        unsafe {
            assert_eq!(lp_cell_center(c"33UXP".as_ptr(), &mut lat, &mut lng), 3);
            assert_eq!(lp_cell_center(ptr::null(), &mut lat, &mut lng), 3);
            assert_eq!(lp_cell_center(vienna, &mut lat, ptr::null_mut()), 3);
            assert_eq!(lp_cell_corners(ptr::null(), corners.as_mut_ptr()), 3);
            assert_eq!(lp_cell_corners(vienna, ptr::null_mut()), 3);
            let mut cell_ref = buffer(&[]);
            assert_eq!(
                lp_grid_snap_center(10_000, 48.2, 16.3, &mut cell_ref, &mut lat, ptr::null_mut()),
                3
            );
            assert_eq!(cell_ref.len, 0);
            lp_buffer_free(cell_ref);
        }
        assert_eq!((lat, lng, corners), (9.0, 9.0, [9.0; 8]));
    }

    #[test]
    fn the_abi_version_is_reported() {
        let mut version = 0;
        assert_eq!(unsafe { lp_abi_version(&mut version) }, 0);
        assert_eq!(version, LP_ABI_VERSION);
        assert_eq!(unsafe { lp_abi_version(ptr::null_mut()) }, 3);
    }
}
