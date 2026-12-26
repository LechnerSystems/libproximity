// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Browser binding of layers 1 and 2. Every function goes through the C ABI of `libproximity-ffi`, which
//! this crate builds without the feature `pairing`: the browser package has no layer 3 and no release
//! signature.
//!
//! Stored states are `Uint8Array`s in the message format of the whitepaper. Cells are MGRS references.
//!
//! 64-bit numbers are `bigint`. A number that is not a whole number in the range of its parameter throws
//! `InvalidConfig`. A failure throws an `Error` whose `code` is the number from the error model.

use js_sys::{Array, BigInt, Error, Reflect};
use proximity::bridge;
use wasm_bindgen::prelude::*;

#[wasm_bindgen(typescript_custom_section)]
const TYPES: &str = r#"
/** Thresholds of the limits. There are no default values: every field must be larger than 0, except the
    optional coldStartS. Within coldStartS of the first accepted position a query is at most degraded;
    0 or a missing value turns that off. */
export interface LimitConfig {
    maxSpeedMS: number;
    lockoutS: number;
    maxCellsPerHour: number;
    maxQueryCellsPerTarget: number;
    queryWindowS: number;
    maxAccountsPerOrigin: number;
    sybilWindowS: number;
    coldStartS?: number;
}
"#;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(typescript_type = "LimitConfig")]
    pub type LimitConfig;
}

type Result<T> = core::result::Result<T, JsValue>;

const INVALID_CONFIG: i32 = 2;

/// Builds the JavaScript error for a code of the error model.
fn fail(code: i32) -> JsValue {
    let error = Error::new(&format!(
        "libproximity: {} ({code})",
        bridge::error_name(code)
    ));
    // Setting a property on a fresh Error object does not fail.
    let _ = Reflect::set(&error, &"code".into(), &code.into());
    error.into()
}

fn js<T>(result: bridge::Result<T>) -> Result<T> {
    result.map_err(fail)
}

/// A JavaScript number, as `JsValue::as_f64` reads it (`None` for anything else). A numeric parameter is
/// taken as `JsValue` because WebAssembly would turn `null` into 0 and `"3600"` into 3600 without a word.
fn number_value(number: Option<f64>) -> bridge::Result<f64> {
    number.ok_or(INVALID_CONFIG)
}

/// A number as an unsigned integer of the parameter's type. A value beyond the range or with a fraction is
/// refused, and so is anything that is not a number.
fn whole_value<T: TryFrom<u32>>(number: Option<f64>) -> bridge::Result<T> {
    bridge::whole(number_value(number)?)
}

fn whole<T: TryFrom<u32>>(value: &JsValue) -> Result<T> {
    js(whole_value(value.as_f64()))
}

/// A coordinate. Its range is the library's to check.
fn coordinate(value: &JsValue) -> Result<f64> {
    js(number_value(value.as_f64()))
}

/// A `bigint` as a 64-bit number. WebAssembly would wrap a value beyond the range without a word.
fn wide<T: TryFrom<JsValue>>(value: BigInt) -> Result<T> {
    T::try_from(value.into()).map_err(|_| fail(INVALID_CONFIG))
}

/// A missing field (`undefined`) becomes 0, which the library rejects as a missing threshold and reads as
/// "off" for the optional cold start. Any other value that is not a number, such as the string `"3600"`, is
/// refused: reading it as 0 would turn a limit off without a word.
fn threshold_value(undefined: bool, number: Option<f64>) -> bridge::Result<u32> {
    match (undefined, number) {
        (true, _) => Ok(0),
        (false, Some(value)) => bridge::whole(value),
        (false, None) => Err(INVALID_CONFIG),
    }
}

fn threshold(config: &JsValue, name: &str) -> Result<u32> {
    // Fails if `config` is not an object.
    let value = Reflect::get(config, &name.into()).map_err(|_| fail(INVALID_CONFIG))?;
    js(threshold_value(value.is_undefined(), value.as_f64()))
}

fn limit_config(config: &LimitConfig) -> Result<bridge::LimitConfig> {
    Ok(bridge::LimitConfig {
        max_speed_m_s: threshold(config, "maxSpeedMS")?,
        lockout_s: threshold(config, "lockoutS")?,
        max_cells_per_hour: threshold(config, "maxCellsPerHour")?,
        max_query_cells_per_target: threshold(config, "maxQueryCellsPerTarget")?,
        query_window_s: threshold(config, "queryWindowS")?,
        max_accounts_per_origin: threshold(config, "maxAccountsPerOrigin")?,
        sybil_window_s: threshold(config, "sybilWindowS")?,
        cold_start_s: threshold(config, "coldStartS")?,
    })
}

/// A point in degrees, WGS 84.
#[wasm_bindgen]
#[derive(Clone, Copy)]
pub struct LatLng {
    pub lat: f64,
    pub lng: f64,
}

impl From<(f64, f64)> for LatLng {
    fn from((lat, lng): (f64, f64)) -> Self {
        LatLng { lat, lng }
    }
}

/// A cell from `gridSnapCenter` with the latitude and longitude of its centre.
#[wasm_bindgen(getter_with_clone)]
pub struct CellCenter {
    #[wasm_bindgen(js_name = cellRef)]
    pub cell_ref: String,
    pub lat: f64,
    pub lng: f64,
}

/// A cell from `gridSnapSticky`. Store `bytes`, pass them as `prev` with the next position and as `to` to
/// `limitsCheckMove`.
#[wasm_bindgen(getter_with_clone)]
pub struct StickyCell {
    pub bytes: Vec<u8>,
    #[wasm_bindgen(js_name = cellRef)]
    pub cell_ref: String,
}

#[wasm_bindgen]
#[derive(Clone, Copy)]
pub enum Decision {
    Allow = 0,
    Degrade = 1,
    Deny = 2,
}

/// The decision and the new state, which the application stores in place of the old one.
#[wasm_bindgen(getter_with_clone)]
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

#[wasm_bindgen(getter_with_clone)]
pub struct SybilResult {
    pub signal: bool,
    pub state: Vec<u8>,
}

/// The version of the C ABI the package was built with.
#[wasm_bindgen(js_name = abiVersion)]
pub fn abi_version() -> Result<u32> {
    js(bridge::abi_version())
}

/// Snaps a position to its cell. `precisionM` is 1000 or 10000 and 10000 if left out. wasm-bindgen passes
/// `null` for an optional parameter as left out, like `undefined`.
#[wasm_bindgen(js_name = gridSnap)]
pub fn grid_snap(
    #[wasm_bindgen(unchecked_param_type = "number")] lat: &JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] lng: &JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] precision_m: Option<JsValue>,
) -> Result<String> {
    let precision_m = precision_m.as_ref().map_or(Ok(10_000), whole)?;
    js(bridge::grid_snap(
        precision_m,
        coordinate(lat)?,
        coordinate(lng)?,
    ))
}

/// Like `gridSnap`, and also returns the centre of the cell as `cellCenter` does.
#[wasm_bindgen(js_name = gridSnapCenter)]
pub fn grid_snap_center(
    #[wasm_bindgen(unchecked_param_type = "number")] lat: &JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] lng: &JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] precision_m: Option<JsValue>,
) -> Result<CellCenter> {
    let precision_m = precision_m.as_ref().map_or(Ok(10_000), whole)?;
    let (cell_ref, lat, lng) = js(bridge::grid_snap_center(
        precision_m,
        coordinate(lat)?,
        coordinate(lng)?,
    ))?;
    Ok(CellCenter { cell_ref, lat, lng })
}

/// Centre of a cell, for example for a pin on a map. It is the same for everyone in the cell and not the
/// position of a person, who can be up to 2.5 cell sizes away at a zone boundary. Show it as approximate.
#[wasm_bindgen(js_name = cellCenter)]
pub fn cell_center(cell_ref: &str) -> Result<LatLng> {
    Ok(js(bridge::cell_center(cell_ref))?.into())
}

/// Corners of the square of a cell: south-west, south-east, north-east, north-west. At a zone boundary a
/// position of the cell can lie outside of the square.
#[wasm_bindgen(js_name = cellCorners)]
pub fn cell_corners(cell_ref: &str) -> Result<Vec<LatLng>> {
    Ok(js(bridge::cell_corners(cell_ref))?.map(LatLng::from).into())
}

/// Snaps a position, but changes the cell only in a new time slot and beyond the margin. `prev` is the stored
/// `bytes` of the previous `StickyCell`, empty for the first position.
#[wasm_bindgen(js_name = gridSnapSticky)]
pub fn grid_snap_sticky(
    #[wasm_bindgen(unchecked_param_type = "number")] precision_m: &JsValue,
    prev: &[u8],
    #[wasm_bindgen(unchecked_param_type = "number")] lat: &JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] lng: &JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] margin_m: &JsValue,
    at_unix_s: BigInt,
    #[wasm_bindgen(unchecked_param_type = "number")] interval_s: &JsValue,
) -> Result<StickyCell> {
    let (bytes, cell_ref) = js(bridge::grid_snap_sticky(
        whole(precision_m)?,
        prev,
        coordinate(lat)?,
        coordinate(lng)?,
        whole(margin_m)?,
        wide(at_unix_s)?,
        whole(interval_s)?,
    ))?;
    Ok(StickyCell { bytes, cell_ref })
}

/// Index of the band between two cells. An index equal to the number of limits means: beyond the largest limit.
#[wasm_bindgen(js_name = bandsBetween)]
pub fn bands_between(
    // Typed like the Node.js package, which takes an array of numbers.
    #[wasm_bindgen(unchecked_param_type = "number[]")] limits_m: &JsValue,
    cell_ref_a: &str,
    cell_ref_b: &str,
) -> Result<u8> {
    if !Array::is_array(limits_m) {
        return Err(fail(INVALID_CONFIG));
    }
    let limits_m = Array::from(limits_m)
        .iter()
        .map(|limit| whole(&limit))
        .collect::<Result<Vec<u32>>>()?;
    js(bridge::bands_between(&limits_m, cell_ref_a, cell_ref_b))
}

/// Checks a new own position, the `bytes` of a `StickyCell`. `state` is empty before the first call.
#[wasm_bindgen(js_name = limitsCheckMove)]
pub fn limits_check_move(
    config: &LimitConfig,
    state: &[u8],
    to: &[u8],
    at_unix_s: BigInt,
) -> Result<LimitResult> {
    Ok(js(bridge::limits_check_move(
        &limit_config(config)?,
        state,
        to,
        wide(at_unix_s)?,
    ))?
    .into())
}

/// Checks a query for a target (16 bytes) from the cell that `limitsCheckMove` accepted last. Without one
/// the decision is deny.
#[wasm_bindgen(js_name = limitsCheckQuery)]
pub fn limits_check_query(
    config: &LimitConfig,
    state: &[u8],
    target: &[u8],
    at_unix_s: BigInt,
) -> Result<LimitResult> {
    Ok(js(bridge::limits_check_query(
        &limit_config(config)?,
        state,
        target,
        wide(at_unix_s)?,
    ))?
    .into())
}

/// Counts the accounts (16 bytes each) of one device or network that query the same target.
#[wasm_bindgen(js_name = limitsCheckSybil)]
pub fn limits_check_sybil(
    config: &LimitConfig,
    state: &[u8],
    account: &[u8],
    at_unix_s: BigInt,
) -> Result<SybilResult> {
    let (signal, state) = js(bridge::limits_check_sybil(
        &limit_config(config)?,
        state,
        account,
        wide(at_unix_s)?,
    ))?;
    Ok(SybilResult { signal, state })
}

#[cfg(test)]
mod tests {
    use super::*;

    // JavaScript values need a browser, so the host test covers the conversion rule only.
    #[test]
    fn number_parameter_rule() {
        assert_eq!(whole_value::<u32>(Some(1000.0)), Ok(1000));
        assert_eq!(whole_value::<u8>(Some(256.0)), Err(INVALID_CONFIG));
        assert_eq!(whole_value::<u32>(Some(0.5)), Err(INVALID_CONFIG));
        // null, a string, a boolean or an object is no number.
        assert_eq!(whole_value::<u32>(None), Err(INVALID_CONFIG));
        assert_eq!(number_value(None), Err(INVALID_CONFIG));
        assert_eq!(number_value(Some(48.2)), Ok(48.2));
    }

    #[test]
    fn threshold_rule() {
        assert_eq!(threshold_value(true, None), Ok(0));
        assert_eq!(threshold_value(false, Some(3600.0)), Ok(3600));
        assert_eq!(threshold_value(false, Some(0.0)), Ok(0));
        // A string, null, a boolean or an object reads as no number.
        assert_eq!(threshold_value(false, None), Err(INVALID_CONFIG));
        assert_eq!(threshold_value(false, Some(70.5)), Err(INVALID_CONFIG));
        assert_eq!(threshold_value(false, Some(-1.0)), Err(INVALID_CONFIG));
        assert_eq!(threshold_value(false, Some(f64::NAN)), Err(INVALID_CONFIG));
        assert_eq!(
            threshold_value(false, Some(4_294_967_296.0)),
            Err(INVALID_CONFIG)
        );
    }
}
