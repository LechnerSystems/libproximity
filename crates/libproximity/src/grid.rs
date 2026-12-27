// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Layer 1: fixed MGRS grid. Maps a position to a cell and merges squares clipped at zone boundaries.

use crate::Error;
use crate::limits::{get_cell, put_cell};
use crate::wire::{Reader, TYPE_STICKY_CELL};
use geoconvert::{LatLon, Mgrs, UtmUps};

/// Semi-major axis of WGS 84 in metres. Used as sphere radius for every great-circle distance.
pub(crate) const EARTH_RADIUS_M: f64 = 6_378_137.0;

const CENTRAL_EASTING_M: f64 = 500_000.0;
/// Tolerance in degrees for corners that lie exactly on a zone boundary (the central meridian of zone 31 at 56°N to 64°N).
const BOUNDARY_EPS_DEG: f64 = 1e-9;
/// Upper bound for merge steps. Real positions need at most a handful.
const MAX_MERGE_STEPS: usize = 64;
/// Points on the margin circle in `snap_sticky`.
const MARGIN_SAMPLES: usize = 128;

/// Position in degrees, WGS 84.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LatLng {
    /// Latitude, from -80 up to 84 without 84: the range of UTM.
    pub lat: f64,
    /// Longitude, from -180 to 180.
    pub lng: f64,
}

/// UTM coordinate: zone, hemisphere, easting and northing in metres.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GridPoint {
    /// UTM zone, 1 to 60.
    pub zone: u8,
    /// `true` on the northern hemisphere.
    pub north: bool,
    /// Easting in metres.
    pub easting_m: f64,
    /// Northing in metres.
    pub northing_m: f64,
}

/// A complete MGRS square, identified by its south-west corner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Cell {
    zone: u8,
    north: bool,
    easting_m: u32,
    northing_m: u32,
    precision_m: u32,
}

/// Format version of [`StickyCell`]. Version 2 added the slot interval.
const STICKY_CELL_VERSION: u8 = 0x02;

/// A cell from [`Grid::snap_sticky`] together with the time slot it was decided in and the slot length. The
/// application stores it as bytes from [`StickyCell::to_bytes`] and passes it in as `prev` with the next
/// position. The stored interval keeps the end of the slot fixed when the application changes `interval_s`
/// later, see [`Grid::snap_sticky`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StickyCell {
    pub(crate) cell: Cell,
    pub(crate) slot: u64,
    pub(crate) interval_s: u32,
}

impl StickyCell {
    /// The cell, for example for [`Bands::between`](crate::Bands::between).
    pub fn cell(&self) -> &Cell {
        &self.cell
    }

    /// The time slot the cell was decided in.
    pub fn slot(&self) -> u64 {
        self.slot
    }

    /// The slot length in seconds the slot was counted in.
    pub fn interval_s(&self) -> u32 {
        self.interval_s
    }

    /// Format v2: version `0x02`, type `0x11`, interval u32, slot u64, cell as length byte and MGRS reference.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![STICKY_CELL_VERSION, TYPE_STICKY_CELL];
        out.extend(self.interval_s.to_be_bytes());
        out.extend(self.slot.to_be_bytes());
        put_cell(&mut out, &self.cell);
        out
    }

    /// Reads bytes from [`StickyCell::to_bytes`]. A bare MGRS reference and version 1 fail with
    /// `UnsupportedVersion`. An interval of 0 is `Malformed`.
    pub fn from_bytes(bytes: &[u8]) -> Result<StickyCell, Error> {
        let mut r = Reader::header_of_version(bytes, STICKY_CELL_VERSION, None, TYPE_STICKY_CELL)?;
        let interval_s = r.u32()?;
        if interval_s == 0 {
            return Err(Error::Malformed);
        }
        let slot = r.u64()?;
        let cell = get_cell(&mut r)?;
        r.end()?;
        Ok(StickyCell {
            cell,
            slot,
            interval_s,
        })
    }
}

/// The fixed grid. The same for every user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grid {
    precision_m: u32,
}

impl Default for Grid {
    /// 10 km squares.
    fn default() -> Self {
        Grid {
            precision_m: 10_000,
        }
    }
}

impl Grid {
    /// `precision_m` is 1000 or 10000. The standard has no other sizes in between.
    pub fn mgrs(precision_m: u32) -> Result<Grid, Error> {
        match precision_m {
            1_000 | 10_000 => Ok(Grid { precision_m }),
            _ => Err(Error::InvalidConfig),
        }
    }

    /// Edge length of a cell in metres.
    pub fn precision_m(&self) -> u32 {
        self.precision_m
    }

    /// Maps a position to its cell. Squares clipped by a zone boundary are merged into a complete neighbour.
    pub fn snap(&self, p: LatLng) -> Result<Cell, Error> {
        let (lat, lng) = validate(p)?;
        let utm = LatLon::create(lat, lng)
            .map_err(|_| Error::InvalidCoordinate)?
            .to_utmups();
        let zone = utm.zone();
        let north = utm.is_north();
        let size = f64::from(self.precision_m);
        let mut e0 = (utm.easting() / size).floor() * size;
        let mut n0 = (utm.northing() / size).floor() * size;

        let home_band = shape_band(lat);
        let home = zone_bounds(zone, lat).ok_or(Error::InvalidCoordinate)?;

        for _ in 0..MAX_MERGE_STEPS {
            let mut corners = [(0.0, 0.0); 4];
            for (i, (de, dn)) in [(0.0, 0.0), (size, 0.0), (0.0, size), (size, size)]
                .into_iter()
                .enumerate()
            {
                let c = UtmUps::create(zone, north, e0 + de, n0 + dn)
                    .map_err(|_| Error::InvalidCoordinate)?
                    .to_latlon();
                corners[i] = (
                    c.latitude(),
                    offset_from_central_meridian(zone, c.longitude()),
                );
            }

            // Rule 2: a meridian cuts the square. Move within the row towards the central meridian.
            if corners.iter().any(|&(_, off)| !within(home, off)) {
                e0 += if e0 < CENTRAL_EASTING_M { size } else { -size };
                continue;
            }

            // Rule 3: a parallel cuts the square. Move within the column away from that parallel.
            let cut = corners.iter().find_map(|&(c_lat, off)| {
                if c_lat >= 84.0 {
                    Some(-size)
                } else if c_lat < -80.0 {
                    Some(size)
                } else if shape_band(c_lat) != home_band
                    && !zone_bounds(zone, c_lat).is_some_and(|b| within(b, off))
                {
                    Some(if c_lat > lat { -size } else { size })
                } else {
                    None
                }
            });
            if let Some(step) = cut {
                n0 += step;
                continue;
            }

            let cell = Cell {
                zone: zone as u8,
                north,
                easting_m: e0 as u32,
                northing_m: n0 as u32,
                precision_m: self.precision_m,
            };
            // Every cell that exists has a reference and a centre. Later calls rely on that.
            cell.try_reference()?;
            cell.center_latlng()?;
            return Ok(cell);
        }
        Err(Error::InvalidCoordinate)
    }

    /// Like [`Grid::snap`], but keeps the cell of `prev` within a time slot and until the position lies more
    /// than `margin_m` beyond its boundary. `None` as `prev` is the first position of an account.
    ///
    /// `margin_m` 0 turns the hysteresis off: the cell then flips with every step across a border, and a cell
    /// change shows where the boundary lies. Layer 3 requires at least 100 m (`pet::MIN_MARGIN_M`); use a
    /// margin of that order here too.
    ///
    /// The slot number is `at_unix_s / interval_s`. Use the server clock. Only a [`StickyCell`] is accepted
    /// by [`check_move`](crate::check_move). The stored position of an account changes at most once per slot
    /// as long as the application passes the stored `StickyCell` as `prev`; `None` gives a new cell at once.
    ///
    /// A cell holds until the end of the slot in which it was decided, measured in the interval stored with it.
    /// A changed `interval_s` applies from the next decision on: a raised interval does not leave the stored
    /// slot in the future, and a lowered one, or a change and back, does not cut the stored slot short. A
    /// stored slot whose end overflows is `Malformed`.
    pub fn snap_sticky(
        &self,
        prev: Option<&StickyCell>,
        p: LatLng,
        margin_m: u32,
        at_unix_s: u64,
        interval_s: u32,
    ) -> Result<StickyCell, Error> {
        if interval_s == 0 || prev.is_some_and(|prev| prev.cell.precision_m != self.precision_m) {
            return Err(Error::InvalidConfig);
        }
        let now = self.snap(p)?;
        let slot = at_unix_s / u64::from(interval_s);
        let Some(prev) = prev else {
            return Ok(StickyCell {
                cell: now,
                slot,
                interval_s,
            });
        };
        let prev_end = prev
            .slot
            .checked_add(1)
            .and_then(|next| next.checked_mul(u64::from(prev.interval_s)))
            .ok_or(Error::Malformed)?;
        if at_unix_s < prev_end {
            return Ok(*prev);
        }
        let cell = if now == prev.cell || self.within_margin(&prev.cell, p, margin_m)? {
            prev.cell
        } else {
            now
        };
        Ok(StickyCell {
            cell,
            slot,
            interval_s,
        })
    }

    /// True if `prev` has a point within `margin_m` of `p`, for a `p` outside of `prev`.
    ///
    /// The circle with radius `margin_m` around `p` then either holds `prev` whole, and with it the centre
    /// of `prev`, or its line crosses `prev`.
    ///
    /// shortcut: the line is sampled at 128 points, so a straight boundary is detected from
    /// 0.9997 * margin_m on. Replace with an exact region distance if the margin must hold to the metre.
    fn within_margin(&self, prev: &Cell, p: LatLng, margin_m: u32) -> Result<bool, Error> {
        let margin_m = f64::from(margin_m);
        Ok(haversine_m(p, prev.center_latlng()?) <= margin_m
            || (0..MARGIN_SAMPLES).any(|i| {
                let bearing = core::f64::consts::TAU * (i as f64) / (MARGIN_SAMPLES as f64);
                self.snap(destination(p, bearing, margin_m))
                    .is_ok_and(|c| c == *prev)
            }))
    }
}

impl Cell {
    /// MGRS reference of the square, for example `18SUJ2306`. The only thing an app has to store.
    ///
    /// # Panics
    ///
    /// Never for a cell from [`Grid::snap`] or [`Cell::from_reference`]: both check the conversion.
    pub fn reference(&self) -> String {
        self.try_reference()
            .expect("checked when the cell was created")
    }

    fn try_reference(&self) -> Result<String, Error> {
        // geoconvert 1.0.2 panics when it formats a northern coordinate with northing 0. Half a metre north
        // of the equator has the same band letter (N) and the same truncated digits.
        let northing = if self.north && self.northing_m == 0 {
            0.5
        } else {
            f64::from(self.northing_m)
        };
        // The south-west corner of a complete square lies inside its zone, so this fails only for a defect.
        UtmUps::create(
            i32::from(self.zone),
            self.north,
            f64::from(self.easting_m),
            northing,
        )
        .map(|sw| sw.to_mgrs(self.digits()).to_string())
        .map_err(|_| Error::Internal)
    }

    /// Parses a reference produced by [`Cell::reference`].
    ///
    /// Fails with `Malformed` for a square that [`Grid::snap`] never returns, such as one clipped by a zone
    /// boundary.
    pub fn from_reference(reference: &str) -> Result<Cell, Error> {
        let b = reference.as_bytes();
        let precision_m = match b.len() {
            7 => 10_000,
            9 => 1_000,
            _ => return Err(Error::Malformed),
        };
        let well_formed = b[..2].iter().all(u8::is_ascii_digit)
            && b[2..5].iter().all(u8::is_ascii_uppercase)
            && b[5..].iter().all(u8::is_ascii_digit);
        if !well_formed {
            return Err(Error::Malformed);
        }
        let centre = Mgrs::parse_str(reference)
            .map_err(|_| Error::Malformed)?
            .to_utmups();
        let size = f64::from(precision_m);
        let cell = Cell {
            zone: u8::try_from(centre.zone()).map_err(|_| Error::Malformed)?,
            north: centre.is_north(),
            easting_m: ((centre.easting() / size).floor() * size) as u32,
            northing_m: ((centre.northing() / size).floor() * size) as u32,
            precision_m,
        };
        // A clipped square is merged into a neighbour, so its centre snaps to another cell.
        let round_trips = cell.try_reference().is_ok_and(|r| r == reference)
            && cell
                .center_latlng()
                .is_ok_and(|centre| (Grid { precision_m }).snap(centre) == Ok(cell));
        if !round_trips {
            return Err(Error::Malformed);
        }
        Ok(cell)
    }

    /// Centre of the square in UTM coordinates.
    pub fn center(&self) -> GridPoint {
        let half = f64::from(self.precision_m) / 2.0;
        GridPoint {
            zone: self.zone,
            north: self.north,
            easting_m: f64::from(self.easting_m) + half,
            northing_m: f64::from(self.northing_m) + half,
        }
    }

    /// Edge length of the square in metres.
    pub fn precision_m(&self) -> u32 {
        self.precision_m
    }

    /// Centre as latitude and longitude in degrees, for example for a pin on a map.
    ///
    /// It says no more than the reference: everyone in the cell gets the same point. It is not the position
    /// of a person, who can be up to 2.5 cell sizes away where squares are merged at a zone boundary. A map
    /// should show it as approximate, because the point can lie on the home of someone else.
    ///
    /// Fails with `Internal` only for a defect in the library.
    pub fn center_latlng(&self) -> Result<LatLng, Error> {
        self.point(0.5, 0.5)
    }

    /// Corners of the square in degrees: south-west, south-east, north-east, north-west.
    ///
    /// The square is the one the reference names. Where squares are merged at a zone boundary, a position of
    /// the cell can lie outside of it. The edges are straight in UTM, not on every map, and north is the
    /// north of the grid.
    ///
    /// Fails with `Internal` only for a defect in the library.
    pub fn corners(&self) -> Result<[LatLng; 4], Error> {
        Ok([
            self.point(0.0, 0.0)?,
            self.point(1.0, 0.0)?,
            self.point(1.0, 1.0)?,
            self.point(0.0, 1.0)?,
        ])
    }

    /// Point of the square, given as fractions of its edge east and north of the south-west corner.
    ///
    /// Fails with `Internal` if the point has no latitude and longitude. A caller must not go on with a
    /// made-up position.
    pub(crate) fn point(&self, east: f64, north: f64) -> Result<LatLng, Error> {
        let size = f64::from(self.precision_m);
        let utm = UtmUps::create(
            i32::from(self.zone),
            self.north,
            f64::from(self.easting_m) + east * size,
            f64::from(self.northing_m) + north * size,
        );
        // A cell only exists for a complete square, so points in and next to it are valid UTM coordinates.
        utm.map(|u| u.to_latlon())
            .map(|ll| LatLng {
                lat: ll.latitude(),
                lng: ll.longitude(),
            })
            .map_err(|_| Error::Internal)
    }

    fn digits(&self) -> i32 {
        if self.precision_m == 1_000 { 2 } else { 1 }
    }

    /// A cell that no constructor returns: zone 61 does not exist, so no conversion works for it.
    #[cfg(test)]
    pub(crate) fn broken() -> Cell {
        Cell {
            zone: 61,
            north: true,
            easting_m: 500_000,
            northing_m: 5_000_000,
            precision_m: 10_000,
        }
    }
}

/// Great-circle distance in metres on a sphere with the WGS 84 semi-major axis as radius.
pub(crate) fn haversine_m(a: LatLng, b: LatLng) -> f64 {
    let (phi_a, phi_b) = (a.lat.to_radians(), b.lat.to_radians());
    let d_phi = phi_b - phi_a;
    let d_lambda = (b.lng - a.lng).to_radians();
    let h =
        (d_phi / 2.0).sin().powi(2) + phi_a.cos() * phi_b.cos() * (d_lambda / 2.0).sin().powi(2);
    2.0 * EARTH_RADIUS_M * h.sqrt().min(1.0).asin()
}

/// Point reached from `p` after `distance_m` on the great circle with the initial bearing `bearing_rad` (clockwise from north).
pub(crate) fn destination(p: LatLng, bearing_rad: f64, distance_m: f64) -> LatLng {
    let delta = distance_m / EARTH_RADIUS_M;
    let (lat, lng) = (p.lat.to_radians(), p.lng.to_radians());
    let lat2 = (lat.sin() * delta.cos() + lat.cos() * delta.sin() * bearing_rad.cos()).asin();
    let lng2 = lng
        + (bearing_rad.sin() * delta.sin() * lat.cos()).atan2(delta.cos() - lat.sin() * lat2.sin());
    LatLng {
        lat: lat2.to_degrees(),
        lng: (lng2.to_degrees() + 540.0).rem_euclid(360.0) - 180.0,
    }
}

/// Checks a position for the UTM range and returns it with the longitude in `[-180, 180)`.
pub(crate) fn validate(p: LatLng) -> Result<(f64, f64), Error> {
    let in_range = p.lat.is_finite()
        && p.lng.is_finite()
        && (-80.0..84.0).contains(&p.lat)
        && (-180.0..=180.0).contains(&p.lng);
    if !in_range {
        return Err(Error::InvalidCoordinate);
    }
    // Adding 0.0 turns -0.0 into 0.0: the equator belongs to the northern hemisphere, whatever its sign.
    Ok((p.lat + 0.0, if p.lng == 180.0 { -180.0 } else { p.lng }))
}

/// Latitude ranges in which the zone layout differs: below 56°N, Norway (56 to 64), 64 to 72, Svalbard (from 72).
fn shape_band(lat: f64) -> u8 {
    match lat {
        l if l < 56.0 => 0,
        l if l < 64.0 => 1,
        l if l < 72.0 => 2,
        _ => 3,
    }
}

/// West and east edge of a zone at a latitude, in degrees relative to its central meridian.
/// `None` where the zone does not exist (32, 34 and 36 at Svalbard).
fn zone_bounds(zone: i32, lat: f64) -> Option<(f64, f64)> {
    let (west, east) = match (shape_band(lat), zone) {
        (1, 31) => (0.0, 3.0),
        (1, 32) => (3.0, 12.0),
        (3, 31) => (0.0, 9.0),
        (3, 33) => (9.0, 21.0),
        (3, 35) => (21.0, 33.0),
        (3, 37) => (33.0, 42.0),
        (3, 32 | 34 | 36) => return None,
        _ => (f64::from(6 * zone - 186), f64::from(6 * zone - 180)),
    };
    let central = f64::from(6 * zone - 183);
    Some((west - central, east - central))
}

fn offset_from_central_meridian(zone: i32, lng: f64) -> f64 {
    (lng - f64::from(6 * zone - 183) + 540.0).rem_euclid(360.0) - 180.0
}

fn within(bounds: (f64, f64), offset: f64) -> bool {
    offset >= bounds.0 - BOUNDARY_EPS_DEG && offset <= bounds.1 + BOUNDARY_EPS_DEG
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ll(lat: f64, lng: f64) -> LatLng {
        LatLng { lat, lng }
    }

    #[test]
    #[should_panic(expected = "checked when the cell was created")]
    fn a_cell_without_a_reference_panics_and_gives_no_empty_string() {
        Cell::broken().reference();
    }

    #[test]
    fn precision_is_1000_or_10000() {
        assert!(Grid::mgrs(1_000).is_ok());
        assert_eq!(Grid::default(), Grid::mgrs(10_000).unwrap());
        assert_eq!(Grid::mgrs(5_000), Err(Error::InvalidConfig));
    }

    #[test]
    fn reference_truncates_to_the_south_west_corner() {
        // The Washington Monument. The whitepaper names this 1 km square as its example.
        let p = ll(38.8895, -77.0352);
        assert_eq!(
            Grid::mgrs(1_000).unwrap().snap(p).unwrap().reference(),
            "18SUJ2306"
        );
        let vienna = Grid::default().snap(ll(48.2082, 16.3738)).unwrap();
        assert_eq!(vienna.reference(), "33UXP04");
        assert_eq!(
            vienna.center(),
            GridPoint {
                zone: 33,
                north: true,
                easting_m: 605_000.0,
                northing_m: 5_345_000.0
            }
        );
    }

    #[test]
    fn rejects_positions_outside_the_utm_range() {
        let g = Grid::default();
        for p in [
            ll(84.0, 0.0),
            ll(-80.1, 0.0),
            ll(f64::NAN, 0.0),
            ll(0.0, 180.1),
            ll(91.0, 0.0),
            ll(0.0, f64::INFINITY),
        ] {
            assert_eq!(g.snap(p), Err(Error::InvalidCoordinate), "{p:?}");
        }
        assert_eq!(g.snap(ll(10.0, 180.0)), g.snap(ll(10.0, -180.0)));
    }

    #[test]
    fn same_cell_for_every_point_inside() {
        let g = Grid::mgrs(1_000).unwrap();
        let cell = g.snap(ll(48.2082, 16.3738)).unwrap();
        let c = cell.center_latlng().unwrap();
        for (dlat, dlng) in [(0.003, 0.0), (-0.003, 0.004), (0.0, -0.005), (0.004, 0.006)] {
            assert_eq!(g.snap(ll(c.lat + dlat, c.lng + dlng)).unwrap(), cell);
        }
    }

    #[test]
    fn reference_round_trips() {
        for g in [Grid::default(), Grid::mgrs(1_000).unwrap()] {
            for p in [
                ll(48.2082, 16.3738),
                ll(-33.86, 151.21),
                ll(0.01, -78.5),
                ll(-0.01, -78.5),
                ll(47.99, 8.0),
                ll(71.9, 25.0),
                ll(-79.9, 179.9),
            ] {
                let cell = g.snap(p).unwrap();
                assert_eq!(Cell::from_reference(&cell.reference()), Ok(cell), "{p:?}");
            }
        }
        for bad in [
            "", "33UXP0", "33uxp02", "99UXP02", "33UXP0é", "33IXP02", "INVALID", "33UXP020",
        ] {
            assert_eq!(Cell::from_reference(bad), Err(Error::Malformed), "{bad}");
        }
    }

    /// A square that a zone boundary clips never comes out of [`Grid::snap`], so its reference names no cell.
    /// Expected values from PROJ 9 (EPSG:32633 to EPSG:4326), not from `geoconvert`.
    #[test]
    fn center_and_corners_in_degrees() {
        let cell = Cell::from_reference("33UXP04").unwrap();
        let near = |p: LatLng, lat: f64, lng: f64| {
            assert!((p.lat - lat).abs() < 1e-8, "{p:?}");
            assert!((p.lng - lng).abs() < 1e-8, "{p:?}");
        };
        near(cell.center_latlng().unwrap(), 48.249511414, 16.414441404);
        let [sw, se, ne, nw] = cell.corners().unwrap();
        near(sw, 48.205348408, 16.345926960);
        near(se, 48.203694189, 16.480475134);
        near(ne, 48.293632025, 16.483073845);
        near(nw, 48.295291445, 16.348289679);
        // The centre depends on the cell alone, not on the position in it.
        let grid = Grid::default();
        for p in [ll(48.2082, 16.3738), ll(48.29, 16.47)] {
            assert_eq!(grid.snap(p).unwrap().center_latlng(), cell.center_latlng());
        }
        assert_eq!(Cell::broken().center_latlng(), Err(Error::Internal));
        assert_eq!(Cell::broken().corners(), Err(Error::Internal));
    }

    #[test]
    fn a_clipped_square_is_not_a_cell() {
        for g in [Grid::default(), Grid::mgrs(1_000).unwrap()] {
            let digits = if g.precision_m == 1_000 { 2 } else { 1 };
            let mut clipped = 0;
            for i in 0..400 {
                // Just west of the boundary between zones 32 and 33.
                let p = ll(40.0 + f64::from(i) * 0.02, 11.9995);
                let raw = LatLon::create(p.lat, p.lng)
                    .unwrap()
                    .to_utmups()
                    .to_mgrs(digits)
                    .to_string();
                if raw != g.snap(p).unwrap().reference() {
                    clipped += 1;
                    assert_eq!(Cell::from_reference(&raw), Err(Error::Malformed), "{raw}");
                }
            }
            assert!(clipped > 100, "{clipped}");
        }
    }

    /// Every cell is a complete square: all four corners lie in the cell's own zone and in the UTM range,
    /// and the cell is its own target.
    #[test]
    fn merged_cells_are_complete_everywhere() {
        for g in [Grid::default(), Grid::mgrs(1_000).unwrap()] {
            let size = f64::from(g.precision_m);
            let mut lat = -80.0;
            while lat < 84.0 {
                // Dense around every zone boundary, including the Norway and Svalbard exceptions.
                for boundary in (-180..=180).step_by(3) {
                    for d in [-0.11, -0.03, -0.001, 0.0, 0.001, 0.03, 0.11] {
                        let lng = f64::from(boundary) + d;
                        if !(-180.0..=180.0).contains(&lng) {
                            continue;
                        }
                        let cell = g
                            .snap(ll(lat, lng))
                            .unwrap_or_else(|e| panic!("{lat} {lng}: {e}"));
                        for (de, dn) in [(0.0, 0.0), (size, 0.0), (0.0, size), (size, size)] {
                            let c = UtmUps::create(
                                i32::from(cell.zone),
                                cell.north,
                                f64::from(cell.easting_m) + de,
                                f64::from(cell.northing_m) + dn,
                            )
                            .unwrap()
                            .to_latlon();
                            assert!((-80.0..84.0).contains(&c.latitude()), "{lat} {lng}");
                            let off =
                                offset_from_central_meridian(i32::from(cell.zone), c.longitude());
                            assert!(
                                zone_bounds(i32::from(cell.zone), c.latitude())
                                    .is_some_and(|b| within(b, off)),
                                "{lat} {lng} -> {}",
                                cell.reference()
                            );
                        }
                        assert_eq!(
                            g.snap(cell.center_latlng().unwrap()),
                            Ok(cell),
                            "{lat} {lng}"
                        );
                        assert_eq!(
                            Cell::from_reference(&cell.reference()),
                            Ok(cell),
                            "{lat} {lng}"
                        );
                    }
                }
                lat += 0.37;
            }
        }
    }

    /// Whether a square is merged, and its band letter, depend only on where its corners lie. If a corner lay
    /// almost on a zone boundary, the last digit of `sin`, `cos` and the like would decide it, and two platforms
    /// would merge a whole square differently. This goes through every corner of the 1 km grid next to a boundary,
    /// which includes the 10 km grid, east of the central meridian and north of the equator: the projection only
    /// changes signs in the other quarters, and every zone is the same up to its central meridian. The closest
    /// corner is 12 mm away. The rounding of the conversion is far below a micrometre and `BOUNDARY_EPS_DEG`
    /// is 0.1 mm.
    #[test]
    fn no_last_digit_decides_a_merge() {
        const NORTH_PER_DEG: f64 = EARTH_RADIUS_M * core::f64::consts::PI / 180.0;
        // Latitude and longitude from the central meridian of the corner at these kilometres.
        let corner = |e: i32, n: i32| {
            let utm = UtmUps::create(31, true, f64::from(e) * 1000.0, f64::from(n) * 1000.0);
            let p = utm.unwrap().to_latlon();
            (
                p.latitude(),
                offset_from_central_meridian(31, p.longitude()),
            )
        };
        // Meridians: 3 degrees from the central one, 6 degrees in Norway and at Svalbard.
        let mut closest = f64::INFINITY;
        for (meridian, first_n) in [(3.0, 0), (6.0, 6200)] {
            let mut e = 700;
            for n in first_n..9340 {
                while corner(e, n).1 > meridian {
                    e -= 1;
                }
                while corner(e + 1, n).1 <= meridian {
                    e += 1;
                }
                for (lat, off) in [corner(e, n), corner(e + 1, n)] {
                    let metres = (off - meridian).abs() * lat.to_radians().cos() * NORTH_PER_DEG;
                    closest = closest.min(metres);
                }
            }
        }
        assert!((0.012..0.013).contains(&closest), "{closest}");
        // Parallels: every edge of a band, which includes 56, 64, 72 and 80 degrees, and the end of the range.
        let mut closest = f64::INFINITY;
        for parallel in (8..=80).step_by(8).chain([84]).map(f64::from) {
            let mut n = (parallel * 110.0) as i32;
            for e in 500..=850 {
                while corner(e, n).0 > parallel {
                    n -= 1;
                }
                while corner(e, n + 1).0 <= parallel {
                    n += 1;
                }
                for (lat, _) in [corner(e, n), corner(e, n + 1)] {
                    closest = closest.min((lat - parallel).abs() * NORTH_PER_DEG);
                }
            }
        }
        assert!((0.07..0.08).contains(&closest), "{closest}");
    }

    /// geoconvert panics on some inputs. Neither formatting nor parsing may reach such a case.
    #[test]
    fn references_never_panic() {
        for g in [Grid::default(), Grid::mgrs(1_000).unwrap()] {
            // Both sides of the equator and of every 8 degree band boundary.
            for band_edge in (-80..=80).step_by(8) {
                for d in [-0.05, -0.0001, 0.0, 0.0001, 0.05] {
                    for lng in [-179.99, -78.5, 0.0, 2.9, 3.1, 16.4, 179.99] {
                        let lat = f64::from(band_edge) + d;
                        if lat < -80.0 {
                            continue;
                        }
                        let cell = g.snap(ll(lat, lng)).unwrap();
                        assert_eq!(
                            Cell::from_reference(&cell.reference()),
                            Ok(cell),
                            "{lat} {lng}"
                        );
                    }
                }
            }
        }
        // Any well-formed string is either a canonical reference or rejected.
        let letters = b'A'..=b'Z';
        for zone in ["01", "31", "32", "60"] {
            for a in letters.clone() {
                for b in letters.clone() {
                    for c in letters.clone() {
                        for digits in ["00", "99", "0000", "9999"] {
                            let s =
                                format!("{zone}{}{}{}{digits}", a as char, b as char, c as char);
                            if let Ok(cell) = Cell::from_reference(&s) {
                                assert_eq!(cell.reference(), s);
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn clipped_square_moves_towards_the_central_meridian() {
        let g = Grid::default();
        // Just east of the boundary between zones 32 and 33 at 12°E: zone 33, west edge.
        let cell = g.snap(ll(48.0, 12.0001)).unwrap();
        assert_eq!(cell.zone, 33);
        let own = (UtmUps::from_latlon(&LatLon::create(48.0, 12.0001).unwrap()).easting()
            / 10_000.0)
            .floor()
            * 10_000.0;
        assert_eq!(f64::from(cell.easting_m), own + 10_000.0);
    }

    #[test]
    fn sticky_keeps_the_cell_within_slot_and_margin() {
        let g = Grid::mgrs(1_000).unwrap();
        let prev = StickyCell {
            cell: g.snap(ll(48.2082, 16.3738)).unwrap(),
            slot: 10,
            interval_s: 600,
        };
        let c = prev.cell.center_latlng().unwrap();
        let just_outside = ll(c.lat + 0.0046, c.lng); // about 510 m north of the centre, 10 m beyond the edge
        let far_outside = ll(c.lat + 0.0090, c.lng); // about 1000 m north
        assert_ne!(g.snap(just_outside).unwrap(), prev.cell);
        let sticky = |p, margin, at| g.snap_sticky(Some(&prev), p, margin, at, 600).unwrap();

        // Same slot: nothing changes, not even far away.
        assert_eq!(sticky(far_outside, 50, 10 * 600 + 599), prev);
        // New slot, within the margin: cell stays, slot advances.
        assert_eq!(
            sticky(just_outside, 50, 11 * 600),
            StickyCell { slot: 11, ..prev }
        );
        // New slot, beyond the margin: cell changes.
        assert_eq!(
            sticky(far_outside, 50, 11 * 600),
            StickyCell {
                cell: g.snap(far_outside).unwrap(),
                slot: 11,
                interval_s: 600
            }
        );
        // Margin zero behaves like snap in a new slot.
        assert_eq!(
            *sticky(just_outside, 0, 11 * 600).cell(),
            g.snap(just_outside).unwrap()
        );

        assert_eq!(
            g.snap_sticky(Some(&prev), far_outside, 50, 0, 0),
            Err(Error::InvalidConfig)
        );
        assert_eq!(
            Grid::default().snap_sticky(Some(&prev), far_outside, 50, 0, 600),
            Err(Error::InvalidConfig)
        );
    }

    #[test]
    fn first_sticky_position_is_its_cell() {
        let g = Grid::default();
        let p = ll(48.2082, 16.3738);
        let first = g.snap_sticky(None, p, 200, 1_250, 600).unwrap();
        assert_eq!((*first.cell(), first.slot()), (g.snap(p).unwrap(), 2));
        assert_eq!(g.snap_sticky(None, p, 200, 0, 0), Err(Error::InvalidConfig));
    }

    /// The format of version 2. If this fails, the format changed and needs a new version byte.
    #[test]
    fn sticky_cell_bytes() {
        let first = Grid::default()
            .snap_sticky(None, ll(48.2082, 16.3738), 200, 1_250, 600)
            .unwrap();
        let mut known = vec![0x02, 0x11, 0, 0, 2, 0x58, 0, 0, 0, 0, 0, 0, 0, 2, 7];
        known.extend(b"33UXP04");
        assert_eq!(first.to_bytes(), known);
        assert_eq!(StickyCell::from_bytes(&known), Ok(first));
        // Version 1 is refused, and so is an interval of 0.
        let mut v1 = vec![0x01, 0x11, 0, 0, 0, 0, 0, 0, 0, 2, 7];
        v1.extend(b"33UXP04");
        assert_eq!(StickyCell::from_bytes(&v1), Err(Error::UnsupportedVersion));
        let mut zero = known.clone();
        zero[2..6].fill(0);
        assert_eq!(StickyCell::from_bytes(&zero), Err(Error::Malformed));
        // A bare reference, a truncated or extended state and another type are refused.
        assert_eq!(
            StickyCell::from_bytes(b"33UXP04"),
            Err(Error::UnsupportedVersion)
        );
        assert_eq!(
            StickyCell::from_bytes(&known[..known.len() - 1]),
            Err(Error::Malformed)
        );
        assert_eq!(
            StickyCell::from_bytes(&[&known[..], &[0]].concat()),
            Err(Error::Malformed)
        );
        assert_eq!(
            StickyCell::from_bytes(&[0x02, 0x0B, 0, 0]),
            Err(Error::Malformed)
        );
    }

    /// A raised interval must not leave the stored slot in the future, and must not move the cell.
    #[test]
    fn changed_interval_keeps_the_hysteresis() {
        let g = Grid::mgrs(1_000).unwrap();
        let prev = StickyCell {
            cell: g.snap(ll(48.2082, 16.3738)).unwrap(),
            slot: 10, // decided in 6000..6600 s with interval 600
            interval_s: 600,
        };
        let c = prev.cell.center_latlng().unwrap();
        let far = ll(c.lat + 0.0090, c.lng);
        // Before 6600 s no interval moves the end of the stored slot: not a raised one, not a lowered one, and
        // not a raised one followed by the old one.
        for (at, interval) in [(6_599, 3_600), (6_599, 60), (6_100, 3_600), (6_200, 600)] {
            assert_eq!(g.snap_sticky(Some(&prev), far, 50, at, interval), Ok(prev));
        }
        let held = g.snap_sticky(Some(&prev), far, 50, 6_100, 3_600).unwrap();
        assert_eq!(g.snap_sticky(Some(&held), far, 50, 6_200, 600), Ok(prev));
        // From 6600 s the new interval decides, so a raised interval does not freeze the cell.
        let moved = g.snap_sticky(Some(&prev), far, 50, 6_600, 3_600).unwrap();
        assert_eq!(*moved.cell(), g.snap(far).unwrap());
        assert_eq!((moved.slot(), moved.interval_s()), (1, 3_600));
        // That cell holds until the end of its own slot, 7200 s, also under a lowered interval.
        let back = ll(48.2082, 16.3738);
        assert_eq!(g.snap_sticky(Some(&moved), back, 50, 7_199, 60), Ok(moved));
        let fine = g.snap_sticky(Some(&moved), back, 50, 7_200, 60).unwrap();
        assert_eq!((fine.slot(), *fine.cell()), (120, prev.cell));
        // A stored slot whose end overflows is refused.
        let broken = StickyCell {
            slot: u64::MAX,
            ..prev
        };
        assert_eq!(
            g.snap_sticky(Some(&broken), far, 50, 0, 60),
            Err(Error::Malformed)
        );
    }

    /// With a margin above the cell size, the circle around the position can hold the whole previous cell.
    #[test]
    fn sticky_margin_can_exceed_the_cell_size() {
        let g = Grid::mgrs(1_000).unwrap();
        let prev = StickyCell {
            cell: g.snap(ll(48.2082, 16.3738)).unwrap(),
            slot: 0,
            interval_s: 600,
        };
        // 10 m and 3 km beyond the middle of the east edge.
        let east = core::f64::consts::FRAC_PI_2;
        let near = destination(prev.cell.center_latlng().unwrap(), east, 510.0);
        let far = destination(prev.cell.center_latlng().unwrap(), east, 3_500.0);
        assert_ne!(g.snap(near).unwrap(), prev.cell);
        for margin in [1_000, 1_200, 1_400, 2_000] {
            let sticky = |p| {
                *g.snap_sticky(Some(&prev), p, margin, 600, 600)
                    .unwrap()
                    .cell()
            };
            assert_eq!(sticky(near), prev.cell, "margin {margin}");
            assert_eq!(sticky(far), g.snap(far).unwrap(), "margin {margin}");
        }
    }

    /// The latitude -0.0 is the equator. It must not give a square of the southern hemisphere north of it.
    #[test]
    fn negative_zero_latitude_is_the_equator() {
        let cell = Grid::mgrs(1_000).unwrap().snap(ll(-0.0, 16.0)).unwrap();
        assert_eq!(cell.reference(), "33NXA1100");
        assert_eq!(Cell::from_reference("33NXA1100").unwrap(), cell);
        assert_eq!(
            Grid::default().snap(ll(-0.0, 16.0)).unwrap(),
            Grid::default().snap(ll(0.0, 16.0)).unwrap()
        );
    }

    #[test]
    fn haversine_matches_a_known_distance() {
        // One degree of longitude on the equator: R * pi / 180.
        let d = haversine_m(ll(0.0, 0.0), ll(0.0, 1.0));
        assert!((d - EARTH_RADIUS_M * core::f64::consts::PI / 180.0).abs() < 1e-6);
    }
}
