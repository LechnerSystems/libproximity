// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Cells of layer 3 (grid 0 of the whitepaper's definition) and the candidate set of A (RFC 0001, 2.4).

use crate::Error;
use crate::grid::{EARTH_RADIUS_M, LatLng, destination, validate};

/// Smallest side length of the hexagons.
pub(crate) const MIN_SIDE_M: u32 = 1000;
/// Largest side length. Up to it every strip has complete rows, a disk of `0.9 · s` reaches at most one
/// neighbouring strip, and the search that fixes `K` covers it.
pub(crate) const MAX_SIDE_M: u32 = 20_000;
/// Largest number of candidates for `ρ · σ ≤ 0.45 · s`, from the search in the tests.
pub(crate) const K_SMALL: u8 = 4;
/// Largest number of candidates for `ρ · σ ≤ 0.9 · s`, from the search in the tests.
pub(crate) const K_LARGE: u8 = 7;
// The recommended C = K fits a batch, and no cell number reaches the special values above 2^32.
const _: () = assert!(2 * K_LARGE as usize <= super::MAX_ENTRIES && 180u64 << 24 < 1 << 32);
/// Ratio buckets: largest `ρ · σ / s` and the `K` that belongs to it.
const BUCKETS: [(f64, u8); 2] = [(0.45, K_SMALL), (0.9, K_LARGE)];
/// Points on the circle of the sticky rule (2.6). A sample can only miss the old cell.
const MARGIN_SAMPLES: usize = 128;

/// One strip of one degree of latitude, laid out flat (whitepaper, layer 3, steps 1 to 3).
struct Strip {
    south: f64,
    a: f64,
    cos_mid: f64,
    half_width: f64,
    height: f64,
    first_row: i64,
    last_row: i64,
}

impl Strip {
    fn new(south: f64, a: f64) -> Strip {
        let cos_mid = (south + 0.5).to_radians().cos();
        let height = EARTH_RADIUS_M.to_radians();
        // A hexagon reaches from a below its centre to a above it. In the rows from `first_row` to
        // `last_row` no hexagon is cut by the south or north edge of the strip.
        let first_row = (a / (1.5 * a)).ceil() as i64;
        let last_row = ((height - a) / (1.5 * a)).floor() as i64;
        Strip {
            south,
            a,
            cos_mid,
            half_width: EARTH_RADIUS_M * cos_mid * core::f64::consts::PI,
            height,
            first_row,
            // A strip lower than a hexagon has no such row. Then the lowest row counts whose hexagons start in it.
            last_row: last_row.max(first_row),
        }
    }

    fn x(&self, lng: f64) -> f64 {
        EARTH_RADIUS_M * self.cos_mid * lng.to_radians()
    }

    fn y(&self, lat: f64) -> f64 {
        EARTH_RADIUS_M * (lat - self.south).to_radians()
    }

    fn width(&self) -> f64 {
        3f64.sqrt() * self.a
    }

    /// Row a point of row `r` counts toward: the nearest complete row.
    fn row(&self, r: i64) -> i64 {
        r.clamp(self.first_row, self.last_row)
    }

    /// Hexagon of row `r` whose centre is nearest to `x` in the east-west direction. On a tie the smaller q wins.
    fn nearest_q(&self, x: f64, r: i64) -> i64 {
        (x / self.width() - r as f64 / 2.0 - 0.5).ceil() as i64
    }

    /// In row `r` the 180th meridian cuts the hexagons outside `first_q..=last_q`.
    fn columns(&self, r: i64) -> (i64, i64) {
        let columns = self.half_width / self.width() - 0.5;
        let first_q = (-columns - r as f64 / 2.0).ceil() as i64;
        let last_q = (columns - r as f64 / 2.0).floor() as i64;
        (first_q, last_q.max(first_q))
    }

    /// Number of the cell `(r, q)` of a complete row, with `q` moved inside the meridian.
    fn number(&self, r: i64, q: i64) -> Result<u32, Error> {
        let (first_q, last_q) = self.columns(r);
        let q = q.clamp(first_q, last_q);
        let t = self.south as i64 + 90;
        // For the allowed side lengths both fields fit. The check guards the encoding.
        let (r, q) = (r + 2, q + 32_768);
        if !(0..256).contains(&r) || !(0..65_536).contains(&q) {
            return Err(Error::InvalidCoordinate);
        }
        Ok((t << 24 | r << 16 | q) as u32)
    }

    /// Adds every cell that a point of the plane within `radius` of `(x, y)` and inside this strip belongs to.
    fn collect(&self, x: f64, y: f64, radius: f64, out: &mut Vec<u32>) -> Result<(), Error> {
        let (a, width) = (self.a, self.width());
        let r_low = ((y - radius - a) / (1.5 * a)).floor() as i64;
        let r_high = ((y + radius + a) / (1.5 * a)).ceil() as i64;
        for r in r_low..=r_high {
            let cy = 1.5 * a * r as f64;
            let q_low = ((x - radius) / width - r as f64 / 2.0).floor() as i64 - 1;
            let q_high = ((x + radius) / width - r as f64 / 2.0).ceil() as i64 + 1;
            for q in q_low..=q_high {
                let cx = width * (q as f64 + r as f64 / 2.0);
                // The part of the hexagon inside the strip and inside the meridian.
                let mut poly = hexagon(cx, cy, a);
                for (axis, bound, keep_above) in [
                    (1, 0.0, true),
                    (1, self.height, false),
                    (0, -self.half_width, true),
                    (0, self.half_width, false),
                ] {
                    poly = clip(&poly, axis, bound, keep_above);
                }
                if poly.is_empty() || distance(&poly, x, y) > radius {
                    continue;
                }
                let row = self.row(r);
                let (q0, q1) = if row == r {
                    (q, q)
                } else {
                    // A cut hexagon counts toward an interval of the nearest complete row: the hexagons whose
                    // centres are nearest to the east-west extent of its part within the disk.
                    let low = poly.iter().map(|p| p[0]).fold(f64::INFINITY, f64::min);
                    let high = poly.iter().map(|p| p[0]).fold(f64::NEG_INFINITY, f64::max);
                    (
                        self.nearest_q(low.max(x - radius) - SLACK_M, row),
                        self.nearest_q(high.min(x + radius) + SLACK_M, row),
                    )
                };
                let (first_q, last_q) = self.columns(row);
                for q in q0.clamp(first_q, last_q)..=q1.clamp(first_q, last_q) {
                    out.push(self.number(row, q)?);
                }
            }
        }
        Ok(())
    }
}

/// Absolute slack in metres against rounding. A point on a boundary then counts toward both sides.
const SLACK_M: f64 = 1e-3;

/// Corners of the pointy-topped hexagon with side `a` around `(cx, cy)`, counter-clockwise.
fn hexagon(cx: f64, cy: f64, a: f64) -> Vec<[f64; 2]> {
    let h = 3f64.sqrt() / 2.0 * a;
    vec![
        [cx, cy + a],
        [cx - h, cy + a / 2.0],
        [cx - h, cy - a / 2.0],
        [cx, cy - a],
        [cx + h, cy - a / 2.0],
        [cx + h, cy + a / 2.0],
    ]
}

/// Part of a convex polygon on one side of the line `coordinate[axis] = bound` (Sutherland-Hodgman).
fn clip(poly: &[[f64; 2]], axis: usize, bound: f64, keep_above: bool) -> Vec<[f64; 2]> {
    let inside = |p: &[f64; 2]| {
        if keep_above {
            p[axis] >= bound
        } else {
            p[axis] <= bound
        }
    };
    let mut out = Vec::with_capacity(poly.len() + 2);
    for (i, current) in poly.iter().enumerate() {
        let previous = &poly[(i + poly.len() - 1) % poly.len()];
        if inside(current) != inside(previous) {
            let t = (bound - previous[axis]) / (current[axis] - previous[axis]);
            let mut cut = [
                previous[0] + t * (current[0] - previous[0]),
                previous[1] + t * (current[1] - previous[1]),
            ];
            cut[axis] = bound;
            out.push(cut);
        }
        if inside(current) {
            out.push(*current);
        }
    }
    out
}

/// Distance of `(x, y)` from a convex polygon given counter-clockwise: 0 inside.
fn distance(poly: &[[f64; 2]], x: f64, y: f64) -> f64 {
    let mut inside = true;
    let mut nearest = f64::INFINITY;
    for (i, p) in poly.iter().enumerate() {
        let q = &poly[(i + 1) % poly.len()];
        let (ex, ey) = (q[0] - p[0], q[1] - p[1]);
        let (px, py) = (x - p[0], y - p[1]);
        inside &= ex * py - ey * px >= 0.0;
        let length = ex * ex + ey * ey;
        let t = if length > 0.0 {
            ((px * ex + py * ey) / length).clamp(0.0, 1.0)
        } else {
            0.0
        };
        nearest = nearest.min((px - t * ex).hypot(py - t * ey));
    }
    if inside { 0.0 } else { nearest }
}

/// Number of the cell of `p` in grid 0 with side length `side_m` (whitepaper, layer 3, steps 1 to 5).
///
/// A hexagon that the edge of the strip or the 180th meridian cuts is not a cell of its own: its points count
/// toward a complete hexagon next to it.
pub(crate) fn cell(side_m: u32, p: LatLng) -> Result<u32, Error> {
    if !(MIN_SIDE_M..=MAX_SIDE_M).contains(&side_m) {
        return Err(Error::InvalidConfig);
    }
    let (lat, lng) = validate(p)?;
    let strip = Strip::new(lat.floor(), f64::from(side_m));
    let (x, y, a) = (strip.x(lng), strip.y(lat), strip.a);

    // Nearest centre among the rounded axial coordinate and its neighbours. Centres are at
    // (sqrt(3) * a * (q + r/2), 1.5 * a * r). On a tie the smaller r wins, then the smaller q.
    let r0 = (y / (1.5 * a)).round() as i64;
    let q0 = (x / strip.width() - r0 as f64 / 2.0).round() as i64;
    let mut best: Option<(f64, i64, i64)> = None;
    for r in r0 - 1..=r0 + 1 {
        for q in q0 - 1..=q0 + 1 {
            let (dx, dy) = (
                x - strip.width() * (q as f64 + r as f64 / 2.0),
                y - 1.5 * a * r as f64,
            );
            let candidate = (dx * dx + dy * dy, r, q);
            if best.is_none_or(|b| candidate < b) {
                best = Some(candidate);
            }
        }
    }
    let (_, nearest_r, nearest_q) = best.ok_or(Error::InvalidCoordinate)?;
    // A point of a cut row counts toward the nearest complete row, there toward the hexagon with the nearest
    // centre in the east-west direction.
    let r = strip.row(nearest_r);
    let q = if r == nearest_r {
        nearest_q
    } else {
        strip.nearest_q(x, r)
    };
    strip.number(r, q)
}

/// Upper bound of the plane distortion `σ` for every position and strip, for ground radius `rho_m`.
///
/// A disk that reaches strip `t` from its poleward neighbour extends up to `2 · ρ` beyond the poleward edge of
/// `t`; the great circle between two of its points stays inside it. At the ends of the range only `ρ` remains.
pub(crate) fn sigma_bound(rho_m: f64) -> f64 {
    let delta = (rho_m / EARTH_RADIUS_M).to_degrees();
    (-80..=83)
        .map(|south: i32| {
            let mid = f64::from(south) + 0.5;
            let (edge, beyond) = if south >= 0 {
                (
                    f64::from(south) + 1.0,
                    if south == 83 { delta } else { 2.0 * delta },
                )
            } else {
                (
                    -f64::from(south),
                    if south == -80 { delta } else { 2.0 * delta },
                )
            };
            mid.to_radians().cos() / (edge + beyond).to_radians().cos()
        })
        .fold(1.0, f64::max)
}

/// `K` for the settings of a pair, or `InvalidConfig` if `(d + margin) · σ` exceeds `0.9 · s`.
pub(crate) fn entries_for(side_m: u32, radius_m: u32, margin_m: u32) -> Result<u8, Error> {
    if !(MIN_SIDE_M..=MAX_SIDE_M).contains(&side_m) || radius_m < 1000 {
        return Err(Error::InvalidConfig);
    }
    let rho = f64::from(radius_m) + f64::from(margin_m);
    let ratio = rho * sigma_bound(rho) / f64::from(side_m);
    BUCKETS
        .iter()
        .find(|(limit, _)| ratio <= *limit)
        .map(|&(_, k)| k)
        .ok_or(Error::InvalidConfig)
}

/// Every cell with a point whose ground distance to `p` is at most `rho_m`, sorted and without duplicates
/// (RFC 0001, 2.4). The set may hold more cells, never fewer.
pub(crate) fn candidates(side_m: u32, p: LatLng, rho_m: f64) -> Result<Vec<u32>, Error> {
    enumerate(side_m, p, rho_m, None)
}

/// `candidates` with a fixed plane radius instead of `σ_t · ρ`. The search for `K` uses it.
fn enumerate(
    side_m: u32,
    p: LatLng,
    rho_m: f64,
    plane_radius: Option<f64>,
) -> Result<Vec<u32>, Error> {
    if !(MIN_SIDE_M..=MAX_SIDE_M).contains(&side_m) {
        return Err(Error::InvalidConfig);
    }
    let (lat, lng) = validate(p)?;
    let delta = (rho_m / EARTH_RADIUS_M).to_degrees();
    // The most poleward latitude of the disk. The great circle from A to any point of the disk stays inside it.
    let reach = (lat.abs() + delta).min(89.0);
    let mut out = Vec::new();
    // The slack of the radius below, here for the strips: without it a disk that ends on the edge of a strip
    // could lose the strip behind it to rounding.
    let slack = (SLACK_M / EARTH_RADIUS_M).to_degrees();
    let (first, last) = (
        (lat - delta - slack).floor().max(-80.0),
        (lat + delta + slack).floor().min(83.0),
    );
    let mut south = first;
    while south <= last {
        let strip = Strip::new(south, f64::from(side_m));
        let sigma = (strip.cos_mid / reach.to_radians().cos()).max(1.0);
        let radius = plane_radius.unwrap_or(sigma * rho_m * (1.0 + 1e-9) + SLACK_M);
        let (x, y) = (strip.x(lng), strip.y(lat));
        // Near the 180th meridian the disk continues on the other side of the plane.
        for shift in [-2.0, 0.0, 2.0] {
            strip.collect(x + shift * strip.half_width, y, radius, &mut out)?;
        }
        south += 1.0;
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// True if a sampled point at ground distance `margin_m` from `p` lies in `cell_number`.
pub(crate) fn within_margin(side_m: u32, cell_number: u32, p: LatLng, margin_m: u32) -> bool {
    (0..MARGIN_SAMPLES).any(|i| {
        let bearing = core::f64::consts::TAU * (i as f64) / (MARGIN_SAMPLES as f64);
        cell(side_m, destination(p, bearing, f64::from(margin_m))) == Ok(cell_number)
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::grid::haversine_m;

    /// Numbers between 0 and 1, the same in every run.
    pub(crate) fn random_numbers(mut seed: u64) -> impl FnMut() -> f64 {
        move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 11) as f64 / (1u64 << 53) as f64
        }
    }

    const NORTH_PER_DEG: f64 = EARTH_RADIUS_M * core::f64::consts::PI / 180.0;

    #[test]
    fn cell_number_follows_the_definition() {
        let n = |lat, lng| cell(1000, LatLng { lat, lng }).unwrap();
        // South-west corner of strip 48 on the prime meridian: x = 0 and y = 0. The edge of the strip cuts row 0,
        // so the point counts toward row 1. There x = 0 lies exactly between the centres of q = -1 and q = 0. On
        // a tie the smaller q wins.
        assert_eq!(n(48.0, 0.0), 138 << 24 | 3 << 16 | 32_767);
        // 1500 m further north lies the centre of row 1 at x = sqrt(3) * 500 m: about 0.01165 degrees east.
        assert_eq!(
            n(48.0 + (1500.0f64 / EARTH_RADIUS_M).to_degrees(), 0.01165),
            138 << 24 | 3 << 16 | 32_768
        );
        // West of the 180th meridian the last hexagon of a row is cut. Its points count toward the one before it.
        assert_eq!(n(48.5, 180.0), n(48.5, -179.999));
        assert_eq!(n(48.5, 179.999), n(48.5, 179.98));
        // Strip numbers at the limits of the range, and negative q west of Greenwich.
        assert_eq!(n(-80.0, 0.0) >> 24, 10);
        assert_eq!(n(83.999, 0.0) >> 24, 173);
        assert!(n(48.0, -0.1) & 0xFFFF < 32_768);

        let at = LatLng {
            lat: 48.0,
            lng: 0.0,
        };
        assert_eq!(cell(999, at), Err(Error::InvalidConfig));
        assert_eq!(cell(MAX_SIDE_M + 1, at), Err(Error::InvalidConfig));
        for bad in [84.0, -80.1, f64::NAN] {
            assert_eq!(
                cell(1000, LatLng { lat: bad, lng: 0.0 }),
                Err(Error::InvalidCoordinate)
            );
        }
        // Every longitude and the largest side length still fit the encoding.
        for lng in [-180.0, -179.999, 179.999, 180.0] {
            for side in [MIN_SIDE_M, MAX_SIDE_M] {
                for lat in [-80.0, 0.5, 83.999] {
                    assert!(cell(side, LatLng { lat, lng }).is_ok());
                }
            }
        }
    }

    /// No cell number reaches the special values of the equality test.
    #[test]
    fn cell_numbers_stay_below_the_special_values() {
        let largest = cell(
            MAX_SIDE_M,
            LatLng {
                lat: 83.999,
                lng: 179.999,
            },
        )
        .unwrap();
        assert!(u64::from(largest) < super::super::PAD_BASE);
    }

    #[test]
    fn the_bound_of_the_distortion_holds() {
        // Small disks: the ratio of the cosines at the edge of strip 83, as the RFC states, about 8 percent.
        assert!(
            (sigma_bound(1.0) - 83.5f64.to_radians().cos() / 84f64.to_radians().cos()).abs() < 1e-3
        );
        assert!(sigma_bound(1.0) < 1.084);
        // Every allowed radius stays below 13 percent.
        assert!(sigma_bound(0.9 * f64::from(MAX_SIDE_M)) < 1.13);
    }

    #[test]
    fn settings_select_a_bucket() {
        assert_eq!(entries_for(4000, 1000, 500), Ok(K_SMALL));
        assert_eq!(entries_for(2000, 1000, 500), Ok(K_LARGE));
        // (1000 + 0) · 1.08 is more than 0.9 · 1000.
        assert_eq!(entries_for(1000, 1000, 0), Err(Error::InvalidConfig));
        assert_eq!(entries_for(1200, 1000, 0), Err(Error::InvalidConfig));
        assert_eq!(entries_for(1300, 1000, 0), Ok(K_LARGE));
        assert_eq!(entries_for(20_000, 999, 0), Err(Error::InvalidConfig));
        assert_eq!(entries_for(20_001, 1000, 0), Err(Error::InvalidConfig));
        assert_eq!(
            entries_for(20_000, 1000, u32::MAX),
            Err(Error::InvalidConfig)
        );
    }

    /// A position near a randomly chosen strip edge (48°, 80° S, 84° N, the equator, or anywhere in strips 82
    /// and 83), combined independently with either side of the 180th meridian or any longitude.
    fn near_seam(random: &mut impl FnMut() -> f64, side: f64) -> LatLng {
        let off = (random() - 0.5) * 8.0 * side / NORTH_PER_DEG;
        let lat = match (random() * 5.0) as usize {
            0 => 48.0 + off,
            1 => -80.0 + off.abs(),
            2 => 84.0 - off.abs() - 1e-9,
            3 => 0.0 + off,
            _ => 82.0 + 2.0 * random(),
        };
        let lng = match (random() * 3.0) as usize {
            0 => 180.0 - random() * 0.3,
            1 => -180.0 + random() * 0.3,
            _ => -180.0 + 360.0 * random(),
        };
        LatLng { lat, lng }
    }

    /// The candidate set holds the cell of every point within the radius: no false negative. Points are spread
    /// over the disk with more of them near its edge, at every kind of seam.
    fn no_false_negative(pairs: usize, seed: u64) {
        let mut random = random_numbers(seed);
        let sides = [1000.0f64, 1300.0, 2000.0, 4321.0, 10_000.0, 20_000.0];
        let mut checked = 0;
        while checked < pairs {
            let side = sides[(random() * sides.len() as f64) as usize];
            // A ratio that the settings allow, in either bucket.
            let rho = side * (0.1 + 0.73 * random()) / 1.13;
            let a = near_seam(&mut random, side);
            let Ok(set) = candidates(side as u32, a, rho) else {
                continue;
            };
            assert!(set.len() <= usize::from(K_LARGE));
            for _ in 0..20 {
                let distance = rho * (1.0 - random().powi(4));
                let b = destination(a, random() * core::f64::consts::TAU, distance);
                let Ok(own) = cell(side as u32, b) else {
                    continue;
                };
                assert!(haversine_m(a, b) <= rho * (1.0 + 1e-9) + 1e-3);
                assert!(
                    set.binary_search(&own).is_ok(),
                    "side {side} rho {rho}: {a:?} misses {b:?}"
                );
                checked += 1;
            }
        }
    }

    #[test]
    fn candidates_never_miss_a_cell() {
        no_false_negative(200_000, 0x2545_F491_4F6C_DD1D);
    }

    #[test]
    #[ignore = "about ten minutes in debug; run with --ignored"]
    fn candidates_never_miss_a_cell_in_a_million_pairs() {
        no_false_negative(2_000_000, 0x9E37_79B9_7F4A_7C15);
    }

    /// A disk that ends on the edge of a strip, or up to half the slack before it, reaches the cells behind the
    /// edge, as it does with the edges of the hexagons. Rounding then cannot cost the last nanometres.
    #[test]
    fn a_disk_that_ends_on_a_strip_edge_reaches_the_next_strip() {
        for (side, rho) in [(1326, 1100.0), (4321, 1500.0), (20_000, 15_000.0)] {
            let delta = f64::to_degrees(rho / EARTH_RADIUS_M);
            for south in -79..=83 {
                let edge = f64::from(south);
                for gap in [0.0, 1e-9, 1e-8, SLACK_M / 2.0] {
                    let gap = (gap / EARTH_RADIUS_M).to_degrees();
                    // B on the edge belongs to the strip north of it, B just below it to the one south of it.
                    for (lat, b) in [
                        (edge - delta - gap, edge),
                        (edge + delta + gap, edge.next_down()),
                    ] {
                        let set = candidates(side, LatLng { lat, lng: 16.4 }, rho).unwrap();
                        let own = cell(side, LatLng { lat: b, lng: 16.4 }).unwrap();
                        assert!(
                            set.binary_search(&own).is_ok(),
                            "side {side}: {lat} misses {b}"
                        );
                    }
                }
            }
        }
    }

    /// The last hexagon of a row before the 180th meridian depends only on the strip and the side length, and
    /// `cos` is the only function of the platform behind a cell. If the meridian touched a hexagon almost exactly,
    /// a last digit of `cos` would move every cell there on one platform and not on another, and no slack in the
    /// candidate set would help. Over every side length and strip the closest miss is 23 mm (side 19,703 m,
    /// 80° S), while an error of 4 units in the last place moves the meridian by 0.02 micrometres. The rows of a
    /// strip need no such function.
    #[test]
    fn no_last_digit_decides_the_last_column() {
        let mut closest = f64::INFINITY;
        for side in MIN_SIDE_M..=MAX_SIDE_M {
            for south in -80..=83 {
                let strip = Strip::new(f64::from(south), f64::from(side));
                for r in [0.0, 1.0] {
                    let columns = strip.half_width / strip.width() - 0.5 - r / 2.0;
                    closest = closest.min((columns - columns.round()).abs() * strip.width());
                }
            }
        }
        assert!((0.023..0.024).contains(&closest), "{closest}");
    }

    /// On a tie the last digit decides B's cell, so two platforms can give different ones. A must have both in
    /// its set, on whatever platform it runs: the positions here are the last two floating-point numbers before
    /// and after a boundary, next to every kind of seam.
    #[test]
    fn both_cells_of_a_tie_are_candidates() {
        let mut random = random_numbers(0x3C6E_F372_FE94_F82B);
        let mut ties = 0;
        while ties < 5_000 {
            let side = [1000u32, 1326, 4321, 20_000][(random() * 4.0) as usize];
            let mut low = near_seam(&mut random, f64::from(side));
            let turn = core::f64::consts::TAU * random();
            let mut high = destination(low, turn, 0.7 * f64::from(side));
            let (Ok(first), Ok(second)) = (cell(side, low), cell(side, high)) else {
                continue;
            };
            // A segment across the 180th meridian would run around the earth.
            if first == second || (low.lng - high.lng).abs() > 90.0 {
                continue;
            }
            loop {
                let middle = LatLng {
                    lat: low.lat.midpoint(high.lat),
                    lng: low.lng.midpoint(high.lng),
                };
                if middle == low || middle == high {
                    break;
                }
                if cell(side, middle) == Ok(first) {
                    low = middle;
                } else {
                    high = middle;
                }
            }
            ties += 1;
            let rho = f64::from(side) * (0.2 + 0.59 * random());
            let distance = (rho - 1e-6) * random().sqrt();
            let a = destination(low, core::f64::consts::TAU * random(), distance);
            let Ok(set) = candidates(side, a, rho) else {
                continue;
            };
            for b in [low, high] {
                let own = cell(side, b).unwrap();
                assert!(
                    set.binary_search(&own).is_ok(),
                    "side {side} rho {rho}: {a:?} misses {b:?}"
                );
            }
        }
    }

    /// B keeps its sticky cell while a sample of the circle around its position hits that cell. A's disk
    /// includes the margin, so the held cell is a candidate whenever A is within `d` of B.
    #[test]
    fn a_held_cell_is_a_candidate() {
        let mut random = random_numbers(7);
        let (side, d, margin) = (2000u32, 1000.0, 500u32);
        let mut held = 0;
        for _ in 0..4000 {
            let first = near_seam(&mut random, f64::from(side));
            let Ok(old) = cell(side, first) else { continue };
            let moved = destination(first, random() * core::f64::consts::TAU, random() * 1500.0);
            if cell(side, moved) == Ok(old) || !within_margin(side, old, moved, margin) {
                continue;
            }
            held += 1;
            let a = destination(
                moved,
                random() * core::f64::consts::TAU,
                d * random().sqrt(),
            );
            let Ok(set) = candidates(side, a, d + f64::from(margin)) else {
                continue;
            };
            assert!(set.binary_search(&old).is_ok(), "{first:?} {moved:?} {a:?}");
        }
        assert!(held > 500, "{held}");
    }

    /// Strip edges whose surroundings the search covers: the ends of the range, the equator, a middle latitude
    /// and the strip that ends at 84° N.
    const EDGES: [f64; 6] = [-80.0, -79.0, 0.0, 48.0, 83.0, 84.0];

    /// Largest candidate set for `ρ · σ = bucket · side` near `edge`, at a grid of `steps` points per side
    /// length. With `bounding` the plane radius grows by one grid step, so the result bounds every position
    /// between the points. Counts per strip are maximised separately over one period east-west and then added,
    /// which covers every relative position of the two strips' hexagons.
    fn worst_case(
        side: u32,
        bucket: f64,
        edge: f64,
        meridian: bool,
        steps: f64,
        bounding: bool,
    ) -> usize {
        let s = f64::from(side);
        let step = s / steps;
        let radius = bucket * s + if bounding { step } else { 0.0 };
        let cos = |south: f64| (south + 0.5).to_radians().cos();
        let east_per_rad = EARTH_RADIUS_M * cos(edge - 1.0).max(cos(edge.min(83.0)));
        let d_lng = (step / east_per_rad).to_degrees();
        let d_lat = (step / EARTH_RADIUS_M).to_degrees();
        let columns = if meridian {
            // Both sides of the meridian, 3.5 side lengths each.
            let n = (3.5 * steps) as i64;
            -n..n
        } else {
            // One period of the wider of the two strips, east of 10° E.
            let period = (3f64.sqrt() * s
                / (EARTH_RADIUS_M * cos(edge - 1.0).min(cos(edge.min(83.0)))))
            .to_degrees();
            0..(period / d_lng).ceil() as i64 + 1
        };
        let rows = (4.5 * steps) as i64;
        let mut worst = 0;
        for i in -rows..=rows {
            let lat = edge + i as f64 * d_lat;
            if !(-80.0..84.0).contains(&lat) {
                continue;
            }
            let mut per_strip = std::collections::BTreeMap::<u32, usize>::new();
            for j in columns.clone() {
                let lng = if meridian {
                    if j < 0 {
                        180.0 + (j as f64 + 0.5) * d_lng
                    } else {
                        -180.0 + (j as f64 + 0.5) * d_lng
                    }
                } else {
                    10.0 + j as f64 * d_lng
                };
                let set = enumerate(side, LatLng { lat, lng }, radius, Some(radius)).unwrap();
                let mut counts = std::collections::BTreeMap::<u32, usize>::new();
                for c in set {
                    *counts.entry(c >> 24).or_default() += 1;
                }
                for (strip, count) in counts {
                    let entry = per_strip.entry(strip).or_default();
                    *entry = (*entry).max(count);
                }
            }
            worst = worst.max(per_strip.values().sum());
        }
        worst
    }

    /// Runs the search over side lengths and seams on all cores and returns the largest set per bucket.
    fn search(sides: &[u32], edges: &[f64], steps: f64, bounding: bool) -> [usize; 2] {
        let mut jobs = Vec::new();
        for &side in sides {
            for (b, (bucket, _)) in BUCKETS.iter().enumerate() {
                for &edge in edges {
                    for meridian in [false, true] {
                        jobs.push((side, b, *bucket, edge, meridian));
                    }
                }
            }
        }
        let next = std::sync::atomic::AtomicUsize::new(0);
        let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
        let results = std::sync::Mutex::new([0usize; 2]);
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    loop {
                        let at = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(&(side, b, bucket, edge, meridian)) = jobs.get(at) else {
                            break;
                        };
                        let found = worst_case(side, bucket, edge, meridian, steps, bounding);
                        let mut results = results.lock().unwrap();
                        results[b] = results[b].max(found);
                    }
                });
            }
        });
        results.into_inner().unwrap()
    }

    /// The candidate set never exceeds `K`: side lengths from 1000 m to 20 km, near strip edges, the equator,
    /// 80° S, 84° N, the 180th meridian and their corners, sampled with 12 points per side length.
    #[test]
    fn k_is_never_exceeded() {
        let found = search(&[1000, 1733, 4321, 20_000], &EDGES, 12.0, false);
        println!("largest candidate sets: {found:?}");
        assert!(found[0] <= usize::from(K_SMALL), "{found:?}");
        assert!(found[1] <= usize::from(K_LARGE), "{found:?}");
    }

    /// Fixes `K`: the same search with 16 side lengths, the meridian in 12 strips and 40 points per side length,
    /// with the radius grown by one grid step, so the result bounds every position in between. It finds 4 and 7.
    #[test]
    #[ignore = "about 3 minutes in release on 16 threads; run with --release --ignored"]
    fn k_is_never_exceeded_at_high_resolution() {
        let sides = [
            1000, 1001, 1234, 1500, 1733, 2000, 2500, 3000, 4321, 5000, 7777, 10_000, 12_345,
            15_000, 17_320, 20_000,
        ];
        let edges = [EDGES.as_slice(), &[-60.0, -30.0, 30.0, 60.0, 70.0, 80.0]].concat();
        let found = search(&sides, &edges, 40.0, true);
        println!("largest candidate sets: {found:?}");
        assert!(found[0] <= usize::from(K_SMALL), "{found:?}");
        assert!(found[1] <= usize::from(K_LARGE), "{found:?}");
    }

    /// Largest `k_s` the reach test accepts: a match means at most `d + 2 · margin + REACH_SIDES · s`. The
    /// largest sampled value is 4.29; the rest is room for positions the samples missed.
    const REACH_SIDES: f64 = 5.0;

    /// Farthest ground distance from `a` of a point whose cell is in `set`, over a grid with step `h` that reaches
    /// `reach` in every direction. Fails if a cell of the set touches the border of the grid.
    fn farthest(side: u32, a: LatLng, set: &[u32], reach: f64, h: f64) -> f64 {
        let n = (reach / h).ceil() as i64;
        let d_lat = (h / EARTH_RADIUS_M).to_degrees();
        let mut far = 0f64;
        for i in -n..=n {
            let lat = a.lat + i as f64 * d_lat;
            if !(-80.0..84.0).contains(&lat) {
                continue;
            }
            let d_lng = d_lat / lat.to_radians().cos();
            for j in -n..=n {
                let lng = a.lng + j as f64 * d_lng;
                let lng = lng - 360.0 * (lng / 360.0).round();
                let p = LatLng { lat, lng };
                let Ok(c) = cell(side, p) else { continue };
                if set.binary_search(&c).is_ok() {
                    assert!(i.abs() < n && j.abs() < n, "grid too small around {a:?}");
                    far = far.max(haversine_m(a, p));
                }
            }
        }
        far
    }

    /// How far apart A and B can be when layer 3 reports a match. A asks for every cell within `ρ = d + margin`
    /// (`candidates`); B reports a cell that holds its position or lies at most `margin` from it (`sticky`). So
    /// the distance is at most the farthest point of a candidate cell plus `margin`, and
    /// `k_s = (farthest + grid step - ρ) / s` bounds it as `d + 2 · margin + k_s · s`. The margin enters only
    /// through `ρ`, so the test varies `ρ` alone, at the top of each bucket. Returns the largest `k_s` per place
    /// and side length.
    fn match_reach(samples: usize, steps: f64, seed: u64) -> Vec<(String, [f64; 4])> {
        const SIDES: [u32; 4] = [1326, 2000, 5000, 20_000];
        let edges = [EDGES.as_slice(), &[-60.0, -30.0, 30.0, 60.0, 70.0, 80.0]].concat();
        let mut places: Vec<(String, f64, bool)> = edges
            .into_iter()
            .flat_map(|edge| [false, true].map(|meridian| (format!("edge {edge}"), edge, meridian)))
            .collect();
        for mid in [-60.5, 0.5, 48.5, 70.5] {
            places.push((format!("mid-strip {mid}"), mid, false));
        }
        let mut jobs = Vec::new();
        for (i, side) in SIDES.into_iter().enumerate() {
            for (bucket, _) in BUCKETS {
                let s = f64::from(side);
                let rho = (bucket * s / sigma_bound(bucket * s)).floor();
                if entries_for(side, rho as u32, 0).is_err() {
                    continue;
                }
                for (p, place) in places.iter().enumerate() {
                    jobs.push((side, i, rho, p, place.1, place.2));
                }
            }
        }
        let next = std::sync::atomic::AtomicUsize::new(0);
        let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
        let worst = std::sync::Mutex::new(vec![[f64::NEG_INFINITY; 4]; places.len()]);
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    loop {
                        let at = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(&(side, i, rho, p, lat0, meridian)) = jobs.get(at) else {
                            break;
                        };
                        let s = f64::from(side);
                        let h = s / steps;
                        let mut random = random_numbers(seed ^ ((at as u64 + 1) * 0x9E37_79B9));
                        for _ in 0..samples {
                            // Mid-strip positions stay within half a side length of the middle; edge positions
                            // within 4.5 side lengths of the edge, as in the search for `K`.
                            let spread = if lat0.fract() == 0.0 { 9.0 } else { 1.0 };
                            let lat = (lat0 + (random() - 0.5) * spread * s / NORTH_PER_DEG)
                                .clamp(-80.0, 84.0 - 1e-9);
                            // Near the meridian within 4 side lengths on either side.
                            let off = 4.0 * s * random() / (NORTH_PER_DEG * lat.to_radians().cos());
                            let lng = match (meridian, random() < 0.5) {
                                (true, true) => 180.0 - off,
                                (true, false) => -180.0 + off,
                                _ => 10.0 + 5.0 * random(),
                            };
                            let a = LatLng { lat, lng };
                            let set = candidates(side, a, rho).unwrap();
                            let far = farthest(side, a, &set, rho + 8.0 * s, h);
                            let k = (far + h - rho) / s;
                            let mut worst = worst.lock().unwrap();
                            worst[p][i] = worst[p][i].max(k);
                        }
                    }
                });
            }
        });
        let worst = worst.into_inner().unwrap();
        println!("k_s for side lengths {SIDES:?}");
        places
            .into_iter()
            .zip(worst)
            .map(|((name, _, meridian), k)| {
                let name = if meridian { name + " at 180°" } else { name };
                println!("{name}: {k:.2?}");
                (name, k)
            })
            .collect()
    }

    #[test]
    fn a_match_stays_within_the_stated_reach() {
        for (place, k) in match_reach(2, 8.0, 0x51ED_270B_2AF1_C3D5) {
            assert!(k.iter().all(|&k| k <= REACH_SIDES), "{place}: {k:?}");
        }
    }

    /// The numbers behind `REACH_SIDES`: 1500 positions per place and setting, 24 grid points per side length.
    /// It found at most 2.04 in the middle of a strip for side lengths up to 5 km (2.69 for 20 km), 3.17 near a
    /// strip edge and 4.26 near the 180th meridian.
    #[test]
    #[ignore = "about 40 minutes in release on 16 threads; run with --release --ignored"]
    fn a_match_stays_within_the_stated_reach_at_high_resolution() {
        for (place, k) in match_reach(1500, 24.0, 0xD1B5_4A32_D192_ED03) {
            assert!(k.iter().all(|&k| k <= REACH_SIDES), "{place}: {k:?}");
        }
    }

    /// A disk around a point in strip 83 can reach strip 82. Its far edge then lies 2 · ρ beyond the edge at
    /// 83° N, and in the plane of strip 82 it is stretched more than anything in strip 83. With a bound below
    /// that, `K` could be too small for the candidates.
    #[test]
    fn the_bound_covers_a_disk_that_reaches_the_next_strip() {
        let rho = 18_000.0;
        let delta = (rho / EARTH_RADIUS_M).to_degrees();
        let far_edge = destination(
            LatLng {
                lat: 83.0 + 0.999 * delta,
                lng: 0.0,
            },
            0.0,
            rho,
        );
        let ground = far_edge.lat.to_radians().cos();
        let plane = 82.5f64.to_radians().cos();
        assert!(sigma_bound(rho) >= plane / ground);
    }

    /// The margin holds in every direction: if the old cell comes closer than 99 percent of the margin on any
    /// bearing, B keeps it.
    #[test]
    fn the_margin_holds_in_every_direction() {
        let mut random = random_numbers(13);
        let (side, margin) = (2000u32, 500u32);
        let (mut held, mut left) = (0, 0);
        while held < 2000 || left < 500 {
            let first = LatLng {
                lat: 48.2 + 0.4 * random(),
                lng: 16.0 + random(),
            };
            let old = cell(side, first).unwrap();
            let moved = destination(first, random() * core::f64::consts::TAU, random() * 4000.0);
            let near = (0..64).any(|i| {
                let bearing = core::f64::consts::TAU * f64::from(i) / 64.0;
                let near = destination(moved, bearing, 0.99 * f64::from(margin));
                cell(side, near) == Ok(old)
            });
            if near {
                held += 1;
                assert!(within_margin(side, old, moved, margin), "{moved:?}");
            } else {
                left += 1;
            }
        }
    }

    /// No false negative at the largest radius the settings allow for a side length, where the disk reaches the
    /// most rows and columns. Every point lies near the edge of the disk.
    #[test]
    fn candidates_miss_no_cell_at_the_largest_radius() {
        let mut random = random_numbers(17);
        for side in [1300u32, 2000, 5000, 20_000] {
            let s = f64::from(side);
            let rho = (0.9 * s / sigma_bound(0.9 * s)).floor();
            assert_eq!(entries_for(side, rho as u32, 0), Ok(K_LARGE));
            for _ in 0..1500 {
                let a = near_seam(&mut random, s);
                let set = candidates(side, a, rho).unwrap();
                for _ in 0..20 {
                    let bearing = random() * core::f64::consts::TAU;
                    let b = destination(a, bearing, rho * (1.0 - 0.02 * random()));
                    let Ok(own) = cell(side, b) else {
                        continue;
                    };
                    assert!(
                        set.binary_search(&own).is_ok(),
                        "side {side}: {a:?} misses {b:?}"
                    );
                }
            }
        }
    }
}
