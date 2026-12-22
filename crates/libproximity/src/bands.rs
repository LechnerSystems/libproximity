// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Layer 1: coarse distance bands between two cell centres.

use crate::Error;
use crate::grid::{Cell, haversine_m};

/// Band limits chosen by the application. The library ships no default values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bands {
    upper_limits_m: Vec<u32>,
}

/// The only distance information an application may show. Never sort by distance within a band.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Band {
    /// Index of the band. Equal to the number of limits if the distance exceeds the largest limit.
    pub index: u8,
    /// Upper limit of the band in metres. `None` beyond the largest limit.
    pub upper_limit_m: Option<u32>,
}

impl Bands {
    /// Limits in metres, strictly ascending, between 1 and 255 values.
    ///
    /// Choose each limit at least 1 % away from a multiple of the cell size. The distance between two cell
    /// centres is a multiple of the cell size only on the grid; on the ground it is a little more or less,
    /// depending on the direction and the place. See [`Bands::between`].
    pub fn new(upper_limits_m: &[u32]) -> Result<Bands, Error> {
        let ascending = upper_limits_m.windows(2).all(|w| w[0] < w[1]);
        if upper_limits_m.is_empty() || upper_limits_m.len() > usize::from(u8::MAX) || !ascending {
            return Err(Error::InvalidConfig);
        }
        Ok(Bands {
            upper_limits_m: upper_limits_m.to_vec(),
        })
    }

    /// Band of the great-circle distance between the two cell centres: the smallest limit that is not below it.
    ///
    /// A limit equal to a multiple of the cell size splits cells at that grid distance by direction. With
    /// 10 km cells and a limit of 10 000 m, the centre of 33UXP04 lies about 9 984 m from its eastern neighbour
    /// 33UXP14, which lands in band 0, and about 10 014 m from its northern neighbour 33UXP05, which lands in
    /// band 1. Keep the limits at least 1 % away from multiples of the cell size.
    ///
    /// Fails with `InvalidConfig` if the cells have different sizes or the lowest limit is smaller than the cell size,
    /// and with `Internal` if a cell centre cannot be converted.
    pub fn between(&self, a: &Cell, b: &Cell) -> Result<Band, Error> {
        if a.precision_m() != b.precision_m() || self.upper_limits_m[0] < a.precision_m() {
            return Err(Error::InvalidConfig);
        }
        let d = haversine_m(a.center_latlng()?, b.center_latlng()?);
        let index = self
            .upper_limits_m
            .partition_point(|&limit| f64::from(limit) < d);
        Ok(Band {
            index: index as u8,
            upper_limit_m: self.upper_limits_m.get(index).copied(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grid::{Grid, LatLng};

    #[test]
    fn a_failed_conversion_is_an_error_and_not_a_band() {
        let bands = Bands::new(&[10_000, 25_000]).unwrap();
        let vienna = Grid::default()
            .snap(LatLng {
                lat: 48.2082,
                lng: 16.3738,
            })
            .unwrap();
        assert_eq!(
            bands.between(&Cell::broken(), &vienna),
            Err(Error::Internal)
        );
        assert_eq!(
            bands.between(&vienna, &Cell::broken()),
            Err(Error::Internal)
        );
    }

    #[test]
    fn limits_must_ascend() {
        assert_eq!(Bands::new(&[]), Err(Error::InvalidConfig));
        assert_eq!(Bands::new(&[10_000, 10_000]), Err(Error::InvalidConfig));
        assert_eq!(Bands::new(&[25_000, 10_000]), Err(Error::InvalidConfig));
        assert!(Bands::new(&[10_000, 25_000, 50_000, 100_000]).is_ok());
    }

    #[test]
    fn band_is_the_smallest_limit_not_below_the_distance() {
        let g = Grid::default();
        let bands = Bands::new(&[10_000, 25_000, 50_000, 100_000]).unwrap();
        let vienna = g
            .snap(LatLng {
                lat: 48.2082,
                lng: 16.3738,
            })
            .unwrap();
        let near = g
            .snap(LatLng {
                lat: 48.1920,
                lng: 16.3150,
            })
            .unwrap();
        let bratislava = g
            .snap(LatLng {
                lat: 48.1486,
                lng: 17.1077,
            })
            .unwrap();
        let berlin = g
            .snap(LatLng {
                lat: 52.52,
                lng: 13.405,
            })
            .unwrap();

        assert_eq!(
            bands.between(&vienna, &vienna).unwrap(),
            Band {
                index: 0,
                upper_limit_m: Some(10_000)
            }
        );
        // Vienna and Bratislava are about 55 km apart.
        assert_eq!(
            bands.between(&vienna, &bratislava).unwrap().upper_limit_m,
            Some(100_000)
        );
        assert_eq!(
            bands.between(&vienna, &berlin).unwrap(),
            Band {
                index: 4,
                upper_limit_m: None
            }
        );
        // Symmetric, and the same for every point of a cell.
        assert_eq!(
            bands.between(&vienna, &near).unwrap(),
            bands.between(&near, &vienna).unwrap()
        );
    }

    /// Centres of neighbouring 10 km squares lie about 10 000 m apart, a little more or less depending on the
    /// direction, so a limit of exactly 10 000 m puts one neighbour in band 0 and the next in band 1.
    #[test]
    fn a_limit_on_the_cell_size_splits_the_neighbours() {
        let bands = Bands::new(&[10_000, 25_000]).unwrap();
        let cell = |r| Cell::from_reference(r).unwrap();
        let home = cell("33UXP04");
        let band = |r| bands.between(&home, &cell(r)).unwrap().index;
        // About 9 984 m to the east, 10 014 m to the north.
        assert_eq!((band("33UXP14"), band("33UXP05")), (0, 1));
    }

    #[test]
    fn lowest_limit_must_cover_the_cell() {
        let coarse = Grid::default()
            .snap(LatLng {
                lat: 48.2,
                lng: 16.3,
            })
            .unwrap();
        let fine = Grid::mgrs(1_000)
            .unwrap()
            .snap(LatLng {
                lat: 48.2,
                lng: 16.3,
            })
            .unwrap();
        let bands = Bands::new(&[5_000, 20_000]).unwrap();
        assert_eq!(bands.between(&coarse, &coarse), Err(Error::InvalidConfig));
        assert!(bands.between(&fine, &fine).is_ok());
        assert_eq!(bands.between(&fine, &coarse), Err(Error::InvalidConfig));
    }
}
