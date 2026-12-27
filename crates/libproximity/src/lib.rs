// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! libproximity protects location and proximity features against tracking.
//!
//! The crate only computes. It has no network or database access: the application calls it
//! on the server or the device and stores data itself. See `WHITEPAPER.md` for the design.
//!
//! Layer 1 snaps a position to a fixed cell and turns the distance between two cells into a band:
//!
//! ```
//! use libproximity::{Bands, Grid, LatLng};
//!
//! let grid = Grid::default(); // 10 km squares, Grid::mgrs(1000) for 1 km
//! let a = grid.snap(LatLng { lat: 48.2082, lng: 16.3738 })?;
//! let b = grid.snap(LatLng { lat: 48.1920, lng: 16.3150 })?;
//! // The application stores only the reference of the cell, never the position.
//! assert_eq!(a.reference(), "33UXP04");
//!
//! let bands = Bands::new(&[12_000, 25_000, 50_000, 100_000])?; // upper limits in metres
//! // The distance counts between the centres of the two cells, here neighbouring squares.
//! let band = bands.between(&a, &b)?;
//! assert_eq!((band.index, band.upper_limit_m), (1, Some(25_000)));
//! # Ok::<(), libproximity::Error>(())
//! ```
//!
//! [`limits`] adds the checks against spoofed positions and query series, and `pairing` (Cargo feature
//! `pairing`) the private proximity test. The programs in `examples/` show both as an application uses
//! them: `nearby.rs` for layers 1 and 2, `pairing.rs` for layer 3.

#![cfg_attr(not(test), forbid(unsafe_code))]
// Only the unit tests: `pairing/constant_time.rs` talks to valgrind with one assembly block.
#![cfg_attr(test, deny(unsafe_code))]
#![warn(missing_docs)]

pub mod bands;
mod error;
pub mod grid;
#[cfg(feature = "harness")]
pub mod harness;
pub mod limits;
#[cfg(feature = "pairing")]
pub mod pairing;
#[cfg(feature = "pairing")]
pub mod release;
mod wire;

pub use bands::{Band, Bands};
pub use error::Error;
pub use grid::{Cell, Grid, GridPoint, LatLng, StickyCell};
pub use limits::{
    AccountId, Decision, LimitConfig, LimitPolicy, LimitState, SybilState, TargetId, check_move,
    check_query, check_sybil,
};
