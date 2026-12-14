// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! libproximity protects location and proximity features against tracking.
//!
//! The crate only computes. It has no network or database access: the application calls it
//! on the server or the device and stores data itself. See `WHITEPAPER.md` for the design.

#![warn(missing_docs)]

pub mod bands;
mod error;
pub mod grid;
pub mod harness;
pub mod limits;
#[cfg(feature = "pairing")]
pub mod pairing;
#[cfg(feature = "pairing")]
pub mod release;
mod wire;

pub use bands::{Band, Bands};
pub use error::Error;
pub use grid::{Cell, Grid, GridPoint, LatLng};
pub use limits::{
    AccountId, Decision, LimitConfig, LimitPolicy, LimitState, SybilState, TargetId, check_move,
    check_query, check_sybil,
};
