//! libproximity protects location and proximity features against tracking.
//!
//! The crate only computes. It has no network or database access: the application calls it
//! on the server or the device and stores data itself. See `WHITEPAPER.md` for the design.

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
