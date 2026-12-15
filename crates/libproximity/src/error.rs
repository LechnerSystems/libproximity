// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use core::fmt;

/// Error model of the whitepaper. The discriminant is the stable code used by the C ABI.
///
/// A later version can add a code. A `match` outside this crate therefore needs a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
#[non_exhaustive]
pub enum Error {
    /// Latitude outside ±90°, `NaN`, position outside the UTM range.
    InvalidCoordinate = 1,
    /// Bands not ascending, a threshold of the limits is missing, side length below 1000 m.
    InvalidConfig = 2,
    /// Message too short, wrong type, value not smaller than p.
    Malformed = 3,
    /// Unknown version byte.
    UnsupportedVersion = 4,
    /// A received key fails the checks of FIPS 203 section 7.2 or SP 800-56A.
    InvalidKey = 5,
    /// The operating system delivers no entropy.
    RandomFailure = 6,
    /// The key confirmation does not match.
    ConfirmationFailed = 7,
    /// Counter not larger than the last one, or `m_B` already evaluated.
    StaleCounter = 8,
    /// One of the two signatures is invalid.
    SignatureInvalid = 9,
    /// Unknown suite byte.
    UnsupportedSuite = 10,
    /// The signed key is not yet valid or no longer valid.
    Expired = 11,
    /// A defect inside the library. The C ABI reports a panic with it.
    Internal = 12,
    /// A chain gives a second batch within its minimum interval.
    TooSoon = 13,
    /// A peer's identity key differs from the pinned one, or a verification code does not match.
    KeyChanged = 14,
    /// The authentication tag of a message does not match the sender's key.
    AuthFailed = 15,
    /// A canary entry of a run failed. A server or the peer changed the run; the error names neither.
    RunTampered = 16,
}

impl Error {
    /// Stable numeric code, identical in every binding.
    pub fn code(self) -> i32 {
        self as i32
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Error::InvalidCoordinate => "invalid coordinate",
            Error::InvalidConfig => "invalid configuration",
            Error::Malformed => "malformed message",
            Error::UnsupportedVersion => "unsupported version",
            Error::InvalidKey => "invalid key",
            Error::RandomFailure => "random number generator failure",
            Error::ConfirmationFailed => "key confirmation failed",
            Error::StaleCounter => "stale counter",
            Error::SignatureInvalid => "invalid signature",
            Error::UnsupportedSuite => "unsupported suite",
            Error::Expired => "key not valid at this time",
            Error::Internal => "internal error",
            Error::TooSoon => "too soon after the last message",
            Error::KeyChanged => "identity key changed or not verified",
            Error::AuthFailed => "authentication tag does not match",
            Error::RunTampered => "run was tampered with",
        };
        f.write_str(text)
    }
}

impl std::error::Error for Error {}
