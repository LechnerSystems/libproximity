// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Message format v1: version byte, optional suite byte, type byte, fixed-length fields, numbers big-endian.

use crate::Error;

pub(crate) const VERSION: u8 = 0x01;
/// P-384, ML-KEM-1024, ML-DSA-87 and SHA3-256.
#[cfg(feature = "pairing")]
pub(crate) const SUITE: u8 = 0x01;

pub(crate) const TYPE_LIMIT_STATE: u8 = 0x0B;
pub(crate) const TYPE_SYBIL_STATE: u8 = 0x0C;
pub(crate) const TYPE_STICKY_CELL: u8 = 0x11;

/// Defines a fixed-length message type that is checked when it is read: length, version, suite, type,
/// and whatever `$validate` checks on top.
#[cfg(feature = "pairing")]
macro_rules! message {
    ($(#[$doc:meta])* $name:ident, $len:expr, $suite:expr, $msg_type:expr, $validate:expr) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name(pub(crate) Box<[u8; $len]>);

        impl $name {
            /// Length of the encoded message in bytes.
            pub const LEN: usize = $len;

            /// Reads and checks an encoded message.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, $crate::Error> {
                $crate::wire::Reader::header(bytes, $suite, $msg_type)?;
                let array: [u8; $len] = bytes.try_into().map_err(|_| $crate::Error::Malformed)?;
                let validate: fn(&[u8; $len]) -> Result<(), $crate::Error> = $validate;
                validate(&array)?;
                Ok(Self(Box::new(array)))
            }

            /// The encoded message.
            pub fn as_bytes(&self) -> &[u8] {
                &self.0[..]
            }

            /// Builds the message from its fields. The caller guarantees that they fill it exactly.
            #[allow(dead_code)]
            pub(crate) fn build(fields: &[&[u8]]) -> Self {
                let mut out = Box::new([0u8; $len]);
                let suite: Option<u8> = $suite;
                let header: &[u8] = match suite {
                    Some(_) => &[$crate::wire::VERSION, $crate::wire::SUITE, $msg_type],
                    None => &[$crate::wire::VERSION, $msg_type],
                };
                let mut at = 0;
                for field in core::iter::once(&header).chain(fields) {
                    out[at..at + field.len()].copy_from_slice(field);
                    at += field.len();
                }
                debug_assert_eq!(at, $len);
                Self(out)
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, concat!(stringify!($name), "({} bytes)"), $len)
            }
        }
    };
}
#[cfg(feature = "pairing")]
pub(crate) use message;

/// Reads a message front to back. Every read fails with `Malformed` instead of going out of bounds.
pub(crate) struct Reader<'a> {
    pub(crate) rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Checks version, suite (if the message has one) and type.
    pub(crate) fn header(
        bytes: &'a [u8],
        suite: Option<u8>,
        msg_type: u8,
    ) -> Result<Reader<'a>, Error> {
        Self::header_of_version(bytes, VERSION, suite, msg_type)
    }

    /// Like [`Reader::header`] for a type whose format has its own version.
    pub(crate) fn header_of_version(
        bytes: &'a [u8],
        version: u8,
        suite: Option<u8>,
        msg_type: u8,
    ) -> Result<Reader<'a>, Error> {
        let mut r = Reader { rest: bytes };
        if r.u8()? != version {
            return Err(Error::UnsupportedVersion);
        }
        if let Some(suite) = suite
            && r.u8()? != suite
        {
            return Err(Error::UnsupportedSuite);
        }
        if r.u8()? != msg_type {
            return Err(Error::Malformed);
        }
        Ok(r)
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, rest) = self.rest.split_at_checked(n).ok_or(Error::Malformed)?;
        self.rest = rest;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Malformed)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub(crate) fn i64(&mut self) -> Result<i64, Error> {
        Ok(i64::from_be_bytes(self.array()?))
    }

    #[cfg(feature = "pairing")]
    pub(crate) fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// The message must end here.
    pub(crate) fn end(self) -> Result<(), Error> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}
