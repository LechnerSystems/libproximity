// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Feeds arbitrary bytes to every parser of data that comes from outside: messages, stored states, keys
//! and cell references. The first byte picks the parser. No input may panic, a message that parses keeps
//! its bytes, and a stored state or key that parses must encode to bytes that parse to the same encoding
//! again.

#![no_main]

use libfuzzer_sys::fuzz_target;
use libproximity::limits::{LimitState, SybilState};
use libproximity::pairing::{ake, identity, kem, pet};
use libproximity::release::ReleaseSignature;
use libproximity::{Cell, StickyCell};

/// A message that parses is kept as it arrived.
macro_rules! message {
    ($type:ty, $input:expr) => {
        if let Ok(message) = <$type>::from_bytes($input) {
            assert_eq!(message.as_bytes(), $input);
        }
    };
}

/// A stored state or key that parses encodes to bytes that parse to the same encoding again.
macro_rules! stored {
    ($type:ty, $input:expr, $encode:ident) => {
        if let Ok(value) = <$type>::from_bytes($input) {
            let bytes = value.$encode();
            let again = <$type>::from_bytes(&bytes).expect("an encoded value parses");
            assert_eq!(&again.$encode()[..], &bytes[..]);
        }
    };
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, input)) = data.split_first() else {
        return;
    };
    match which % 21 {
        0 => drop(ake::InitMsg::from_bytes(input)),
        1 => drop(ake::RespMsg::from_bytes(input)),
        2 => drop(ake::ConfirmMsg::from_bytes(input)),
        3 => drop(identity::IdentityKey::from_bytes(input)),
        4 => drop(identity::SignedBundle::from_bytes(input)),
        5 => drop(identity::IdentitySecret::from_bytes(input)),
        6 => drop(kem::PublicBundle::from_bytes(input)),
        7 => drop(kem::SecretBundle::from_bytes(input)),
        8 => message!(pet::ResponderBatch, input),
        9 => message!(pet::InitiatorBatch, input),
        10 => message!(pet::ServerBatch, input),
        // A tampered chain loses its key on import, so only the second encoding must match the first.
        11 => stored!(pet::ChainKey, input, export),
        12 => drop(ReleaseSignature::from_bytes(input)),
        13 => stored!(pet::PetServerState, input, to_bytes),
        14 => {
            stored!(LimitState, input, to_bytes);
            stored!(SybilState, input, to_bytes);
            stored!(StickyCell, input, to_bytes);
        }
        15 => stored!(pet::ServerKey, input, export),
        16 => {
            if let Ok(registration) = pet::PairRegistration::from_bytes(input) {
                assert_eq!(registration.as_bytes(), input);
                let _ = registration.pair_id();
            }
        }
        17 => message!(pet::PairClaim, input),
        18 => stored!(pet::client::Client, input, export),
        19 => stored!(libproximity::pairing::PairKey, input, export),
        _ => {
            if let Ok(text) = core::str::from_utf8(input)
                && let Ok(cell) = Cell::from_reference(text)
            {
                let reference = cell.reference();
                let again = Cell::from_reference(&reference).expect("a reference of a cell parses");
                assert_eq!(again.reference(), reference);
                cell.center_latlng().expect("a cell has a centre");
                cell.corners().expect("a cell has corners");
            }
        }
    }
});
