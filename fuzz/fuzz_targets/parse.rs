// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Feeds arbitrary bytes to every parser of data that comes from outside: messages, stored states, keys
//! and cell references. The first byte picks the parser. No input may panic, and a stored state that
//! parses must encode to bytes that parse to the same encoding again.

#![no_main]

use libfuzzer_sys::fuzz_target;
use libproximity::{Cell, StickyCell};
use libproximity::limits::{LimitState, SybilState};
use libproximity::pairing::{ake, identity, kem, pet};
use libproximity::release::ReleaseSignature;

fuzz_target!(|data: &[u8]| {
    let Some((&which, input)) = data.split_first() else {
        return;
    };
    match which % 16 {
        0 => drop(ake::InitMsg::from_bytes(input)),
        1 => drop(ake::RespMsg::from_bytes(input)),
        2 => drop(ake::ConfirmMsg::from_bytes(input)),
        3 => drop(identity::IdentityKey::from_bytes(input)),
        4 => drop(identity::SignedBundle::from_bytes(input)),
        5 => drop(identity::IdentitySecret::from_bytes(input)),
        6 => drop(kem::PublicBundle::from_bytes(input)),
        7 => drop(kem::SecretBundle::from_bytes(input)),
        8 => drop(pet::ResponderMsg::from_bytes(input)),
        9 => drop(pet::InitiatorMsg::from_bytes(input)),
        10 => drop(pet::ServerMsg::from_bytes(input)),
        11 => drop(pet::ChainKey::from_bytes(input)),
        12 => drop(ReleaseSignature::from_bytes(input)),
        13 => {
            if let Ok(state) = pet::PetServerState::from_bytes(input) {
                let bytes = state.to_bytes();
                let again =
                    pet::PetServerState::from_bytes(&bytes).expect("an encoded state parses");
                assert_eq!(again.to_bytes(), bytes);
            }
        }
        14 => {
            if let Ok(state) = LimitState::from_bytes(input) {
                let bytes = state.to_bytes();
                let again = LimitState::from_bytes(&bytes).expect("an encoded state parses");
                assert_eq!(again.to_bytes(), bytes);
            }
            if let Ok(state) = SybilState::from_bytes(input) {
                let bytes = state.to_bytes();
                let again = SybilState::from_bytes(&bytes).expect("an encoded state parses");
                assert_eq!(again.to_bytes(), bytes);
            }
            if let Ok(cell) = StickyCell::from_bytes(input) {
                let bytes = cell.to_bytes();
                let again = StickyCell::from_bytes(&bytes).expect("an encoded state parses");
                assert_eq!(again.to_bytes(), bytes);
            }
        }
        _ => {
            if let Ok(text) = core::str::from_utf8(input)
                && let Ok(cell) = Cell::from_reference(text)
            {
                let reference = cell.reference();
                let again = Cell::from_reference(&reference).expect("a reference of a cell parses");
                assert_eq!(again.reference(), reference);
            }
        }
    }
});
