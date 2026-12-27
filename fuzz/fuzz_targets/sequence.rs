// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Runs layer 3 as a sequence of operations on two devices and a server and checks every step against a model.
//! The operations, the model and the invariants are in the driver, which the test
//! `crates/libproximity/tests/sequence.rs` runs too.

#![no_main]

#[path = "../../crates/libproximity/tests/sequence_driver/mod.rs"]
mod sequence_driver;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    sequence_driver::run(data);
});
