// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Random sequences of operations on both devices and the server of a pair, checked step by step against the
//! model in `sequence_driver`. The fuzz target `fuzz/fuzz_targets/sequence.rs` runs the same driver with inputs
//! that libFuzzer picks; this test needs no nightly compiler and repeats the same inputs in every run.

#![cfg(feature = "pairing")]

mod sequence_driver;

use sequence_driver::{Stats, run};

/// Sequences of the test, each of up to 64 operations.
const RUNS: u64 = 300;

/// xorshift64 from a fixed seed, for test inputs only.
fn input(seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 32) as u8
    };
    let operations = 8 + usize::from(next()) % 57;
    (0..2 + 3 * operations).map(|_| next()).collect()
}

/// Names the sequence when a step of it panics.
struct Report(u64);

impl Drop for Report {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("seed {}: {:02x?}", self.0, input(self.0));
        }
    }
}

#[test]
fn random_sequences_follow_the_model() {
    let mut sum = [0u32; 13];
    for seed in 1..=RUNS {
        let _report = Report(seed);
        let s: Stats = run(&input(seed));
        let reached = [
            s.ticks,
            s.matches,
            s.no_matches,
            s.renewals,
            s.used_up_refused,
            s.ended_refused,
            s.stale_answers,
            s.tampered,
            s.unnoticed_changes,
            s.forged_requests,
            s.lost_races,
            s.days,
            s.restores,
        ];
        for (sum, reached) in sum.iter_mut().zip(reached) {
            *sum += reached;
        }
    }
    println!("{sum:?}");
    // The sequences are worth something only if they get this far.
    assert!(sum.iter().all(|&n| n > 0), "{sum:?}");
}

/// Slots without a disturbance: from the second one on, both devices learn whether the other one is near.
#[test]
fn undisturbed_slots_give_every_result() {
    // Both in Vienna, 400 m apart, for ten slots, then the second device in Graz for ten slots.
    let slots = [[0, 0x40, 0]; 10].into_iter().chain([[0, 0x70, 0]; 10]);
    for engines in 0..4 {
        for settings in 0..16 {
            let mut data = vec![settings, engines];
            data.extend(slots.clone().flatten());
            let s = run(&data);
            // In slot 11 the first device still asks about the slot before the move.
            assert_eq!((s.matches, s.no_matches), (19, 19), "{settings} {engines}");
        }
    }
}
