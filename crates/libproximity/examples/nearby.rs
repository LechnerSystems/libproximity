// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Layers 1 and 2 as a server uses them: a position update and a "who is nearby" query.
//!
//! ```text
//! cargo run --example nearby -p libproximity
//! ```
//!
//! The library stores nothing. The byte vectors in this file stand for the rows of the application's
//! database: one `StickyCell` and one `LimitState` per account, one `SybilState` per target and device
//! or network.
//!
//! A real application reads, checks and writes each of these rows in one transaction, or writes it only if
//! its row version is unchanged, and runs the call again on a conflict. Parallel requests of one account
//! otherwise start from the same state, and the later write loses what the earlier one recorded.

use libproximity::{
    Bands, Decision, Error, Grid, LatLng, LimitConfig, LimitPolicy, LimitState, StickyCell,
    SybilState, check_move, check_query, check_sybil,
};

/// What the application keeps for one account.
struct Account {
    id: [u8; 16],
    /// `StickyCell::to_bytes` of the last accepted cell: the cell, the time slot it was decided in and the slot length.
    cell: Vec<u8>,
    /// `LimitState::to_bytes` of the account. Empty before the first position.
    limit_state: Vec<u8>,
}

fn main() -> Result<(), Error> {
    let grid = Grid::default(); // 10 km squares
    // Upper limits of the bands in metres. The app shows the band, never a distance.
    let bands = Bands::new(&[12_000, 25_000, 50_000, 100_000])?;
    // There are no default thresholds. Every field must be set, the values here are only an example.
    let policy = LimitPolicy::new(LimitConfig {
        max_speed_m_s: Some(70),
        lockout_s: Some(3600),
        max_cells_per_hour: Some(6),
        max_query_cells_per_target: Some(3),
        query_window_s: Some(86_400),
        max_accounts_per_origin: Some(2),
        sybil_window_s: Some(86_400),
        cold_start_s: None, // optional: coarser answers for new accounts
    })?;

    let mut now: i64 = 1_700_000_000; // the server's clock, in seconds
    let vienna = LatLng {
        lat: 48.2082,
        lng: 16.3738,
    };
    let graz = LatLng {
        lat: 47.0707,
        lng: 15.4395,
    };

    // First position of each account: snap it without a previous cell and store the result.
    let mut alice = first_position(&grid, &policy, [1; 16], vienna, now)?;
    let bob = first_position(&grid, &policy, [2; 16], graz, now)?;
    // This program prints only decisions and bands. Never log a cell, a position or an account.

    // Ten minutes later Alice reports a position a few hundred metres away.
    now += 600;
    let decision = update_position(
        &grid,
        &policy,
        &mut alice,
        LatLng {
            lat: 48.2100,
            lng: 16.3700,
        },
        now,
    )?;
    println!("alice moved a little: {decision:?}");
    assert_eq!(decision, Decision::Allow);

    // In the next time slot the same account claims to be in Graz, about 145 km away. The speed rule
    // denies the move and locks the account for `lockout_s`. The stored cell stays as it was.
    now += 600;
    let decision = update_position(&grid, &policy, &mut alice, graz, now)?;
    println!("alice jumps to graz: {decision:?}");
    assert_eq!(decision, Decision::Deny);

    // Alice asks how far away Bob is.
    let state = LimitState::from_bytes(&alice.limit_state)?;
    // The query counts from the cell that `check_move` accepted last.
    let (decision, state) = check_query(&policy, &state, bob.id, now);
    alice.limit_state = state.to_bytes();
    match decision {
        // Coarser bands for Degrade are up to the application, for example a second `Bands` value.
        Decision::Allow | Decision::Degrade => {
            let own = StickyCell::from_bytes(&alice.cell)?;
            let other = StickyCell::from_bytes(&bob.cell)?;
            let band = bands.between(own.cell(), other.cell())?;
            match band.upper_limit_m {
                Some(limit) => println!("bob is within {} km", limit / 1000),
                None => println!("bob is further away than the largest limit"),
            }
            assert_eq!(band.index, 4);
        }
        // Show Bob without a distance, and without an error message.
        Decision::Deny => println!("bob is shown without a distance"),
    }

    // The Sybil signal counts the accounts that query one target from one device or network. The
    // application keeps one state per such pair and decides itself what a signal leads to.
    let mut sybil_state = Vec::new();
    for (query, account) in [[1u8; 16], [3; 16], [4; 16]].into_iter().enumerate() {
        let state = if sybil_state.is_empty() {
            SybilState::default()
        } else {
            SybilState::from_bytes(&sybil_state)?
        };
        let (signal, state) = check_sybil(&policy, &state, account, now);
        sybil_state = state.to_bytes();
        println!(
            "query {} on bob from this device, signal: {signal}",
            query + 1
        );
    }
    Ok(())
}

fn first_position(
    grid: &Grid,
    policy: &LimitPolicy,
    id: [u8; 16],
    position: LatLng,
    now: i64,
) -> Result<Account, Error> {
    let cell = grid.snap_sticky(None, position, MARGIN_M, now as u64, SLOT_S)?;
    let (_, state) = check_move(policy, &LimitState::default(), &cell, now);
    Ok(Account {
        id,
        cell: cell.to_bytes(),
        limit_state: state.to_bytes(),
    })
}

/// A cell is decided once per time slot of this length, so a device at a boundary does not flip between
/// two cells.
const SLOT_S: u32 = 600;
/// A device keeps its cell until it is this far beyond the boundary of that cell.
const MARGIN_M: u32 = 200;

fn update_position(
    grid: &Grid,
    policy: &LimitPolicy,
    account: &mut Account,
    position: LatLng,
    now: i64,
) -> Result<Decision, Error> {
    let previous = StickyCell::from_bytes(&account.cell)?;
    let cell = grid.snap_sticky(Some(&previous), position, MARGIN_M, now as u64, SLOT_S)?;
    let state = LimitState::from_bytes(&account.limit_state)?;
    let (decision, state) = check_move(policy, &state, &cell, now);
    // The state changes on a denied move too: it holds the lockout.
    account.limit_state = state.to_bytes();
    if decision != Decision::Deny {
        account.cell = cell.to_bytes();
    }
    Ok(decision)
}
