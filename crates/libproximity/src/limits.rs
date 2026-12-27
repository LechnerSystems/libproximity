// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Layer 2: limits against spoofed positions and query series.
//!
//! The module stores nothing. The application passes in the previous state and gets back a decision
//! and the new state. Reactions are meant to be quiet: apply them without an error message.
//!
//! Parallel requests of one account start from the same state, and the later write overwrites the earlier
//! one, so a recorded query or move is lost. Read, check and write each state ([`LimitState`],
//! [`SybilState`], [`StickyCell`]) in one transaction, or write it conditionally on a row version. On a
//! conflict, run the call again with the newly read state.
//!
//! ```
//! use libproximity::{Decision, Grid, LatLng, LimitConfig, LimitPolicy, LimitState, check_move};
//! # let (margin_m, slot_s) = (200, 60);
//!
//! // There are no default thresholds. Every field must be set.
//! let policy = LimitPolicy::new(LimitConfig {
//!     max_speed_m_s: Some(70),
//!     lockout_s: Some(3600),
//!     max_cells_per_hour: Some(6),
//!     max_query_cells_per_target: Some(3),
//!     query_window_s: Some(86_400),
//!     max_accounts_per_origin: Some(2),
//!     sybil_window_s: Some(86_400),
//!     cold_start_s: None, // optional
//! })?;
//! let grid = Grid::default();
//! // Only a cell from `snap_sticky` is accepted. `None`: the account has no position yet.
//! let (vienna, graz) = (LatLng { lat: 48.2082, lng: 16.3738 }, LatLng { lat: 47.0707, lng: 15.4395 });
//! let vienna = grid.snap_sticky(None, vienna, margin_m, 1_700_000_000, slot_s)?;
//! let graz = grid.snap_sticky(Some(&vienna), graz, margin_m, 1_700_000_060, slot_s)?;
//!
//! let (decision, state) = check_move(&policy, &LimitState::default(), &vienna, 1_700_000_000);
//! assert_eq!(decision, Decision::Allow);
//! // The application stores the state as bytes and passes it in with the next call.
//! let stored = state.to_bytes();
//!
//! // 145 km in one minute: the move is denied and the account locked for `lockout_s`.
//! let state = LimitState::from_bytes(&stored)?;
//! let (decision, _) = check_move(&policy, &state, &graz, 1_700_000_060);
//! assert_eq!(decision, Decision::Deny);
//! # Ok::<(), libproximity::Error>(())
//! ```

use crate::Error;
use crate::grid::{Cell, StickyCell, haversine_m};
use crate::wire::{Reader, TYPE_LIMIT_STATE, TYPE_SYBIL_STATE, VERSION};

/// Format version of [`LimitState`]. Version 2 added the time of the first accepted position.
const LIMIT_STATE_VERSION: u8 = 0x02;

/// Identifier of a queried account, chosen by the application.
pub type TargetId = [u8; 16];
/// Identifier of a querying account, chosen by the application.
pub type AccountId = [u8; 16];

const HOUR_S: i64 = 3600;
/// Upper bound for remembered (target, cell) pairs of one account. A full state denies new pairs.
const MAX_QUERY_ENTRIES: usize = 1024;
/// Largest count threshold. The state keeps at least one entry more than the threshold, and its count fields
/// are u16.
const MAX_COUNT_THRESHOLD: u32 = u16::MAX as u32 - 1;
/// A point that counts toward a cell lies at most this many cell sizes from its centre, merged squares included.
const CELL_REACH: f64 = 2.5;

/// What the application should do with a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Decision {
    /// Answer normally.
    Allow = 0,
    /// Answer with coarser bands for this account.
    Degrade = 1,
    /// `check_move`: ignore the new position. `check_query`: show the target without a distance.
    Deny = 2,
}

/// Thresholds of the rules. There are no default values: every field must be set and non-zero, except the
/// optional `cold_start_s`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LimitConfig {
    /// Speed above which a move counts as spoofed, in metres per second. Measured from the last accepted
    /// position and from every stored own cell of the last hour.
    pub max_speed_m_s: Option<u32>,
    /// How long new positions are ignored after a spoofed move, in seconds.
    pub lockout_s: Option<u32>,
    /// Number of different own cells per hour above which bands become coarser.
    pub max_cells_per_hour: Option<u32>,
    /// Number of different own cells from which one target may be queried within `query_window_s`.
    pub max_query_cells_per_target: Option<u32>,
    /// Window for `max_query_cells_per_target`, in seconds.
    pub query_window_s: Option<u32>,
    /// Number of accounts on one device or network that may query the same target within `sybil_window_s`.
    pub max_accounts_per_origin: Option<u32>,
    /// Window for `max_accounts_per_origin`, in seconds.
    pub sybil_window_s: Option<u32>,
    /// Optional. Queries of an account return `Degrade` until its first accepted position is this many
    /// seconds old. It gives honest new users coarser answers at first and slows an attacker only if it
    /// does not create its accounts early. `None` or 0 turns it off.
    pub cold_start_s: Option<u32>,
}

/// A validated configuration.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LimitPolicy {
    max_speed_m_s: f64,
    lockout_s: i64,
    max_cells_per_hour: usize,
    max_query_cells_per_target: usize,
    query_window_s: i64,
    max_accounts_per_origin: usize,
    sybil_window_s: i64,
    cold_start_s: i64,
}

impl LimitPolicy {
    /// Checks the configuration. Every value must be set and greater than 0, otherwise `InvalidConfig`.
    pub fn new(config: LimitConfig) -> Result<LimitPolicy, Error> {
        let set = |v: Option<u32>| v.filter(|&v| v > 0).ok_or(Error::InvalidConfig);
        // A count threshold leaves room for one more entry in the u16 count fields of the stored states.
        let count = |v: Option<u32>| {
            set(v)
                .ok()
                .filter(|&v| v <= MAX_COUNT_THRESHOLD)
                .map(|v| v as usize)
                .ok_or(Error::InvalidConfig)
        };
        Ok(LimitPolicy {
            max_speed_m_s: f64::from(set(config.max_speed_m_s)?),
            lockout_s: i64::from(set(config.lockout_s)?),
            max_cells_per_hour: count(config.max_cells_per_hour)?,
            max_query_cells_per_target: count(config.max_query_cells_per_target)?,
            query_window_s: i64::from(set(config.query_window_s)?),
            max_accounts_per_origin: count(config.max_accounts_per_origin)?,
            sybil_window_s: i64::from(set(config.sybil_window_s)?),
            cold_start_s: i64::from(config.cold_start_s.unwrap_or(0)),
        })
    }
}

/// State of one account. The application stores it, for example as bytes from [`LimitState::to_bytes`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LimitState {
    locked_until: i64,
    /// Time of the first accepted position, for `cold_start_s`.
    first_accepted: Option<i64>,
    last: Option<(Cell, i64)>,
    /// Different own cells of the last hour with the time of the last visit: the newest ones, and the oldest one
    /// as the anchor of the speed rule.
    cells: Vec<(Cell, i64)>,
    /// Different (target, own cell) pairs within the query window with the time of the last query.
    queries: Vec<(TargetId, Cell, i64)>,
}

/// State of one target and one device or network. The application stores it per such pair.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SybilState {
    accounts: Vec<(AccountId, i64)>,
}

/// Checks a new own position. `Deny` means: keep using the previous position.
///
/// Takes only a [`StickyCell`], so that an account's cell, and with it what others see, changes at most once
/// per slot of [`Grid::snap_sticky`](crate::Grid::snap_sticky). That holds only if the application passes the
/// stored `StickyCell` as `prev` with every later position. Store the returned state in the same transaction
/// as the state it was computed from, or with a conditional write, and call again on a conflict (see the
/// module documentation). A plain cell from `Grid::snap` does not compile:
///
/// ```compile_fail
/// # use libproximity::{Grid, LatLng, LimitState, check_move};
/// # fn f(policy: &libproximity::LimitPolicy) -> Result<(), libproximity::Error> {
/// let cell = Grid::default().snap(LatLng { lat: 48.2, lng: 16.37 })?;
/// check_move(policy, &LimitState::default(), &cell, 0);
/// # Ok(())
/// # }
/// ```
pub fn check_move(
    p: &LimitPolicy,
    s: &LimitState,
    to: &StickyCell,
    at_unix_s: i64,
) -> (Decision, LimitState) {
    let to = to.cell();
    let mut s = s.clone();
    if at_unix_s < s.locked_until {
        return (Decision::Deny, s);
    }
    // A cell without a centre cannot be measured. Deny instead of letting the step through.
    let Ok(to_centre) = to.center_latlng() else {
        return (Decision::Deny, s);
    };
    // The speed counts from the last position and from every stored cell of the last hour. From the last one
    // alone, the free reach below would be granted again with every step. A cell from a clock that was ahead has
    // no use as a start.
    let recent = s
        .cells
        .iter()
        .filter(|&&(_, t)| (0..HOUR_S).contains(&at_unix_s.saturating_sub(t)));
    for (from, since) in s.last.iter().chain(recent) {
        let Ok(from_centre) = from.center_latlng() else {
            return (Decision::Deny, s);
        };
        // Two cells say only roughly where the device was. Count the shortest way between them.
        let reach = 2.0 * CELL_REACH * f64::from(from.precision_m().max(to.precision_m()));
        let moved = (haversine_m(from_centre, to_centre) - reach).max(0.0);
        let elapsed = at_unix_s.saturating_sub(*since).max(0) as f64;
        if moved > p.max_speed_m_s * elapsed {
            s.locked_until = at_unix_s.saturating_add(p.lockout_s);
            return (Decision::Deny, s);
        }
    }
    s.last = Some((*to, at_unix_s));
    s.first_accepted.get_or_insert(at_unix_s);
    s.cells
        .retain(|&(c, t)| c != *to && at_unix_s.saturating_sub(t) < HOUR_S);
    s.cells.push((*to, at_unix_s));
    // One entry above the threshold is enough to know that it is exceeded. The oldest one stays on top as the
    // anchor of the speed rule, so visits to nearby cells cannot push it out before its hour ends.
    let kept = p
        .max_cells_per_hour
        .saturating_add(2)
        .min(usize::from(u16::MAX));
    let excess = s.cells.len().saturating_sub(kept);
    s.cells.drain(1..1 + excess);
    (
        if s.cells.len() > p.max_cells_per_hour {
            Decision::Degrade
        } else {
            Decision::Allow
        },
        s,
    )
}

/// Checks a query of this account on `target`. The query counts from the cell that [`check_move`] accepted
/// last. Without an accepted position the query is denied and the state stays as it was.
///
/// Read, check and write the state in one transaction or with a conditional write, and call again on a
/// conflict. Otherwise a parallel request overwrites this query and it is not counted.
pub fn check_query(
    p: &LimitPolicy,
    s: &LimitState,
    target: TargetId,
    at_unix_s: i64,
) -> (Decision, LimitState) {
    let Some((from, _)) = s.last else {
        return (Decision::Deny, s.clone());
    };
    let from = &from;
    let mut s = s.clone();
    s.queries
        .retain(|&(_, _, t)| at_unix_s.saturating_sub(t) < p.query_window_s);
    match s
        .queries
        .iter()
        .position(|(t, c, _)| *t == target && c == from)
    {
        Some(i) => s.queries[i].2 = at_unix_s,
        None if s.queries.len() >= MAX_QUERY_ENTRIES => return (Decision::Deny, s),
        None => s.queries.push((target, *from, at_unix_s)),
    }
    if s.queries.iter().filter(|(t, _, _)| *t == target).count() > p.max_query_cells_per_target {
        return (Decision::Deny, s);
    }
    let recent_cells = s
        .cells
        .iter()
        .filter(|&&(_, t)| at_unix_s.saturating_sub(t) < HOUR_S)
        .count();
    let cold = p.cold_start_s > 0
        && s.first_accepted
            .is_none_or(|first| at_unix_s.saturating_sub(first) < p.cold_start_s);
    (
        if recent_cells > p.max_cells_per_hour || cold {
            Decision::Degrade
        } else {
            Decision::Allow
        },
        s,
    )
}

/// Records that `account` queried the target this state belongs to, from the device or network this state belongs to.
/// Returns `true` as a signal to the application if too many accounts did so. Nothing is blocked automatically.
///
/// Read, check and write the state in one transaction or with a conditional write, and call again on a
/// conflict. Otherwise a parallel request overwrites this record and the account is not counted.
pub fn check_sybil(
    p: &LimitPolicy,
    s: &SybilState,
    account: AccountId,
    at_unix_s: i64,
) -> (bool, SybilState) {
    let mut s = s.clone();
    s.accounts
        .retain(|&(a, t)| a != account && at_unix_s.saturating_sub(t) < p.sybil_window_s);
    s.accounts.push((account, at_unix_s));
    let excess = s
        .accounts
        .len()
        .saturating_sub(p.max_accounts_per_origin.saturating_add(1));
    s.accounts.drain(..excess);
    (s.accounts.len() > p.max_accounts_per_origin, s)
}

impl LimitState {
    /// Format v2: version `0x02`, type `0x0B`, lockout end i64, first accepted position (flag, time), last
    /// position (flag, cell, time), cells (u16 count, each cell and time), queries (u16 count, each target
    /// 16 B, cell and time). A cell is a length byte and its MGRS reference.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![LIMIT_STATE_VERSION, TYPE_LIMIT_STATE];
        out.extend(self.locked_until.to_be_bytes());
        match self.first_accepted {
            Some(t) => {
                out.push(1);
                out.extend(t.to_be_bytes());
            }
            None => out.push(0),
        }
        match &self.last {
            Some((cell, t)) => {
                out.push(1);
                put_cell(&mut out, cell);
                out.extend(t.to_be_bytes());
            }
            None => out.push(0),
        }
        let cells = count_field(self.cells.len());
        out.extend(cells.to_be_bytes());
        for (cell, t) in self.cells.iter().take(usize::from(cells)) {
            put_cell(&mut out, cell);
            out.extend(t.to_be_bytes());
        }
        let queries = count_field(self.queries.len());
        out.extend(queries.to_be_bytes());
        let mut last = None;
        for (target, cell, t) in self.queries.iter().take(usize::from(queries)) {
            out.extend(target);
            put_cell_cached(&mut out, cell, &mut last);
            out.extend(t.to_be_bytes());
        }
        out
    }

    /// Empty input is the state of a new account.
    pub fn from_bytes(bytes: &[u8]) -> Result<LimitState, Error> {
        if bytes.is_empty() {
            return Ok(LimitState::default());
        }
        let mut r = Reader::header_of_version(bytes, LIMIT_STATE_VERSION, None, TYPE_LIMIT_STATE)?;
        let locked_until = r.i64()?;
        let first_accepted = match r.u8()? {
            0 => None,
            1 => Some(r.i64()?),
            _ => return Err(Error::Malformed),
        };
        // Validating a reference is slow and neighbouring entries mostly repeat it.
        let mut last_ref = None;
        let last = match r.u8()? {
            0 => None,
            1 => Some((get_cell_cached(&mut r, &mut last_ref)?, r.i64()?)),
            _ => return Err(Error::Malformed),
        };
        let mut cells = Vec::new();
        for _ in 0..r.u16()? {
            cells.push((get_cell_cached(&mut r, &mut last_ref)?, r.i64()?));
        }
        let mut queries = Vec::new();
        for _ in 0..r.u16()? {
            queries.push((
                r.array()?,
                get_cell_cached(&mut r, &mut last_ref)?,
                r.i64()?,
            ));
        }
        r.end()?;
        Ok(LimitState {
            locked_until,
            first_accepted,
            last,
            cells,
            queries,
        })
    }
}

impl SybilState {
    /// Format v1: version, type `0x0C`, u16 count, each account 16 B and time i64.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![VERSION, TYPE_SYBIL_STATE];
        let accounts = count_field(self.accounts.len());
        out.extend(accounts.to_be_bytes());
        for (account, t) in self.accounts.iter().take(usize::from(accounts)) {
            out.extend(account);
            out.extend(t.to_be_bytes());
        }
        out
    }

    /// Empty input is a new state.
    pub fn from_bytes(bytes: &[u8]) -> Result<SybilState, Error> {
        if bytes.is_empty() {
            return Ok(SybilState::default());
        }
        let mut r = Reader::header(bytes, None, TYPE_SYBIL_STATE)?;
        let mut accounts = Vec::new();
        for _ in 0..r.u16()? {
            accounts.push((r.array()?, r.i64()?));
        }
        r.end()?;
        Ok(SybilState { accounts })
    }
}

pub(crate) fn put_cell(out: &mut Vec<u8>, cell: &Cell) {
    let reference = cell.reference();
    out.push(reference.len() as u8);
    out.extend(reference.as_bytes());
}

/// Like `put_cell`, but reuses the reference of the cell last written into `last`: formatting a reference
/// costs a coordinate conversion, and a full state repeats cells.
fn put_cell_cached(out: &mut Vec<u8>, cell: &Cell, last: &mut Option<(Cell, String)>) {
    if last.as_ref().is_none_or(|(c, _)| c != cell) {
        *last = Some((*cell, cell.reference()));
    }
    if let Some((_, reference)) = last {
        out.push(reference.len() as u8);
        out.extend(reference.as_bytes());
    }
}

pub(crate) fn get_cell(r: &mut Reader<'_>) -> Result<Cell, Error> {
    get_cell_cached(r, &mut None)
}

/// Like `get_cell`, but skips the validation if the reference bytes equal those of the cell last read into `last`.
fn get_cell_cached<'a>(
    r: &mut Reader<'a>,
    last: &mut Option<(&'a [u8], Cell)>,
) -> Result<Cell, Error> {
    let len = usize::from(r.u8()?);
    let raw = r.take(len)?;
    if let Some((bytes, cell)) = last
        && *bytes == raw
    {
        return Ok(*cell);
    }
    let reference = core::str::from_utf8(raw).map_err(|_| Error::Malformed)?;
    let cell = Cell::from_reference(reference)?;
    *last = Some((raw, cell));
    Ok(cell)
}

/// Entry count for a u16 field. A state never holds more entries, see `MAX_COUNT_THRESHOLD`.
fn count_field(len: usize) -> u16 {
    u16::try_from(len).unwrap_or(u16::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grid::{Grid, LatLng};

    fn config() -> LimitConfig {
        LimitConfig {
            max_speed_m_s: Some(70),
            lockout_s: Some(600),
            max_cells_per_hour: Some(3),
            max_query_cells_per_target: Some(2),
            query_window_s: Some(86_400),
            max_accounts_per_origin: Some(2),
            sybil_window_s: Some(3600),
            cold_start_s: None,
        }
    }

    fn policy() -> LimitPolicy {
        LimitPolicy::new(config()).unwrap()
    }

    /// The cell of a first position: `snap_sticky` without a previous cell.
    fn cell(lat: f64, lng: f64) -> StickyCell {
        Grid::default()
            .snap_sticky(None, LatLng { lat, lng }, 0, 0, 1)
            .unwrap()
    }

    #[test]
    fn every_threshold_must_be_set() {
        let full = LimitConfig {
            max_speed_m_s: Some(70),
            lockout_s: Some(600),
            max_cells_per_hour: Some(3),
            max_query_cells_per_target: Some(2),
            query_window_s: Some(86_400),
            max_accounts_per_origin: Some(2),
            sybil_window_s: Some(3600),
            cold_start_s: None,
        };
        assert!(LimitPolicy::new(full).is_ok());
        assert_eq!(
            LimitPolicy::new(LimitConfig::default()),
            Err(Error::InvalidConfig)
        );
        assert_eq!(
            LimitPolicy::new(LimitConfig {
                lockout_s: None,
                ..full
            }),
            Err(Error::InvalidConfig)
        );
        assert_eq!(
            LimitPolicy::new(LimitConfig {
                sybil_window_s: Some(0),
                ..full
            }),
            Err(Error::InvalidConfig)
        );
    }

    #[test]
    fn a_failed_conversion_denies_the_move() {
        let p = policy();
        let vienna = cell(48.2, 16.37);
        let fresh = LimitState::default();
        let broken = StickyCell {
            cell: Cell::broken(),
            slot: 0,
            interval_s: 1,
        };
        assert_eq!(check_move(&p, &fresh, &broken, 0), (Decision::Deny, fresh));
        let from_broken = LimitState {
            last: Some((Cell::broken(), 0)),
            ..LimitState::default()
        };
        assert_eq!(
            check_move(&p, &from_broken, &vienna, 86_400).0,
            Decision::Deny
        );
    }

    #[test]
    fn jump_is_ignored_for_the_lockout_period() {
        let p = policy();
        let (vienna, neighbour, berlin) = (cell(48.2, 16.37), cell(48.2, 16.5), cell(52.52, 13.4));
        let (d, s) = check_move(&p, &LimitState::default(), &vienna, 1000);
        assert_eq!(d, Decision::Allow);
        // Crossing into the neighbouring cell one second later is a normal move.
        let (d, s) = check_move(&p, &s, &neighbour, 1001);
        assert_eq!(d, Decision::Allow);
        // 520 km in one minute is not.
        let (d, s) = check_move(&p, &s, &berlin, 1060);
        assert_eq!(d, Decision::Deny);
        assert_eq!(s.last.unwrap().0, *neighbour.cell());
        // During the lockout even a plausible position is ignored.
        assert_eq!(check_move(&p, &s, &vienna, 1060 + 599).0, Decision::Deny);
        assert_eq!(check_move(&p, &s, &vienna, 1060 + 600).0, Decision::Allow);
        // The same trip in three hours is a flight.
        assert_eq!(
            check_move(&p, &s, &berlin, 1060 + 3 * 3600).0,
            Decision::Allow
        );
    }

    /// Moves north in steps of `step` degrees every 60 s. Returns the first step that is denied.
    fn walk_north(step: f64, steps: i32) -> Option<i32> {
        let p = policy();
        let mut s = LimitState::default();
        for i in 0..steps {
            let (d, next) = check_move(
                &p,
                &s,
                &cell(20.0 + step * f64::from(i), 16.0),
                60 * i64::from(i),
            );
            if d == Decision::Deny {
                return Some(i);
            }
            s = next;
        }
        None
    }

    /// Two cells within the free reach of 50 km allow one step at any speed, but not a chain of such steps.
    #[test]
    fn the_free_reach_is_not_granted_with_every_step() {
        // 47 km a minute, 780 m/s.
        assert_eq!(walk_north(0.42, 20), Some(2));
        // Three hours just below the threshold of 70 m/s: 4.1 km a minute.
        assert_eq!(walk_north(0.037, 180), None);
    }

    /// Visits to nearby cells must not push the cell the speed counts from out of the state.
    #[test]
    fn nearby_cells_do_not_replace_the_anchor() {
        let p = policy();
        let (_, mut s) = check_move(&p, &LimitState::default(), &cell(48.0, 16.0), 0);
        // One step within the free reach, then more different cells there than the state keeps.
        for i in 0..8 {
            let (d, next) = check_move(
                &p,
                &s,
                &cell(
                    48.3 + 0.09 * f64::from(i / 4),
                    15.72 + 0.14 * f64::from(i % 4),
                ),
                60 + 40 * i64::from(i),
            );
            assert_ne!(d, Decision::Deny);
            s = next;
        }
        assert_eq!(s.cells.len(), 5);
        assert_eq!(s.cells[0], (*cell(48.0, 16.0).cell(), 0));
        // About 80 km from the first cell after 380 s, and within reach of the others.
        let far = cell(48.74, 15.93);
        assert_eq!(check_move(&p, &s, &far, 380).0, Decision::Deny);
        // The way is plausible once enough time has passed.
        assert_ne!(check_move(&p, &s, &far, 800).0, Decision::Deny);
    }

    /// A cell stored under a clock that was ahead does not hold the account there after the clock is right again.
    #[test]
    fn a_cell_from_the_future_is_no_anchor() {
        let p = policy();
        let (_, s) = check_move(&p, &LimitState::default(), &cell(48.0, 16.0), 500_000);
        let (d, s) = check_move(&p, &s, &cell(48.36, 16.0), 1000);
        assert_eq!(d, Decision::Allow);
        assert_eq!(
            check_move(&p, &s, &cell(48.72, 16.0), 1060).0,
            Decision::Allow
        );
    }

    #[test]
    fn many_cells_per_hour_degrade() {
        let p = policy();
        let mut s = LimitState::default();
        let mut last = Decision::Allow;
        for i in 0..4 {
            (last, s) = check_move(
                &p,
                &s,
                &cell(48.2, 16.0 + 0.14 * f64::from(i)),
                1000 + 600 * i64::from(i),
            );
            assert_eq!(
                last,
                if i < 3 {
                    Decision::Allow
                } else {
                    Decision::Degrade
                }
            );
        }
        assert_eq!(last, Decision::Degrade);
        assert_eq!(check_query(&p, &s, [7; 16], 2900).0, Decision::Degrade);
        // An hour after the first cell the count is back at the threshold.
        assert_eq!(check_query(&p, &s, [7; 16], 1000 + 3600).0, Decision::Allow);
    }

    #[test]
    fn target_queried_from_too_many_cells_is_denied() {
        let p = policy();
        let target = [1; 16];
        let mut s = LimitState::default();
        let mut d;
        (_, s) = check_move(&p, &s, &cell(48.2, 16.0), 0);
        (d, s) = check_query(&p, &s, target, 0);
        assert_eq!(d, Decision::Allow);
        (d, s) = check_query(&p, &s, target, 10); // same cell again
        assert_eq!(d, Decision::Allow);
        (_, s) = check_move(&p, &s, &cell(48.2, 16.2), 20);
        (d, s) = check_query(&p, &s, target, 20);
        assert_eq!(d, Decision::Allow);
        (_, s) = check_move(&p, &s, &cell(48.2, 16.4), 30);
        (d, s) = check_query(&p, &s, target, 30);
        assert_eq!(d, Decision::Deny);
        // Other targets are not affected, and the window ends.
        assert_eq!(check_query(&p, &s, [2; 16], 40).0, Decision::Allow);
        assert_eq!(check_query(&p, &s, target, 30 + 86_400).0, Decision::Allow);
    }

    /// The requester's cell is the one `check_move` accepted, never one the caller passes in.
    #[test]
    fn query_without_accepted_position_is_denied() {
        let p = policy();
        let fresh = LimitState::default();
        assert_eq!(
            check_query(&p, &fresh, [1; 16], 0),
            (Decision::Deny, fresh.clone())
        );
        // A denied first move leaves no position either.
        let broken = StickyCell {
            cell: Cell::broken(),
            slot: 0,
            interval_s: 1,
        };
        let (_, s) = check_move(&p, &fresh, &broken, 0);
        assert_eq!(check_query(&p, &s, [1; 16], 1).0, Decision::Deny);
        let (_, s) = check_move(&p, &s, &cell(48.2, 16.37), 2);
        assert_eq!(check_query(&p, &s, [1; 16], 3).0, Decision::Allow);
    }

    #[test]
    fn full_state_denies_instead_of_forgetting() {
        let p = policy();
        let (_, mut s) = check_move(&p, &LimitState::default(), &cell(48.2, 16.0), 0);
        for i in 0..MAX_QUERY_ENTRIES as u32 {
            let mut target = [0; 16];
            target[..4].copy_from_slice(&i.to_be_bytes());
            assert_eq!(check_query(&p, &s, target, 0).0, Decision::Allow);
            s = check_query(&p, &s, target, 0).1;
        }
        assert_eq!(check_query(&p, &s, [0xFF; 16], 1).0, Decision::Deny);
    }

    #[test]
    fn cold_start_degrades_new_accounts() {
        let p = LimitPolicy::new(LimitConfig {
            cold_start_s: Some(3600),
            ..config()
        })
        .unwrap();
        let (_, s) = check_move(&p, &LimitState::default(), &cell(48.2, 16.37), 1000);
        assert_eq!(check_query(&p, &s, [1; 16], 1000).0, Decision::Degrade);
        assert_eq!(
            check_query(&p, &s, [1; 16], 1000 + 3599).0,
            Decision::Degrade
        );
        assert_eq!(check_query(&p, &s, [1; 16], 1000 + 3600).0, Decision::Allow);
        // The first position counts, not the last one.
        let (_, s) = check_move(&p, &s, &cell(48.2, 16.5), 1000 + 3000);
        assert_eq!(check_query(&p, &s, [1; 16], 1000 + 3600).0, Decision::Allow);
        // Off by default.
        let (_, s) = check_move(&policy(), &LimitState::default(), &cell(48.2, 16.37), 1000);
        assert_eq!(check_query(&policy(), &s, [1; 16], 1000).0, Decision::Allow);
    }

    #[test]
    fn version_1_state_is_refused() {
        let mut v1 = vec![0x01, 0x0B];
        v1.extend([0; 8 + 1 + 2 + 2]);
        assert_eq!(LimitState::from_bytes(&v1), Err(Error::UnsupportedVersion));
    }

    #[test]
    fn count_thresholds_above_the_field_size_are_refused() {
        let with = |n| LimitConfig {
            max_cells_per_hour: Some(n),
            max_query_cells_per_target: Some(n),
            max_accounts_per_origin: Some(n),
            ..config()
        };
        assert!(LimitPolicy::new(with(65_534)).is_ok());
        assert_eq!(LimitPolicy::new(with(65_535)), Err(Error::InvalidConfig));
        assert_eq!(LimitPolicy::new(with(u32::MAX)), Err(Error::InvalidConfig));
    }

    /// Times from a stored state are not trusted: no overflow in a debug build.
    #[test]
    fn extreme_times_do_not_panic() {
        let p = policy();
        let state = |t: i64| LimitState {
            locked_until: i64::MIN,
            first_accepted: Some(t),
            last: Some((*cell(48.2, 16.37).cell(), t)),
            cells: vec![(*cell(48.2, 16.37).cell(), t)],
            queries: vec![([1; 16], *cell(48.2, 16.37).cell(), t)],
        };
        for (stored, now) in [
            (i64::MIN, i64::MAX),
            (i64::MAX, i64::MIN),
            (i64::MIN, i64::MIN),
        ] {
            let s = LimitState::from_bytes(&state(stored).to_bytes()).unwrap();
            let (_, s) = check_move(&p, &s, &cell(48.2, 16.37), now);
            check_query(&p, &s, [1; 16], now);
            let sybil = SybilState {
                accounts: vec![([1; 16], stored)],
            };
            check_sybil(&p, &sybil, [2; 16], now);
        }
    }

    /// 1024 entries with repeated and changing references: the cache must not let a bad reference through.
    #[test]
    fn many_entries_still_validate_every_reference() {
        let vienna = *cell(48.2, 16.37).cell();
        let graz = *cell(47.07, 15.44).cell();
        let mut s = LimitState {
            last: Some((vienna, 0)),
            ..LimitState::default()
        };
        for i in 0..MAX_QUERY_ENTRIES {
            let mut target = [0; 16];
            target[..4].copy_from_slice(&(i as u32).to_be_bytes());
            s.queries.push((
                target,
                if i % 100 == 99 || i == MAX_QUERY_ENTRIES - 1 {
                    graz
                } else {
                    vienna
                },
                0,
            ));
        }
        let bytes = s.to_bytes();
        assert_eq!(LimitState::from_bytes(&bytes), Ok(s));
        // The last entry follows entries with another reference, so the cache cannot cover it.
        let reference = graz.reference();
        let at = bytes.len() - 8 - reference.len();
        assert_eq!(&bytes[at..at + reference.len()], reference.as_bytes());
        let mut bad = bytes.clone();
        bad[at..at + reference.len()].make_ascii_lowercase();
        assert_eq!(LimitState::from_bytes(&bad), Err(Error::Malformed));
    }

    #[test]
    fn sybil_signals_without_blocking() {
        let p = policy();
        let mut s = SybilState::default();
        let mut signal;
        (signal, s) = check_sybil(&p, &s, [1; 16], 0);
        assert!(!signal);
        (signal, s) = check_sybil(&p, &s, [2; 16], 10);
        assert!(!signal);
        (signal, s) = check_sybil(&p, &s, [1; 16], 20);
        assert!(!signal);
        (signal, s) = check_sybil(&p, &s, [3; 16], 30);
        assert!(signal);
        assert!(!check_sybil(&p, &s, [3; 16], 30 + 3600).0);
    }

    /// The empty states of format version 1. If this fails, the format changed and needs a new version byte.
    #[test]
    fn empty_states_have_known_bytes() {
        // Version 2, type, lockout end i64, no first position, no last position, no cells, no queries.
        let mut limit = vec![0x02, 0x0B];
        limit.extend([0; 8 + 1 + 1 + 2 + 2]);
        assert_eq!(LimitState::default().to_bytes(), limit);
        assert_eq!(SybilState::default().to_bytes(), [0x01, 0x0C, 0, 0]);
    }

    #[test]
    fn states_round_trip() {
        let p = policy();
        let (_, s) = check_move(&p, &LimitState::default(), &cell(48.2, 16.37), 1000);
        let (_, s) = check_query(&p, &s, [9; 16], 1001);
        assert_eq!(LimitState::from_bytes(&s.to_bytes()), Ok(s.clone()));
        assert_eq!(LimitState::from_bytes(&[]), Ok(LimitState::default()));
        let bytes = s.to_bytes();
        assert_eq!(
            LimitState::from_bytes(&bytes[..bytes.len() - 1]),
            Err(Error::Malformed)
        );
        assert_eq!(
            LimitState::from_bytes(&[3, TYPE_LIMIT_STATE]),
            Err(Error::UnsupportedVersion)
        );

        let (_, sybil) = check_sybil(&p, &SybilState::default(), [4; 16], 5);
        assert_eq!(SybilState::from_bytes(&sybil.to_bytes()), Ok(sybil));
        // A limit state has another version and type than a Sybil state.
        assert_eq!(
            SybilState::from_bytes(&s.to_bytes()),
            Err(Error::UnsupportedVersion)
        );
    }

    /// The rule counts different cells of the last hour: a cell counts once however often it is visited, and
    /// not any more when its hour is over.
    #[test]
    fn a_cell_counts_once_and_for_one_hour() {
        let p = policy();
        let own = |i: i32| cell(48.2, 16.0 + 0.14 * f64::from(i));
        let mut s = LimitState::default();
        let mut d;
        for i in 0..5 {
            (d, s) = check_move(&p, &s, &own(0), 100 * i);
            assert_eq!(d, Decision::Allow);
        }
        for i in 1..3 {
            (d, s) = check_move(&p, &s, &own(i), 400 + 600 * i64::from(i));
            assert_eq!(d, Decision::Allow);
        }
        // The first cell was last visited at 400.
        assert_eq!(check_move(&p, &s, &own(3), 400 + 3599).0, Decision::Degrade);
        assert_eq!(check_move(&p, &s, &own(3), 400 + 3600).0, Decision::Allow);
    }

    /// Queries and accounts count until exactly the end of their windows.
    #[test]
    fn the_windows_end_on_time() {
        let p = policy();
        let mut s = LimitState::default();
        for i in 0..2 {
            let own = cell(48.2, 16.0 + 0.2 * f64::from(i));
            (_, s) = check_move(&p, &s, &own, 1000 * i64::from(i));
            (_, s) = check_query(&p, &s, [1; 16], 1000 * i64::from(i));
        }
        let (_, s) = check_move(&p, &s, &cell(48.2, 16.4), 2000);
        assert_eq!(check_query(&p, &s, [1; 16], 86_399).0, Decision::Deny);
        assert_eq!(check_query(&p, &s, [1; 16], 86_400).0, Decision::Allow);

        let (_, sybil) = check_sybil(&p, &SybilState::default(), [1; 16], 0);
        let (_, sybil) = check_sybil(&p, &sybil, [2; 16], 10);
        assert!(check_sybil(&p, &sybil, [3; 16], 3599).0);
        assert!(!check_sybil(&p, &sybil, [3; 16], 3600).0);
    }

    /// Without `cold_start_s` a clock that went back behind the first position does not make an account new.
    #[test]
    fn no_cold_start_with_a_clock_that_went_back() {
        let p = policy();
        let (_, s) = check_move(&p, &LimitState::default(), &cell(48.2, 16.37), 1000);
        assert_eq!(check_query(&p, &s, [1; 16], 900).0, Decision::Allow);
    }

    /// The state of an account whose first position was denied is stored like every other one.
    #[test]
    fn a_state_without_a_position_round_trips() {
        let empty = LimitState::default();
        assert_eq!(LimitState::from_bytes(&empty.to_bytes()), Ok(empty));
        assert_eq!(SybilState::from_bytes(&[]), Ok(SybilState::default()));
    }

    #[test]
    fn bytes_after_a_stored_state_are_refused() {
        let mut limit = LimitState::default().to_bytes();
        limit.push(0);
        assert_eq!(LimitState::from_bytes(&limit), Err(Error::Malformed));
        let mut sybil = SybilState::default().to_bytes();
        sybil.push(0);
        assert_eq!(SybilState::from_bytes(&sybil), Err(Error::Malformed));
    }

    /// However many accounts one device or network uses, the state keeps only as many as the signal needs.
    #[test]
    fn a_sybil_state_does_not_grow() {
        let p = policy();
        let (mut signal, mut s) = check_sybil(&p, &SybilState::default(), [0; 16], 0);
        assert!(!signal);
        let mut full = 0;
        for i in 1..20 {
            (signal, s) = check_sybil(&p, &s, [i; 16], i64::from(i));
            assert_eq!(signal, i >= 2);
            if i == 2 {
                full = s.to_bytes().len();
            }
        }
        assert_eq!(s.to_bytes().len(), full);
    }

    /// An account may have 1024 pairs of target and own cell in the window, not one more.
    #[test]
    fn the_state_holds_1024_queries() {
        let p = policy();
        let (_, mut s) = check_move(&p, &LimitState::default(), &cell(48.2, 16.0), 0);
        let own = *cell(48.2, 16.0).cell();
        s.queries = (0..1023u16)
            .map(|i| {
                let mut target = [0; 16];
                target[..2].copy_from_slice(&i.to_be_bytes());
                (target, own, 0)
            })
            .collect();
        let (d, s) = check_query(&p, &s, [0xFE; 16], 0);
        assert_eq!(d, Decision::Allow);
        assert_eq!(check_query(&p, &s, [0xFF; 16], 0).0, Decision::Deny);
        // A pair the state already holds is still answered.
        assert_eq!(check_query(&p, &s, [0xFE; 16], 1).0, Decision::Allow);
    }
}
