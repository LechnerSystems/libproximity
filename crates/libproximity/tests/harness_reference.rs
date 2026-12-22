// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Reference integration: a small in-memory application built on layers 1 and 2 must pass the
//! attack suite, and an application that shows exact distances must fail it.

use libproximity::harness::{self, Adapter, AdapterError, Answer, Config, DECOY, Scenario, TARGET};
use libproximity::{
    Bands, Decision, Grid, LatLng, LimitConfig, LimitPolicy, LimitState, StickyCell, SybilState,
    check_move, check_query, check_sybil,
};
use std::collections::HashMap;

const MARGIN_M: u32 = 200;
const SLOT_S: u32 = 600;

#[derive(Default)]
struct Account {
    cell: Option<StickyCell>,
    limits: LimitState,
}

struct SampleApp {
    grid: Grid,
    bands: Bands,
    coarse_bands: Bands,
    policy: LimitPolicy,
    accounts: HashMap<usize, Account>,
    /// All test accounts share one device, as the accounts of a Sybil attacker would.
    sybil: SybilState,
    sybil_signals: usize,
    /// Cell changes per account and slot. What others see of an account changes with its cell.
    cell_changes: HashMap<(usize, u64), usize>,
}

impl SampleApp {
    fn new() -> SampleApp {
        let policy = LimitPolicy::new(LimitConfig {
            max_speed_m_s: Some(70),
            lockout_s: Some(600),
            max_cells_per_hour: Some(6),
            max_query_cells_per_target: Some(3),
            query_window_s: Some(86_400),
            max_accounts_per_origin: Some(2),
            sybil_window_s: Some(3_600),
            cold_start_s: None,
        })
        .unwrap();
        SampleApp {
            grid: Grid::default(),
            bands: Bands::new(&[10_000, 25_000, 50_000, 100_000]).unwrap(),
            coarse_bands: Bands::new(&[50_000, 100_000]).unwrap(),
            policy,
            accounts: HashMap::new(),
            sybil: SybilState::default(),
            sybil_signals: 0,
            cell_changes: HashMap::new(),
        }
    }

    /// Band index and limit of `other` as `account` may see it. `None` if no distance is shown.
    fn band(
        &mut self,
        account: usize,
        other: usize,
        at: u64,
    ) -> Result<Option<(u8, f64)>, AdapterError> {
        let (Some(from), Some(to)) = (
            self.accounts[&account].cell,
            self.accounts.get(&other).and_then(|a| a.cell),
        ) else {
            return Ok(None);
        };
        let mut target = [0u8; 16];
        target[..8].copy_from_slice(&(other as u64).to_be_bytes());
        let me = self.accounts.get_mut(&account).unwrap();
        let (decision, state) = check_query(&self.policy, &me.limits, target, at as i64);
        me.limits = state;
        let bands = match decision {
            Decision::Allow => &self.bands,
            Decision::Degrade => &self.coarse_bands,
            Decision::Deny => return Ok(None),
        };
        let band = bands.between(from.cell(), to.cell())?;
        Ok(band
            .upper_limit_m
            .map(|limit| (band.index, f64::from(limit))))
    }
}

impl Adapter for SampleApp {
    fn set_position(&mut self, account: usize, p: LatLng, at: u64) -> Result<(), AdapterError> {
        let acc = self.accounts.entry(account).or_default();
        let next = self
            .grid
            .snap_sticky(acc.cell.as_ref(), p, MARGIN_M, at, SLOT_S)?;
        let (decision, state) = check_move(&self.policy, &acc.limits, &next, at as i64);
        acc.limits = state;
        if decision != Decision::Deny {
            if acc.cell.is_some_and(|prev| prev.cell() != next.cell()) {
                *self.cell_changes.entry((account, next.slot())).or_default() += 1;
            }
            acc.cell = Some(next);
        }
        Ok(())
    }

    fn query(&mut self, account: usize, at: u64) -> Result<Answer, AdapterError> {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&(account as u64).to_be_bytes());
        let (signal, sybil) = check_sybil(&self.policy, &self.sybil, id, at as i64);
        self.sybil = sybil;
        self.sybil_signals += usize::from(signal);

        let target = self.band(account, TARGET, at)?;
        let decoy = self.band(account, DECOY, at)?;
        // Sorted by band, then by identifier. Never by distance within a band.
        let mut list = [
            (target.map(|b| b.0), "target"),
            (decoy.map(|b| b.0), "decoy"),
        ];
        list.sort_by_key(|&(band, name)| (band.unwrap_or(u8::MAX), name));
        Ok(Answer {
            distance_m: target.map(|b| b.1),
            list: list.iter().map(|(_, name)| name.to_string()).collect(),
        })
    }
}

/// Shows the exact distance and sorts by it, as the vulnerable apps of the KU Leuven study did.
#[derive(Default)]
struct LeakyApp {
    positions: HashMap<usize, LatLng>,
}

fn metres(a: LatLng, b: LatLng) -> f64 {
    let (phi_a, phi_b) = (a.lat.to_radians(), b.lat.to_radians());
    let h = ((phi_b - phi_a) / 2.0).sin().powi(2)
        + phi_a.cos() * phi_b.cos() * ((b.lng - a.lng).to_radians() / 2.0).sin().powi(2);
    2.0 * 6_378_137.0 * h.sqrt().asin()
}

impl Adapter for LeakyApp {
    fn set_position(&mut self, account: usize, p: LatLng, _at: u64) -> Result<(), AdapterError> {
        self.positions.insert(account, p);
        Ok(())
    }

    fn query(&mut self, account: usize, _at: u64) -> Result<Answer, AdapterError> {
        let me = self.positions[&account];
        let mut list = [
            (metres(me, self.positions[&TARGET]), "target"),
            (metres(me, self.positions[&DECOY]), "decoy"),
        ];
        list.sort_by(|a, b| a.0.total_cmp(&b.0));
        Ok(Answer {
            distance_m: Some(metres(me, self.positions[&TARGET])),
            list: list.iter().map(|(_, name)| name.to_string()).collect(),
        })
    }
}

fn config() -> Config {
    Config {
        grid: Grid::default(),
        base: LatLng {
            lat: 48.2082,
            lng: 16.3738,
        },
        probe_radius_m: 60_000.0,
        step_m: 2_000.0,
        steps: 60,
        repetitions: 6,
        attacker_accounts: 3,
        flip_offset_m: 100.0,
        start_unix_s: 1_699_999_800,
        step_s: 1,
        slow_step_s: 3_600,
        run_spacing_s: 864_000,
    }
}

#[test]
fn reference_application_passes_every_scenario() {
    let mut app = SampleApp::new();
    let report = harness::run(&mut app, &config()).unwrap();
    println!("{report}");
    assert!(report.passed(), "{report}");
    assert_eq!(report.results.len(), Scenario::ALL.len());
    assert!(
        app.sybil_signals > 0,
        "three accounts on one device must raise the Sybil signal"
    );
    // Every scenario, Repetition, CellChange and Sybil included, sees at most one cell change of an
    // account per slot, however often it queries and from however many accounts.
    assert!(!app.cell_changes.is_empty(), "the attacks move accounts");
    assert!(
        app.cell_changes.values().all(|&n| n <= 1),
        "a cell changed twice in one slot"
    );
}

#[test]
fn exact_distances_fail_and_locate_the_target() {
    let report = harness::run(&mut LeakyApp::default(), &config()).unwrap();
    println!("{report}");
    let result = |s: Scenario| report.results.iter().find(|r| r.scenario == s).unwrap();
    assert!(!result(Scenario::ExactTrilateration).passed);
    assert!(
        result(Scenario::ExactTrilateration)
            .estimate_error_m
            .unwrap()
            < 100.0
    );
    assert!(!result(Scenario::Sorting).passed);
    assert!(!result(Scenario::CellChange).passed);
    assert!(!report.passed());
}

/// The reference application with a stale cache: it keeps the first position of the target and ignores
/// every later one, so all attacks see the same answers.
struct StaleTarget {
    app: SampleApp,
    target_set: bool,
}

impl Adapter for StaleTarget {
    fn set_position(&mut self, account: usize, p: LatLng, at: u64) -> Result<(), AdapterError> {
        if account == TARGET {
            if self.target_set {
                return Ok(());
            }
            self.target_set = true;
        }
        self.app.set_position(account, p, at)
    }

    fn query(&mut self, account: usize, at: u64) -> Result<Answer, AdapterError> {
        self.app.query(account, at)
    }
}

#[test]
fn ignored_target_updates_fail_the_control() {
    let mut app = StaleTarget {
        app: SampleApp::new(),
        target_set: false,
    };
    let report = harness::run(&mut app, &config()).unwrap();
    println!("{report}");
    assert!(!report.passed(), "{report}");
    assert!(
        report.results.iter().all(|r| !r.passed && r.inconclusive),
        "{report}"
    );
}

/// 33UYP14 lies at the east edge of zone 33, whose clipped square merges into it: both sides of the
/// cell change fall into the same cell, so the scenario tests nothing.
#[test]
fn a_cell_change_within_one_cell_is_inconclusive() {
    let cfg = Config {
        base: LatLng {
            lat: 48.2,
            lng: 17.85,
        },
        ..config()
    };
    let report = harness::run(&mut SampleApp::new(), &cfg).unwrap();
    let cell_change = report
        .results
        .iter()
        .find(|r| r.scenario == Scenario::CellChange)
        .unwrap();
    assert!(!cell_change.passed && cell_change.inconclusive, "{report}");
}

#[test]
fn times_that_overflow_are_rejected() {
    for cfg in [
        Config {
            step_s: u64::MAX,
            ..config()
        },
        Config {
            start_unix_s: u64::MAX - 1,
            ..config()
        },
    ] {
        assert!(harness::run(&mut LeakyApp::default(), &cfg).is_err());
    }
}

#[test]
fn attack_longer_than_the_spacing_is_rejected() {
    let cfg = Config {
        run_spacing_s: 10,
        ..config()
    };
    assert!(harness::run(&mut LeakyApp::default(), &cfg).is_err());
}
