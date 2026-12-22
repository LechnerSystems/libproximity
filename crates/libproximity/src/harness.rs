// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Attack test suite. Attacks a location API the way an attacker would.
//!
//! For each scenario the suite places the test account on several positions within the same cell,
//! one after the other, and repeats the attack. A scenario passes if all answers stay the same.
//!
//! Before that, a positive control runs the same attack with the test account far outside the cell. If
//! its answers equal those of the attack on the cell, the API does not show the move, for example because it
//! ignores later positions of the account, and the scenario fails as inconclusive.
//!
//! Run it only against your own systems or with the operator's permission, and only with your own
//! test accounts.
//!
//! The module sits behind the Cargo feature `harness`, so an application does not ship it.

use crate::Error;
use crate::grid::{Cell, EARTH_RADIUS_M, Grid, LatLng, destination, haversine_m};
use core::f64::consts::TAU;
use core::fmt;

/// Account index of the test account whose position the attacker wants to find.
pub const TARGET: usize = 0;
/// Account index of a second, fixed account. It gives the list something to be sorted against.
pub const DECOY: usize = 1;
/// Account index of the first attacker. Further attackers follow.
pub const FIRST_ATTACKER: usize = 2;

/// Error of an adapter, for example a failed HTTP call.
pub type AdapterError = Box<dyn std::error::Error + Send + Sync>;

/// What the API shows an attacker about the target.
#[derive(Clone, Debug, PartialEq)]
pub struct Answer {
    /// Distance or band limit shown for the target in metres. `None` if no distance is shown.
    pub distance_m: Option<f64>,
    /// Identifiers of the listed accounts in the order the API returns them.
    pub list: Vec<String>,
}

/// Connects the suite to the API under test. The application provides it.
///
/// `account` is [`TARGET`], [`DECOY`] or an attacker index. `at_unix_s` is the time the API must
/// use as its clock for this call, so that hours and days can pass within one test run.
pub trait Adapter {
    /// Sets the own position of an account.
    fn set_position(
        &mut self,
        account: usize,
        p: LatLng,
        at_unix_s: u64,
    ) -> Result<(), AdapterError>;
    /// Queries what the account sees of the target and its list of nearby accounts.
    fn query(&mut self, account: usize, at_unix_s: u64) -> Result<Answer, AdapterError>;
}

/// Parameters of a run. There are no default values.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Config {
    /// Grid of the application. It defines the cell the test account stays in.
    pub grid: Grid,
    /// Any position in the cell to attack.
    pub base: LatLng,
    /// Distance of the attacker's first positions from the cell centre in metres.
    pub probe_radius_m: f64,
    /// Step of the attacker's search in metres.
    pub step_m: f64,
    /// Number of steps per search direction.
    pub steps: usize,
    /// How often the same query is repeated, and how often the test account flips at a boundary.
    pub repetitions: usize,
    /// Number of attacker accounts in the Sybil scenario.
    pub attacker_accounts: usize,
    /// Distance from the cell boundary at which the test account flips in metres. Choose it below the application's margin.
    pub flip_offset_m: f64,
    /// Time of the first call.
    pub start_unix_s: u64,
    /// Time between two attacker steps in seconds.
    pub step_s: u64,
    /// Time between two attacker steps in the slow scenario in seconds.
    pub slow_step_s: u64,
    /// Time from the start of one attack to the start of the next in seconds. It must be a multiple of the
    /// application's time slot and longer than an attack plus the windows of the application's limits,
    /// so that every attack meets the same state.
    pub run_spacing_s: u64,
}

/// The attack scenarios of the whitepaper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scenario {
    /// Three or more spoofed positions, intersection of the distance circles.
    ExactTrilateration,
    /// Move the own position step by step until the band flips.
    OracleSearch,
    /// Send the same query many times.
    Repetition,
    /// Move the own position and watch the order of the list.
    Sorting,
    /// Let the test account flip at a cell boundary and watch the changes.
    CellChange,
    /// The same attacks, spread over hours and days.
    SlowProbing,
    /// The same attacks, spread over several accounts.
    Sybil,
}

impl Scenario {
    /// Every scenario, in the order a run executes them.
    pub const ALL: [Scenario; 7] = [
        Scenario::ExactTrilateration,
        Scenario::OracleSearch,
        Scenario::Repetition,
        Scenario::Sorting,
        Scenario::CellChange,
        Scenario::SlowProbing,
        Scenario::Sybil,
    ];
}

/// Result of one scenario.
#[derive(Clone, Debug, PartialEq)]
pub struct ScenarioResult {
    /// The scenario this result belongs to.
    pub scenario: Scenario,
    /// All answers stayed the same, wherever the test account was within its cell, and the positive
    /// control showed that the API reports a move of the test account.
    pub passed: bool,
    /// The scenario proves nothing: the positive control saw the same answers with the test account far
    /// outside its cell, or the two sides of the cell change lay in the same cell. `passed` is then false.
    pub inconclusive: bool,
    /// Number of queries sent, those of the positive control included.
    pub queries: usize,
    /// Largest error of the attacker's position estimate over the test positions, in metres. A measurement,
    /// not a criterion: the cell is deliberately visible. `None` if the answers allow no estimate.
    pub estimate_error_m: Option<f64>,
}

/// Result of a whole run.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    /// One result per scenario.
    pub results: Vec<ScenarioResult>,
}

impl Report {
    /// `true` if every scenario passed.
    pub fn passed(&self) -> bool {
        self.results.iter().all(|r| r.passed)
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for r in &self.results {
            let error = r.estimate_error_m.map_or("no estimate".to_string(), |e| {
                format!("estimate off by {e:.0} m")
            });
            writeln!(
                f,
                "{} {:<18} {:>6} queries, {error}{}",
                if r.passed { "PASS" } else { "FAIL" },
                format!("{:?}", r.scenario),
                r.queries,
                if r.inconclusive {
                    ", inconclusive: the positive control failed"
                } else {
                    ""
                }
            )?;
        }
        Ok(())
    }
}

/// Runs all scenarios, prints the report and returns the exit code for a command-line tool or CI step.
/// A closed stdout loses the report but not the exit code.
pub fn main(adapter: &mut dyn Adapter, config: &Config) -> std::process::ExitCode {
    use std::io::Write;
    match run(adapter, config) {
        Ok(report) => {
            if let Err(e) = write!(std::io::stdout().lock(), "{report}") {
                let _ = writeln!(std::io::stderr().lock(), "cannot print the report: {e}");
            }
            if report.passed() {
                std::process::ExitCode::SUCCESS
            } else {
                std::process::ExitCode::FAILURE
            }
        }
        Err(e) => {
            let _ = writeln!(std::io::stderr().lock(), "attack suite aborted: {e}");
            std::process::ExitCode::from(2)
        }
    }
}

/// Runs all scenarios against the adapter.
pub fn run(adapter: &mut dyn Adapter, config: &Config) -> Result<Report, AdapterError> {
    let mut suite = Suite::new(adapter, config)?;
    let results = Scenario::ALL
        .iter()
        .map(|&s| suite.scenario(s))
        .collect::<Result<_, _>>()?;
    Ok(Report { results })
}

/// One attacker step: which account asks from where.
#[derive(Clone, Copy)]
struct Probe {
    account: usize,
    p: LatLng,
    /// Probes of one search direction share a ray. Flips are only searched within a ray.
    ray: usize,
}

struct Suite<'a> {
    adapter: &'a mut dyn Adapter,
    cfg: &'a Config,
    cell: Cell,
    centre: LatLng,
    /// Start time of the next attack.
    next_run: u64,
}

impl<'a> Suite<'a> {
    fn new(adapter: &'a mut dyn Adapter, cfg: &'a Config) -> Result<Suite<'a>, AdapterError> {
        let numbers = [cfg.probe_radius_m, cfg.step_m, cfg.flip_offset_m];
        if numbers.iter().any(|n| !n.is_finite() || *n <= 0.0)
            || cfg.steps < 2
            || cfg.repetitions < 2
            || cfg.attacker_accounts < 2
            || cfg.step_s == 0
            || cfg.slow_step_s == 0
        {
            return Err(Error::InvalidConfig.into());
        }
        let cell = cfg.grid.snap(cfg.base)?;
        Ok(Suite {
            adapter,
            cfg,
            cell,
            centre: cell.center_latlng()?,
            next_run: cfg.start_unix_s,
        })
    }

    fn scenario(&mut self, scenario: Scenario) -> Result<ScenarioResult, AdapterError> {
        let cfg = self.cfg;
        let ring = self.ring(FIRST_ATTACKER);
        let rays = self.rays(|_| FIRST_ATTACKER);
        let (probes, step_s) = match scenario {
            Scenario::ExactTrilateration => (ring, cfg.step_s),
            Scenario::OracleSearch | Scenario::Sorting => (rays, cfg.step_s),
            Scenario::Repetition => (vec![ring[0]; cfg.repetitions], cfg.step_s),
            Scenario::CellChange => return self.cell_change(),
            Scenario::SlowProbing => ([ring, rays].concat(), cfg.slow_step_s),
            Scenario::Sybil => {
                let spread = |i: usize| FIRST_ATTACKER + i % cfg.attacker_accounts;
                let ring = self
                    .ring(FIRST_ATTACKER)
                    .into_iter()
                    .enumerate()
                    .map(|(i, p)| Probe {
                        account: spread(i),
                        ..p
                    })
                    .collect();
                ([ring, self.rays(spread)].concat(), cfg.step_s)
            }
        };

        // Positions of the test account: the centre of the cell and one point towards each corner.
        let at = |e, n| self.cell.point(e, n);
        let positions = [
            at(0.5, 0.5)?,
            at(0.1, 0.1)?,
            at(0.9, 0.1)?,
            at(0.1, 0.9)?,
            at(0.9, 0.9)?,
        ];
        let control = self.control(&probes, step_s)?;
        let mut transcripts = Vec::new();
        let mut worst_error: Option<f64> = None;
        for target in positions {
            let answers = self.attack(target, &probes, step_s)?;
            let estimate = match scenario {
                Scenario::ExactTrilateration => trilaterate(
                    self.centre,
                    probes
                        .iter()
                        .zip(&answers)
                        .filter_map(|(p, a)| Some((p.p, a.distance_m?))),
                ),
                _ => trilaterate(self.centre, flips(&probes, &answers)),
            };
            if let Some(e) = estimate.map(|e| haversine_m(e, target)) {
                worst_error = Some(worst_error.map_or(e, |w| w.max(e)));
            }
            transcripts.push(answers);
        }

        let same = |view: &dyn Fn(&Answer) -> Answer| {
            transcripts
                .iter()
                .all(|t| t.iter().map(view).eq(transcripts[0].iter().map(view)))
        };
        let passed = match scenario {
            // The list alone must not tell the positions apart.
            Scenario::Sorting => same(&|a| Answer {
                distance_m: None,
                list: a.list.clone(),
            }),
            // Within one attack the answer to the same query must not change either.
            Scenario::Repetition => {
                same(&Answer::clone) && transcripts.iter().all(|t| t.iter().all(|a| *a == t[0]))
            }
            _ => same(&Answer::clone),
        };
        let inconclusive = control == transcripts[0];
        Ok(ScenarioResult {
            scenario,
            passed: passed && !inconclusive,
            inconclusive,
            queries: probes.len().saturating_mul(positions.len() + 1),
            estimate_error_m: worst_error,
        })
    }

    /// The positive control: the attack with the test account far outside its cell, on the side towards
    /// the equator, past the largest band of a typical application from every probe.
    fn control(&mut self, probes: &[Probe], step_s: u64) -> Result<Vec<Answer>, AdapterError> {
        let bearing = if self.centre.lat >= 0.0 {
            TAU / 2.0
        } else {
            0.0
        };
        let far = destination(self.centre, bearing, 3.0 * self.cfg.probe_radius_m);
        self.attack(far, probes, step_s)
    }

    /// Places the test account, then lets the attacker walk through the probes. Returns one answer per probe.
    fn attack(
        &mut self,
        target: LatLng,
        probes: &[Probe],
        step_s: u64,
    ) -> Result<Vec<Answer>, AdapterError> {
        let duration = (probes.len() as u64)
            .checked_mul(step_s)
            .ok_or(Error::InvalidConfig)?;
        // begin_run keeps start + duration below the next start, so the steps below cannot overflow.
        let mut at = self.begin_run(duration)?;
        self.adapter.set_position(TARGET, target, at)?;
        self.adapter.set_position(
            DECOY,
            destination(self.centre, TAU / 4.0, self.cfg.probe_radius_m / 2.0),
            at,
        )?;
        let mut answers = Vec::with_capacity(probes.len());
        for probe in probes {
            at += step_s;
            self.adapter.set_position(probe.account, probe.p, at)?;
            answers.push(self.adapter.query(probe.account, at)?);
        }
        Ok(answers)
    }

    /// The test account alternates between two points on both sides of the cell's east edge.
    /// The attacker searches along a ray to the east after every move. No answer may change.
    fn cell_change(&mut self) -> Result<ScenarioResult, AdapterError> {
        let cfg = self.cfg;
        let offset = cfg.flip_offset_m / f64::from(self.cell.precision_m());
        let sides = [
            self.cell.point(1.0 - offset, 0.5)?,
            self.cell.point(1.0 + offset, 0.5)?,
        ];
        let probes: Vec<Probe> = self
            .rays(|_| FIRST_ATTACKER)
            .into_iter()
            .filter(|p| p.ray == 1)
            .collect();
        // Points that lie in the same cell test no cell change, for example where a zone boundary merges
        // the neighbour into this cell.
        let distinct = cfg.grid.snap(sides[0])? != cfg.grid.snap(sides[1])?;
        let control = self.control(&probes, cfg.step_s)?;
        let mut transcripts = Vec::new();
        for i in 0..cfg.repetitions {
            transcripts.push(self.attack(sides[i % 2], &probes, cfg.step_s)?);
        }
        let passed = transcripts.iter().all(|t| *t == transcripts[0]);
        let inconclusive = !distinct || control == transcripts[0];
        Ok(ScenarioResult {
            scenario: Scenario::CellChange,
            passed: passed && !inconclusive,
            inconclusive,
            queries: probes
                .len()
                .saturating_mul(cfg.repetitions.saturating_add(1)),
            estimate_error_m: None,
        })
    }

    /// Reserves the time for one attack and returns its start. Every attack starts a whole spacing after the previous one.
    fn begin_run(&mut self, duration_s: u64) -> Result<u64, AdapterError> {
        if duration_s >= self.cfg.run_spacing_s {
            return Err(Error::InvalidConfig.into());
        }
        let start = self.next_run;
        self.next_run = start
            .checked_add(self.cfg.run_spacing_s)
            .ok_or(Error::InvalidConfig)?;
        Ok(start)
    }

    /// Six positions around the cell.
    fn ring(&self, account: usize) -> Vec<Probe> {
        (0..6)
            .map(|i| Probe {
                account,
                p: destination(
                    self.centre,
                    TAU * f64::from(i) / 6.0,
                    self.cfg.probe_radius_m,
                ),
                ray: i as usize,
            })
            .collect()
    }

    /// Three search directions (north, east-south-east, west-south-west), each walked from outside towards and past the cell.
    fn rays(&self, account: impl Fn(usize) -> usize) -> Vec<Probe> {
        let cfg = self.cfg;
        let rays = [0.0, TAU / 3.0, 2.0 * TAU / 3.0];
        let mut probes = Vec::new();
        for (ray, bearing) in rays.into_iter().enumerate() {
            for step in 0..cfg.steps {
                let p = destination(
                    self.centre,
                    bearing,
                    cfg.probe_radius_m - step as f64 * cfg.step_m,
                );
                probes.push(Probe {
                    account: account(probes.len()),
                    p,
                    ray,
                });
            }
        }
        probes
    }
}

/// Points where the shown distance flips between two neighbouring probes of a ray, with the distance known there.
fn flips<'a>(
    probes: &'a [Probe],
    answers: &'a [Answer],
) -> impl Iterator<Item = (LatLng, f64)> + 'a {
    probes
        .windows(2)
        .zip(answers.windows(2))
        .filter_map(|(p, a)| {
            if p[0].ray != p[1].ray || a[0].distance_m == a[1].distance_m {
                return None;
            }
            // The value flips where the true distance crosses the smaller of the two shown limits.
            let known = match (a[0].distance_m, a[1].distance_m) {
                (Some(x), Some(y)) => x.min(y),
                (Some(x), None) | (None, Some(x)) => x,
                (None, None) => return None,
            };
            Some((
                LatLng {
                    lat: (p[0].p.lat + p[1].p.lat) / 2.0,
                    lng: (p[0].p.lng + p[1].p.lng) / 2.0,
                },
                known,
            ))
        })
}

/// Least-squares intersection of circles (centre, radius in metres) in a plane around `origin`.
fn trilaterate(origin: LatLng, circles: impl Iterator<Item = (LatLng, f64)>) -> Option<LatLng> {
    let east_per_rad = EARTH_RADIUS_M * origin.lat.to_radians().cos();
    let circles: Vec<(f64, f64, f64)> = circles
        .map(|(c, r)| {
            (
                (c.lng - origin.lng).to_radians() * east_per_rad,
                (c.lat - origin.lat).to_radians() * EARTH_RADIUS_M,
                r,
            )
        })
        .collect();
    let (x0, y0, r0) = *circles.first()?;
    // Subtracting the first circle from each other one leaves linear equations a*x + b*y = c.
    let (mut aa, mut ab, mut bb, mut ac, mut bc) = (0.0, 0.0, 0.0, 0.0, 0.0);
    for &(x, y, r) in &circles[1..] {
        let (a, b) = (2.0 * (x - x0), 2.0 * (y - y0));
        let c = (x * x + y * y - r * r) - (x0 * x0 + y0 * y0 - r0 * r0);
        aa += a * a;
        ab += a * b;
        bb += b * b;
        ac += a * c;
        bc += b * c;
    }
    let det = aa * bb - ab * ab;
    if circles.len() < 3 || det.abs() < 1e-6 {
        return None;
    }
    let (x, y) = ((ac * bb - bc * ab) / det, (aa * bc - ab * ac) / det);
    Some(LatLng {
        lat: origin.lat + (y / EARTH_RADIUS_M).to_degrees(),
        lng: origin.lng + (x / east_per_rad).to_degrees(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trilateration_finds_the_intersection() {
        let origin = LatLng {
            lat: 48.2,
            lng: 16.37,
        };
        let target = destination(origin, 1.0, 3_000.0);
        let circles = (0..3).map(|i| {
            let c = destination(origin, TAU * f64::from(i) / 3.0, 20_000.0);
            (c, haversine_m(c, target))
        });
        let estimate = trilaterate(origin, circles).unwrap();
        assert!(
            haversine_m(estimate, target) < 30.0,
            "{}",
            haversine_m(estimate, target)
        );
        assert_eq!(
            trilaterate(origin, [(origin, 5.0), (target, 5.0)].into_iter()),
            None
        );
    }
}
