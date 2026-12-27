// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Runs layer 3 as a sequence of operations on two devices and a server of one pair and compares every step
//! with a model.
//!
//! The model follows the whitepaper ("Layer 3") and the documentation of `pairing::pet`, not the code: it
//! keeps times, counters and places in plain fields and never sees a key or a mask. For every call it lists
//! the errors the documents allow at this point. An empty list means that the call has to succeed.
//!
//! Two callers share this file: the fuzz target `fuzz/fuzz_targets/sequence.rs` and the test
//! `tests/sequence.rs`, which runs without cargo-fuzz. It uses the public API only. The keys are fixed bytes and
//! for tests only, so a run needs no key exchange.
//!
//! Input: two setup bytes, then three bytes per operation, see [`run`].

use libproximity::pairing::pet::client::Client;
use libproximity::pairing::pet::{
    self, ChainKey, InitiatorBatch, MAX_CHAIN_LIFETIME_S, PetConfig, PetServerState,
    ResponderBatch, ServerBatch, ServerKey,
};
use libproximity::pairing::{PairId, PairKey};
use libproximity::{Error, LatLng};
use std::collections::HashSet;

const DAY_S: u64 = 86_400;
/// About 1 h 47 min before midnight UTC, so most runs cross a change of the day keys.
const START: u64 = 1_700_000_000;
/// `grace_s` of the server.
const GRACE_S: u32 = 600;
/// Operations of one run. A longer input is cut.
const MAX_OPS: usize = 64;
/// Messages the network and snapshots the parties keep. The oldest ones are dropped.
const MAX_KEPT: usize = 32;
/// The server drops the oldest open batch beyond this number (whitepaper, "Server state").
const MAX_OPEN: usize = 32;
/// Party index of the server's clock. The devices are 0 and 1.
const SERVER: usize = 2;
/// Type bytes and version of the messages, for the answers of a hostile server.
const VERSION: u8 = 0x03;
const TYPE_ANSWER: u8 = 0x14;
/// Bytes of a `ServerBatch` before its values, which have 5 bytes each.
const ANSWER_HEADER: usize = 28;

/// What a run reached, so a test can show that its sequences are not empty.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub ticks: u32,
    pub matches: u32,
    pub no_matches: u32,
    pub renewals: u32,
    pub used_up_refused: u32,
    pub ended_refused: u32,
    pub stale_answers: u32,
    pub tampered: u32,
    pub unnoticed_changes: u32,
    pub forged_requests: u32,
    pub lost_races: u32,
    pub days: u32,
    pub restores: u32,
}

/// A place and the group of places it belongs to. Two places of one group are less than 500 m apart, so they
/// must match. Two of different groups are more than 100 km apart, far beyond `d + 2 · margin + 5 · s`, so they
/// must not. Neither depends on where the borders of the cells are.
#[derive(Clone, Copy)]
struct Place {
    at: Option<LatLng>,
    /// `None` for no position, also for a valid position outside the range of layer 3.
    group: Option<u8>,
    valid: bool,
}

fn place(byte: u8) -> Place {
    let (lat, lng, group) = match byte % 16 {
        0..=3 => (48.2082, 16.3738, Some(0)),
        4..=6 => (48.2118, 16.3738, Some(0)),
        7 | 8 => (47.0707, 15.4395, Some(1)),
        // Either side of the edge of a strip of latitude.
        9 => (48.0012, 20.0, Some(2)),
        10 => (47.9988, 20.0, Some(2)),
        // Either side of the 180th meridian.
        11 => (10.0, 179.999, Some(3)),
        12 => (10.0, -179.999, Some(3)),
        13 => (85.0, 10.0, None),
        14 => (f64::NAN, 16.0, None),
        _ => {
            return Place {
                at: None,
                group: None,
                valid: true,
            };
        }
    };
    Place {
        at: Some(LatLng { lat, lng }),
        group,
        valid: !lat.is_nan(),
    }
}

/// One key exchange of the pair: its key, its settings and its `pair_id`.
struct Pair {
    config: PetConfig,
    verified: bool,
    /// The device that started the exchange. It responds in direction 0.
    initiator: usize,
    id: PairId,
    secret: [u8; 32],
}

impl Pair {
    /// The exchange number `index` at the time `now`. `choice` picks the settings.
    fn new(index: usize, choice: u8, now: u64) -> Pair {
        // The shorter the slots, the longer the chain: the first counter is the slot since `not_after - 30 d`,
        // and the walk to it costs one step per slot.
        let (interval, lifetime) = [
            (300, MAX_CHAIN_LIFETIME_S),
            (900, MAX_CHAIN_LIFETIME_S),
            (3600, 28 * DAY_S),
            (21_600, 26 * DAY_S),
        ][usize::from(choice & 3)];
        // K is 4 for the small radius and 7 for the wide one.
        let (radius_m, k) = if choice & 4 == 0 {
            (1000, 4)
        } else {
            (2500, 7)
        };
        let verified = choice & 0x30 != 0;
        let config = PetConfig {
            side_m: 4000,
            radius_m,
            margin_m: 500,
            // A renewal must keep the slot length; a few exchanges break that rule.
            slot_s: if choice >= 0xF8 { 100 } else { 300 },
            canaries: if choice & 8 == 0 { k } else { k + 3 },
            not_after_unix_s: now.saturating_add(lifetime),
            min_interval_s: interval,
            allow_unverified: index == 0 || choice & 0x40 != 0,
        };
        assert_eq!(config.max_candidates(), Ok(k));
        Pair {
            config,
            verified,
            initiator: usize::from(choice >> 7),
            id: [index as u8 + 1; 16],
            secret: [index as u8 + 0x80; 32],
        }
    }

    /// The pair key on `side`, in the format of `PairKey::export`.
    fn key(&self, side: usize) -> PairKey {
        let mut bytes = vec![0x04, 0x19, 1, u8::from(self.verified)];
        bytes.push(u8::from(self.initiator == side));
        bytes.extend(self.secret);
        PairKey::from_bytes(&bytes).expect("a pair key of the documented format")
    }

    fn interval(&self) -> u64 {
        u64::from(self.config.min_interval_s)
    }

    fn end(&self) -> u64 {
        self.config.not_after_unix_s
    }

    /// `n = K + C`.
    fn entries(&self) -> usize {
        let k = if self.config.radius_m == 1000 { 4 } else { 7 };
        k + usize::from(self.config.canaries)
    }

    /// Direction in which `side` responds. It asks in the other one.
    fn responds_in(&self, side: usize) -> usize {
        usize::from(self.initiator != side)
    }

    /// `t_0` of the client's schedule: the slot of the end minus 30 days.
    fn first_slot(&self) -> u64 {
        self.end().saturating_sub(MAX_CHAIN_LIFETIME_S) / self.interval()
    }

    /// The chains may start at `now`: their end lies ahead, by at most 30 days.
    fn window_ok(&self, now: u64) -> bool {
        self.end() > now && self.end() - now <= MAX_CHAIN_LIFETIME_S
    }
}

/// The server key both a device and the server hold for the account of `side`.
fn server_key(side: usize) -> ServerKey {
    let mut bytes = vec![0x04, 0x19, 2, 1, 1];
    bytes.extend([[0x44, 0x22][side]; 32]);
    bytes.extend([0x5A; 48]);
    let key = PairKey::from_bytes(&bytes).expect("a server key of the documented format");
    ServerKey::new(key, (START / DAY_S) as u32).expect("a key of purpose Server")
}

/// The day of a `ServerKey` and until when it keeps the key of the day before.
#[derive(Clone, Copy)]
struct Days {
    day: u64,
    previous_until: Option<u64>,
}

impl Days {
    fn new() -> Days {
        Days {
            day: START / DAY_S,
            previous_until: None,
        }
    }

    /// `ServerKey::advance`. On an error the key stays as it was.
    fn advance(&mut self, key: &mut ServerKey, now: u64, grace_s: u32) {
        let to = now / DAY_S;
        let got = key.advance(now, grace_s);
        if to > u64::from(u32::MAX) || to > self.day + u64::from(pet::MAX_DAY_STEPS) {
            assert_eq!(got, Err(Error::Expired), "a step of too many days");
        } else {
            assert_eq!(got, Ok(()), "a step of the day key");
            if to > self.day {
                let end = to * DAY_S + u64::from(grace_s);
                self.day = to;
                self.previous_until = (now < end).then_some(end);
            } else if self.previous_until.is_some_and(|end| now >= end) {
                self.previous_until = None;
            }
        }
        assert_eq!(u64::from(key.day()), self.day);
        // The key of the day before leaves the state after its grace.
        let previous = self.previous_until.map_or(0, |_| 40);
        assert_eq!(key.export().len(), ServerKey::MAX_LEN - 40 + previous);
    }

    /// Whether the server takes a message tagged with the key of `day` at `now`.
    fn takes(&self, day: u64, now: u64) -> bool {
        now / DAY_S == self.day
            && (day == self.day
                || (day == self.day + 1 && now >= day * DAY_S - 300)
                || (day + 1 == self.day && self.previous_until.is_some_and(|end| now < end)))
    }
}

/// The result of a call must be one the documents allow: a success if nothing forbids it, otherwise one of
/// the errors in `forbidden`.
#[track_caller]
fn judge<T>(what: &str, got: Result<T, Error>, forbidden: &[Error]) -> Option<T> {
    match got {
        Ok(value) => {
            assert!(
                forbidden.is_empty(),
                "{what} succeeded, expected {forbidden:?}"
            );
            Some(value)
        }
        Err(e) => {
            assert!(
                forbidden.contains(&e),
                "{what} failed with {e:?}, expected {forbidden:?}"
            );
            None
        }
    }
}

/// The counter of a chain and whether it belongs to a batch already.
#[derive(Clone, Copy)]
struct Step {
    counter: u64,
    spent: bool,
}

impl Step {
    /// `ChainKey::advance` to `to`.
    fn advance(&mut self, chain: &mut ChainKey, to: u64, tampered: bool) -> bool {
        let mut no = Vec::new();
        if tampered {
            no.push(Error::RunTampered);
        } else if to < self.counter || (to == self.counter && self.spent) {
            no.push(Error::StaleCounter);
        } else if to == u64::MAX || to - self.counter > 1 << 20 {
            no.push(Error::Malformed);
        }
        let before = chain.export();
        let done = judge("advance", chain.advance(to), &no).is_some();
        if done {
            if to > self.counter {
                self.spent = false;
            }
            self.counter = to;
        } else {
            assert!(before == chain.export(), "a refused step changed the chain");
        }
        assert_eq!(chain.counter(), self.counter);
        done
    }
}

/// The two ways an application runs a pair.
enum Engine {
    /// The client with its fixed schedule.
    Client(Box<Client>),
    /// The chains and the server key on their own.
    Chains(Box<(ChainKey, ChainKey, ServerKey)>),
}

impl Engine {
    fn export(&self) -> Vec<u8> {
        match self {
            Engine::Client(c) => c.export().to_vec(),
            Engine::Chains(c) => [&c.0.export()[..], &c.1.export()[..], &c.2.export()[..]].concat(),
        }
    }

    /// Reads [`Engine::export`] of an engine of the same kind. The two chains of a client that a renewal used up
    /// have different ends, so its export is refused, which is as good as a client that gives no batch.
    fn import(&self, bytes: &[u8], used_up: bool) -> Option<Engine> {
        let engine = match self {
            Engine::Client(_) => match Client::from_bytes(bytes) {
                Err(Error::Malformed) if used_up => return None,
                client => Engine::Client(Box::new(client.expect("own export"))),
            },
            Engine::Chains(_) => {
                let (respond, rest) = bytes.split_at(ChainKey::LEN);
                let (ask, key) = rest.split_at(ChainKey::LEN);
                Engine::Chains(Box::new((
                    ChainKey::from_bytes(respond).expect("own export"),
                    ChainKey::from_bytes(ask).expect("own export"),
                    ServerKey::from_bytes(key).expect("own export"),
                )))
            }
        };
        assert!(
            engine.export() == bytes,
            "an import changed the exported state"
        );
        Some(engine)
    }

    /// Reads an answer. The callback of the client runs once on success and never on an error.
    fn finish(&mut self, answer: &ServerBatch) -> Result<bool, Error> {
        match self {
            Engine::Client(c) => {
                let mut results = Vec::new();
                let got = c.process(answer, |close| results.push(close));
                assert_eq!(results.len(), usize::from(got.is_ok()));
                got.map(|()| results[0])
            }
            Engine::Chains(c) => pet::finish(&mut c.1, answer),
        }
    }
}

/// What the documents say about the state of a device.
#[derive(Clone, Copy)]
struct Model {
    /// Index of the key exchange its chains come from.
    pair: usize,
    respond: Step,
    ask: Step,
    /// Time of the last batch in which it responded: with the client the start of its slot.
    last_sent: Option<u64>,
    /// Slot of `slot_s` seconds in which the sticky rule last decided.
    sticky_slot: Option<u64>,
    days: Days,
    tampered: bool,
    /// A renewal took this state as `previous`.
    used_up: bool,
}

impl Model {
    /// Moves the key of a device without the client to today, as an application does before it makes a batch,
    /// and lists the errors both batches share: the end of the chain, the day of the key and the position.
    fn key_and_place(
        &mut self,
        key: &mut ServerKey,
        pair: &Pair,
        at: Place,
        now: u64,
    ) -> Vec<Error> {
        self.days.advance(key, now, 0);
        let mut no = Vec::new();
        if now > pair.end() || now / DAY_S != self.days.day {
            no.push(Error::Expired);
        }
        if !at.valid {
            no.push(Error::InvalidCoordinate);
        }
        no
    }
}

struct Device {
    side: usize,
    engine: Engine,
    model: Model,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Respond,
    Ask,
    Answer,
}

/// A message on its way, with what the model knows about its content.
#[derive(Clone)]
struct Message {
    kind: Kind,
    /// The device that sent the request or that receives the answer.
    side: usize,
    pair: usize,
    direction: usize,
    counter: u64,
    day: u64,
    /// Group of the place a request was made at.
    group: Option<u8>,
    /// Result of an answer.
    close: bool,
    bytes: Vec<u8>,
}

impl Device {
    fn new(side: usize, client: bool, pair: &Pair, now: u64) -> Device {
        let chains =
            pet::chains(pair.key(side), pair.id, &pair.config, now, None).expect("a first pair");
        let key = server_key(side);
        let start = Step {
            counter: 0,
            spent: true,
        };
        Device {
            side,
            engine: if client {
                Engine::Client(Box::new(
                    Client::new(chains, key).expect("chains of one pair"),
                ))
            } else {
                Engine::Chains(Box::new((chains.0, chains.1, key)))
            },
            model: Model {
                pair: 0,
                respond: start,
                ask: start,
                last_sent: None,
                sticky_slot: None,
                days: Days::new(),
                tampered: false,
                used_up: false,
            },
        }
    }

    /// Earliest time of the next batch in which this device responds.
    fn next_batch(&self, pair: &Pair) -> u64 {
        self.model
            .last_sent
            .unwrap_or(0)
            .saturating_add(pair.interval())
    }

    /// The accessors show the state of the model.
    fn check(&self, pair: &Pair) {
        let end = if self.model.used_up { 0 } else { pair.end() };
        match &self.engine {
            Engine::Client(c) => {
                assert_eq!(c.tampered(), self.model.tampered);
                assert_eq!(c.next_tick_unix_s(), self.next_batch(pair));
            }
            Engine::Chains(c) => {
                assert_eq!(c.0.not_after_unix_s(), end);
                assert_eq!(c.1.not_after_unix_s(), pair.end());
                assert_eq!(
                    (c.0.tampered(), c.1.tampered()),
                    (false, self.model.tampered)
                );
                assert_eq!(c.0.counter(), self.model.respond.counter);
                assert_eq!(c.1.counter(), self.model.ask.counter);
                for chain in [&c.0, &c.1] {
                    assert_eq!(chain.entries(), pair.entries());
                    assert_eq!(chain.peer_verified(), pair.verified);
                }
            }
        }
    }

    /// The batches of the slot of `now`. The client makes them in one call. The chains follow the same
    /// schedule through [`Device::respond`] and [`Device::ask`].
    fn tick(&mut self, pair: &Pair, at: Place, now: u64, stats: &mut Stats) -> Vec<Message> {
        let slot = now / pair.interval();
        let counter = slot
            .checked_sub(pair.first_slot())
            .map(|d| d.saturating_add(2));
        let before = self.engine.export();
        let client = match &mut self.engine {
            Engine::Client(client) => client,
            Engine::Chains(_) => {
                let Some(counter) = counter.filter(|_| now <= pair.end()) else {
                    return Vec::new();
                };
                self.advance(true, counter);
                let mut out = Vec::from_iter(self.respond(pair, at, now, stats));
                self.advance(false, counter - 1);
                out.extend(self.ask(pair, at, now, stats));
                return out;
            }
        };
        let m = &mut self.model;
        let day = now / DAY_S;
        let mut no = Vec::new();
        if m.tampered {
            no.push(Error::RunTampered);
        } else if m.used_up || now > pair.end() {
            no.push(Error::Expired);
            stats.used_up_refused += u32::from(m.used_up);
            stats.ended_refused += u32::from(!m.used_up);
        } else {
            if counter.is_none() || now < m.last_sent.unwrap_or(0).saturating_add(pair.interval()) {
                no.push(Error::TooSoon);
            }
            if day < m.days.day || day > m.days.day + u64::from(pet::MAX_DAY_STEPS) {
                no.push(Error::Expired);
            }
            if !at.valid {
                no.push(Error::InvalidCoordinate);
            }
        }
        let Some(out) = judge("tick", client.tick(at.at, now), &no) else {
            assert!(
                before == self.engine.export(),
                "a refused slot changed the client"
            );
            return Vec::new();
        };
        stats.ticks += 1;
        stats.days += u32::from(day > m.days.day);
        let counter = counter.expect("checked above");
        assert_eq!(out.responder.counter(), counter);
        assert_eq!(out.initiator.counter(), counter - 1);
        assert!(!out.candidates_dropped);
        m.days.day = day;
        m.respond = Step {
            counter: counter + 1,
            spent: false,
        };
        m.ask = Step {
            counter: counter - 1,
            spent: true,
        };
        m.last_sent = Some(slot * pair.interval());
        self.sticky(pair, at, now);
        vec![
            self.message(Kind::Respond, pair, at, now, out.responder.as_bytes()),
            self.message(Kind::Ask, pair, at, now, out.initiator.as_bytes()),
        ]
    }

    /// Every batch of B starts a new slot of the sticky rule, so B never sends a cell it has left by more than
    /// the margin (whitepaper, "Sticky cells in layer 3").
    fn sticky(&mut self, pair: &Pair, at: Place, now: u64) {
        let slot = now / u64::from(pair.config.slot_s);
        assert!(
            self.model.sticky_slot.is_none_or(|last| slot > last),
            "a second batch in one slot of the sticky rule"
        );
        if at.group.is_some() {
            self.model.sticky_slot = Some(slot);
        }
    }

    /// A batch this device sent, checked for the size and the header every batch has.
    fn message(&self, kind: Kind, pair: &Pair, at: Place, now: u64, bytes: &[u8]) -> Message {
        let respond = kind == Kind::Respond;
        let direction = pair.responds_in(self.side) ^ usize::from(!respond);
        // The step after a batch of B is taken already.
        let counter = if respond {
            self.model.respond.counter - 1
        } else {
            self.model.ask.counter
        };
        assert_eq!(
            bytes.len(),
            if respond { 80 } else { 64 } + 5 * pair.entries()
        );
        assert_eq!(bytes[2..18], pair.id);
        assert_eq!(usize::from(bytes[18]), direction);
        assert_eq!(bytes[19..27], counter.to_be_bytes());
        assert_ne!(counter, 0, "counter 0 belongs to no run");
        Message {
            kind,
            side: self.side,
            pair: self.model.pair,
            direction,
            counter,
            day: now / DAY_S,
            group: at.group,
            close: false,
            bytes: bytes.to_vec(),
        }
    }

    /// Chains only: a step of the responding or the asking chain.
    fn advance(&mut self, respond: bool, to: u64) {
        if let Engine::Chains(c) = &mut self.engine {
            if respond {
                self.model.respond.advance(&mut c.0, to, false);
            } else {
                self.model.ask.advance(&mut c.1, to, self.model.tampered);
            }
        }
    }

    /// Chains only: `responder_batch` at the current counter.
    fn respond(&mut self, pair: &Pair, at: Place, now: u64, stats: &mut Stats) -> Option<Message> {
        let Engine::Chains(c) = &mut self.engine else {
            return None;
        };
        let (chain, key) = (&mut c.0, &mut c.2);
        let m = &mut self.model;
        let mut no = m.key_and_place(key, pair, at, now);
        if now < m.last_sent.unwrap_or(0).saturating_add(pair.interval()) {
            no.push(Error::TooSoon);
        }
        if m.respond.spent {
            no.push(Error::StaleCounter);
        }
        if m.used_up {
            stats.used_up_refused += 1;
            no = vec![Error::Expired];
        }
        let before = chain.export();
        let got = pet::responder_batch(chain, key, at.at, now);
        let Some(batch) = judge("responder_batch", got, &no) else {
            assert!(
                before == chain.export(),
                "a refused batch changed the chain"
            );
            return None;
        };
        stats.ticks += 1;
        m.respond.counter += 1;
        m.last_sent = Some(now);
        self.sticky(pair, at, now);
        Some(self.message(Kind::Respond, pair, at, now, batch.as_bytes()))
    }

    /// Chains only: `initiator_batch` at the current counter.
    fn ask(&mut self, pair: &Pair, at: Place, now: u64, stats: &mut Stats) -> Option<Message> {
        let Engine::Chains(c) = &mut self.engine else {
            return None;
        };
        let m = &mut self.model;
        let mut no = m.key_and_place(&mut c.2, pair, at, now);
        if m.ask.spent {
            no.push(Error::StaleCounter);
        }
        if m.tampered {
            no = vec![Error::RunTampered];
        }
        let before = c.1.export();
        let got = pet::initiator_batch(&mut c.1, &c.2, at.at, now);
        let Some(batch) = judge("initiator_batch", got, &no) else {
            assert!(before == c.1.export(), "a refused batch changed the chain");
            return None;
        };
        stats.ticks += 1;
        m.ask.spent = true;
        Some(self.message(Kind::Ask, pair, at, now, batch.as_bytes()))
    }

    /// Whether the answer is for the question this device waits for, and otherwise the error.
    fn refuses(&self, m: &Message) -> Option<Error> {
        let ask = &self.model.ask;
        if self.model.tampered {
            Some(Error::RunTampered)
        } else if (m.side, m.pair) != (self.side, self.model.pair) {
            Some(Error::Malformed)
        } else if m.counter != ask.counter || !ask.spent || ask.counter == 0 {
            Some(Error::StaleCounter)
        } else {
            None
        }
    }

    /// Reads the server's answer `m`. `changed` holds the entries a hostile server changed.
    fn receive(&mut self, m: &Message, stats: &mut Stats) {
        let answer = ServerBatch::from_bytes(&m.bytes).expect("an answer of the server");
        let refused = self.refuses(m);
        let before = self.engine.export();
        let got = self.engine.finish(&answer);
        match judge("an answer", got, refused.as_slice()) {
            Some(close) => {
                assert_eq!(close, m.close, "a wrong result");
                stats.matches += u32::from(close);
                stats.no_matches += u32::from(!close);
                self.answered();
            }
            None => {
                stats.stale_answers += u32::from(refused == Some(Error::StaleCounter));
                assert!(
                    before == self.engine.export(),
                    "a refused answer changed the device"
                );
            }
        }
    }

    fn answered(&mut self) {
        self.model.ask.counter += 1;
        self.model.ask.spent = false;
    }

    /// Reads the answer `m` after a hostile server added `delta` to every entry in `mask`. A copy of the device
    /// per entry shows first where the canaries are, which the server cannot know.
    fn receive_changed(
        &mut self,
        pair: &Pair,
        m: &Message,
        mask: u32,
        delta: u8,
        stats: &mut Stats,
    ) {
        let export = self.engine.export();
        if self.refuses(m).is_some() || self.engine.import(&export, self.model.used_up).is_none() {
            return self.receive(m, stats);
        }
        let n = pair.entries();
        let changed = |mask: u32| {
            let mut bytes = m.bytes.clone();
            for i in (0..n).filter(|i| mask >> i & 1 == 1) {
                let value = &mut bytes[ANSWER_HEADER + 5 * i..][..5];
                // Every value is below 2^32 + 15. With a first byte of 0 the last one is free.
                if value[0] == 0 {
                    value[4] = value[4].wrapping_add(delta | 1);
                } else {
                    value.copy_from_slice(&[0, 0, 0, 0, delta]);
                }
            }
            ServerBatch::from_bytes(&bytes).expect("the values stay in range")
        };
        let canaries = (0..n).fold(0u32, |found, i| {
            let copy = self.engine.import(&export, false);
            let got = copy.expect("read above").finish(&changed(1 << i));
            match got {
                Err(Error::RunTampered) => found | 1 << i,
                // One lost entry can hide a match and never makes one.
                Ok(close) => {
                    assert!(m.close || !close, "a change of the server made a match");
                    found
                }
                Err(e) => panic!("a changed answer failed with {e:?}"),
            }
        });
        assert_eq!(canaries.count_ones(), u32::from(pair.config.canaries));
        let mask = mask & ((1 << n) - 1);
        let answer = changed(mask);
        if mask & canaries == 0 {
            let close = judge("an unnoticed change", self.engine.finish(&answer), &[])
                .expect("judged as a success");
            assert!(m.close || !close, "a change of the server made a match");
            stats.unnoticed_changes += u32::from(mask != 0);
            self.answered();
        } else {
            self.stop(&answer, stats);
        }
    }

    /// Reads an answer in which a canary fails. The device reports no result and refuses everything after it.
    fn stop(&mut self, answer: &ServerBatch, stats: &mut Stats) {
        judge(
            "an answer with a failed canary",
            self.engine.finish(answer),
            &[Error::RunTampered],
        );
        self.model.tampered = true;
        stats.tampered += 1;
    }

    /// The renewal after the key exchange `next`, whose index is `index`. On success this device is used up.
    fn renew(
        &mut self,
        pair: &Pair,
        next: &Pair,
        index: usize,
        now: u64,
        stats: &mut Stats,
    ) -> Option<Device> {
        let m = &mut self.model;
        let mut no = Vec::new();
        if m.last_sent.is_none()
            || next.config.slot_s != pair.config.slot_s
            || (pair.verified && !next.verified)
            || !(next.verified || next.config.allow_unverified)
            || !next.window_ok(now)
        {
            no.push(Error::InvalidConfig);
        }
        if m.used_up || now > pair.end() {
            no.push(Error::Expired);
            stats.used_up_refused += u32::from(m.used_up);
        }
        let before = self.engine.export();
        let key = next.key(self.side);
        let got = match &mut self.engine {
            Engine::Client(c) => c
                .renew(key, next.id, &next.config, now)
                .map(|new| Engine::Client(Box::new(new))),
            Engine::Chains(c) => {
                pet::chains(key, next.id, &next.config, now, Some(&mut c.0)).map(|new| {
                    let key = ServerKey::from_bytes(&c.2.export()).expect("own export");
                    Engine::Chains(Box::new((new.0, new.1, key)))
                })
            }
        };
        let client = matches!(self.engine, Engine::Client(_));
        let Some(engine) = judge("a renewal", got, &no) else {
            assert!(
                before == self.engine.export(),
                "a refused renewal changed the device"
            );
            return None;
        };
        stats.renewals += 1;
        m.used_up = true;
        let start = Step {
            counter: 0,
            spent: true,
        };
        let sticky_slot = now / u64::from(next.config.slot_s);
        Some(Device {
            side: self.side,
            engine,
            model: Model {
                pair: index,
                respond: start,
                ask: start,
                // A time after `now`, from a clock that ran ahead, is cut back to it.
                // A client with a shorter schedule still waits for the end of its old slot, at most one interval.
                last_sent: m.last_sent.map(|t| {
                    let wait = (t + pair.interval()).saturating_sub(next.interval());
                    let wait = if client { wait.min(now) } else { 0 };
                    t.min(now.max(1)).max(wait)
                }),
                sticky_slot: m.sticky_slot.map(|s| s.min(sticky_slot)),
                days: m.days,
                tampered: false,
                used_up: false,
            },
        })
    }
}

/// An open batch of B in the model of the server.
#[derive(Clone, Copy)]
struct Open {
    counter: u64,
    arrived: u64,
    group: Option<u8>,
}

/// The stored state of one direction of a pair and its model.
#[derive(Clone, Default)]
struct Stored {
    bytes: Vec<u8>,
    last: u64,
    revision: u64,
    open: Vec<Open>,
}

impl Stored {
    fn read(&self) -> PetServerState {
        let state = PetServerState::from_bytes(&self.bytes).expect("a stored state");
        assert_eq!(state.last_counter(), self.last);
        assert_eq!(state.revision(), self.revision);
        let open: Vec<_> = self.open.iter().map(|b| b.counter).collect();
        assert_eq!(state.pending(), open);
        state
    }

    /// Handles the request `m` and returns the new state, and the answer to a question. Stores nothing.
    fn handle(
        &self,
        key: &ServerKey,
        days: &Days,
        m: &Message,
        now: u64,
        max_age_s: u32,
    ) -> Option<(Stored, Option<Message>)> {
        let state = self.read();
        let mut no = Vec::new();
        if !days.takes(m.day, now) {
            no.push(Error::Expired);
        }
        let mut next = self.clone();
        next.revision += 1;
        if m.kind == Kind::Respond {
            if m.counter <= self.last {
                no.push(Error::StaleCounter);
            }
            let batch = ResponderBatch::from_bytes(&m.bytes).expect("a batch of a device");
            let new = judge(
                "server_store",
                pet::server_store(key, &state, &batch, now),
                &no,
            )?;
            next.last = m.counter;
            next.open.push(Open {
                counter: m.counter,
                arrived: now,
                group: m.group,
            });
            if next.open.len() > MAX_OPEN {
                next.open.remove(0);
            }
            next.bytes = new.to_bytes().to_vec();
            next.read();
            return Some((next, None));
        }
        let old = |b: &Open| now.saturating_sub(b.arrived) > u64::from(max_age_s);
        let asked = self.open.iter().find(|b| b.counter == m.counter);
        match asked {
            None => no.push(Error::StaleCounter),
            Some(b) if old(b) => no.push(Error::Expired),
            Some(_) => {}
        }
        let batch = InitiatorBatch::from_bytes(&m.bytes).expect("a batch of a device");
        let got = pet::server_eval(key, &state, &batch, now, max_age_s);
        let (answer, new) = judge("server_eval", got, &no)?;
        next.open.retain(|b| b.counter != m.counter && !old(b));
        next.bytes = new.to_bytes().to_vec();
        next.read();
        let b = asked.expect("judged as a success");
        let answer = Message {
            kind: Kind::Answer,
            close: b.group.is_some() && b.group == m.group,
            bytes: answer.as_bytes().to_vec(),
            ..m.clone()
        };
        Some((next, Some(answer)))
    }
}

struct World {
    /// The true time, and how far the clock of each device and of the server is off.
    time: u64,
    offsets: [i64; 3],
    pairs: Vec<Pair>,
    /// Per side the device in use and the last one a renewal used up.
    devices: [[Option<Device>; 2]; 2],
    keys: [(ServerKey, Days); 2],
    /// Per pair one state per direction.
    states: Vec<[Stored; 2]>,
    network: Vec<Message>,
    /// Older exports of the devices and older states of the server.
    backups: Vec<(usize, Vec<u8>, Model)>,
    snapshots: Vec<(usize, usize, Stored)>,
    /// Every batch a device sent as (side, pair, direction, counter) while it ran from one copy of its state.
    sent: HashSet<(usize, usize, usize, u64)>,
    /// Every batch of B the server answered as (pair, direction, counter).
    answered: HashSet<(usize, usize, u64)>,
    /// The device was set back to an older export. Its counters can then repeat.
    restored: [bool; 2],
    stats: Stats,
}

/// Runs the sequence in `data` and panics if a step breaks an invariant.
///
/// The first two bytes pick the settings and the way each device runs its pair. Then three bytes describe one
/// operation each: which one, and two arguments.
pub fn run(data: &[u8]) -> Stats {
    let Some((&[settings, engines], operations)) = data.split_first_chunk::<2>() else {
        return Stats::default();
    };
    let pair = Pair::new(0, settings & 0x7F | engines & 0x80, START);
    let device = |side: usize| Device::new(side, engines >> side & 1 == 0, &pair, START);
    let devices = [[Some(device(0)), None], [Some(device(1)), None]];
    let mut world = World {
        time: START,
        offsets: [0; 3],
        pairs: vec![pair],
        devices,
        keys: [0, 1].map(|side| (server_key(side), Days::new())),
        states: vec![Default::default()],
        network: Vec::new(),
        backups: Vec::new(),
        snapshots: Vec::new(),
        sent: HashSet::new(),
        answered: HashSet::new(),
        restored: [false; 2],
        stats: Stats::default(),
    };
    for &[operation, a, b] in operations.as_chunks::<3>().0.iter().take(MAX_OPS) {
        world.step(operation, a, b);
        for device in world.devices.iter().flatten().flatten() {
            device.check(&world.pairs[device.model.pair]);
        }
    }
    world.stats
}

/// An element of `list` picked by `byte`.
fn pick(len: usize, byte: u8) -> Option<usize> {
    (len > 0).then(|| usize::from(byte) % len)
}

/// Entries of an answer that a hostile server changes: one of them, which can miss every canary, or many.
fn entries(a: u8, b: u8) -> u32 {
    if b & 1 == 0 {
        1 << (b >> 1 & 7)
    } else {
        u32::from(b) << (a >> 5) | u32::from(a >> 5)
    }
}

impl World {
    /// The clock of a device or of [`SERVER`].
    fn now(&self, party: usize) -> u64 {
        self.time.saturating_add_signed(self.offsets[party])
    }

    fn step(&mut self, operation: u8, a: u8, b: u8) {
        let side = usize::from(a & 1);
        // Now and then an operation goes to the device that a renewal used up.
        let old = usize::from(a & 0x0E == 0x0E && self.devices[side][1].is_some());
        match operation % 28 {
            0..=5 => self.slot(a, b),
            6 => self.tick(side, old, place(b)),
            7 => self.single(side, old, a & 0x10 == 0, place(b)),
            8 => self.advance(side, old, a, b),
            // Any index, so the messages arrive in any order.
            9..=11 => {
                if let Some(i) = pick(self.network.len(), a) {
                    let m = self.network.remove(i);
                    self.deliver(&m, b);
                }
            }
            // Delivered and kept: it can come again.
            12 => {
                if let Some(i) = pick(self.network.len(), a) {
                    let m = self.network[i].clone();
                    self.deliver(&m, b);
                }
            }
            13 => {
                if let Some(i) = pick(self.network.len(), a) {
                    self.network.remove(i);
                }
            }
            14 | 15 => self.corrupt(a, b),
            16 | 17 => self.forge(side, old, a, b),
            18 | 19 => self.pass_time(a, b),
            20 => self.offsets[usize::from(a) % 3] = self.offset(b),
            21 => self.offsets = [0; 3],
            22 => self.reimport(side, old, b),
            // Rare: most sequences keep the stronger promise of one batch per counter.
            23 if b & 3 == 3 => self.restore(a),
            23 => self.revive(side, a, b),
            24 | 25 => self.renew(side, old, a, b),
            26 => self.race(a, b),
            _ => self.move_key(side),
        }
    }

    /// Runs `f` on a device.
    fn with<T>(
        &mut self,
        side: usize,
        old: usize,
        f: impl FnOnce(&mut Device, &Pair, u64, &mut Stats) -> T,
    ) -> Option<T> {
        let now = self.now(side);
        let device = self.devices[side][old].as_mut()?;
        let pair = &self.pairs[device.model.pair];
        Some(f(device, pair, now, &mut self.stats))
    }

    /// Records what a device sent. One copy of a device never sends two batches for one counter.
    fn send(&mut self, messages: impl IntoIterator<Item = Message>) -> Vec<Message> {
        let messages: Vec<_> = messages.into_iter().collect();
        for m in &messages {
            let new = self.sent.insert((m.side, m.pair, m.direction, m.counter));
            assert!(
                new || self.restored[m.side],
                "two batches for one counter of one direction"
            );
        }
        messages
    }

    fn post(&mut self, messages: impl IntoIterator<Item = Message>) {
        self.network.extend(messages);
        let excess = self.network.len().saturating_sub(MAX_KEPT);
        self.network.drain(..excess);
    }

    /// One slot of the schedule: both devices send, the server handles everything in order, and both read their
    /// answers. `b` can hold the answers back or change them on the way; with 0 nothing disturbs the slot.
    fn slot(&mut self, a: u8, b: u8) {
        let interval = [0, 1].map(|side| {
            let device = self.devices[side][0].as_ref();
            device.map_or(0, |d| self.pairs[d.model.pair].interval())
        });
        let interval = interval[0].max(interval[1]);
        // The next slot, a little after its start or late in it.
        let late = [7, 7, interval / 2, interval - 1][usize::from(b >> 2 & 3)];
        let start = (self.time / interval)
            .saturating_add(1)
            .saturating_mul(interval);
        self.time = start.saturating_add(late);
        let mut requests = Vec::new();
        for (side, at) in [(0, place(a)), (1, place(a >> 4))] {
            let out = self.with(side, 0, |d, pair, now, stats| d.tick(pair, at, now, stats));
            requests.extend(self.send(out.into_iter().flatten()));
        }
        // Stable: the two batches in which the devices respond arrive first.
        requests.sort_by_key(|m| m.kind == Kind::Ask);
        for m in &requests {
            if let Some(answer) = self.handle(m) {
                match b >> 4 & 7 {
                    6 => {
                        let mask = entries(a, b);
                        self.with(m.side, 0, |d, pair, _, stats| {
                            d.receive_changed(pair, &answer, mask, a, stats);
                        });
                    }
                    7 => {}
                    _ => {
                        self.with(m.side, 0, |d, _, _, stats| d.receive(&answer, stats));
                    }
                }
                if b & 1 == 1 || b >> 4 & 7 == 7 {
                    self.post([answer]);
                }
            }
        }
        // Copies stay on the network and can arrive again later.
        if b & 2 == 2 {
            self.post(requests);
        }
    }

    fn tick(&mut self, side: usize, old: usize, at: Place) {
        let out = self.with(side, old, |d, pair, now, stats| {
            d.tick(pair, at, now, stats)
        });
        let out = self.send(out.into_iter().flatten());
        self.post(out);
    }

    /// One batch of a device that runs its chains without the client.
    fn single(&mut self, side: usize, old: usize, respond: bool, at: Place) {
        let out = self.with(side, old, |d, pair, now, stats| {
            if respond {
                d.respond(pair, at, now, stats)
            } else {
                d.ask(pair, at, now, stats)
            }
        });
        let out = self.send(out.flatten());
        self.post(out);
    }

    /// Moves a chain without the client: to the counter of a batch the server holds, or to any other one.
    fn advance(&mut self, side: usize, old: usize, a: u8, b: u8) {
        let respond = a & 0x10 == 0;
        let Some(device) = &self.devices[side][old] else {
            return;
        };
        let m = &device.model;
        let step = if respond { m.respond } else { m.ask };
        let direction = self.pairs[m.pair].responds_in(side) ^ usize::from(!respond);
        let open = &self.states[m.pair][direction].open;
        let to = match b >> 5 {
            0..=3 => match pick(open.len(), b) {
                Some(i) => open[i].counter,
                None => step.counter + 1,
            },
            4 => step.counter + u64::from(b & 31),
            5 => step.counter.saturating_sub(u64::from(b & 31)),
            6 => step.counter + (1 << 20) + 1 + u64::from(b & 31),
            _ => u64::MAX - u64::from(b & 1),
        };
        self.with(side, old, |d, _, _, _| d.advance(respond, to));
    }

    /// Hands a message to the server or to a device.
    fn deliver(&mut self, m: &Message, b: u8) {
        if m.kind == Kind::Answer {
            // To the device in use, to the used-up one, or to the other side.
            let side = m.side ^ usize::from(b & 0x0F == 0x0F);
            let old = usize::from(b & 0x30 == 0x30);
            self.with(side, old, |d, _, _, stats| d.receive(m, stats));
        } else if b & 0x1F == 0x1F {
            self.refuse(m, &m.bytes, 1 - m.side);
        } else if let Some(answer) = self.handle(m) {
            self.post([answer]);
        }
    }

    /// The largest age of a batch of B: twice the slot of the client, the smallest value the documents allow.
    fn max_age_s(&self, m: &Message) -> u32 {
        2 * self.pairs[m.pair].config.min_interval_s
    }

    /// The server reads its state, computes, stores the new state and then gives the answer.
    fn handle(&mut self, m: &Message) -> Option<Message> {
        let (now, max_age_s) = (self.now(SERVER), self.max_age_s(m));
        let (key, days) = &mut self.keys[m.side];
        days.advance(key, now, GRACE_S);
        let stored = &mut self.states[m.pair][m.direction];
        let (next, answer) = stored.handle(key, days, m, now, max_age_s)?;
        *stored = next;
        self.snapshots.push((
            m.pair,
            m.direction,
            self.states[m.pair][m.direction].clone(),
        ));
        if self.snapshots.len() > MAX_KEPT {
            self.snapshots.remove(0);
        }
        if answer.is_some() {
            assert!(
                self.answered.insert((m.pair, m.direction, m.counter)),
                "two answers to one batch"
            );
        }
        answer
    }

    /// A request that is not the one its sender made: the server refuses it with the key of `account`.
    fn refuse(&mut self, m: &Message, bytes: &[u8], account: usize) {
        let (now, max_age_s) = (self.now(SERVER), self.max_age_s(m));
        let (key, days) = &mut self.keys[account];
        days.advance(key, now, GRACE_S);
        let state = self.states[m.pair][m.direction].read();
        let taken = if m.kind == Kind::Respond {
            ResponderBatch::from_bytes(bytes)
                .and_then(|b| pet::server_store(key, &state, &b, now))
                .is_ok()
        } else {
            InitiatorBatch::from_bytes(bytes)
                .and_then(|a| pet::server_eval(key, &state, &a, now, max_age_s))
                .is_ok()
        };
        assert!(!taken, "the server took a forged request");
        self.stats.forged_requests += 1;
    }

    /// A message that changes on its way.
    fn corrupt(&mut self, a: u8, b: u8) {
        let Some(i) = pick(self.network.len(), a) else {
            return;
        };
        let m = self.network[i].clone();
        if m.kind == Kind::Answer {
            let mask = entries(a, b);
            self.with(m.side, 0, |d, pair, _, stats| {
                d.receive_changed(pair, &m, mask, b, stats);
            });
        } else {
            let mut bytes = m.bytes.clone();
            let bit = (usize::from(b) * 131 + usize::from(a)) % (8 * bytes.len());
            bytes[bit / 8] ^= 1 << (bit % 8);
            self.refuse(&m, &bytes, m.side);
        }
    }

    /// An answer a hostile server made up, with the header it likes.
    fn forge(&mut self, side: usize, old: usize, a: u8, b: u8) {
        let Some(device) = &self.devices[side][old] else {
            return;
        };
        let asked = device.model.ask;
        let pair = &self.pairs[device.model.pair];
        let counter = match b & 7 {
            0 | 1 => 0,
            2 | 3 => asked.counter,
            4 => asked.counter + 1,
            5 => asked.counter.saturating_sub(1),
            6 => asked.counter + u64::from(a),
            _ => u64::MAX,
        };
        let direction = pair.responds_in(side) ^ 1 ^ usize::from(b & 0x38 == 0x38);
        let n = pair.entries() + usize::from(b & 0x38 == 0x30);
        let mut bytes = vec![VERSION, TYPE_ANSWER];
        bytes.extend(pair.id);
        bytes.push(direction as u8);
        bytes.extend(counter.to_be_bytes());
        bytes.push(n as u8);
        bytes.extend((0..n).flat_map(|i| [0, a, b, i as u8, a ^ b]));
        let answer = ServerBatch::from_bytes(&bytes).expect("the documented format");
        let m = Message {
            kind: Kind::Answer,
            // Another direction or number of entries is refused like the answer of another pair.
            side: side ^ usize::from(b & 0x38 >= 0x30),
            pair: device.model.pair,
            direction,
            counter,
            day: 0,
            group: None,
            close: false,
            bytes,
        };
        self.with(side, old, |d, _, _, stats| {
            if d.refuses(&m).is_some() {
                d.receive(&m, stats);
            } else {
                d.stop(&answer, stats);
            }
        });
    }

    /// The true time goes on.
    fn pass_time(&mut self, a: u8, b: u8) {
        let Some(device) = &self.devices[usize::from(a & 1)][0] else {
            return;
        };
        let pair = &self.pairs[device.model.pair];
        let midnight = (self.time / DAY_S).saturating_add(1).saturating_mul(DAY_S);
        let to = match b % 12 {
            0 => self.time.saturating_add(u64::from(a)),
            1 => self.time.saturating_add(pair.interval() - 1),
            2 => self.time.saturating_add(pair.interval()),
            3 => self
                .time
                .saturating_add(pair.interval() * u64::from(a % 40)),
            // Around the change of the day keys.
            4 => midnight.saturating_sub(1 + u64::from(a)),
            5 => midnight.saturating_sub(300),
            6 => midnight,
            7 => midnight.saturating_add(u64::from(GRACE_S) - 1),
            8 => midnight.saturating_add(u64::from(GRACE_S)),
            // Around the end of the chains.
            9 => pair.end(),
            10 => pair.end().saturating_add(1),
            _ => self.time.saturating_add(u64::from(a) * 3600),
        };
        // Time only goes forward. The clocks of the parties can go back, see `offset`.
        self.time = self.time.max(to);
    }

    /// How far a clock is off.
    fn offset(&self, b: u8) -> i64 {
        let day = DAY_S as i64;
        match b % 16 {
            0 => 1,
            1 => -1,
            2 => 299,
            3 => -299,
            4 => 300,
            5 => -300,
            6 => 3600,
            7 => -3600,
            8 => day,
            9 => -day,
            10 => 19 * day,
            11 => -19 * day,
            12 => -500 * day,
            13 => 500 * day,
            // A clock that starts at 1970, or that runs into the largest value.
            14 => i64::from(b >> 4) - self.time as i64,
            _ => i64::MAX,
        }
    }

    /// The device stops and goes on from its stored export. Some exports are kept as a backup.
    fn reimport(&mut self, side: usize, old: usize, b: u8) {
        let backup = self.with(side, old, |d, _, _, _| {
            let export = d.engine.export();
            if let Some(engine) = d.engine.import(&export, d.model.used_up) {
                d.engine = engine;
            }
            (side, export, d.model)
        });
        if old == 0 && b & 1 == 1 {
            self.backups.extend(backup);
            if self.backups.len() > MAX_KEPT {
                self.backups.remove(0);
            }
        }
    }

    /// A device goes on from an older export, which the documents forbid. The library cannot see it, so the
    /// counters of the device repeat. The server must still take each of them once.
    fn restore(&mut self, a: u8) {
        let Some(i) = pick(self.backups.len(), a) else {
            return;
        };
        let (side, export, model) = self.backups[i].clone();
        self.with(side, 0, |d, _, _, _| {
            d.engine = d
                .engine
                .import(&export, false)
                .expect("a backup of a device in use");
            d.model = model;
        });
        self.restored[side] = true;
        self.stats.restores += 1;
    }

    /// The clock of a device steps back a little, and the application goes on with the state that a renewal
    /// used up. It gives no batch and no second renewal, whatever the clock shows.
    fn revive(&mut self, side: usize, a: u8, b: u8) {
        let Some(old) = &self.devices[side][1] else {
            return;
        };
        let interval = self.pairs[old.model.pair].interval() as i64;
        let back = [0, 1, interval, i64::from(a) * interval][usize::from(b >> 2 & 3)];
        let offset = self.offsets[side];
        self.offsets[side] = offset.saturating_sub(back);
        self.tick(side, 1, place(b >> 4));
        self.renew(side, 1, a, a);
        self.offsets[side] = offset;
    }

    /// A new key exchange and the renewal of one device. The other device follows with the same exchange later.
    fn renew(&mut self, side: usize, old: usize, a: u8, b: u8) {
        let now = self.now(side);
        let Some(mut device) = self.devices[side][old].take() else {
            return;
        };
        let latest = self.pairs.len() - 1;
        let fresh = device.model.pair == latest || a & 0x70 == 0x70;
        if fresh {
            self.pairs.push(Pair::new(latest + 1, b, now));
            self.states.push(Default::default());
        }
        let index = self.pairs.len() - 1;
        let (pair, next) = (&self.pairs[device.model.pair], &self.pairs[index]);
        let renewed = device.renew(pair, next, index, now, &mut self.stats);
        if renewed.is_none() && fresh {
            self.pairs.pop();
            self.states.pop();
        }
        if let Some(renewed) = renewed {
            // A used-up device never gives a second successor, so this is the device in use.
            assert_eq!(old, 0);
            self.devices[side] = [Some(renewed), Some(device)];
        } else {
            self.devices[side][old] = Some(device);
        }
    }

    /// A request that read an older state: a parallel request, a replica that lags behind or a restored
    /// database. It can get an answer from the library, but its state must not pass the check of the revision.
    fn race(&mut self, a: u8, b: u8) {
        let (Some(i), Some(j)) = (pick(self.snapshots.len(), a), pick(self.network.len(), b))
        else {
            return;
        };
        let (pair, direction, snapshot) = &self.snapshots[i];
        let m = &self.network[j];
        if m.kind == Kind::Answer || (m.pair, m.direction) != (*pair, *direction) {
            return;
        }
        let (now, max_age_s) = (self.now(SERVER), self.max_age_s(m));
        let (key, days) = &mut self.keys[m.side];
        days.advance(key, now, GRACE_S);
        let stored = &self.states[*pair][*direction];
        assert_eq!(
            snapshot.revision == stored.revision,
            snapshot.bytes == stored.bytes,
            "a revision names one state"
        );
        if snapshot.handle(key, days, m, now, max_age_s).is_some()
            && snapshot.revision != stored.revision
        {
            self.stats.lost_races += 1;
        }
    }

    /// The daily run of the server over its keys, with a restart.
    fn move_key(&mut self, side: usize) {
        let now = self.now(SERVER);
        let (key, days) = &mut self.keys[side];
        days.advance(key, now, GRACE_S);
        let export = key.export();
        *key = ServerKey::from_bytes(&export).expect("own export");
        assert!(key.export() == export, "an import changed the server key");
    }
}
