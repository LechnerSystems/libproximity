// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A client that runs both directions of one pair on a fixed schedule (RFC 0001, 2.11).
//!
//! [`Client`] owns the chain in which this device responds, the chain in which it asks, and its
//! [`ServerKey`]. Time is cut into slots of `min_interval_s` seconds of the chains, aligned to Unix time. In
//! every slot the client sends exactly one [`ResponderBatch`] and one [`InitiatorBatch`] of fixed sizes,
//! whether or not there is a position, whether or not it changed, and whatever the last answer was. Without a
//! position B sends random values that match nothing and A a batch of padding only.
//!
//! The counter of a run follows from the slot: in slot `t` the client responds at counter
//! `t - t0 + 2` and asks at `t - t0 + 1`, the counter at which the peer responded in the slot before. `t0` is
//! the slot of `not_after_unix_s - MAX_CHAIN_LIFETIME_S`. Both values enter the first chain key, so two
//! devices with different ones never match: where their counters meet, the canaries fail with
//! `RunTampered`; where they do not, the server finds no batch at the asked counter and gives no answer. A
//! missed slot never shifts the counters of the two devices against each other. The server answers a batch
//! of A only while the matching batch of B is pending, so its `max_age_s` must be at least
//! `2 · min_interval_s`.
//!
//! The client keeps the time of the last batch as the start of its slot, so a late tick does not delay the
//! next one: the next tick is due at the start of the following slot ([`Client::next_tick_unix_s`]). A
//! slot gives at most one tick, and a tick pushed past the end of its slot skips that slot. After a renewal
//! with a shorter schedule the first tick is due at the end of the old slot instead ([`Client::renew`]).
//!
//! # Export
//!
//! [`Client::export`] gives version `0x05`, type `0x18`, the [`ChainKey`] export of the chain in which the
//! device responds and that of the chain in which it asks ([`ChainKey::LEN`] bytes each), then the
//! [`ServerKey`] export: 309 or 349 bytes. Older versions are no longer read.
//!
//! # Reacting to a match
//!
//! [`Client::process`] hands the result to a callback and to nothing else. Whatever the application does
//! with it must not be visible to the server or the network: the batches already have the same size and
//! timing in every case, and the application can undo that in one line.
//!
//! Correct: the result stays on the device. A local notification, and nothing else.
//!
//! ```ignore
//! client.process(&answer, |close| {
//!     if close {
//!         notify_locally("A friend is nearby");
//!     }
//! })?;
//! ```
//!
//! Incorrect: a request that only a match sends. The server, and anyone who watches the connection, learns
//! the result from the request alone, and with it that the two people are close.
//!
//! ```ignore
//! client.process(&answer, |close| {
//!     if close {
//!         api.post("/nearby", &friend_id); // reveals every match to the server
//!     }
//! })?;
//! ```
//!
//! The same holds for anything that depends on the result: fetching a profile picture, a log line that
//! leaves the device, a change of the next upload time.

use super::server_key::ServerKey;
use super::{
    ChainKey, InitiatorBatch, MAX_CHAIN_LIFETIME_S, PetConfig, ResponderBatch, ServerBatch, finish,
    initiator_batch_with_overflow, responder_batch,
};
use crate::Error;
use crate::grid::LatLng;
use crate::pairing::{PairId, PairKey};
use crate::wire::Reader;
use zeroize::Zeroizing;

/// Format version of an exported [`Client`].
const CLIENT_VERSION: u8 = 0x05;
/// Type byte of an exported [`Client`].
const TYPE_CLIENT: u8 = 0x18;

/// The messages of one slot. Every slot gives exactly these two, of the same sizes.
#[derive(Debug)]
pub struct Outgoing {
    /// The batch in which this device responds, for the run of this slot.
    pub responder: ResponderBatch,
    /// The batch in which this device asks, for the run the peer responded to in the slot before.
    pub initiator: InitiatorBatch,
    /// The position had more candidate cells than `K`, so `initiator` holds padding only and this run cannot
    /// match. Send the batches anyway: a missing batch would show the server where the device is. The
    /// library's tests have never found such a position.
    pub candidates_dropped: bool,
}

/// Both chains of one pair and the device's server key, driven by a fixed schedule. Erased when dropped.
pub struct Client {
    /// The chain in which this device responds (B).
    respond: ChainKey,
    /// The chain in which this device asks (A).
    ask: ChainKey,
    key: ServerKey,
}

impl core::fmt::Debug for Client {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Client(schedule {} s)", self.respond.min_interval_s)
    }
}

/// A copy of a chain, so a slot can fail without changing the stored chains.
fn copy(chain: &ChainKey) -> Result<ChainKey, Error> {
    ChainKey::from_bytes(&chain.export())
}

impl Client {
    /// Takes the two chains of [`super::chains`], in the order it returns them, and the device's server key.
    /// The slots are `min_interval_s` of the chains long.
    ///
    /// Fails with `InvalidConfig` if the chains do not belong to the same pair and settings, or if the first
    /// is not the chain in which this side responds and the second the one in which it asks.
    pub fn new(chains: (ChainKey, ChainKey), key: ServerKey) -> Result<Client, Error> {
        Client::checked(chains.0, chains.1, key)
    }

    fn checked(respond: ChainKey, ask: ChainKey, key: ServerKey) -> Result<Client, Error> {
        let settings = |c: &ChainKey| {
            (
                c.pair_id,
                c.side_m,
                c.radius_m,
                c.margin_m,
                c.slot_s,
                c.k,
                c.c,
                c.not_after,
                c.min_interval_s,
            )
        };
        let same_pair = settings(&respond) == settings(&ask)
            && respond.direction != ask.direction
            // Swapped chains would ask in the peer's direction with the peer's masks.
            && respond.responds
            && !ask.responds;
        // `min_interval_s` is at least 300 s (`pet::chains` and `ChainKey::from_bytes` check it), so a chain's
        // lifetime holds far fewer slots than one step of a chain may skip.
        if !same_pair {
            return Err(Error::InvalidConfig);
        }
        Ok(Client { respond, ask, key })
    }

    /// The slot length in seconds.
    fn schedule(&self) -> u64 {
        u64::from(self.respond.min_interval_s)
    }

    /// The client of the pair after a new key exchange: [`super::chains`] with the new pair key and the chain
    /// in which this client responds as `previous`, and this client's server key. The new client keeps the
    /// sticky cell and the time of the last batch, so its schedule goes on without a gap or an extra batch. With
    /// a shorter `min_interval_s` it first waits for the end of the slot of the last batch, at most one new
    /// interval from now.
    /// `k_ab` must come from a new key exchange with the same peer; the library cannot check that (see
    /// [`super::chains`]).
    ///
    /// On success this client is used up: its responding chain ends and every later [`Client::tick`] fails with
    /// `Expired`, also after the clock went back. Drop it and delete its stored export. On an error it stays as it
    /// was. Fails with the errors of [`super::chains`], among them `InvalidConfig` for a client that never
    /// sent a batch (start the new one with [`Client::new`] then) or for another `side_m` or `slot_s`,
    /// `InvalidConfig` for an unverified `k_ab` after a verified one, and `Expired` for a client after its end: one that was renewed already or whose chains ended. Renew before
    /// the end to keep the sticky cell.
    pub fn renew(
        &mut self,
        k_ab: PairKey,
        pair_id: PairId,
        config: &PetConfig,
        now_unix_s: u64,
    ) -> Result<Client, Error> {
        // Copied first: nothing may fail after `chains` has used up the old chain.
        let key = ServerKey::from_bytes(&self.key.export())?;
        let slot_end = self.next_tick_unix_s();
        let (mut respond, ask) =
            super::chains(k_ab, pair_id, config, now_unix_s, Some(&mut self.respond))?;
        // Under a shorter schedule the first tick waits for the end of the old slot, or one interval from now, so
        // each slot of the sticky rule holds at most one batch.
        let earliest = slot_end.saturating_sub(u64::from(config.min_interval_s));
        respond.last_sent = respond.last_sent.max(earliest.min(now_unix_s));
        Ok(Client { respond, ask, key })
    }

    /// `true` once a canary failed. The client then refuses every slot with `RunTampered`.
    pub fn tampered(&self) -> bool {
        self.respond.tampered || self.ask.tampered
    }

    /// Earliest Unix time at which [`Client::tick`] gives the batches of the next slot: the start of the slot
    /// after the last batch, or after a renewal with a shorter schedule the time [`Client::renew`] names. A tick
    /// that waits past the end of that slot skips it.
    pub fn next_tick_unix_s(&self) -> u64 {
        self.respond.last_sent.saturating_add(self.schedule())
    }

    /// The batches of the slot of `now_unix_s`. `p` is the own position, `None` without one; the batches have
    /// the same sizes either way. Send both, every slot, whatever the position and the last result.
    ///
    /// The call is all or nothing: on an error the client stays as it was. Store [`Client::export`] before
    /// the batches are sent, so a restart cannot give the same counters twice.
    ///
    /// Fails with `RunTampered` once a canary failed, with `Expired` after the end of the chains or a renewal,
    /// also within the slot of the last batch, with `TooSoon` before [`Client::next_tick_unix_s`] (also for a second call in
    /// the same slot and for a clock that went back), and with the errors of [`responder_batch`] and
    /// [`initiator_batch`](super::initiator_batch) for an invalid position.
    pub fn tick(&mut self, p: Option<LatLng>, now_unix_s: u64) -> Result<Outgoing, Error> {
        if self.tampered() {
            return Err(Error::RunTampered);
        }
        // Before the counter: a renewal moves the end back, and the walk to the slot would take thousands of
        // steps.
        if self.respond.ended(now_unix_s) {
            return Err(Error::Expired);
        }
        let s = self.schedule();
        let slot = now_unix_s / s;
        if slot <= self.respond.last_sent / s {
            return Err(Error::TooSoon);
        }
        let first_slot = self.respond.not_after.saturating_sub(MAX_CHAIN_LIFETIME_S) / s;
        let counter = slot
            .checked_sub(first_slot)
            .and_then(|d| d.checked_add(2))
            .ok_or(Error::TooSoon)?;
        // Work on copies and keep them only if both batches succeed, so a failed slot changes nothing.
        let (mut respond, mut ask) = (copy(&self.respond)?, copy(&self.ask)?);
        let mut key = ServerKey::from_bytes(&self.key.export())?;
        key.advance(now_unix_s, 0)?;
        respond.advance(counter)?;
        let responder = responder_batch(&mut respond, &key, p, now_unix_s)?;
        // The time of the last batch is kept as the start of its slot. The exact second would let a late tick
        // delay every later one and give the server a lasting offset by which it recognises the device.
        respond.last_sent = slot * s;
        ask.advance(counter - 1)?;
        let (initiator, candidates_dropped) =
            initiator_batch_with_overflow(&mut ask, &key, p, now_unix_s)?;
        (self.respond, self.ask, self.key) = (respond, ask, key);
        Ok(Outgoing {
            responder,
            initiator,
            candidates_dropped,
        })
    }

    /// Reads the server's answer to the own [`InitiatorBatch`] completely, then hands the result to
    /// `on_result` and to nothing else. `on_result` runs only on success, once. See the module documentation
    /// for what it may do.
    ///
    /// Fails with `RunTampered` if a canary failed: the client stops and refuses every later slot, also
    /// after an export and import. The devices then need a new key exchange. An answer for an earlier slot
    /// gives `StaleCounter` and one for another pair `Malformed`; the client goes on then.
    pub fn process(&mut self, m: &ServerBatch, on_result: impl FnOnce(bool)) -> Result<(), Error> {
        let close = finish(&mut self.ask, m)?;
        on_result(close);
        Ok(())
    }

    /// Explicit export for the device's key store: version `0x05`, type `0x18`, the chain in which the device
    /// responds and the one in which it asks ([`ChainKey::LEN`] bytes each), then the export of the server
    /// key. 309 or 349 bytes.
    ///
    /// It holds keys and the last cell of the device, which is location data. Store it like a key, on the
    /// device only and excluded from backups.
    pub fn export(&self) -> Zeroizing<Vec<u8>> {
        // Sized up front, so no reallocation leaves key bytes behind.
        let mut out = Zeroizing::new(Vec::with_capacity(
            2 + 2 * ChainKey::LEN + ServerKey::MAX_LEN,
        ));
        out.extend([CLIENT_VERSION, TYPE_CLIENT]);
        out.extend(&self.respond.export()[..]);
        out.extend(&self.ask.export()[..]);
        out.extend(&self.key.export()[..]);
        out
    }

    /// Reads an exported client. Only format version 5 is accepted. The checks of [`Client::new`] apply.
    pub fn from_bytes(bytes: &[u8]) -> Result<Client, Error> {
        let mut r = Reader::header_of_version(bytes, CLIENT_VERSION, None, TYPE_CLIENT)?;
        let respond = ChainKey::from_bytes(r.take(ChainKey::LEN)?)?;
        let ask = ChainKey::from_bytes(r.take(ChainKey::LEN)?)?;
        let key = ServerKey::from_bytes(r.rest)?;
        Client::checked(respond, ask, key).map_err(|_| Error::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::ake::Purpose;
    use super::super::{
        Batch, PairKey, PetConfig, PetServerState, SERVER, add, chains, server_eval, server_store,
    };
    use super::*;

    const PAIR: [u8; 16] = [3; 16];
    /// A clock in the middle of a UTC day, so the slots of a test stay on one day.
    const AT: u64 = 1_700_000_000;
    const DAY: u32 = 19_675;
    const SCHEDULE: u32 = 300;
    const CONFIG: PetConfig = PetConfig {
        side_m: 4000,
        radius_m: 1000,
        margin_m: 500,
        slot_s: SCHEDULE,
        canaries: 4,
        not_after_unix_s: AT + 86_400,
        min_interval_s: SCHEDULE,
        allow_unverified: true,
    };
    const VIENNA: LatLng = LatLng {
        lat: 48.2082,
        lng: 16.3738,
    };
    const GRAZ: LatLng = LatLng {
        lat: 47.0707,
        lng: 15.4395,
    };

    /// The server key a device and the server share.
    fn server_key(seed: u8) -> ServerKey {
        ServerKey::new(
            PairKey::from_exchange(
                Zeroizing::new([seed; 32]),
                Purpose::Server,
                false,
                true,
                [0x5a; 48],
            ),
            DAY,
        )
        .unwrap()
    }

    /// The two devices of a pair: `x` started the exchange, `y` responded.
    fn pair() -> (Client, Client) {
        let chains = |drew| {
            chains(
                PairKey::from_channel([0x11; 32], drew),
                PAIR,
                &CONFIG,
                AT,
                None,
            )
            .unwrap()
        };
        (
            Client::new(chains(true), server_key(0x44)).unwrap(),
            Client::new(chains(false), server_key(0x22)).unwrap(),
        )
    }

    /// Time of slot `i` of a test, a little after the slot starts.
    fn slot_time(i: u64) -> u64 {
        (AT / u64::from(SCHEDULE) + 1 + i) * u64::from(SCHEDULE) + 7
    }

    /// Type byte, length and counter of a message.
    type Shape = (u8, usize, u64);

    /// The server between the two devices, with one state per direction.
    struct Server {
        states: [PetServerState; 2],
        keys: [ServerKey; 2],
    }

    impl Server {
        fn new() -> Server {
            Server {
                states: Default::default(),
                keys: [server_key(0x44), server_key(0x22)],
            }
        }

        /// Stores B's batch from device `from` (0 for x, 1 for y).
        fn store(&mut self, from: usize, out: &Outgoing, at: u64) {
            let b = &out.responder;
            let d = usize::from(b.direction());
            self.states[d] = server_store(&self.keys[from], &self.states[d], b, at).unwrap();
        }

        /// Answers A's batch from device `from`, if B's run is pending.
        fn answer(&mut self, from: usize, out: &Outgoing, at: u64) -> Option<ServerBatch> {
            let a = &out.initiator;
            let d = usize::from(a.direction());
            let (answer, state) =
                server_eval(&self.keys[from], &self.states[d], a, at, 2 * SCHEDULE).ok()?;
            self.states[d] = state;
            Some(answer)
        }
    }

    /// Runs `slots` slots with the positions of x and y. Returns the shapes of everything x and y sent and
    /// the results x received.
    fn run(x_at: Option<LatLng>, y_at: Option<LatLng>, slots: u64) -> (Vec<Shape>, Vec<bool>) {
        let (mut x, mut y) = pair();
        let mut server = Server::new();
        let (mut shapes, mut results) = (Vec::new(), Vec::new());
        for i in 0..slots {
            let now = slot_time(i);
            let (from_x, from_y) = (x.tick(x_at, now).unwrap(), y.tick(y_at, now).unwrap());
            for out in [&from_x, &from_y] {
                shapes.push(shape(out.responder.as_bytes(), out.responder.counter()));
                shapes.push(shape(out.initiator.as_bytes(), out.initiator.counter()));
            }
            server.store(0, &from_x, now);
            server.store(1, &from_y, now);
            if let Some(answer) = server.answer(0, &from_x, now + 1) {
                x.process(&answer, |close| results.push(close)).unwrap();
            }
            if let Some(answer) = server.answer(1, &from_y, now + 1) {
                y.process(&answer, |_| ()).unwrap();
            }
        }
        (shapes, results)
    }

    fn shape(bytes: &[u8], counter: u64) -> Shape {
        (bytes[1], bytes.len(), counter)
    }

    #[test]
    fn every_case_sends_the_same_messages() {
        let cases = [
            (Some(VIENNA), Some(VIENNA)), // match
            (Some(VIENNA), Some(GRAZ)),   // no match
            (Some(GRAZ), None),           // y without a position
            (None, None),                 // neither has one
        ];
        let runs: Vec<_> = cases.iter().map(|&(x, y)| run(x, y, 4)).collect();
        for (shapes, _) in &runs[1..] {
            assert_eq!(shapes, &runs[0].0);
        }
        // Types and sizes for n = K + C = 8: B 80 + 5n, A 64 + 5n.
        assert_eq!((runs[0].0[0].0, runs[0].0[0].1), (0x12, 120));
        assert_eq!((runs[0].0[1].0, runs[0].0[1].1), (0x13, 104));
        // The first slot has no run of the peer to ask about, every later one gives an answer.
        assert_eq!(runs[0].1, [true, true, true]);
        for (_, results) in &runs[1..] {
            assert_eq!(results, &[false, false, false]);
        }
    }

    /// Two devices whose `not_after_unix_s` differ. Their keys differ, and their counters differ by the slots
    /// between the two ends. If the counter of A meets a pending batch of B, the canaries fail; otherwise the
    /// server finds no batch at A's counter and never answers.
    #[test]
    fn devices_with_other_settings_never_match() {
        let s = u64::from(SCHEDULE);
        for (shift, expected) in [(-1i64, Error::RunTampered), (10, Error::StaleCounter)] {
            let other = PetConfig {
                not_after_unix_s: CONFIG
                    .not_after_unix_s
                    .saturating_add_signed(shift * s as i64),
                ..CONFIG
            };
            let start = |c: &PetConfig, drew| {
                chains(PairKey::from_channel([0x11; 32], drew), PAIR, c, AT, None).unwrap()
            };
            let mut x = Client::new(start(&CONFIG, true), server_key(0x44)).unwrap();
            let mut y = Client::new(start(&other, false), server_key(0x22)).unwrap();
            let mut server = Server::new();
            let mut seen = Vec::new();
            for i in 0..3 {
                if y.tampered() {
                    break;
                }
                let now = slot_time(i);
                let (from_x, from_y) = (x.tick(None, now).unwrap(), y.tick(None, now).unwrap());
                server.store(0, &from_x, now);
                server.store(1, &from_y, now);
                // y asks in direction 0, about x's batches.
                let asked = server_eval(
                    &server.keys[1],
                    &server.states[0],
                    &from_y.initiator,
                    now + 1,
                    2 * SCHEDULE,
                );
                seen.push(match asked {
                    Ok((answer, state)) => {
                        server.states[0] = state;
                        y.process(&answer, |_| ()).unwrap_err()
                    }
                    Err(e) => e,
                });
            }
            assert!(
                !seen.is_empty() && seen.iter().all(|&e| e == expected),
                "{shift}: {seen:?}"
            );
        }
    }

    #[test]
    fn a_second_call_in_a_slot_is_refused() {
        let (mut x, _) = pair();
        let now = slot_time(0);
        x.tick(Some(VIENNA), now).unwrap();
        let before = x.export();
        assert_eq!(x.tick(Some(VIENNA), now + 1).unwrap_err(), Error::TooSoon);
        assert_eq!(x.tick(None, now - 10).unwrap_err(), Error::TooSoon);
        assert_eq!(x.export(), before);
        // The next tick is due at the start of the next slot, whatever the offset of the last one.
        assert_eq!(x.next_tick_unix_s(), slot_time(1) - 7);
        assert_eq!(x.tick(None, slot_time(1) - 8).unwrap_err(), Error::TooSoon);
        assert_eq!(x.export(), before);
        // An invalid position changes nothing either.
        let nowhere = LatLng {
            lat: f64::NAN,
            lng: 0.0,
        };
        assert!(x.tick(Some(nowhere), slot_time(1)).is_err());
        assert_eq!(x.export(), before);
        assert!(x.tick(None, slot_time(1)).is_ok());
    }

    /// A tick late in its slot does not delay the next one: the time of the last batch is its slot, not its
    /// second, so the server sees no lasting offset of the device.
    #[test]
    fn a_late_tick_leaves_no_offset() {
        let (mut x, _) = pair();
        let late = slot_time(0) + u64::from(SCHEDULE) - 20;
        x.tick(Some(VIENNA), late).unwrap();
        let next = slot_time(1) - 7;
        assert_eq!(x.next_tick_unix_s(), next);
        assert!(x.tick(Some(VIENNA), next).is_ok());
        assert_eq!(x.respond.last_sent, next);
    }

    /// A new key exchange renews the client. The new one keeps the time of the last batch and the sticky
    /// cell and goes on with the schedule; the old one is used up and gives no batch any more.
    #[test]
    fn a_renewed_client_keeps_the_schedule_and_uses_up_the_old_one() {
        let (mut x, _) = pair();
        let fresh = || PairKey::from_channel([0x12; 32], true);
        // A client that never sent a batch carries nothing over.
        let before = x.export();
        assert_eq!(
            x.renew(fresh(), PAIR, &CONFIG, slot_time(0)).unwrap_err(),
            Error::InvalidConfig
        );
        assert_eq!(x.export(), before);
        x.tick(Some(VIENNA), slot_time(0)).unwrap();
        let cell = x.respond.last_cell;
        assert!(cell.is_some());
        // Another side length would drop the cell: refused, and the old client stays as it was.
        let before = x.export();
        let other = PetConfig {
            side_m: 2000,
            ..CONFIG
        };
        assert_eq!(
            x.renew(fresh(), PAIR, &other, slot_time(0) + 10)
                .unwrap_err(),
            Error::InvalidConfig
        );
        assert_eq!(x.export(), before);

        let mut renewed = x.renew(fresh(), PAIR, &CONFIG, slot_time(0) + 10).unwrap();
        assert_eq!(renewed.respond.last_sent, x.respond.last_sent);
        assert_eq!(renewed.respond.last_cell, cell);
        assert_eq!(renewed.next_tick_unix_s(), slot_time(1) - 7);
        assert_eq!(
            renewed.tick(None, slot_time(0) + 20).unwrap_err(),
            Error::TooSoon
        );
        assert!(renewed.tick(Some(VIENNA), slot_time(1)).is_ok());
        // The old client ends with the renewal, before it would walk its chain to the slot. The end comes
        // first, as in `responder_batch`, also within the slot of its last batch.
        assert_eq!(x.tick(None, slot_time(0) + 20).unwrap_err(), Error::Expired);
        assert_eq!(x.tick(None, slot_time(1)).unwrap_err(), Error::Expired);
        // It renews no more either: a second client from it would run a second schedule.
        let before = x.export();
        assert_eq!(
            x.renew(fresh(), PAIR, &CONFIG, slot_time(1) + 10)
                .unwrap_err(),
            Error::Expired
        );
        assert_eq!(x.export(), before);
    }

    /// A clock that steps back behind the renewal does not bring the old client back: the peer would get a
    /// second budget from it.
    #[test]
    fn a_renewed_client_stays_used_up_when_the_clock_goes_back() {
        let (mut x, _) = pair();
        let fresh = || PairKey::from_channel([0x12; 32], true);
        x.tick(Some(VIENNA), slot_time(0)).unwrap();
        let now = slot_time(5);
        let mut renewed = x.renew(fresh(), PAIR, &CONFIG, now).unwrap();
        for back in [1, u64::from(SCHEDULE)] {
            assert_eq!(
                x.tick(Some(VIENNA), now - back).unwrap_err(),
                Error::Expired
            );
            assert_eq!(
                x.renew(fresh(), PAIR, &CONFIG, now - back).unwrap_err(),
                Error::Expired
            );
        }
        assert!(renewed.tick(Some(VIENNA), now - 1).is_ok());
    }

    /// The end of a used-up chain is 0. It is over at the time 0 too, where a device without a clock starts.
    #[test]
    fn a_renewed_client_stays_used_up_at_the_time_0() {
        let (mut x, _) = pair();
        let fresh = || PairKey::from_channel([0x12; 32], true);
        x.tick(Some(VIENNA), slot_time(0)).unwrap();
        x.renew(fresh(), PAIR, &CONFIG, slot_time(1)).unwrap();
        let config = PetConfig {
            not_after_unix_s: 86_400,
            ..CONFIG
        };
        assert_eq!(x.tick(None, 0).unwrap_err(), Error::Expired);
        assert_eq!(
            x.renew(fresh(), PAIR, &config, 0).unwrap_err(),
            Error::Expired
        );
    }

    /// A renewal with a shorter schedule waits for the end of the old slot.
    #[test]
    fn a_renewal_with_a_shorter_schedule_waits_for_the_old_slot() {
        let long = PetConfig {
            min_interval_s: 3 * SCHEDULE,
            ..CONFIG
        };
        let key = |byte| PairKey::from_channel([byte; 32], true);
        let first = chains(key(0x11), PAIR, &long, AT, None).unwrap();
        let mut x = Client::new(first, server_key(1)).unwrap();
        // The last second of a slot of 900 s.
        let end = (AT / 900 + 2) * 900;
        x.tick(Some(VIENNA), end - 1).unwrap();
        let mut renewed = x.renew(key(0x12), PAIR, &CONFIG, end - 1).unwrap();
        let early = renewed.tick(Some(GRAZ), end - 1).unwrap_err();
        assert_eq!(early, Error::TooSoon);
        let next = renewed.next_tick_unix_s();
        assert!((end..end + u64::from(SCHEDULE)).contains(&next));
        assert!(renewed.tick(Some(GRAZ), next).is_ok());
    }

    /// Every change of the schedule at a renewal, also between lengths that are no multiple of each other: the
    /// next batch falls into a new slot of the sticky rule, and the wait is at most one new interval.
    #[test]
    fn no_renewal_puts_two_batches_into_one_slot() {
        let config = |slots: u32| PetConfig {
            min_interval_s: slots * SCHEDULE,
            ..CONFIG
        };
        let key = |byte| PairKey::from_channel([byte; 32], true);
        let sticky = u64::from(SCHEDULE);
        let start = AT / (60 * sticky) * 60 * sticky + 60 * sticky;
        for (old, new) in [
            (3, 1),
            (3, 2),
            (5, 2),
            (5, 3),
            (4, 3),
            (2, 3),
            (1, 4),
            (2, 2),
        ] {
            for sent in (start..start + u64::from(old) * sticky).step_by(299) {
                for wait in [0, 1, 299, 300] {
                    let first = chains(key(0x11), PAIR, &config(old), AT, None).unwrap();
                    let mut x = Client::new(first, server_key(1)).unwrap();
                    x.tick(Some(VIENNA), sent).unwrap();
                    let now = sent + wait;
                    let mut renewed = x.renew(key(0x12), PAIR, &config(new), now).unwrap();
                    let next = renewed.next_tick_unix_s();
                    assert!(next <= now + u64::from(new) * sticky, "{old} {new} {sent}");
                    let tick = (now..)
                        .step_by(50)
                        .find(|&t| renewed.tick(Some(VIENNA), t).is_ok())
                        .unwrap();
                    assert!(tick / sticky > sent / sticky, "{old} {new} {sent} {tick}");
                    assert!(tick >= next, "{old} {new} {sent}: {tick} before {next}");
                }
            }
        }
    }

    /// A client that renews at the time 0 still counts as one that sent a batch, so it can renew again.
    #[test]
    fn a_renewal_at_the_time_0_can_be_renewed() {
        let (mut x, _) = pair();
        let config = PetConfig {
            not_after_unix_s: 86_400,
            ..CONFIG
        };
        x.tick(Some(VIENNA), slot_time(0)).unwrap();
        for key in [0x12, 0x13] {
            let k_ab = PairKey::from_channel([key; 32], true);
            x = x.renew(k_ab, PAIR, &config, 0).unwrap();
        }
    }

    /// An answer before the first question is no answer to this client and leaves it usable.
    #[test]
    fn an_answer_before_the_first_tick_does_not_stop_the_client() {
        let (mut x, _) = pair();
        let header = super::super::Header {
            pair_id: PAIR,
            direction: x.ask.direction,
            counter: 0,
        };
        let values = vec![0; x.ask.entries()];
        let answer = ServerBatch(Batch::build(&SERVER, header, 0, None, values, None));
        let before = x.export();
        assert_eq!(
            x.process(&answer, |_| panic!("no result")),
            Err(Error::StaleCounter)
        );
        assert_eq!(x.export(), before);
        assert!(x.tick(Some(VIENNA), slot_time(0)).is_ok());
    }

    /// A chain that ended on its own starts no new one either. The new key exchange has to come before the end
    /// to keep the sticky cell.
    #[test]
    fn a_client_after_its_end_does_not_renew() {
        let (mut x, _) = pair();
        x.tick(Some(VIENNA), slot_time(0)).unwrap();
        let before = x.export();
        let after_end = CONFIG.not_after_unix_s + 1;
        let next = PetConfig {
            not_after_unix_s: after_end + 86_400,
            ..CONFIG
        };
        assert_eq!(
            x.renew(
                PairKey::from_channel([0x12; 32], true),
                PAIR,
                &next,
                after_end
            )
            .unwrap_err(),
            Error::Expired
        );
        assert_eq!(x.export(), before);
    }

    #[test]
    fn a_slot_after_the_end_changes_nothing() {
        let (mut x, _) = pair();
        x.tick(None, slot_time(0)).unwrap();
        let before = x.export();
        let late = CONFIG.not_after_unix_s + 86_400;
        assert_eq!(x.tick(None, late).unwrap_err(), Error::Expired);
        // The server key did not move to the later day either.
        assert_eq!(x.export(), before);
        assert!(x.tick(None, slot_time(1)).is_ok());
    }

    #[test]
    fn the_schedule_crosses_midnight() {
        let (mut x, mut y) = pair();
        let mut server = Server::new();
        let midnight = (u64::from(DAY) + 1) * 86_400;
        let mut results = Vec::new();
        for (i, now) in (0..3)
            .map(|i| midnight - u64::from(SCHEDULE) + 7 + i * u64::from(SCHEDULE))
            .enumerate()
        {
            for key in &mut server.keys {
                key.advance(now, 600).unwrap();
            }
            let (from_x, from_y) = (
                x.tick(Some(VIENNA), now).unwrap(),
                y.tick(Some(VIENNA), now).unwrap(),
            );
            let day = if i == 0 { DAY } else { DAY + 1 };
            assert_eq!((from_x.responder.day(), from_x.initiator.day()), (day, day));
            server.store(0, &from_x, now);
            server.store(1, &from_y, now);
            if let Some(answer) = server.answer(0, &from_x, now + 1) {
                x.process(&answer, |close| results.push(close)).unwrap();
            }
        }
        // The first answer after midnight is for B's batch of the day before, within the grace.
        assert_eq!(results, [true, true]);
    }

    #[test]
    fn a_tampered_answer_stops_the_client() {
        let (mut x, mut y) = pair();
        let mut server = Server::new();
        let mut answer = None;
        for i in 0..2 {
            let now = slot_time(i);
            let (from_x, from_y) = (x.tick(None, now).unwrap(), y.tick(None, now).unwrap());
            server.store(0, &from_x, now);
            server.store(1, &from_y, now);
            answer = server.answer(0, &from_x, now + 1);
        }
        // A server that shifts every entry always hits a canary.
        let honest = answer.unwrap().0;
        let shifted = honest.values.iter().map(|&v| add(v, 1)).collect();
        let shifted = ServerBatch(Batch::build(&SERVER, honest.header, 0, None, shifted, None));
        let mut called = false;
        assert_eq!(
            x.process(&shifted, |_| called = true).unwrap_err(),
            Error::RunTampered
        );
        assert!(!called && x.tampered());
        assert_eq!(x.tick(None, slot_time(2)).unwrap_err(), Error::RunTampered);
        let stored = Client::from_bytes(&x.export()).unwrap();
        assert!(stored.tampered());
    }

    #[test]
    fn an_imported_client_continues_the_schedule() {
        let (mut x, mut y) = pair();
        let mut server = Server::new();
        let mut results = Vec::new();
        for i in 0..4 {
            let now = slot_time(i);
            if i == 2 {
                let bytes = x.export();
                assert_eq!(bytes.len(), 309);
                x = Client::from_bytes(&bytes).unwrap();
                assert_eq!(x.export(), bytes);
                // The restored client knows the slot of the last batch.
                assert_eq!(x.next_tick_unix_s(), now - 7);
            }
            let (from_x, from_y) = (
                x.tick(Some(VIENNA), now).unwrap(),
                y.tick(Some(VIENNA), now).unwrap(),
            );
            server.store(0, &from_x, now);
            server.store(1, &from_y, now);
            if let Some(answer) = server.answer(0, &from_x, now + 1) {
                x.process(&answer, |close| results.push(close)).unwrap();
            }
        }
        assert_eq!(results, [true, true, true]);
    }

    #[test]
    fn a_stored_client_is_checked() {
        let (x, _) = pair();
        let bytes = x.export().to_vec();
        assert_eq!(&bytes[..2], &[0x05, 0x18]);
        // Version 4 held chains without their role and is no longer read.
        let mut old = bytes.clone();
        old[0] = 0x04;
        assert_eq!(
            Client::from_bytes(&old).unwrap_err(),
            Error::UnsupportedVersion
        );
        // Two chains of the same direction.
        let mut same = bytes.clone();
        same[2 + 110..2 + 220].copy_from_slice(&bytes[2..2 + 110]);
        assert_eq!(Client::from_bytes(&same).unwrap_err(), Error::Malformed);
        assert!(Client::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut other = bytes;
        other[1] = 0x10;
        assert_eq!(Client::from_bytes(&other).unwrap_err(), Error::Malformed);
        let start = |config: &PetConfig| {
            chains(
                PairKey::from_channel([0x11; 32], true),
                PAIR,
                config,
                AT,
                None,
            )
            .unwrap()
        };
        // Chains of different schedules.
        let slower = PetConfig {
            min_interval_s: 2 * SCHEDULE,
            ..CONFIG
        };
        let (respond, ask) = (start(&CONFIG).0, start(&slower).1);
        assert_eq!(
            Client::new((respond, ask), server_key(1)).unwrap_err(),
            Error::InvalidConfig
        );
        // Swapped chains: the device would ask in the direction in which its peer asks too, with the same
        // masks, and the server could subtract the two batches.
        let (respond, ask) = start(&CONFIG);
        assert_eq!(
            Client::new((ask, respond), server_key(1)).unwrap_err(),
            Error::InvalidConfig
        );
        let mut swapped = x.export().to_vec();
        swapped[2..2 + 110].copy_from_slice(&x.export()[2 + 110..2 + 220]);
        swapped[2 + 110..2 + 220].copy_from_slice(&x.export()[2..2 + 110]);
        assert_eq!(Client::from_bytes(&swapped).unwrap_err(), Error::Malformed);
    }

    /// Each side of a pair responds in one direction and asks in the other. Two chains of one direction or of
    /// one role would mask two messages with the same key.
    #[test]
    fn a_client_needs_one_chain_per_role_and_direction() {
        let chains = |drew| {
            let key = PairKey::from_channel([0x11; 32], drew);
            chains(key, PAIR, &CONFIG, AT, None).unwrap()
        };
        let refused = |respond: ChainKey, ask: ChainKey| {
            let mut bytes = pair().0.export().to_vec();
            bytes[2..2 + 110].copy_from_slice(&respond.export());
            bytes[2 + 110..2 + 220].copy_from_slice(&ask.export());
            assert_eq!(Client::from_bytes(&bytes).unwrap_err(), Error::Malformed);
            assert_eq!(
                Client::new((respond, ask), server_key(1)).unwrap_err(),
                Error::InvalidConfig
            );
        };
        // Responds and asks in direction 0.
        refused(chains(true).0, chains(false).1);
        // Asks in both directions, and responds in both.
        refused(chains(true).1, chains(false).1);
        refused(chains(true).0, chains(false).0);
    }

    /// A chain that is ahead of the schedule gives no batch: its counter would not be the one of the slot.
    #[test]
    fn a_chain_ahead_of_the_schedule_gives_no_batch() {
        for (respond, ask) in [(10_000, 0), (0, 10_000)] {
            let key = PairKey::from_channel([0x11; 32], true);
            let mut chains = chains(key, PAIR, &CONFIG, AT, None).unwrap();
            for (chain, counter) in [(&mut chains.0, respond), (&mut chains.1, ask)] {
                if counter > 0 {
                    chain.advance(counter).unwrap();
                }
            }
            let mut x = Client::new(chains, server_key(0x44)).unwrap();
            let before = x.export();
            assert_eq!(
                x.tick(Some(VIENNA), slot_time(0)).unwrap_err(),
                Error::StaleCounter
            );
            assert_eq!(x.export(), before);
        }
    }

    /// A tampered client says so whenever it is asked, not only when the next slot is due.
    #[test]
    fn a_tampered_client_refuses_every_time() {
        let (mut x, _) = pair();
        x.tick(None, slot_time(0)).unwrap();
        assert!(!x.tampered());
        x.ask.tampered = true;
        for now in [slot_time(0) + 1, slot_time(1), CONFIG.not_after_unix_s + 1] {
            assert_eq!(x.tick(None, now).unwrap_err(), Error::RunTampered);
        }
    }

    /// The chains give batches up to and including their last second.
    #[test]
    fn a_client_ticks_until_its_end() {
        let (mut x, _) = pair();
        let end = CONFIG.not_after_unix_s;
        // The server key of the last day.
        assert_eq!(x.tick(None, end + 1).unwrap_err(), Error::Expired);
        assert!(x.tick(None, end).is_ok());
    }

    #[test]
    fn debug_output_shows_no_key() {
        let (x, _) = pair();
        assert_eq!(format!("{x:?}"), "Client(schedule 300 s)");
    }
}
