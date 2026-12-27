// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Random sequences of claims, slots, retirements, backups and restores on one database, compared with a model
//! of what the documentation of the crate promises.

use super::*;

/// Sequences of the test and operations of each.
const RUNS: u64 = 40;
const OPERATIONS: usize = 40;
const PAIRS: usize = 3;

/// What the documents say about a `pair_id`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Status {
    /// Not bound. The time at which the claim of x and that of y arrived, if one waits.
    Open([Option<u64>; 2]),
    Live,
    Retired,
}

/// The model of the stored data, so a backup is a copy of it.
#[derive(Clone)]
struct Model {
    pairs: [Status; PAIRS],
    /// Newest time a request wrote under.
    clock: u64,
    /// Day of the stored key of x and y.
    key_days: [u64; 2],
}

/// Both devices of a pair and the slot whose batches the server took last.
struct Devices {
    clients: [Client; 2],
    stored_in: Option<u64>,
}

fn pair_id(pair: usize) -> PairId {
    [pair as u8 + 1; 16]
}

/// The key of an account on the device, on the day of `now`.
fn device_key(account: i64, now: u64) -> ServerKey {
    let mut key = key(seed(account));
    key.advance(now, 0).unwrap();
    key
}

struct World<'a> {
    ids: &'a [IdentityKey; 3],
    db: Db,
    server: Option<Server>,
    model: Model,
    devices: [Devices; PAIRS],
    backup: Option<(Vec<u8>, Model)>,
    time: u64,
}

impl World<'_> {
    fn server(&mut self) -> &mut Server {
        self.server.as_mut().unwrap()
    }

    /// The error a request of `account` at `now` meets before the server looks at the pair.
    fn refused_early(&self, account: i64, now: u64) -> Option<&'static str> {
        if now + 300 < self.model.clock {
            return Some("ClockBehind");
        }
        // The stored key is ahead: the clock went back over midnight.
        let key_day = self.model.key_days.get(account as usize - 1)?;
        (now / 86_400 < *key_day).then_some("Proximity(Expired)")
    }

    fn wrote(&mut self, account: i64, now: u64) {
        self.model.clock = self.model.clock.max(now);
        self.model.key_days[account as usize - 1] = now / 86_400;
    }

    /// A claim of the pair, which names x and y, from `account`.
    fn claim(&mut self, account: i64, pair: usize, now: u64) {
        let message = pet::claim(
            &device_key(account, now),
            &self.ids[0],
            &self.ids[1],
            &as_initiator(),
            &pair_id(pair),
        );
        let got = self.server().claim(account, message.as_bytes(), now);
        let early = self.refused_early(account, now);
        let expected = if let Some(e) = early {
            Err(e)
        } else if account == Z || self.model.pairs[pair] == Status::Retired {
            // Not named in the claim, or the pair_id is never bound again.
            Err("Proximity(AuthFailed)")
        } else {
            self.wrote(account, now);
            let oldest = now - u64::from(CONFIG.pending_ttl_s);
            for status in &mut self.model.pairs {
                if let Status::Open(waiting) = status {
                    waiting
                        .iter_mut()
                        .for_each(|w| *w = w.filter(|&at| at >= oldest));
                }
            }
            let own = account as usize - 1;
            Ok(match &mut self.model.pairs[pair] {
                Status::Open(waiting) if waiting[1 - own].is_none() => {
                    waiting[own].get_or_insert(now);
                    None
                }
                // The second claim, or a repeat of one.
                status => {
                    *status = Status::Live;
                    Some(pair_id(pair))
                }
            })
        };
        assert_eq!(
            got.map_err(|e| format!("{e:?}")),
            expected.map_err(str::to_owned)
        );
    }

    /// One slot of a pair: both devices are at the same place, send, and ask about the slot before.
    fn slot(&mut self, pair: usize) {
        let slot = self.time / u64::from(SCHEDULE) + 1;
        self.time = slot * u64::from(SCHEDULE) + 7;
        let now = self.time;
        let out = [0, 1].map(|i| {
            self.devices[pair].clients[i]
                .tick(Some(VIENNA), now)
                .unwrap()
        });
        let live = self.model.pairs[pair] == Status::Live;
        // `self.time` is never behind the database here, so only the state of the pair decides.
        for (i, account) in [X, Y].into_iter().enumerate() {
            let batch = out[i].responder.as_bytes();
            let got = self.server().store_responder(account, batch, now);
            assert_eq!(got.is_ok(), live, "{got:?}");
            // The same batch again, and the batch from the other account.
            assert!(self.server().store_responder(account, batch, now).is_err());
            assert!(
                self.server()
                    .store_responder(X + Y - account, batch, now)
                    .is_err()
            );
            if live {
                self.wrote(account, now);
            }
        }
        let asks_for_known = live && self.devices[pair].stored_in == Some(slot - 1);
        for (i, account) in [X, Y].into_iter().enumerate() {
            let batch = out[i].initiator.as_bytes();
            let got = self.server().answer_initiator(account, batch, now);
            assert_eq!(got.is_ok(), asks_for_known, "{got:?}");
            if let Ok(answer) = got {
                let answer = ServerBatch::from_bytes(&answer).unwrap();
                let mut close = None;
                self.devices[pair].clients[i]
                    .process(&answer, |c| close = Some(c))
                    .unwrap();
                assert_eq!(close, Some(true));
            }
            // A batch gets one answer.
            assert!(self.server().answer_initiator(account, batch, now).is_err());
        }
        self.devices[pair].stored_in = live.then_some(slot);
    }

    fn retire(&mut self, account: i64, pair: usize) {
        let got = self.server().retire_pair(account, &pair_id(pair));
        let bound = !matches!(self.model.pairs[pair], Status::Open(_));
        if bound && account != Z {
            got.unwrap();
            self.model.pairs[pair] = Status::Retired;
        } else {
            assert!(matches!(got, Err(ServerError::NotBound)));
        }
    }

    /// Every bound pair is retired and no claim waits any more.
    fn raise_epoch(&mut self) {
        self.server().raise_epoch().unwrap();
        for status in &mut self.model.pairs {
            *status = match status {
                Status::Open(_) => Status::Open([None; 2]),
                _ => Status::Retired,
            };
        }
    }

    /// The operator restores the backup and raises the epoch before the next request. A pair bound after the backup
    /// is unknown then.
    fn restore(&mut self) {
        let Some((bytes, model)) = self.backup.clone() else {
            return;
        };
        self.server = None;
        std::fs::write(&self.db.0, bytes).unwrap();
        self.server = Some(self.db.open());
        self.model = model;
        self.raise_epoch();
        for devices in &mut self.devices {
            devices.stored_in = None;
        }
    }

    fn check(&self) {
        let waiting = self.model.pairs.iter().map(|status| match status {
            Status::Open(w) => w.iter().flatten().count() as i64,
            _ => 0,
        });
        let bound = self.model.pairs.iter();
        let bound = bound.filter(|s| !matches!(s, Status::Open(_))).count() as i64;
        assert_eq!(
            self.db.count("SELECT COUNT(*) FROM pending_bindings"),
            waiting.sum::<i64>()
        );
        assert_eq!(self.db.count("SELECT COUNT(*) FROM bindings"), bound);
    }
}

#[test]
fn random_sequences_follow_the_model() {
    let ids = [0; 3].map(|_| identity::generate().unwrap().0);
    let (mut bound, mut restores) = (0, 0);
    for run in 1..=RUNS {
        let mut rng = run.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let db = Db::new("sequence");
        let mut server = db.open();
        for (account, id) in (X..=Z).zip(&ids) {
            let key = key_with(seed(account), id.fingerprint());
            server.add_account(account, &key).unwrap();
        }
        let config = PetConfig {
            allow_unverified: true,
            not_after_unix_s: AT + 30 * 86_400,
            ..PET
        };
        let devices = |pair: usize| Devices {
            clients: [X, Y].map(|account| {
                let key_ab = PairKey::from_channel([0x11; 32], account == X);
                let chains = pet::chains(key_ab, pair_id(pair), &config, AT, None).unwrap();
                Client::new(chains, key(seed(account))).unwrap()
            }),
            stored_in: None,
        };
        let mut world = World {
            ids: &ids,
            db,
            server: Some(server),
            model: Model {
                pairs: [Status::Open([None; 2]); PAIRS],
                clock: 0,
                key_days: [u64::from(DAY); 2],
            },
            devices: [0, 1, 2].map(devices),
            backup: None,
            time: AT,
        };
        for _ in 0..OPERATIONS {
            let r = random(&mut rng) >> 16;
            let (pair, account) = ((r >> 8) as usize % PAIRS, X + (r >> 16) as i64 % 9 % 5 % 3);
            match r % 16 {
                0..=5 => {
                    // Now and then the clock of the request is behind.
                    let behind = [0, 0, 0, 200, 400][(r >> 24) as usize % 5];
                    world.claim(account, pair, world.time - behind);
                }
                6..=9 => world.slot(pair),
                10 => world.time += [30, 1800, 3700, 7000][(r >> 24) as usize % 4],
                11 => world.retire(account, pair),
                12 => world.raise_epoch(),
                13 => world.backup = Some((world.db.bytes(), world.model.clone())),
                14 => {
                    restores += i32::from(world.backup.is_some());
                    world.restore();
                }
                // A restart.
                _ => world.server = Some(world.db.open()),
            }
            world.check();
            bound += i32::from(world.model.pairs.contains(&Status::Live));
        }
    }
    assert!(bound > 0 && restores > 0);
}
