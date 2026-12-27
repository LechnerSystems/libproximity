// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;
use libproximity::LatLng;
use libproximity::pairing::PairKey;
use libproximity::pairing::ake::{self, Purpose};
use libproximity::pairing::identity::{self, IdentityKey, Peer};
use libproximity::pairing::kem;
use libproximity::pairing::pet::client::{Client, Outgoing};
use libproximity::pairing::pet::{PetConfig, ServerBatch};
use std::path::PathBuf;
use std::sync::Barrier;

mod sequence;

/// A clock in the middle of a UTC day, so the slots of a test stay on one day.
const AT: u64 = 1_700_000_000;
const DAY: u32 = 19_675;
const SCHEDULE: u32 = 300;
const CONFIG: Config = Config {
    grace_s: 600,
    max_age_s: 2 * SCHEDULE,
    pending_ttl_s: 3600,
};
const PET: PetConfig = PetConfig {
    side_m: 4000,
    radius_m: 1000,
    margin_m: 500,
    // One sticky slot per schedule slot, so a move shows in the next answer.
    slot_s: SCHEDULE,
    canaries: 4,
    not_after_unix_s: AT + 86_400,
    min_interval_s: SCHEDULE,
    // A pair of a verified key exchange needs no exception; only the claimed pair, whose key came from a
    // channel the library cannot verify, sets it (see `pair`).
    allow_unverified: false,
};
const CLAIMED: PairId = [3; 16];
const VIENNA: LatLng = LatLng {
    lat: 48.2082,
    lng: 16.3738,
};
const GRAZ: LatLng = LatLng {
    lat: 47.0707,
    lng: 15.4395,
};
/// Accounts of x (started the exchange), y and an outsider z.
const X: i64 = 1;
const Y: i64 = 2;
const Z: i64 = 3;

/// A database file of one test in a directory of its own, removed at the end. The directory name holds the
/// process id, the time and a random number, and `create` fails if it exists, so no test opens a file that
/// someone else prepared in the shared temp directory.
struct Db(PathBuf, PathBuf);

impl Db {
    fn new(name: &str) -> Db {
        use std::hash::{BuildHasher, Hasher};
        let random = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "libproximity-reference-{}-{nanos}-{random:016x}",
            std::process::id()
        ));
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&dir).unwrap();
        Db(dir.join(format!("{name}.db")), dir)
    }

    fn open(&self) -> Server {
        Server::open(&self.0, CONFIG).unwrap()
    }

    fn bytes(&self) -> Vec<u8> {
        std::fs::read(&self.0).unwrap()
    }

    /// Runs `sql` on the file with a plain connection.
    fn exec(&self, sql: &str) {
        Connection::open(&self.0)
            .unwrap()
            .execute_batch(&format!("PRAGMA foreign_keys = OFF; {sql}"))
            .unwrap();
    }

    fn count(&self, sql: &str) -> i64 {
        Connection::open(&self.0)
            .unwrap()
            .query_row(sql, [], |row| row.get(0))
            .unwrap()
    }

    fn revision(&self, direction: u8) -> i64 {
        Connection::open(&self.0)
            .unwrap()
            .query_row(
                "SELECT revision FROM pet_states WHERE direction = ?1",
                [direction],
                |row| row.get(0),
            )
            .unwrap()
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

/// The server key device `seed` shares with the server, on the side that knows `peer` as the other party of
/// the exchange. Both sides start the ratchet on the same day.
fn key_with(seed: u8, peer: [u8; 48]) -> ServerKey {
    key_on(seed, peer, DAY)
}

fn key_on(seed: u8, peer: [u8; 48], day: u32) -> ServerKey {
    let export = [&[4, 0x19, 2, 0, 1][..], &[seed; 32][..], &peer[..]].concat();
    ServerKey::new(PairKey::from_bytes(&export).unwrap(), day).unwrap()
}

/// The device's copy of its server key. Its peer is the server.
fn key(seed: u8) -> ServerKey {
    key_with(seed, [0x5a; 48])
}

/// The key seed of each account.
/// A pair key of the initiator: a claim with it names the identities in the order given.
fn as_initiator() -> PairKey {
    PairKey::from_channel([0x11; 32], true)
}

fn seed(account: i64) -> u8 {
    [0x44, 0x22, 0x33][usize::try_from(account - 1).unwrap()]
}

/// Two devices of a bound pair and the message x sent to bind it.
struct Pair {
    x: Client,
    y: Client,
    ids: [IdentityKey; 3],
    first: Vec<u8>,
}

/// Adds the accounts x, y and z and binds a pair of x and y: with a key exchange and `PairRegistration`s, or
/// with a key from an existing channel and `PairClaim`s.
fn pair(server: &mut Server, registration: bool) -> Pair {
    let parties: Vec<_> = (0..3)
        .map(|_| {
            let (id, secret) = identity::generate().unwrap();
            let (kem_public, kem_secret) = kem::keypair().unwrap();
            let signed = identity::sign_bundle(&secret, &kem_public, AT, AT + 30 * 86_400).unwrap();
            (id, signed, kem_secret)
        })
        .collect();
    for (account, (id, _, _)) in (X..=Z).zip(&parties) {
        server
            .add_account(account, &key_with(seed(account), id.fingerprint()))
            .unwrap();
    }
    let ids = [0, 1, 2].map(|i| parties[i].0.clone());
    let ((x_id, x_signed, x_kem), (y_id, y_signed, y_kem)) = (&parties[0], &parties[1]);
    let (pair_id, x_pair, y_pair, messages) = if registration {
        let (x_peer, y_peer) = (
            Peer::verified_by_qr(y_id.clone(), &y_id.fingerprint()).unwrap(),
            Peer::verified_by_qr(x_id.clone(), &x_id.fingerprint()).unwrap(),
        );
        let (x_state, init) =
            ake::start(Purpose::Peer, x_kem, x_signed, x_id, &x_peer, y_signed, AT).unwrap();
        let (y_state, resp) = ake::respond(
            Purpose::Peer,
            y_kem,
            y_signed,
            y_id,
            &y_peer,
            x_signed,
            &init,
            AT,
        )
        .unwrap();
        let (x_pair, pair_id, confirm) = ake::finish(x_state, &resp).unwrap();
        let (y_pair, _) = ake::confirm(y_state, &confirm).unwrap();
        let messages = [X, Y].map(|a| {
            pet::registration(&key(seed(a)), x_id, y_id, &init, &resp)
                .as_bytes()
                .to_vec()
        });
        (pair_id, x_pair, y_pair, messages)
    } else {
        let messages = [X, Y].map(|a| {
            pet::claim(&key(seed(a)), x_id, y_id, &as_initiator(), &CLAIMED)
                .as_bytes()
                .to_vec()
        });
        // X drew the key and sent it to Y.
        (
            CLAIMED,
            PairKey::from_channel([0x11; 32], true),
            PairKey::from_channel([0x11; 32], false),
            messages,
        )
    };
    let handle = |server: &mut Server, account, message: &[u8]| {
        if registration {
            server.register(account, message, AT)
        } else {
            server.claim(account, message, AT)
        }
    };
    assert_eq!(handle(server, X, &messages[0]).unwrap(), None);
    // The same identity again binds nothing.
    assert_eq!(handle(server, X, &messages[0]).unwrap(), None);
    assert_eq!(handle(server, Y, &messages[1]).unwrap(), Some(pair_id));
    let client = |k: PairKey, account| {
        let config = PetConfig {
            allow_unverified: !registration,
            ..PET
        };
        let chains = pet::chains(k, pair_id, &config, AT, None).unwrap();
        Client::new(chains, key(seed(account))).unwrap()
    };
    Pair {
        x: client(x_pair, X),
        y: client(y_pair, Y),
        ids,
        first: messages[0].clone(),
    }
}

/// Time of slot `i` of a test, a little after the slot starts.
fn slot_time(i: u64) -> u64 {
    (AT / u64::from(SCHEDULE) + 1 + i) * u64::from(SCHEDULE) + 7
}

/// One slot: both devices upload, then each asks about the peer's batch of the slot before. Returns what x
/// and y learned; the first slot has no batch of the peer to ask about.
fn slot(
    server: &mut Server,
    pair: &mut Pair,
    i: u64,
    x_at: Option<LatLng>,
    y_at: Option<LatLng>,
) -> [Option<bool>; 2] {
    let now = slot_time(i);
    let out = [
        pair.x.tick(x_at, now).unwrap(),
        pair.y.tick(y_at, now).unwrap(),
    ];
    for (account, o) in [X, Y].iter().zip(&out) {
        server
            .store_responder(*account, o.responder.as_bytes(), now)
            .unwrap();
    }
    let mut learned = [None, None];
    for ((account, o), (client, result)) in [X, Y]
        .iter()
        .zip(&out)
        .zip([&mut pair.x, &mut pair.y].into_iter().zip(&mut learned))
    {
        match server.answer_initiator(*account, o.initiator.as_bytes(), now + 1) {
            Ok(answer) => {
                let answer = ServerBatch::from_bytes(&answer).unwrap();
                client
                    .process(&answer, |close| *result = Some(close))
                    .unwrap();
            }
            Err(ServerError::Proximity(Error::StaleCounter)) if i == 0 => {}
            Err(e) => panic!("slot {i}: {e}"),
        }
    }
    learned
}

/// The messages of the next slot, not sent.
fn next(pair: &mut Pair, i: u64) -> [Outgoing; 2] {
    let now = slot_time(i);
    [
        pair.x.tick(Some(VIENNA), now).unwrap(),
        pair.y.tick(Some(VIENNA), now).unwrap(),
    ]
}

#[test]
fn two_clients_learn_match_and_no_match() {
    let db = Db::new("end-to-end");
    let mut server = db.open();
    let mut pair = pair(&mut server, true);
    // x stays in Vienna, y moves. Each answer compares the asker's position now with the peer's cell of the
    // slot before.
    let y_at = [Some(VIENNA), Some(GRAZ), Some(VIENNA), None];
    let learned: Vec<_> = (0..4)
        .map(|i| slot(&mut server, &mut pair, i, Some(VIENNA), y_at[i as usize]))
        .collect();
    assert_eq!(
        learned,
        [
            [None, None],
            [Some(true), Some(false)],
            [Some(false), Some(true)],
            [Some(true), Some(false)],
        ]
    );
}

#[test]
fn a_claimed_pair_runs_too() {
    let db = Db::new("claim");
    let mut server = db.open();
    let mut pair = pair(&mut server, false);
    slot(&mut server, &mut pair, 0, Some(VIENNA), Some(VIENNA));
    let learned = slot(&mut server, &mut pair, 1, Some(VIENNA), Some(GRAZ));
    assert_eq!(learned, [Some(true), Some(false)]);
}

#[test]
fn parallel_requests_give_one_answer() {
    let db = Db::new("parallel");
    let mut pair = pair(&mut db.open(), false);
    slot(&mut db.open(), &mut pair, 0, Some(VIENNA), Some(VIENNA));
    let out = next(&mut pair, 1);
    let mut server = db.open();
    for (account, o) in [X, Y].iter().zip(&out) {
        server
            .store_responder(*account, o.responder.as_bytes(), slot_time(1))
            .unwrap();
    }
    drop(server);
    // x asks in direction 1.
    let before = db.revision(1);
    let question = out[0].initiator.as_bytes();
    let threads = 8;
    let barrier = Barrier::new(threads);
    let results: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let mut server = db.open();
                    barrier.wait();
                    server.answer_initiator(X, question, slot_time(1) + 1)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let answers: Vec<_> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
    assert_eq!(answers.len(), 1);
    for r in &results {
        assert!(
            matches!(
                r,
                Ok(_) | Err(ServerError::Retry | ServerError::Proximity(Error::StaleCounter))
            ),
            "{r:?}"
        );
    }
    assert_eq!(db.revision(1), before + 1);
    let answer = ServerBatch::from_bytes(answers[0]).unwrap();
    let mut close = None;
    pair.x.process(&answer, |c| close = Some(c)).unwrap();
    assert_eq!(close, Some(true));
}

#[test]
fn a_lost_race_gives_no_answer() {
    let db = Db::new("race");
    let mut pair = pair(&mut db.open(), false);
    slot(&mut db.open(), &mut pair, 0, Some(VIENNA), Some(VIENNA));
    let out = next(&mut pair, 1);
    let now = slot_time(1);
    let (mut first, mut second) = (db.open(), db.open());
    // Both requests start from the same revision; only the first write counts.
    let a = first
        .prepare_store(Y, out[1].responder.as_bytes(), now)
        .unwrap();
    let b = second
        .prepare_store(Y, out[1].responder.as_bytes(), now)
        .unwrap();
    first.commit(a).unwrap();
    assert!(matches!(second.commit(b), Err(ServerError::Retry)));
    let question = out[0].initiator.as_bytes();
    let (answer, a) = first.prepare_answer(X, question, now + 1).unwrap();
    let (_, b) = second.prepare_answer(X, question, now + 1).unwrap();
    second.commit(b).unwrap();
    // The answer of the request that lost is never sent.
    assert!(matches!(first.commit(a), Err(ServerError::Retry)));
    let mut close = None;
    pair.x
        .process(&ServerBatch::from_bytes(&answer).unwrap(), |c| {
            close = Some(c)
        })
        .unwrap();
    assert_eq!(close, Some(true));
}

#[test]
fn a_restore_retires_the_pairs_bound_before() {
    let db = Db::new("restore");
    let backup = Db::new("restore-backup");
    let mut pair = pair(&mut db.open(), false);
    slot(&mut db.open(), &mut pair, 0, Some(VIENNA), Some(VIENNA));
    // Backup while no connection is open.
    std::fs::copy(&db.0, &backup.0).unwrap();
    // y's batch of slot 0 is answered after the backup.
    slot(&mut db.open(), &mut pair, 1, Some(VIENNA), Some(VIENNA));
    std::fs::copy(&backup.0, &db.0).unwrap();
    let mut server = db.open();
    // The restored state still holds y's batch of slot 0: x could get a second answer for it.
    assert_eq!(server.raise_epoch().unwrap(), 2);
    let before = db.bytes();
    let out = next(&mut pair, 2);
    let now = slot_time(2);
    assert!(matches!(
        server.store_responder(X, out[0].responder.as_bytes(), now),
        Err(ServerError::Retired)
    ));
    assert!(matches!(
        server.answer_initiator(X, out[0].initiator.as_bytes(), now),
        Err(ServerError::Retired)
    ));
    // The pair_id is never bound again, neither by the old messages nor by new ones.
    let claim = |a: i64| {
        pet::claim(
            &key(seed(a)),
            &pair.ids[0],
            &pair.ids[1],
            &as_initiator(),
            &CLAIMED,
        )
    };
    assert!(matches!(
        server.claim(X, &pair.first, now),
        Err(ServerError::Proximity(Error::AuthFailed))
    ));
    assert!(matches!(
        server.claim(Y, claim(Y).as_bytes(), now),
        Err(ServerError::Proximity(Error::AuthFailed))
    ));
    assert_eq!(db.bytes(), before);
    // A new pair of the same accounts binds under the new epoch.
    let fresh = |a: i64| {
        pet::claim(
            &key(seed(a)),
            &pair.ids[0],
            &pair.ids[1],
            &as_initiator(),
            &[8; 16],
        )
    };
    assert_eq!(server.claim(X, fresh(X).as_bytes(), now).unwrap(), None);
    assert_eq!(
        server.claim(Y, fresh(Y).as_bytes(), now).unwrap(),
        Some([8; 16])
    );
}

/// A backup from between the two claims of a pair holds the first one as waiting. After the restore, a repeat
/// from the other device alone must not bind the old `pair_id` under the new epoch.
#[test]
fn a_raised_epoch_deletes_waiting_messages() {
    let db = Db::new("restore-waiting");
    let pair = pair(&mut db.open(), false);
    // The state of the backup: x's claim waits, and nothing is bound.
    db.exec("DELETE FROM pet_states; DELETE FROM bindings;");
    let mut server = db.open();
    assert_eq!(server.claim(X, &pair.first, AT).unwrap(), None);
    assert_eq!(db.count("SELECT COUNT(*) FROM pending_bindings"), 1);

    assert_eq!(server.raise_epoch().unwrap(), 2);
    assert_eq!(db.count("SELECT COUNT(*) FROM pending_bindings"), 0);
    let repeat = pet::claim(
        &key(seed(Y)),
        &pair.ids[0],
        &pair.ids[1],
        &as_initiator(),
        &CLAIMED,
    );
    assert_eq!(server.claim(Y, repeat.as_bytes(), AT).unwrap(), None);
    assert_eq!(db.count("SELECT COUNT(*) FROM bindings"), 0);
}

#[test]
fn the_server_keys_follow_the_clock_across_midnight() {
    let db = Db::new("midnight");
    let mut server = db.open();
    let mut pair = pair(&mut server, false);
    let midnight = (u64::from(DAY) + 1) * 86_400;
    let first_after = (0..).find(|&i| slot_time(i) > midnight).unwrap();
    for i in 0..first_after {
        slot(&mut server, &mut pair, i, Some(VIENNA), Some(VIENNA));
    }
    let now = slot_time(first_after);
    let out = next(&mut pair, first_after);
    // y's pending batch was made with the key of yesterday. The grace keeps that key past midnight, and the
    // configuration check makes sure it lasts as long as the batch can be answered.
    for (account, o) in [X, Y].iter().zip(&out) {
        server
            .store_responder(*account, o.responder.as_bytes(), now)
            .unwrap();
    }
    for ((account, o), client) in [X, Y].iter().zip(&out).zip([&mut pair.x, &mut pair.y]) {
        let answer = server
            .answer_initiator(*account, o.initiator.as_bytes(), now + 1)
            .unwrap();
        let mut close = None;
        client
            .process(&ServerBatch::from_bytes(&answer).unwrap(), |c| {
                close = Some(c)
            })
            .unwrap();
        assert_eq!(close, Some(true));
    }
    // The advanced keys were stored, so the key of the day before left the database.
    let days: Vec<u32> = Connection::open(&db.0)
        .unwrap()
        .prepare("SELECT key_day FROM accounts WHERE account_id IN (1, 2)")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(days, [DAY + 1, DAY + 1]);
}

#[test]
fn settings_out_of_range_are_refused() {
    let db = Db::new("config");
    for config in [
        Config {
            grace_s: MAX_GRACE_S + 1,
            ..CONFIG
        },
        Config {
            max_age_s: 0,
            ..CONFIG
        },
        Config {
            pending_ttl_s: 0,
            ..CONFIG
        },
    ] {
        assert!(matches!(
            Server::open(&db.0, config),
            Err(ServerError::InvalidConfig)
        ));
    }
}

#[test]
fn a_waiting_claim_expires() {
    let db = Db::new("expiry");
    // A short lifetime keeps the clock, which only moves forward, inside one UTC day.
    let config = Config {
        pending_ttl_s: 600,
        ..CONFIG
    };
    let mut server = Server::open(&db.0, config).unwrap();
    let pair = pair(&mut server, false);
    let ttl = u64::from(config.pending_ttl_s);
    let claim = |a: i64, pair_id: &PairId| {
        pet::claim(
            &key(seed(a)),
            &pair.ids[0],
            &pair.ids[1],
            &as_initiator(),
            pair_id,
        )
        .as_bytes()
        .to_vec()
    };
    let count = |table: &str| db.count(&format!("SELECT COUNT(*) FROM {table}"));
    // At the end of its lifetime the first claim still binds.
    assert_eq!(server.claim(X, &claim(X, &[9; 16]), AT).unwrap(), None);
    assert_eq!(
        server.claim(Y, &claim(Y, &[9; 16]), AT + ttl).unwrap(),
        Some([9; 16])
    );
    // The row of a bound pair is gone at once, not only when it expires.
    assert_eq!(count("pending_bindings"), 0);
    assert_eq!(
        server.claim(X, &claim(X, &[8; 16]), AT + ttl).unwrap(),
        None
    );
    // One second later it is gone: the second claim waits itself, and the first one binds against it.
    assert_eq!(
        server
            .claim(Y, &claim(Y, &[8; 16]), AT + 2 * ttl + 1)
            .unwrap(),
        None
    );
    let sender: i64 = db.count("SELECT sender FROM pending_bindings");
    assert_eq!(sender, Y);
    assert_eq!(
        server
            .claim(X, &claim(X, &[8; 16]), AT + 2 * ttl + 2)
            .unwrap(),
        Some([8; 16])
    );
    // The purge leaves bound pairs alone: the pair of `pair` and both new ones.
    assert_eq!((count("bindings"), count("pending_bindings")), (3, 0));
    assert_eq!(count("pet_states"), 6);
}

#[test]
fn only_the_bound_roles_are_accepted() {
    let db = Db::new("roles");
    let mut server = db.open();
    let mut pair = pair(&mut server, false);
    let out = next(&mut pair, 0);
    let now = slot_time(0);
    let before = db.bytes();
    // x responds in direction 0 and asks in direction 1; y the other way round.
    assert!(matches!(
        server.store_responder(Y, out[0].responder.as_bytes(), now),
        Err(ServerError::Forbidden)
    ));
    assert!(matches!(
        server.answer_initiator(Y, out[0].initiator.as_bytes(), now),
        Err(ServerError::Forbidden)
    ));
    // z is not one of the two identities: for z the pair does not exist.
    assert!(matches!(
        server.store_responder(Z, out[0].responder.as_bytes(), now),
        Err(ServerError::NotBound)
    ));
    assert!(matches!(
        server.answer_initiator(Z, out[0].initiator.as_bytes(), now),
        Err(ServerError::NotBound)
    ));
    assert!(matches!(
        server.store_responder(X, out[1].responder.as_bytes(), now),
        Err(ServerError::Forbidden)
    ));
    assert!(matches!(
        server.store_responder(99, out[0].responder.as_bytes(), now),
        Err(ServerError::UnknownAccount)
    ));
    // z is not named in the claim of another pair of x and y.
    let other = pet::claim(
        &key(seed(Z)),
        &pair.ids[0],
        &pair.ids[1],
        &as_initiator(),
        &[7; 16],
    );
    assert!(matches!(
        server.claim(Z, other.as_bytes(), now),
        Err(ServerError::Proximity(Error::AuthFailed))
    ));
    assert_eq!(db.bytes(), before);
    server
        .store_responder(X, out[0].responder.as_bytes(), now)
        .unwrap();
}

/// An account is the identity its key exchange of purpose `Server` authenticated. A second account cannot
/// take an identity key that is already taken, and an account cannot send a claim in the name of the pair
/// it does not belong to, even with the public identity keys of both.
#[test]
fn an_account_is_the_identity_of_its_exchange() {
    let db = Db::new("identity");
    let mut server = db.open();
    let pair = pair(&mut server, false);
    // The key of a new account bound to x's identity: only one account holds a fingerprint.
    assert!(
        server
            .add_account(4, &key_with(0x55, pair.ids[0].fingerprint()))
            .is_err()
    );
    // z sends the claim x would send. Its key names z, so it is not one of the two identities.
    let as_x = pet::claim(
        &key(seed(Z)),
        &pair.ids[0],
        &pair.ids[1],
        &as_initiator(),
        &[8; 16],
    );
    assert!(server.claim(Z, as_x.as_bytes(), AT).is_err());
}

/// A waiting claim from someone outside the pair does not block the claims of the pair.
#[test]
fn a_stranger_cannot_block_a_claim() {
    let db = Db::new("block");
    let mut server = db.open();
    let pair = pair(&mut server, false);
    let pair_id = [9; 16];
    // z names itself and y, which the library accepts from z, and waits for y.
    let from_z = pet::claim(
        &key(seed(Z)),
        &pair.ids[2],
        &pair.ids[1],
        &as_initiator(),
        &pair_id,
    );
    assert_eq!(server.claim(Z, from_z.as_bytes(), AT).unwrap(), None);
    let honest = |a: i64| {
        pet::claim(
            &key(seed(a)),
            &pair.ids[0],
            &pair.ids[1],
            &as_initiator(),
            &pair_id,
        )
    };
    assert_eq!(server.claim(X, honest(X).as_bytes(), AT).unwrap(), None);
    assert_eq!(
        server.claim(Y, honest(Y).as_bytes(), AT).unwrap(),
        Some(pair_id)
    );
}

#[test]
fn a_wrong_tag_changes_nothing() {
    let db = Db::new("auth");
    let mut server = db.open();
    let mut pair = pair(&mut server, false);
    slot(&mut server, &mut pair, 0, Some(VIENNA), Some(VIENNA));
    let out = next(&mut pair, 1);
    let now = slot_time(1);
    let flip = |bytes: &[u8]| {
        let mut bytes = bytes.to_vec();
        *bytes.last_mut().unwrap() ^= 1;
        bytes
    };
    let before = db.bytes();
    let refused = |r: Result<(), ServerError>| {
        assert!(
            matches!(r, Err(ServerError::Proximity(Error::AuthFailed))),
            "{r:?}"
        )
    };
    refused(server.store_responder(Y, &flip(out[1].responder.as_bytes()), now));
    refused(
        server
            .answer_initiator(X, &flip(out[0].initiator.as_bytes()), now)
            .map(drop),
    );
    let other = pet::claim(
        &key(seed(X)),
        &pair.ids[0],
        &pair.ids[1],
        &as_initiator(),
        &[7; 16],
    );
    refused(server.claim(X, &flip(other.as_bytes()), now).map(drop));
    // A message tagged with another account's key.
    let foreign = pet::claim(
        &key(seed(Y)),
        &pair.ids[0],
        &pair.ids[1],
        &as_initiator(),
        &[7; 16],
    );
    refused(server.claim(X, foreign.as_bytes(), now).map(drop));
    assert_eq!(db.bytes(), before);
}

/// xorshift64, enough to vary the inputs of a test.
fn random(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn every_handler_survives_bad_input() {
    let db = Db::new("robust");
    let mut server = db.open();
    let mut pair = pair(&mut server, true);
    slot(&mut server, &mut pair, 0, Some(VIENNA), Some(VIENNA));
    let out = next(&mut pair, 1);
    let claim = pet::claim(
        &key(seed(X)),
        &pair.ids[0],
        &pair.ids[1],
        &as_initiator(),
        &[7; 16],
    );
    let valid: Vec<Vec<u8>> = vec![
        out[0].responder.as_bytes().to_vec(),
        out[0].initiator.as_bytes().to_vec(),
        out[1].responder.as_bytes().to_vec(),
        out[1].initiator.as_bytes().to_vec(),
        claim.as_bytes().to_vec(),
        pair.first.clone(),
        pair.ids[2].as_bytes().to_vec(),
    ];
    let mut rng = 0x9E37_79B9_7F4A_7C15;
    let mut inputs: Vec<Vec<u8>> = Vec::new();
    for bytes in &valid {
        let len = bytes.len();
        // Truncated at a sample of lengths, never complete.
        for cut in (0..len).step_by(len / 64 + 1) {
            inputs.push(bytes[..cut].to_vec());
        }
        // One bit flipped at a sample of positions, and one byte appended.
        for _ in 0..64 {
            let mut flipped = bytes.clone();
            flipped[random(&mut rng) as usize % len] ^= 1 << (random(&mut rng) % 8);
            inputs.push(flipped);
        }
        let mut longer = bytes.clone();
        longer.push(0);
        inputs.push(longer);
    }
    for _ in 0..256 {
        let len = random(&mut rng) as usize % 300;
        inputs.push((0..len).map(|_| random(&mut rng) as u8).collect());
    }
    let before = db.bytes();
    let now = slot_time(1);
    for (i, input) in inputs.iter().enumerate() {
        let account = [X, Y, Z][i % 3];
        assert!(server.register(account, input, now).is_err());
        assert!(server.claim(account, input, now).is_err());
        assert!(server.store_responder(account, input, now).is_err());
        assert!(server.answer_initiator(account, input, now).is_err());
    }
    assert_eq!(db.bytes(), before);
}

/// A claim of `account` for `pair_id`, naming x and y.
fn claim_for(pair: &Pair, account: i64, pair_id: &PairId) -> Vec<u8> {
    pet::claim(
        &key(seed(account)),
        &pair.ids[0],
        &pair.ids[1],
        &as_initiator(),
        pair_id,
    )
    .as_bytes()
    .to_vec()
}

#[test]
fn a_sender_holds_at_most_sixteen_waiting_claims() {
    let db = Db::new("pending-limit");
    let mut server = db.open();
    let pair = pair(&mut server, false);
    let limit = u8::try_from(MAX_PENDING_PER_SENDER).unwrap();
    for n in 0..limit {
        let message = claim_for(&pair, X, &[20 + n; 16]);
        assert_eq!(server.claim(X, &message, AT).unwrap(), None);
    }
    let before = db.bytes();
    assert!(matches!(
        server.claim(X, &claim_for(&pair, X, &[60; 16]), AT),
        Err(ServerError::TooManyPending)
    ));
    assert_eq!(db.bytes(), before);
    // A repeat of a waiting claim is no new row. Y has a limit of its own.
    assert_eq!(
        server
            .claim(X, &claim_for(&pair, X, &[20; 16]), AT)
            .unwrap(),
        None
    );
    assert_eq!(
        server
            .claim(Y, &claim_for(&pair, Y, &[60; 16]), AT)
            .unwrap(),
        None
    );
    // A binding frees a slot of x.
    assert_eq!(
        server
            .claim(Y, &claim_for(&pair, Y, &[20; 16]), AT)
            .unwrap(),
        Some([20; 16])
    );
    assert_eq!(
        server
            .claim(X, &claim_for(&pair, X, &[60; 16]), AT)
            .unwrap(),
        Some([60; 16])
    );
}

#[test]
fn the_same_sender_again_keeps_its_first_message() {
    let db = Db::new("first-stays");
    let mut server = db.open();
    let pair = pair(&mut server, false);
    let id = [9; 16];
    // The second claim of x names the identities in the other order: other content, valid tag.
    let swapped = pet::claim(
        &key(seed(X)),
        &pair.ids[1],
        &pair.ids[0],
        &as_initiator(),
        &id,
    );
    assert_eq!(
        server.claim(X, &claim_for(&pair, X, &id), AT).unwrap(),
        None
    );
    assert_eq!(server.claim(X, swapped.as_bytes(), AT).unwrap(), None);
    assert_eq!(db.count("SELECT COUNT(*) FROM pending_bindings"), 1);
    // y answers the first message of x, which still waits.
    assert_eq!(
        server.claim(Y, &claim_for(&pair, Y, &id), AT).unwrap(),
        Some(id)
    );
}

#[test]
fn a_repeat_for_a_bound_pair_gives_the_pair_id_again() {
    for registration in [false, true] {
        let db = Db::new("repeat");
        let mut server = db.open();
        let pair = pair(&mut server, registration);
        let message = if registration {
            pair.first.clone()
        } else {
            claim_for(&pair, X, &CLAIMED)
        };
        let again = |server: &mut Server, account, message: &[u8]| {
            if registration {
                server.register(account, message, AT)
            } else {
                server.claim(account, message, AT)
            }
        };
        let states = db.count("SELECT COUNT(*) FROM pet_states");
        let pair_id = again(&mut server, X, &message).unwrap().unwrap();
        assert_eq!(again(&mut server, X, &message).unwrap(), Some(pair_id));
        assert_eq!(db.count("SELECT COUNT(*) FROM pet_states"), states);
        assert_eq!(db.count("SELECT COUNT(*) FROM bindings"), 1);
        // A wrong tag, a third account and other content for the same pair_id stay refused.
        let mut flipped = message.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert!(matches!(
            again(&mut server, X, &flipped),
            Err(ServerError::Proximity(Error::AuthFailed))
        ));
        assert!(matches!(
            again(&mut server, Z, &message),
            Err(ServerError::Proximity(Error::AuthFailed))
        ));
        if !registration {
            let swapped = pet::claim(
                &key(seed(X)),
                &pair.ids[1],
                &pair.ids[0],
                &as_initiator(),
                &pair_id,
            );
            assert!(matches!(
                server.claim(X, swapped.as_bytes(), AT),
                Err(ServerError::Proximity(Error::AuthFailed))
            ));
        }
    }
}

#[test]
fn advance_keys_moves_every_key_to_today() {
    let db = Db::new("advance");
    let mut server = db.open();
    let _pair = pair(&mut server, false);
    let midnight = (u64::from(DAY) + 1) * 86_400;
    let grace = u64::from(CONFIG.grace_s);
    assert_eq!(server.advance_keys(AT).unwrap(), AdvanceReport::default());
    assert_eq!(server.advance_keys(midnight + 10).unwrap().advanced, 3);
    assert_eq!(
        db.count(&format!(
            "SELECT COUNT(*) FROM accounts WHERE key_day = {}",
            DAY + 1
        )),
        3
    );
    // The key of the day before is kept during the grace and leaves the database after it.
    assert_eq!(
        db.count("SELECT MIN(length(server_key)) FROM accounts"),
        127
    );
    assert_eq!(
        server.advance_keys(midnight + grace + 1).unwrap().advanced,
        3
    );
    assert_eq!(db.count("SELECT MAX(length(server_key)) FROM accounts"), 87);
    assert_eq!(
        server.advance_keys(midnight + grace + 2).unwrap().advanced,
        0
    );
    // A key that lies too many days behind stays for its devices to renew; the others still advance.
    let far = midnight + 86_400 * 500;
    let report = server.advance_keys(far).unwrap();
    assert_eq!((report.advanced, report.expired, report.corrupt), (0, 3, 0));
}

#[test]
fn a_stored_key_only_moves_forward() {
    let db = Db::new("save-key");
    let mut server = db.open();
    let _pair = pair(&mut server, false);
    let midnight = (u64::from(DAY) + 1) * 86_400;
    let save = |server: &mut Server, account: &Account| {
        let tx = server.conn.transaction().unwrap();
        save_key(&tx, account).unwrap();
        tx.commit().unwrap();
    };
    let length = || db.count("SELECT length(server_key) FROM accounts WHERE account_id = 1");
    let day = || db.count("SELECT key_day FROM accounts WHERE account_id = 1");
    let with_previous = server.account(X, midnight + 10).unwrap();
    let without = server.account(X, midnight + 700).unwrap();
    let mut old = server.account(X, AT).unwrap();
    // A later day replaces the key, and so does the same day with the key of the day before dropped.
    save(&mut server, &with_previous);
    assert_eq!((day(), length()), (i64::from(DAY) + 1, 127));
    save(&mut server, &without);
    assert_eq!(length(), 87);
    // The request that kept the key of the day before lost: it must not bring that key back.
    save(&mut server, &with_previous);
    assert_eq!(length(), 87);
    // Nor an earlier day, even if its writer believes it advanced the key.
    old.stored = (0, 0);
    save(&mut server, &old);
    assert_eq!(day(), i64::from(DAY) + 1);
}

#[test]
fn a_retired_pair_refuses_everyone_and_stays_a_tombstone() {
    let db = Db::new("retire");
    let mut server = db.open();
    let mut pair = pair(&mut server, false);
    slot(&mut server, &mut pair, 0, Some(VIENNA), Some(VIENNA));
    let out = next(&mut pair, 1);
    let now = slot_time(1);
    assert_eq!(db.count("SELECT COUNT(*) FROM pet_states"), 2);
    // z is no member: the pair does not exist for it, and nothing changes.
    let before = db.bytes();
    assert!(matches!(
        server.retire_pair(Z, &CLAIMED),
        Err(ServerError::NotBound)
    ));
    assert!(matches!(
        server.retire_pair(X, &[1; 16]),
        Err(ServerError::NotBound)
    ));
    assert_eq!(db.bytes(), before);
    db.exec(&format!(
        "INSERT INTO pending_bindings VALUES (x'{}', 1, x'00', 3, {AT})",
        "03".repeat(16)
    ));
    server.retire_pair(Y, &CLAIMED).unwrap();
    server.retire_pair(X, &CLAIMED).unwrap();
    assert_eq!(db.count("SELECT COUNT(*) FROM pending_bindings"), 0);
    assert_eq!(db.count("SELECT COUNT(*) FROM pet_states"), 0);
    assert_eq!(db.count("SELECT COUNT(*) FROM bindings WHERE epoch = 0"), 1);
    for account in [X, Y] {
        assert!(matches!(
            server.store_responder(account, out[0].responder.as_bytes(), now),
            Err(ServerError::Retired)
        ));
    }
    assert!(matches!(
        server.store_responder(Z, out[0].responder.as_bytes(), now),
        Err(ServerError::NotBound)
    ));
    // The pair_id is never bound again, and not a repeat either.
    assert!(matches!(
        server.claim(X, &claim_for(&pair, X, &CLAIMED), now),
        Err(ServerError::Proximity(Error::AuthFailed))
    ));
}

#[test]
fn a_renewed_key_fails_requests_that_started_with_the_old_one() {
    let db = Db::new("renew");
    let mut server = db.open();
    let mut pair = pair(&mut server, false);
    slot(&mut server, &mut pair, 0, Some(VIENNA), Some(VIENNA));
    let out = next(&mut pair, 1);
    let now = slot_time(1);
    let started = server
        .prepare_store(Y, out[1].responder.as_bytes(), now)
        .unwrap();
    let renewed = key_with(0x77, pair.ids[1].fingerprint());
    server.renew_account_key(Y, &renewed).unwrap();
    assert!(matches!(server.commit(started), Err(ServerError::Retry)));
    // The key of another identity, and an account that does not exist.
    let other = key_with(0x77, pair.ids[0].fingerprint());
    assert!(matches!(
        server.renew_account_key(Y, &other),
        Err(ServerError::IdentityMismatch)
    ));
    assert!(matches!(
        server.renew_account_key(99, &renewed),
        Err(ServerError::UnknownAccount)
    ));
    // A key of an earlier day than the stored one stays refused; a later one is taken.
    let fingerprint = pair.ids[1].fingerprint();
    assert!(matches!(
        server.renew_account_key(Y, &key_on(0x78, fingerprint, DAY - 1)),
        Err(ServerError::StaleKey)
    ));
    server
        .renew_account_key(Y, &key_on(0x77, fingerprint, DAY + 1))
        .unwrap();
    assert!(matches!(
        server.renew_account_key(Y, &renewed),
        Err(ServerError::StaleKey)
    ));
    server
        .renew_account_key(Y, &key_on(0x77, fingerprint, DAY))
        .unwrap_err();
    server
        .renew_account_key(Y, &key_on(0x77, fingerprint, DAY + 1))
        .unwrap();
    // Messages tagged with the old key no longer pass.
    assert!(matches!(
        server.store_responder(Y, out[1].responder.as_bytes(), now),
        Err(ServerError::Proximity(_))
    ));
}

#[test]
fn a_removed_account_keeps_only_its_fingerprint() {
    let db = Db::new("remove");
    let mut server = db.open();
    let mut pair = pair(&mut server, false);
    slot(&mut server, &mut pair, 0, Some(VIENNA), Some(VIENNA));
    let out = next(&mut pair, 1);
    let now = slot_time(1);
    // z waits for y in a pair of its own; removing z deletes that and retires nothing else.
    let from_z = pet::claim(
        &key(seed(Z)),
        &pair.ids[2],
        &pair.ids[1],
        &as_initiator(),
        &[9; 16],
    );
    assert_eq!(server.claim(Z, from_z.as_bytes(), AT).unwrap(), None);
    server.remove_account(Z).unwrap();
    assert_eq!(db.count("SELECT COUNT(*) FROM pending_bindings"), 0);
    assert_eq!(db.count("SELECT COUNT(*) FROM bindings WHERE epoch = 1"), 1);
    server.remove_account(Y).unwrap();
    assert!(matches!(
        server.store_responder(Y, out[1].responder.as_bytes(), now),
        Err(ServerError::UnknownAccount)
    ));
    assert!(matches!(
        server.store_responder(X, out[0].responder.as_bytes(), now),
        Err(ServerError::Retired)
    ));
    assert_eq!(db.count("SELECT COUNT(*) FROM pet_states"), 0);
    assert_eq!(
        db.count(
            "SELECT COUNT(*) FROM accounts WHERE account_id = 2 AND server_key IS NULL \
             AND length(fingerprint) = 48"
        ),
        1
    );
    assert!(
        server
            .add_account(5, &key_with(0x55, pair.ids[1].fingerprint()))
            .is_err()
    );
    assert!(matches!(
        server.remove_account(99),
        Err(ServerError::UnknownAccount)
    ));
}

#[test]
fn an_identity_belongs_to_a_limited_number_of_pairs() {
    let db = Db::new("pairs");
    let mut server = db.open();
    let pair = pair(&mut server, false);
    // `pair` bound the first one.
    for n in 1..u8::try_from(MAX_PAIRS_PER_ACCOUNT).unwrap() {
        let id = [100 + n; 16];
        assert_eq!(
            server.claim(X, &claim_for(&pair, X, &id), AT).unwrap(),
            None
        );
        assert_eq!(
            server.claim(Y, &claim_for(&pair, Y, &id), AT).unwrap(),
            Some(id)
        );
    }
    let id = [200; 16];
    assert_eq!(
        server.claim(X, &claim_for(&pair, X, &id), AT).unwrap(),
        None
    );
    assert!(matches!(
        server.claim(Y, &claim_for(&pair, Y, &id), AT),
        Err(ServerError::TooManyPairs)
    ));
    // A retired pair no longer counts.
    server.retire_pair(X, &[101; 16]).unwrap();
    assert_eq!(
        server.claim(Y, &claim_for(&pair, Y, &id), AT).unwrap(),
        Some(id)
    );
}

#[test]
fn a_clock_that_went_back_is_refused() {
    let db = Db::new("clock");
    let mut server = db.open();
    let mut pair = pair(&mut server, false);
    slot(&mut server, &mut pair, 0, Some(VIENNA), Some(VIENNA));
    let out = next(&mut pair, 1);
    let seen = slot_time(0);
    let tolerance = u64::try_from(CLOCK_TOLERANCE_S).unwrap();
    let before = db.bytes();
    let behind = seen - tolerance - 1;
    assert!(matches!(
        server.store_responder(Y, out[1].responder.as_bytes(), behind),
        Err(ServerError::ClockBehind)
    ));
    assert!(matches!(
        server.claim(X, &claim_for(&pair, X, &[9; 16]), behind),
        Err(ServerError::ClockBehind)
    ));
    assert!(matches!(
        server.advance_keys(behind),
        Err(ServerError::ClockBehind)
    ));
    assert_eq!(db.bytes(), before);
    // Within the tolerance a request still goes through, and the time of the database does not move back.
    server.advance_keys(seen - tolerance).unwrap();
    assert_eq!(
        db.count("SELECT last_seen_unix_s FROM server_clock"),
        i64::try_from(seen).unwrap()
    );
    // A time beyond what the database stores is an error, not a wrapped number.
    assert!(matches!(
        server.advance_keys(u64::MAX),
        Err(ServerError::Proximity(Error::Internal))
    ));
    assert!(matches!(
        server.claim(X, &claim_for(&pair, X, &[9; 16]), u64::MAX),
        Err(ServerError::Proximity(Error::Internal))
    ));
}

#[test]
fn the_connection_is_set_up_for_durability_and_integrity() {
    let db = Db::new("pragma");
    let server = db.open();
    let pragma = |name: &str| -> i64 {
        server
            .conn
            .query_row(&format!("PRAGMA {name}"), [], |row| row.get(0))
            .unwrap()
    };
    assert_eq!(pragma("synchronous"), 2);
    assert_eq!(pragma("secure_delete"), 1);
    assert_eq!(pragma("foreign_keys"), 1);
}

#[cfg(unix)]
#[test]
fn a_new_database_file_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let db = Db::new("mode");
    drop(db.open());
    let mode = std::fs::metadata(&db.0).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_raised_epoch_between_read_and_write_fails_the_write() {
    let db = Db::new("epoch-race");
    let mut server = db.open();
    let mut pair = pair(&mut server, false);
    slot(&mut server, &mut pair, 0, Some(VIENNA), Some(VIENNA));
    let out = next(&mut pair, 1);
    let started = server
        .prepare_store(Y, out[1].responder.as_bytes(), slot_time(1))
        .unwrap();
    db.open().raise_epoch().unwrap();
    assert!(matches!(server.commit(started), Err(ServerError::Retired)));
}

#[test]
fn stored_data_that_does_not_parse_is_corrupt_not_refused() {
    let setup = |name: &str| {
        let db = Db::new(name);
        let mut server = db.open();
        let mut pair = pair(&mut server, false);
        slot(&mut server, &mut pair, 0, Some(VIENNA), Some(VIENNA));
        let out = next(&mut pair, 1);
        (db, server, pair, out)
    };
    let now = slot_time(1);
    for damage in [
        "UPDATE pet_states SET state = x'00'",
        "UPDATE accounts SET server_key = x'00' WHERE account_id = 2",
        "UPDATE bindings SET initiator = x'00'",
        "DELETE FROM server_clock",
    ] {
        let (db, mut server, _pair, out) = setup("corrupt");
        db.exec(damage);
        let result = server.store_responder(Y, out[1].responder.as_bytes(), now);
        assert!(
            matches!(result, Err(ServerError::Corrupt)),
            "{damage}: {result:?}"
        );
    }
    // A waiting message of someone else that does not parse.
    let (db, mut server, pair, _) = setup("corrupt-pending");
    db.exec(&format!(
        "INSERT INTO pending_bindings VALUES (x'{}', 1, x'00', 3, {AT})",
        "09".repeat(16)
    ));
    let result = server.claim(X, &claim_for(&pair, X, &[9; 16]), AT);
    assert!(matches!(result, Err(ServerError::Corrupt)), "{result:?}");
}

#[test]
fn a_clock_far_ahead_is_recovered_by_resetting_the_clock() {
    let db = Db::new("clock-ahead");
    let mut server = db.open();
    let pair = pair(&mut server, false);
    let ahead = AT + 100 * 86_400;
    assert_eq!(server.advance_keys(ahead).unwrap().advanced, 3);
    // Every request at the right time fails now.
    let message = claim_for(&pair, X, &[9; 16]);
    assert!(matches!(
        server.claim(X, &message, AT),
        Err(ServerError::ClockBehind)
    ));
    server.reset_clock(AT).unwrap();
    // The clock passes again. The keys stayed forward, so the tag of the old day expires.
    assert!(matches!(
        server.claim(X, &message, AT),
        Err(ServerError::Proximity(Error::Expired))
    ));
    assert_eq!(server.advance_keys(AT).unwrap().advanced, 0);
}

#[test]
fn advance_keys_without_a_written_key_leaves_the_clock() {
    let db = Db::new("clock-idle");
    let mut server = db.open();
    let _pair = pair(&mut server, false);
    let seen = db.count("SELECT last_seen_unix_s FROM server_clock");
    assert_eq!(server.advance_keys(AT + 100).unwrap().advanced, 0);
    assert_eq!(db.count("SELECT last_seen_unix_s FROM server_clock"), seen);
}

#[test]
fn one_corrupt_key_does_not_stop_the_daily_advance() {
    let db = Db::new("advance-corrupt");
    let mut server = db.open();
    let _pair = pair(&mut server, false);
    db.exec("UPDATE accounts SET server_key = x'00' WHERE account_id = 2");
    let midnight = (u64::from(DAY) + 1) * 86_400;
    let report = server.advance_keys(midnight + 10).unwrap();
    assert_eq!((report.advanced, report.expired, report.corrupt), (2, 0, 1));
}

#[test]
fn the_clock_is_checked_again_at_the_write() {
    let db = Db::new("clock-commit");
    let mut server = db.open();
    let mut pair = pair(&mut server, false);
    slot(&mut server, &mut pair, 0, Some(VIENNA), Some(VIENNA));
    let out = next(&mut pair, 1);
    let started = server
        .prepare_store(Y, out[1].responder.as_bytes(), slot_time(1))
        .unwrap();
    // Another node wrote a much later time after this request read the clock.
    db.exec("UPDATE server_clock SET last_seen_unix_s = last_seen_unix_s + 1000");
    assert!(matches!(
        server.commit(started),
        Err(ServerError::ClockBehind)
    ));
}

#[cfg(unix)]
#[test]
fn a_symlink_is_not_a_database_path() {
    let db = Db::new("symlink");
    let link = db.1.join("link.db");
    std::os::unix::fs::symlink(db.1.join("elsewhere.db"), &link).unwrap();
    assert!(matches!(
        Server::open(&link, CONFIG),
        Err(ServerError::Io(_))
    ));
    assert!(!db.1.join("elsewhere.db").exists());
}
