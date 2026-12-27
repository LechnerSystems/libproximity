// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The equality test under valgrind, see `pairing/constant_time.rs`.
//!
//! Secret are the pair key, the chain keys, the day keys, B's cell, A's candidates and padding, everything
//! computed from them and the result up to the API.

use super::super::constant_time::{
    assert_constant_time, is_secret, make_public, make_secret, publish,
};
use super::super::identity;
use super::*;

const PAIR: PairId = [3; 16];
const DAY: u32 = 19_675;
const MIDNIGHT: u64 = (DAY as u64 + 1) * 86_400;
const NOW: u64 = MIDNIGHT - 7200;
const VIENNA: LatLng = LatLng {
    lat: 48.2082,
    lng: 16.3738,
};
const CONFIG: PetConfig = PetConfig {
    side_m: 4000,
    radius_m: 1000,
    margin_m: 500,
    slot_s: 600,
    canaries: 7,
    not_after_unix_s: NOW + 30 * 86_400,
    min_interval_s: 600,
    allow_unverified: true,
};

/// Both chains of one side from a secret pair key.
fn secret_chains(drew_key: bool) -> (ChainKey, ChainKey) {
    let mut k_ab = [0x11; 32];
    make_secret(&mut k_ab);
    let pair = assert_constant_time("chains", || {
        chains(
            PairKey::from_channel(k_ab, drew_key),
            PAIR,
            &CONFIG,
            NOW,
            None,
        )
    })
    .unwrap();
    assert!(is_secret(&pair.0.key[..]) && is_secret(&pair.1.key[..]));
    pair
}

/// B's and A's chain of direction 0 at counter 5, both with a secret key.
fn running_chains() -> (ChainKey, ChainKey) {
    let (mut b, mut a) = (secret_chains(true).0, secret_chains(false).1);
    for chain in [&mut b, &mut a] {
        assert_constant_time("ChainKey::advance", || chain.advance(5)).unwrap();
        assert!(is_secret(&chain.key[..]));
    }
    (b, a)
}

/// A server key of day `DAY` from the secret key of an exchange, for the account of `peer`.
fn secret_server_key(seed: u8, peer: [u8; 48]) -> ServerKey {
    let mut k_c = [seed; 32];
    make_secret(&mut k_c);
    let k_c = PairKey::from_exchange(Zeroizing::new(k_c), Purpose::Server, false, true, peer);
    let key = assert_constant_time("ServerKey::new", || ServerKey::new(k_c, DAY)).unwrap();
    assert!(is_secret(key.current()));
    key
}

/// Message bytes as the network and the server see them: public, whatever they were computed from.
fn sent(message: &[u8]) -> Vec<u8> {
    let mut bytes = message.to_vec();
    publish(&mut bytes);
    bytes
}

/// One run with B in `cell` and A with the candidates `set`, up to the server's answer. Returns A's chain,
/// ready for [`finish`].
fn run(cell: u32, set: &[u32]) -> (ChainKey, ServerBatch) {
    let (mut b_chain, mut a_chain) = running_chains();
    let (b_key, a_key) = (
        secret_server_key(0x22, [1; 48]),
        secret_server_key(0x44, [2; 48]),
    );

    let mut own = [u64::from(cell); MAX_ENTRIES];
    make_secret(&mut own);
    let day_key = b_key.own_key(NOW).unwrap();
    let salt = *random().unwrap();
    let from_b = assert_constant_time("respond", || {
        respond(&mut b_chain, day_key, DAY, &own, CANARY, salt)
    })
    .unwrap();
    let from_b = ResponderBatch::from_bytes(&sent(from_b.as_bytes())).unwrap();

    let mut set = set.to_vec();
    make_secret(&mut set);
    let mut pads: [u64; MAX_ENTRIES] = core::array::from_fn(|i| PAD_BASE + i as u64);
    make_secret(&mut pads);
    let day_key = a_key.own_key(NOW).unwrap();
    let from_a = assert_constant_time("ask", || ask(&mut a_chain, day_key, DAY, &set, &pads));
    let from_a = InitiatorBatch::from_bytes(&sent(from_a.unwrap().as_bytes())).unwrap();

    let state = PetServerState::default();
    let state = assert_constant_time("server_store", || {
        server_store(&b_key, &state, &from_b, NOW)
    })
    .unwrap();
    assert!(is_secret(&state.pending[0].r.0[..]));
    let (answer, _) = assert_constant_time("server_eval", || {
        server_eval(&a_key, &state, &from_a, NOW, 600)
    })
    .unwrap();
    let answer = ServerBatch::from_bytes(&sent(answer.as_bytes())).unwrap();
    (a_chain, answer)
}

#[test]
#[ignore = "needs valgrind, see pairing/constant_time.rs"]
fn constant_time_equality_test() {
    let cell = cell(CONFIG.side_m, VIENNA).unwrap();
    // Every position of the match among the candidates, and no match.
    for (set, matches) in [
        ([cell, cell + 1, cell + 2], true),
        ([cell - 1, cell, cell + 1], true),
        ([cell - 2, cell - 1, cell], true),
        ([cell - 1, cell + 1, cell + 2], false),
    ] {
        let (mut chain, answer) = run(cell, &set);
        let mut result = [assert_constant_time("finish", || {
            finish(&mut chain, &answer)
        })];
        // The result is public here: `finish` hands it to the application.
        publish(&mut result);
        assert_eq!(result, [Ok(matches)]);
        assert!(is_secret(&chain.key[..]));
    }
}

/// Every single entry changed by the server: a canary ends the chain, another entry does not. Which entry is a
/// canary shows only in the result.
#[test]
#[ignore = "needs valgrind, see pairing/constant_time.rs"]
fn constant_time_canaries() {
    let cell = cell(CONFIG.side_m, VIENNA).unwrap();
    let (chain, answer) = run(cell, &[cell]);
    let stored = chain.export();
    let mut tampered = 0;
    for i in 0..chain.entries() {
        let mut chain =
            assert_constant_time("ChainKey::from_bytes", || ChainKey::from_bytes(&stored)).unwrap();
        let mut answer = answer.clone();
        answer.0.values[i] = add(answer.0.values[i], 1);
        let mut result = [assert_constant_time("finish", || {
            finish(&mut chain, &answer)
        })];
        // Both are public here, the error and the hit. Only a hit was computed from secrets.
        let secret = is_secret(&result);
        make_public(&mut result);
        match result[0] {
            Err(e) => {
                assert_eq!(e, Error::RunTampered);
                tampered += 1;
            }
            Ok(_) => assert!(secret),
        }
    }
    assert_eq!(tampered, CONFIG.canaries);
}

/// The calls of the application, with secret keys and with or without a public position. How a position
/// becomes cells is not covered, see `pairing/constant_time.rs`.
#[test]
#[ignore = "needs valgrind, see pairing/constant_time.rs"]
fn constant_time_batches_of_the_api() {
    for p in [Some(VIENNA), None] {
        let (mut b_chain, mut a_chain) = running_chains();
        let key = secret_server_key(0x22, [1; 48]);
        let batch = assert_constant_time("responder_batch", || {
            responder_batch(&mut b_chain, &key, p, NOW)
        });
        sent(batch.unwrap().as_bytes());
        let batch = assert_constant_time("initiator_batch", || {
            initiator_batch(&mut a_chain, &key, p, NOW)
        });
        sent(batch.unwrap().as_bytes());
    }
}

/// Storing and loading of a chain with its key and its last cell, and a renewal that takes over the cell.
#[test]
#[ignore = "needs valgrind, see pairing/constant_time.rs"]
fn constant_time_stored_chain() {
    let (mut chain, _) = running_chains();
    let mut last = [cell(CONFIG.side_m, VIENNA).unwrap()];
    make_secret(&mut last);
    chain.last_cell = Some((last[0], NOW / 600));
    chain.last_sent = NOW;
    let stored = assert_constant_time("ChainKey::export", || chain.export());
    let mut chain =
        assert_constant_time("ChainKey::from_bytes", || ChainKey::from_bytes(&stored)).unwrap();
    assert!(is_secret(&chain.key[..]));
    let renewed = assert_constant_time("chains with a previous chain", || {
        let k_ab = PairKey::from_channel([0x12; 32], true);
        chains(k_ab, PAIR, &CONFIG, NOW, Some(&mut chain))
    });
    let (cell, _) = renewed.unwrap().0.last_cell.unwrap();
    assert!(is_secret(&[cell]));
}

/// The daily ratchet, the three day keys a server accepts, the check of a tag and a wrong tag.
#[test]
#[ignore = "needs valgrind, see pairing/constant_time.rs"]
fn constant_time_server_key() {
    let (own, _) = identity::generate().unwrap();
    let (peer, _) = identity::generate().unwrap();
    let mut key = secret_server_key(0x22, own.fingerprint());
    let k_ab = PairKey::from_channel([0x11; 32], true);
    let claimed = assert_constant_time("claim", || claim(&key, &own, &peer, &k_ab, &PAIR));
    let mut claimed = sent(claimed.as_bytes());
    for expected in [Ok(None), Err(Error::AuthFailed)] {
        let message = PairClaim::from_bytes(&claimed).unwrap();
        let bound = assert_constant_time("server_claim", || {
            server_claim(&key, &message, NOW, None, false)
        });
        assert_eq!(bound, expected);
        // The second round has a wrong tag.
        *claimed.last_mut().unwrap() ^= 1;
    }

    assert_constant_time("ServerKey::day_key of tomorrow", || {
        key.day_key(DAY + 1, MIDNIGHT - 1).map(drop)
    })
    .unwrap();
    assert_constant_time("ServerKey::advance", || key.advance(MIDNIGHT, 600)).unwrap();
    let key = assert_constant_time("ServerKey::export and from_bytes", || {
        ServerKey::from_bytes(&key.export())
    })
    .unwrap();
    for day in [DAY, DAY + 1] {
        let day_key =
            assert_constant_time("ServerKey::day_key", || key.day_key(day, MIDNIGHT)).unwrap();
        assert!(is_secret(&day_key[..]));
    }
}
