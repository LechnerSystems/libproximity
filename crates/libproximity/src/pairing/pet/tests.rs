// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::super::ake::{self, Purpose};
use super::super::identity::{self, IdentityKey, Peer};
use super::super::{HEADER_LEN, hex, kem};
use super::cells::{K_LARGE, K_SMALL};
use super::*;
use crate::grid::destination;

const PAIR: PairId = [3; 16];
/// Clock of the tests, its UTC day and the age up to which the server answers.
const AT: u64 = 1_700_000_000;
const DAY: u32 = 19_675;
const MIDNIGHT: u64 = (DAY as u64 + 1) * 86_400;
const MAX_AGE: u32 = 600;
/// K = 4 and C = 4, so n = 8.
const CONFIG: PetConfig = PetConfig {
    side_m: 4000,
    radius_m: 1000,
    margin_m: 500,
    slot_s: 600,
    canaries: 4,
    not_after_unix_s: AT + 86_400,
    min_interval_s: 600,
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

/// The server's copy of a server key of day `DAY` from `seed`, bound to the account of `client`: the
/// exchange of purpose `Server` authenticated that identity key.
fn bound(seed: u8, client: &IdentityKey) -> ServerKey {
    ServerKey::new(
        PairKey::from_exchange(
            Zeroizing::new([seed; 32]),
            Purpose::Server,
            false,
            false,
            client.fingerprint(),
        ),
        DAY,
    )
    .unwrap()
}

/// The server keys of A and of B on day `DAY`.
fn keys() -> (ServerKey, ServerKey) {
    (
        ServerKey::new(
            PairKey::from_exchange(
                Zeroizing::new([0x44; 32]),
                Purpose::Server,
                false,
                true,
                [0x5a; 48],
            ),
            DAY,
        )
        .unwrap(),
        ServerKey::new(
            PairKey::from_exchange(
                Zeroizing::new([0x22; 32]),
                Purpose::Server,
                false,
                true,
                [0x5a; 48],
            ),
            DAY,
        )
        .unwrap(),
    )
}

fn chains_with(config: &PetConfig, pair_id: PairId) -> (ChainKey, ChainKey) {
    super::chains(
        PairKey::from_channel([0x11; 32], true),
        pair_id,
        config,
        AT,
        None,
    )
    .unwrap()
}

/// The chain after a step to `counter`.
fn at(mut chain: ChainKey, counter: u64) -> ChainKey {
    chain.advance(counter).unwrap();
    chain
}

/// B's chain of direction 0 at `counter`: the initiator of the key exchange responds in it.
fn chain_at(counter: u64) -> ChainKey {
    at(chains_with(&CONFIG, PAIR).0, counter)
}

/// A's chain of direction 0: the side that did not start the key exchange asks in it. Same key as B's.
fn asking_with(config: &PetConfig, pair_id: PairId) -> ChainKey {
    super::chains(
        PairKey::from_channel([0x11; 32], false),
        pair_id,
        config,
        AT,
        None,
    )
    .unwrap()
    .1
}

/// A's chain of direction 0 at `counter`.
fn a_chain_at(counter: u64) -> ChainKey {
    at(asking_with(&CONFIG, PAIR), counter)
}

/// B's batch with the value `b` in every entry that is not a canary.
fn respond(
    chain: &mut ChainKey,
    day_key: &[u8; 32],
    day: u32,
    b: u64,
    canary: u64,
    salt: [u8; 16],
) -> Result<ResponderBatch, Error> {
    super::respond(chain, day_key, day, &[b; MAX_ENTRIES], canary, salt)
}

/// A's batch for the candidates `set`, with fresh random padding as in [`initiator_batch`].
fn ask(
    chain: &mut ChainKey,
    day_key: &[u8; 32],
    day: u32,
    set: &[u32],
) -> Result<InitiatorBatch, Error> {
    super::ask(chain, day_key, day, set, &*fill(PAD_BASE)?)
}

/// One run in direction 0 with B's value `b` and A's candidates. Returns what A learns.
fn run(b: u64, set: &[u32], counter: u64) -> Result<bool, Error> {
    let (ka, kb) = keys();
    let from_b = respond(
        &mut chain_at(counter),
        kb.current(),
        DAY,
        b,
        CANARY,
        *random()?,
    )?;
    let state = server_store(&kb, &PetServerState::default(), &from_b, AT)?;
    let mut a_chain = a_chain_at(counter);
    let question = ask(&mut a_chain, ka.current(), DAY, set)?;
    let (answer, state) = server_eval(&ka, &state, &question, AT, MAX_AGE)?;
    assert!(state.pending().is_empty());
    finish(&mut a_chain, &answer)
}

/// One run through the public functions with the positions of B and A.
fn run_at(
    b_chain: &mut ChainKey,
    a_chain: &mut ChainKey,
    b: Option<LatLng>,
    a: Option<LatLng>,
    now: u64,
) -> Result<bool, Error> {
    let (ka, kb) = keys();
    let from_b = responder_batch(b_chain, &kb, b, now)?;
    let state = server_store(&kb, &PetServerState::default(), &from_b, now)?;
    a_chain.advance(from_b.counter())?;
    let question = initiator_batch(a_chain, &ka, a, now)?;
    let (answer, _) = server_eval(&ka, &state, &question, now, MAX_AGE)?;
    finish(a_chain, &answer)
}

/// A fresh pair of chains of direction 0 for B and A, with B before its first counter.
fn fresh(config: &PetConfig) -> (ChainKey, ChainKey) {
    (
        at(chains_with(config, PAIR).0, 1),
        asking_with(config, PAIR),
    )
}

#[test]
fn chains_need_a_valid_config() {
    let start = |config: PetConfig| {
        super::chains(
            PairKey::from_channel([1; 32], true),
            PAIR,
            &config,
            AT,
            None,
        )
        .map(|_| ())
    };
    assert_eq!(start(CONFIG), Ok(()));
    let lifetime = PetConfig {
        not_after_unix_s: AT + MAX_CHAIN_LIFETIME_S,
        canaries: MAX_CANARIES,
        ..CONFIG
    };
    assert_eq!(start(lifetime), Ok(()));
    for bad in [
        PetConfig {
            side_m: 999,
            ..CONFIG
        },
        PetConfig {
            side_m: 20_001,
            ..CONFIG
        },
        PetConfig {
            radius_m: 999,
            ..CONFIG
        },
        // (1000 + 500) · 1.08 is more than 0.9 · 1500.
        PetConfig {
            side_m: 1500,
            ..CONFIG
        },
        PetConfig {
            slot_s: 0,
            ..CONFIG
        },
        PetConfig {
            min_interval_s: 0,
            ..CONFIG
        },
        // Not a whole number of slots: two batches could fall into one slot, the second with the old cell.
        PetConfig {
            slot_s: 400,
            min_interval_s: 600,
            ..CONFIG
        },
        // No margin, or one so small that the sticky rule does nothing.
        PetConfig {
            margin_m: MIN_MARGIN_M - 1,
            ..CONFIG
        },
        // Faster than the floor, even with a short slot.
        PetConfig {
            slot_s: 60,
            min_interval_s: MIN_INTERVAL_S - 1,
            ..CONFIG
        },
        PetConfig {
            min_interval_s: 599,
            ..CONFIG
        },
        PetConfig {
            canaries: MAX_CANARIES + 1,
            ..CONFIG
        },
        PetConfig {
            not_after_unix_s: AT,
            ..CONFIG
        },
        PetConfig {
            not_after_unix_s: AT + MAX_CHAIN_LIFETIME_S + 1,
            ..CONFIG
        },
        // Fewer canaries than candidates: a server that changes every other entry stays unnoticed too often.
        PetConfig {
            canaries: K_SMALL - 1,
            ..CONFIG
        },
        PetConfig {
            side_m: 2000,
            canaries: K_LARGE - 1,
            ..CONFIG
        },
    ] {
        assert_eq!(start(bad), Err(Error::InvalidConfig), "{bad:?}");
    }
    let (chain, _) = chains_with(&CONFIG, PAIR);
    assert_eq!(chain.entries(), usize::from(K_SMALL) * 2);
    let (chain, _) = chains_with(
        &PetConfig {
            side_m: 2000,
            canaries: K_LARGE,
            ..CONFIG
        },
        PAIR,
    );
    assert_eq!(chain.entries(), usize::from(K_LARGE) * 2);
}

#[test]
fn close_parties_match_and_far_ones_do_not() {
    let near = destination(VIENNA, 1.0, 900.0);
    let (mut b, mut a) = fresh(&CONFIG);
    assert_eq!(
        run_at(&mut b, &mut a, Some(VIENNA), Some(near), AT),
        Ok(true)
    );
    let (mut b, mut a) = fresh(&CONFIG);
    assert_eq!(
        run_at(&mut b, &mut a, Some(VIENNA), Some(GRAZ), AT),
        Ok(false)
    );
}

/// Pairs within `d` across strip edges, the 180th meridian, 80° S and just below 84° N all match.
#[test]
fn close_parties_match_at_every_seam() {
    let mut random = super::cells::tests::random_numbers(11);
    let config = PetConfig {
        side_m: 2000,
        canaries: 7,
        ..CONFIG
    };
    for (lat, lng) in [
        (48.0, 16.0),
        (0.0, 179.99),
        (-80.0, -179.99),
        (83.995, 179.99),
        (-79.0, 0.0),
        (47.999, -180.0),
    ] {
        for _ in 0..20 {
            let b = destination(LatLng { lat, lng }, random() * 6.3, random() * 3000.0);
            let a = destination(b, random() * 6.3, 1000.0 * random());
            if crate::grid::validate(a).is_err() || crate::grid::validate(b).is_err() {
                continue;
            }
            let (mut b_chain, mut a_chain) = fresh(&config);
            assert_eq!(
                run_at(&mut b_chain, &mut a_chain, Some(b), Some(a), AT),
                Ok(true),
                "{a:?} {b:?}"
            );
        }
    }
}

/// The padding, the values without a position and CANARY never match a cell, and B without a position never
/// matches A's padding.
#[test]
fn dummies_never_match() {
    assert!(u64::from(u32::MAX) < CANARY && CANARY < P);
    let set = [7, 9, 11, 13];
    assert_eq!(run(7, &set, 1), Ok(true));
    assert_eq!(run(7, &[], 1), Ok(false));
    for (b, a) in [(None, Some(VIENNA)), (Some(VIENNA), None), (None, None)] {
        let (mut b_chain, mut a_chain) = fresh(&CONFIG);
        assert_eq!(run_at(&mut b_chain, &mut a_chain, b, a, AT), Ok(false));
    }
}

/// A malicious B cannot force a match by sending a guess of A's padding instead of a cell, whatever the number
/// of A's candidates. The former fixed padding `2^32 + 1` matched every unused entry.
#[test]
fn a_peer_cannot_guess_the_padding() {
    let (pads, nowhere) = (fill(PAD_BASE).unwrap(), fill(NOWHERE_BASE).unwrap());
    assert!(pads.iter().all(|x| (PAD_BASE..NOWHERE_BASE).contains(x)));
    assert!(
        nowhere
            .iter()
            .all(|x| (NOWHERE_BASE..NOWHERE_BASE + FILL_RANGE).contains(x))
    );
    assert_ne!(*pads, *fill(PAD_BASE).unwrap());
    for guess in [(1 << 32) + 1, PAD_BASE, NOWHERE_BASE - 1, NOWHERE_BASE] {
        assert_eq!(run(guess, &[], 1), Ok(false));
        assert_eq!(run(guess, &[123_456], 1), Ok(false));
    }
}

/// A malicious A cannot test whether B has no position: B's values then are fresh per entry.
#[test]
fn a_peer_cannot_detect_a_missing_position() {
    let (ka, kb) = keys();
    let from_b = super::respond(
        &mut chain_at(1),
        kb.current(),
        DAY,
        &fill(NOWHERE_BASE).unwrap(),
        CANARY,
        [5; 16],
    )
    .unwrap();
    let state = server_store(&kb, &PetServerState::default(), &from_b, AT).unwrap();
    let guesses = [NOWHERE_BASE as u32, (NOWHERE_BASE + FILL_RANGE - 1) as u32];
    let mut a_chain = a_chain_at(1);
    let question = ask(&mut a_chain, ka.current(), DAY, &guesses).unwrap();
    let (answer, _) = server_eval(&ka, &state, &question, AT, MAX_AGE).unwrap();
    assert_eq!(finish(&mut a_chain, &answer), Ok(false));
}

/// The state buffer is allocated at its exact size (no regrowth that leaves unerased `r_i`), and blindings compare by value.
#[test]
fn server_state_serializes_without_regrowth_and_blindings_compare() {
    let (_, kb) = keys();
    let from_b = respond(&mut chain_at(1), kb.current(), DAY, 7, CANARY, [5; 16]).unwrap();
    let state = server_store(&kb, &PetServerState::default(), &from_b, AT).unwrap();
    let bytes = state.to_bytes();
    assert_eq!(bytes.capacity(), bytes.len());
    let back = PetServerState::from_bytes(&bytes).unwrap();
    assert_eq!(back, state);
    assert_eq!(*back.to_bytes(), *bytes);
    let r = &state.pending[0].r;
    assert!(r == &r.clone());
    let mut other = r.clone();
    other.0[0] ^= 1;
    assert!(r != &other);
    other.0.pop();
    assert!(r != &other);
}

/// An answer at a counter at which A sent no batch fails with `StaleCounter` and leaves the chain usable.
#[test]
fn an_answer_without_an_own_batch_is_refused() {
    let (ka, kb) = keys();
    let salt = *random().unwrap();
    let from_b = respond(&mut chain_at(1), kb.current(), DAY, 7, CANARY, salt).unwrap();
    let state = server_store(&kb, &PetServerState::default(), &from_b, AT).unwrap();
    let question = ask(&mut chain_at(1), ka.current(), DAY, &[8]).unwrap();
    let (answer, _) = server_eval(&ka, &state, &question, AT, MAX_AGE).unwrap();
    // A's own chain at counter 1 never sent a batch.
    let mut a_chain = a_chain_at(1);
    let before = a_chain.export();
    assert_eq!(finish(&mut a_chain, &answer), Err(Error::StaleCounter));
    assert_eq!(a_chain.export(), before);
    let question = ask(&mut a_chain, ka.current(), DAY, &[7]).unwrap();
    let (answer, _) = server_eval(&ka, &state, &question, AT, MAX_AGE).unwrap();
    assert_eq!(finish(&mut a_chain, &answer), Ok(true));
}

/// The key the server knows never becomes a pair key, and a pair key never reaches the server.
#[test]
fn unverified_peers_need_permission() {
    let strict = PetConfig {
        allow_unverified: false,
        ..CONFIG
    };
    let unverified = PairKey::from_channel([0x11; 32], true);
    assert_eq!(
        super::chains(unverified, PAIR, &strict, AT, None).unwrap_err(),
        Error::InvalidConfig
    );
    let verified = PairKey::from_exchange(
        Zeroizing::new([0x11; 32]),
        Purpose::Peer,
        true,
        true,
        [0x5a; 48],
    );
    assert!(super::chains(verified, PAIR, &strict, AT, None).is_ok());
}

/// A renewal cannot turn a verified pair into an unverified one, not even with `allow_unverified`: a server
/// that swaps the key at the renewal would otherwise read the pair from then on.
#[test]
fn a_renewal_keeps_the_verification() {
    let kb = keys().1;
    let key = |verified| {
        PairKey::from_exchange(
            Zeroizing::new([0x12; 32]),
            Purpose::Peer,
            verified,
            true,
            [0x5a; 48],
        )
    };
    let sent = |verified| {
        let mut chain = super::chains(key(verified), PAIR, &CONFIG, AT, None)
            .unwrap()
            .0;
        chain.advance(1).unwrap();
        responder_batch(&mut chain, &kb, Some(VIENNA), AT).unwrap();
        chain
    };
    const { assert!(CONFIG.allow_unverified) };

    let mut old = sent(true);
    let before = old.export();
    assert_eq!(
        super::chains(key(false), PAIR, &CONFIG, AT, Some(&mut old)).map(drop),
        Err(Error::InvalidConfig)
    );
    assert_eq!(old.export(), before);
    let (new, _) = super::chains(key(true), PAIR, &CONFIG, AT, Some(&mut old)).unwrap();
    assert!(new.peer_verified());

    // An unverified pair may stay unverified or become verified.
    for verified in [false, true] {
        let (new, _) =
            super::chains(key(verified), PAIR, &CONFIG, AT, Some(&mut sent(false))).unwrap();
        assert_eq!(new.peer_verified(), verified);
    }
}

#[test]
fn keys_are_used_only_for_their_purpose() {
    let k_c = PairKey::from_exchange(
        Zeroizing::new([0x44; 32]),
        Purpose::Server,
        false,
        true,
        [0x5a; 48],
    );
    assert_eq!(
        super::chains(k_c, PAIR, &CONFIG, AT, None).unwrap_err(),
        Error::InvalidConfig
    );
    let k_ab = PairKey::from_channel([0x11; 32], true);
    assert_eq!(ServerKey::new(k_ab, DAY).unwrap_err(), Error::InvalidConfig);
}

/// More candidates than K give padding only instead of an error, so the slot still has its batch.
#[test]
fn too_many_candidates_give_padding_only() {
    assert_eq!(at_most_k(vec![1, 2, 3, 4], 4), (vec![1, 2, 3, 4], false));
    assert_eq!(at_most_k(vec![1, 2, 3, 4, 5], 4), (vec![], true));
}

/// The role comes from the key, so two honest sides of a pair never ask in the same direction. If they did,
/// the server would read the difference of their cells from `m_A - m_A'`. `a_chain_keeps_its_role` covers a
/// device that swaps its chains.
#[test]
fn the_role_comes_from_the_key() {
    let start = |key: PairKey| super::chains(key, PAIR, &CONFIG, AT, None).unwrap();
    let directions = |(respond, ask): (ChainKey, ChainKey)| (respond.direction(), ask.direction());
    assert_eq!(
        directions(start(PairKey::from_channel([0x11; 32], true))),
        (0, 1)
    );
    assert_eq!(
        directions(start(PairKey::from_channel([0x11; 32], false))),
        (1, 0)
    );
    // The role survives an export.
    let stored = PairKey::from_channel([0x11; 32], false).export();
    let key = PairKey::from_bytes(&stored).unwrap();
    assert!(!key.initiator());
    assert_eq!(directions(start(key)), (1, 0));
}

/// A chain knows its role. If a device swapped its two chains, both sides would ask in one direction with the
/// same `k1_i`, and the server would read the difference of their candidate cells from `m_A - m_A'`.
#[test]
fn a_chain_keeps_its_role() {
    let (ka, kb) = keys();
    let (mut respond, mut ask) = (chain_at(1), a_chain_at(1));
    assert!(respond.responds && !ask.responds);
    let (respond_before, ask_before) = (respond.export(), ask.export());
    assert_eq!(
        initiator_batch(&mut respond, &ka, Some(VIENNA), AT).unwrap_err(),
        Error::InvalidConfig
    );
    assert_eq!(
        responder_batch(&mut ask, &kb, Some(VIENNA), AT).unwrap_err(),
        Error::InvalidConfig
    );
    assert_eq!(
        (respond.export(), ask.export()),
        (respond_before, ask_before)
    );
    // The answer of an honest run does not end a responding chain either.
    let from_b = responder_batch(&mut chain_at(1), &kb, Some(VIENNA), AT).unwrap();
    let state = server_store(&kb, &PetServerState::default(), &from_b, AT).unwrap();
    let question = initiator_batch(&mut ask, &ka, Some(VIENNA), AT).unwrap();
    let (answer, _) = server_eval(&ka, &state, &question, AT, MAX_AGE).unwrap();
    assert_eq!(finish(&mut respond, &answer), Err(Error::InvalidConfig));
    assert_eq!(finish(&mut ask, &answer), Ok(true));
    // The role survives an export.
    assert!(
        ChainKey::from_bytes(&chain_at(1).export())
            .unwrap()
            .responds
    );
    assert!(
        !ChainKey::from_bytes(&a_chain_at(1).export())
            .unwrap()
            .responds
    );
}

/// A new key exchange keeps B's sticky cell and the time of its last batch, so a peer that forces new keys
/// sees neither the cell without the margin nor an extra batch. The old chain is used up.
#[test]
fn new_chains_keep_the_sticky_state() {
    let kb = keys().1;
    let start = |previous: Option<&mut ChainKey>, config: &PetConfig| {
        super::chains(
            PairKey::from_channel([0x12; 32], true),
            PAIR,
            config,
            AT,
            previous,
        )
        .map(|c| c.0)
    };
    let sent = |at: u64| {
        let mut chain = start(None, &CONFIG).unwrap();
        chain.advance(1).unwrap();
        responder_batch(&mut chain, &kb, Some(VIENNA), at).unwrap();
        chain
    };
    let mut old = sent(AT);
    let old_cell = old.last_cell;
    assert!(old_cell.is_some());

    // A renewal with another side length would drop the cell: refused, and the old chain stays usable.
    let other = PetConfig {
        side_m: 2000,
        canaries: K_LARGE,
        ..CONFIG
    };
    assert_eq!(
        start(Some(&mut old), &other).map(drop),
        Err(Error::InvalidConfig)
    );
    assert_eq!(old.not_after_unix_s(), CONFIG.not_after_unix_s);

    let mut new = start(Some(&mut old), &CONFIG).unwrap();
    assert_eq!((new.last_cell, new.last_sent), (old_cell, AT));
    new.advance(1).unwrap();
    assert_eq!(
        responder_batch(&mut new, &kb, Some(VIENNA), AT + 1).unwrap_err(),
        Error::TooSoon
    );
    // The old chain is used up: the peer gets no second budget from it.
    old.advance(2).unwrap();
    assert_eq!(
        responder_batch(&mut old, &kb, Some(VIENNA), AT + 600).unwrap_err(),
        Error::Expired
    );
    // A used-up chain starts no further chains: they would go on with its old cell and time of the last batch
    // next to the new ones.
    let before = old.export();
    assert_eq!(
        start(Some(&mut old), &CONFIG).map(drop),
        Err(Error::Expired)
    );
    assert_eq!(old.export(), before);
    // Without the old chain, the new one would send at once.
    let mut fresh = start(None, &CONFIG).unwrap();
    fresh.advance(1).unwrap();
    assert!(responder_batch(&mut fresh, &kb, Some(VIENNA), AT + 1).is_ok());

    // The asking chain, or one that never sent, would carry nothing over: refused.
    let mut ask = super::chains(
        PairKey::from_channel([0x12; 32], true),
        PAIR,
        &CONFIG,
        AT,
        None,
    )
    .unwrap()
    .1;
    assert_eq!(
        start(Some(&mut ask), &CONFIG).map(drop),
        Err(Error::InvalidConfig)
    );
    let mut unused = start(None, &CONFIG).unwrap();
    assert_eq!(
        start(Some(&mut unused), &CONFIG).map(drop),
        Err(Error::InvalidConfig)
    );
    // An asking chain is refused for its role alone, even with a time of the last batch.
    let mut bytes = ask.export().to_vec();
    bytes[49..57].copy_from_slice(&AT.to_be_bytes());
    let mut asked = ChainKey::from_bytes(&bytes).unwrap();
    assert_eq!(
        start(Some(&mut asked), &CONFIG).map(drop),
        Err(Error::InvalidConfig)
    );
    assert_eq!(asked.not_after_unix_s(), CONFIG.not_after_unix_s);

    // A clock that jumped ahead: the new chains cut the time and the slot back to now.
    let mut ahead = sent(AT + 3_000);
    let healed = start(Some(&mut ahead), &CONFIG).unwrap();
    assert_eq!(healed.last_sent, AT);
    assert_eq!(
        healed.last_cell.map(|(_, slot)| slot),
        Some(AT / u64::from(CONFIG.slot_s))
    );
}

/// An all-zero key is what a tampered chain exports. Without the tamper flag it is refused, so a lost flag
/// cannot turn the chain into one whose masks the server can compute.
#[test]
fn a_zero_key_needs_the_tamper_flag() {
    let chain = super::chains(
        PairKey::from_channel([0x12; 32], true),
        PAIR,
        &CONFIG,
        AT,
        None,
    )
    .unwrap()
    .0;
    let mut bytes = chain.export().to_vec();
    let key = bytes.len() - 32;
    bytes[key..].fill(0);
    assert_eq!(
        ChainKey::from_bytes(&bytes).map(drop),
        Err(Error::Malformed)
    );
}

/// Without canaries A would never detect a server that changes the answers.
#[test]
fn a_pair_needs_canaries() {
    let config = PetConfig {
        canaries: 0,
        ..CONFIG
    };
    assert_eq!(
        super::chains(
            PairKey::from_channel([1; 32], true),
            PAIR,
            &config,
            AT,
            None
        )
        .unwrap_err(),
        Error::InvalidConfig
    );
}

#[test]
fn honest_runs_find_exactly_the_candidates() {
    let mut random = super::cells::tests::random_numbers(3);
    for round in 1..=300 {
        let b = (random() * 1e9) as u32;
        let mut set: Vec<u32> = (0..(round % 5)).map(|_| (random() * 1e9) as u32).collect();
        let inside = round % 2 == 0 && !set.is_empty();
        if inside {
            let at = round % set.len();
            set[at] = b;
        }
        set.sort_unstable();
        set.dedup();
        assert_eq!(
            run(u64::from(b), &set, 1),
            Ok(set.contains(&b)),
            "round {round}"
        );
    }
}

/// Two sides with different settings derive different masks: no match, and with canaries the run fails.
#[test]
fn different_settings_never_match() {
    for other in [
        PetConfig {
            radius_m: 1100,
            ..CONFIG
        },
        PetConfig {
            margin_m: 400,
            ..CONFIG
        },
        PetConfig {
            side_m: 4100,
            ..CONFIG
        },
        // The settings of the schedule enter the key too.
        PetConfig {
            not_after_unix_s: AT + 86_401,
            ..CONFIG
        },
        PetConfig {
            slot_s: 300,
            ..CONFIG
        },
        PetConfig {
            min_interval_s: 1200,
            ..CONFIG
        },
    ] {
        let mut b = at(chains_with(&CONFIG, PAIR).0, 1);
        let mut a = asking_with(&other, PAIR);
        assert_eq!(
            run_at(&mut b, &mut a, Some(VIENNA), Some(VIENNA), AT),
            Err(Error::RunTampered)
        );
    }
    // Another number of canaries gives another batch size, which the server refuses.
    let mut b = at(chains_with(&CONFIG, PAIR).0, 1);
    let mut a = asking_with(
        &PetConfig {
            canaries: 5,
            ..CONFIG
        },
        PAIR,
    );
    assert_eq!(
        run_at(&mut b, &mut a, Some(VIENNA), Some(VIENNA), AT),
        Err(Error::Malformed)
    );
}

/// A server that adds δ to one entry of its answer is detected exactly when the entry is a canary: at rate
/// C / n. Shifting every entry is always detected.
#[test]
fn a_shifted_entry_is_detected_at_rate_c_over_n() {
    let (ka, kb) = keys();
    let mut random = super::cells::tests::random_numbers(5);
    let (runs, mut detected) = (10_000, 0);
    for round in 0..runs {
        let mut pair = PAIR;
        pair[..8].copy_from_slice(&(round as u64).to_be_bytes());
        let (b_chain, a_chain) = (
            at(chains_with(&CONFIG, pair).0, 1),
            at(asking_with(&CONFIG, pair), 1),
        );
        let (mut b_chain, mut a_chain) = (b_chain, a_chain);
        let from_b = respond(&mut b_chain, kb.current(), DAY, 7, CANARY, [5; 16]).unwrap();
        let state = server_store(&kb, &PetServerState::default(), &from_b, AT).unwrap();
        let question = ask(&mut a_chain, ka.current(), DAY, &[7]).unwrap();
        let (answer, _) = server_eval(&ka, &state, &question, AT, MAX_AGE).unwrap();
        let mut values = answer.0.values.clone();
        let entry = (random() * values.len() as f64) as usize;
        let delta = 1 + (random() * (P - 2) as f64) as u64;
        values[entry] = add(values[entry], delta);
        if round % 100 == 0 {
            values = answer.0.values.iter().map(|&v| add(v, delta)).collect();
        }
        let shifted = ServerBatch(Batch::build(
            &SERVER,
            answer.0.header,
            0,
            None,
            values,
            None,
        ));
        match finish(&mut a_chain, &shifted) {
            Err(Error::RunTampered) => detected += 1,
            Ok(_) => assert_ne!(round % 100, 0, "a shift of every entry went unnoticed"),
            Err(e) => panic!("{e:?}"),
        }
    }
    // C / n = 4 / 8, plus the runs that shift every entry. Three standard deviations are about 0.015.
    let expected = (runs - runs / 100) as f64 / 2.0 + (runs / 100) as f64;
    let rate = (detected as f64 - expected) / runs as f64;
    assert!(rate.abs() < 0.02, "{detected}");
}

/// B controls its canary values. A wrong one ends the chain: `RunTampered` now and for every later call.
#[test]
fn a_wrong_canary_of_b_ends_the_chain() {
    let (ka, kb) = keys();
    let from_b = respond(&mut chain_at(1), kb.current(), DAY, 7, CANARY + 1, [5; 16]).unwrap();
    let state = server_store(&kb, &PetServerState::default(), &from_b, AT).unwrap();
    let mut a_chain = a_chain_at(1);
    let question = ask(&mut a_chain, ka.current(), DAY, &[7]).unwrap();
    let (answer, _) = server_eval(&ka, &state, &question, AT, MAX_AGE).unwrap();
    assert_eq!(finish(&mut a_chain, &answer), Err(Error::RunTampered));
    assert!(a_chain.tampered());
    assert_eq!(*a_chain.key, [0; 32]);
    let exported = a_chain.export();
    assert_eq!(&exported[ChainKey::LEN - 32..], &[0; 32]);
    let mut restored = ChainKey::from_bytes(&exported).unwrap();
    assert!(restored.tampered());
    for chain in [&mut a_chain, &mut restored] {
        assert_eq!(finish(chain, &answer), Err(Error::RunTampered));
        assert_eq!(chain.advance(5), Err(Error::RunTampered));
        assert_eq!(
            initiator_batch(chain, &ka, Some(VIENNA), AT).unwrap_err(),
            Error::RunTampered
        );
        assert_eq!(
            responder_batch(chain, &kb, Some(VIENNA), AT).unwrap_err(),
            Error::RunTampered
        );
    }
    // A tampered export with a key in it still yields no key.
    let mut bytes = exported.to_vec();
    bytes[ChainKey::LEN - 1] = 1;
    assert_eq!(*ChainKey::from_bytes(&bytes).unwrap().key, [0; 32]);
}

#[test]
fn honest_runs_never_fail_the_canaries() {
    for counter in 1..=200 {
        assert!(run(7, &[3, 7], counter % 7 + 1).is_ok());
    }
}

/// A wrong tag, the right key in the wrong role or a byte changed after tagging: `AuthFailed`.
#[test]
fn messages_need_the_tag_of_their_sender() {
    let (ka, kb) = keys();
    let flip = |bytes: &[u8], at: usize| {
        let mut b = bytes.to_vec();
        b[at] ^= 1;
        b
    };
    let from_b = respond(&mut chain_at(1), kb.current(), DAY, 7, CANARY, [5; 16]).unwrap();
    let empty = PetServerState::default();
    let wrong_role = respond(&mut chain_at(1), ka.current(), DAY, 7, CANARY, [5; 16]).unwrap();
    let len = from_b.as_bytes().len();
    for bad in [
        ResponderBatch::from_bytes(&flip(from_b.as_bytes(), len - 1)).unwrap(),
        // The salt and the counter.
        ResponderBatch::from_bytes(&flip(from_b.as_bytes(), 40)).unwrap(),
        ResponderBatch::from_bytes(&flip(from_b.as_bytes(), 26)).unwrap(),
        wrong_role,
    ] {
        assert_eq!(server_store(&kb, &empty, &bad, AT), Err(Error::AuthFailed));
    }
    let state = server_store(&kb, &empty, &from_b, AT).unwrap();
    let saved = state.to_bytes();
    let question = ask(&mut chain_at(1), ka.current(), DAY, &[7]).unwrap();
    let wrong_role = ask(&mut chain_at(1), kb.current(), DAY, &[7]).unwrap();
    let len = question.as_bytes().len();
    for bad in [
        InitiatorBatch::from_bytes(&flip(question.as_bytes(), len - 1)).unwrap(),
        InitiatorBatch::from_bytes(&flip(question.as_bytes(), 35)).unwrap(),
        wrong_role,
    ] {
        assert_eq!(
            server_eval(&ka, &state, &bad, AT, MAX_AGE).unwrap_err(),
            Error::AuthFailed
        );
    }
    // The state was not touched, and the right batch is still answered.
    assert_eq!(state.to_bytes(), saved);
    assert!(server_eval(&ka, &state, &question, AT, MAX_AGE).is_ok());
}

/// Batches before, at and after midnight UTC, within and outside the grace period of the server.
#[test]
fn batches_around_midnight() {
    let grace = 600;
    let server = |now: u64| {
        let (mut ka, mut kb) = keys();
        ka.advance(now, grace).unwrap();
        kb.advance(now, grace).unwrap();
        (ka, kb)
    };
    // B uploads one second before midnight with the key of that day.
    let (_, kb) = keys();
    let mut b_chain = chain_at(1);
    let from_b = responder_batch(&mut b_chain, &kb, Some(VIENNA), MIDNIGHT - 1).unwrap();
    assert_eq!(from_b.day(), DAY);
    // A key of yesterday makes no batch after midnight.
    assert_eq!(
        responder_batch(&mut b_chain, &kb, Some(VIENNA), MIDNIGHT + 100).unwrap_err(),
        Error::Expired
    );
    let store = |at: u64| {
        let (_, kb) = server(at);
        server_store(&kb, &PetServerState::default(), &from_b, at)
    };
    assert!(store(MIDNIGHT - 1).is_ok());
    assert!(store(MIDNIGHT).is_ok());
    assert!(store(MIDNIGHT + 599).is_ok());
    assert_eq!(store(MIDNIGHT + 600), Err(Error::Expired));
    assert_eq!(store(MIDNIGHT + 86_400), Err(Error::Expired));
    // A server that did not advance its key refuses too.
    let (_, stale) = keys();
    assert_eq!(
        server_store(&stale, &PetServerState::default(), &from_b, MIDNIGHT + 10),
        Err(Error::Expired)
    );
    // A device whose clock runs ahead already uses the key of tomorrow. The server takes its batch in the
    // last 300 s before its own midnight, and not earlier.
    let (_, mut ahead) = keys();
    ahead.advance(MIDNIGHT, 0).unwrap();
    let early = responder_batch(&mut chain_at(1), &ahead, Some(VIENNA), MIDNIGHT).unwrap();
    assert_eq!(early.day(), DAY + 1);
    let (_, kb) = keys();
    assert!(server_store(&kb, &PetServerState::default(), &early, MIDNIGHT - 300).is_ok());
    assert!(server_store(&kb, &PetServerState::default(), &early, MIDNIGHT - 1).is_ok());
    assert_eq!(
        server_store(&kb, &PetServerState::default(), &early, MIDNIGHT - 301),
        Err(Error::Expired)
    );

    // A asks after midnight with the key of the new day. r came from B's key of yesterday when the batch
    // arrived, so the answer works after the grace period too, up to the maximum age.
    let state = store(MIDNIGHT - 1).unwrap();
    let eval = |at: u64| {
        let (mut ka, _) = keys();
        ka.advance(at, 0).unwrap();
        let mut a_chain = a_chain_at(1);
        let question = initiator_batch(&mut a_chain, &ka, Some(VIENNA), at).unwrap();
        let (ka, _) = server(at);
        server_eval(&ka, &state, &question, at, 3600)
            .and_then(|(answer, _)| finish(&mut a_chain, &answer))
    };
    assert_eq!(eval(MIDNIGHT + 100), Ok(true));
    assert_eq!(eval(MIDNIGHT + 700), Ok(true));
    assert_eq!(eval(MIDNIGHT + 3600), Err(Error::Expired));

    // A whose clock runs ahead asks with the key of tomorrow. The server, still on its day, answers in the
    // last 300 s before its midnight, and not earlier.
    let state = store(MIDNIGHT - 400).unwrap();
    let early = |at: u64| {
        let (mut ka, _) = keys();
        ka.advance(MIDNIGHT, 0).unwrap();
        let mut a_chain = a_chain_at(1);
        let question = initiator_batch(&mut a_chain, &ka, Some(VIENNA), MIDNIGHT).unwrap();
        assert_eq!(question.day(), DAY + 1);
        let (ka, _) = keys();
        server_eval(&ka, &state, &question, at, 3600)
            .and_then(|(answer, _)| finish(&mut a_chain, &answer))
    };
    assert_eq!(early(MIDNIGHT - 300), Ok(true));
    assert_eq!(early(MIDNIGHT - 1), Ok(true));
    assert_eq!(early(MIDNIGHT - 301), Err(Error::Expired));
}

/// Two messages at one counter would show the server the difference of the two cells.
#[test]
fn a_counter_gives_one_batch() {
    let (ka, kb) = keys();
    // Counter 0 belongs to no run.
    let (mut chain, _) = chains_with(&CONFIG, PAIR);
    assert_eq!(
        respond(&mut chain, kb.current(), DAY, 42, CANARY, [5; 16]).unwrap_err(),
        Error::StaleCounter
    );
    assert_eq!(
        ask(&mut chain, ka.current(), DAY, &[42]).unwrap_err(),
        Error::StaleCounter
    );

    let mut chain = a_chain_at(1);
    let first = ask(&mut chain, ka.current(), DAY, &[42]).unwrap();
    assert_eq!(
        ask(&mut chain, ka.current(), DAY, &[43]).unwrap_err(),
        Error::StaleCounter
    );
    assert_eq!(
        respond(&mut chain, kb.current(), DAY, 43, CANARY, [5; 16]).unwrap_err(),
        Error::StaleCounter
    );
    // A stored chain remembers it.
    let mut restored = ChainKey::from_bytes(&chain.export()).unwrap();
    assert_eq!(
        ask(&mut restored, ka.current(), DAY, &[43]).unwrap_err(),
        Error::StaleCounter
    );

    // A reads the answer for the batch it sent, and the next counter gives a batch again.
    let from_b = respond(&mut chain_at(1), kb.current(), DAY, 42, CANARY, [5; 16]).unwrap();
    let state = server_store(&kb, &PetServerState::default(), &from_b, AT).unwrap();
    let (answer, _) = server_eval(&ka, &state, &first, AT, MAX_AGE).unwrap();
    assert_eq!(finish(&mut restored, &answer), Ok(true));
    assert_eq!(restored.counter(), 2);
    assert!(respond(&mut restored, kb.current(), DAY, 43, CANARY, [5; 16]).is_ok());
}

/// More candidates than K is a defect, never a silent truncation. The chain stays as it was.
#[test]
fn more_candidates_than_k_fail() {
    let (ka, _) = keys();
    let mut chain = chain_at(1);
    let before = chain.export();
    let set: Vec<u32> = (0..=u32::from(K_SMALL)).collect();
    assert_eq!(
        ask(&mut chain, ka.current(), DAY, &set).unwrap_err(),
        Error::Internal
    );
    assert_eq!(chain.export(), before);
    assert!(ask(&mut chain, ka.current(), DAY, &set[1..]).is_ok());
}

#[test]
fn b_waits_the_minimum_interval_and_uses_todays_key() {
    let (_, kb) = keys();
    let mut chain = chain_at(1);
    let send = |chain: &mut ChainKey, at| responder_batch(chain, &kb, Some(VIENNA), at).map(drop);
    assert_eq!(send(&mut chain, AT), Ok(()));
    let before = chain.export();
    assert_eq!(send(&mut chain, AT + 599), Err(Error::TooSoon));
    assert_eq!(send(&mut chain, AT - 1000), Err(Error::TooSoon));
    assert_eq!(chain.export(), before);
    assert_eq!(send(&mut chain, AT + 600), Ok(()));
    // After the end of the chain, and with a key of another day.
    assert_eq!(
        send(&mut chain, CONFIG.not_after_unix_s + 1),
        Err(Error::Expired)
    );
    assert_eq!(send(&mut chain, MIDNIGHT + 10), Err(Error::Expired));
    let mut a_chain = a_chain_at(1);
    let (ka, _) = keys();
    assert_eq!(
        initiator_batch(&mut a_chain, &ka, Some(VIENNA), MIDNIGHT).unwrap_err(),
        Error::Expired
    );
    // Not a position on Earth. A position outside the range of layer 3 counts as none instead
    // (positions_outside_the_range_count_as_none).
    let nowhere = LatLng {
        lat: 91.0,
        lng: 0.0,
    };
    assert_eq!(
        initiator_batch(&mut a_chain, &ka, Some(nowhere), AT).unwrap_err(),
        Error::InvalidCoordinate
    );
    assert_eq!(
        responder_batch(&mut chain, &kb, Some(nowhere), AT + 1200).unwrap_err(),
        Error::InvalidCoordinate
    );
}

/// B keeps its cell within a slot and while it stays within the margin, and the chain stores it.
/// Outside the range of layer 3 both sides send a batch like any other, so the server learns nothing.
#[test]
fn positions_outside_the_range_count_as_none() {
    let north = LatLng {
        lat: 85.0,
        lng: 10.0,
    };
    let south = LatLng {
        lat: -81.0,
        lng: 10.0,
    };
    for (b, a) in [
        (Some(north), Some(north)),
        (Some(south), Some(VIENNA)),
        (Some(VIENNA), Some(north)),
    ] {
        let (mut b_chain, mut a_chain) = fresh(&CONFIG);
        assert_eq!(run_at(&mut b_chain, &mut a_chain, b, a, AT), Ok(false));
    }
    // An invalid position is still an error.
    let (mut b_chain, mut a_chain) = fresh(&CONFIG);
    let nan = LatLng {
        lat: f64::NAN,
        lng: 0.0,
    };
    assert!(run_at(&mut b_chain, &mut a_chain, Some(nan), None, AT).is_err());
}

#[test]
fn b_holds_its_cell() {
    let (_, kb) = keys();
    let mut chain = chain_at(1);
    let held = |chain: &ChainKey| chain.last_cell.map(|(c, _)| c);
    let home = cell(CONFIG.side_m, VIENNA).unwrap();
    let slot = |n: u64| (AT / 600 + n) * 600;
    responder_batch(&mut chain, &kb, Some(VIENNA), slot(0)).unwrap();
    assert_eq!(held(&chain), Some(home));
    // Far away in the same slot: still the old cell. A batch cannot come that soon, but a stored chain or a
    // clock that went back can ask.
    assert_eq!(chain.sticky(GRAZ, slot(0) + 60).unwrap().0, home);
    // No position leaves it as it is.
    responder_batch(&mut chain, &kb, None, slot(1)).unwrap();
    assert_eq!(held(&chain), Some(home));
    // Just outside the cell, within the margin, in a new slot: kept.
    let mut edge = VIENNA;
    while cell(CONFIG.side_m, edge) == Ok(home) {
        edge = destination(edge, 0.0, 10.0);
    }
    responder_batch(&mut chain, &kb, Some(edge), slot(2)).unwrap();
    assert_eq!(held(&chain), Some(home));
    // The stored chain keeps it.
    let mut chain = ChainKey::from_bytes(&chain.export()).unwrap();
    assert_eq!(held(&chain), Some(home));
    // Far away in a new slot: switched.
    responder_batch(&mut chain, &kb, Some(GRAZ), slot(3)).unwrap();
    assert_eq!(held(&chain), Some(cell(CONFIG.side_m, GRAZ).unwrap()));
}

#[test]
fn chains_carry_the_verification_of_the_peer() {
    let verified = PairKey::from_exchange(
        Zeroizing::new([0x11; 32]),
        Purpose::Peer,
        true,
        true,
        [0x5a; 48],
    );
    let (chain, other) = super::chains(verified, PAIR, &CONFIG, AT, None).unwrap();
    assert!(chain.peer_verified() && other.peer_verified());
    assert!(
        ChainKey::from_bytes(&chain.export())
            .unwrap()
            .peer_verified()
    );
    let (chain, _) = chains_with(&CONFIG, PAIR);
    assert!(!chain.peer_verified());
    // The verification does not enter the key: both sides may differ in it.
    let (unverified, _) = chains_with(&CONFIG, PAIR);
    let (verified, _) = super::chains(
        PairKey::from_exchange(
            Zeroizing::new([0x11; 32]),
            Purpose::Peer,
            true,
            true,
            [0x5a; 48],
        ),
        PAIR,
        &CONFIG,
        AT,
        None,
    )
    .unwrap();
    assert_eq!(*unverified.key, *verified.key);
}

#[test]
fn a_stored_chain_is_checked() {
    let bytes = chain_at(1).export().to_vec();
    assert_eq!(bytes.len(), ChainKey::LEN);
    assert_eq!(
        ChainKey::from_bytes(&bytes).unwrap().export().to_vec(),
        bytes
    );
    let changed = |at: usize, value: &[u8]| {
        let mut b = bytes.clone();
        b[at..at + value.len()].copy_from_slice(value);
        ChainKey::from_bytes(&b).map(drop)
    };
    // Versions 2 and 3 of the format are no longer read.
    assert_eq!(changed(0, &[2]), Err(Error::UnsupportedVersion));
    assert_eq!(changed(0, &[3]), Err(Error::UnsupportedVersion));
    // Version 4 had no role flag.
    assert_eq!(changed(0, &[4]), Err(Error::UnsupportedVersion));
    assert_eq!(changed(18, &[2]), Err(Error::Malformed));
    // A side length outside the range, a K that does not belong to the settings, too many canaries.
    assert_eq!(changed(19, &999u32.to_be_bytes()), Err(Error::Malformed));
    assert_eq!(changed(35, &[K_LARGE]), Err(Error::Malformed));
    assert_eq!(changed(36, &[17]), Err(Error::Malformed));
    assert_eq!(changed(31, &0u32.to_be_bytes()), Err(Error::Malformed));
    // A minimum interval shorter than the slot.
    assert_eq!(changed(45, &599u32.to_be_bytes()), Err(Error::Malformed));
    // A minimum interval that is not a whole number of slots.
    assert_eq!(changed(45, &900u32.to_be_bytes()), Err(Error::Malformed));
    // Unknown flags, and a last cell without its flag.
    assert_eq!(changed(77, &[0x20]), Err(Error::Malformed));
    assert_eq!(changed(57, &[1]), Err(Error::Malformed));
    assert_eq!(changed(69, &u64::MAX.to_be_bytes()), Err(Error::Malformed));
    assert_eq!(changed(77, &[FLAG_LAST_CELL]), Ok(()));
}

#[test]
fn chain_only_moves_forward() {
    let (chain, _) = chains_with(&CONFIG, PAIR);
    assert_eq!((chain.counter(), chain.direction()), (0, 0));
    let (again, _) = chains_with(&CONFIG, PAIR);
    let mut stepped = at(at(at(again, 1), 2), 5);
    let mut skipped = at(chain, 5);
    assert_eq!(*stepped.key, *skipped.key);
    let before = skipped.export();
    assert_eq!(skipped.advance(4), Err(Error::StaleCounter));
    assert_eq!(stepped.advance(4), Err(Error::StaleCounter));
    assert_eq!(skipped.advance(5 + MAX_STEPS + 1), Err(Error::Malformed));
    assert_eq!(skipped.export(), before);
    // A step to the current counter changes nothing until it gave its batch.
    assert_eq!(skipped.advance(5), Ok(()));
    let (ka, _) = keys();
    ask(&mut skipped, ka.current(), DAY, &[1]).unwrap();
    assert_eq!(skipped.advance(5), Err(Error::StaleCounter));
    let (mut fresh, _) = chains_with(&CONFIG, PAIR);
    assert_eq!(fresh.advance(0), Err(Error::StaleCounter));
}

/// Someone who gets hold of a device after a run must not find the chain key of that run on it.
#[test]
fn a_finished_run_leaves_no_chain_key() {
    let (ka, kb) = keys();
    let next = chain_at(2).export();
    let mut b_chain = chain_at(1);
    let from_b = respond(&mut b_chain, kb.current(), DAY, 42, CANARY, [5; 16]).unwrap();
    assert_eq!(from_b.counter(), 1);
    assert_eq!(b_chain.export(), next);
    let state = server_store(&kb, &PetServerState::default(), &from_b, AT).unwrap();
    let mut a_chain = a_chain_at(1);
    let question = ask(&mut a_chain, ka.current(), DAY, &[42]).unwrap();
    let (answer, _) = server_eval(&ka, &state, &question, AT, MAX_AGE).unwrap();
    // An answer that does not fit keeps the chain, so the right answer can still be read.
    let before = a_chain.export();
    let mut other = answer.0.clone();
    other.header.direction = 1;
    assert_eq!(
        finish(&mut a_chain, &ServerBatch(other)),
        Err(Error::Malformed)
    );
    let mut other = answer.0.clone();
    other.header.counter = 2;
    assert_eq!(
        finish(&mut a_chain, &ServerBatch(other)),
        Err(Error::StaleCounter)
    );
    assert_eq!(a_chain.export(), before);
    assert_eq!(finish(&mut a_chain, &answer), Ok(true));
    let mut done = a_chain.export().to_vec();
    done[77] &= !FLAG_SPENT;
    assert_eq!(done, a_chain_at(2).export().to_vec());
    // B's and A's chains differ only in the role flag.
    done[77] |= FLAG_RESPONDS;
    assert_eq!(done, next.to_vec());
}

#[test]
fn each_batch_from_b_is_answered_once() {
    let (ka, kb) = keys();
    let from_b = respond(&mut chain_at(1), kb.current(), DAY, 42, CANARY, [5; 16]).unwrap();
    let fresh = PetServerState::default();
    let state = server_store(&kb, &fresh, &from_b, AT).unwrap();
    assert_eq!((state.revision(), state.pending()), (1, vec![1]));
    let question = ask(&mut chain_at(1), ka.current(), DAY, &[42]).unwrap();
    let (_, answered) = server_eval(&ka, &state, &question, AT, MAX_AGE).unwrap();
    assert_eq!(answered.revision(), 2);
    assert_eq!(
        server_eval(&ka, &answered, &question, AT, MAX_AGE).unwrap_err(),
        Error::StaleCounter
    );
    assert_eq!(
        server_store(&kb, &answered, &from_b, AT),
        Err(Error::StaleCounter)
    );
    assert_eq!(answered.last_counter(), 1);
    // B's batch is answered only while it is young enough, also after storage.
    let restored = PetServerState::from_bytes(&state.to_bytes()).unwrap();
    assert_eq!(restored, state);
    let eval = |at| server_eval(&ka, &restored, &question, at, MAX_AGE).map(drop);
    assert_eq!(eval(AT + u64::from(MAX_AGE) + 1), Err(Error::Expired));
    assert_eq!(eval(AT + u64::from(MAX_AGE)), Ok(()));
}

/// An answer drops every batch of B older than the maximum age, not only the one it answers, so no expired
/// `r_i` stays in the state until newer batches displace it.
#[test]
fn an_answer_drops_every_expired_batch() {
    let (ka, kb) = keys();
    let mut b_chain = chain_at(1);
    let mut state = PetServerState::default();
    for at in [AT, AT + 500, AT + 600] {
        // The salt does not matter here, so it is random as in responder_batch.
        let mut salt = [0; 16];
        getrandom::fill(&mut salt).unwrap();
        let from_b = respond(&mut b_chain, kb.current(), DAY, 7, CANARY, salt).unwrap();
        state = server_store(&kb, &state, &from_b, at).unwrap();
    }
    assert_eq!(state.pending(), [1, 2, 3]);
    let question = ask(&mut a_chain_at(3), ka.current(), DAY, &[7]).unwrap();
    let (_, state) = server_eval(&ka, &state, &question, AT + 700, MAX_AGE).unwrap();
    // Counter 1 is 700 s old and goes, counter 2 is 200 s old and stays.
    assert_eq!(state.pending(), [2]);
}

#[test]
fn mismatched_runs_are_rejected() {
    let (ka, kb) = keys();
    let from_b = respond(&mut chain_at(1), kb.current(), DAY, 42, CANARY, [5; 16]).unwrap();
    let state = server_store(&kb, &PetServerState::default(), &from_b, AT).unwrap();
    let eval = |chain: &mut ChainKey| {
        let question = ask(chain, ka.current(), DAY, &[42]).unwrap();
        server_eval(&ka, &state, &question, AT, MAX_AGE).map(drop)
    };
    let (_, other_direction) = chains_with(&CONFIG, PAIR);
    assert_eq!(eval(&mut at(other_direction, 1)), Err(Error::Malformed));
    assert_eq!(
        eval(&mut at(chains_with(&CONFIG, [4; 16]).0, 1)),
        Err(Error::Malformed)
    );
    assert_eq!(eval(&mut chain_at(2)), Err(Error::StaleCounter));
    let (_, other_direction) = chains_with(&CONFIG, PAIR);
    let foreign = respond(
        &mut at(other_direction, 2),
        kb.current(),
        DAY,
        42,
        CANARY,
        [5; 16],
    )
    .unwrap();
    assert_eq!(
        server_store(&kb, &state, &foreign, AT),
        Err(Error::Malformed)
    );
    // A batch of another size than B's.
    let wide = PetConfig {
        side_m: 2000,
        canaries: K_LARGE,
        ..CONFIG
    };
    let question = ask(
        &mut at(chains_with(&wide, PAIR).0, 1),
        ka.current(),
        DAY,
        &[42],
    )
    .unwrap();
    assert_eq!(
        server_eval(&ka, &state, &question, AT, MAX_AGE).unwrap_err(),
        Error::Malformed
    );
}

/// Masks differ per pair, direction and entry, and r per pair and salt.
#[test]
fn masks_depend_on_pair_direction_and_entry() {
    let (dir0, dir1) = chains_with(&CONFIG, PAIR);
    let (other, _) = chains_with(&CONFIG, [4; 16]);
    let (dir0, dir1, other) = (at(dir0, 1), at(dir1, 1), at(other, 1));
    assert_ne!(dir0.masks(0), dir1.masks(0));
    assert_ne!(dir0.masks(0), dir0.masks(1));
    assert_ne!(dir0.masks(0), other.masks(0));
    let k_r = r_key(keys().1.current());
    let r = |chain: &ChainKey, i, salt: &[u8; 16]| blinding(&k_r, &chain.header(), i, salt);
    assert_ne!(r(&dir0, 0, &[5; 16]), r(&other, 0, &[5; 16]));
    assert_ne!(r(&dir0, 0, &[5; 16]), r(&dir0, 0, &[6; 16]));
    assert_ne!(r(&dir0, 0, &[5; 16]), r(&dir0, 1, &[5; 16]));
}

/// A copy of B's chain from a backup gives a second batch at one counter. Its salt gives it other r, so the
/// server cannot compute how far B moved.
#[test]
fn a_copied_chain_does_not_show_the_move() {
    let (_, kb) = keys();
    let saved = chain_at(1).export();
    let values = |cell, salt| {
        let mut copy = ChainKey::from_bytes(&saved).unwrap();
        respond(&mut copy, kb.current(), DAY, cell, CANARY, salt)
            .unwrap()
            .0
    };
    let (first, second) = (values(100, [5; 16]), values(107, [6; 16]));
    let k_r = r_key(kb.current());
    let canaries = chain_at(1).canaries();
    let entry = (0..8).find(|&i| !bool::from(canaries[i])).unwrap();
    let r = blinding(&k_r, &first.header, entry, &first.salt.unwrap());
    assert_ne!(sub(second.values[entry], first.values[entry]), mul(r, 7));
}

#[test]
fn canaries_are_c_entries_that_change_per_run() {
    let mut seen = std::collections::BTreeSet::new();
    for counter in 1..=40 {
        let chain = chain_at(counter);
        let flags: Vec<bool> = chain.canaries()[..chain.entries()]
            .iter()
            .map(|&c| bool::from(c))
            .collect();
        assert_eq!(flags.iter().filter(|&&c| c).count(), 4);
        assert!(
            chain.canaries()[chain.entries()..]
                .iter()
                .all(|&c| !bool::from(c))
        );
        seen.insert(flags);
    }
    assert!(seen.len() > 5);
}

#[test]
fn reduction_matches_the_remainder() {
    let mut x: u128 = 0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835;
    for _ in 0..20_000 {
        x = x
            .wrapping_mul(0xDA94_2042_E4DD_58B5)
            .wrapping_add(0x1234_5678_9ABC_DEF1)
            ^ (x >> 61);
        assert_eq!(u128::from(reduce(x, 15)), x % u128::from(P));
        assert_eq!(u128::from(reduce(x, 14)), x % u128::from(P - 1));
    }
    for x in [
        0,
        1,
        u128::from(P) - 1,
        u128::from(P),
        u128::MAX,
        1 << 64,
        1 << 96,
    ] {
        assert_eq!(u128::from(reduce(x, 15)), x % u128::from(P));
        assert_eq!(u128::from(reduce(x, 14)), x % u128::from(P - 1));
    }
    assert_eq!(sub(3, 5), P - 2);
    assert_eq!(mul(P - 1, P - 1), 1);
}

#[test]
fn batches_have_the_documented_layout() {
    let (ka, kb) = keys();
    let from_b = respond(&mut chain_at(0x0102), kb.current(), DAY, 7, CANARY, [9; 16]).unwrap();
    let bytes = from_b.as_bytes();
    assert_eq!(bytes.len(), 80 + 5 * 8);
    assert_eq!(&bytes[..2], &[0x03, 0x12]);
    assert_eq!(&bytes[2..18], &PAIR);
    assert_eq!(&bytes[19..27], &0x0102u64.to_be_bytes());
    assert_eq!(&bytes[27..31], &DAY.to_be_bytes());
    assert_eq!((bytes[31], &bytes[32..48]), (8, &[9u8; 16][..]));
    assert_eq!(
        (
            from_b.pair_id(),
            from_b.direction(),
            from_b.counter(),
            from_b.day(),
            from_b.entries()
        ),
        (PAIR, 0, 0x0102, DAY, 8)
    );
    assert_eq!(ResponderBatch::from_bytes(bytes).unwrap(), from_b);
    let question = ask(&mut chain_at(0x0102), ka.current(), DAY, &[7]).unwrap();
    assert_eq!(question.as_bytes().len(), 64 + 5 * 8);
    let state = server_store(&kb, &PetServerState::default(), &from_b, AT).unwrap();
    let (answer, _) = server_eval(&ka, &state, &question, AT, MAX_AGE).unwrap();
    assert_eq!(answer.as_bytes().len(), 28 + 5 * 8);
    assert_eq!(&answer.as_bytes()[..2], &[0x03, 0x14]);
    assert_eq!(ServerBatch::from_bytes(answer.as_bytes()).unwrap(), answer);
    assert_eq!(format!("{answer:?}"), "ServerBatch(68 bytes)");

    let changed = |at: usize, value: &[u8]| {
        let mut b = question.as_bytes().to_vec();
        b[at..at + value.len()].copy_from_slice(value);
        InitiatorBatch::from_bytes(&b).map(drop)
    };
    // A value not smaller than p, a direction or size out of range, an old version, another type.
    assert_eq!(changed(32, &P.to_be_bytes()[3..]), Err(Error::Malformed));
    assert_eq!(changed(18, &[2]), Err(Error::Malformed));
    assert_eq!(changed(31, &[0]), Err(Error::Malformed));
    assert_eq!(changed(31, &[7]), Err(Error::Malformed));
    // Version 2 of the batches was tagged and masked under the labels of v4.
    for old in [1, 2] {
        assert_eq!(changed(0, &[old]), Err(Error::UnsupportedVersion));
        let mut b = from_b.as_bytes().to_vec();
        b[0] = old;
        assert_eq!(
            ResponderBatch::from_bytes(&b),
            Err(Error::UnsupportedVersion)
        );
        let mut s = answer.as_bytes().to_vec();
        s[0] = old;
        assert_eq!(ServerBatch::from_bytes(&s), Err(Error::UnsupportedVersion));
    }
    assert_eq!(changed(1, &[0x12]), Err(Error::Malformed));
    assert_eq!(
        ResponderBatch::from_bytes(question.as_bytes()),
        Err(Error::Malformed)
    );
    let mut too_many = vec![0x03, 0x14];
    too_many.extend([0; 25]);
    too_many.push(33);
    too_many.extend(vec![0; 5 * 33]);
    assert_eq!(ServerBatch::from_bytes(&too_many), Err(Error::Malformed));
    too_many[27] = 32;
    too_many.truncate(28 + 5 * 32);
    assert!(ServerBatch::from_bytes(&too_many).is_ok());

    // The server state in format v4.
    assert_eq!(
        PetServerState::from_bytes(&state.to_bytes())
            .unwrap()
            .to_bytes(),
        state.to_bytes()
    );
    // Version 3 held r_i from the labels of v2.
    for version in [1, 3] {
        let mut old = state.to_bytes();
        old[0] = version;
        assert_eq!(
            PetServerState::from_bytes(&old),
            Err(Error::UnsupportedVersion)
        );
    }
}

/// A stored state that no honest run produces is refused instead of half trusted.
#[test]
fn inconsistent_stored_states_are_refused() {
    // Unbound, but with a counter: server_eval would skip its pair check.
    let mut unbound = vec![SERVER_STATE_VERSION, TYPE_SERVER_STATE, 0];
    unbound.extend([0; 17]);
    unbound.extend(5u64.to_be_bytes());
    unbound.extend(0u64.to_be_bytes());
    unbound.push(0);
    assert_eq!(PetServerState::from_bytes(&unbound), Err(Error::Malformed));
    unbound[20..28].copy_from_slice(&0u64.to_be_bytes());
    assert_eq!(
        PetServerState::from_bytes(&unbound),
        Ok(PetServerState::default())
    );

    // Counter 0 with its key not spent would turn c_0 into the key of a run.
    let mut chain = chains_with(&CONFIG, PAIR).0.export().to_vec();
    let flags = chain.len() - 33;
    assert_eq!(chain[flags] & FLAG_SPENT, FLAG_SPENT);
    assert!(ChainKey::from_bytes(&chain).is_ok());
    chain[flags] &= !FLAG_SPENT;
    assert_eq!(
        ChainKey::from_bytes(&chain).map(|_| ()),
        Err(Error::Malformed)
    );
}

/// Known answers for the chain in format version 5, the server key in format version 4, the batches in format
/// version 3 and the server state in format version 4, under the labels `libproximity/v5/…`. They must match
/// `test-vectors/generate.py`, which computes them outside the library with Python's `hmac` from the formulas
/// of RFC 0001 (`chain.json`, `server_key.json` and `batch_run.json`). If this test fails, a format or a
/// derivation changed: it needs a new version byte and new labels.
/// The fingerprint the server keys of the tests keep, as in the vector files.
const PEER_HEX: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

#[test]
fn formats_have_known_answers() {
    let (dir0, dir1) = chains_with(&CONFIG, PAIR);
    assert_eq!(
        dir0.key.as_slice(),
        hex("5ef9ac896f706223bcc6b56663c656fb2c248ca6bc7283646b78792ee14a09f6")
    );
    assert_eq!(
        dir1.key.as_slice(),
        hex("3d3149efc8fbeeaca7204afc6e1d7e99198ee486233812d206980f698cfb4b6c")
    );
    let mut b_chain = at(dir0, 2);
    // Flags 0x10: B's chain responds.
    assert_eq!(
        b_chain.export().as_slice(),
        hex(
            "0510030303030303030303030303030303030000000fa0000003e8000001f400000258\
             0404000000006555428000000258000000000000000000000000000000000000000000\
             000000000000021001fc4f04fba863e25a07666b8bfd299e4fb03f8f82ce393970386e96\
             7be5a751"
        )
    );
    let canaries: Vec<usize> = (0..8)
        .filter(|&i| bool::from(b_chain.canaries()[i]))
        .collect();
    assert_eq!(canaries, [1, 2, 5, 7]);
    assert_eq!(b_chain.masks(0), (201094254, 2633966849));
    assert_eq!(b_chain.masks(5), (544802181, 3523244228));

    let (ka, kb) = keys();
    assert_eq!(
        kb.export().as_slice(),
        hex(&format!(
            "041600004cdb{}cd6422847892292655691eb5808d5aabb9847468b0b1f31c4426821b1002468f00",
            PEER_HEX
        ))
    );
    let mut next = ServerKey::from_bytes(&kb.export()).unwrap();
    next.advance(MIDNIGHT, 0).unwrap();
    assert_eq!(
        next.current().as_slice(),
        hex("c66404a991eae5fe1c8610bd243dc85dd06e49477a4c1fa0cce51c80884ffa21")
    );
    // On the server, 10 s after midnight with 600 s of grace: the key of the day before stays until 00:10.
    let mut server = ServerKey::from_bytes(&kb.export()).unwrap();
    server.advance(MIDNIGHT + 10, 600).unwrap();
    assert_eq!(
        server.export().as_slice(),
        hex(&format!(
            "041600004cdc{}\
             c66404a991eae5fe1c8610bd243dc85dd06e49477a4c1fa0cce51c80884ffa21\
             01\
             cd6422847892292655691eb5808d5aabb9847468b0b1f31c4426821b1002468f\
             0000000065540c58",
            PEER_HEX
        ))
    );

    let mut a_chain = a_chain_at(2);
    let from_b = respond(&mut b_chain, kb.current(), DAY, 7, CANARY, [5; 16]).unwrap();
    assert_eq!(
        from_b.as_bytes(),
        hex(
            "03120303030303030303030303030303030300000000000000000200004cdb08050505\
             05050505050505050505050505008a58f198005f5a3da700f81cad4c00da02c316009e\
             f09ff2001aa30aa200768e4fa0008875c93f0fff076f2b32ba8b1c2eb252f5d585cfe4\
             9cd4810ad72e4bfac0db01edba2f79"
        )
    );
    let k_r = r_key(kb.current());
    assert_eq!(
        blinding(&k_r, &from_b.0.header, 0, &from_b.0.salt.unwrap()),
        3_763_716_911
    );
    // The padding is random; here the k-th entry that is not a canary gets PAD_BASE + k, as in
    // test-vectors/v2/batch_run.json.
    let pads: [u64; MAX_ENTRIES] = core::array::from_fn(|i| PAD_BASE + i as u64);
    let question = super::ask(&mut a_chain, ka.current(), DAY, &[7, 9], &pads).unwrap();
    assert_eq!(
        question.as_bytes(),
        hex(
            "03130303030303030303030303030303030300000000000000000200004cdb08000bfc\
             7475007f52dd9a001773a218005926acd40030ef1f88002079057800c080b2aa00c595\
             7bdd9e74a728a7133f924b971097d10561bdabcf1311dda2b82da47d3f70dd5c796d"
        )
    );
    let state = server_store(&kb, &PetServerState::default(), &from_b, AT).unwrap();
    // Format v4 keeps the r_i of B's batch, computed at arrival, after its m_B.
    assert_eq!(
        *state.to_bytes(),
        hex(
            "040d010303030303030303030303030303030300000000000000000200000000000000\
             01010000000000000002000000006553f10008008a58f198005f5a3da700f81cad4c00\
             da02c316009ef09ff2001aa30aa200768e4fa0008875c93f00e055c32f0017f9eff000\
             8e0c9d3f009a8d118a00fbe0d2af002e4ece0800e247b37f005f632fed"
        )
    );
    let (answer, _) = server_eval(&ka, &state, &question, AT, MAX_AGE).unwrap();
    assert_eq!(
        answer.as_bytes(),
        hex(
            "03140303030303030303030303030303030300000000000000000208006300db0e0009\
             22fc2000ddaf7eb60057c099ce00193214ee002dff8f4b00af0c3370006dd11038"
        )
    );
    assert_eq!(finish(&mut a_chain, &answer), Ok(true));
}
struct Party {
    id: IdentityKey,
    signed: identity::SignedBundle,
    secret: kem::SecretBundle,
}

fn party() -> Party {
    let (id, id_secret) = identity::generate().unwrap();
    let (bundle, secret) = kem::keypair().unwrap();
    let signed = identity::sign_bundle(&id_secret, &bundle, AT - 10, AT + 86_400).unwrap();
    Party { id, signed, secret }
}

/// A key exchange of purpose `Peer` between `a` and `b`: its messages and the `pair_id` both sides agree on.
fn exchange(a: &Party, b: &Party) -> (ake::InitMsg, ake::RespMsg, PairId) {
    let (a_state, init) = ake::start(
        Purpose::Peer,
        &a.secret,
        &a.signed,
        &a.id,
        &Peer::unverified(b.id.clone()),
        &b.signed,
        AT,
    )
    .unwrap();
    let (b_state, resp) = ake::respond(
        Purpose::Peer,
        &b.secret,
        &b.signed,
        &b.id,
        &Peer::unverified(a.id.clone()),
        &a.signed,
        &init,
        AT,
    )
    .unwrap();
    let (_, pair_id, confirmation) = ake::finish(a_state, &resp).unwrap();
    let (_, b_pair_id) = ake::confirm(b_state, &confirmation).unwrap();
    assert_eq!(pair_id, b_pair_id);
    (init, resp, pair_id)
}

#[test]
fn a_pair_binds_once_both_identities_registered() {
    let (alice, bob, mallory) = (party(), party(), party());
    let (ka, kb) = keys();
    let km = ServerKey::new(
        PairKey::from_exchange(
            Zeroizing::new([0x66; 32]),
            Purpose::Server,
            false,
            true,
            [0x5a; 48],
        ),
        DAY,
    )
    .unwrap();
    let (init, resp, pair_id) = exchange(&alice, &bob);
    let from_alice = registration(&ka, &alice.id, &bob.id, &init, &resp);
    let from_bob = registration(&kb, &alice.id, &bob.id, &init, &resp);
    assert_eq!(from_alice.as_bytes().len(), 12_089);
    assert_eq!(PairRegistration::LEN, 12_089);
    assert_eq!(&from_alice.as_bytes()[..3], &[0x03, 0x01, 0x15]);
    assert_eq!(
        PairRegistration::from_bytes(from_alice.as_bytes()).unwrap(),
        from_alice
    );
    // The server computes the same pair_id as both clients.
    assert_eq!(
        (from_alice.pair_id(), from_bob.pair_id()),
        (pair_id, pair_id)
    );
    assert_eq!(from_alice.day(), DAY);

    // The server's key of each account is bound to the identity key the account ran its exchange with.
    let register = |seed: u8,
                    sender: &IdentityKey,
                    reg: &PairRegistration,
                    earlier: Option<(&PairRegistration, &IdentityKey)>,
                    already: bool| {
        let earlier = earlier.map(|(r, id)| (r, id.fingerprint()));
        server_register(
            &bound(seed, sender),
            reg,
            AT,
            earlier.as_ref().map(|(r, f)| (*r, f)),
            already,
        )
    };
    assert_eq!(
        register(0x44, &alice.id, &from_alice, None, false),
        Ok(None)
    );
    let binding = register(
        0x22,
        &bob.id,
        &from_bob,
        Some((&from_alice, &alice.id)),
        false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(binding.pair_id, pair_id);
    // Direction 0 is the run in which the initiator of the exchange responds.
    assert_eq!(binding.responder_of(0), Some(alice.id.fingerprint()));
    assert_eq!(binding.initiator_of(0), Some(bob.id.fingerprint()));
    assert_eq!(binding.responder_of(1), Some(bob.id.fingerprint()));
    assert_eq!(binding.initiator_of(1), Some(alice.id.fingerprint()));
    assert_eq!(binding.responder_of(2), None);
    // A bound pair_id is never bound again.
    assert_eq!(
        register(
            0x22,
            &bob.id,
            &from_bob,
            Some((&from_alice, &alice.id)),
            true
        ),
        Err(Error::AuthFailed)
    );
    // The same identity twice binds nothing.
    assert_eq!(
        register(
            0x44,
            &alice.id,
            &from_alice,
            Some((&from_alice, &alice.id)),
            false
        ),
        Ok(None)
    );
    // A third identity cannot send a registration that does not name it.
    let from_mallory = registration(&km, &alice.id, &bob.id, &init, &resp);
    assert_eq!(
        register(0x66, &mallory.id, &from_mallory, None, false),
        Err(Error::AuthFailed)
    );
    // Bob's registration over Alice's account: the tag does not match.
    assert_eq!(
        register(0x44, &bob.id, &from_bob, None, false),
        Err(Error::AuthFailed)
    );
    // A registration that names Mallory binds nothing until the named victim sends the same, and an
    // accomplice cannot send it in the victim's place.
    let (init2, resp2, _) = exchange(&mallory, &bob);
    let claim_on_bob = registration(&km, &mallory.id, &bob.id, &init2, &resp2);
    assert_eq!(
        register(0x66, &mallory.id, &claim_on_bob, None, false),
        Ok(None)
    );
    let accomplice = party();
    let from_accomplice = registration(&ka, &mallory.id, &bob.id, &init2, &resp2);
    assert_eq!(
        register(
            0x44,
            &accomplice.id,
            &from_accomplice,
            Some((&claim_on_bob, &mallory.id)),
            false
        ),
        Err(Error::AuthFailed)
    );
    // Other content under the same pair_id.
    assert_eq!(
        register(
            0x22,
            &bob.id,
            &from_bob,
            Some((&claim_on_bob, &mallory.id)),
            false
        ),
        Err(Error::Malformed)
    );
    // An earlier registration stored under a sender that it does not name binds nothing.
    assert_eq!(
        register(
            0x22,
            &bob.id,
            &from_bob,
            Some((&from_alice, &mallory.id)),
            false
        ),
        Err(Error::AuthFailed)
    );
    // One identity in both roles.
    let twice = registration(&ka, &alice.id, &alice.id, &init, &resp);
    assert_eq!(
        register(0x44, &alice.id, &twice, None, false),
        Err(Error::AuthFailed)
    );
    // A tag of another day.
    assert_eq!(
        server_register(
            &bound(0x44, &alice.id),
            &from_alice,
            MIDNIGHT + 1,
            None,
            false
        ),
        Err(Error::Expired)
    );
    let mut flipped = from_alice.as_bytes().to_vec();
    flipped[PairRegistration::LEN - 1] ^= 1;
    let flipped = PairRegistration::from_bytes(&flipped).unwrap();
    assert_eq!(
        register(0x44, &alice.id, &flipped, None, false),
        Err(Error::AuthFailed)
    );
    // Version 2 was tagged under the labels of v2.
    let mut old = from_alice.as_bytes().to_vec();
    old[0] = 2;
    assert_eq!(
        PairRegistration::from_bytes(&old),
        Err(Error::UnsupportedVersion)
    );
}

/// The server checks the tag before it parses the identity keys and messages, so a message from someone
/// without a server key costs it one HMAC.
#[test]
fn the_tag_is_checked_before_the_keys() {
    let (alice, bob) = (party(), party());
    let (ka, _) = keys();
    let (init, resp, pair_id) = exchange(&alice, &bob);
    let alice_key = PairKey::from_channel([0x13; 32], true);
    let messages = [
        registration(&ka, &alice.id, &bob.id, &init, &resp)
            .as_bytes()
            .to_vec(),
        claim(&ka, &alice.id, &bob.id, &alice_key, &pair_id)
            .as_bytes()
            .to_vec(),
    ];
    let server = |bytes: &[u8]| match bytes[2] {
        0x15 => server_register(
            &bound(0x44, &alice.id),
            &PairRegistration::from_bytes(bytes).unwrap(),
            AT,
            None,
            false,
        ),
        _ => server_claim(
            &bound(0x44, &alice.id),
            &PairClaim::from_bytes(bytes).unwrap(),
            AT,
            None,
            false,
        ),
    };
    for mut bytes in messages {
        // An invalid curve point in the initiator's identity key, under the old tag.
        bytes[2 * HEADER_LEN] = 0x05;
        assert_eq!(server(&bytes), Err(Error::AuthFailed));
        // Under a valid tag the key is refused.
        let at = bytes.len() - TAG_LEN;
        let t = tag(ka.current(), &bytes[..at]);
        bytes[at..].copy_from_slice(&t[..]);
        assert_eq!(server(&bytes), Err(Error::InvalidKey));
    }
}

#[test]
fn a_pair_from_an_existing_channel_binds_by_claims() {
    let (alice, bob) = (party(), party());
    let (ka, kb) = keys();
    let pair_id = [7; 16];
    // Alice drew the key and sent it to Bob, so she is the initiator.
    let (alice_key, bob_key) = (
        PairKey::from_channel([0x13; 32], true),
        PairKey::from_channel([0x13; 32], false),
    );
    let from_alice = claim(&ka, &alice.id, &bob.id, &alice_key, &pair_id);
    let from_bob = claim(&kb, &bob.id, &alice.id, &bob_key, &pair_id);
    assert_eq!((from_alice.as_bytes().len(), PairClaim::LEN), (5439, 5439));
    assert_eq!(&from_alice.as_bytes()[..3], &[0x03, 0x01, 0x17]);
    assert_eq!(
        PairClaim::from_bytes(from_alice.as_bytes()).unwrap(),
        from_alice
    );
    let mut old = from_alice.as_bytes().to_vec();
    old[0] = 2;
    assert_eq!(PairClaim::from_bytes(&old), Err(Error::UnsupportedVersion));
    assert_eq!(from_alice.pair_id(), pair_id);
    assert_eq!(
        server_claim(&bound(0x44, &alice.id), &from_alice, AT, None, false),
        Ok(None)
    );
    let binding = server_claim(
        &bound(0x22, &bob.id),
        &from_bob,
        AT,
        Some((&from_alice, &alice.id.fingerprint())),
        false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        binding,
        PairBinding {
            pair_id,
            initiator: alice.id.fingerprint(),
            responder: bob.id.fingerprint()
        }
    );
    // The roles must agree: if Bob took the role of the initiator too, the pair is never bound.
    let swapped = claim(&kb, &bob.id, &alice.id, &alice_key, &pair_id);
    assert_eq!(
        server_claim(
            &bound(0x22, &bob.id),
            &swapped,
            AT,
            Some((&from_alice, &alice.id.fingerprint())),
            false
        ),
        Err(Error::Malformed)
    );
    assert_eq!(
        server_claim(&bound(0x22, &alice.id), &from_alice, AT, None, false),
        Err(Error::AuthFailed)
    );
}

/// A stored state of direction 0 with one `(counter, n)` per pending batch. Every `m_B` and `r` is 1.
fn stored_state(bound: u8, last_counter: u64, pending: &[(u64, u8)]) -> Vec<u8> {
    let mut out = vec![SERVER_STATE_VERSION, TYPE_SERVER_STATE, bound];
    out.extend(PAIR);
    out.push(0);
    out.extend(last_counter.to_be_bytes());
    out.extend(0u64.to_be_bytes());
    out.push(pending.len() as u8);
    for &(counter, n) in pending {
        out.extend(counter.to_be_bytes());
        out.extend(AT.to_be_bytes());
        out.push(n);
        for _ in 0..2 * n {
            out.extend([0, 0, 0, 0, 1]);
        }
    }
    out
}

/// The server answers whatever its stored state holds. Each of these would let it answer for a pair, a counter
/// or with a blinding factor that no batch of B brought: `r = 0` shows A the value `-m_B` itself.
#[test]
fn a_stored_server_state_is_checked() {
    let read = |bytes: &[u8]| PetServerState::from_bytes(bytes).map(|s| s.pending());
    assert_eq!(read(&[]), Ok(vec![]));
    let good = stored_state(1, 2, &[(1, 8), (2, 8)]);
    assert_eq!(read(&good), Ok(vec![1, 2]));
    let changed = |at: usize, value: &[u8]| {
        let mut b = good.clone();
        b[at..at + value.len()].copy_from_slice(value);
        read(&b)
    };
    // The flag and the direction.
    assert_eq!(changed(2, &[2]), Err(Error::Malformed));
    assert_eq!(read(&stored_state(2, 0, &[])), Err(Error::Malformed));
    assert_eq!(changed(19, &[2]), Err(Error::Malformed));
    // The first m_B and the first r of the first batch: m_B below p, r from 1 to p - 1.
    let (m_b, r) = (37 + 17, 37 + 17 + 5 * 8);
    let (p, max) = (&P.to_be_bytes()[3..], &(P - 1).to_be_bytes()[3..]);
    assert_eq!(changed(m_b, p), Err(Error::Malformed));
    assert_eq!(changed(m_b, max), Ok(vec![1, 2]));
    assert_eq!(changed(r, &[0; 5]), Err(Error::Malformed));
    assert_eq!(changed(r, p), Err(Error::Malformed));
    assert_eq!(changed(r, max), Ok(vec![1, 2]));
    // Counters above the highest one, twice the same, or out of order.
    for (last, first, second) in [(1, 1, 2), (2, 2, 2), (2, 2, 1)] {
        let state = stored_state(1, last, &[(first, 8), (second, 8)]);
        assert_eq!(read(&state), Err(Error::Malformed));
    }
    // A batch in a state that belongs to no pair: the answer would skip the check of the pair.
    assert_eq!(read(&stored_state(0, 0, &[(0, 8)])), Err(Error::Malformed));
    // 1 to 32 entries, and at most 32 batches.
    for (n, ok) in [(0, false), (1, true), (32, true), (33, false)] {
        assert_eq!(read(&stored_state(1, 1, &[(1, n)])).is_ok(), ok, "{n}");
    }
    for (batches, ok) in [(32, true), (33, false)] {
        let pending: Vec<_> = (1..=batches).map(|c| (c, 1)).collect();
        let state = stored_state(1, batches, &pending);
        assert_eq!(read(&state).is_ok(), ok, "{batches}");
    }
    let mut long = good.clone();
    long.push(0);
    assert_eq!(read(&long), Err(Error::Malformed));
}

/// Unanswered batches do not pile up: beyond 32 the oldest goes.
#[test]
fn the_server_keeps_the_newest_32_batches() {
    let (_, kb) = keys();
    let mut b_chain = chain_at(1);
    let mut state = PetServerState::default();
    for _ in 0..34 {
        let salt = *random().unwrap();
        let from_b = respond(&mut b_chain, kb.current(), DAY, 7, CANARY, salt).unwrap();
        state = server_store(&kb, &state, &from_b, AT).unwrap();
    }
    assert_eq!(state.pending(), (3..=34).collect::<Vec<_>>());
    assert_eq!(state.last_counter(), 34);
    assert!(PetServerState::from_bytes(&state.to_bytes()).is_ok());
}

/// A server that leaves entries out could leave out canaries it changed. Such an answer is none.
#[test]
fn an_answer_needs_every_entry() {
    let (ka, kb) = keys();
    let salt = *random().unwrap();
    let from_b = respond(&mut chain_at(1), kb.current(), DAY, 7, CANARY, salt).unwrap();
    let state = server_store(&kb, &PetServerState::default(), &from_b, AT).unwrap();
    let mut a_chain = a_chain_at(1);
    let question = ask(&mut a_chain, ka.current(), DAY, &[7]).unwrap();
    let (answer, _) = server_eval(&ka, &state, &question, AT, MAX_AGE).unwrap();
    let before = a_chain.export();
    for n in [1, 7] {
        let mut short = answer.0.clone();
        short.values.truncate(n);
        assert_eq!(
            finish(&mut a_chain, &ServerBatch(short)),
            Err(Error::Malformed)
        );
    }
    assert_eq!(a_chain.export(), before);
    assert!(!a_chain.tampered());
    assert_eq!(finish(&mut a_chain, &answer), Ok(true));
}

/// A tampered chain gives the same error for every answer, also for one that does not fit it.
#[test]
fn a_tampered_chain_reads_no_answer() {
    let mut a_chain = a_chain_at(1);
    a_chain.tampered = true;
    let header = Header {
        counter: 9,
        ..a_chain.header()
    };
    let answer = ServerBatch(Batch::build(&SERVER, header, 0, None, vec![0; 8], None));
    assert_eq!(finish(&mut a_chain, &answer), Err(Error::RunTampered));
}

/// The smallest settings and the longest lifetime that are allowed, and those just beyond them. The schedule
/// below the floor is a whole number of slots, so only the floor refuses it.
#[test]
fn the_limits_of_the_settings_are_exact() {
    let start = |config: PetConfig| {
        let key = PairKey::from_channel([1; 32], true);
        super::chains(key, PAIR, &config, AT, None).map(drop)
    };
    let smallest = PetConfig {
        margin_m: 100,
        slot_s: 60,
        min_interval_s: 300,
        ..CONFIG
    };
    assert_eq!(start(smallest), Ok(()));
    // 30 days.
    let longest = PetConfig {
        not_after_unix_s: AT + 2_592_000,
        ..CONFIG
    };
    assert_eq!(start(longest), Ok(()));
    for bad in [
        PetConfig {
            not_after_unix_s: AT + 2_592_001,
            ..CONFIG
        },
        PetConfig {
            min_interval_s: 240,
            ..smallest
        },
        PetConfig {
            margin_m: 99,
            ..smallest
        },
    ] {
        assert_eq!(start(bad), Err(Error::InvalidConfig), "{bad:?}");
    }
}

/// A chain renews up to and including its last second.
#[test]
fn a_chain_renews_until_its_end() {
    let kb = keys().1;
    let end = CONFIG.not_after_unix_s;
    let next = PetConfig {
        not_after_unix_s: end + 86_400,
        ..CONFIG
    };
    let mut old = chain_at(1);
    responder_batch(&mut old, &kb, Some(VIENNA), AT).unwrap();
    let mut renew = |now| {
        let key = PairKey::from_channel([0x12; 32], true);
        super::chains(key, PAIR, &next, now, Some(&mut old)).map(drop)
    };
    assert_eq!(renew(end + 1), Err(Error::Expired));
    assert_eq!(renew(end), Ok(()));
}

/// The limit of a call counts from the current counter, and the largest counter value is never reached.
#[test]
fn a_chain_with_a_large_counter_still_advances() {
    let stored = |counter: u64| {
        let mut bytes = chain_at(1).export().to_vec();
        bytes[69..77].copy_from_slice(&counter.to_be_bytes());
        ChainKey::from_bytes(&bytes).unwrap()
    };
    assert_eq!(stored(1 << 21).advance((1 << 21) + 1), Ok(()));
    // One call takes at most 2^20 steps.
    assert_eq!(stored(1).advance((1 << 20) + 2), Err(Error::Malformed));
    let mut last = stored(u64::MAX - 2);
    assert_eq!(last.advance(u64::MAX), Err(Error::Malformed));
    assert_eq!(last.counter(), u64::MAX - 2);
    assert_eq!(last.advance(u64::MAX - 1), Ok(()));
}

#[test]
fn bytes_after_a_stored_chain_are_refused() {
    let mut bytes = chain_at(1).export().to_vec();
    bytes.push(0);
    assert_eq!(
        ChainKey::from_bytes(&bytes).map(drop),
        Err(Error::Malformed)
    );
}

/// Only a valid position in a polar region counts as none. An invalid one there stays an error.
#[test]
fn an_invalid_position_beyond_the_range_is_an_error() {
    let (ka, kb) = keys();
    for (lat, lng) in [(85.0, 180.5), (-81.0, -181.0), (90.5, 0.0)] {
        let p = Some(LatLng { lat, lng });
        assert_eq!(
            responder_batch(&mut chain_at(1), &kb, p, AT).unwrap_err(),
            Error::InvalidCoordinate
        );
        assert_eq!(
            initiator_batch(&mut a_chain_at(1), &ka, p, AT).unwrap_err(),
            Error::InvalidCoordinate
        );
    }
}

/// What the server binds must be messages of a key exchange, also from a client with a valid tag.
#[test]
fn a_registration_needs_messages_of_an_exchange() {
    let (alice, bob) = (party(), party());
    let (ka, _) = keys();
    let (init, resp, _) = exchange(&alice, &bob);
    let good = registration(&ka, &alice.id, &bob.id, &init, &resp);
    let init_at = HEADER_LEN + 2 * IdentityKey::LEN;
    for (at, expected) in [
        (init_at, Error::UnsupportedVersion),
        (init_at + ake::InitMsg::LEN + 2, Error::Malformed),
    ] {
        let mut bytes = good.as_bytes().to_vec();
        bytes[at] ^= 0x10;
        let end = bytes.len() - TAG_LEN;
        let t = tag(ka.current(), &bytes[..end]);
        bytes[end..].copy_from_slice(&t[..]);
        let bad = PairRegistration::from_bytes(&bytes).unwrap();
        assert_eq!(
            server_register(&bound(0x44, &alice.id), &bad, AT, None, false),
            Err(expected)
        );
    }
}

/// Debug output goes to logs, so it names a chain, a batch or a state without its keys, values and cells.
#[test]
fn debug_output_shows_no_secret() {
    let (ka, kb) = keys();
    let mut chain = chain_at(1);
    assert_eq!(format!("{chain:?}"), "ChainKey(direction 0, counter 1)");
    let from_b = responder_batch(&mut chain, &kb, Some(VIENNA), AT).unwrap();
    assert_eq!(format!("{from_b:?}"), "ResponderBatch(120 bytes)");
    let question = initiator_batch(&mut a_chain_at(1), &ka, Some(VIENNA), AT).unwrap();
    assert_eq!(format!("{question:?}"), "InitiatorBatch(104 bytes)");
    let state = server_store(&kb, &PetServerState::default(), &from_b, AT).unwrap();
    assert_eq!(format!("{:?}", state.pending[0].r), "Blinding(..)");
    let key = PairKey::from_channel([7; 32], true);
    assert_eq!(format!("{key:?}"), "PairKey(..)");
}

/// The values of a batch are one-time values: two entries that share random bits would show the peer more than
/// one guess per entry.
#[test]
fn padding_is_independent_per_entry() {
    let fills: Vec<_> = (0..16).map(|_| fill(PAD_BASE).unwrap()).collect();
    // The low five bits of one byte of one entry, in every fill. Two of them agree in all fills with
    // probability 2^-80.
    let mut seen = std::collections::BTreeSet::new();
    for entry in 0..MAX_ENTRIES {
        for byte in 0..4 {
            let bits: Vec<u64> = fills
                .iter()
                .map(|f| (f[entry] - PAD_BASE) >> (8 * byte) & 0x1F)
                .collect();
            assert!(seen.insert(bits), "entry {entry}, byte {byte}");
        }
    }
}

/// Every message of a run in direction 1 is read like one in direction 0.
#[test]
fn a_run_in_direction_1_survives_the_transport() {
    let (ka, kb) = keys();
    let start = |initiator| {
        let key = PairKey::from_channel([0x11; 32], initiator);
        super::chains(key, PAIR, &CONFIG, AT, None).unwrap()
    };
    let (mut b_chain, a_chain) = (at(start(false).0, 1), at(start(true).1, 1));
    let from_b = responder_batch(&mut b_chain, &kb, Some(VIENNA), AT).unwrap();
    let from_b = ResponderBatch::from_bytes(from_b.as_bytes()).unwrap();
    let state = server_store(&kb, &PetServerState::default(), &from_b, AT).unwrap();
    let state = PetServerState::from_bytes(&state.to_bytes()).unwrap();
    let a_chain = &mut ChainKey::from_bytes(&a_chain.export()).unwrap();
    let question = initiator_batch(a_chain, &ka, Some(VIENNA), AT).unwrap();
    let question = InitiatorBatch::from_bytes(question.as_bytes()).unwrap();
    let (answer, _) = server_eval(&ka, &state, &question, AT, MAX_AGE).unwrap();
    let answer = ServerBatch::from_bytes(answer.as_bytes()).unwrap();
    assert_eq!((answer.direction(), answer.counter()), (1, 1));
    assert_eq!(finish(a_chain, &answer), Ok(true));
}

/// 80° S belongs to the range of layer 3.
#[test]
fn the_southern_end_of_the_range_has_cells() {
    let south = Some(LatLng {
        lat: -80.0,
        lng: 10.0,
    });
    let (mut b_chain, mut a_chain) = fresh(&CONFIG);
    assert_eq!(
        run_at(&mut b_chain, &mut a_chain, south, south, AT),
        Ok(true)
    );
}

/// Without a position each entry carries its own random value, of B and of A, and each batch of B its own salt.
/// A constant in its place would still run and never match, but a peer could test for it, or the server could
/// compare two batches of a copied chain.
#[test]
fn batches_without_a_position_carry_fresh_values() {
    let (ka, kb) = keys();
    // 1 / r is r^(p - 2) modulo the prime p.
    let inverse = |r: u64| {
        let (mut out, mut power, mut e) = (1, r, P - 2);
        while e > 0 {
            if e & 1 == 1 {
                out = mul(out, power);
            }
            power = mul(power, power);
            e >>= 1;
        }
        out
    };
    let mut salts = std::collections::BTreeSet::new();
    let (mut from_b, mut from_a) = (Vec::new(), Vec::new());
    for _ in 0..2 {
        let (mut b_chain, mut a_chain) = (chain_at(1), a_chain_at(1));
        let batch = responder_batch(&mut b_chain, &kb, None, AT).unwrap().0;
        let question = initiator_batch(&mut a_chain, &ka, None, AT).unwrap().0;
        let salt = batch.salt.unwrap();
        assert!(salts.insert(salt));
        let (run, k_r) = (chain_at(1), r_key(kb.current()));
        let canaries = run.canaries();
        for i in 0..run.entries() {
            let (k1, k2) = run.masks(i);
            let r = blinding(&k_r, &batch.header, i, &salt);
            let b = sub(mul(sub(batch.values[i], k2), inverse(r)), k1);
            let a = sub(question.values[i], k1);
            if bool::from(canaries[i]) {
                assert_eq!((a, b), (CANARY, CANARY));
            } else {
                from_b.push(b);
                from_a.push(a);
            }
        }
    }
    let nowhere = NOWHERE_BASE..NOWHERE_BASE + FILL_RANGE;
    for (mut values, range) in [(from_b, nowhere), (from_a, PAD_BASE..NOWHERE_BASE)] {
        assert_eq!(values.len(), 2 * usize::from(K_SMALL));
        assert!(values.iter().all(|v| range.contains(v)));
        values.sort_unstable();
        assert!(values.windows(2).all(|w| w[0] != w[1]));
    }
}
