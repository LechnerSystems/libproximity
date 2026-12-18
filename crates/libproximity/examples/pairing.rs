// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Layer 3 from the first key to the answer "close or not", with both devices and the server in one
//! process.
//!
//! ```text
//! cargo run --example pairing --features pairing -p libproximity
//! ```
//!
//! In an application each block runs on the device or the server its comment names, and the messages
//! travel as bytes (`as_bytes` and `from_bytes`) over an authenticated, encrypted connection. The
//! library has no network code.

use libproximity::pairing::ake::{self, InitMsg, Purpose, RespMsg};
use libproximity::pairing::identity::{self, IdentityKey, Peer, SignedBundle};
use libproximity::pairing::kem::{self, SecretBundle};
use libproximity::pairing::pet::{
    self, ChainKey, PairRegistration, PetConfig, PetServerState, ResponderBatch, ServerKey,
};
use libproximity::pairing::{PairId, PairKey};
use libproximity::{Error, LatLng};

/// The long-term keys of one device or of the server.
struct Party {
    /// Public. The peer checks it by scanning the QR code of its fingerprint.
    id: IdentityKey,
    /// Public: the KEM key, signed by the identity key, with a validity period.
    signed: SignedBundle,
    /// Secret. Stays on the device, for example in the keystore of the platform.
    kem_secret: SecretBundle,
}

fn party(now: u64) -> Result<Party, Error> {
    let (id, id_secret) = identity::generate()?;
    let (kem_public, kem_secret) = kem::keypair()?;
    // Valid for 30 days. A real application also keeps `id_secret` to sign the next KEM key.
    let signed = identity::sign_bundle(&id_secret, &kem_public, now, now + 30 * 86_400)?;
    Ok(Party {
        id,
        signed,
        kem_secret,
    })
}

/// The result of one key exchange for both sides.
struct Exchange {
    a_key: PairKey,
    b_key: PairKey,
    pair_id: PairId,
    init: InitMsg,
    resp: RespMsg,
}

/// The authenticated key exchange in three messages. `a` starts, `b` responds. `peer_of_a` is what `a` knows
/// about `b`, `peer_of_b` what `b` knows about `a`.
fn exchange(
    purpose: Purpose,
    a: &Party,
    peer_of_a: &Peer,
    b: &Party,
    peer_of_b: &Peer,
    now: u64,
) -> Result<Exchange, Error> {
    // A
    let (a_state, init) = ake::start(
        purpose,
        &a.kem_secret,
        &a.signed,
        &a.id,
        peer_of_a,
        &b.signed,
        now,
    )?;
    // The message crosses the network as bytes.
    let init = InitMsg::from_bytes(init.as_bytes())?;
    // B
    let (b_state, resp) = ake::respond(
        purpose,
        &b.kem_secret,
        &b.signed,
        &b.id,
        peer_of_b,
        &a.signed,
        &init,
        now,
    )?;
    // A
    let (a_key, pair_id, confirm) = ake::finish(a_state, &resp)?;
    // B: gets the key only if A's confirmation is correct.
    let (b_key, b_pair_id) = ake::confirm(b_state, &confirm)?;
    assert_eq!(pair_id, b_pair_id);
    Ok(Exchange {
        a_key,
        b_key,
        pair_id,
        init,
        resp,
    })
}

fn main() -> Result<(), Error> {
    let now = 1_700_000_000; // unix time in seconds
    let day = (now / 86_400) as u32;
    let (alice, bob, server) = (party(now)?, party(now)?, party(now)?);

    // In person, Alice and Bob each scan the QR code of the other's fingerprint. A scanned fingerprint that
    // does not belong to the key would fail with `KeyChanged`.
    let bob_for_alice = Peer::verified_by_qr(bob.id.clone(), &bob.id.fingerprint())?;
    let alice_for_bob = Peer::verified_by_qr(alice.id.clone(), &alice.id.fingerprint())?;

    // Once per device: each device and the server agree on its server key. The app ships the server's
    // identity key. The purpose keeps the two kinds of key apart. Client and server ratchet the key daily.
    let server_keys = |device: &Party| -> Result<(ServerKey, ServerKey), Error> {
        let (device_peer, server_peer) = (
            Peer::unverified(device.id.clone()),
            Peer::unverified(server.id.clone()),
        );
        let x = exchange(
            Purpose::Server,
            device,
            &server_peer,
            &server,
            &device_peer,
            now,
        )?;
        Ok((ServerKey::new(x.a_key, day)?, ServerKey::new(x.b_key, day)?))
    };
    let (alice_srv, mut server_alice) = server_keys(&alice)?;
    let (bob_srv, mut server_bob) = server_keys(&bob)?;

    // Once per pair: Alice and Bob agree on the pair key. Alice starts.
    let pair = exchange(
        Purpose::Peer,
        &alice,
        &bob_for_alice,
        &bob,
        &alice_for_bob,
        now,
    )?;

    // Both register the pair. The server computes the pair and the roles from the exchange itself and binds
    // them once both identities sent the same registration.
    let from_alice = pet::registration(&alice_srv, &alice.id, &bob.id, &pair.init, &pair.resp);
    let from_bob = pet::registration(&bob_srv, &alice.id, &bob.id, &pair.init, &pair.resp);
    // Server. Each account's server key names the identity key it ran its exchange with, which is the
    // sender; the server stores that fingerprint with the first registration.
    let first = PairRegistration::from_bytes(from_alice.as_bytes())?;
    assert!(pet::server_register(&server_alice, &first, now, None, false)?.is_none());
    let binding = pet::server_register(
        &server_bob,
        &PairRegistration::from_bytes(from_bob.as_bytes())?,
        now,
        Some((&first, &server_alice.peer())),
        false,
    )?
    .ok_or(Error::Internal)?;
    assert_eq!(binding.pair_id, pair.pair_id);
    // Alice started the exchange, so Bob responds in direction 1 and Alice asks.
    assert_eq!(binding.responder_of(1), Some(bob.id.fingerprint()));

    // Each device starts one chain per direction and stores them. The pair key is used up. Both sides use the
    // same settings, which all enter the chain keys. The chains end after 7 days, at most 30 are allowed, and
    // the two run a new key exchange before then. Bob uploads at most every 15 minutes, and his cell changes at most
    // once per 15-minute slot; the minimum interval must be a whole number of slots.
    let mut config = PetConfig {
        side_m: 4000,
        radius_m: 1000,
        margin_m: 500,
        slot_s: 15 * 60,
        canaries: 0,
        not_after_unix_s: now + 7 * 86_400,
        min_interval_s: 15 * 60,
        // Alice and Bob verified each other by QR code. An unverified pair would need this set to true.
        allow_unverified: false,
    };
    // As many canaries as candidates, as recommended.
    config.canaries = config.max_candidates()?;
    // Each side gets the chain in which it responds and the one in which it asks, by its role in the key
    // exchange. Alice asks here, Bob responds. After a new key exchange, pass the old responding chain as the
    // last argument, so the sticky cell survives.
    let (_, mut alice_chain) = pet::chains(pair.a_key, pair.pair_id, &config, now, None)?;
    let (mut bob_chain, _) = pet::chains(pair.b_key, pair.pair_id, &config, now, None)?;
    assert!(alice_chain.peer_verified() && bob_chain.peer_verified());
    // A chain survives a restart through its export. Store it like a key, on the device only: in the iOS
    // keychain with kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, on Android encrypted with a key from
    // the Android Keystore and excluded from backups.
    let stored = alice_chain.export();
    assert_eq!(stored.len(), ChainKey::LEN);
    alice_chain = ChainKey::from_bytes(&stored)?;
    // A new chain stands before its first counter. Counters start at 1.
    bob_chain.advance(1)?;

    let vienna = LatLng {
        lat: 48.2082,
        lng: 16.3738,
    };
    // The server keeps one state per pair and direction. Empty bytes are the state before the first batch.
    let mut server_state = zeroize::Zeroizing::new(Vec::new());

    let mut clock = now;
    for (name, bob_position, alice_position, expected) in [
        (
            "300 m away",
            Some(vienna),
            Some(LatLng {
                lat: 48.2100,
                lng: 16.3770,
            }),
            true,
        ),
        (
            "in Graz",
            Some(vienna),
            Some(LatLng {
                lat: 47.0707,
                lng: 15.4395,
            }),
            false,
        ),
        ("bob without a position", None, Some(vienna), false),
    ] {
        clock += u64::from(config.min_interval_s);
        // Server: move both day keys to the server's clock. The key of yesterday stays 600 s after midnight.
        server_alice.advance(clock, 600)?;
        server_bob.advance(clock, 600)?;

        // Bob's device, on a fixed schedule and never because the position changed: one batch with the own
        // sticky cell, or without a position one that matches nothing.
        let upload = pet::responder_batch(&mut bob_chain, &bob_srv, bob_position, clock)?;
        let upload = upload.as_bytes().to_vec();

        // Server: the batch came over Bob's account, which holds the responder role of direction 1. Check
        // its tag with Bob's key, store it with the time it arrived.
        let state = PetServerState::from_bytes(&server_state)?;
        let state = pet::server_store(
            &server_bob,
            &state,
            &ResponderBatch::from_bytes(&upload)?,
            clock,
        )?;
        server_state = state.to_bytes();

        // Alice's device: ask the server for the counter of Bob's batch and answer it with every cell within
        // radius and margin of the own position.
        let mut close = false;
        for counter in PetServerState::from_bytes(&server_state)?.pending() {
            alice_chain.advance(counter)?;
            let question =
                pet::initiator_batch(&mut alice_chain, &alice_srv, alice_position, clock)?;

            // Server: answer once, and only while Bob's batch is younger than 600 seconds. Store the new state
            // before the answer goes out, and only if the stored one still has the revision this call started
            // from, for example with `UPDATE ... WHERE revision = ?`.
            let state = PetServerState::from_bytes(&server_state)?;
            let (answer, state) =
                pet::server_eval(&server_alice, &state, &question, clock + 30, 600)?;
            server_state = state.to_bytes();

            // Alice's device: only Alice learns the result, and only whether one of her cells is Bob's. A
            // canary that failed would end the chain with `RunTampered`.
            close |= pet::finish(&mut alice_chain, &answer)?;
        }
        println!("alice and bob, {name}: close = {close}");
        assert_eq!(close, expected);
    }
    Ok(())
}
