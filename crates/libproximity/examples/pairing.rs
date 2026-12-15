// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Layer 3 from the first key to the answer "same cell or not", with both devices and the server in
//! one process.
//!
//! ```text
//! cargo run --example pairing --features pairing -p libproximity
//! ```
//!
//! In an application each block runs on the device or the server its comment names, and the messages
//! travel as bytes (`as_bytes` and `from_bytes`) over an authenticated, encrypted connection. The
//! library has no network code. WHITEPAPER.md, "Binding to accounts" and "Server state", lists what the
//! server must check around these calls.

use libproximity::pairing::ake::{self, InitMsg, Purpose};
use libproximity::pairing::identity::{self, IdentityKey, SignedBundle};
use libproximity::pairing::kem::{self, SecretBundle};
use libproximity::pairing::pet::{self, ChainKey, PetServerState, ResponderMsg};
use libproximity::pairing::{PairId, PairKey};
use libproximity::{Error, LatLng};

/// The long-term keys of one device or of the server.
struct Party {
    /// Public. The peer must learn it over a channel it trusts, or compare the fingerprint.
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

/// The authenticated key exchange in three messages. `a` starts, `b` responds.
fn exchange(
    purpose: Purpose,
    a: &Party,
    b: &Party,
    now: u64,
) -> Result<(PairKey, PairKey, PairId), Error> {
    // A
    let (a_state, init) = ake::start(
        purpose,
        &a.kem_secret,
        &a.signed,
        &a.id,
        &b.id,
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
        &a.id,
        &a.signed,
        &init,
        now,
    )?;
    // A
    let (a_key, pair_id, confirm) = ake::finish(a_state, &resp)?;
    // B: gets the key only if A's confirmation is correct.
    let (b_key, b_pair_id) = ake::confirm(b_state, &confirm)?;
    assert_eq!(pair_id, b_pair_id);
    Ok((a_key, b_key, pair_id))
}

fn main() -> Result<(), Error> {
    let now = 1_700_000_000; // unix time in seconds
    let (alice, bob, server) = (party(now)?, party(now)?, party(now)?);
    // Before they trust each other's identity key, Alice and Bob check it: in person by scanning a QR code
    // with `fingerprint()`, at a distance by comparing the safety number. Both see the same 60 digits. The
    // app keeps the checked key and stops the pairing if it ever changes.
    let number = identity::safety_number(&alice.id, &bob.id);
    assert_eq!(number, identity::safety_number(&bob.id, &alice.id));
    println!("safety number of alice and bob has {} digits", number.len());

    // Once per pair: Alice and Bob agree on the pair key.
    let (alice_key, bob_key, pair_id) = exchange(Purpose::Peer, &alice, &bob, now)?;
    // Once per device: Bob and the server agree on Bob's server key with the same exchange. The purpose
    // keeps the two kinds of key apart.
    let (bob_server_key, server_key_for_bob, _) = exchange(Purpose::Server, &bob, &server, now)?;

    // Each device starts one chain per direction and stores them. The pair key is used up. Both sides use
    // the same side length of the hexagons, at least 1000 m. The chains end after 7 days, at most 30 are
    // allowed, and then the two run a new key exchange. Bob sends at most one message per grid every 15
    // minutes. Alice started the key exchange. In the runs below Bob responds, so both use the second chain.
    let (side_m, ends, interval_s) = (1000, now + 7 * 86_400, 15 * 60);
    let (_, mut alice_chain) = pet::chains(alice_key, pair_id, side_m, ends, interval_s, now)?;
    let (_, mut bob_chain) = pet::chains(bob_key, pair_id, side_m, ends, interval_s, now)?;
    // A chain survives a restart through its export. Store it like a key, on the device only: in the iOS
    // keychain with kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, on Android encrypted with a key from
    // the Android Keystore and excluded from backups.
    let stored = alice_chain.export();
    assert_eq!(stored.len(), ChainKey::LEN);
    alice_chain = ChainKey::from_bytes(&stored)?;
    // A new chain stands before its first counter. Counters start at 1.
    bob_chain.advance(1)?;

    let bob_position = LatLng {
        lat: 48.2082,
        lng: 16.3738,
    };
    // The server keeps one state per pair and direction. `Default` is the state before the first message.
    let mut server_state = PetServerState::default().to_bytes();

    let mut clock = now;
    for (name, alice_position) in [
        (
            "300 m away",
            LatLng {
                lat: 48.2100,
                lng: 16.3770,
            },
        ),
        (
            "in Graz",
            LatLng {
                lat: 47.0707,
                lng: 15.4395,
            },
        ),
    ] {
        // Bob's device, on a fixed schedule and never because the position changed: mask the own position
        // in each of the three grids and upload the three messages. The chain computes the cells. Each call
        // moves the chain to the next counter.
        clock += u64::from(interval_s);
        for grid in 0..3 {
            let upload =
                pet::responder_msg(&mut bob_chain, &bob_server_key, grid, bob_position, clock)?;
            let upload = upload.as_bytes().to_vec();

            // Server: store each message with the time it arrived.
            let state = PetServerState::from_bytes(&server_state)?;
            let state = pet::server_store(&state, &ResponderMsg::from_bytes(&upload)?, clock)?;
            server_state = state.to_bytes();
        }

        // Alice's device: ask the server for the counter and grid of each message Bob left, and answer
        // each with the own masked cell. Two parties are close if they share a cell in at least one grid.
        let mut close = false;
        for (counter, grid) in PetServerState::from_bytes(&server_state)?.pending() {
            alice_chain.advance(counter)?;
            let question = pet::initiator_msg(&mut alice_chain, grid, alice_position, clock)?;

            // Server: answer once, and only while Bob's message is younger than 600 seconds. Store the
            // new state before the answer goes out, and only if the stored one still has the revision
            // this call started from, for example with `UPDATE ... WHERE revision = ?`.
            let state = PetServerState::from_bytes(&server_state)?;
            let (answer, state) =
                pet::server_eval(&server_key_for_bob, &state, &question, clock + 30, 600)?;
            server_state = state.to_bytes();

            // Alice's device: only Alice learns the result. Bob and the server learn nothing.
            close |= pet::finish(&mut alice_chain, grid, &answer)?;
        }
        println!("alice is {name}: close to bob = {close}");
        assert_eq!(close, name == "300 m away");
    }
    Ok(())
}
