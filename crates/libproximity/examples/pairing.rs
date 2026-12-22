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
use libproximity::pairing::pet::client::Client;
use libproximity::pairing::pet::{
    self, InitiatorBatch, PairBinding, PairRegistration, PetConfig, PetServerState, ResponderBatch,
    ServerBatch, ServerKey,
};
use libproximity::pairing::{PairId, PairKey};
use libproximity::{Error, LatLng};
use zeroize::Zeroizing;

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
    // Valid from a few minutes ago, so a peer whose clock runs a little behind accepts it too, for 30 days.
    // A real application also keeps `id_secret` to sign the next KEM key.
    let signed = identity::sign_bundle(&id_secret, &kem_public, now - 300, now + 30 * 86_400)?;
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

/// What the server keeps of one pair: the binding of the roles to the two accounts and one state per
/// direction. Empty bytes are the state before the first batch.
struct ServerPair {
    binding: PairBinding,
    states: [Zeroizing<Vec<u8>>; 2],
}

/// Both devices register the pair; `device_keys` are their own copies of their server keys, `server_keys` the
/// server's keys of the two accounts. The server computes the pair and the roles from the exchange itself and
/// binds them once both identities sent the same registration.
fn register(
    ids: [&IdentityKey; 2],
    device_keys: [&ServerKey; 2],
    server_keys: &[ServerKey; 2],
    x: &Exchange,
    now: u64,
) -> Result<ServerPair, Error> {
    // Devices: the initiator of the exchange comes first.
    let [from_a, from_b] =
        device_keys.map(|key| pet::registration(key, ids[0], ids[1], &x.init, &x.resp));
    // Server. Each account's server key names the identity key it ran its exchange with, which is the
    // sender; the server stores that fingerprint with the first registration.
    let first = PairRegistration::from_bytes(from_a.as_bytes())?;
    assert!(pet::server_register(&server_keys[0], &first, now, None, false)?.is_none());
    let binding = pet::server_register(
        &server_keys[1],
        &PairRegistration::from_bytes(from_b.as_bytes())?,
        now,
        Some((&first, &server_keys[0].peer())),
        false,
    )?
    .ok_or(Error::Internal)?;
    assert_eq!(binding.pair_id, x.pair_id);
    Ok(ServerPair {
        binding,
        states: [Zeroizing::new(Vec::new()), Zeroizing::new(Vec::new())],
    })
}

/// One slot of the fixed schedule: both devices send their two batches, whatever their position, the server
/// stores and answers them, and each device reads its answer. Returns what Alice (device 0) learned, or
/// `None` if the server had no batch of Bob to answer about.
fn slot(
    clients: [&mut Client; 2],
    positions: [Option<LatLng>; 2],
    server_keys: &mut [ServerKey; 2],
    pair: &mut ServerPair,
    now: u64,
    max_age_s: u32,
) -> Result<Option<bool>, Error> {
    // Devices. A real device stores `Client::export` before it sends the batches.
    let [alice, bob] = clients;
    let sent = [alice.tick(positions[0], now)?, bob.tick(positions[1], now)?];

    // Server: move both day keys to the server's clock. The key of yesterday stays 600 s after midnight.
    for key in server_keys.iter_mut() {
        key.advance(now, 600)?;
    }
    // Server: a batch in which a device responds came over its account, which must hold the responder role of
    // the batch's direction. Check its tag with that account's key and store it with the time it arrived.
    for (account, out) in sent.iter().enumerate() {
        let batch = ResponderBatch::from_bytes(out.responder.as_bytes())?;
        let peer = Some(server_keys[account].peer());
        assert_eq!(pair.binding.responder_of(batch.direction()), peer);
        let d = usize::from(batch.direction());
        let state = PetServerState::from_bytes(&pair.states[d])?;
        pair.states[d] = pet::server_store(&server_keys[account], &state, &batch, now)?.to_bytes();
    }
    // Server: answer each asking batch once, about the peer's batch of the slot before, and only while that
    // batch is younger than `max_age_s`. Store the new state before the answer goes out, and only if the
    // stored one still has the revision this call started from, for example with `UPDATE ... WHERE revision = ?`.
    let mut learned = None;
    for (account, (out, client)) in sent.iter().zip([alice, bob]).enumerate() {
        let question = InitiatorBatch::from_bytes(out.initiator.as_bytes())?;
        let peer = Some(server_keys[account].peer());
        assert_eq!(pair.binding.initiator_of(question.direction()), peer);
        let d = usize::from(question.direction());
        let state = PetServerState::from_bytes(&pair.states[d])?;
        match pet::server_eval(&server_keys[account], &state, &question, now, max_age_s) {
            Ok((answer, state)) => {
                pair.states[d] = state.to_bytes();
                // Device: only it learns the result, and only whether one of its cells is the peer's. A canary
                // that failed would stop the client with `RunTampered`. React on the device only.
                let answer = ServerBatch::from_bytes(answer.as_bytes())?;
                client.process(&answer, |close| {
                    if account == 0 {
                        learned = Some(close);
                    }
                })?;
            }
            // In the first slot of a pair the peer has not responded yet, so there is nothing to answer.
            Err(Error::StaleCounter) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(learned)
}

fn main() -> Result<(), Error> {
    let now = 1_700_000_000; // unix time in seconds
    let day = (now / 86_400) as u32;
    let (alice, bob, server) = (party(now)?, party(now)?, party(now)?);

    // Once per device: each device and the server agree on its server key. The app ships the fingerprint of
    // the server's identity key and checks the key against it. The server cannot check the device's key, and
    // needs not: the account is whoever ran this exchange. Client and server ratchet the key daily.
    let shipped = server.id.fingerprint();
    let server_keys = |device: &Party| -> Result<(ServerKey, ServerKey), Error> {
        let server_peer = Peer::verified_by_pin(server.id.clone(), &shipped)?;
        let device_peer = Peer::unverified(device.id.clone());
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
    let (mut alice_srv, server_alice) = server_keys(&alice)?;
    let (mut bob_srv, server_bob) = server_keys(&bob)?;
    let mut server_accounts = [server_alice, server_bob];

    // In person, Alice and Bob each scan the QR code of the other's fingerprint. A scanned fingerprint that
    // does not belong to the key would fail with `KeyChanged`. Each pins the other's key for later.
    let bob_for_alice = Peer::verified_by_qr(bob.id.clone(), &bob.id.fingerprint())?;
    let alice_for_bob = Peer::verified_by_qr(alice.id.clone(), &alice.id.fingerprint())?;
    let bob_pin = identity::check_pin(None, &bob.id)?;
    let alice_pin = identity::check_pin(None, &alice.id)?;

    // Once per pair: Alice and Bob agree on the pair key. Alice starts.
    let x = exchange(
        Purpose::Peer,
        &alice,
        &bob_for_alice,
        &bob,
        &alice_for_bob,
        now,
    )?;
    let mut pair = register(
        [&alice.id, &bob.id],
        [&alice_srv, &bob_srv],
        &server_accounts,
        &x,
        now,
    )?;
    // Alice started the exchange, so she responds in direction 0 and Bob in direction 1.
    assert_eq!(pair.binding.responder_of(1), Some(bob.id.fingerprint()));

    // Both sides use the same settings, which all enter the chain keys. The chains end after 7 days, at most
    // 30 are allowed, and the two run a new key exchange before then. Each device uploads every 15 minutes,
    // and Bob's cell changes at most once per 15-minute slot; the schedule must be a whole number of slots.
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
    // The server answers a batch about the peer's batch of the slot before, so it must keep that one for at
    // least two slots.
    let max_age_s = 2 * config.min_interval_s;

    // Each device starts its client from the two chains, the one in which it responds and the one in which it
    // asks, and a copy of its server key. The pair key is used up.
    let start = |key: PairKey, srv: &ServerKey, config: &PetConfig| -> Result<Client, Error> {
        let chains = pet::chains(key, x.pair_id, config, now, None)?;
        Client::new(chains, ServerKey::from_bytes(&srv.export())?)
    };
    let mut alice_client = start(x.a_key, &alice_srv, &config)?;
    let mut bob_client = start(x.b_key, &bob_srv, &config)?;
    // A client survives a restart through its export. Store it like a key, on the device only: in the iOS
    // keychain with kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, on Android encrypted with a key from the
    // Android Keystore and excluded from backups.
    let stored = alice_client.export();
    alice_client = Client::from_bytes(&stored)?;
    assert_eq!(alice_client.export(), stored);

    let vienna = LatLng {
        lat: 48.2082,
        lng: 16.3738,
    };
    let near = LatLng {
        lat: 48.2100,
        lng: 16.3770,
    };
    let graz = LatLng {
        lat: 47.0707,
        lng: 15.4395,
    };
    let interval = u64::from(config.min_interval_s);
    // A little after the start of slot `i`, counted from the first full slot after `now`.
    let at = |i: u64| (now / interval + 1 + i) * interval + 5;

    // Each slot: Alice's position, Bob's position, and what Alice learns. Alice's answer concerns Bob's batch of
    // the slot before, so it is about Bob's position one slot earlier.
    let schedule = [
        (
            "first slot, nothing to answer yet",
            Some(near),
            Some(vienna),
            None,
        ),
        ("300 m away", Some(near), Some(vienna), Some(true)),
        ("alice in Graz", Some(graz), None, Some(false)),
        ("bob without a position", Some(vienna), None, Some(false)),
    ];
    for (i, (name, alice_at, bob_at, expected)) in (0..).zip(schedule) {
        let learned = slot(
            [&mut alice_client, &mut bob_client],
            [alice_at, bob_at],
            &mut server_accounts,
            &mut pair,
            at(i),
            max_age_s,
        )?;
        println!("{name}: alice learned {learned:?}");
        assert_eq!(learned, expected);
    }

    // Before the chains end, Alice and Bob run a new key exchange. The pinned keys verify it without a new
    // scan; a key that differs from the pin fails with `KeyChanged`, and only a new scan continues.
    let renewal = at(3) + 60;
    let bob_for_alice = Peer::verified_by_pin(
        bob.id.clone(),
        &identity::check_pin(Some(bob_pin), &bob.id)?,
    )?;
    let alice_for_bob = Peer::verified_by_pin(
        alice.id.clone(),
        &identity::check_pin(Some(alice_pin), &alice.id)?,
    )?;
    let x = exchange(
        Purpose::Peer,
        &alice,
        &bob_for_alice,
        &bob,
        &alice_for_bob,
        renewal,
    )?;
    // The new exchange is a new pair for the server: register it, and delete the states of the old one.
    alice_srv.advance(renewal, 0)?;
    bob_srv.advance(renewal, 0)?;
    for key in &mut server_accounts {
        key.advance(renewal, 600)?;
    }
    pair = register(
        [&alice.id, &bob.id],
        [&alice_srv, &bob_srv],
        &server_accounts,
        &x,
        renewal,
    )?;
    // Each device renews its client with the new pair key. The new client keeps the sticky cell and the
    // schedule; the old one is used up. Delete its stored export.
    let renewed = PetConfig {
        not_after_unix_s: renewal + 7 * 86_400,
        ..config
    };
    let mut alice_next = alice_client.renew(x.a_key, x.pair_id, &renewed, renewal)?;
    let mut bob_next = bob_client.renew(x.b_key, x.pair_id, &renewed, renewal)?;
    assert_eq!(alice_client.tick(None, at(4)).unwrap_err(), Error::Expired);
    assert!(
        alice_client
            .renew(
                PairKey::from_channel([0; 32], true),
                x.pair_id,
                &renewed,
                renewal
            )
            .is_err()
    );

    let schedule = [
        ("first slot of the new pair", Some(near), Some(vienna), None),
        (
            "300 m away after the renewal",
            Some(near),
            Some(vienna),
            Some(true),
        ),
    ];
    for (i, (name, alice_at, bob_at, expected)) in (4..).zip(schedule) {
        let learned = slot(
            [&mut alice_next, &mut bob_next],
            [alice_at, bob_at],
            &mut server_accounts,
            &mut pair,
            at(i),
            max_age_s,
        )?;
        println!("{name}: alice learned {learned:?}");
        assert_eq!(learned, expected);
    }
    Ok(())
}
