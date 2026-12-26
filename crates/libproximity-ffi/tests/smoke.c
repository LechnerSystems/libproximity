/* Copyright (c) 2026 Julian Lechner
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/* Checks that the header matches the library: cc smoke.c -I../include -L<target dir> -lproximity
   The exit code names the check that failed. */
#include <stdio.h>
#include <string.h>

#include "libproximity.h"

#define NOW 1700000000ULL

typedef struct {
    lp_buffer id, signed_bundle;
    lp_secret *kem;
} side;

static int make_side(side *s) {
    lp_buffer kem_public = {0};
    lp_secret *id_secret = NULL;
    if (lp_identity_generate(&s->id, &id_secret) != 0 || lp_kem_keypair(&kem_public, &s->kem) != 0) return 1;
    int code = lp_identity_sign_bundle(id_secret, kem_public.ptr, kem_public.len, NOW - 10, NOW + 10, &s->signed_bundle);
    lp_secret_free(id_secret);
    lp_buffer_free(kem_public);
    return code;
}

/* A server key from fixed bytes, bound to the identity with the fingerprint peer. A real one comes from a key
   exchange of purpose LP_PURPOSE_SERVER, which names the identity it authenticated. */
static lp_secret *server_key(uint8_t fill, const uint8_t peer[48]) {
    /* The export of k_C: version 4, type 0x19, purpose LP_PURPOSE_SERVER, unverified, the role, the key, the peer. */
    uint8_t bytes[85];
    lp_secret *k_c = NULL, *key = NULL;
    memset(bytes, fill, 37);
    memcpy(bytes + 37, peer, 48);
    bytes[0] = 4; bytes[1] = 0x19; bytes[2] = LP_PURPOSE_SERVER; bytes[3] = 0; bytes[4] = 1;
    if (lp_secret_import(LP_SECRET_SERVER_EXCHANGE_KEY, bytes, sizeof bytes, &k_c) != 0) return NULL;
    if (lp_pet_server_key_new(k_c, (uint32_t)(NOW / 86400), &key) != 0) key = NULL;
    lp_secret_free(k_c);
    return key;
}

int main(void) {
    lp_buffer a = {0}, b = {0};
    if (lp_grid_snap(10000, 48.2082, 16.3738, &a) != 0 || lp_grid_snap(10000, 47.0707, 15.4395, &b) != 0) return 1;
    if (strcmp((const char *)a.ptr, "33UXP04") != 0) return 2;

    const uint32_t limits[] = {10000, 25000, 50000, 100000};
    uint8_t band = 0;
    if (lp_bands_between(limits, 4, (const char *)a.ptr, (const char *)b.ptr, &band) != 0 || band != 4) return 3;
    if (lp_grid_snap(10000, 91.0, 0.0, &a) != 1) return 4;
    double lat = 0, lng = 0, snap_lat = 0, snap_lng = 0, corners[8] = {0};
    lp_buffer c = {0};
    if (lp_cell_center((const char *)a.ptr, &lat, &lng) != 0) return 5;
    if (lat < 48.2495 || lat > 48.2496 || lng < 16.4144 || lng > 16.4145) return 6;
    if (lp_cell_corners((const char *)a.ptr, corners) != 0 || corners[0] >= lat || corners[1] >= lng
        || corners[4] <= lat || corners[5] <= lng) return 7;
    if (lp_grid_snap_center(10000, 48.2082, 16.3738, &c, &snap_lat, &snap_lng) != 0
        || strcmp((const char *)c.ptr, "33UXP04") != 0 || snap_lat != lat || snap_lng != lng) return 8;
    lp_buffer_free(c);
    lp_buffer_free(a);
    lp_buffer_free(b);

    /* Layer 2 takes only the bytes of lp_grid_snap_sticky, never a bare reference. */
    const lp_limit_config config = {70, 3600, 6, 3, 86400, 2, 86400, 0};
    const lp_limit_config cold = {70, 3600, 6, 3, 86400, 2, 86400, 3600};
    lp_buffer sticky = {0}, ref = {0}, state = {0}, queried = {0};
    uint8_t decision = 0;
    if (lp_grid_snap_sticky(10000, NULL, 0, 48.2082, 16.3738, 200, NOW, 600, &sticky, &ref) != 0) return 9;
    if (strcmp((const char *)ref.ptr, "33UXP04") != 0) return 10;
    if (lp_limits_check_move(&config, NULL, 0, ref.ptr, ref.len, NOW, &decision, &state) != 4) return 11;
    if (lp_limits_check_move(&config, NULL, 0, sticky.ptr, sticky.len, NOW, &decision, &state) != 0 || decision != 0) return 12;
    const uint8_t target[16] = {0};
    if (lp_limits_check_query(&config, state.ptr, state.len, target, NOW + 100, &decision, &queried) != 0 || decision != 0) return 13;
    lp_buffer_free(queried);
    /* Within the cold start a new account gets degraded answers. */
    if (lp_limits_check_query(&cold, state.ptr, state.len, target, NOW + 100, &decision, &queried) != 0 || decision != 1) return 14;
    lp_buffer_free(queried);
    lp_buffer_free(sticky);
    lp_buffer_free(ref);
    lp_buffer_free(state);

    /* A secret leaves the library only through an export, and the export can be loaded again. */
    lp_buffer pub = {0}, exported = {0};
    lp_secret *sec = NULL, *again = NULL;
    if (lp_kem_keypair(&pub, &sec) != 0 || pub.len != 1668) return 5;
    if (lp_secret_export(sec, &exported) != 0) return 6;
    if (lp_secret_import(LP_SECRET_KEM, exported.ptr, exported.len, &again) != 0) return 7;
    if (lp_secret_import(LP_SECRET_IDENTITY, exported.ptr, exported.len, &again) == 0) return 8;
    lp_buffer_free(pub);
    lp_buffer_free(exported);
    lp_secret_free(sec);
    lp_secret_free(again);

    /* Layer 3. Alice scans Bob's QR code, Bob types Alice's digits, and a pinned key that changed is refused. */
    side alice = {0}, bob = {0};
    if (make_side(&alice) != 0 || make_side(&bob) != 0) return 20;
    uint8_t alice_print[48], bob_print[48], pinned[48];
    lp_buffer digits = {0};
    if (lp_identity_fingerprint(alice.id.ptr, alice.id.len, alice_print) != 0) return 21;
    if (lp_identity_fingerprint(bob.id.ptr, bob.id.len, bob_print) != 0) return 21;
    if (lp_identity_own_digits(alice.id.ptr, alice.id.len, &digits) != 0 || strlen((const char *)digits.ptr) != 30) return 22;
    if (lp_identity_check_pin(0, NULL, bob.id.ptr, bob.id.len, pinned) != 0 || memcmp(pinned, bob_print, 48) != 0) return 23;
    if (lp_identity_check_pin(1, alice_print, bob.id.ptr, bob.id.len, pinned) != 14) return 24;

    lp_ake_state *alice_state = NULL, *bob_state = NULL;
    lp_buffer init = {0}, resp = {0}, confirm = {0};
    lp_secret *alice_key = NULL, *bob_key = NULL;
    uint8_t pair_id[16], bob_pair_id[16];
    if (lp_ake_start(LP_PURPOSE_PEER, alice.kem, alice.signed_bundle.ptr, alice.signed_bundle.len, alice.id.ptr, alice.id.len,
                     LP_PEER_QR, bob.id.ptr, bob.id.len, alice_print, 48, bob.signed_bundle.ptr, bob.signed_bundle.len,
                     NOW, &alice_state, &init) != 14) return 25;
    if (lp_ake_start(LP_PURPOSE_PEER, alice.kem, alice.signed_bundle.ptr, alice.signed_bundle.len, alice.id.ptr, alice.id.len,
                     LP_PEER_QR, bob.id.ptr, bob.id.len, bob_print, 48, bob.signed_bundle.ptr, bob.signed_bundle.len,
                     NOW, &alice_state, &init) != 0) return 26;
    if (lp_ake_respond(LP_PURPOSE_PEER, bob.kem, bob.signed_bundle.ptr, bob.signed_bundle.len, bob.id.ptr, bob.id.len,
                       LP_PEER_DIGITS, alice.id.ptr, alice.id.len, digits.ptr, digits.len - 1,
                       alice.signed_bundle.ptr, alice.signed_bundle.len, init.ptr, init.len, NOW, &bob_state, &resp) != 0) return 27;
    if (lp_ake_finish(alice_state, resp.ptr, resp.len, &alice_key, pair_id, &confirm) != 0) return 28;
    if (lp_ake_confirm(bob_state, confirm.ptr, confirm.len, &bob_key, bob_pair_id) != 0) return 29;
    if (memcmp(pair_id, bob_pair_id, 16) != 0) return 30;

    /* Both register the pair. The server binds it once both identities sent the same registration. */
    lp_secret *alice_srv = server_key(1, alice_print), *bob_srv = server_key(2, bob_print);
    if (alice_srv == NULL || bob_srv == NULL) return 31;
    uint8_t account[48];
    if (lp_pet_server_key_peer(alice_srv, account) != 0 || memcmp(account, alice_print, 48) != 0) return 31;
    lp_buffer from_alice = {0}, from_bob = {0};
    if (lp_pet_registration(alice_srv, alice.id.ptr, alice.id.len, bob.id.ptr, bob.id.len, init.ptr, init.len, resp.ptr, resp.len, &from_alice) != 0) return 32;
    if (lp_pet_registration(bob_srv, alice.id.ptr, alice.id.len, bob.id.ptr, bob.id.len, init.ptr, init.len, resp.ptr, resp.len, &from_bob) != 0) return 32;
    uint8_t named[16], bound_pair[16], initiator[48], responder[48];
    bool bound = true;
    if (lp_pet_registration_pair_id(from_alice.ptr, from_alice.len, named) != 0 || memcmp(named, pair_id, 16) != 0) return 33;
    if (lp_pet_server_register(alice_srv, from_alice.ptr, from_alice.len, NOW, 0, NULL, 0, NULL, 0,
                               &bound, bound_pair, initiator, responder) != 0 || bound) return 34;
    if (lp_pet_server_register(bob_srv, from_bob.ptr, from_bob.len, NOW, 1, from_alice.ptr, from_alice.len,
                               alice_print, 0, &bound, bound_pair, initiator, responder) != 0 || !bound) return 35;
    if (memcmp(bound_pair, pair_id, 16) != 0 || memcmp(initiator, alice_print, 48) != 0 || memcmp(responder, bob_print, 48) != 0) return 36;

    /* A pair key from an existing channel: Alice drew it, so the claim names her as the initiator. */
    uint8_t channel[32];
    memset(channel, 9, sizeof channel);
    lp_secret *channel_key = NULL;
    lp_buffer claim = {0};
    if (lp_secret_from_channel(channel, 2, &channel_key) != 2) return 37;
    if (lp_secret_from_channel(channel, 1, &channel_key) != 0) return 37;
    if (lp_pet_claim(alice_srv, alice.id.ptr, alice.id.len, bob.id.ptr, bob.id.len, channel_key, pair_id, &claim) != 0) return 38;
    /* Bob sends the same claim, and the server binds the pair once both claims agree. */
    lp_buffer claim_bob = {0};
    uint8_t claimed[16];
    if (lp_pet_claim(bob_srv, alice.id.ptr, alice.id.len, bob.id.ptr, bob.id.len, channel_key, pair_id, &claim_bob) != 0) return 38;
    if (lp_pet_claim_pair_id(claim.ptr, claim.len, claimed) != 0 || memcmp(claimed, pair_id, 16) != 0) return 38;
    if (lp_pet_server_claim(alice_srv, claim.ptr, claim.len, NOW, 0, NULL, 0, NULL, 0,
                            &bound, bound_pair, initiator, responder) != 0 || bound) return 39;
    if (lp_pet_server_claim(bob_srv, claim_bob.ptr, claim_bob.len, NOW, 1, claim.ptr, claim.len,
                            alice_print, 0, &bound, bound_pair, initiator, responder) != 0 || !bound) return 39;
    if (memcmp(initiator, alice_print, 48) != 0 || memcmp(responder, bob_print, 48) != 0) return 39;
    lp_buffer_free(claim);
    lp_buffer_free(claim_bob);
    lp_secret_free(channel_key);

    /* Safety number, bundle check, Sybil signal, and the server key moving to the next day. */
    lp_buffer number = {0}, sybil_state = {0};
    bool signal = true;
    if (lp_identity_safety_number(alice.id.ptr, alice.id.len, bob.id.ptr, bob.id.len, &number) != 0 || number.len == 0) return 76;
    if (lp_identity_verify_bundle(alice.id.ptr, alice.id.len, alice.signed_bundle.ptr, alice.signed_bundle.len, NOW) != 0) return 77;
    if (lp_identity_verify_bundle(alice.id.ptr, alice.id.len, alice.signed_bundle.ptr, alice.signed_bundle.len, NOW + 1000) != 11) return 77;
    if (lp_limits_check_sybil(&config, NULL, 0, target, (int64_t)NOW, &signal, &sybil_state) != 0 || signal) return 78;
    lp_buffer_free(number);
    lp_buffer_free(sybil_state);
    uint32_t day = 0;
    lp_secret *day_key = server_key(3, alice_print);
    if (day_key == NULL || lp_pet_server_key_day(day_key, &day) != 0 || day != NOW / 86400) return 80;
    if (lp_pet_server_key_advance(day_key, NOW + 86400, 0) != 0 || lp_pet_server_key_day(day_key, &day) != 0 || day != NOW / 86400 + 1) return 80;
    lp_secret_free(day_key);
    /* A release signature that is not one is refused: version byte 0 gives UnsupportedVersion (4). */
    const uint8_t not_signed[4] = {0};
    if (lp_release_verify(not_signed, sizeof not_signed, not_signed, sizeof not_signed, not_signed, sizeof not_signed) != 4) return 82;

    /* Alice started the exchange, so Bob responds in direction 1 and Alice asks in it. Each side gets the chain in
       which it responds first. */
    lp_pet_config pet = {4000, 1000, 500, 60, 0, NOW + 86400, 300, 0};
    if (lp_pet_max_candidates(&pet, &pet.canaries) != 0 || pet.canaries == 0) return 40;
    lp_chain *alice_respond = NULL, *alice_chain = NULL, *bob_ask = NULL, *bob_chain = NULL;
    if (lp_pet_chains(alice_key, pair_id, &pet, NOW, NULL, &alice_respond, &alice_chain) != 0) return 41;
    if (lp_pet_chains(bob_key, pair_id, &pet, NOW, NULL, &bob_chain, &bob_ask) != 0) return 41;
    uint64_t counter = 0, not_after = 0;
    uint8_t direction = 0, entries = 0;
    bool verified = false, tampered = true;
    if (lp_pet_chain_status(alice_chain, &counter, &direction, &not_after, &entries, &verified, &tampered) != 0) return 42;
    if (direction != 1 || entries != 2 * pet.canaries || !verified || tampered) return 43;
    /* A chain leaves as bytes and comes back the same. */
    lp_buffer chain_bytes = {0}, chain_again = {0};
    lp_chain *imported = NULL;
    if (lp_pet_chain_export(alice_chain, &chain_bytes) != 0) return 79;
    if (lp_pet_chain_import(chain_bytes.ptr, chain_bytes.len, &imported) != 0) return 79;
    if (lp_pet_chain_export(imported, &chain_again) != 0 || chain_again.len != chain_bytes.len ||
        memcmp(chain_bytes.ptr, chain_again.ptr, chain_bytes.len) != 0) return 79;
    lp_buffer_free(chain_bytes);
    lp_buffer_free(chain_again);
    lp_pet_chain_free(imported);

    lp_buffer from_b = {0}, from_a = {0}, answer = {0}, pending = {0};
    lp_buffer server = {0}, next = {0};
    bool close = false;
    if (lp_pet_chain_advance(bob_chain, 1) != 0) return 44;
    /* A chain keeps its role: Bob's responding chain does not ask. */
    if (lp_pet_initiator_batch(bob_chain, bob_srv, 0, 0, 0, NOW + 60, &from_a) != 2) return 59;
    if (lp_pet_responder_batch(bob_chain, bob_srv, 1, 48.2082, 16.3738, NOW + 60, &from_b) != 0) return 45;
    /* A batch whose tag does not match is refused. */
    from_b.ptr[from_b.len - 1] ^= 1;
    if (lp_pet_server_store(bob_srv, NULL, 0, from_b.ptr, from_b.len, NOW + 60, &server) != 15) return 46;
    from_b.ptr[from_b.len - 1] ^= 1;
    if (lp_pet_server_store(bob_srv, NULL, 0, from_b.ptr, from_b.len, NOW + 60, &server) != 0) return 47;
    if (lp_pet_server_pending(server.ptr, server.len, &pending) != 0 || pending.len != 8 || pending.ptr[7] != 1) return 48;
    uint64_t revision = 0;
    if (lp_pet_server_revision(server.ptr, server.len, &revision) != 0 || revision == 0) return 81;
    if (lp_pet_chain_advance(alice_chain, 1) != 0) return 49;
    if (lp_pet_initiator_batch(alice_chain, alice_srv, 1, 48.2100, 16.3770, NOW + 60, &from_a) != 0) return 50;
    if (lp_pet_server_eval(alice_srv, server.ptr, server.len, from_a.ptr, from_a.len, NOW + 60, 600, &answer, &next) != 0) return 51;
    if (lp_pet_finish(alice_chain, answer.ptr, answer.len, &close) != 0 || !close) return 52;
    lp_buffer_free(from_b);
    lp_buffer_free(from_a);
    lp_buffer_free(answer);
    lp_buffer_free(server);

    /* A server that changes every entry of its answer is caught by the canaries. */
    if (lp_pet_responder_batch(bob_chain, bob_srv, 1, 48.2082, 16.3738, NOW + 360, &from_b) != 0) return 53;
    if (lp_pet_server_store(bob_srv, next.ptr, next.len, from_b.ptr, from_b.len, NOW + 360, &server) != 0) return 54;
    if (lp_pet_initiator_batch(alice_chain, alice_srv, 0, 0, 0, NOW + 360, &from_a) != 0) return 55;
    lp_buffer_free(next);
    if (lp_pet_server_eval(alice_srv, server.ptr, server.len, from_a.ptr, from_a.len, NOW + 360, 600, &answer, &next) != 0) return 56;
    /* The values start after 28 bytes and have 5 bytes each. */
    for (size_t i = 28 + 4; i < answer.len; i += 5) answer.ptr[i] ^= 1;
    if (lp_pet_finish(alice_chain, answer.ptr, answer.len, &close) != 16) return 57;
    if (lp_pet_chain_status(alice_chain, &counter, &direction, &not_after, &entries, &verified, &tampered) != 0 || !tampered) return 58;
    /* A flag is 0 or 1. */
    if (lp_identity_check_pin(2, NULL, bob.id.ptr, bob.id.len, pinned) != 2) return 75;

    /* The ABI version, and the id of a signed bundle. */
    uint32_t abi = 0;
    uint8_t bundle_id[48];
    if (lp_abi_version(&abi) != 0 || abi != LP_ABI_VERSION) return 60;
    if (lp_identity_bundle_id(alice.signed_bundle.ptr, alice.signed_bundle.len, bundle_id) != 0) return 61;
    if (lp_identity_bundle_id(alice.signed_bundle.ptr, 10, bundle_id) != 3) return 61;

    /* The client runs both directions on a fixed schedule. Two clients from a key of another channel: x drew it,
       so x responds in direction 0 and asks in direction 1. */
    lp_pet_config open = pet;
    open.allow_unverified = 1;
    const uint8_t no_pair[16] = {0};
    lp_secret *x_key = NULL, *y_key = NULL, *new_key = NULL;
    lp_chain *x_respond = NULL, *x_ask = NULL, *y_respond = NULL, *y_ask = NULL;
    lp_client *x = NULL, *y = NULL, *restored = NULL, *renewed = NULL;
    memset(channel, 5, sizeof channel);
    if (lp_secret_from_channel(channel, 1, &x_key) != 0 || lp_secret_from_channel(channel, 0, &y_key) != 0) return 62;
    if (lp_pet_chains(x_key, no_pair, &open, NOW, NULL, &x_respond, &x_ask) != 0) return 62;
    if (lp_pet_chains(y_key, no_pair, &open, NOW, NULL, &y_respond, &y_ask) != 0) return 62;
    if (lp_pet_client_new(x_respond, x_respond, alice_srv, &x) != 3) return 63;
    if (lp_pet_client_new(x_ask, x_respond, alice_srv, &x) != 2) return 63;
    if (lp_pet_client_new(x_respond, x_ask, alice_srv, &x) != 0) return 63;
    if (lp_pet_client_new(y_respond, y_ask, bob_srv, &y) != 0) return 63;
    lp_buffer states[2] = {{0}, {0}};
    bool dropped = true;
    close = false;
    for (uint64_t i = 0; i < 2; i++) {
        uint64_t t = (NOW / 300 + 1 + i) * 300 + 7;
        lp_buffer xr = {0}, xi = {0}, yr = {0}, yi = {0}, s = {0}, reply = {0};
        if (lp_pet_client_tick(x, 2, 0, 0, t, &xr, &xi, &dropped) != 2) return 64;
        if (lp_pet_client_tick(x, 1, 48.2082, 16.3738, t, &xr, &xi, &dropped) != 0 || dropped) return 64;
        if (lp_pet_client_tick(y, 1, 48.2100, 16.3770, t, &yr, &yi, &dropped) != 0) return 64;
        if (xr.len != yr.len || xi.len != yi.len) return 65;
        if (lp_pet_server_store(alice_srv, states[0].ptr, states[0].len, xr.ptr, xr.len, t, &s) != 0) return 66;
        lp_buffer_free(states[0]);
        states[0] = s;
        if (lp_pet_server_store(bob_srv, states[1].ptr, states[1].len, yr.ptr, yr.len, t, &s) != 0) return 66;
        lp_buffer_free(states[1]);
        states[1] = s;
        /* The first slot has no batch of the peer to ask about. */
        if (i == 1) {
            if (lp_pet_server_eval(alice_srv, states[1].ptr, states[1].len, xi.ptr, xi.len, t + 1, 600, &reply, &s) != 0) return 67;
            lp_buffer_free(states[1]);
            states[1] = s;
            if (lp_pet_client_process(x, reply.ptr, reply.len, &close) != 0 || !close) return 68;
            lp_buffer_free(reply);
        }
        lp_buffer_free(xr);
        lp_buffer_free(xi);
        lp_buffer_free(yr);
        lp_buffer_free(yi);
    }
    uint64_t next_tick = 0, slot_2 = (NOW / 300 + 3) * 300;
    bool client_tampered = true;
    if (lp_pet_client_next_tick(x, &next_tick) != 0 || next_tick != slot_2) return 69;
    if (lp_pet_client_tampered(x, &client_tampered) != 0 || client_tampered) return 69;
    lp_buffer stored = {0}, stored_again = {0}, xr = {0}, xi = {0};
    if (lp_pet_client_export(x, &stored) != 0 || stored.len != 309) return 70;
    if (lp_pet_client_import(stored.ptr, stored.len, &restored) != 0) return 71;
    if (lp_pet_client_export(restored, &stored_again) != 0 || stored_again.len != stored.len ||
        memcmp(stored.ptr, stored_again.ptr, stored.len) != 0) return 71;
    /* A renewal keeps the schedule and uses up the old client. */
    memset(channel, 6, sizeof channel);
    if (lp_secret_from_channel(channel, 1, &new_key) != 0) return 72;
    if (lp_pet_client_renew(restored, new_key, no_pair, &open, slot_2 - 284, &renewed) != 0) return 72;
    if (lp_pet_client_next_tick(renewed, &next_tick) != 0 || next_tick != slot_2) return 73;
    if (lp_pet_client_tick(renewed, 0, 0, 0, slot_2, &xr, &xi, &dropped) != 0) return 73;
    lp_buffer_free(xr);
    lp_buffer_free(xi);
    if (lp_pet_client_tick(restored, 0, 0, 0, slot_2, &xr, &xi, &dropped) != 11) return 74;
    lp_buffer_free(stored);
    lp_buffer_free(stored_again);
    lp_buffer_free(states[0]);
    lp_buffer_free(states[1]);
    lp_pet_client_free(x);
    lp_pet_client_free(y);
    lp_pet_client_free(restored);
    lp_pet_client_free(renewed);
    lp_pet_chain_free(x_respond);
    lp_pet_chain_free(x_ask);
    lp_pet_chain_free(y_respond);
    lp_pet_chain_free(y_ask);
    lp_secret_free(x_key);
    lp_secret_free(y_key);
    lp_secret_free(new_key);

    lp_buffer_free(from_b);
    lp_buffer_free(from_a);
    lp_buffer_free(answer);
    lp_buffer_free(server);
    lp_buffer_free(next);
    lp_buffer_free(pending);
    lp_buffer_free(from_alice);
    lp_buffer_free(from_bob);
    lp_buffer_free(init);
    lp_buffer_free(resp);
    lp_buffer_free(confirm);
    lp_buffer_free(digits);
    lp_buffer_free(alice.id);
    lp_buffer_free(alice.signed_bundle);
    lp_buffer_free(bob.id);
    lp_buffer_free(bob.signed_bundle);
    lp_pet_chain_free(alice_respond);
    lp_pet_chain_free(alice_chain);
    lp_pet_chain_free(bob_ask);
    lp_pet_chain_free(bob_chain);
    lp_ake_state_free(alice_state);
    lp_ake_state_free(bob_state);
    lp_secret_free(alice_key);
    lp_secret_free(bob_key);
    lp_secret_free(alice_srv);
    lp_secret_free(bob_srv);
    lp_secret_free(alice.kem);
    lp_secret_free(bob.kem);
    puts("ok");
    return 0;
}
