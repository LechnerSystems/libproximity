/* Copyright (c) 2026 Julian Lechner
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/*
 * libproximity: stable C ABI. All bindings call these functions.
 *
 * Every function returns 0 on success or the code of the error model:
 *   1 InvalidCoordinate   2 InvalidConfig        3 Malformed      4 UnsupportedVersion
 *   5 InvalidKey          6 RandomFailure        7 ConfirmationFailed
 *   8 StaleCounter        9 SignatureInvalid    10 UnsupportedSuite    11 Expired
 *  12 Internal          13 TooSoon             14 KeyChanged          15 AuthFailed
 *  16 RunTampered
 * A null pointer, a text that is not UTF-8 and a handle that was already used give Malformed (3).
 * On an error no output is written.
 *
 * Secret keys stay inside the library. A function that creates one returns an lp_secret handle, and a
 * function that needs one takes the handle. A handle of the wrong kind gives InvalidKey (5). The bytes
 * of a secret leave the library only through lp_secret_export.
 *
 * A panic inside the library gives Internal (12) where the target can unwind. Free the handles that
 * such a call used: their content may be half updated.
 *
 * No handle is thread-safe. A handle must not be used by two threads at the same time, and must not be
 * freed while another call uses it. The library does not lock it. Two concurrent calls on one lp_chain
 * or lp_client are a data race, and both could get a batch for the same counter. Different handles can
 * be used from different threads, and functions without a handle share no state.
 *
 * Output buffers belong to the library. Return each one with lp_buffer_free, which erases it first.
 * A cell reference, a safety number or a block of digits in a buffer ends with a NUL byte that len
 * counts, so ptr is a C string. An empty output buffer has len 0 and a ptr that is not NULL but must not
 * be read; free it like any other. An input of length 0 is empty whatever its pointer, NULL included.
 * A length above PTRDIFF_MAX gives Malformed (3). A flag parameter of type uint8_t is 0 or 1; any other
 * value gives InvalidConfig (2).
 *
 * lp_abi_version reports LP_ABI_VERSION of the library. It is raised by one with every change of a
 * function, a type or a constant of this header. A binding that loads the library at run time compares
 * it with the LP_ABI_VERSION it was built with and refuses another.
 */
#ifndef LIBPROXIMITY_H
#define LIBPROXIMITY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct { uint8_t *ptr; size_t len; } lp_buffer;

#define LP_ABI_VERSION 2

int32_t lp_abi_version(uint32_t *version_out);

/* grid and bands */

int32_t lp_grid_snap(uint32_t precision_m, double lat, double lng, lp_buffer *cell_ref_out);   /* default of the bindings: 10000 */
/* centre of a cell in degrees, WGS 84. The same for everyone in the cell and not the position of a person, who
   can be up to 2.5 cell sizes away at a zone boundary. Show it on a map as approximate. */
int32_t lp_cell_center(const char *cell_ref, double *lat_out, double *lng_out);
/* corners of the square of a cell in degrees, WGS 84: SW, SE, NE, NW, each as latitude and longitude. At a zone
   boundary a position of the cell can lie outside of the square. */
int32_t lp_cell_corners(const char *cell_ref, double lat_lng_out[8]);
/* lp_grid_snap and lp_cell_center in one call */
int32_t lp_grid_snap_center(uint32_t precision_m, double lat, double lng, lp_buffer *cell_ref_out,
                            double *center_lat_out, double *center_lng_out);
/* prev: sticky_out of the previous call, empty for the first position. Store sticky_out and pass it to
   lp_limits_check_move. sticky_out (format version 2) holds the cell, its slot and the interval_s the slot was
   counted in. A cell holds until the end of the slot in which it was decided, measured in the interval stored
   with it. A changed interval_s applies from the next decision on. cell_ref_out is its cell, for example for
   lp_bands_between. */
int32_t lp_grid_snap_sticky(uint32_t precision_m, const uint8_t *prev, size_t prev_len, double lat, double lng,
                            uint32_t margin_m, uint64_t at_unix_s, uint32_t interval_s, lp_buffer *sticky_out, lp_buffer *cell_ref_out);
/* band_out equal to n means: beyond the largest limit. limits_m is aligned for uint32_t, else Malformed (3);
   n is 1 to 255, else InvalidConfig (2). */
int32_t lp_bands_between(const uint32_t *limits_m, size_t n,
                         const char *cell_ref_a, const char *cell_ref_b, uint8_t *band_out);

/* limits: no default values, a field with the value 0 counts as missing, except the optional cold_start_s */

typedef struct {
    uint32_t max_speed_m_s;
    uint32_t lockout_s;
    uint32_t max_cells_per_hour;
    uint32_t max_query_cells_per_target;
    uint32_t query_window_s;
    uint32_t max_accounts_per_origin;
    uint32_t sybil_window_s;
    uint32_t cold_start_s;          /* optional, 0: off */
} lp_limit_config;

/* state: what the application stored, empty before the first call. decision_out: 0 allow, 1 degrade, 2 deny.
   to: sticky_out of lp_grid_snap_sticky, a bare cell reference is refused. A query counts from the cell that
   lp_limits_check_move accepted last, and is denied without one. Within cold_start_s of the first accepted
   position a query is at most degraded. */
int32_t lp_limits_check_move(const lp_limit_config *config, const uint8_t *state, size_t state_len,
                             const uint8_t *to, size_t to_len, int64_t at_unix_s, uint8_t *decision_out, lp_buffer *state_out);
int32_t lp_limits_check_query(const lp_limit_config *config, const uint8_t *state, size_t state_len,
                              const uint8_t target[16], int64_t at_unix_s,
                              uint8_t *decision_out, lp_buffer *state_out);
/* state: stored per target and device or network */
int32_t lp_limits_check_sybil(const lp_limit_config *config, const uint8_t *state, size_t state_len,
                              const uint8_t account[16], int64_t at_unix_s, bool *signal_out, lp_buffer *state_out);

void    lp_buffer_free(lp_buffer buf);

/*
 * Layer 3 and the release signature.
 *
 * Everything below exists only in a library built with the Cargo feature "pairing", which is on by default.
 * A library built without it (cargo build -p libproximity-ffi --no-default-features), such as the one inside
 * the browser package, does not export these symbols: a program that calls one of them fails to link.
 */

typedef struct lp_ake_state lp_ake_state;   /* opaque, contains secret values */
typedef struct lp_chain lp_chain;           /* opaque, chain key of one direction */
typedef struct lp_secret lp_secret;         /* opaque, a secret key of one of the five kinds below, erased when freed */
typedef struct lp_client lp_client;         /* opaque, both chains of a pair and the server key on a fixed schedule, erased when freed */

#define LP_SECRET_IDENTITY   1   /* the secret of an identity key */
#define LP_SECRET_KEM        2   /* the secret of a KEM key pair */
#define LP_SECRET_KEY        3   /* k_AB: its export, 37 bytes; a key from another channel comes through lp_secret_from_channel */
#define LP_SECRET_SERVER_KEY 4   /* the daily server key of the equality test */
#define LP_SECRET_SERVER_EXCHANGE_KEY 5   /* k_C from a key exchange of purpose LP_PURPOSE_SERVER: its export, 85 bytes */

#define LP_PURPOSE_PEER    1   /* two parties agree on a pair key */
#define LP_PURPOSE_SERVER  2   /* a client and the server agree on the key behind the server key */

/* How the peer's identity key was checked, with the proof the key exchange takes. */
#define LP_PEER_UNVERIFIED 1   /* not at all: the key as the server delivered it. The proof is empty. */
#define LP_PEER_QR         2   /* the proof is the 48-byte fingerprint scanned from the peer's QR code */
#define LP_PEER_DIGITS     3   /* the proof is the 30-digit block typed from the peer's screen, UTF-8, spaces ignored */
#define LP_PEER_PIN        4   /* the proof is the 48-byte fingerprint pinned after an earlier verified exchange with the peer */

/* secrets. lp_secret_import loads what lp_secret_export returned. kind is one of the LP_SECRET_ values, any
   other value gives InvalidConfig (2). An exported key (37 bytes, 85 for k_C) carries its purpose, whether its
   peer was verified, its role and, for k_C, the fingerprint of the identity key the exchange authenticated on
   the other side. The flags and the fingerprint are not integrity-protected: store exports where only the
   application can write. kind must name the same purpose, LP_SECRET_KEY for k_AB and
   LP_SECRET_SERVER_EXCHANGE_KEY for k_C, otherwise InvalidKey (5). lp_secret_from_channel loads k_AB from an
   existing end-to-end encrypted channel: 32 bytes one side drew and sent there. drew_key is 1 on that side,
   which takes the role of the initiator, and 0 on the other; another value gives InvalidConfig (2). Such a key
   counts as unverified. */

int32_t lp_secret_import(uint8_t kind, const uint8_t *secret, size_t secret_len, lp_secret **secret_out);
int32_t lp_secret_from_channel(const uint8_t key[32], uint8_t drew_key, lp_secret **secret_out);
int32_t lp_secret_export(const lp_secret *secret, lp_buffer *secret_out);   /* store the bytes like a key */
void    lp_secret_free(lp_secret *secret);

/* identity and KEM keys */

int32_t lp_identity_generate(lp_buffer *public_out, lp_secret **secret_out);
int32_t lp_identity_sign_bundle(const lp_secret *id_secret, const uint8_t *bundle, size_t bundle_len,
                                uint64_t not_before_unix_s, uint64_t not_after_unix_s, lp_buffer *signed_out);
int32_t lp_identity_verify_bundle(const uint8_t *id_public, size_t id_len,
                                  const uint8_t *signed_bundle, size_t signed_len, uint64_t now_unix_s);
/* The id of a signed bundle: SHA-384 of the signed key without its two signatures. It names the key, for
   example in a revocation list. Reads only the format and checks no signature. */
int32_t lp_identity_bundle_id(const uint8_t *signed_bundle, size_t signed_len, uint8_t id_out[48]);
/* SHA-384 of the identity key: the content of the QR code that the peer scans. */
int32_t lp_identity_fingerprint(const uint8_t *id_public, size_t id_len, uint8_t fingerprint_out[48]);
/* 60 digits, the same whichever key is own_id. For display only: it never makes a peer verified. */
int32_t lp_identity_safety_number(const uint8_t *own_id, size_t own_len, const uint8_t *peer_id, size_t peer_len,
                                  lp_buffer *number_out);
/* The 30-digit block of the own key, for display on the own screen. The peer types it in (LP_PEER_DIGITS). */
int32_t lp_identity_own_digits(const uint8_t *own_id, size_t own_len, lp_buffer *digits_out);
/* Checks a peer's key against the fingerprint pinned at an earlier exchange and writes the fingerprint to store.
   Without a pin (has_pinned 0, pinned may be NULL) the key is pinned now. KeyChanged (14) if it differs. */
int32_t lp_identity_check_pin(uint8_t has_pinned, const uint8_t pinned[48], const uint8_t *peer_id, size_t peer_len,
                              uint8_t fingerprint_out[48]);

int32_t lp_kem_keypair(lp_buffer *public_out, lp_secret **secret_out);

/* authenticated key exchange. purpose is one of the LP_PURPOSE_ values, any other value gives InvalidConfig (2).
   Both sides must name the same purpose, or the exchange fails with ConfirmationFailed (7). peer_kind is one of
   the LP_PEER_ values, any other value gives InvalidConfig (2). A QR or pin proof that is not 48 bytes, a digits proof that is not UTF-8, or any proof given
   for LP_PEER_UNVERIFIED gives Malformed (3); a proof that does not match the peer's key, and digits of the wrong
   length, give KeyChanged (14).
   The agreed key, and the chains made from it, are verified only if the peer is.

   lp_ake_finish and lp_ake_confirm return the agreed key as a secret of the kind LP_SECRET_KEY, or
   LP_SECRET_SERVER_EXCHANGE_KEY for LP_PURPOSE_SERVER, and the identifier of the pair. lp_pet_chains takes
   both, lp_pet_server_key_new takes the key of an exchange with the server. A state of the other role and a message of the wrong length or type give Malformed (3) and leave
   the state as it was. Any other message uses up the state, which must still be freed: after
   ConfirmationFailed (7) the exchange starts again. */

int32_t lp_ake_start(uint8_t purpose, const lp_secret *own_secret, const uint8_t *own_signed, size_t own_signed_len,
                     const uint8_t *own_id, size_t own_id_len,
                     uint8_t peer_kind, const uint8_t *peer_id, size_t peer_id_len,
                     const uint8_t *peer_proof, size_t peer_proof_len, const uint8_t *peer_signed, size_t peer_signed_len,
                     uint64_t now_unix_s, lp_ake_state **state_out, lp_buffer *init_msg_out);
int32_t lp_ake_respond(uint8_t purpose, const lp_secret *own_secret, const uint8_t *own_signed, size_t own_signed_len,
                       const uint8_t *own_id, size_t own_id_len,
                       uint8_t peer_kind, const uint8_t *peer_id, size_t peer_id_len,
                       const uint8_t *peer_proof, size_t peer_proof_len, const uint8_t *peer_signed, size_t peer_signed_len,
                       const uint8_t *init_msg, size_t init_len, uint64_t now_unix_s,
                       lp_ake_state **state_out, lp_buffer *resp_msg_out);
int32_t lp_ake_finish(lp_ake_state *state, const uint8_t *resp_msg, size_t resp_len,
                      lp_secret **key_out, uint8_t pair_id_out[16], lp_buffer *confirm_msg_out);
int32_t lp_ake_confirm(lp_ake_state *state, const uint8_t *confirm_msg, size_t confirm_len,
                       lp_secret **key_out, uint8_t pair_id_out[16]);
void    lp_ake_state_free(lp_ake_state *state);

/* server key: the key a client shares with the server, ratcheted once per UTC day. */

/* Takes the key of an exchange of purpose LP_PURPOSE_SERVER out of k_c: the handle is used up and must still
   be freed. day0 is the UTC day of the exchange, unix_s / 86400, the same on client and server. server_key_out
   is a secret of the kind LP_SECRET_SERVER_KEY. A key of purpose LP_PURPOSE_PEER gives InvalidConfig (2). On
   an error k_c keeps the key. */
int32_t lp_pet_server_key_new(lp_secret *k_c, uint32_t day0, lp_secret **server_key_out);
/* Moves the key to the UTC day of now_unix_s. grace_s: time after midnight for which the key of the previous day
   stays, at most 3600; a client passes 0. InvalidConfig (2) for a larger grace_s, Expired (11) more than 400
   days ahead. On an error the key stays as it was. */
int32_t lp_pet_server_key_advance(lp_secret *server_key, uint64_t now_unix_s, uint32_t grace_s);
int32_t lp_pet_server_key_day(const lp_secret *server_key, uint32_t *day_out);
/* The 48-byte fingerprint of the identity key the exchange of purpose LP_PURPOSE_SERVER authenticated on the other
   side: on the server the client's. The server stores the account under it; lp_pet_server_register and
   lp_pet_server_claim take the sender from it. */
int32_t lp_pet_server_key_peer(const lp_secret *server_key, uint8_t fingerprint_out[48]);

/* private equality test */

/* Settings of the chains of a pair, no default values. Every field but allow_unverified enters the chain keys and
   must be the same on both sides. side_m 1000 to 20000; radius_m at least 1000; canaries K
   (lp_pet_max_candidates) to 16; margin_m at least 100; not_after_unix_s after the start and at most 30 days later;
   slot_s not 0; min_interval_s a whole multiple of slot_s and at least 300. allow_unverified 1 starts chains from a key whose peer was not verified, 0
   refuses them with InvalidConfig (2); other values give InvalidConfig. Use one side_m for every pair of the
   application: peers who see a person in cells of different sizes can intersect them. */
typedef struct {
    uint32_t side_m;
    uint32_t radius_m;
    uint32_t margin_m;
    uint32_t slot_s;
    uint8_t  canaries;
    uint64_t not_after_unix_s;
    uint32_t min_interval_s;
    uint8_t  allow_unverified;
} lp_pet_config;

/* K, the largest number of candidate cells of the settings. A batch has K + canaries entries.
   InvalidConfig (2) for settings out of range. */
int32_t lp_pet_max_candidates(const lp_pet_config *config, uint8_t *k_out);
/* Takes the pair key out of k_ab: the handle is used up and must still be freed. respond_out is the chain in which
   this side responds, ask_out the one in which it asks; the role comes from the key, and the initiator responds in
   direction 0. previous: after a new key exchange the old responding chain, whose sticky cell and time of the last
   batch the new one keeps, cut back to now_unix_s, else NULL; pass it at every renewal. On success previous is used
   up for good and gives Expired (11), also if the clock goes back; delete its stored export too. A previous chain
   that is an asking chain, never sent a batch or has another side_m or slot_s gives InvalidConfig (2), as does a key
   of purpose LP_PURPOSE_SERVER and a verified previous with a k_ab whose peer was not verified, also with
   allow_unverified 1. Each chain keeps its role: lp_pet_responder_batch refuses the asking chain,
   lp_pet_initiator_batch and lp_pet_finish the responding one, with InvalidConfig (2). On an error, for example InvalidConfig (2), k_ab keeps the key and
   previous stays as it was. A previous chain after its end, from an earlier renewal or its own end, gives
   Expired (11): run the new key exchange before the end of the chains. */
int32_t lp_pet_chains(lp_secret *k_ab, const uint8_t pair_id[16], const lp_pet_config *config, uint64_t now_unix_s,
                      lp_chain *previous, lp_chain **respond_out, lp_chain **ask_out);
/* A step to the current counter does nothing as long as that counter has not given its batch. A step cannot be undone
   and may skip up to 2^20 counters: check a counter the server reports against the slot the chain expects before
   calling this, or a server can use up the chain. RunTampered (16)
   on a tampered chain. On an error the chain stays as it was. */
int32_t lp_pet_chain_advance(lp_chain *chain, uint64_t to_ctr);
/* entries_out: K + canaries. peer_verified_out: the key exchange ran with a verified peer. tampered_out: a canary
   failed and every later call gives RunTampered (16); the parties need a new key exchange. */
int32_t lp_pet_chain_status(const lp_chain *chain, uint64_t *counter_out, uint8_t *direction_out,
                            uint64_t *not_after_unix_s_out, uint8_t *entries_out, bool *peer_verified_out,
                            bool *tampered_out);
/* The export holds B's last cell: store the bytes like a key, on the device only. */
int32_t lp_pet_chain_export(const lp_chain *chain, lp_buffer *chain_out);
int32_t lp_pet_chain_import(const uint8_t *chain_bytes, size_t chain_len, lp_chain **chain_out);
void    lp_pet_chain_free(lp_chain *chain);
/* B. server_key: B's server key of today. With has_position 1 the batch holds the own sticky cell of lat and lng,
   with 0 a value that matches nothing. Upload on a fixed schedule, never because the position changed.
   The call moves the chain to the next counter and erases the chain key of this run, so the batch cannot be
   created again: keep it until it is sent. RunTampered (16) on a tampered chain, InvalidConfig (2) for an asking
   chain, Expired (11) after the end of
   the chain or with a key of another day, TooSoon (13) within the minimum interval. On an error the chain
   stays as it was. */
int32_t lp_pet_responder_batch(lp_chain *chain, const lp_secret *server_key, uint8_t has_position, double lat, double lng,
                               uint64_t now_unix_s, lp_buffer *batch_out);
/* A. Advance the chain to B's counter first. server_key: A's server key of today. With has_position 0 the batch
   holds padding only and has the same size. A counter gives one batch: a second call gives StaleCounter (8).
   The chain stays at this counter until lp_pet_finish has read the answer. InvalidConfig (2) for a responding chain. */
int32_t lp_pet_initiator_batch(lp_chain *chain, const lp_secret *server_key, uint8_t has_position, double lat, double lng,
                               uint64_t now_unix_s, lp_buffer *batch_out);
/* Server. b_key: server key of the account that holds B's role, advanced to at_unix_s, the server's clock.
   AuthFailed (15) for a wrong tag, Expired (11) for a key day that is neither today, nor yesterday within the
   grace, nor tomorrow within the last 300 s before midnight UTC (a device clock that runs ahead), StaleCounter (8)
   for a counter that is not larger. */
int32_t lp_pet_server_store(const lp_secret *b_key, const uint8_t *state, size_t state_len,
                            const uint8_t *b_batch, size_t b_len, uint64_t at_unix_s, lp_buffer *state_out);
/* Server. a_key: server key of A's account, advanced to at_unix_s. The state holds the r of B's batch from
   lp_pet_server_store. A batch from B that arrived more than max_age_s seconds before at_unix_s gives Expired (11);
   an answer also drops every other batch of B older than that.
   Save state_out before the answer goes out, and only if the stored state still has the revision of state. Store
   the state like a key. */
int32_t lp_pet_server_eval(const lp_secret *a_key, const uint8_t *state, size_t state_len,
                           const uint8_t *a_batch, size_t a_len, uint64_t at_unix_s, uint32_t max_age_s,
                           lp_buffer *batch_out, lp_buffer *state_out);
/* Server. Number of changes of a state so far, 0 for an empty one. */
int32_t lp_pet_server_revision(const uint8_t *state, size_t state_len, uint64_t *revision_out);
/* Server. Counters of the batches from B that A can still answer, 8 bytes each, big-endian. */
int32_t lp_pet_server_pending(const uint8_t *state, size_t state_len, lp_buffer *counters_out);
/* A. close_out: one of A's candidate cells equals B's cell. A result moves the chain to the next counter.
   A failed canary gives RunTampered (16) and marks the chain: store its export then too. InvalidConfig (2) for a
   responding chain, Malformed (3) and StaleCounter (8) leave the chain as it was. */
int32_t lp_pet_finish(lp_chain *chain, const uint8_t *server_batch, size_t len, bool *close_out);

/* client: both directions of one pair on a fixed schedule. Slots are min_interval_s long and aligned to Unix
   time; every slot gives one batch in which the device responds and one in which it asks, of fixed sizes,
   with or without a position and whatever the last result was. An app that uploads uses the client; the chain
   functions above stay exported for tests and other channels. */

/* Takes the two chains of lp_pet_chains, in its order, and a copy of the server key, which stays in server_key.
   On success both chain handles are used up and must still be freed. The same handle twice gives Malformed (3);
   chains of different pairs or settings, or swapped chains, give InvalidConfig (2), and a server_key handle that
   holds no server key gives InvalidKey (5). On an error both chains stay in their handles. */
int32_t lp_pet_client_new(lp_chain *respond, lp_chain *ask, const lp_secret *server_key, lp_client **client_out);
/* The batches of the slot of now_unix_s. Send both, every slot. has_position: 1 with lat and lng, 0 without.
   candidates_dropped_out: the position had more candidate cells than K, so initiator_out holds padding only and
   cannot match; send it all the same. All or nothing: on an error the client stays as it was. Store
   lp_pet_client_export before the batches are sent. RunTampered (16) once a canary failed, Expired (11) after the
   end of the chains or after lp_pet_client_renew, also within the slot of the last batch, TooSoon (13) before
   lp_pet_client_next_tick (also a second call in the same slot). */
int32_t lp_pet_client_tick(lp_client *client, uint8_t has_position, double lat, double lng, uint64_t now_unix_s,
                           lp_buffer *responder_out, lp_buffer *initiator_out, bool *candidates_dropped_out);
/* Reads the server's answer to the own asking batch. close_out: one of the own candidate cells equals the peer's
   cell. Keep the result on the device: nothing the server or the network can see may depend on it. RunTampered
   (16) if a canary failed: the client refuses every later slot, also after export and import. StaleCounter (8)
   for an answer of an earlier slot and Malformed (3) for one of another pair leave the client as it was. */
int32_t lp_pet_client_process(lp_client *client, const uint8_t *server_batch, size_t len, bool *close_out);
/* Earliest Unix time at which lp_pet_client_tick gives the batches of the next slot. */
int32_t lp_pet_client_next_tick(const lp_client *client, uint64_t *next_unix_s_out);
/* tampered_out: a canary failed; the pair needs a new key exchange. */
int32_t lp_pet_client_tampered(const lp_client *client, bool *tampered_out);
/* After a new key exchange: takes the pair key out of k_ab as lp_pet_chains does, with the responding chain of
   client as previous, and copies the client's server key. The new client keeps the sticky cell and the time of the
   last batch. With a shorter min_interval_s its first tick waits for the end of the old slot.
   On success client is used up: lp_pet_client_tick on it gives Expired (11); free it and delete its
   stored export. A client after its end, renewed already or with ended chains, gives Expired (11): renew before
   the end. A client that never sent a batch, another side_m or slot_s, and the other errors of
   lp_pet_chains leave client and k_ab as they were; start a client that never sent a batch with lp_pet_chains
   and lp_pet_client_new instead. */
int32_t lp_pet_client_renew(lp_client *client, lp_secret *k_ab, const uint8_t pair_id[16], const lp_pet_config *config,
                            uint64_t now_unix_s, lp_client **client_out);
/* 309 or 349 bytes: both chains and the server key. Holds keys and the last cell: store it like a key, on the
   device only and excluded from backups. */
int32_t lp_pet_client_export(const lp_client *client, lp_buffer *client_bytes_out);
int32_t lp_pet_client_import(const uint8_t *client_bytes, size_t client_len, lp_client **client_out);
void    lp_pet_client_free(lp_client *client);

/* binding a pair to its two identities on the server */

/* Client, after a key exchange of purpose LP_PURPOSE_PEER: initiator_id sent init_msg, responder_id sent
   resp_msg. server_key: this client's server key of today. */
int32_t lp_pet_registration(const lp_secret *server_key, const uint8_t *initiator_id, size_t initiator_len,
                            const uint8_t *responder_id, size_t responder_len, const uint8_t *init_msg, size_t init_len,
                            const uint8_t *resp_msg, size_t resp_len, lp_buffer *registration_out);
/* Client, for a pair key from an existing channel. own_id is this client's identity key, peer_id the other side's;
   the role of k_ab, which stays in its handle, puts them in order. If both sides took the same role, the server
   never binds the pair. */
int32_t lp_pet_claim(const lp_secret *server_key, const uint8_t *own_id, size_t own_len, const uint8_t *peer_id,
                     size_t peer_len, const lp_secret *k_ab, const uint8_t pair_id[16], lp_buffer *claim_out);
/* Server. The pair_id under which to store a registration or claim and to look up an earlier one. */
int32_t lp_pet_registration_pair_id(const uint8_t *registration, size_t len, uint8_t pair_id_out[16]);
int32_t lp_pet_claim_pair_id(const uint8_t *claim, size_t len, uint8_t pair_id_out[16]);
/* Server. A registration from the account whose server key is server_key, advanced to at_unix_s. The sender is the
   identity that account's exchange with the server authenticated (lp_pet_server_key_peer). Without an earlier
   registration (has_earlier 0, its pointers may be NULL) bound_out is false: store the registration and the
   sender's fingerprint. With the stored registration of the same pair_id and that fingerprint (earlier_sender, 48
   bytes), bound_out is true once the two senders
   differ and sent the same content; the other outputs then hold the pair_id and the fingerprints of initiator
   and responder, otherwise zeros. In direction 0 the initiator responds, in direction 1 the responder.
   already_bound: this pair_id is bound. Expired (11) for a key day lp_pet_server_store refuses; AuthFailed (15) for a wrong
   tag, a sender the message does not name, one identity in both roles or a bound pair_id; Malformed (3) for
   other content. lp_pet_server_claim does the same for claims. */
int32_t lp_pet_server_register(const lp_secret *server_key,
                               const uint8_t *registration, size_t registration_len, uint64_t at_unix_s,
                               uint8_t has_earlier, const uint8_t *earlier_registration, size_t earlier_len,
                               const uint8_t *earlier_sender, uint8_t already_bound,
                               bool *bound_out, uint8_t pair_id_out[16], uint8_t initiator_out[48],
                               uint8_t responder_out[48]);
int32_t lp_pet_server_claim(const lp_secret *server_key,
                            const uint8_t *claim, size_t claim_len, uint64_t at_unix_s,
                            uint8_t has_earlier, const uint8_t *earlier_claim, size_t earlier_len,
                            const uint8_t *earlier_sender, uint8_t already_bound,
                            bool *bound_out, uint8_t pair_id_out[16], uint8_t initiator_out[48],
                            uint8_t responder_out[48]);

/* release */

int32_t lp_release_verify(const uint8_t *checksums, size_t checksums_len,
                          const uint8_t *signature, size_t signature_len,
                          const uint8_t *release_key, size_t key_len);

#ifdef __cplusplus
}
#endif

#endif
