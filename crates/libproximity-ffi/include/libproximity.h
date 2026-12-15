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
 *  12 Internal          13 TooSoon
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
 * A handle must not be used by two threads at the same time. The library does not lock it. Two
 * concurrent calls on one lp_chain are a data race, and both could get a message for the same counter.
 * Different handles can be used from different threads, and functions without a handle share no state.
 *
 * Output buffers belong to the library. Return each one with lp_buffer_free, which erases it first.
 * A cell reference or a safety number in a buffer ends with a NUL byte that len counts, so ptr is a
 * C string.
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
typedef struct lp_ake_state lp_ake_state;   /* opaque, contains secret values */
typedef struct lp_chain lp_chain;           /* opaque, chain key of one direction */
typedef struct lp_secret lp_secret;         /* opaque, a secret key of one of the kinds below, erased when freed */

#define LP_SECRET_IDENTITY 1   /* the secret of an identity key */
#define LP_SECRET_KEM      2   /* the secret of a KEM key pair */
#define LP_SECRET_KEY      3   /* a pair key or a server key, 32 bytes */

#define LP_PURPOSE_PEER    1   /* two parties agree on a pair key */
#define LP_PURPOSE_SERVER  2   /* a client and the server agree on the server key of the equality test */

/* grid and bands */

int32_t lp_grid_snap(uint32_t precision_m, double lat, double lng, lp_buffer *cell_ref_out);   /* default of the bindings: 10000 */
/* prev: sticky_out of the previous call, empty for the first position. Store sticky_out and pass it to
   lp_limits_check_move. cell_ref_out is its cell, for example for lp_bands_between. */
int32_t lp_grid_snap_sticky(uint32_t precision_m, const uint8_t *prev, size_t prev_len, double lat, double lng,
                            uint32_t margin_m, uint64_t at_unix_s, uint32_t interval_s, lp_buffer *sticky_out, lp_buffer *cell_ref_out);
/* band_out equal to n means: beyond the largest limit */
int32_t lp_bands_between(const uint32_t *limits_m, size_t n,
                         const char *cell_ref_a, const char *cell_ref_b, uint8_t *band_out);

/* limits: no default values, a field with the value 0 counts as missing */

typedef struct {
    uint32_t max_speed_m_s;
    uint32_t lockout_s;
    uint32_t max_cells_per_hour;
    uint32_t max_query_cells_per_target;
    uint32_t query_window_s;
    uint32_t max_accounts_per_origin;
    uint32_t sybil_window_s;
} lp_limit_config;

/* state: what the application stored, empty before the first call. decision_out: 0 allow, 1 degrade, 2 deny.
   to: sticky_out of lp_grid_snap_sticky, a bare cell reference is refused. A query counts from the cell that
   lp_limits_check_move accepted last, and is denied without one. */
int32_t lp_limits_check_move(const lp_limit_config *config, const uint8_t *state, size_t state_len,
                             const uint8_t *to, size_t to_len, int64_t at_unix_s, uint8_t *decision_out, lp_buffer *state_out);
int32_t lp_limits_check_query(const lp_limit_config *config, const uint8_t *state, size_t state_len,
                              const uint8_t target[16], int64_t at_unix_s,
                              uint8_t *decision_out, lp_buffer *state_out);
/* state: stored per target and device or network */
int32_t lp_limits_check_sybil(const lp_limit_config *config, const uint8_t *state, size_t state_len,
                              const uint8_t account[16], int64_t at_unix_s, bool *signal_out, lp_buffer *state_out);

/* secrets. lp_secret_import loads what lp_secret_export returned. kind is one of the LP_SECRET_ values, any
   other value gives InvalidConfig (2). A pair key or server key from another channel is loaded as 32 bytes
   with LP_SECRET_KEY. */

int32_t lp_secret_import(uint8_t kind, const uint8_t *secret, size_t secret_len, lp_secret **secret_out);
int32_t lp_secret_export(const lp_secret *secret, lp_buffer *secret_out);   /* store the bytes like a key */
void    lp_secret_free(lp_secret *secret);

/* identity and KEM keys */

int32_t lp_identity_generate(lp_buffer *public_out, lp_secret **secret_out);
int32_t lp_identity_sign_bundle(const lp_secret *id_secret, const uint8_t *bundle, size_t bundle_len,
                                uint64_t not_before_unix_s, uint64_t not_after_unix_s, lp_buffer *signed_out);
int32_t lp_identity_verify_bundle(const uint8_t *id_public, size_t id_len,
                                  const uint8_t *signed_bundle, size_t signed_len, uint64_t now_unix_s);
/* SHA-384 of the identity key. Two people compare it over a channel the server does not control. */
int32_t lp_identity_fingerprint(const uint8_t *id_public, size_t id_len, uint8_t fingerprint_out[48]);
/* 60 digits, the same whichever key is own_id. Two people compare it at a distance to detect a swapped key. */
int32_t lp_identity_safety_number(const uint8_t *own_id, size_t own_len, const uint8_t *peer_id, size_t peer_len,
                                  lp_buffer *number_out);

int32_t lp_kem_keypair(lp_buffer *public_out, lp_secret **secret_out);

/* authenticated key exchange. purpose is one of the LP_PURPOSE_ values, any other value gives InvalidConfig (2).
   Both sides must name the same purpose, or the exchange fails with ConfirmationFailed (7).

   lp_ake_finish and lp_ake_confirm return the agreed key as a secret of the kind LP_SECRET_KEY and the
   identifier of the pair. lp_pet_chains takes both. A state of the other role and a message of the wrong
   length or type give Malformed (3) and leave the state as it was. Any other message uses up the state, which
   must still be freed: after ConfirmationFailed (7) the exchange starts again. */

int32_t lp_ake_start(uint8_t purpose, const lp_secret *own_secret, const uint8_t *own_signed, size_t own_signed_len,
                     const uint8_t *own_id, size_t own_id_len,
                     const uint8_t *peer_id, size_t peer_id_len, const uint8_t *peer_signed, size_t peer_signed_len,
                     uint64_t now_unix_s, lp_ake_state **state_out, lp_buffer *init_msg_out);
int32_t lp_ake_respond(uint8_t purpose, const lp_secret *own_secret, const uint8_t *own_signed, size_t own_signed_len,
                       const uint8_t *own_id, size_t own_id_len,
                       const uint8_t *peer_id, size_t peer_id_len, const uint8_t *peer_signed, size_t peer_signed_len,
                       const uint8_t *init_msg, size_t init_len, uint64_t now_unix_s,
                       lp_ake_state **state_out, lp_buffer *resp_msg_out);
int32_t lp_ake_finish(lp_ake_state *state, const uint8_t *resp_msg, size_t resp_len,
                      lp_secret **key_out, uint8_t pair_id_out[16], lp_buffer *confirm_msg_out);
int32_t lp_ake_confirm(lp_ake_state *state, const uint8_t *confirm_msg, size_t confirm_len,
                       lp_secret **key_out, uint8_t pair_id_out[16]);
void    lp_ake_state_free(lp_ake_state *state);

/* private equality test */

/* Takes the pair key out of k_ab: the handle is used up and must still be freed. Both sides use the same
   side_m, at least 1000. The chains give no message after not_after_unix_s, which lies after now_unix_s and at
   most 30 days later. B sends at most one message per grid every min_interval_s seconds, not 0. On an error,
   for example InvalidConfig (2), k_ab keeps the key. */
int32_t lp_pet_chains(lp_secret *k_ab, const uint8_t pair_id[16], uint32_t side_m, uint64_t not_after_unix_s,
                      uint32_t min_interval_s, uint64_t now_unix_s, lp_chain **dir0_out, lp_chain **dir1_out);
/* A step to the current counter does nothing as long as that counter has not given its message.
   On an error the chain stays as it was. */
int32_t lp_pet_chain_advance(lp_chain *chain, uint64_t to_ctr);
int32_t lp_pet_chain_export(const lp_chain *chain, lp_buffer *chain_out);   /* store the bytes like a key */
int32_t lp_pet_chain_import(const uint8_t *chain_bytes, size_t chain_len, lp_chain **chain_out);
void    lp_pet_chain_free(lp_chain *chain);
/* B. k_srv is the server key, a secret of the kind LP_SECRET_KEY. lat and lng are the own position, the chain
   computes its cell. now_unix_s is the clock of this device. The call moves the chain to the next counter and
   erases the chain key of this run, so the message cannot be created again: keep it until it is sent.
   Expired (11) after the end of the chain, TooSoon (13) within the minimum interval of the grid. On an error
   the chain stays as it was. */
int32_t lp_pet_responder_msg(lp_chain *chain, const lp_secret *k_srv, uint8_t grid, double lat, double lng,
                             uint64_t now_unix_s, lp_buffer *msg_out);
/* A. A counter gives one message: a second call at the same counter gives StaleCounter (8). The chain stays
   at this counter until lp_pet_finish has read the answer. Expired (11) after the end of the chain. */
int32_t lp_pet_initiator_msg(lp_chain *chain, uint8_t grid, double lat, double lng, uint64_t now_unix_s,
                             lp_buffer *msg_out);
/* Server. at_unix_s is the server's clock. */
int32_t lp_pet_server_store(const uint8_t *state, size_t state_len, const uint8_t *b_msg, size_t b_len,
                            uint64_t at_unix_s, lp_buffer *state_out);
/* Server. A message from B that arrived more than max_age_s seconds before at_unix_s gives Expired (11).
   Save state_out before the answer goes out, and only if the stored state still has the revision of state. */
int32_t lp_pet_server_eval(const lp_secret *k_srv, const uint8_t *state, size_t state_len,
                           const uint8_t *a_msg, size_t a_len, uint64_t at_unix_s, uint32_t max_age_s,
                           lp_buffer *msg_out, lp_buffer *state_out);
/* Server. Number of changes of a state so far, 0 for an empty one. */
int32_t lp_pet_server_revision(const uint8_t *state, size_t state_len, uint64_t *revision_out);
/* A result moves the chain to the next counter and erases the chain key of this run. On an error the chain
   stays as it was. */
int32_t lp_pet_finish(lp_chain *chain, uint8_t grid, const uint8_t *server_msg, size_t len, bool *equal_out);

/* release */

int32_t lp_release_verify(const uint8_t *checksums, size_t checksums_len,
                          const uint8_t *signature, size_t signature_len,
                          const uint8_t *release_key, size_t key_len);

void    lp_buffer_free(lp_buffer buf);

#ifdef __cplusplus
}
#endif

#endif
