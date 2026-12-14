/*
 * libproximity: stable C ABI. All bindings call these functions.
 *
 * Every function returns 0 on success or the code of the error model:
 *   1 InvalidCoordinate   2 InvalidConfig        3 Malformed      4 UnsupportedVersion
 *   5 InvalidKey          6 RandomFailure        7 ConfirmationFailed
 *   8 StaleCounter        9 SignatureInvalid    10 UnsupportedSuite    11 Expired
 *  12 Internal
 * A null pointer, a text that is not UTF-8 and a handle that was already used give Malformed (3).
 * On an error no output is written.
 *
 * A panic inside the library gives Internal (12) where the target can unwind. Free the handles that
 * such a call used: their content may be half updated.
 *
 * A handle must not be used by two threads at the same time. The library does not lock it. Two
 * concurrent calls on one lp_chain are a data race, and both could get a message for the same counter.
 * Different handles can be used from different threads, and functions without a handle share no state.
 *
 * Output buffers belong to the library. Return each one with lp_buffer_free, which erases it first.
 * A cell reference in a buffer ends with a NUL byte that len counts, so ptr is a C string.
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

/* grid and bands */

int32_t lp_grid_snap(uint32_t precision_m, double lat, double lng, lp_buffer *cell_ref_out);   /* default of the bindings: 10000 */
int32_t lp_grid_snap_sticky(uint32_t precision_m, const char *prev_cell_ref, double lat, double lng,
                            uint32_t margin_m, uint64_t prev_slot, uint64_t at_unix_s, uint32_t interval_s, lp_buffer *cell_ref_out, uint64_t *slot_out);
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

/* state: what the application stored, empty before the first call. decision_out: 0 allow, 1 degrade, 2 deny. */
int32_t lp_limits_check_move(const lp_limit_config *config, const uint8_t *state, size_t state_len,
                             const char *to_cell_ref, int64_t at_unix_s, uint8_t *decision_out, lp_buffer *state_out);
int32_t lp_limits_check_query(const lp_limit_config *config, const uint8_t *state, size_t state_len,
                              const uint8_t target[16], const char *from_cell_ref, int64_t at_unix_s,
                              uint8_t *decision_out, lp_buffer *state_out);
/* state: stored per target and device or network */
int32_t lp_limits_check_sybil(const lp_limit_config *config, const uint8_t *state, size_t state_len,
                              const uint8_t account[16], int64_t at_unix_s, bool *signal_out, lp_buffer *state_out);

/* identity and KEM keys */

int32_t lp_identity_generate(lp_buffer *public_out, lp_buffer *secret_out);
int32_t lp_identity_sign_bundle(const uint8_t *id_secret, size_t id_len, const uint8_t *bundle, size_t bundle_len,
                                uint64_t not_before_unix_s, uint64_t not_after_unix_s, lp_buffer *signed_out);
int32_t lp_identity_verify_bundle(const uint8_t *id_public, size_t id_len,
                                  const uint8_t *signed_bundle, size_t signed_len, uint64_t now_unix_s);
/* SHA-384 of the identity key. Two people compare it over a channel the server does not control. */
int32_t lp_identity_fingerprint(const uint8_t *id_public, size_t id_len, uint8_t fingerprint_out[48]);

int32_t lp_kem_keypair(lp_buffer *public_out, lp_buffer *secret_out);

/* authenticated key exchange. lp_ake_finish and lp_ake_confirm use up the state, which must still be freed.
   They return the pair key and the identifier of the pair, which lp_pet_chains takes. */

int32_t lp_ake_start(const uint8_t *own_secret, size_t own_secret_len, const uint8_t *own_signed, size_t own_signed_len,
                     const uint8_t *own_id, size_t own_id_len,
                     const uint8_t *peer_id, size_t peer_id_len, const uint8_t *peer_signed, size_t peer_signed_len,
                     uint64_t now_unix_s, lp_ake_state **state_out, lp_buffer *init_msg_out);
int32_t lp_ake_respond(const uint8_t *own_secret, size_t own_secret_len, const uint8_t *own_signed, size_t own_signed_len,
                       const uint8_t *own_id, size_t own_id_len,
                       const uint8_t *peer_id, size_t peer_id_len, const uint8_t *peer_signed, size_t peer_signed_len,
                       const uint8_t *init_msg, size_t init_len, uint64_t now_unix_s,
                       lp_ake_state **state_out, lp_buffer *resp_msg_out);
int32_t lp_ake_finish(lp_ake_state *state, const uint8_t *resp_msg, size_t resp_len,
                      uint8_t key_out[32], uint8_t pair_id_out[16], lp_buffer *confirm_msg_out);
int32_t lp_ake_confirm(lp_ake_state *state, const uint8_t *confirm_msg, size_t confirm_len,
                       uint8_t key_out[32], uint8_t pair_id_out[16]);
void    lp_ake_state_free(lp_ake_state *state);

/* private equality test */

int32_t lp_pet_cell(uint8_t grid, uint32_t side_m, double lat, double lng, uint32_t *cell_out);
int32_t lp_pet_chains(uint8_t k_ab[32], const uint8_t pair_id[16], lp_chain **dir0_out, lp_chain **dir1_out);  /* overwrites k_ab */
int32_t lp_pet_chain_advance(lp_chain *chain, uint64_t to_ctr);   /* on an error the chain stays as it was */
int32_t lp_pet_chain_export(const lp_chain *chain, lp_buffer *chain_out);   /* store the bytes like a key */
int32_t lp_pet_chain_import(const uint8_t *chain_bytes, size_t chain_len, lp_chain **chain_out);
void    lp_pet_chain_free(lp_chain *chain);
/* A counter gives one message: a second call at the same counter gives StaleCounter (8). */
int32_t lp_pet_responder_msg(lp_chain *chain, const uint8_t k_srv[32], uint8_t grid, uint32_t cell, lp_buffer *msg_out);
int32_t lp_pet_initiator_msg(lp_chain *chain, uint8_t grid, uint32_t cell, lp_buffer *msg_out);
int32_t lp_pet_server_store(const uint8_t *state, size_t state_len, const uint8_t *b_msg, size_t b_len, lp_buffer *state_out);
int32_t lp_pet_server_eval(const uint8_t k_srv[32], const uint8_t *state, size_t state_len,
                           const uint8_t *a_msg, size_t a_len, lp_buffer *msg_out, lp_buffer *state_out);
int32_t lp_pet_finish(const lp_chain *chain, uint8_t grid, const uint8_t *server_msg, size_t len, bool *equal_out);

/* release */

int32_t lp_release_verify(const uint8_t *checksums, size_t checksums_len,
                          const uint8_t *signature, size_t signature_len,
                          const uint8_t *release_key, size_t key_len);

void    lp_buffer_free(lp_buffer buf);

#ifdef __cplusplus
}
#endif

#endif
