/*
 * ad_kex.h - Key exchange / handshake module for ad_vpn
 *
 * Provides session key derivation for ad_crypt using libsodium.
 */

#ifndef AD_KEX_H
#define AD_KEX_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ad_kex_ctx ad_kex_ctx_t;

/* Create a new handshake context */
int ad_kex_create(ad_kex_ctx_t **ctx);

/* Perform handshake with peer
   Inputs: peer public key
   Outputs: session key (for ad_crypt) */
int ad_kex_handshake(ad_kex_ctx_t *ctx,
                     const uint8_t *peer_pubkey,
                     uint8_t *session_key_out,
                     size_t session_key_len);

/* Optional: rekey an existing session */
int ad_kex_rekey(ad_kex_ctx_t *ctx,
                 uint8_t *new_session_key,
                 size_t key_len);

/* Cleanup context */
void ad_kex_destroy(ad_kex_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* AD_KEX_H */
