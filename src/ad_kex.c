/* ============================================================ */
/* ad_kex.c - Implementation using libsodium X25519 + HKDF       */
/* ============================================================ */

#include "../include/ad_kex.h"
#include "../../../prebuilt/libsodium/include/sodium.h"
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include "../../ad_logger/include/ad_logger.h"

struct ad_kex_ctx {
    uint8_t local_sk[crypto_kx_SECRETKEYBYTES];
    uint8_t local_pk[crypto_kx_PUBLICKEYBYTES];
};

int ad_kex_create(ad_kex_ctx_t **ctx_out)
{
    if (!ctx_out) {
        errno = EINVAL;
        AD_LOG_KEX_ERROR("ad_kex_create: ctx_out is NULL");
        return -1;
    }

    if (sodium_init() < 0) {
        AD_LOG_KEX_FATAL("ad_kex_create: sodium_init() failed");
        return -1;
    }

    ad_kex_ctx_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) {
        AD_LOG_KEX_ERROR("ad_kex_create: calloc failed");
        return -1;
    }

    AD_LOG_KEX_DEBUG("Generating ephemeral X25519 keypair");

    if (crypto_kx_keypair(ctx->local_pk, ctx->local_sk) != 0) {
        AD_LOG_KEX_ERROR("crypto_kx_keypair failed");
        sodium_memzero(ctx, sizeof(*ctx));
        free(ctx);
        return -1;
    }

    *ctx_out = ctx;
    AD_LOG_KEX_INFO("KeX context created successfully");

    return 0;
}

int ad_kex_handshake(ad_kex_ctx_t *ctx,
                     const uint8_t *peer_pk,
                     uint8_t *session_key_out,
                     size_t session_key_len)
{
    if (!ctx || !peer_pk || !session_key_out || session_key_len < 32) {
        errno = EINVAL;
        AD_LOG_KEX_ERROR("ad_kex_handshake: invalid arguments");
        return -1;
    }

    uint8_t rx[32], tx[32];

    AD_LOG_KEX_DEBUG("Deriving X25519 session keys");

    if (crypto_kx_client_session_keys(tx, rx,
                                      ctx->local_pk,
                                      ctx->local_sk,
                                      peer_pk) != 0) {
        AD_LOG_KEX_ERROR("crypto_kx_client_session_keys failed");
        return -1;
    }

    AD_LOG_KEX_DEBUG("Deriving final session key via HKDF");

    if (crypto_kdf_derive_from_key(session_key_out,
                                   32,
                                   0,
                                   "ADVPNSESSIONKEY",
                                   tx) != 0) {
        AD_LOG_KEX_ERROR("crypto_kdf_derive_from_key failed");
        sodium_memzero(tx, sizeof(tx));
        sodium_memzero(rx, sizeof(rx));
        return -1;
    }

    sodium_memzero(tx, sizeof(tx));
    sodium_memzero(rx, sizeof(rx));

    AD_LOG_KEX_INFO("KeX handshake completed successfully");

    return 0;
}

int ad_kex_rekey(ad_kex_ctx_t *ctx, uint8_t *new_session_key, size_t key_len)
{
    if (!ctx || !new_session_key || key_len < 32) {
        errno = EINVAL;
        AD_LOG_KEX_ERROR("ad_kex_rekey: invalid arguments");
        return -1;
    }

    uint8_t new_pk[crypto_kx_PUBLICKEYBYTES];
    uint8_t new_sk[crypto_kx_SECRETKEYBYTES];

    AD_LOG_KEX_DEBUG("Generating new ephemeral keypair for rekey");

    if (crypto_kx_keypair(new_pk, new_sk) != 0) {
        AD_LOG_KEX_ERROR("crypto_kx_keypair failed during rekey");
        return -1;
    }

    AD_LOG_KEX_WARN(
        "Rekey logic currently uses local secret only (peer contribution missing)"
    );

    if (crypto_kdf_derive_from_key(new_session_key,
                                   32,
                                   1,
                                   "ADVPNSESSIONKEY",
                                   new_sk) != 0) {
        AD_LOG_KEX_ERROR("crypto_kdf_derive_from_key failed during rekey");
        sodium_memzero(new_sk, sizeof(new_sk));
        return -1;
    }

    memcpy(ctx->local_pk, new_pk, sizeof(new_pk));
    memcpy(ctx->local_sk, new_sk, sizeof(new_sk));

    sodium_memzero(new_sk, sizeof(new_sk));

    AD_LOG_KEX_INFO("Session successfully rekeyed");

    return 0;
}

void ad_kex_destroy(ad_kex_ctx_t *ctx)
{
    if (!ctx) {
        AD_LOG_KEX_WARN("ad_kex_destroy called with NULL ctx");
        return;
    }

    AD_LOG_KEX_DEBUG("Destroying KeX context");

    sodium_memzero(ctx->local_sk, sizeof(ctx->local_sk));
    sodium_memzero(ctx->local_pk, sizeof(ctx->local_pk));
    free(ctx);

    AD_LOG_KEX_INFO("KeX context destroyed");
}
