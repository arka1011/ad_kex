#include "../../../prebuilt/googletest/googletest/include/gtest/gtest.h"

extern "C" {
#include "../include/ad_kex.h"
}

#include "../../../prebuilt/libsodium/include/sodium.h"
#include <errno.h>
#include <cstring>

/* ============================================================
 * Test Fixture
 * ============================================================ */
class AdKexTest : public ::testing::Test {
protected:
    ad_kex_ctx_t *ctx = nullptr;

    uint8_t peer_pk[crypto_kx_PUBLICKEYBYTES];
    uint8_t peer_sk[crypto_kx_SECRETKEYBYTES];

    uint8_t session_key[32];

    void SetUp() override {
        /* libsodium: 0 = first init, 1 = already initialized */
        ASSERT_NE(sodium_init(), -1);

        ASSERT_EQ(ad_kex_create(&ctx), 0);
        ASSERT_NE(ctx, nullptr);

        /* Generate real peer keypair */
        ASSERT_EQ(
            crypto_kx_keypair(peer_pk, peer_sk),
            0
        );

        memset(session_key, 0, sizeof(session_key));
    }

    void TearDown() override {
        ad_kex_destroy(ctx);
        sodium_memzero(peer_sk, sizeof(peer_sk));
    }
};

/* ============================================================
 * ad_kex_create
 * ============================================================ */
TEST(AdKexCreate, NullOutputPointer) {
    errno = 0;
    EXPECT_EQ(ad_kex_create(nullptr), -1);
    EXPECT_EQ(errno, EINVAL);
}

TEST(AdKexCreate, SuccessfulCreate) {
    ad_kex_ctx_t *ctx = nullptr;
    EXPECT_EQ(ad_kex_create(&ctx), 0);
    EXPECT_NE(ctx, nullptr);
    ad_kex_destroy(ctx);
}

/* ============================================================
 * ad_kex_handshake
 * ============================================================ */
TEST_F(AdKexTest, HandshakeInvalidArgs) {
    errno = 0;
    EXPECT_EQ(ad_kex_handshake(nullptr, nullptr, nullptr, 0), -1);
    EXPECT_EQ(errno, EINVAL);
}

TEST_F(AdKexTest, HandshakeKeyTooShort) {
    uint8_t short_key[16];
    errno = 0;

    EXPECT_EQ(
        ad_kex_handshake(ctx,
                         peer_pk,
                         short_key,
                         sizeof(short_key)),
        -1
    );
    EXPECT_EQ(errno, EINVAL);
}

TEST_F(AdKexTest, SuccessfulHandshakeProducesKeyMaterial) {
    ASSERT_EQ(
        ad_kex_handshake(ctx,
                         peer_pk,
                         session_key,
                         sizeof(session_key)),
        0
    );

    /* Session key must not be all-zero */
    bool all_zero = true;
    for (uint8_t b : session_key) {
        if (b != 0) {
            all_zero = false;
            break;
        }
    }
    EXPECT_FALSE(all_zero);
}

/* ============================================================
 * ad_kex_rekey
 * ============================================================ */
TEST_F(AdKexTest, RekeyInvalidArgs) {
    errno = 0;
    EXPECT_EQ(ad_kex_rekey(nullptr, nullptr, 0), -1);
    EXPECT_EQ(errno, EINVAL);
}

TEST_F(AdKexTest, RekeyKeyTooShort) {
    uint8_t short_key[16];
    errno = 0;

    EXPECT_EQ(
        ad_kex_rekey(ctx, short_key, sizeof(short_key)),
        -1
    );
    EXPECT_EQ(errno, EINVAL);
}

TEST_F(AdKexTest, RekeyChangesSessionKey) {
    uint8_t key1[32];
    uint8_t key2[32];

    ASSERT_EQ(ad_kex_rekey(ctx, key1, sizeof(key1)), 0);
    ASSERT_EQ(ad_kex_rekey(ctx, key2, sizeof(key2)), 0);

    EXPECT_NE(0, memcmp(key1, key2, sizeof(key1)));
}

/* ============================================================
 * ad_kex_destroy
 * ============================================================ */
TEST(AdKexDestroy, DestroyNullIsSafe) {
    EXPECT_NO_THROW(ad_kex_destroy(nullptr));
}
