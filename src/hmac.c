#include "pcrypt/hmac.h"
#include "pcrypt/secure.h"

#include <string.h>

void hmac_sha256_init(hmac_sha256_ctx *ctx, const uint8_t *key, size_t key_size)
{
    uint8_t block[64] = {0};
    uint8_t hashed[32];

    if (key_size > sizeof(block)) {
        sha256_digest(key, key_size, hashed);
        memcpy(block, hashed, sizeof(hashed));
    } else if (key_size > 0) {
        memcpy(block, key, key_size);
    }

    for (size_t i = 0; i < sizeof(block); ++i) {
        block[i] ^= 0x36;
    }
    sha256_init(&ctx->inner);
    sha256_update(&ctx->inner, block, sizeof(block));

    for (size_t i = 0; i < sizeof(block); ++i) {
        block[i] ^= 0x36 ^ 0x5c;
    }
    sha256_init(&ctx->outer);
    sha256_update(&ctx->outer, block, sizeof(block));

    secure_zero(block, sizeof(block));
    secure_zero(hashed, sizeof(hashed));
}

void hmac_sha256_update(hmac_sha256_ctx *ctx, const void *data, size_t size)
{
    sha256_update(&ctx->inner, data, size);
}

void hmac_sha256_final(hmac_sha256_ctx *ctx, uint8_t digest[32])
{
    uint8_t inner_hash[32];
    sha256_final(&ctx->inner, inner_hash);
    sha256_update(&ctx->outer, inner_hash, sizeof(inner_hash));
    sha256_final(&ctx->outer, digest);
    secure_zero(inner_hash, sizeof(inner_hash));
    secure_zero(ctx, sizeof(*ctx));
}

void hmac_sha256(const uint8_t *key, size_t key_size, const void *data, size_t size, uint8_t digest[32])
{
    hmac_sha256_ctx ctx;
    hmac_sha256_init(&ctx, key, key_size);
    hmac_sha256_update(&ctx, data, size);
    hmac_sha256_final(&ctx, digest);
}
