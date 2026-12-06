#ifndef PCRYPT_HMAC_H
#define PCRYPT_HMAC_H

#include <stddef.h>
#include <stdint.h>
#include "pcrypt/sha256.h"

typedef struct {
    sha256_ctx inner;
    sha256_ctx outer;
} hmac_sha256_ctx;

void hmac_sha256_init(hmac_sha256_ctx *ctx, const uint8_t *key, size_t key_size);
void hmac_sha256_update(hmac_sha256_ctx *ctx, const void *data, size_t size);
void hmac_sha256_final(hmac_sha256_ctx *ctx, uint8_t digest[32]);
void hmac_sha256(const uint8_t *key, size_t key_size, const void *data, size_t size, uint8_t digest[32]);

#endif
