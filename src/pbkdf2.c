#include "pcrypt/pbkdf2.h"
#include "pcrypt/hmac.h"
#include "pcrypt/secure.h"

#include <limits.h>
#include <string.h>

int pbkdf2_hmac_sha256(const uint8_t *password, size_t password_size,
                       const uint8_t *salt, size_t salt_size,
                       uint32_t iterations, uint8_t *output, size_t output_size)
{
    if ((!password && password_size) || (!salt && salt_size) ||
        (!output && output_size) || iterations == 0) {
        return 0;
    }

    size_t block_count = output_size / 32 + (output_size % 32 != 0);
    if (block_count > UINT32_MAX) {
        return 0;
    }

    hmac_sha256_ctx base;
    hmac_sha256_init(&base, password, password_size);

    for (size_t index = 1; index <= block_count; ++index) {
        uint8_t counter[4] = {
            (uint8_t)(index >> 24), (uint8_t)(index >> 16),
            (uint8_t)(index >> 8), (uint8_t)index
        };
        uint8_t value[32];
        uint8_t block[32];

        hmac_sha256_ctx work = base;
        hmac_sha256_update(&work, salt, salt_size);
        hmac_sha256_update(&work, counter, sizeof(counter));
        hmac_sha256_final(&work, value);
        memcpy(block, value, sizeof(block));

        for (uint32_t iteration = 1; iteration < iterations; ++iteration) {
            work = base;
            hmac_sha256_update(&work, value, sizeof(value));
            hmac_sha256_final(&work, value);
            for (size_t i = 0; i < sizeof(block); ++i) {
                block[i] ^= value[i];
            }
        }

        size_t offset = (index - 1) * 32;
        size_t remaining = output_size - offset;
        size_t count = remaining < 32 ? remaining : 32;
        memcpy(output + offset, block, count);
        secure_zero(value, sizeof(value));
        secure_zero(block, sizeof(block));
    }

    secure_zero(&base, sizeof(base));
    return 1;
}
