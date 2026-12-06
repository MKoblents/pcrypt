#ifndef PCRYPT_PBKDF2_H
#define PCRYPT_PBKDF2_H

#include <stddef.h>
#include <stdint.h>

int pbkdf2_hmac_sha256(const uint8_t *password, size_t password_size,
                       const uint8_t *salt, size_t salt_size,
                       uint32_t iterations, uint8_t *output, size_t output_size);

#endif
