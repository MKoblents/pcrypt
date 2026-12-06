#ifndef PCRYPT_AES_H
#define PCRYPT_AES_H

#include <stddef.h>
#include <stdint.h>

#define AES_BLOCK_SIZE 16

typedef struct {
    uint8_t round_keys[240];
    unsigned rounds;
} aes_ctx;

typedef struct {
    aes_ctx cipher;
    uint8_t counter[AES_BLOCK_SIZE];
    uint8_t stream[AES_BLOCK_SIZE];
    size_t used;
    int exhausted;
} aes_ctr_ctx;

int aes_init(aes_ctx *ctx, const uint8_t *key, size_t key_size);
void aes_encrypt_block(const aes_ctx *ctx, const uint8_t input[16], uint8_t output[16]);
void aes_decrypt_block(const aes_ctx *ctx, const uint8_t input[16], uint8_t output[16]);
void aes_cbc_encrypt_blocks(const aes_ctx *ctx, uint8_t iv[16], uint8_t *data, size_t blocks);
void aes_cbc_decrypt_blocks(const aes_ctx *ctx, uint8_t iv[16], uint8_t *data, size_t blocks);
int aes_ctr_init(aes_ctr_ctx *ctx, const uint8_t *key, size_t key_size, const uint8_t iv[16]);
int aes_ctr_xor(aes_ctr_ctx *ctx, uint8_t *data, size_t size);

#endif
