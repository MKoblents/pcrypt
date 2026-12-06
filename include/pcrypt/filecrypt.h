#ifndef PCRYPT_FILECRYPT_H
#define PCRYPT_FILECRYPT_H

#include <stddef.h>
#include <stdint.h>

#define FC_HEADER_SIZE 56
#define FC_MAC_SIZE 32
#define FC_SALT_SIZE 16
#define FC_IV_SIZE 16
#define FC_DEFAULT_ITERATIONS 200000U
#define FC_MIN_ITERATIONS 1000U
#define FC_MAX_ITERATIONS 10000000U

typedef enum {
    FC_CBC = 1,
    FC_CTR = 2
} fc_mode;

typedef struct {
    fc_mode mode;
    unsigned key_bits;
    uint32_t iterations;
} fc_options;

typedef struct {
    fc_mode mode;
    unsigned key_bits;
    uint32_t iterations;
    uint64_t ciphertext_size;
    uint8_t salt[FC_SALT_SIZE];
    uint8_t iv[FC_IV_SIZE];
} fc_info;

typedef enum {
    FC_OK = 0,
    FC_ERR_ARGUMENT,
    FC_ERR_IO,
    FC_ERR_FORMAT,
    FC_ERR_AUTH,
    FC_ERR_EXISTS,
    FC_ERR_MEMORY
} fc_result;

fc_options fc_default_options(void);
fc_result fc_encrypt_file(const char *input_path, const char *output_path,
                          const uint8_t *password, size_t password_size,
                          const fc_options *options);
fc_result fc_decrypt_file(const char *input_path, const char *output_path,
                          const uint8_t *password, size_t password_size);
fc_result fc_inspect_file(const char *input_path, fc_info *info);
const char *fc_result_string(fc_result result);

#endif
