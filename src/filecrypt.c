#include "pcrypt/filecrypt.h"
#include "pcrypt/aes.h"
#include "pcrypt/hmac.h"
#include "pcrypt/pbkdf2.h"
#include "pcrypt/secure.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define IO_BUFFER_SIZE 65536

_Static_assert(IO_BUFFER_SIZE % AES_BLOCK_SIZE == 0, "I/O buffer must hold whole AES blocks");

static const uint8_t file_magic[8] = {'P', 'C', 'R', 'Y', 'P', 'T', '0', '1'};

static uint32_t get_u32(const uint8_t *data)
{
    return ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
           ((uint32_t)data[2] << 8) | (uint32_t)data[3];
}

static uint64_t get_u64(const uint8_t *data)
{
    uint64_t result = 0;
    for (size_t i = 0; i < 8; ++i) {
        result = (result << 8) | data[i];
    }
    return result;
}

static void put_u32(uint8_t *data, uint32_t value)
{
    for (size_t i = 4; i > 0; --i) {
        data[i - 1] = (uint8_t)value;
        value >>= 8;
    }
}

static void put_u64(uint8_t *data, uint64_t value)
{
    for (size_t i = 8; i > 0; --i) {
        data[i - 1] = (uint8_t)value;
        value >>= 8;
    }
}

static fc_result input_open(const char *path, FILE **stream, uint64_t *size)
{
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return FC_ERR_IO;
    }

    struct stat status;
    if (fstat(fd, &status) != 0 || !S_ISREG(status.st_mode) || status.st_size < 0) {
        close(fd);
        return FC_ERR_IO;
    }

    *stream = fdopen(fd, "rb");
    if (!*stream) {
        close(fd);
        return FC_ERR_IO;
    }
    if (setvbuf(*stream, NULL, _IONBF, 0) != 0) {
        fclose(*stream);
        *stream = NULL;
        return FC_ERR_IO;
    }
    *size = (uint64_t)status.st_size;
    return FC_OK;
}

static int read_exact(FILE *stream, uint8_t *buffer, size_t size)
{
    return fread(buffer, 1, size, stream) == size;
}

static int write_exact(FILE *stream, const uint8_t *buffer, size_t size)
{
    return fwrite(buffer, 1, size, stream) == size;
}

static fc_result validate_header(const uint8_t header[FC_HEADER_SIZE], uint64_t total, fc_info *info)
{
    if (total < FC_HEADER_SIZE + FC_MAC_SIZE ||
        memcmp(header, file_magic, sizeof(file_magic)) != 0 ||
        header[8] != 1 || header[11] != 0 ||
        (header[9] != FC_CBC && header[9] != FC_CTR) ||
        (header[10] != 16 && header[10] != 32)) {
        return FC_ERR_FORMAT;
    }

    uint32_t iterations = get_u32(header + 12);
    uint64_t ciphertext_size = get_u64(header + 48);
    if (iterations < FC_MIN_ITERATIONS || iterations > FC_MAX_ITERATIONS ||
        ciphertext_size != total - FC_HEADER_SIZE - FC_MAC_SIZE ||
        (header[9] == FC_CBC && (ciphertext_size == 0 || ciphertext_size % AES_BLOCK_SIZE != 0))) {
        return FC_ERR_FORMAT;
    }

    info->mode = (fc_mode)header[9];
    info->key_bits = (unsigned)header[10] * 8U;
    info->iterations = iterations;
    info->ciphertext_size = ciphertext_size;
    memcpy(info->salt, header + 16, FC_SALT_SIZE);
    memcpy(info->iv, header + 32, FC_IV_SIZE);
    return FC_OK;
}

static fc_result read_header(FILE *input, uint64_t size, uint8_t header[FC_HEADER_SIZE],
                             fc_info *info)
{
    if (!read_exact(input, header, FC_HEADER_SIZE)) {
        return ferror(input) ? FC_ERR_IO : FC_ERR_FORMAT;
    }
    return validate_header(header, size, info);
}

static fc_result check_output(const char *path)
{
    struct stat status;
    if (lstat(path, &status) == 0) {
        return FC_ERR_EXISTS;
    }
    return errno == ENOENT ? FC_OK : FC_ERR_IO;
}

static fc_result temp_open(const char *destination, FILE **stream, char **path)
{
    const char suffix[] = ".tmp.XXXXXX";
    size_t length = strlen(destination);
    if (length > SIZE_MAX - sizeof(suffix)) {
        return FC_ERR_ARGUMENT;
    }
    *path = malloc(length + sizeof(suffix));
    if (!*path) {
        return FC_ERR_MEMORY;
    }
    memcpy(*path, destination, length);
    memcpy(*path + length, suffix, sizeof(suffix));

    int fd = mkstemp(*path);
    if (fd < 0) {
        free(*path);
        *path = NULL;
        return FC_ERR_IO;
    }

    *stream = fdopen(fd, "wb");
    if (!*stream) {
        close(fd);
        unlink(*path);
        free(*path);
        *path = NULL;
        return FC_ERR_IO;
    }
    return FC_OK;
}

static fc_result finish_output(FILE **stream, const char *temp, const char *destination)
{
    if (fflush(*stream) != 0 || fsync(fileno(*stream)) != 0) {
        return FC_ERR_IO;
    }
    if (fclose(*stream) != 0) {
        *stream = NULL;
        return FC_ERR_IO;
    }
    *stream = NULL;

    if (link(temp, destination) != 0) {
        return errno == EEXIST ? FC_ERR_EXISTS : FC_ERR_IO;
    }
    return FC_OK;
}

static void cleanup_files(FILE *input, FILE *output, char *temp_path)
{
    if (output) {
        fclose(output);
    }
    if (temp_path) {
        while (unlink(temp_path) != 0 && errno == EINTR) {
        }
        free(temp_path);
    }
    if (input) {
        fclose(input);
    }
}

static int unpad_pkcs7(const uint8_t *buffer, size_t *size)
{
    uint8_t pad = buffer[*size - 1];
    unsigned invalid = (unsigned)(pad == 0 || pad > AES_BLOCK_SIZE);
    for (size_t i = 0; i < AES_BLOCK_SIZE; ++i) {
        uint8_t mask = (uint8_t)(0U - (uint8_t)(i < pad));
        invalid |= (unsigned)((buffer[*size - 1 - i] ^ pad) & mask);
    }
    if (invalid != 0) {
        return 0;
    }
    *size -= pad;
    return 1;
}

static fc_result crypt_payload(FILE *input, FILE *output, uint64_t size, fc_mode mode,
                               const uint8_t *key, size_t key_size, const uint8_t iv[FC_IV_SIZE],
                               hmac_sha256_ctx *mac, int decrypt)
{
    union {
        aes_ctx cbc;
        aes_ctr_ctx ctr;
    } cipher;
    uint8_t chaining[FC_IV_SIZE];
    uint8_t buffer[IO_BUFFER_SIZE];
    if (mode == FC_CBC) {
        memcpy(chaining, iv, sizeof(chaining));
        if (!aes_init(&cipher.cbc, key, key_size)) {
            return FC_ERR_ARGUMENT;
        }
    } else if (!aes_ctr_init(&cipher.ctr, key, key_size, iv)) {
        return FC_ERR_ARGUMENT;
    }

    fc_result result = FC_OK;
    int add_padding = mode == FC_CBC && !decrypt;
    while (size > 0 || add_padding) {
        size_t count = size > sizeof(buffer) ? sizeof(buffer) : (size_t)size;
        if (!read_exact(input, buffer, count)) {
            result = FC_ERR_IO;
            break;
        }
        size -= count;
        if (decrypt) {
            hmac_sha256_update(mac, buffer, count);
        }

        if (mode == FC_CBC && decrypt) {
            aes_cbc_decrypt_blocks(&cipher.cbc, chaining, buffer, count / AES_BLOCK_SIZE);
            if (size == 0 && !unpad_pkcs7(buffer, &count)) {
                result = FC_ERR_FORMAT;
                break;
            }
        } else if (mode == FC_CBC) {
            if (count < sizeof(buffer)) {
                size_t pad = AES_BLOCK_SIZE - count % AES_BLOCK_SIZE;
                memset(buffer + count, (int)pad, pad);
                count += pad;
                add_padding = 0;
            }
            aes_cbc_encrypt_blocks(&cipher.cbc, chaining, buffer, count / AES_BLOCK_SIZE);
        } else if (!aes_ctr_xor(&cipher.ctr, buffer, count)) {
            result = FC_ERR_FORMAT;
            break;
        }

        if (!decrypt) {
            hmac_sha256_update(mac, buffer, count);
        }
        if (!write_exact(output, buffer, count)) {
            result = FC_ERR_IO;
            break;
        }
    }

    if (!decrypt && result == FC_OK && (fgetc(input) != EOF || ferror(input))) {
        result = FC_ERR_IO;
    }
    secure_zero(&cipher, sizeof(cipher));
    secure_zero(chaining, sizeof(chaining));
    secure_zero(buffer, sizeof(buffer));
    return result;
}

static void init_payload_mac(hmac_sha256_ctx *mac, const uint8_t key[FC_MAC_SIZE],
                             const uint8_t header[FC_HEADER_SIZE])
{
    hmac_sha256_init(mac, key, FC_MAC_SIZE);
    hmac_sha256_update(mac, header, FC_HEADER_SIZE);
}

static fc_result verify_payload_mac(FILE *input, hmac_sha256_ctx *mac,
                                    uint8_t stored_tag[FC_MAC_SIZE], const uint8_t *expected_tag)
{
    if (!read_exact(input, stored_tag, FC_MAC_SIZE)) {
        return FC_ERR_IO;
    }
    uint8_t computed[FC_MAC_SIZE];
    hmac_sha256_final(mac, computed);
    int valid = secure_equal(computed, stored_tag, FC_MAC_SIZE);
    if (expected_tag) {
        valid &= secure_equal(computed, expected_tag, FC_MAC_SIZE);
    }
    secure_zero(computed, sizeof(computed));
    return valid ? FC_OK : FC_ERR_AUTH;
}

static fc_result authenticate_payload(FILE *input, uint64_t size,
                                      const uint8_t header[FC_HEADER_SIZE],
                                      const uint8_t *mac_key, uint8_t stored_tag[FC_MAC_SIZE])
{
    uint8_t buffer[IO_BUFFER_SIZE];
    hmac_sha256_ctx mac;
    init_payload_mac(&mac, mac_key, header);
    fc_result result = FC_OK;

    while (size > 0) {
        size_t count = size > sizeof(buffer) ? sizeof(buffer) : (size_t)size;
        if (!read_exact(input, buffer, count)) {
            result = FC_ERR_IO;
            break;
        }
        hmac_sha256_update(&mac, buffer, count);
        size -= count;
    }

    if (result == FC_OK) {
        result = verify_payload_mac(input, &mac, stored_tag, NULL);
    }

    secure_zero(&mac, sizeof(mac));
    return result;
}

static fc_result decrypt_payload(FILE *input, FILE *output, uint64_t size,
                                 const fc_info *info, const uint8_t *key,
                                 const uint8_t header[FC_HEADER_SIZE],
                                  const uint8_t expected_tag[FC_MAC_SIZE])
{
    uint8_t tag[FC_MAC_SIZE];
    size_t key_size = info->key_bits / 8;
    hmac_sha256_ctx mac;
    init_payload_mac(&mac, key + key_size, header);
    fc_result result = crypt_payload(input, output, size, info->mode, key, key_size, info->iv,
                                     &mac, 1);
    if (result == FC_OK) {
        result = verify_payload_mac(input, &mac, tag, expected_tag);
    }
    secure_zero(&mac, sizeof(mac));
    secure_zero(tag, sizeof(tag));
    return result;
}

fc_options fc_default_options(void)
{
    fc_options options = {FC_CBC, 256, FC_DEFAULT_ITERATIONS};
    return options;
}

fc_result fc_encrypt_file(const char *input_path, const char *output_path,
                          const uint8_t *password, size_t password_size,
                          const fc_options *options)
{
    if (!input_path || !output_path || !password || password_size == 0 || !options ||
        (options->mode != FC_CBC && options->mode != FC_CTR) ||
        (options->key_bits != 128 && options->key_bits != 256) ||
        options->iterations < FC_MIN_ITERATIONS || options->iterations > FC_MAX_ITERATIONS) {
        return FC_ERR_ARGUMENT;
    }

    fc_result result = check_output(output_path);
    if (result != FC_OK) {
        return result;
    }

    FILE *input = NULL;
    FILE *output = NULL;
    char *temp_path = NULL;
    uint64_t input_size = 0;
    uint8_t header[FC_HEADER_SIZE] = {0};
    uint8_t keys[32 + FC_MAC_SIZE] = {0};
    uint8_t tag[FC_MAC_SIZE] = {0};
    hmac_sha256_ctx mac = {0};

    result = input_open(input_path, &input, &input_size);
    if (result != FC_OK) {
        goto cleanup;
    }

    if (input_size > UINT64_MAX - AES_BLOCK_SIZE) {
        result = FC_ERR_ARGUMENT;
        goto cleanup;
    }
    uint64_t ciphertext_size = input_size;
    if (options->mode == FC_CBC) {
        ciphertext_size += AES_BLOCK_SIZE - input_size % AES_BLOCK_SIZE;
    }
    memcpy(header, file_magic, sizeof(file_magic));
    header[8] = 1;
    header[9] = (uint8_t)options->mode;
    header[10] = (uint8_t)(options->key_bits / 8);
    put_u32(header + 12, options->iterations);
    put_u64(header + 48, ciphertext_size);

    if (!secure_random(header + 16, FC_SALT_SIZE + FC_IV_SIZE)) {
        result = FC_ERR_IO;
        goto cleanup;
    }

    size_t key_size = options->key_bits / 8;
    if (!pbkdf2_hmac_sha256(password, password_size, header + 16, FC_SALT_SIZE,
                            options->iterations, keys, key_size + FC_MAC_SIZE)) {
        result = FC_ERR_ARGUMENT;
        goto cleanup;
    }

    result = temp_open(output_path, &output, &temp_path);
    if (result != FC_OK) {
        goto cleanup;
    }

    init_payload_mac(&mac, keys + key_size, header);
    if (!write_exact(output, header, sizeof(header))) {
        result = FC_ERR_IO;
        goto cleanup;
    }

    result = crypt_payload(input, output, input_size, options->mode, keys, key_size, header + 32,
                           &mac, 0);
    if (result != FC_OK) {
        goto cleanup;
    }
    hmac_sha256_final(&mac, tag);
    if (!write_exact(output, tag, sizeof(tag))) {
        result = FC_ERR_IO;
        goto cleanup;
    }
    result = finish_output(&output, temp_path, output_path);

cleanup:
    cleanup_files(input, output, temp_path);
    secure_zero(keys, sizeof(keys));
    secure_zero(tag, sizeof(tag));
    secure_zero(&mac, sizeof(mac));
    return result;
}

fc_result fc_decrypt_file(const char *input_path, const char *output_path,
                          const uint8_t *password, size_t password_size)
{
    if (!input_path || !output_path || !password || password_size == 0) {
        return FC_ERR_ARGUMENT;
    }
    fc_result result = check_output(output_path);
    if (result != FC_OK) {
        return result;
    }

    FILE *input = NULL;
    FILE *output = NULL;
    char *temp_path = NULL;
    uint8_t header[FC_HEADER_SIZE] = {0};
    uint8_t keys[32 + FC_MAC_SIZE] = {0};
    uint8_t stored_tag[FC_MAC_SIZE] = {0};
    uint64_t input_size = 0;
    fc_info info;

    result = input_open(input_path, &input, &input_size);
    if (result != FC_OK) {
        goto cleanup;
    }
    result = read_header(input, input_size, header, &info);
    if (result != FC_OK) {
        goto cleanup;
    }
    size_t key_size = info.key_bits / 8;
    if (!pbkdf2_hmac_sha256(password, password_size, info.salt, sizeof(info.salt),
                            info.iterations, keys, key_size + FC_MAC_SIZE)) {
        result = FC_ERR_ARGUMENT;
        goto cleanup;
    }
    result = authenticate_payload(input, info.ciphertext_size, header,
                                  keys + key_size, stored_tag);
    if (result != FC_OK) {
        goto cleanup;
    }
    uint8_t current_header[FC_HEADER_SIZE];
    if (fseeko(input, 0, SEEK_SET) != 0 || !read_exact(input, current_header, sizeof(current_header))) {
        result = FC_ERR_IO;
        goto cleanup;
    }
    if (memcmp(header, current_header, sizeof(header)) != 0) {
        result = FC_ERR_AUTH;
        goto cleanup;
    }
    result = temp_open(output_path, &output, &temp_path);
    if (result != FC_OK) {
        goto cleanup;
    }

    result = decrypt_payload(input, output, info.ciphertext_size, &info,
                             keys, header, stored_tag);
    if (result != FC_OK) {
        goto cleanup;
    }

    struct stat status;
    if (fstat(fileno(input), &status) != 0 || status.st_size < 0 ||
        (uint64_t)status.st_size != input_size) {
        result = FC_ERR_IO;
        goto cleanup;
    }
    result = finish_output(&output, temp_path, output_path);

cleanup:
    cleanup_files(input, output, temp_path);
    secure_zero(keys, sizeof(keys));
    secure_zero(stored_tag, sizeof(stored_tag));
    return result;
}

fc_result fc_inspect_file(const char *input_path, fc_info *info)
{
    if (!input_path || !info) {
        return FC_ERR_ARGUMENT;
    }
    FILE *input = NULL;
    uint64_t size = 0;
    fc_result result = input_open(input_path, &input, &size);
    if (result != FC_OK) {
        return result;
    }
    uint8_t header[FC_HEADER_SIZE];
    result = read_header(input, size, header, info);
    fclose(input);
    return result;
}

const char *fc_result_string(fc_result result)
{
    switch (result) {
        case FC_OK: return "operation completed";
        case FC_ERR_ARGUMENT: return "invalid argument or unsafe parameter";
        case FC_ERR_IO: return "file or operating system error";
        case FC_ERR_FORMAT: return "invalid or unsupported encrypted file format";
        case FC_ERR_AUTH: return "authentication failed: wrong password or modified file";
        case FC_ERR_EXISTS: return "output file already exists";
        case FC_ERR_MEMORY: return "memory allocation failed";
        default: return "unknown error";
    }
}
