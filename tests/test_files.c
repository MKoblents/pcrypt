#include "pcrypt/filecrypt.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "FAILED: %s at line %d\n", #condition, __LINE__); \
    exit(1); \
} } while (0)

static uint8_t password[] = "test-password-with-spaces";
static char directory[] = "/tmp/pcrypt-test-XXXXXX";
static char source[512];
static char encrypted[512];
static char decrypted[512];
static char changed[512];

static void write_fixture(const char *path, size_t size)
{
    FILE *output = fopen(path, "wb");
    CHECK(output != NULL);
    uint8_t buffer[8192];
    uint32_t state = 0xabc12345U;
    while (size > 0) {
        size_t count = size < sizeof(buffer) ? size : sizeof(buffer);
        for (size_t i = 0; i < count; ++i) {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            buffer[i] = (uint8_t)state;
        }
        CHECK(fwrite(buffer, 1, count, output) == count);
        size -= count;
    }
    CHECK(fclose(output) == 0);
}

static uint64_t file_length(const char *path)
{
    struct stat status;
    CHECK(stat(path, &status) == 0);
    return (uint64_t)status.st_size;
}

static int files_equal(const char *first, const char *second)
{
    FILE *left = fopen(first, "rb");
    FILE *right = fopen(second, "rb");
    CHECK(left != NULL && right != NULL);
    uint8_t a[8192];
    uint8_t b[8192];
    int equal = 1;
    for (;;) {
        size_t count_a = fread(a, 1, sizeof(a), left);
        size_t count_b = fread(b, 1, sizeof(b), right);
        if (count_a != count_b || memcmp(a, b, count_a) != 0) {
            equal = 0;
            break;
        }
        if (count_a == 0) {
            break;
        }
    }
    fclose(left);
    fclose(right);
    return equal;
}

static int exists(const char *path)
{
    return access(path, F_OK) == 0;
}

static void remove_if_present(const char *path)
{
    if (unlink(path) != 0) {
        CHECK(errno == ENOENT);
    }
}

static void copy_changed(uint64_t offset, int truncate_file)
{
    FILE *input = fopen(encrypted, "rb");
    FILE *output = fopen(changed, "wb");
    CHECK(input && output);
    uint64_t limit = file_length(encrypted);
    if (truncate_file) {
        CHECK(limit > 0);
        --limit;
    }
    for (uint64_t i = 0; i < limit; ++i) {
        int byte = fgetc(input);
        CHECK(byte != EOF);
        if (i == offset) {
            byte ^= 0x01;
        }
        CHECK(fputc(byte, output) != EOF);
    }
    CHECK(fclose(input) == 0);
    CHECK(fclose(output) == 0);
}

static void run_case(size_t size, fc_mode mode, unsigned bits)
{
    remove_if_present(source);
    remove_if_present(encrypted);
    remove_if_present(decrypted);
    write_fixture(source, size);

    fc_options options = {mode, bits, FC_MIN_ITERATIONS};
    CHECK(fc_encrypt_file(source, encrypted, password, sizeof(password) - 1, &options) == FC_OK);
    fc_info info;
    CHECK(fc_inspect_file(encrypted, &info) == FC_OK);
    CHECK(info.key_bits == bits && info.mode == mode);
    CHECK(info.iterations == FC_MIN_ITERATIONS);
    uint64_t expected = mode == FC_CBC ? ((uint64_t)size / 16 + 1) * 16 : size;
    CHECK(info.ciphertext_size == expected);
    CHECK(file_length(encrypted) == FC_HEADER_SIZE + expected + FC_MAC_SIZE);
    CHECK(fc_decrypt_file(encrypted, decrypted, password, sizeof(password) - 1) == FC_OK);
    CHECK(files_equal(source, decrypted));

    CHECK(fc_decrypt_file(encrypted, decrypted, password, sizeof(password) - 1) == FC_ERR_EXISTS);
    CHECK(fc_encrypt_file(source, encrypted, password, sizeof(password) - 1, &options) == FC_ERR_EXISTS);
}

static void test_failures(void)
{
    remove_if_present(source);
    remove_if_present(encrypted);
    remove_if_present(decrypted);
    remove_if_present(changed);
    write_fixture(source, 4097);
    fc_options options = {FC_CBC, 256, FC_MIN_ITERATIONS};
    CHECK(fc_encrypt_file(source, encrypted, password, sizeof(password) - 1, &options) == FC_OK);

    const uint8_t incorrect[] = "an-incorrect-password";
    CHECK(fc_decrypt_file(encrypted, decrypted, incorrect, sizeof(incorrect) - 1) == FC_ERR_AUTH);
    CHECK(!exists(decrypted));

    const uint64_t positions[] = {0, 16, 34, 48, 56, 72, 4097 + FC_HEADER_SIZE + 16};
    for (size_t i = 0; i < sizeof(positions) / sizeof(positions[0]); ++i) {
        remove_if_present(changed);
        copy_changed(positions[i], 0);
        fc_result result = fc_decrypt_file(changed, decrypted, password, sizeof(password) - 1);
        CHECK(result == FC_ERR_AUTH || result == FC_ERR_FORMAT);
        CHECK(!exists(decrypted));
    }

    remove_if_present(changed);
    copy_changed(0, 1);
    CHECK(fc_decrypt_file(changed, decrypted, password, sizeof(password) - 1) == FC_ERR_FORMAT);
    CHECK(!exists(decrypted));

    remove_if_present(decrypted);
    write_fixture(decrypted, 13);
    CHECK(fc_decrypt_file(encrypted, decrypted, password, sizeof(password) - 1) == FC_ERR_EXISTS);
    CHECK(file_length(decrypted) == 13);

    fc_options invalid = {FC_CBC, 192, FC_MIN_ITERATIONS};
    remove_if_present(changed);
    CHECK(fc_encrypt_file(source, changed, password, sizeof(password) - 1, &invalid) == FC_ERR_ARGUMENT);
    CHECK(!exists(changed));
    invalid = (fc_options){FC_CTR, 128, 1};
    CHECK(fc_encrypt_file(source, changed, password, sizeof(password) - 1, &invalid) == FC_ERR_ARGUMENT);
    CHECK(!exists(changed));
    CHECK(fc_encrypt_file(source, changed, password, 0, &options) == FC_ERR_ARGUMENT);
}

static void test_nonregular_input(void)
{
    remove_if_present(changed);
    remove_if_present(decrypted);
    CHECK(mkfifo(changed, 0600) == 0);

    fc_info info;
    fc_options options = fc_default_options();
    alarm(3);
    CHECK(fc_inspect_file(changed, &info) == FC_ERR_IO);
    CHECK(fc_encrypt_file(changed, decrypted, password, sizeof(password) - 1, &options) == FC_ERR_IO);
    CHECK(fc_decrypt_file(changed, decrypted, password, sizeof(password) - 1) == FC_ERR_IO);
    alarm(0);
    CHECK(!exists(decrypted));
}

int main(void)
{
    CHECK(mkdtemp(directory) != NULL);
    CHECK(snprintf(source, sizeof(source), "%s/source with spaces.bin", directory) > 0);
    CHECK(snprintf(encrypted, sizeof(encrypted), "%s/encrypted.pcr", directory) > 0);
    CHECK(snprintf(decrypted, sizeof(decrypted), "%s/decrypted.bin", directory) > 0);
    CHECK(snprintf(changed, sizeof(changed), "%s/changed.pcr", directory) > 0);

    const size_t sizes[] = {0, 1, 15, 16, 17, 63, 64, 65, 4095, 4096, 4097, 65535, 65536, 65537};
    for (int mode = FC_CBC; mode <= FC_CTR; ++mode) {
        for (unsigned bits = 128; bits <= 256; bits += 128) {
            for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
                run_case(sizes[i], (fc_mode)mode, bits);
            }
            printf("AES-%u-%s boundary cases: OK\n", bits, mode == FC_CBC ? "CBC" : "CTR");
        }
    }

    run_case(12U * 1024U * 1024U + 7U, FC_CTR, 256);
    puts("Large file (12 MiB, CTR): OK");
    run_case(8U * 1024U * 1024U + 3U, FC_CBC, 128);
    puts("Large file (8 MiB, CBC): OK");
    test_failures();
    puts("Wrong password, corrupted header/data/tag, truncation, no overwrite: OK");
    test_nonregular_input();
    puts("FIFO rejected without waiting for a writer: OK");

    remove_if_present(source);
    remove_if_present(encrypted);
    remove_if_present(decrypted);
    remove_if_present(changed);
    CHECK(rmdir(directory) == 0);
    return 0;
}
