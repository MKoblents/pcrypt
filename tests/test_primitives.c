#include "pcrypt/aes.h"
#include "pcrypt/hmac.h"
#include "pcrypt/pbkdf2.h"
#include "pcrypt/sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "FAILED: %s at line %d\n", #condition, __LINE__); \
    exit(1); \
} } while (0)

static uint8_t digit(char value)
{
    if (value >= '0' && value <= '9') return (uint8_t)(value - '0');
    if (value >= 'a' && value <= 'f') return (uint8_t)(value - 'a' + 10);
    if (value >= 'A' && value <= 'F') return (uint8_t)(value - 'A' + 10);
    CHECK(0);
    return 0;
}

static void from_hex(const char *hex, uint8_t *out, size_t size)
{
    CHECK(strlen(hex) == size * 2);
    for (size_t i = 0; i < size; ++i) {
        out[i] = (uint8_t)((digit(hex[2 * i]) << 4) | digit(hex[2 * i + 1]));
    }
}

static void check_hex(const uint8_t *actual, size_t size, const char *hex)
{
    uint8_t *expected = malloc(size ? size : 1);
    CHECK(expected != NULL);
    from_hex(hex, expected, size);
    if (memcmp(actual, expected, size) != 0) {
        fprintf(stderr, "Expected: %s\nActual:   ", hex);
        for (size_t i = 0; i < size; ++i) {
            fprintf(stderr, "%02x", actual[i]);
        }
        fprintf(stderr, "\n");
        free(expected);
        exit(1);
    }
    free(expected);
}

static void test_aes_fips(void)
{
    const char *key_hex[] = {
        "000102030405060708090a0b0c0d0e0f",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    };
    const char *encrypted[] = {
        "69c4e0d86a7b0430d8cdb78070b4c55a",
        "8ea2b7ca516745bfeafc49904b496089"
    };
    uint8_t input[16];
    from_hex("00112233445566778899aabbccddeeff", input, 16);

    for (size_t i = 0; i < 2; ++i) {
        uint8_t key[32];
        uint8_t output[16];
        uint8_t recovered[16];
        size_t key_size = i == 0 ? 16 : 32;
        from_hex(key_hex[i], key, key_size);
        aes_ctx ctx;
        CHECK(aes_init(&ctx, key, key_size));
        aes_encrypt_block(&ctx, input, output);
        check_hex(output, 16, encrypted[i]);
        aes_decrypt_block(&ctx, output, recovered);
        CHECK(memcmp(recovered, input, 16) == 0);
        aes_decrypt_block(&ctx, output, output);
        CHECK(memcmp(output, input, 16) == 0);
    }
    aes_ctx ctx;
    CHECK(!aes_init(&ctx, input, 24));
}

static void test_aes_modes(void)
{
    const char *plain_hex =
        "6bc1bee22e409f96e93d7e117393172a"
        "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef"
        "f69f2445df4f9b17ad2b417be66c3710";
    const char *keys[] = {
        "2b7e151628aed2a6abf7158809cf4f3c",
        "603deb1015ca71be2b73aef0857d7781"
        "1f352c073b6108d72d9810a30914dff4"
    };
    const char *cbc_expected[] = {
        "7649abac8119b246cee98e9b12e9197d"
        "5086cb9b507219ee95db113a917678b2"
        "73bed6b8e3c1743b7116e69e22229516"
        "3ff1caa1681fac09120eca307586e1a7",
        "f58c4c04d6e5f1ba779eabfb5f7bfbd6"
        "9cfc4e967edb808d679f777bc6702c7d"
        "39f23369a9d9bacfa530e26304231461"
        "b2eb05e2c39be9fcda6c19078c6a9d1b"
    };
    const char *ctr_expected[] = {
        "874d6191b620e3261bef6864990db6ce"
        "9806f66b7970fdff8617187bb9fffdff"
        "5ae4df3edbd5d35e5b4f09020db03eab"
        "1e031dda2fbe03d1792170a0f3009cee",
        "601ec313775789a5b7a7f504bbf3d228"
        "f443e3ca4d62b59aca84e990cacaf5c5"
        "2b0930daa23de94ce87017ba2d84988d"
        "dfc9c58db67aada613c2dd08457941a6"
    };
    uint8_t plain[64];
    from_hex(plain_hex, plain, 64);

    for (size_t i = 0; i < 2; ++i) {
        size_t key_size = i == 0 ? 16 : 32;
        uint8_t key[32];
        uint8_t data[64];
        uint8_t iv[16];
        aes_ctx ctx;
        from_hex(keys[i], key, key_size);
        CHECK(aes_init(&ctx, key, key_size));

        memcpy(data, plain, sizeof(data));
        from_hex("000102030405060708090a0b0c0d0e0f", iv, 16);
        aes_cbc_encrypt_blocks(&ctx, iv, data, 4);
        check_hex(data, 64, cbc_expected[i]);
        from_hex("000102030405060708090a0b0c0d0e0f", iv, 16);
        aes_cbc_decrypt_blocks(&ctx, iv, data, 4);
        CHECK(memcmp(data, plain, 64) == 0);

        memcpy(data, plain, sizeof(data));
        from_hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", iv, 16);
        aes_ctr_ctx counter;
        CHECK(aes_ctr_init(&counter, key, key_size, iv));
        CHECK(aes_ctr_xor(&counter, data, 1));
        CHECK(aes_ctr_xor(&counter, data + 1, 11));
        CHECK(aes_ctr_xor(&counter, data + 12, 52));
        check_hex(data, 64, ctr_expected[i]);
        CHECK(aes_ctr_init(&counter, key, key_size, iv));
        CHECK(aes_ctr_xor(&counter, data, 64));
        CHECK(memcmp(data, plain, 64) == 0);
    }

    uint8_t key[16] = {0};
    uint8_t iv[16];
    uint8_t value[17] = {0};
    memset(iv, 0xff, sizeof(iv));
    aes_ctr_ctx counter;
    CHECK(aes_ctr_init(&counter, key, 16, iv));
    CHECK(aes_ctr_xor(&counter, value, 1));
    CHECK(aes_ctr_xor(&counter, value + 1, 15));
    CHECK(!aes_ctr_xor(&counter, value + 16, 1));
}

static void test_sha256(void)
{
    uint8_t output[32];
    sha256_digest("", 0, output);
    check_hex(output, 32, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    sha256_digest("abc", 3, output);
    check_hex(output, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    sha256_ctx state;
    sha256_init(&state);
    sha256_update(&state, "a", 1);
    sha256_update(&state, "b", 1);
    sha256_update(&state, "c", 1);
    sha256_final(&state, output);
    check_hex(output, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    uint8_t chunk[1000];
    memset(chunk, 'a', sizeof(chunk));
    sha256_init(&state);
    sha256_update(&state, chunk, 1);
    sha256_update(&state, NULL, 0);
    sha256_update(&state, chunk, 9);
    sha256_update(&state, chunk, 990);
    for (size_t i = 1; i < 1000; ++i) {
        sha256_update(&state, chunk, sizeof(chunk));
    }
    sha256_final(&state, output);
    check_hex(output, 32, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

static void test_hmac(void)
{
    uint8_t output[32];
    uint8_t key[20];
    memset(key, 0x0b, sizeof(key));
    hmac_sha256(key, sizeof(key), "Hi There", 8, output);
    check_hex(output, 32, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");

    hmac_sha256_ctx state;
    hmac_sha256_init(&state, (const uint8_t *)"Jefe", 4);
    hmac_sha256_update(&state, "what do ya want", 15);
    hmac_sha256_update(&state, " for nothing?", 13);
    hmac_sha256_final(&state, output);
    check_hex(output, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
}

static void test_pbkdf2(void)
{
    uint8_t output[64];
    const uint8_t *password = (const uint8_t *)"password";
    const uint8_t *salt = (const uint8_t *)"salt";
    CHECK(pbkdf2_hmac_sha256(password, 8, salt, 4, 1, output, 32));
    check_hex(output, 32, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
    CHECK(pbkdf2_hmac_sha256(password, 8, salt, 4, 2, output, 32));
    check_hex(output, 32, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43");
    CHECK(pbkdf2_hmac_sha256(password, 8, salt, 4, 4096, output, 32));
    check_hex(output, 32, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a");
    CHECK(pbkdf2_hmac_sha256((const uint8_t *)"passwd", 6,
                             (const uint8_t *)"salt", 4, 1, output, 64));
    check_hex(output, 64,
        "55ac046e56e3089fec1691c22544b605"
        "f94185216dde0465e68b9d57c20dacbc"
        "49ca9cccf179b645991664b39d77ef31"
        "7c71b845b1e30bd509112041d3a19783");
    CHECK(!pbkdf2_hmac_sha256(password, 8, salt, 4, 0, output, 32));
    CHECK(pbkdf2_hmac_sha256(password, 8, salt, 4, 1, output, 0));
}

int main(void)
{
    test_aes_fips();
    puts("AES FIPS 197: OK");
    test_aes_modes();
    puts("AES CBC/CTR NIST SP 800-38A: OK");
    test_sha256();
    puts("SHA-256 NIST FIPS 180-4: OK");
    test_hmac();
    puts("HMAC-SHA256 RFC 4231: OK");
    test_pbkdf2();
    puts("PBKDF2-HMAC-SHA256: OK");
    return 0;
}
