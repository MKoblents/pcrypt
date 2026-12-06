#include "pcrypt/sha256.h"
#include "pcrypt/secure.h"

#include <string.h>

static const uint32_t constants[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static uint32_t rotate_right(uint32_t value, unsigned distance)
{
    return (value >> distance) | (value << (32U - distance));
}

static uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void write_be32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

static void transform(sha256_ctx *ctx, const uint8_t block[64], uint32_t schedule[64])
{
    for (size_t i = 0; i < 16; ++i) {
        schedule[i] = read_be32(block + 4 * i);
    }
    for (size_t i = 16; i < 64; ++i) {
        uint32_t a = schedule[i - 15];
        uint32_t b = schedule[i - 2];
        uint32_t s0 = rotate_right(a, 7) ^ rotate_right(a, 18) ^ (a >> 3);
        uint32_t s1 = rotate_right(b, 17) ^ rotate_right(b, 19) ^ (b >> 10);
        schedule[i] = schedule[i - 16] + s0 + schedule[i - 7] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (size_t i = 0; i < 64; ++i) {
        uint32_t s1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
        uint32_t choose = (e & f) ^ (~e & g);
        uint32_t t1 = h + s1 + choose + constants[i] + schedule[i];
        uint32_t s0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + majority;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void transform_blocks(sha256_ctx *ctx, const uint8_t *input, size_t blocks)
{
    uint32_t schedule[64];
    for (size_t i = 0; i < blocks; ++i) {
        transform(ctx, input + i * sizeof(ctx->buffer), schedule);
    }
    secure_zero(schedule, sizeof(schedule));
}

void sha256_init(sha256_ctx *ctx)
{
    static const uint32_t initial_state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    memcpy(ctx->state, initial_state, sizeof(initial_state));
    ctx->total_size = 0;
    ctx->used = 0;
    memset(ctx->buffer, 0, sizeof(ctx->buffer));
}

void sha256_update(sha256_ctx *ctx, const void *data, size_t size)
{
    const uint8_t *input = (const uint8_t *)data;
    ctx->total_size += (uint64_t)size;

    if (ctx->used != 0 && size != 0) {
        size_t available = sizeof(ctx->buffer) - ctx->used;
        size_t count = size < available ? size : available;
        memcpy(ctx->buffer + ctx->used, input, count);
        ctx->used += count;
        input += count;
        size -= count;
        if (ctx->used == sizeof(ctx->buffer)) {
            transform_blocks(ctx, ctx->buffer, 1);
            ctx->used = 0;
        }
    }

    size_t blocks = size / sizeof(ctx->buffer);
    if (blocks != 0) {
        size_t count = blocks * sizeof(ctx->buffer);
        transform_blocks(ctx, input, blocks);
        input += count;
        size -= count;
    }

    if (size != 0) {
        memcpy(ctx->buffer, input, size);
        ctx->used = size;
    }
}

void sha256_final(sha256_ctx *ctx, uint8_t digest[32])
{
    uint64_t length_bits = ctx->total_size * 8U;
    ctx->buffer[ctx->used++] = 0x80;

    if (ctx->used > 56) {
        memset(ctx->buffer + ctx->used, 0, 64 - ctx->used);
        transform_blocks(ctx, ctx->buffer, 1);
        ctx->used = 0;
    }

    memset(ctx->buffer + ctx->used, 0, 56 - ctx->used);
    for (size_t i = 0; i < 8; ++i) {
        ctx->buffer[56 + i] = (uint8_t)(length_bits >> (56 - 8 * i));
    }
    transform_blocks(ctx, ctx->buffer, 1);

    for (size_t i = 0; i < 8; ++i) {
        write_be32(digest + 4 * i, ctx->state[i]);
    }
    secure_zero(ctx, sizeof(*ctx));
}

void sha256_digest(const void *data, size_t size, uint8_t digest[32])
{
    sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, size);
    sha256_final(&ctx, digest);
}
