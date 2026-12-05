/***********************************************************************
 * Copyright (c) 2014 Pieter Wuille                                    *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_HASH_IMPL_H
#define SECP384K1_HASH_IMPL_H

#include "hash.h"
#include "util.h"

#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define Ch(x,y,z) ((z) ^ ((x) & ((y) ^ (z))))
#define Maj(x,y,z) (((x) & (y)) | ((z) & ((x) | (y))))
#define Sigma0(x) (((x) >> 28 | (x) << 36) ^ ((x) >> 34 | (x) << 30) ^ ((x) >> 39 | (x) << 25))
#define Sigma1(x) (((x) >> 14 | (x) << 50) ^ ((x) >> 18 | (x) << 46) ^ ((x) >> 41 | (x) << 23))
#define sigma0(x) (((x) >> 1 | (x) << 63) ^ ((x) >> 8 | (x) << 56) ^ ((x) >> 7))
#define sigma1(x) (((x) >> 19 | (x) << 45) ^ ((x) >> 61 | (x) << 3) ^ ((x) >> 6))

#define Round(a,b,c,d,e,f,g,h,k,w) do { \
    uint64_t t1 = (h) + Sigma1(e) + Ch((e), (f), (g)) + (k) + (w); \
    uint64_t t2 = Sigma0(a) + Maj((a), (b), (c)); \
    (d) += t1; \
    (h) = t1 + t2; \
} while(0)

static void secp384k1_sha384_initialize(secp384k1_sha384 *hash) {
    hash->s[0] = (uint64_t)0xcbbb9d5dc1059ed8ULL;
    hash->s[1] = (uint64_t)0x629a292a367cd507ULL;
    hash->s[2] = (uint64_t)0x9159015a3070dd17ULL;
    hash->s[3] = (uint64_t)0x152fecd8f70e5939ULL;
    hash->s[4] = (uint64_t)0x67332667ffc00b31ULL;
    hash->s[5] = (uint64_t)0x8eb44a8768581511ULL;
    hash->s[6] = (uint64_t)0xdb0c2e0d64f98fa7ULL;
    hash->s[7] = (uint64_t)0x47b5481dbefa4fa4ULL;
    hash->bytes = 0;
}

static void secp384k1_sha384_initialize_midstate(secp384k1_sha384 *hash, uint64_t bytes, const uint64_t state[8]) {
    VERIFY_CHECK((bytes & 0x7F) == 0);
    VERIFY_CHECK(state != NULL);
    memcpy(hash->s, state, sizeof(hash->s));
    hash->bytes = bytes;
}

static void secp384k1_sha384_initialize_prefix96(secp384k1_sha384 *hash, const unsigned char prefix96[96]) {
    VERIFY_CHECK(prefix96 != NULL);
    secp384k1_sha384_initialize(hash);
    memcpy(hash->buf, prefix96, 96);
    hash->bytes = 96;
}

/** Perform one SHA-384 transformation, processing 16 big endian 64-bit words. */
static void secp384k1_sha384_transform_impl(uint64_t* s, const unsigned char* buf) {
    uint64_t a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
    uint64_t w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15;

    Round(a, b, c, d, e, f, g, h, (uint64_t)0x428a2f98d728ae22ULL,  w0 = secp384k1_read_be64(&buf[0]));
    Round(h, a, b, c, d, e, f, g, (uint64_t)0x7137449123ef65cdULL,  w1 = secp384k1_read_be64(&buf[8]));
    Round(g, h, a, b, c, d, e, f, (uint64_t)0xb5c0fbcfec4d3b2fULL,  w2 = secp384k1_read_be64(&buf[16]));
    Round(f, g, h, a, b, c, d, e, (uint64_t)0xe9b5dba58189dbbcULL,  w3 = secp384k1_read_be64(&buf[24]));
    Round(e, f, g, h, a, b, c, d, (uint64_t)0x3956c25bf348b538ULL,  w4 = secp384k1_read_be64(&buf[32]));
    Round(d, e, f, g, h, a, b, c, (uint64_t)0x59f111f1b605d019ULL,  w5 = secp384k1_read_be64(&buf[40]));
    Round(c, d, e, f, g, h, a, b, (uint64_t)0x923f82a4af194f9bULL,  w6 = secp384k1_read_be64(&buf[48]));
    Round(b, c, d, e, f, g, h, a, (uint64_t)0xab1c5ed5da6d8118ULL,  w7 = secp384k1_read_be64(&buf[56]));
    Round(a, b, c, d, e, f, g, h, (uint64_t)0xd807aa98a3030242ULL,  w8 = secp384k1_read_be64(&buf[64]));
    Round(h, a, b, c, d, e, f, g, (uint64_t)0x12835b0145706fbeULL,  w9 = secp384k1_read_be64(&buf[72]));
    Round(g, h, a, b, c, d, e, f, (uint64_t)0x243185be4ee4b28cULL, w10 = secp384k1_read_be64(&buf[80]));
    Round(f, g, h, a, b, c, d, e, (uint64_t)0x550c7dc3d5ffb4e2ULL, w11 = secp384k1_read_be64(&buf[88]));
    Round(e, f, g, h, a, b, c, d, (uint64_t)0x72be5d74f27b896fULL, w12 = secp384k1_read_be64(&buf[96]));
    Round(d, e, f, g, h, a, b, c, (uint64_t)0x80deb1fe3b1696b1ULL, w13 = secp384k1_read_be64(&buf[104]));
    Round(c, d, e, f, g, h, a, b, (uint64_t)0x9bdc06a725c71235ULL, w14 = secp384k1_read_be64(&buf[112]));
    Round(b, c, d, e, f, g, h, a, (uint64_t)0xc19bf174cf692694ULL, w15 = secp384k1_read_be64(&buf[120]));

    Round(a, b, c, d, e, f, g, h, (uint64_t)0xe49b69c19ef14ad2ULL, w0 += sigma1(w14) + w9 + sigma0(w1));
    Round(h, a, b, c, d, e, f, g, (uint64_t)0xefbe4786384f25e3ULL, w1 += sigma1(w15) + w10 + sigma0(w2));
    Round(g, h, a, b, c, d, e, f, (uint64_t)0x0fc19dc68b8cd5b5ULL, w2 += sigma1(w0) + w11 + sigma0(w3));
    Round(f, g, h, a, b, c, d, e, (uint64_t)0x240ca1cc77ac9c65ULL, w3 += sigma1(w1) + w12 + sigma0(w4));
    Round(e, f, g, h, a, b, c, d, (uint64_t)0x2de92c6f592b0275ULL, w4 += sigma1(w2) + w13 + sigma0(w5));
    Round(d, e, f, g, h, a, b, c, (uint64_t)0x4a7484aa6ea6e483ULL, w5 += sigma1(w3) + w14 + sigma0(w6));
    Round(c, d, e, f, g, h, a, b, (uint64_t)0x5cb0a9dcbd41fbd4ULL, w6 += sigma1(w4) + w15 + sigma0(w7));
    Round(b, c, d, e, f, g, h, a, (uint64_t)0x76f988da831153b5ULL, w7 += sigma1(w5) + w0 + sigma0(w8));
    Round(a, b, c, d, e, f, g, h, (uint64_t)0x983e5152ee66dfabULL, w8 += sigma1(w6) + w1 + sigma0(w9));
    Round(h, a, b, c, d, e, f, g, (uint64_t)0xa831c66d2db43210ULL, w9 += sigma1(w7) + w2 + sigma0(w10));
    Round(g, h, a, b, c, d, e, f, (uint64_t)0xb00327c898fb213fULL, w10 += sigma1(w8) + w3 + sigma0(w11));
    Round(f, g, h, a, b, c, d, e, (uint64_t)0xbf597fc7beef0ee4ULL, w11 += sigma1(w9) + w4 + sigma0(w12));
    Round(e, f, g, h, a, b, c, d, (uint64_t)0xc6e00bf33da88fc2ULL, w12 += sigma1(w10) + w5 + sigma0(w13));
    Round(d, e, f, g, h, a, b, c, (uint64_t)0xd5a79147930aa725ULL, w13 += sigma1(w11) + w6 + sigma0(w14));
    Round(c, d, e, f, g, h, a, b, (uint64_t)0x06ca6351e003826fULL, w14 += sigma1(w12) + w7 + sigma0(w15));
    Round(b, c, d, e, f, g, h, a, (uint64_t)0x142929670a0e6e70ULL, w15 += sigma1(w13) + w8 + sigma0(w0));

    Round(a, b, c, d, e, f, g, h, (uint64_t)0x27b70a8546d22ffcULL, w0 += sigma1(w14) + w9 + sigma0(w1));
    Round(h, a, b, c, d, e, f, g, (uint64_t)0x2e1b21385c26c926ULL, w1 += sigma1(w15) + w10 + sigma0(w2));
    Round(g, h, a, b, c, d, e, f, (uint64_t)0x4d2c6dfc5ac42aedULL, w2 += sigma1(w0) + w11 + sigma0(w3));
    Round(f, g, h, a, b, c, d, e, (uint64_t)0x53380d139d95b3dfULL, w3 += sigma1(w1) + w12 + sigma0(w4));
    Round(e, f, g, h, a, b, c, d, (uint64_t)0x650a73548baf63deULL, w4 += sigma1(w2) + w13 + sigma0(w5));
    Round(d, e, f, g, h, a, b, c, (uint64_t)0x766a0abb3c77b2a8ULL, w5 += sigma1(w3) + w14 + sigma0(w6));
    Round(c, d, e, f, g, h, a, b, (uint64_t)0x81c2c92e47edaee6ULL, w6 += sigma1(w4) + w15 + sigma0(w7));
    Round(b, c, d, e, f, g, h, a, (uint64_t)0x92722c851482353bULL, w7 += sigma1(w5) + w0 + sigma0(w8));
    Round(a, b, c, d, e, f, g, h, (uint64_t)0xa2bfe8a14cf10364ULL, w8 += sigma1(w6) + w1 + sigma0(w9));
    Round(h, a, b, c, d, e, f, g, (uint64_t)0xa81a664bbc423001ULL, w9 += sigma1(w7) + w2 + sigma0(w10));
    Round(g, h, a, b, c, d, e, f, (uint64_t)0xc24b8b70d0f89791ULL, w10 += sigma1(w8) + w3 + sigma0(w11));
    Round(f, g, h, a, b, c, d, e, (uint64_t)0xc76c51a30654be30ULL, w11 += sigma1(w9) + w4 + sigma0(w12));
    Round(e, f, g, h, a, b, c, d, (uint64_t)0xd192e819d6ef5218ULL, w12 += sigma1(w10) + w5 + sigma0(w13));
    Round(d, e, f, g, h, a, b, c, (uint64_t)0xd69906245565a910ULL, w13 += sigma1(w11) + w6 + sigma0(w14));
    Round(c, d, e, f, g, h, a, b, (uint64_t)0xf40e35855771202aULL, w14 += sigma1(w12) + w7 + sigma0(w15));
    Round(b, c, d, e, f, g, h, a, (uint64_t)0x106aa07032bbd1b8ULL, w15 += sigma1(w13) + w8 + sigma0(w0));

    Round(a, b, c, d, e, f, g, h, (uint64_t)0x19a4c116b8d2d0c8ULL, w0 += sigma1(w14) + w9 + sigma0(w1));
    Round(h, a, b, c, d, e, f, g, (uint64_t)0x1e376c085141ab53ULL, w1 += sigma1(w15) + w10 + sigma0(w2));
    Round(g, h, a, b, c, d, e, f, (uint64_t)0x2748774cdf8eeb99ULL, w2 += sigma1(w0) + w11 + sigma0(w3));
    Round(f, g, h, a, b, c, d, e, (uint64_t)0x34b0bcb5e19b48a8ULL, w3 += sigma1(w1) + w12 + sigma0(w4));
    Round(e, f, g, h, a, b, c, d, (uint64_t)0x391c0cb3c5c95a63ULL, w4 += sigma1(w2) + w13 + sigma0(w5));
    Round(d, e, f, g, h, a, b, c, (uint64_t)0x4ed8aa4ae3418acbULL, w5 += sigma1(w3) + w14 + sigma0(w6));
    Round(c, d, e, f, g, h, a, b, (uint64_t)0x5b9cca4f7763e373ULL, w6 += sigma1(w4) + w15 + sigma0(w7));
    Round(b, c, d, e, f, g, h, a, (uint64_t)0x682e6ff3d6b2b8a3ULL, w7 += sigma1(w5) + w0 + sigma0(w8));
    Round(a, b, c, d, e, f, g, h, (uint64_t)0x748f82ee5defb2fcULL, w8 += sigma1(w6) + w1 + sigma0(w9));
    Round(h, a, b, c, d, e, f, g, (uint64_t)0x78a5636f43172f60ULL, w9 += sigma1(w7) + w2 + sigma0(w10));
    Round(g, h, a, b, c, d, e, f, (uint64_t)0x84c87814a1f0ab72ULL, w10 += sigma1(w8) + w3 + sigma0(w11));
    Round(f, g, h, a, b, c, d, e, (uint64_t)0x8cc702081a6439ecULL, w11 += sigma1(w9) + w4 + sigma0(w12));
    Round(e, f, g, h, a, b, c, d, (uint64_t)0x90befffa23631e28ULL, w12 += sigma1(w10) + w5 + sigma0(w13));
    Round(d, e, f, g, h, a, b, c, (uint64_t)0xa4506cebde82bde9ULL, w13 += sigma1(w11) + w6 + sigma0(w14));
    Round(c, d, e, f, g, h, a, b, (uint64_t)0xbef9a3f7b2c67915ULL, w14 += sigma1(w12) + w7 + sigma0(w15));
    Round(b, c, d, e, f, g, h, a, (uint64_t)0xc67178f2e372532bULL, w15 += sigma1(w13) + w8 + sigma0(w0));

    Round(a, b, c, d, e, f, g, h, (uint64_t)0xca273eceea26619cULL, w0 += sigma1(w14) + w9 + sigma0(w1));
    Round(h, a, b, c, d, e, f, g, (uint64_t)0xd186b8c721c0c207ULL, w1 += sigma1(w15) + w10 + sigma0(w2));
    Round(g, h, a, b, c, d, e, f, (uint64_t)0xeada7dd6cde0eb1eULL, w2 += sigma1(w0) + w11 + sigma0(w3));
    Round(f, g, h, a, b, c, d, e, (uint64_t)0xf57d4f7fee6ed178ULL, w3 += sigma1(w1) + w12 + sigma0(w4));
    Round(e, f, g, h, a, b, c, d, (uint64_t)0x06f067aa72176fbaULL, w4 += sigma1(w2) + w13 + sigma0(w5));
    Round(d, e, f, g, h, a, b, c, (uint64_t)0x0a637dc5a2c898a6ULL, w5 += sigma1(w3) + w14 + sigma0(w6));
    Round(c, d, e, f, g, h, a, b, (uint64_t)0x113f9804bef90daeULL, w6 += sigma1(w4) + w15 + sigma0(w7));
    Round(b, c, d, e, f, g, h, a, (uint64_t)0x1b710b35131c471bULL, w7 += sigma1(w5) + w0 + sigma0(w8));
    Round(a, b, c, d, e, f, g, h, (uint64_t)0x28db77f523047d84ULL, w8 += sigma1(w6) + w1 + sigma0(w9));
    Round(h, a, b, c, d, e, f, g, (uint64_t)0x32caab7b40c72493ULL, w9 += sigma1(w7) + w2 + sigma0(w10));
    Round(g, h, a, b, c, d, e, f, (uint64_t)0x3c9ebe0a15c9bebcULL, w10 += sigma1(w8) + w3 + sigma0(w11));
    Round(f, g, h, a, b, c, d, e, (uint64_t)0x431d67c49c100d4cULL, w11 += sigma1(w9) + w4 + sigma0(w12));
    Round(e, f, g, h, a, b, c, d, (uint64_t)0x4cc5d4becb3e42b6ULL, w12 += sigma1(w10) + w5 + sigma0(w13));
    Round(d, e, f, g, h, a, b, c, (uint64_t)0x597f299cfc657e2aULL, w13 += sigma1(w11) + w6 + sigma0(w14));
    Round(c, d, e, f, g, h, a, b, (uint64_t)0x5fcb6fab3ad6faecULL, w14 + sigma1(w12) + w7 + sigma0(w15));
    Round(b, c, d, e, f, g, h, a, (uint64_t)0x6c44198c4a475817ULL, w15 + sigma1(w13) + w8 + sigma0(w0));

    s[0] += a;
    s[1] += b;
    s[2] += c;
    s[3] += d;
    s[4] += e;
    s[5] += f;
    s[6] += g;
    s[7] += h;
}

static void secp384k1_sha384_transform(uint64_t *state, const unsigned char *blocks128, size_t n_blocks) {
    while (n_blocks--) {
        secp384k1_sha384_transform_impl(state, blocks128);
        blocks128 += 128;
    }
}

/* Perform a smoke test on a supplied SHA384 compression function. */
static int secp384k1_sha384_smoke_test(const secp384k1_sha384_compression_function fn_compression) {
    secp384k1_hash_ctx ctx;
    secp384k1_sha384 sha_msg, sha_accum;
    unsigned char out[48];
    size_t i, j;

    /* SHA384 works on 128 byte blocks, secp384k1_sha384_write gives as many blocks
     * at once to compression, so the count is what varies here. A SIMD implementation
     * typically hashes two, four or eight at a time, then any left over one by one.
     * These lengths cover every number from 1 to 9, which includes counts that
     * divide evenly and counts leaving one, two or three over. */
    static const size_t msg_lens[] = {
        0, 1, 56,                /* Shorter than a block, so padding makes up the rest */
        111, 112,                /* Final 0x80 and 16 byte length fit in the last block, and don't */
        128, 256, 384, 512, 640, /* 1 to 5 blocks */
        768, 896, 1024, 1152     /* 6 to 9 blocks */
    };
    unsigned char msg[1280]; /* Longest message, plus 128 for the shifted start */

    /* Accumulated digest of every message, hashed with the built-in secp384k1_sha384_transform.
     * Note: To regenerate set 'ctx.fn_sha384_compression = secp384k1_sha384_transform' below
     * and print the sha_accum digest. */
    static const unsigned char accum_expected[48] = {
        0xC8, 0xA8, 0x81, 0x72, 0xFE, 0xA8, 0x4D, 0xB0,
        0xB1, 0xDC, 0xF3, 0xEA, 0xE0, 0x9D, 0x0B, 0x85,
        0xDD, 0x7F, 0xA1, 0xEB, 0x27, 0x26, 0x96, 0x8A,
        0xD1, 0x2F, 0x4F, 0xAF, 0xB4, 0xD0, 0x08, 0x05,
        0xF7, 0x79, 0x2A, 0x46, 0x1D, 0x0C, 0x47, 0x8B,
        0xA8, 0x6D, 0x60, 0x2F, 0x53, 0xF3, 0x28, 0xA1,
    };
    /* The purpose of this VERIFY_CHECK is to make anyone aware that they
     * should also change the size of msg when changing the length of the
     * longest message. */
    VERIFY_CHECK(msg_lens[ARRAY_SIZE(msg_lens) - 1] == 1152);

    VERIFY_CHECK(fn_compression != NULL);
    secp384k1_hash_ctx_init(&ctx);
    ctx.fn_sha384_compression = fn_compression;
    secp384k1_sha384_initialize(&sha_accum);

    /* No two blocks of a message are equal, so a function that doesn't advance the block
     * pointer gives a different digest. 251 is prime, so its repeats only line up with
     * block starts every 251 blocks; wrapping at 256 would do so every 2. */
    for (i = 0; i < sizeof(msg); i++) {
        msg[i] = (unsigned char)(i % 251);
    }

    /* Each round starts one byte further along to check different alignments,
     * secp384k1_sha384_write invokes compression directly on input >= 128 bytes */
    for (i = 0; i < 128; i++) {
        unsigned char *m = msg + i;
        m[0] ^= 0xff; /* Changes the first byte, so every state after it changes too */
        for (j = 0; j < ARRAY_SIZE(msg_lens); j++) {
            secp384k1_sha384_initialize(&sha_msg);
            secp384k1_sha384_write(&ctx, &sha_msg, m, msg_lens[j]);
            secp384k1_sha384_finalize(&ctx, &sha_msg, out);
            secp384k1_sha384_write(&ctx, &sha_accum, out, 48);
        }
        m[0] ^= 0xff; /* Reset first byte */
    }

    /* Compare against pre-computed accumulated digest */
    secp384k1_sha384_finalize(&ctx, &sha_accum, out);
    return memcmp(accum_expected, out, 48) == 0;
}

static void secp384k1_hash_ctx_init(secp384k1_hash_ctx *hash_ctx) {
    VERIFY_CHECK(hash_ctx != NULL);
    hash_ctx->fn_sha384_compression = secp384k1_sha384_transform;
}

static void secp384k1_sha384_write(const secp384k1_hash_ctx *hash_ctx, secp384k1_sha384 *hash, const unsigned char *data, size_t len) {
    size_t chunk_len;
    size_t bufsize = hash->bytes & 0x7F;
    hash->bytes += len;
    VERIFY_CHECK(hash->bytes >= len);
    VERIFY_CHECK(hash_ctx != NULL);
    VERIFY_CHECK(hash_ctx->fn_sha384_compression != NULL);

    /* If we exceed the 128-byte block size with this input, process it and wipe the buffer */
    chunk_len = 128 - bufsize;
    if (bufsize && len >= chunk_len) {
        memcpy(hash->buf + bufsize, data, chunk_len);
        data += chunk_len;
        len -= chunk_len;
        hash_ctx->fn_sha384_compression(hash->s, hash->buf, 1);
        bufsize = 0;
    }

    /* If we still have data to process, invoke compression directly on the input */
    if (len >= 128) {
        const size_t n_blocks = len / 128;
        const size_t advance = n_blocks * 128;
        hash_ctx->fn_sha384_compression(hash->s, data, n_blocks);
        data += advance;
        len -= advance;
    }

    /* Fill the buffer with what remains */
    if (len) {
        memcpy(hash->buf + bufsize, data, len);
    }
}

static void secp384k1_sha384_finalize(const secp384k1_hash_ctx *hash_ctx, secp384k1_sha384 *hash, unsigned char *out48) {
    static const unsigned char pad[128] = {0x80};
    unsigned char sizedesc[16];
    int i;
    secp384k1_write_be32(&sizedesc[0], 0);
    secp384k1_write_be32(&sizedesc[4], (uint32_t)(hash->bytes >> 61));
    secp384k1_write_be64(&sizedesc[8], hash->bytes << 3);
    secp384k1_sha384_write(hash_ctx, hash, pad, 1 + ((239 - (hash->bytes % 128)) % 128));
    secp384k1_sha384_write(hash_ctx, hash, sizedesc, 16);
    for (i = 0; i < 6; i++) {
        secp384k1_write_be64(&out48[8*i], hash->s[i]);
    }
    for (i = 0; i < 8; i++) {
        hash->s[i] = 0;
    }
}

/* Initializes a sha384 struct and writes the 96 byte string
 * SHA384(tag)||SHA384(tag) into it. */
static void secp384k1_sha384_initialize_tagged(const secp384k1_hash_ctx *hash_ctx, secp384k1_sha384 *hash, const unsigned char *tag, size_t taglen) {
    unsigned char buf[48];
    secp384k1_sha384_initialize(hash);
    secp384k1_sha384_write(hash_ctx, hash, tag, taglen);
    secp384k1_sha384_finalize(hash_ctx, hash, buf);

    secp384k1_sha384_initialize(hash);
    secp384k1_sha384_write(hash_ctx, hash, buf, 48);
    secp384k1_sha384_write(hash_ctx, hash, buf, 48);
}

static void secp384k1_sha384_clear(secp384k1_sha384 *hash) {
    secp384k1_memclear_explicit(hash, sizeof(*hash));
}

static void secp384k1_hmac_sha384_initialize(const secp384k1_hash_ctx *hash_ctx, secp384k1_hmac_sha384 *hash, const unsigned char *key, size_t keylen) {
    size_t n;
    unsigned char rkey[128];
    if (keylen <= sizeof(rkey)) {
        memcpy(rkey, key, keylen);
        memset(rkey + keylen, 0, sizeof(rkey) - keylen);
    } else {
        secp384k1_sha384 sha384;
        secp384k1_sha384_initialize(&sha384);
        secp384k1_sha384_write(hash_ctx, &sha384, key, keylen);
        secp384k1_sha384_finalize(hash_ctx, &sha384, rkey);
        memset(rkey + 48, 0, 80);
    }

    secp384k1_sha384_initialize(&hash->outer);
    for (n = 0; n < sizeof(rkey); n++) {
        rkey[n] ^= 0x5c;
    }
    secp384k1_sha384_write(hash_ctx, &hash->outer, rkey, sizeof(rkey));

    secp384k1_sha384_initialize(&hash->inner);
    for (n = 0; n < sizeof(rkey); n++) {
        rkey[n] ^= 0x5c ^ 0x36;
    }
    secp384k1_sha384_write(hash_ctx, &hash->inner, rkey, sizeof(rkey));
    secp384k1_memclear_explicit(rkey, sizeof(rkey));
}

static void secp384k1_hmac_sha384_write(const secp384k1_hash_ctx *hash_ctx, secp384k1_hmac_sha384 *hash, const unsigned char *data, size_t size) {
    secp384k1_sha384_write(hash_ctx, &hash->inner, data, size);
}

static void secp384k1_hmac_sha384_finalize(const secp384k1_hash_ctx *hash_ctx, secp384k1_hmac_sha384 *hash, unsigned char *out48) {
    unsigned char temp[48];
    secp384k1_sha384_finalize(hash_ctx, &hash->inner, temp);
    secp384k1_sha384_write(hash_ctx, &hash->outer, temp, 48);
    secp384k1_memclear_explicit(temp, sizeof(temp));
    secp384k1_sha384_finalize(hash_ctx, &hash->outer, out48);
}

static void secp384k1_hmac_sha384_clear(secp384k1_hmac_sha384 *hash) {
    secp384k1_memclear_explicit(hash, sizeof(*hash));
}

static void secp384k1_rfc6979_hmac_sha384_initialize(const secp384k1_hash_ctx *hash_ctx, secp384k1_rfc6979_hmac_sha384 *rng, const unsigned char *key, size_t keylen) {
    secp384k1_hmac_sha384 hmac;
    static const unsigned char zero[1] = {0x00};
    static const unsigned char one[1] = {0x01};

    memset(rng->v, 0x01, 48); /* RFC6979 3.2.b. */
    memset(rng->k, 0x00, 48); /* RFC6979 3.2.c. */

    /* RFC6979 3.2.d. */
    secp384k1_hmac_sha384_initialize(hash_ctx, &hmac, rng->k, 48);
    secp384k1_hmac_sha384_write(hash_ctx, &hmac, rng->v, 48);
    secp384k1_hmac_sha384_write(hash_ctx, &hmac, zero, 1);
    secp384k1_hmac_sha384_write(hash_ctx, &hmac, key, keylen);
    secp384k1_hmac_sha384_finalize(hash_ctx, &hmac, rng->k);
    secp384k1_hmac_sha384_initialize(hash_ctx, &hmac, rng->k, 48);
    secp384k1_hmac_sha384_write(hash_ctx, &hmac, rng->v, 48);
    secp384k1_hmac_sha384_finalize(hash_ctx, &hmac, rng->v);

    /* RFC6979 3.2.f. */
    secp384k1_hmac_sha384_initialize(hash_ctx, &hmac, rng->k, 48);
    secp384k1_hmac_sha384_write(hash_ctx, &hmac, rng->v, 48);
    secp384k1_hmac_sha384_write(hash_ctx, &hmac, one, 1);
    secp384k1_hmac_sha384_write(hash_ctx, &hmac, key, keylen);
    secp384k1_hmac_sha384_finalize(hash_ctx, &hmac, rng->k);
    secp384k1_hmac_sha384_initialize(hash_ctx, &hmac, rng->k, 48);
    secp384k1_hmac_sha384_write(hash_ctx, &hmac, rng->v, 48);
    secp384k1_hmac_sha384_finalize(hash_ctx, &hmac, rng->v);
    rng->retry = 0;
}

static void secp384k1_rfc6979_hmac_sha384_generate(const secp384k1_hash_ctx *hash_ctx, secp384k1_rfc6979_hmac_sha384 *rng, unsigned char *out, size_t outlen) {
    /* RFC6979 3.2.h. */
    static const unsigned char zero[1] = {0x00};
    if (rng->retry) {
        secp384k1_hmac_sha384 hmac;
        secp384k1_hmac_sha384_initialize(hash_ctx, &hmac, rng->k, 48);
        secp384k1_hmac_sha384_write(hash_ctx, &hmac, rng->v, 48);
        secp384k1_hmac_sha384_write(hash_ctx, &hmac, zero, 1);
        secp384k1_hmac_sha384_finalize(hash_ctx, &hmac, rng->k);
        secp384k1_hmac_sha384_initialize(hash_ctx, &hmac, rng->k, 48);
        secp384k1_hmac_sha384_write(hash_ctx, &hmac, rng->v, 48);
        secp384k1_hmac_sha384_finalize(hash_ctx, &hmac, rng->v);
    }

    while (outlen > 0) {
        secp384k1_hmac_sha384 hmac;
        size_t now = outlen;
        secp384k1_hmac_sha384_initialize(hash_ctx, &hmac, rng->k, 48);
        secp384k1_hmac_sha384_write(hash_ctx, &hmac, rng->v, 48);
        secp384k1_hmac_sha384_finalize(hash_ctx, &hmac, rng->v);
        if (now > 48) {
            now = 48;
        }
        memcpy(out, rng->v, now);
        out += now;
        outlen -= now;
    }

    rng->retry = 1;
}

static void secp384k1_rfc6979_hmac_sha384_finalize(secp384k1_rfc6979_hmac_sha384 *rng) {
    (void) rng;
}

static void secp384k1_rfc6979_hmac_sha384_clear(secp384k1_rfc6979_hmac_sha384 *rng) {
    secp384k1_memclear_explicit(rng, sizeof(*rng));
}

#undef Round
#undef sigma1
#undef sigma0
#undef Sigma1
#undef Sigma0
#undef Maj
#undef Ch

#endif /* SECP384K1_HASH_IMPL_H */
