/***********************************************************************
 * Copyright (c) 2014 Pieter Wuille                                    *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_HASH_H
#define SECP384K1_HASH_H

#include <stdlib.h>
#include <stdint.h>

#include "../include/secp384k1.h"

typedef struct {
    secp384k1_sha384_compression_function fn_sha384_compression;
} secp384k1_hash_ctx;

static void secp384k1_hash_ctx_init(secp384k1_hash_ctx *hash_ctx);

typedef struct {
    uint64_t s[8];
    unsigned char buf[128];
    uint64_t bytes;
} secp384k1_sha384;

static void secp384k1_sha384_initialize(secp384k1_sha384 *hash);
/* Initialize a SHA384 hash state with a precomputed midstate.
 * The byte counter must be a multiple of 128, i.e., there must be no unwritten
 * bytes in the buffer. */
static void secp384k1_sha384_initialize_midstate(secp384k1_sha384 *hash, uint64_t bytes, const uint64_t state[8]);
/* Initialize a SHA384 hash state with a precomputed 96-byte prefix
 * SHA384(tag)||SHA384(tag) loaded into the uncompressed block buffer. */
static void secp384k1_sha384_initialize_prefix96(secp384k1_sha384 *hash, const unsigned char prefix96[96]);
static void secp384k1_sha384_write(const secp384k1_hash_ctx *hash_ctx, secp384k1_sha384 *hash, const unsigned char *data, size_t size);
static void secp384k1_sha384_finalize(const secp384k1_hash_ctx *hash_ctx, secp384k1_sha384 *hash, unsigned char *out48);
static void secp384k1_sha384_clear(secp384k1_sha384 *hash);

typedef struct {
    secp384k1_sha384 inner, outer;
} secp384k1_hmac_sha384;

static void secp384k1_hmac_sha384_initialize(const secp384k1_hash_ctx *hash_ctx, secp384k1_hmac_sha384 *hash, const unsigned char *key, size_t size);
static void secp384k1_hmac_sha384_write(const secp384k1_hash_ctx *hash_ctx, secp384k1_hmac_sha384 *hash, const unsigned char *data, size_t size);
static void secp384k1_hmac_sha384_finalize(const secp384k1_hash_ctx *hash_ctx, secp384k1_hmac_sha384 *hash, unsigned char *out48);
static void secp384k1_hmac_sha384_clear(secp384k1_hmac_sha384 *hash);

typedef struct {
    unsigned char v[48];
    unsigned char k[48];
    int retry;
} secp384k1_rfc6979_hmac_sha384;

static void secp384k1_rfc6979_hmac_sha384_initialize(const secp384k1_hash_ctx *hash_ctx, secp384k1_rfc6979_hmac_sha384 *rng, const unsigned char *key, size_t keylen);
static void secp384k1_rfc6979_hmac_sha384_generate(const secp384k1_hash_ctx *hash_ctx, secp384k1_rfc6979_hmac_sha384 *rng, unsigned char *out, size_t outlen);
static void secp384k1_rfc6979_hmac_sha384_finalize(secp384k1_rfc6979_hmac_sha384 *rng);
static void secp384k1_rfc6979_hmac_sha384_clear(secp384k1_rfc6979_hmac_sha384 *rng);

#endif /* SECP384K1_HASH_H */
