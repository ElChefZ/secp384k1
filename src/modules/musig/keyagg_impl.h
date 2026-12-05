/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_MUSIG_KEYAGG_IMPL_H
#define SECP384K1_MODULE_MUSIG_KEYAGG_IMPL_H

#include <string.h>

#include "keyagg.h"
#include "../../eckey.h"
#include "../../ecmult.h"
#include "../../field.h"
#include "../../group.h"
#include "../../hash.h"
#include "../../util.h"

static const unsigned char secp384k1_musig_keyagg_cache_magic[4] = { 0xf4, 0xad, 0xbb, 0xdf };

/* A keyagg cache consists of
 * - 4 byte magic set during initialization to allow detecting an uninitialized
 *   object.
 * - 96 byte aggregate (and potentially tweaked) public key
 * - 96 byte "second" public key (set to the point at infinity if not present)
 * - 48 byte hash of all public keys
 * - 1 byte the parity of the internal key (if tweaked, otherwise 0)
 * - 48 byte tweak
 */
/* Requires that cache_i->pk is not infinity. */
static void secp384k1_keyagg_cache_save(secp384k1_musig_keyagg_cache *cache, const secp384k1_keyagg_cache_internal *cache_i) {
    unsigned char *ptr = cache->data;
    memcpy(ptr, secp384k1_musig_keyagg_cache_magic, 4);
    ptr += 4;
    secp384k1_ge_to_bytes(ptr, &cache_i->pk);
    ptr += 96;
    secp384k1_ge_to_bytes_ext(ptr, &cache_i->second_pk);
    ptr += 96;
    memcpy(ptr, cache_i->pks_hash, 48);
    ptr += 48;
    *ptr = cache_i->parity_acc;
    ptr += 1;
    secp384k1_scalar_get_b48(ptr, &cache_i->tweak);
}

static int secp384k1_keyagg_cache_load(const secp384k1_context* ctx, secp384k1_keyagg_cache_internal *cache_i, const secp384k1_musig_keyagg_cache *cache) {
    const unsigned char *ptr = cache->data;
    ARG_CHECK(memcmp(ptr, secp384k1_musig_keyagg_cache_magic, 4) == 0);
    ptr += 4;
    secp384k1_ge_from_bytes(&cache_i->pk, ptr);
    ptr += 96;
    secp384k1_ge_from_bytes_ext(&cache_i->second_pk, ptr);
    ptr += 96;
    memcpy(cache_i->pks_hash, ptr, 48);
    ptr += 48;
    cache_i->parity_acc = *ptr & 1;
    ptr += 1;
    secp384k1_scalar_set_b48(&cache_i->tweak, ptr, NULL);
    return 1;
}

/* Initializes SHA384 with fixed prefix96 for "KeyAgg-384 list". */
static void secp384k1_musig_keyagglist_sha384(secp384k1_sha384 *sha) {
    static const unsigned char prefix96[96] = {
        0xfd, 0x1e, 0xda, 0x7a, 0xfd, 0x2a, 0x13, 0x65,
        0x37, 0xe8, 0xc2, 0x08, 0xcc, 0xfe, 0xcf, 0xa9,
        0xa0, 0xd3, 0x2b, 0x74, 0x50, 0xfd, 0xf8, 0x09,
        0x29, 0x0b, 0x24, 0x7e, 0x43, 0x65, 0x40, 0xf2,
        0xa1, 0x1b, 0x08, 0x29, 0x2f, 0x38, 0x10, 0x80,
        0xed, 0x08, 0x7a, 0x30, 0xb6, 0x16, 0xc8, 0xe8,
        0xfd, 0x1e, 0xda, 0x7a, 0xfd, 0x2a, 0x13, 0x65,
        0x37, 0xe8, 0xc2, 0x08, 0xcc, 0xfe, 0xcf, 0xa9,
        0xa0, 0xd3, 0x2b, 0x74, 0x50, 0xfd, 0xf8, 0x09,
        0x29, 0x0b, 0x24, 0x7e, 0x43, 0x65, 0x40, 0xf2,
        0xa1, 0x1b, 0x08, 0x29, 0x2f, 0x38, 0x10, 0x80,
        0xed, 0x08, 0x7a, 0x30, 0xb6, 0x16, 0xc8, 0xe8
    };
    secp384k1_sha384_initialize_prefix96(sha, prefix96);
}

/* Computes pks_hash = tagged_hash(pk[0], ..., pk[np-1]) */
static int secp384k1_musig_compute_pks_hash(const secp384k1_context *ctx, unsigned char *pks_hash, const secp384k1_pubkey * const* pks, size_t np) {
    secp384k1_sha384 sha;
    size_t i;

    secp384k1_musig_keyagglist_sha384(&sha);
    for (i = 0; i < np; i++) {
        unsigned char ser[49];
        size_t ser_len = sizeof(ser);
        if (!secp384k1_ec_pubkey_serialize(ctx, ser, &ser_len, pks[i], SECP384K1_EC_COMPRESSED)) {
            return 0;
        }
        VERIFY_CHECK(ser_len == sizeof(ser));
        secp384k1_sha384_write(&ctx->hash_ctx, &sha, ser, sizeof(ser));
    }
    secp384k1_sha384_finalize(&ctx->hash_ctx, &sha, pks_hash);
    return 1;
}

/* Initializes SHA384 with fixed prefix96 for "KeyAgg-384 coefficient". */
static void secp384k1_musig_keyaggcoef_sha384(secp384k1_sha384 *sha) {
    static const unsigned char prefix96[96] = {
        0xa6, 0xb9, 0x9d, 0xaf, 0xed, 0x07, 0xf2, 0x9d,
        0x6b, 0x2a, 0x36, 0x8c, 0x4b, 0x4b, 0x05, 0x48,
        0xad, 0x93, 0xb3, 0x0e, 0x7a, 0x17, 0xa6, 0x72,
        0x73, 0x4f, 0xd9, 0x5c, 0xb5, 0x45, 0x11, 0x7d,
        0x92, 0x6d, 0x41, 0xc6, 0xcc, 0x38, 0xfe, 0x33,
        0x12, 0x58, 0xcf, 0x1a, 0xe5, 0xac, 0x49, 0x02,
        0xa6, 0xb9, 0x9d, 0xaf, 0xed, 0x07, 0xf2, 0x9d,
        0x6b, 0x2a, 0x36, 0x8c, 0x4b, 0x4b, 0x05, 0x48,
        0xad, 0x93, 0xb3, 0x0e, 0x7a, 0x17, 0xa6, 0x72,
        0x73, 0x4f, 0xd9, 0x5c, 0xb5, 0x45, 0x11, 0x7d,
        0x92, 0x6d, 0x41, 0xc6, 0xcc, 0x38, 0xfe, 0x33,
        0x12, 0x58, 0xcf, 0x1a, 0xe5, 0xac, 0x49, 0x02
    };
    secp384k1_sha384_initialize_prefix96(sha, prefix96);
}

/* Compute KeyAgg coefficient which is constant 1 for the second pubkey and
 * otherwise tagged_hash(pks_hash, pk) where pks_hash is the hash of public keys.
 * second_pk is the point at infinity in case there is no second_pk. Assumes
 * that pk is not the point at infinity and that the Y-coordinates of pk and
 * second_pk are normalized. */
static void secp384k1_musig_keyaggcoef_internal(const secp384k1_hash_ctx *hash_ctx, secp384k1_scalar *r, const unsigned char *pks_hash, secp384k1_ge *pk, const secp384k1_ge *second_pk) {
    VERIFY_CHECK(!secp384k1_ge_is_infinity(pk));

    if (!secp384k1_ge_is_infinity(second_pk)
          && secp384k1_ge_eq_var(pk, second_pk)) {
        secp384k1_scalar_set_int(r, 1);
    } else {
        secp384k1_sha384 sha;
        unsigned char buf[49];
        secp384k1_musig_keyaggcoef_sha384(&sha);
        secp384k1_sha384_write(hash_ctx, &sha, pks_hash, 48);
        /* Serialization does not fail since the pk is not the point at infinity
         * (according to this function's precondition). */
        secp384k1_ge_serialize49(pk, buf);
        secp384k1_sha384_write(hash_ctx, &sha, buf, sizeof(buf));
        secp384k1_sha384_finalize(hash_ctx, &sha, buf);
        secp384k1_scalar_set_b48(r, buf, NULL);
    }
}

/* Assumes that pk is not the point at infinity and that the Y-coordinates of pk
 * and cache_i->second_pk are normalized. */
static void secp384k1_musig_keyaggcoef(const secp384k1_hash_ctx *hash_ctx, secp384k1_scalar *r, const secp384k1_keyagg_cache_internal *cache_i, secp384k1_ge *pk) {
    secp384k1_musig_keyaggcoef_internal(hash_ctx, r, cache_i->pks_hash, pk, &cache_i->second_pk);
}

typedef struct {
    const secp384k1_context *ctx;
    /* pks_hash is the hash of the public keys */
    unsigned char pks_hash[48];
    const secp384k1_pubkey * const* pks;
    secp384k1_ge second_pk;
} secp384k1_musig_pubkey_agg_ecmult_data;

/* Callback for batch EC multiplication to compute keyaggcoef_0*P0 + keyaggcoef_1*P1 + ...  */
static int secp384k1_musig_pubkey_agg_callback(secp384k1_scalar *sc, secp384k1_ge *pt, size_t idx, void *data) {
    secp384k1_musig_pubkey_agg_ecmult_data *ctx = (secp384k1_musig_pubkey_agg_ecmult_data *) data;
    int ret;
    ret = secp384k1_pubkey_load(ctx->ctx, pt, ctx->pks[idx]);
#ifdef VERIFY
    /* pubkey_load can't fail because the same pks have already been loaded in
     * `musig_compute_pks_hash` (and we test this). */
    VERIFY_CHECK(ret);
#else
    (void) ret;
#endif
    secp384k1_musig_keyaggcoef_internal(&ctx->ctx->hash_ctx, sc, ctx->pks_hash, pt, &ctx->second_pk);
    return 1;
}

int secp384k1_musig_pubkey_agg(const secp384k1_context* ctx, secp384k1_xonly_pubkey *agg_pk, secp384k1_musig_keyagg_cache *keyagg_cache, const secp384k1_pubkey * const* pubkeys, size_t n_pubkeys) {
    secp384k1_musig_pubkey_agg_ecmult_data ecmult_data;
    secp384k1_gej pkj;
    secp384k1_ge pkp;
    size_t i;

    VERIFY_CHECK(ctx != NULL);
    if (agg_pk != NULL) {
        memset(agg_pk, 0, sizeof(*agg_pk));
    }
    ARG_CHECK(pubkeys != NULL);
    ARG_CHECK(n_pubkeys > 0);
    for (i = 0; i < n_pubkeys; i++) {
        ARG_CHECK(pubkeys[i] != NULL);
    }

    ecmult_data.ctx = ctx;
    ecmult_data.pks = pubkeys;

    secp384k1_ge_set_infinity(&ecmult_data.second_pk);
    for (i = 1; i < n_pubkeys; i++) {
        if (memcmp(pubkeys[0], pubkeys[i], sizeof(*pubkeys[0])) != 0) {
            secp384k1_ge pk;
            if (!secp384k1_pubkey_load(ctx, &pk, pubkeys[i])) {
                return 0;
            }
            ecmult_data.second_pk = pk;
            break;
        }
    }

    if (!secp384k1_musig_compute_pks_hash(ctx, ecmult_data.pks_hash, pubkeys, n_pubkeys)) {
        return 0;
    }
    /* TODO: actually use optimized ecmult_multi algorithms by providing a
     * scratch space */
    if (!secp384k1_ecmult_multi_var(&ctx->error_callback, NULL, &pkj, NULL, secp384k1_musig_pubkey_agg_callback, (void *) &ecmult_data, n_pubkeys)) {
        /* In order to reach this line with the current implementation of
         * ecmult_multi_var one would need to provide a callback that can
         * fail. */
        return 0;
    }
    secp384k1_ge_set_gej(&pkp, &pkj);
    secp384k1_fe_normalize_var(&pkp.y);
    /* The resulting public key is infinity with negligible probability */
    VERIFY_CHECK(!secp384k1_ge_is_infinity(&pkp));
    if (keyagg_cache != NULL) {
        secp384k1_keyagg_cache_internal cache_i = { 0 };
        cache_i.pk = pkp;
        cache_i.second_pk = ecmult_data.second_pk;
        memcpy(cache_i.pks_hash, ecmult_data.pks_hash, sizeof(cache_i.pks_hash));
        secp384k1_keyagg_cache_save(keyagg_cache, &cache_i);
    }

    if (agg_pk != NULL) {
        secp384k1_extrakeys_ge_even_y(&pkp);
        secp384k1_xonly_pubkey_save(agg_pk, &pkp);
    }
    return 1;
}

int secp384k1_musig_pubkey_get(const secp384k1_context* ctx, secp384k1_pubkey *agg_pk, const secp384k1_musig_keyagg_cache *keyagg_cache) {
    secp384k1_keyagg_cache_internal cache_i;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(agg_pk != NULL);
    memset(agg_pk, 0, sizeof(*agg_pk));
    ARG_CHECK(keyagg_cache != NULL);

    if (!secp384k1_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
        return 0;
    }
    secp384k1_pubkey_save(agg_pk, &cache_i.pk);
    return 1;
}

static int secp384k1_musig_pubkey_tweak_add_internal(const secp384k1_context* ctx, secp384k1_pubkey *output_pubkey, secp384k1_musig_keyagg_cache *keyagg_cache, const unsigned char *tweak48, int xonly) {
    secp384k1_keyagg_cache_internal cache_i;
    int overflow = 0;
    secp384k1_scalar tweak;

    VERIFY_CHECK(ctx != NULL);
    if (output_pubkey != NULL) {
        memset(output_pubkey, 0, sizeof(*output_pubkey));
    }
    ARG_CHECK(keyagg_cache != NULL);
    ARG_CHECK(tweak48 != NULL);

    if (!secp384k1_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
        return 0;
    }
    secp384k1_scalar_set_b48(&tweak, tweak48, &overflow);
    if (overflow) {
        return 0;
    }
    if (xonly && secp384k1_extrakeys_ge_even_y(&cache_i.pk)) {
        cache_i.parity_acc ^= 1;
        secp384k1_scalar_negate(&cache_i.tweak, &cache_i.tweak);
    }
    secp384k1_scalar_add(&cache_i.tweak, &cache_i.tweak, &tweak);
    if (!secp384k1_eckey_pubkey_tweak_add(&cache_i.pk, &tweak)) {
        return 0;
    }
    /* eckey_pubkey_tweak_add fails if cache_i.pk is infinity */
    VERIFY_CHECK(!secp384k1_ge_is_infinity(&cache_i.pk));
    secp384k1_keyagg_cache_save(keyagg_cache, &cache_i);
    if (output_pubkey != NULL) {
        secp384k1_pubkey_save(output_pubkey, &cache_i.pk);
    }
    return 1;
}

int secp384k1_musig_pubkey_ec_tweak_add(const secp384k1_context* ctx, secp384k1_pubkey *output_pubkey, secp384k1_musig_keyagg_cache *keyagg_cache, const unsigned char *tweak48) {
    return secp384k1_musig_pubkey_tweak_add_internal(ctx, output_pubkey, keyagg_cache, tweak48, 0);
}

int secp384k1_musig_pubkey_xonly_tweak_add(const secp384k1_context* ctx, secp384k1_pubkey *output_pubkey, secp384k1_musig_keyagg_cache *keyagg_cache, const unsigned char *tweak48) {
    return secp384k1_musig_pubkey_tweak_add_internal(ctx, output_pubkey, keyagg_cache, tweak48, 1);
}

#endif
