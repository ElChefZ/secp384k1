/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_MUSIG_SESSION_IMPL_H
#define SECP384K1_MODULE_MUSIG_SESSION_IMPL_H

#include <string.h>

#include "../../../include/secp384k1.h"
#include "../../../include/secp384k1_extrakeys.h"
#include "../../../include/secp384k1_musig.h"

#include "keyagg.h"
#include "session.h"
#include "../../eckey.h"
#include "../../hash.h"
#include "../../scalar.h"
#include "../../util.h"

static const unsigned char secp384k1_musig_secnonce_magic[4] = { 0x22, 0x0e, 0xdc, 0xf1 };

static void secp384k1_musig_secnonce_save(secp384k1_musig_secnonce *secnonce, const secp384k1_scalar *k, const secp384k1_ge *pk) {
    memcpy(&secnonce->data[0], secp384k1_musig_secnonce_magic, 4);
    secp384k1_scalar_get_b48(&secnonce->data[4], &k[0]);
    secp384k1_scalar_get_b48(&secnonce->data[52], &k[1]);
    secp384k1_ge_to_bytes(&secnonce->data[100], pk);
}

static int secp384k1_musig_secnonce_load(const secp384k1_context* ctx, secp384k1_scalar *k, secp384k1_ge *pk, const secp384k1_musig_secnonce *secnonce) {
    int is_zero;
    ARG_CHECK(memcmp(&secnonce->data[0], secp384k1_musig_secnonce_magic, 4) == 0);
    /* We make very sure that the nonce isn't invalidated by checking the values
     * in addition to the magic. */
    is_zero = secp384k1_is_zero_array(&secnonce->data[4], 2 * 48);
    secp384k1_declassify(ctx, &is_zero, sizeof(is_zero));
    ARG_CHECK(!is_zero);

    secp384k1_scalar_set_b48(&k[0], &secnonce->data[4], NULL);
    secp384k1_scalar_set_b48(&k[1], &secnonce->data[52], NULL);
    secp384k1_ge_from_bytes(pk, &secnonce->data[100]);
    return 1;
}

/* If flag is 1, invalidate the secnonce; if flag is 0, leave it.
 * Constant-time. Flag must be 0 or 1. */
static void secp384k1_musig_secnonce_invalidate(const secp384k1_context* ctx, secp384k1_musig_secnonce *secnonce, int flag) {
    secp384k1_memczero(secnonce->data, sizeof(secnonce->data), flag);
    /* The flag argument is usually classified. So, the line above makes the
     * magic and public key classified. However, we need both to be
     * declassified. Note that we don't declassify the entire object, because if
     * flag is 0, then k[0] and k[1] have not been zeroed. */
    secp384k1_declassify(ctx, secnonce->data, sizeof(secp384k1_musig_secnonce_magic));
    secp384k1_declassify(ctx, &secnonce->data[100], 96);
}

static const unsigned char secp384k1_musig_pubnonce_magic[4] = { 0xf5, 0x7a, 0x3d, 0xa0 };

/* Saves two group elements into a pubnonce. Requires that none of the provided
 * group elements is infinity. */
static void secp384k1_musig_pubnonce_save(secp384k1_musig_pubnonce* nonce, const secp384k1_ge* ges) {
    int i;
    memcpy(&nonce->data[0], secp384k1_musig_pubnonce_magic, 4);
    for (i = 0; i < 2; i++) {
        secp384k1_ge_to_bytes(nonce->data + 4 + 96*i, &ges[i]);
    }
}

/* Loads two group elements from a pubnonce. Returns 1 unless the nonce wasn't
 * properly initialized */
static int secp384k1_musig_pubnonce_load(const secp384k1_context* ctx, secp384k1_ge* ges, const secp384k1_musig_pubnonce* nonce) {
    int i;

    ARG_CHECK(memcmp(&nonce->data[0], secp384k1_musig_pubnonce_magic, 4) == 0);
    for (i = 0; i < 2; i++) {
        secp384k1_ge_from_bytes(&ges[i], nonce->data + 4 + 96*i);
    }
    return 1;
}

static const unsigned char secp384k1_musig_aggnonce_magic[4] = { 0xa8, 0xb7, 0xe4, 0x67 };

static void secp384k1_musig_aggnonce_save(secp384k1_musig_aggnonce* nonce, const secp384k1_ge* ges) {
    int i;
    memcpy(&nonce->data[0], secp384k1_musig_aggnonce_magic, 4);
    for (i = 0; i < 2; i++) {
        secp384k1_ge_to_bytes_ext(&nonce->data[4 + 96*i], &ges[i]);
    }
}

static int secp384k1_musig_aggnonce_load(const secp384k1_context* ctx, secp384k1_ge* ges, const secp384k1_musig_aggnonce* nonce) {
    int i;

    ARG_CHECK(memcmp(&nonce->data[0], secp384k1_musig_aggnonce_magic, 4) == 0);
    for (i = 0; i < 2; i++) {
        secp384k1_ge_from_bytes_ext(&ges[i], &nonce->data[4 + 96*i]);
    }
    return 1;
}

static const unsigned char secp384k1_musig_session_cache_magic[4] = { 0x9d, 0xed, 0xe9, 0x17 };

/* A session consists of
 * - 4 byte session cache magic
 * - 1 byte the parity of the final nonce
 * - 48 byte serialized x-only final nonce
 * - 48 byte nonce coefficient b
 * - 48 byte signature challenge hash e
 * - 48 byte scalar s that is added to the partial signatures of the signers
 */
static void secp384k1_musig_session_save(secp384k1_musig_session *session, const secp384k1_musig_session_internal *session_i) {
    unsigned char *ptr = session->data;

    memcpy(ptr, secp384k1_musig_session_cache_magic, 4);
    ptr += 4;
    *ptr = session_i->fin_nonce_parity;
    ptr += 1;
    memcpy(ptr, session_i->fin_nonce, 48);
    ptr += 48;
    secp384k1_scalar_get_b48(ptr, &session_i->noncecoef);
    ptr += 48;
    secp384k1_scalar_get_b48(ptr, &session_i->challenge);
    ptr += 48;
    secp384k1_scalar_get_b48(ptr, &session_i->s_part);
}

static int secp384k1_musig_session_load(const secp384k1_context* ctx, secp384k1_musig_session_internal *session_i, const secp384k1_musig_session *session) {
    const unsigned char *ptr = session->data;

    ARG_CHECK(memcmp(ptr, secp384k1_musig_session_cache_magic, 4) == 0);
    ptr += 4;
    session_i->fin_nonce_parity = *ptr;
    ptr += 1;
    memcpy(session_i->fin_nonce, ptr, 48);
    ptr += 48;
    secp384k1_scalar_set_b48(&session_i->noncecoef, ptr, NULL);
    ptr += 48;
    secp384k1_scalar_set_b48(&session_i->challenge, ptr, NULL);
    ptr += 48;
    secp384k1_scalar_set_b48(&session_i->s_part, ptr, NULL);
    return 1;
}

static const unsigned char secp384k1_musig_partial_sig_magic[4] = { 0xeb, 0xfb, 0x1a, 0x32 };

static void secp384k1_musig_partial_sig_save(secp384k1_musig_partial_sig* sig, secp384k1_scalar *s) {
    memcpy(&sig->data[0], secp384k1_musig_partial_sig_magic, 4);
    secp384k1_scalar_get_b48(&sig->data[4], s);
}

static int secp384k1_musig_partial_sig_load(const secp384k1_context* ctx, secp384k1_scalar *s, const secp384k1_musig_partial_sig* sig) {
    int overflow;

    ARG_CHECK(memcmp(&sig->data[0], secp384k1_musig_partial_sig_magic, 4) == 0);
    secp384k1_scalar_set_b48(s, &sig->data[4], &overflow);
    /* Parsed signatures can not overflow */
    VERIFY_CHECK(!overflow);
    return 1;
}

int secp384k1_musig_pubnonce_parse(const secp384k1_context* ctx, secp384k1_musig_pubnonce* nonce, const unsigned char *in98) {
    secp384k1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(nonce != NULL);
    ARG_CHECK(in98 != NULL);

    for (i = 0; i < 2; i++) {
        if (!secp384k1_ge_parse49(&ges[i], &in98[49*i])) {
            return 0;
        }
        if (!secp384k1_ge_is_in_correct_subgroup(&ges[i])) {
            return 0;
        }
    }
    secp384k1_musig_pubnonce_save(nonce, ges);
    return 1;
}

int secp384k1_musig_pubnonce_serialize(const secp384k1_context* ctx, unsigned char *out98, const secp384k1_musig_pubnonce* nonce) {
    secp384k1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out98 != NULL);
    memset(out98, 0, 98);
    ARG_CHECK(nonce != NULL);

    if (!secp384k1_musig_pubnonce_load(ctx, ges, nonce)) {
        return 0;
    }
    for (i = 0; i < 2; i++) {
        /* serialize must succeed because the point was just loaded */
        secp384k1_ge_serialize49(&ges[i], &out98[49*i]);
    }
    return 1;
}

int secp384k1_musig_aggnonce_parse(const secp384k1_context* ctx, secp384k1_musig_aggnonce* nonce, const unsigned char *in98) {
    secp384k1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(nonce != NULL);
    ARG_CHECK(in98 != NULL);

    for (i = 0; i < 2; i++) {
        if (!secp384k1_ge_parse_ext49(&ges[i], &in98[49*i])) {
            return 0;
        }
    }
    secp384k1_musig_aggnonce_save(nonce, ges);
    return 1;
}

int secp384k1_musig_aggnonce_serialize(const secp384k1_context* ctx, unsigned char *out98, const secp384k1_musig_aggnonce* nonce) {
    secp384k1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out98 != NULL);
    memset(out98, 0, 98);
    ARG_CHECK(nonce != NULL);

    if (!secp384k1_musig_aggnonce_load(ctx, ges, nonce)) {
        return 0;
    }
    for (i = 0; i < 2; i++) {
        secp384k1_ge_serialize_ext49(&out98[49*i], &ges[i]);
    }
    return 1;
}

int secp384k1_musig_partial_sig_parse(const secp384k1_context* ctx, secp384k1_musig_partial_sig* sig, const unsigned char *in48) {
    secp384k1_scalar tmp;
    int overflow;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(in48 != NULL);

    /* Ensure that using the signature will fail if parsing fails (and the user
     * doesn't check the return value). */
    memset(sig, 0, sizeof(*sig));

    secp384k1_scalar_set_b48(&tmp, in48, &overflow);
    if (overflow) {
        return 0;
    }
    secp384k1_musig_partial_sig_save(sig, &tmp);
    return 1;
}

int secp384k1_musig_partial_sig_serialize(const secp384k1_context* ctx, unsigned char *out48, const secp384k1_musig_partial_sig* sig) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out48 != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(memcmp(&sig->data[0], secp384k1_musig_partial_sig_magic, 4) == 0);

    memcpy(out48, &sig->data[4], 48);
    return 1;
}

/* Write optional inputs into the hash */
static void secp384k1_nonce_function_musig_helper(const secp384k1_hash_ctx *hash_ctx, secp384k1_sha384 *sha, unsigned int prefix_size, const unsigned char *data, unsigned char len) {
    unsigned char zero[7] = { 0 };
    /* The spec requires length prefixes to be between 1 and 8 bytes
     * (inclusive) */
    VERIFY_CHECK(prefix_size >= 1 && prefix_size <= 8);
    /* Since the length of all input data fits in a byte, we can always pad the
     * length prefix with prefix_size - 1 zero bytes. */
    secp384k1_sha384_write(hash_ctx, sha, zero, prefix_size - 1);
    if (data != NULL) {
        secp384k1_sha384_write(hash_ctx, sha, &len, 1);
        secp384k1_sha384_write(hash_ctx, sha, data, len);
    } else {
        len = 0;
        secp384k1_sha384_write(hash_ctx, sha, &len, 1);
    }
}

/* Initializes SHA384 with fixed prefix96 for "MuSig-384/aux". */
static void secp384k1_nonce_function_musig_sha384_tagged_aux(secp384k1_sha384 *sha) {
    static const unsigned char prefix96[96] = {
        0x49, 0xa2, 0xf2, 0xa3, 0x56, 0x0b, 0x21, 0x46,
        0x58, 0xd3, 0xca, 0x6d, 0x4f, 0xe4, 0xf5, 0x49,
        0x83, 0xcd, 0x7b, 0x81, 0x49, 0xde, 0x47, 0x5f,
        0xe5, 0xf0, 0xeb, 0x20, 0x12, 0x3e, 0xfc, 0x0e,
        0xf5, 0xaf, 0x07, 0xff, 0xbc, 0x15, 0xe7, 0xaf,
        0xb1, 0x9e, 0xb8, 0x54, 0xd0, 0xdd, 0x5d, 0x63,
        0x49, 0xa2, 0xf2, 0xa3, 0x56, 0x0b, 0x21, 0x46,
        0x58, 0xd3, 0xca, 0x6d, 0x4f, 0xe4, 0xf5, 0x49,
        0x83, 0xcd, 0x7b, 0x81, 0x49, 0xde, 0x47, 0x5f,
        0xe5, 0xf0, 0xeb, 0x20, 0x12, 0x3e, 0xfc, 0x0e,
        0xf5, 0xaf, 0x07, 0xff, 0xbc, 0x15, 0xe7, 0xaf,
        0xb1, 0x9e, 0xb8, 0x54, 0xd0, 0xdd, 0x5d, 0x63
    };
    secp384k1_sha384_initialize_prefix96(sha, prefix96);
}

/* Initializes SHA384 with fixed prefix96 for "MuSig-384/nonce". */
static void secp384k1_nonce_function_musig_sha384_tagged(secp384k1_sha384 *sha) {
    static const unsigned char prefix96[96] = {
        0xca, 0x66, 0x99, 0x89, 0x9c, 0x75, 0xba, 0xac,
        0x21, 0x9f, 0x78, 0xac, 0x1f, 0x5d, 0x33, 0x0a,
        0x40, 0xb0, 0x49, 0x7b, 0xb7, 0xcb, 0x20, 0xbc,
        0x5f, 0x8e, 0x73, 0xa6, 0xa7, 0xa6, 0xe2, 0xb9,
        0x80, 0x40, 0x05, 0x4f, 0x39, 0x53, 0x19, 0x1e,
        0x3f, 0x5d, 0x99, 0x99, 0x1f, 0x09, 0x9d, 0xde,
        0xca, 0x66, 0x99, 0x89, 0x9c, 0x75, 0xba, 0xac,
        0x21, 0x9f, 0x78, 0xac, 0x1f, 0x5d, 0x33, 0x0a,
        0x40, 0xb0, 0x49, 0x7b, 0xb7, 0xcb, 0x20, 0xbc,
        0x5f, 0x8e, 0x73, 0xa6, 0xa7, 0xa6, 0xe2, 0xb9,
        0x80, 0x40, 0x05, 0x4f, 0x39, 0x53, 0x19, 0x1e,
        0x3f, 0x5d, 0x99, 0x99, 0x1f, 0x09, 0x9d, 0xde
    };
    secp384k1_sha384_initialize_prefix96(sha, prefix96);
}

static void secp384k1_nonce_function_musig(const secp384k1_hash_ctx *hash_ctx, secp384k1_scalar *k, const unsigned char *session_secrand, const unsigned char *msg48, const unsigned char *seckey48, const unsigned char *pk49, const unsigned char *agg_pk48, const unsigned char *extra_input48) {
    secp384k1_sha384 sha;
    unsigned char rand[48];
    unsigned char i;
    unsigned char msg_present;

    if (seckey48 != NULL) {
        secp384k1_nonce_function_musig_sha384_tagged_aux(&sha);
        secp384k1_sha384_write(hash_ctx, &sha, session_secrand, 48);
        secp384k1_sha384_finalize(hash_ctx, &sha, rand);
        for (i = 0; i < 48; i++) {
            rand[i] ^= seckey48[i];
        }
    } else {
        memcpy(rand, session_secrand, sizeof(rand));
    }

    secp384k1_nonce_function_musig_sha384_tagged(&sha);
    secp384k1_sha384_write(hash_ctx, &sha, rand, sizeof(rand));
    secp384k1_nonce_function_musig_helper(hash_ctx, &sha, 1, pk49, 49);
    secp384k1_nonce_function_musig_helper(hash_ctx, &sha, 1, agg_pk48, 48);
    msg_present = msg48 != NULL;
    secp384k1_sha384_write(hash_ctx, &sha, &msg_present, 1);
    if (msg_present) {
        secp384k1_nonce_function_musig_helper(hash_ctx, &sha, 8, msg48, 48);
    }
    secp384k1_nonce_function_musig_helper(hash_ctx, &sha, 4, extra_input48, 48);

    for (i = 0; i < 2; i++) {
        unsigned char buf[48];
        secp384k1_sha384 sha_tmp = sha;
        secp384k1_sha384_write(hash_ctx, &sha_tmp, &i, 1);
        secp384k1_sha384_finalize(hash_ctx, &sha_tmp, buf);
        secp384k1_scalar_set_b48(&k[i], buf, NULL);

        /* Attempt to erase secret data */
        secp384k1_memclear_explicit(buf, sizeof(buf));
        secp384k1_sha384_clear(&sha_tmp);
    }
    secp384k1_memclear_explicit(rand, sizeof(rand));
    secp384k1_sha384_clear(&sha);
}

static int secp384k1_musig_nonce_gen_internal(const secp384k1_context* ctx, secp384k1_musig_secnonce *secnonce, secp384k1_musig_pubnonce *pubnonce, const unsigned char *input_nonce, const unsigned char *seckey, const secp384k1_pubkey *pubkey, const unsigned char *msg48, const secp384k1_musig_keyagg_cache *keyagg_cache, const unsigned char *extra_input48) {
    secp384k1_scalar k[2];
    secp384k1_ge nonce_pts[2];
    secp384k1_gej nonce_ptj[2];
    int i;
    unsigned char pk_ser[49];
    unsigned char aggpk_ser[48];
    unsigned char *aggpk_ser_ptr = NULL;
    secp384k1_ge pk;
    int ret = 1;

    ARG_CHECK(pubnonce != NULL);
    memset(pubnonce, 0, sizeof(*pubnonce));
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(secp384k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));

    /* Check that the seckey is valid to be able to sign for it later. */
    if (seckey != NULL) {
        secp384k1_scalar sk;
        ret &= secp384k1_scalar_set_b48_seckey(&sk, seckey);
        secp384k1_scalar_clear(&sk);
    }

    if (keyagg_cache != NULL) {
        secp384k1_keyagg_cache_internal cache_i;
        if (!secp384k1_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
            return 0;
        }
        /* The loaded point cache_i.pk can not be the point at infinity. */
        secp384k1_fe_get_b48(aggpk_ser, &cache_i.pk.x);
        aggpk_ser_ptr = aggpk_ser;
    }
    if (!secp384k1_pubkey_load(ctx, &pk, pubkey)) {
        return 0;
    }
    /* A pubkey cannot be the point at infinity */
    secp384k1_ge_serialize49(&pk, pk_ser);

    secp384k1_nonce_function_musig(&ctx->hash_ctx, k, input_nonce, msg48, seckey, pk_ser, aggpk_ser_ptr, extra_input48);
    VERIFY_CHECK(!secp384k1_scalar_is_zero(&k[0]));
    VERIFY_CHECK(!secp384k1_scalar_is_zero(&k[1]));
    secp384k1_musig_secnonce_save(secnonce, k, &pk);
    secp384k1_musig_secnonce_invalidate(ctx, secnonce, !ret);

    /* Compute pubnonce as two gejs */
    for (i = 0; i < 2; i++) {
        secp384k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &nonce_ptj[i], &k[i]);
        secp384k1_scalar_clear(&k[i]);
    }

    /* Batch convert to two public ges */
    secp384k1_ge_set_all_gej(nonce_pts, nonce_ptj, 2);
    for (i = 0; i < 2; i++) {
        secp384k1_gej_clear(&nonce_ptj[i]);
    }

    for (i = 0; i < 2; i++) {
        secp384k1_declassify(ctx, &nonce_pts[i], sizeof(nonce_pts[i]));
    }
    /* None of the nonce_pts will be infinity because k != 0 with overwhelming
     * probability */
    secp384k1_musig_pubnonce_save(pubnonce, nonce_pts);
    return ret;
}

int secp384k1_musig_nonce_gen(const secp384k1_context* ctx, secp384k1_musig_secnonce *secnonce, secp384k1_musig_pubnonce *pubnonce, unsigned char *session_secrand48, const unsigned char *seckey, const secp384k1_pubkey *pubkey, const unsigned char *msg48, const secp384k1_musig_keyagg_cache *keyagg_cache, const unsigned char *extra_input48) {
    int ret = 1;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secnonce != NULL);
    memset(secnonce, 0, sizeof(*secnonce));
    ARG_CHECK(session_secrand48 != NULL);

    /* Check in constant time that the session_secrand48 is not 0 as a
     * defense-in-depth measure that may protect against a faulty RNG. */
    ret &= !secp384k1_is_zero_array(session_secrand48, 48);

    /* We can declassify because branching on ret is only relevant when this
     * function called with an invalid session_secrand48 argument */
    secp384k1_declassify(ctx, &ret, sizeof(ret));
    if (ret == 0) {
        secp384k1_musig_secnonce_invalidate(ctx, secnonce, 1);
        return 0;
    }

    ret &= secp384k1_musig_nonce_gen_internal(ctx, secnonce, pubnonce, session_secrand48, seckey, pubkey, msg48, keyagg_cache, extra_input48);

    /* Set the session_secrand48 buffer to zero to prevent the caller from using
     * nonce_gen multiple times with the same buffer. */
    secp384k1_memczero(session_secrand48, 48, ret);
    return ret;
}

int secp384k1_musig_nonce_gen_counter(const secp384k1_context* ctx, secp384k1_musig_secnonce *secnonce, secp384k1_musig_pubnonce *pubnonce, uint64_t nonrepeating_cnt, const secp384k1_keypair *keypair, const unsigned char *msg48, const secp384k1_musig_keyagg_cache *keyagg_cache, const unsigned char *extra_input48) {
    unsigned char buf[48] = { 0 };
    unsigned char seckey[48];
    secp384k1_pubkey pubkey;
    int ret;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secnonce != NULL);
    memset(secnonce, 0, sizeof(*secnonce));
    ARG_CHECK(keypair != NULL);

    secp384k1_write_be64(buf, nonrepeating_cnt);
    /* keypair_sec and keypair_pub do not fail if the arguments are not NULL */
    ret = secp384k1_keypair_sec(ctx, seckey, keypair);
    VERIFY_CHECK(ret);
    ret = secp384k1_keypair_pub(ctx, &pubkey, keypair);
    VERIFY_CHECK(ret);
#ifndef VERIFY
    (void) ret;
#endif
    /* Need to declassify the pubkey because pubkey_load ARG_CHECKs if it's
     * invalid. */
    secp384k1_declassify(ctx, &pubkey, sizeof(pubkey));

    ret = secp384k1_musig_nonce_gen_internal(ctx, secnonce, pubnonce, buf, seckey, &pubkey, msg48, keyagg_cache, extra_input48);
    secp384k1_memclear_explicit(seckey, sizeof(seckey));
    return ret;
}

static int secp384k1_musig_sum_pubnonces(const secp384k1_context* ctx, secp384k1_gej *summed_pubnonces, const secp384k1_musig_pubnonce * const* pubnonces, size_t n_pubnonces) {
    size_t i;
    int j;

    secp384k1_gej_set_infinity(&summed_pubnonces[0]);
    secp384k1_gej_set_infinity(&summed_pubnonces[1]);

    for (i = 0; i < n_pubnonces; i++) {
        secp384k1_ge nonce_pts[2];
        if (!secp384k1_musig_pubnonce_load(ctx, nonce_pts, pubnonces[i])) {
            return 0;
        }
        for (j = 0; j < 2; j++) {
            secp384k1_gej_add_ge_var(&summed_pubnonces[j], &summed_pubnonces[j], &nonce_pts[j], NULL);
        }
    }
    return 1;
}

int secp384k1_musig_nonce_agg(const secp384k1_context* ctx, secp384k1_musig_aggnonce *aggnonce, const secp384k1_musig_pubnonce * const* pubnonces, size_t n_pubnonces) {
    secp384k1_gej aggnonce_ptsj[2];
    secp384k1_ge aggnonce_pts[2];
    size_t i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(aggnonce != NULL);
    ARG_CHECK(pubnonces != NULL);
    ARG_CHECK(n_pubnonces > 0);
    for (i = 0; i < n_pubnonces; i++) {
        ARG_CHECK(pubnonces[i] != NULL);
    }

    if (!secp384k1_musig_sum_pubnonces(ctx, aggnonce_ptsj, pubnonces, n_pubnonces)) {
        return 0;
    }
    secp384k1_ge_set_all_gej_var(aggnonce_pts, aggnonce_ptsj, 2);
    secp384k1_musig_aggnonce_save(aggnonce, aggnonce_pts);
    return 1;
}

/* Initializes SHA384 with fixed prefix96 for "MuSig-384/noncecoef". */
static void secp384k1_musig_compute_noncehash_sha384_tagged(secp384k1_sha384 *sha) {
    static const unsigned char prefix96[96] = {
        0xd5, 0x9b, 0x2a, 0xe1, 0x41, 0x85, 0x26, 0x3c,
        0x21, 0x17, 0x89, 0x33, 0xd2, 0xac, 0xd6, 0x0f,
        0x16, 0x08, 0xb8, 0x81, 0xc2, 0xbe, 0xbc, 0xfd,
        0xf0, 0xe9, 0x74, 0x7a, 0xc2, 0xf6, 0x0d, 0xe5,
        0xbf, 0x2b, 0x46, 0x48, 0x5f, 0x08, 0x43, 0x8c,
        0x23, 0xbc, 0xc6, 0x00, 0x10, 0x0b, 0x17, 0x78,
        0xd5, 0x9b, 0x2a, 0xe1, 0x41, 0x85, 0x26, 0x3c,
        0x21, 0x17, 0x89, 0x33, 0xd2, 0xac, 0xd6, 0x0f,
        0x16, 0x08, 0xb8, 0x81, 0xc2, 0xbe, 0xbc, 0xfd,
        0xf0, 0xe9, 0x74, 0x7a, 0xc2, 0xf6, 0x0d, 0xe5,
        0xbf, 0x2b, 0x46, 0x48, 0x5f, 0x08, 0x43, 0x8c,
        0x23, 0xbc, 0xc6, 0x00, 0x10, 0x0b, 0x17, 0x78
    };
    secp384k1_sha384_initialize_prefix96(sha, prefix96);
}

/* tagged_hash(aggnonce[0], aggnonce[1], agg_pk, msg) */
static void secp384k1_musig_compute_noncehash(const secp384k1_hash_ctx *hash_ctx, unsigned char *noncehash, secp384k1_ge *aggnonce, const unsigned char *agg_pk48, const unsigned char *msg) {
    unsigned char buf[49];
    secp384k1_sha384 sha;
    int i;

    secp384k1_musig_compute_noncehash_sha384_tagged(&sha);
    for (i = 0; i < 2; i++) {
        secp384k1_ge_serialize_ext49(buf, &aggnonce[i]);
        secp384k1_sha384_write(hash_ctx, &sha, buf, sizeof(buf));
    }
    secp384k1_sha384_write(hash_ctx, &sha, agg_pk48, 48);
    secp384k1_sha384_write(hash_ctx, &sha, msg, 48);
    secp384k1_sha384_finalize(hash_ctx, &sha, noncehash);
}

/* out_nonce = nonce_pts[0] + b*nonce_pts[1] */
static void secp384k1_effective_nonce(secp384k1_gej *out_nonce, const secp384k1_ge *nonce_pts, const secp384k1_scalar *b) {
    secp384k1_gej tmp;

    secp384k1_gej_set_ge(&tmp, &nonce_pts[1]);
    secp384k1_ecmult(out_nonce, &tmp, b, NULL);
    secp384k1_gej_add_ge_var(out_nonce, out_nonce, &nonce_pts[0], NULL);
}

static void secp384k1_musig_nonce_process_internal(const secp384k1_context *ctx, int *fin_nonce_parity, unsigned char *fin_nonce, secp384k1_scalar *b, secp384k1_ge *aggnonce_pts, const unsigned char *agg_pk48, const unsigned char *msg) {
    unsigned char noncehash[48];
    secp384k1_ge fin_nonce_pt;
    secp384k1_gej fin_nonce_ptj;

    secp384k1_musig_compute_noncehash(&ctx->hash_ctx, noncehash, aggnonce_pts, agg_pk48, msg);
    secp384k1_scalar_set_b48(b, noncehash, NULL);
    /* fin_nonce = aggnonce_pts[0] + b*aggnonce_pts[1] */
    secp384k1_effective_nonce(&fin_nonce_ptj, aggnonce_pts, b);
    secp384k1_ge_set_gej(&fin_nonce_pt, &fin_nonce_ptj);
    if (secp384k1_ge_is_infinity(&fin_nonce_pt)) {
        fin_nonce_pt = secp384k1_ge_const_g;
    }
    /* fin_nonce_pt is not the point at infinity */
    secp384k1_fe_normalize_var(&fin_nonce_pt.x);
    secp384k1_fe_get_b48(fin_nonce, &fin_nonce_pt.x);
    secp384k1_fe_normalize_var(&fin_nonce_pt.y);
    *fin_nonce_parity = secp384k1_fe_is_odd(&fin_nonce_pt.y);
}

int secp384k1_musig_nonce_process(const secp384k1_context* ctx, secp384k1_musig_session *session, const secp384k1_musig_aggnonce *aggnonce, const unsigned char *msg48, const secp384k1_musig_keyagg_cache *keyagg_cache) {
    secp384k1_keyagg_cache_internal cache_i;
    secp384k1_ge aggnonce_pts[2];
    unsigned char fin_nonce[48];
    secp384k1_musig_session_internal session_i;
    unsigned char agg_pk48[48];

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(session != NULL);
    ARG_CHECK(aggnonce != NULL);
    ARG_CHECK(msg48 != NULL);
    ARG_CHECK(keyagg_cache != NULL);

    if (!secp384k1_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
        return 0;
    }
    secp384k1_fe_get_b48(agg_pk48, &cache_i.pk.x);

    if (!secp384k1_musig_aggnonce_load(ctx, aggnonce_pts, aggnonce)) {
        return 0;
    }

    secp384k1_musig_nonce_process_internal(ctx, &session_i.fin_nonce_parity, fin_nonce, &session_i.noncecoef, aggnonce_pts, agg_pk48, msg48);
    secp384k1_schnorrsig_challenge(&ctx->hash_ctx, &session_i.challenge, fin_nonce, msg48, 48, agg_pk48);

    /* If there is a tweak then set `challenge` times `tweak` to the `s`-part.*/
    secp384k1_scalar_set_int(&session_i.s_part, 0);
    if (!secp384k1_scalar_is_zero(&cache_i.tweak)) {
        secp384k1_scalar e_tmp;
        secp384k1_scalar_mul(&e_tmp, &session_i.challenge, &cache_i.tweak);
        if (secp384k1_fe_is_odd(&cache_i.pk.y)) {
            secp384k1_scalar_negate(&e_tmp, &e_tmp);
        }
        session_i.s_part = e_tmp;
    }
    memcpy(session_i.fin_nonce, fin_nonce, sizeof(session_i.fin_nonce));
    secp384k1_musig_session_save(session, &session_i);
    return 1;
}

static void secp384k1_musig_partial_sign_clear(secp384k1_scalar *sk, secp384k1_scalar *k) {
    secp384k1_scalar_clear(sk);
    secp384k1_scalar_clear(&k[0]);
    secp384k1_scalar_clear(&k[1]);
}

int secp384k1_musig_partial_sign(const secp384k1_context* ctx, secp384k1_musig_partial_sig *partial_sig, secp384k1_musig_secnonce *secnonce, const secp384k1_keypair *keypair, const secp384k1_musig_keyagg_cache *keyagg_cache, const secp384k1_musig_session *session) {
    secp384k1_scalar sk;
    secp384k1_ge pk, keypair_pk;
    secp384k1_scalar k[2];
    secp384k1_scalar mu, s;
    secp384k1_keyagg_cache_internal cache_i;
    secp384k1_musig_session_internal session_i;
    int ret;

    VERIFY_CHECK(ctx != NULL);

    ARG_CHECK(secnonce != NULL);
    /* Fails if the magic doesn't match */
    ret = secp384k1_musig_secnonce_load(ctx, k, &pk, secnonce);
    /* Set nonce to zero to avoid nonce reuse. This will cause subsequent calls
     * of this function to fail */
    secp384k1_memzero_explicit(secnonce, sizeof(*secnonce));
    if (!ret) {
        secp384k1_musig_partial_sign_clear(&sk, k);
        return 0;
    }

    ARG_CHECK(partial_sig != NULL);
    ARG_CHECK(keypair != NULL);
    ARG_CHECK(keyagg_cache != NULL);
    ARG_CHECK(session != NULL);

    if (!secp384k1_keypair_load(ctx, &sk, &keypair_pk, keypair)) {
        secp384k1_musig_partial_sign_clear(&sk, k);
        return 0;
    }
    ARG_CHECK(secp384k1_fe_equal(&pk.x, &keypair_pk.x)
              && secp384k1_fe_equal(&pk.y, &keypair_pk.y));
    if (!secp384k1_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
        secp384k1_musig_partial_sign_clear(&sk, k);
        return 0;
    }

    /* Negate sk if secp384k1_fe_is_odd(&cache_i.pk.y)) XOR cache_i.parity_acc.
     * This corresponds to the line "Let d = g*gacc*d' mod n" in the
     * specification. */
    if ((secp384k1_fe_is_odd(&cache_i.pk.y)
         != cache_i.parity_acc)) {
        secp384k1_scalar_negate(&sk, &sk);
    }

    /* Multiply KeyAgg coefficient */
    secp384k1_musig_keyaggcoef(&ctx->hash_ctx, &mu, &cache_i, &pk);
    secp384k1_scalar_mul(&sk, &sk, &mu);

    if (!secp384k1_musig_session_load(ctx, &session_i, session)) {
        secp384k1_musig_partial_sign_clear(&sk, k);
        return 0;
    }

    if (session_i.fin_nonce_parity) {
        secp384k1_scalar_negate(&k[0], &k[0]);
        secp384k1_scalar_negate(&k[1], &k[1]);
    }

    /* Sign */
    secp384k1_scalar_mul(&s, &session_i.challenge, &sk);
    secp384k1_scalar_mul(&k[1], &session_i.noncecoef, &k[1]);
    secp384k1_scalar_add(&k[0], &k[0], &k[1]);
    secp384k1_scalar_add(&s, &s, &k[0]);
    secp384k1_musig_partial_sig_save(partial_sig, &s);
    secp384k1_musig_partial_sign_clear(&sk, k);
    return 1;
}

int secp384k1_musig_partial_sig_verify(const secp384k1_context* ctx, const secp384k1_musig_partial_sig *partial_sig, const secp384k1_musig_pubnonce *pubnonce, const secp384k1_pubkey *pubkey, const secp384k1_musig_keyagg_cache *keyagg_cache, const secp384k1_musig_session *session) {
    secp384k1_keyagg_cache_internal cache_i;
    secp384k1_musig_session_internal session_i;
    secp384k1_scalar mu, e, s;
    secp384k1_gej pkj;
    secp384k1_ge nonce_pts[2];
    secp384k1_gej rj;
    secp384k1_gej tmp;
    secp384k1_ge pkp;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(partial_sig != NULL);
    ARG_CHECK(pubnonce != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(keyagg_cache != NULL);
    ARG_CHECK(session != NULL);

    if (!secp384k1_musig_session_load(ctx, &session_i, session)) {
        return 0;
    }

    if (!secp384k1_musig_pubnonce_load(ctx, nonce_pts, pubnonce)) {
        return 0;
    }
    /* Compute "effective" nonce rj = nonce_pts[0] + b*nonce_pts[1] */
    /* TODO: use multiexp to compute -s*G + e*mu*pubkey + nonce_pts[0] + b*nonce_pts[1] */
    secp384k1_effective_nonce(&rj, nonce_pts, &session_i.noncecoef);

    if (!secp384k1_pubkey_load(ctx, &pkp, pubkey)) {
        return 0;
    }
    if (!secp384k1_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
        return 0;
    }
    /* Multiplying the challenge by the KeyAgg coefficient is equivalent
     * to multiplying the signer's public key by the coefficient, except
     * much easier to do. */
    secp384k1_musig_keyaggcoef(&ctx->hash_ctx, &mu, &cache_i, &pkp);
    secp384k1_scalar_mul(&e, &session_i.challenge, &mu);

    /* Negate e if secp384k1_fe_is_odd(&cache_i.pk.y)) XOR cache_i.parity_acc.
     * This corresponds to the line "Let g' = g*gacc mod n" and the multiplication "g'*e"
     * in the specification. */
    if (secp384k1_fe_is_odd(&cache_i.pk.y)
            != cache_i.parity_acc) {
        secp384k1_scalar_negate(&e, &e);
    }

    if (!secp384k1_musig_partial_sig_load(ctx, &s, partial_sig)) {
        return 0;
    }
    /* Compute -s*G + e*pkj + rj (e already includes the keyagg coefficient mu) */
    secp384k1_scalar_negate(&s, &s);
    secp384k1_gej_set_ge(&pkj, &pkp);
    secp384k1_ecmult(&tmp, &pkj, &e, &s);
    if (session_i.fin_nonce_parity) {
        secp384k1_gej_neg(&rj, &rj);
    }
    secp384k1_gej_add_var(&tmp, &tmp, &rj, NULL);

    return secp384k1_gej_is_infinity(&tmp);
}

int secp384k1_musig_partial_sig_agg(const secp384k1_context* ctx, unsigned char *sig96, const secp384k1_musig_session *session, const secp384k1_musig_partial_sig * const* partial_sigs, size_t n_sigs) {
    size_t i;
    secp384k1_musig_session_internal session_i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig96 != NULL);
    ARG_CHECK(session != NULL);
    ARG_CHECK(partial_sigs != NULL);
    ARG_CHECK(n_sigs > 0);
    for (i = 0; i < n_sigs; i++) {
        ARG_CHECK(partial_sigs[i] != NULL);
    }

    if (!secp384k1_musig_session_load(ctx, &session_i, session)) {
        return 0;
    }
    for (i = 0; i < n_sigs; i++) {
        secp384k1_scalar term;
        if (!secp384k1_musig_partial_sig_load(ctx, &term, partial_sigs[i])) {
            return 0;
        }
        secp384k1_scalar_add(&session_i.s_part, &session_i.s_part, &term);
    }
    secp384k1_scalar_get_b48(&sig96[48], &session_i.s_part);
    memcpy(&sig96[0], session_i.fin_nonce, 48);
    return 1;
}

#endif
