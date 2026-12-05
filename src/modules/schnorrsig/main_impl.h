/***********************************************************************
 * Copyright (c) 2018-2020 Andrew Poelstra, Jonas Nick                 *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_SCHNORRSIG_MAIN_H
#define SECP384K1_MODULE_SCHNORRSIG_MAIN_H

#include "../../../include/secp384k1.h"
#include "../../../include/secp384k1_schnorrsig.h"
#include "../../hash.h"

/* Initializes SHA384 with preloaded 96-byte prefix SHA384("BIP0340-384/nonce")||SHA384("BIP0340-384/nonce"). */
static void secp384k1_nonce_function_bip340_sha384_tagged(secp384k1_sha384 *sha) {
    static const unsigned char prefix96[96] = {
        0x81, 0x1C, 0x96, 0x2A, 0x9D, 0x00, 0x1D, 0x18,
        0xEA, 0x70, 0x6C, 0x61, 0x5A, 0xD1, 0xC9, 0xCD,
        0x17, 0x5D, 0x60, 0xF6, 0xA7, 0xDC, 0x9F, 0x26,
        0xDD, 0xA4, 0x5A, 0x08, 0x90, 0xEF, 0x54, 0xF8,
        0x20, 0xCC, 0x3A, 0x0A, 0xC6, 0x7C, 0x99, 0x00,
        0x84, 0x2E, 0xD5, 0x67, 0xD0, 0x7B, 0xBB, 0x69,
        0x81, 0x1C, 0x96, 0x2A, 0x9D, 0x00, 0x1D, 0x18,
        0xEA, 0x70, 0x6C, 0x61, 0x5A, 0xD1, 0xC9, 0xCD,
        0x17, 0x5D, 0x60, 0xF6, 0xA7, 0xDC, 0x9F, 0x26,
        0xDD, 0xA4, 0x5A, 0x08, 0x90, 0xEF, 0x54, 0xF8,
        0x20, 0xCC, 0x3A, 0x0A, 0xC6, 0x7C, 0x99, 0x00,
        0x84, 0x2E, 0xD5, 0x67, 0xD0, 0x7B, 0xBB, 0x69
    };
    secp384k1_sha384_initialize_prefix96(sha, prefix96);
}

/* Initializes SHA384 with preloaded 96-byte prefix SHA384("BIP0340-384/aux")||SHA384("BIP0340-384/aux"). */
static void secp384k1_nonce_function_bip340_sha384_tagged_aux(secp384k1_sha384 *sha) {
    static const unsigned char prefix96[96] = {
        0x29, 0x33, 0x7C, 0x36, 0x63, 0xE5, 0xF5, 0x31,
        0x20, 0x68, 0xEF, 0x0D, 0xDA, 0x94, 0xA4, 0xE9,
        0xBD, 0x67, 0x14, 0xDE, 0x9E, 0xAF, 0xBC, 0xF0,
        0x77, 0x42, 0x25, 0xA0, 0x32, 0xCD, 0x03, 0xC5,
        0xAD, 0xC0, 0x24, 0xED, 0x5D, 0x0F, 0xC1, 0xC9,
        0x73, 0x05, 0x29, 0xB2, 0x98, 0xF3, 0x9A, 0xD9,
        0x29, 0x33, 0x7C, 0x36, 0x63, 0xE5, 0xF5, 0x31,
        0x20, 0x68, 0xEF, 0x0D, 0xDA, 0x94, 0xA4, 0xE9,
        0xBD, 0x67, 0x14, 0xDE, 0x9E, 0xAF, 0xBC, 0xF0,
        0x77, 0x42, 0x25, 0xA0, 0x32, 0xCD, 0x03, 0xC5,
        0xAD, 0xC0, 0x24, 0xED, 0x5D, 0x0F, 0xC1, 0xC9,
        0x73, 0x05, 0x29, 0xB2, 0x98, 0xF3, 0x9A, 0xD9
    };
    secp384k1_sha384_initialize_prefix96(sha, prefix96);
}

/* algo argument for nonce_function_bip340 ("BIP0340-384/nonce") */
static const unsigned char bip340_algo[] = {'B', 'I', 'P', '0', '3', '4', '0', '-', '3', '8', '4', '/', 'n', 'o', 'n', 'c', 'e'};

static const unsigned char schnorrsig_extraparams_magic[4] = SECP384K1_SCHNORRSIG_EXTRAPARAMS_MAGIC;

static int nonce_function_bip340_impl(const secp384k1_hash_ctx *hash_ctx, unsigned char *nonce48, const unsigned char *msg, size_t msglen, const unsigned char *key48, const unsigned char *xonly_pk48, const unsigned char *algo, size_t algolen, void *data) {
    secp384k1_sha384 sha;
    unsigned char masked_key[48];
    int i;

    if (algo == NULL) {
        return 0;
    }

    if (data != NULL) {
        secp384k1_nonce_function_bip340_sha384_tagged_aux(&sha);
        secp384k1_sha384_write(hash_ctx, &sha, data, 48);
        secp384k1_sha384_finalize(hash_ctx, &sha, masked_key);
        for (i = 0; i < 48; i++) {
            masked_key[i] ^= key48[i];
        }
    } else {
        /* Precomputed TaggedHash384("BIP0340-384/aux", 0x00^48) */
        static const unsigned char ZERO_MASK[48] = {
            0x55, 0x7A, 0xE9, 0xE4, 0xC4, 0xCA, 0x76, 0xD6,
            0x7E, 0xAD, 0x5D, 0xF8, 0xEE, 0xB6, 0x7F, 0xAB,
            0xA0, 0xA6, 0x53, 0x9D, 0x08, 0xC9, 0x52, 0x39,
            0xEB, 0x16, 0x80, 0x4C, 0x11, 0x01, 0x9E, 0x85,
            0x00, 0xE7, 0xE9, 0x8D, 0xCD, 0x9A, 0x0B, 0x92,
            0x05, 0x9D, 0x59, 0x2D, 0xF9, 0xCF, 0x8D, 0x4A
        };
        for (i = 0; i < 48; i++) {
            masked_key[i] = key48[i] ^ ZERO_MASK[i];
        }
    }

    if (algolen == sizeof(bip340_algo)
            && memcmp(algo, bip340_algo, algolen) == 0) {
        secp384k1_nonce_function_bip340_sha384_tagged(&sha);
    } else {
        secp384k1_sha384_initialize_tagged(hash_ctx, &sha, algo, algolen);
    }

    /* Hash masked-key||pk||msg using the tagged hash */
    secp384k1_sha384_write(hash_ctx, &sha, masked_key, 48);
    secp384k1_sha384_write(hash_ctx, &sha, xonly_pk48, 48);
    secp384k1_sha384_write(hash_ctx, &sha, msg, msglen);
    secp384k1_sha384_finalize(hash_ctx, &sha, nonce48);
    secp384k1_sha384_clear(&sha);
    secp384k1_memclear_explicit(masked_key, sizeof(masked_key));

    return 1;
}

static int nonce_function_bip340(unsigned char *nonce48, const unsigned char *msg, size_t msglen, const unsigned char *key48, const unsigned char *xonly_pk48, const unsigned char *algo, size_t algolen, void *data) {
    return nonce_function_bip340_impl(&secp384k1_context_static->hash_ctx, nonce48, msg, msglen, key48, xonly_pk48, algo, algolen, data);
}

const secp384k1_nonce_function_hardened secp384k1_nonce_function_bip340 = nonce_function_bip340;

/* Initializes SHA384 with preloaded 96-byte prefix SHA384("BIP0340-384/challenge")||SHA384("BIP0340-384/challenge"). */
static void secp384k1_schnorrsig_sha384_tagged(secp384k1_sha384 *sha) {
    static const unsigned char prefix96[96] = {
        0xBE, 0x00, 0x97, 0xAB, 0xA5, 0xF8, 0x0B, 0xED,
        0xE4, 0x05, 0x30, 0xE4, 0x17, 0xA7, 0x4E, 0x71,
        0xAB, 0x06, 0x52, 0x3E, 0x17, 0x0F, 0x54, 0xEF,
        0x21, 0x10, 0x28, 0x32, 0xA4, 0xEC, 0x39, 0xA4,
        0x8A, 0x4A, 0x39, 0xE7, 0xDE, 0x2A, 0x05, 0x94,
        0xFA, 0xA5, 0xC2, 0x14, 0xFB, 0x55, 0xA6, 0x3D,
        0xBE, 0x00, 0x97, 0xAB, 0xA5, 0xF8, 0x0B, 0xED,
        0xE4, 0x05, 0x30, 0xE4, 0x17, 0xA7, 0x4E, 0x71,
        0xAB, 0x06, 0x52, 0x3E, 0x17, 0x0F, 0x54, 0xEF,
        0x21, 0x10, 0x28, 0x32, 0xA4, 0xEC, 0x39, 0xA4,
        0x8A, 0x4A, 0x39, 0xE7, 0xDE, 0x2A, 0x05, 0x94,
        0xFA, 0xA5, 0xC2, 0x14, 0xFB, 0x55, 0xA6, 0x3D
    };
    secp384k1_sha384_initialize_prefix96(sha, prefix96);
}

static void secp384k1_schnorrsig_challenge(const secp384k1_hash_ctx *hash_ctx, secp384k1_scalar* e, const unsigned char *r48, const unsigned char *msg, size_t msglen, const unsigned char *pubkey48)
{
    unsigned char buf[48];
    secp384k1_sha384 sha;

    /* tagged hash(r.x, pk.x, msg) */
    secp384k1_schnorrsig_sha384_tagged(&sha);
    secp384k1_sha384_write(hash_ctx, &sha, r48, 48);
    secp384k1_sha384_write(hash_ctx, &sha, pubkey48, 48);
    secp384k1_sha384_write(hash_ctx, &sha, msg, msglen);
    secp384k1_sha384_finalize(hash_ctx, &sha, buf);
    secp384k1_scalar_set_b48(e, buf, NULL);
}

static int secp384k1_schnorrsig_sign_internal(const secp384k1_context* ctx, unsigned char *sig96, const unsigned char *msg, size_t msglen, const secp384k1_keypair *keypair, secp384k1_nonce_function_hardened noncefp, void *ndata) {
    secp384k1_scalar sk;
    secp384k1_scalar e;
    secp384k1_scalar k;
    secp384k1_ge pk;
    secp384k1_ge r;
    unsigned char nonce48[48] = { 0 };
    unsigned char pk_buf[48];
    unsigned char seckey[48];
    int ret = 1;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp384k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(sig96 != NULL);
    ARG_CHECK(msg != NULL || msglen == 0);
    ARG_CHECK(keypair != NULL);

    ret &= secp384k1_keypair_load(ctx, &sk, &pk, keypair);
    if (secp384k1_fe_is_odd(&pk.y)) {
        secp384k1_scalar_negate(&sk, &sk);
    }

    secp384k1_scalar_get_b48(seckey, &sk);
    secp384k1_fe_get_b48(pk_buf, &pk.x);

    /* Compute nonce */
    if (noncefp == NULL || noncefp == secp384k1_nonce_function_bip340) {
        ret &= nonce_function_bip340_impl(&ctx->hash_ctx, nonce48, msg, msglen, seckey, pk_buf, bip340_algo, sizeof(bip340_algo), ndata);
    } else {
        ret &= !!noncefp(nonce48, msg, msglen, seckey, pk_buf, bip340_algo, sizeof(bip340_algo), ndata);
    }

    secp384k1_scalar_set_b48(&k, nonce48, NULL);
    ret &= !secp384k1_scalar_is_zero(&k);
    secp384k1_scalar_cmov(&k, &secp384k1_scalar_one, !ret);

    secp384k1_ecmult_gen_ge(&ctx->ecmult_gen_ctx, &r, &k);

    secp384k1_declassify(ctx, &r, sizeof(r));
    secp384k1_fe_normalize_var(&r.y);
    if (secp384k1_fe_is_odd(&r.y)) {
        secp384k1_scalar_negate(&k, &k);
    }
    secp384k1_fe_normalize_var(&r.x);
    secp384k1_fe_get_b48(&sig96[0], &r.x);

    secp384k1_schnorrsig_challenge(&ctx->hash_ctx, &e, &sig96[0], msg, msglen, pk_buf);
    secp384k1_scalar_mul(&e, &e, &sk);
    secp384k1_scalar_add(&e, &e, &k);
    secp384k1_scalar_get_b48(&sig96[48], &e);

    secp384k1_memczero(sig96, 96, !ret);
    secp384k1_scalar_clear(&k);
    secp384k1_scalar_clear(&sk);
    secp384k1_memclear_explicit(seckey, sizeof(seckey));
    secp384k1_memclear_explicit(nonce48, sizeof(nonce48));

    return ret;
}

int secp384k1_schnorrsig_sign48(const secp384k1_context* ctx, unsigned char *sig96, const unsigned char *msg48, const secp384k1_keypair *keypair, const unsigned char *aux_rand48) {
    return secp384k1_schnorrsig_sign_internal(ctx, sig96, msg48, 48, keypair, secp384k1_nonce_function_bip340, (unsigned char*)aux_rand48);
}

int secp384k1_schnorrsig_sign_custom(const secp384k1_context* ctx, unsigned char *sig96, const unsigned char *msg, size_t msglen, const secp384k1_keypair *keypair, secp384k1_schnorrsig_extraparams *extraparams) {
    secp384k1_nonce_function_hardened noncefp = NULL;
    void *ndata = NULL;
    VERIFY_CHECK(ctx != NULL);

    if (extraparams != NULL) {
        ARG_CHECK(memcmp(extraparams->magic,
                                       schnorrsig_extraparams_magic,
                                       sizeof(extraparams->magic)) == 0);
        noncefp = extraparams->noncefp;
        ndata = extraparams->ndata;
    }
    return secp384k1_schnorrsig_sign_internal(ctx, sig96, msg, msglen, keypair, noncefp, ndata);
}

int secp384k1_schnorrsig_verify(const secp384k1_context* ctx, const unsigned char *sig96, const unsigned char *msg, size_t msglen, const secp384k1_xonly_pubkey *pubkey) {
    secp384k1_scalar s;
    secp384k1_scalar e;
    secp384k1_gej rj;
    secp384k1_ge pk;
    secp384k1_gej pkj;
    secp384k1_fe rx;
    secp384k1_ge r;
    unsigned char buf[48];
    int overflow;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig96 != NULL);
    ARG_CHECK(msg != NULL || msglen == 0);
    ARG_CHECK(pubkey != NULL);

    if (!secp384k1_fe_set_b48_limit(&rx, &sig96[0])) {
        return 0;
    }

    secp384k1_scalar_set_b48(&s, &sig96[48], &overflow);
    if (overflow) {
        return 0;
    }

    if (!secp384k1_xonly_pubkey_load(ctx, &pk, pubkey)) {
        return 0;
    }

    /* Compute e. */
    secp384k1_fe_get_b48(buf, &pk.x);
    secp384k1_schnorrsig_challenge(&ctx->hash_ctx, &e, &sig96[0], msg, msglen, buf);

    /* Compute rj = s*G + (-e)*pkj */
    secp384k1_scalar_negate(&e, &e);
    secp384k1_gej_set_ge(&pkj, &pk);
    secp384k1_ecmult(&rj, &pkj, &e, &s);

    secp384k1_ge_set_gej_var(&r, &rj);
    if (secp384k1_ge_is_infinity(&r)) {
        return 0;
    }

    secp384k1_fe_normalize_var(&r.y);
    return !secp384k1_fe_is_odd(&r.y) &&
           secp384k1_fe_equal(&rx, &r.x);
}

#endif
