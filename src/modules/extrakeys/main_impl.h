/***********************************************************************
 * Copyright (c) 2020 Jonas Nick                                       *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_EXTRAKEYS_MAIN_H
#define SECP384K1_MODULE_EXTRAKEYS_MAIN_H

#include "../../../include/secp384k1.h"
#include "../../../include/secp384k1_extrakeys.h"
#include "../../util.h"

static SECP384K1_INLINE int secp384k1_xonly_pubkey_load(const secp384k1_context* ctx, secp384k1_ge *ge, const secp384k1_xonly_pubkey *pubkey) {
    return secp384k1_pubkey_load(ctx, ge, (const secp384k1_pubkey *) pubkey);
}

static SECP384K1_INLINE void secp384k1_xonly_pubkey_save(secp384k1_xonly_pubkey *pubkey, secp384k1_ge *ge) {
#ifdef VERIFY
    /* ensure that the group element's Y coordinate is even, as per definition of x-only public keys */
    secp384k1_fe y = ge->y;
    secp384k1_fe_normalize_var(&y);
    VERIFY_CHECK(!secp384k1_fe_is_odd(&y));
#endif

    secp384k1_pubkey_save((secp384k1_pubkey *) pubkey, ge);
}

int secp384k1_xonly_pubkey_parse(const secp384k1_context* ctx, secp384k1_xonly_pubkey *pubkey, const unsigned char *input48) {
    secp384k1_ge pk;
    secp384k1_fe x;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    memset(pubkey, 0, sizeof(*pubkey));
    ARG_CHECK(input48 != NULL);

    if (!secp384k1_fe_set_b48_limit(&x, input48)) {
        return 0;
    }
    if (!secp384k1_ge_set_xo_var(&pk, &x, 0)) {
        return 0;
    }
    if (!secp384k1_ge_is_in_correct_subgroup(&pk)) {
        return 0;
    }
    secp384k1_xonly_pubkey_save(pubkey, &pk);
    return 1;
}

int secp384k1_xonly_pubkey_serialize(const secp384k1_context* ctx, unsigned char *output48, const secp384k1_xonly_pubkey *pubkey) {
    secp384k1_ge pk;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output48 != NULL);
    memset(output48, 0, 48);
    ARG_CHECK(pubkey != NULL);

    if (!secp384k1_xonly_pubkey_load(ctx, &pk, pubkey)) {
        return 0;
    }
    secp384k1_fe_get_b48(output48, &pk.x);
    return 1;
}

int secp384k1_xonly_pubkey_cmp(const secp384k1_context* ctx, const secp384k1_xonly_pubkey* pk0, const secp384k1_xonly_pubkey* pk1) {
    unsigned char out[2][48];
    const secp384k1_xonly_pubkey* pk[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    pk[0] = pk0; pk[1] = pk1;
    for (i = 0; i < 2; i++) {
        if (!secp384k1_xonly_pubkey_serialize(ctx, out[i], pk[i])) {
            memset(out[i], 0, sizeof(out[i]));
        }
    }
    return memcmp(out[0], out[1], sizeof(out[1]));
}

/** Keeps a group element as is if it has an even Y and otherwise negates it.
 *  y_parity is set to 0 in the former case and to 1 in the latter case.
 *  Requires that the coordinates of r are normalized. */
static int secp384k1_extrakeys_ge_even_y(secp384k1_ge *r) {
    int y_parity = 0;
    VERIFY_CHECK(!secp384k1_ge_is_infinity(r));

    if (secp384k1_fe_is_odd(&r->y)) {
        secp384k1_fe_negate(&r->y, &r->y, 1);
        y_parity = 1;
    }
    return y_parity;
}

int secp384k1_xonly_pubkey_from_pubkey(const secp384k1_context* ctx, secp384k1_xonly_pubkey *xonly_pubkey, int *pk_parity, const secp384k1_pubkey *pubkey) {
    secp384k1_ge pk;
    int tmp;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(xonly_pubkey != NULL);
    ARG_CHECK(pubkey != NULL);

    if (!secp384k1_pubkey_load(ctx, &pk, pubkey)) {
        return 0;
    }
    tmp = secp384k1_extrakeys_ge_even_y(&pk);
    if (pk_parity != NULL) {
        *pk_parity = tmp;
    }
    secp384k1_xonly_pubkey_save(xonly_pubkey, &pk);
    return 1;
}

int secp384k1_xonly_pubkey_tweak_add(const secp384k1_context* ctx, secp384k1_pubkey *output_pubkey, const secp384k1_xonly_pubkey *internal_pubkey, const unsigned char *tweak48) {
    secp384k1_ge pk;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output_pubkey != NULL);
    memset(output_pubkey, 0, sizeof(*output_pubkey));
    ARG_CHECK(internal_pubkey != NULL);
    ARG_CHECK(tweak48 != NULL);

    if (!secp384k1_xonly_pubkey_load(ctx, &pk, internal_pubkey)
        || !secp384k1_ec_pubkey_tweak_add_helper(&pk, tweak48)) {
        return 0;
    }
    secp384k1_pubkey_save(output_pubkey, &pk);
    return 1;
}

int secp384k1_xonly_pubkey_tweak_add_check(const secp384k1_context* ctx, const unsigned char *tweaked_pubkey48, int tweaked_pk_parity, const secp384k1_xonly_pubkey *internal_pubkey, const unsigned char *tweak48) {
    secp384k1_ge pk;
    unsigned char pk_expected48[48];

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(internal_pubkey != NULL);
    ARG_CHECK(tweaked_pubkey48 != NULL);
    ARG_CHECK(tweak48 != NULL);

    if (!secp384k1_xonly_pubkey_load(ctx, &pk, internal_pubkey)
        || !secp384k1_ec_pubkey_tweak_add_helper(&pk, tweak48)) {
        return 0;
    }
    secp384k1_fe_normalize_var(&pk.x);
    secp384k1_fe_normalize_var(&pk.y);
    secp384k1_fe_get_b48(pk_expected48, &pk.x);

    return memcmp(&pk_expected48, tweaked_pubkey48, 48) == 0
            && secp384k1_fe_is_odd(&pk.y) == tweaked_pk_parity;
}

static void secp384k1_keypair_save(secp384k1_keypair *keypair, const secp384k1_scalar *sk, secp384k1_ge *pk) {
    secp384k1_scalar_get_b48(&keypair->data[0], sk);
    secp384k1_pubkey_save((secp384k1_pubkey *)&keypair->data[48], pk);
}


static int secp384k1_keypair_seckey_load(const secp384k1_context* ctx, secp384k1_scalar *sk, const secp384k1_keypair *keypair) {
    int ret;

    ret = secp384k1_scalar_set_b48_seckey(sk, &keypair->data[0]);
    /* We can declassify ret here because sk is only zero if a keypair function
     * failed (which zeroes the keypair) and its return value is ignored. */
    secp384k1_declassify(ctx, &ret, sizeof(ret));
    ARG_CHECK(ret);
    return ret;
}

/* Load a keypair into pk and sk (if non-NULL). This function declassifies pk
 * and ARG_CHECKs that the keypair is not invalid. It always initializes sk and
 * pk with dummy values. */
static int secp384k1_keypair_load(const secp384k1_context* ctx, secp384k1_scalar *sk, secp384k1_ge *pk, const secp384k1_keypair *keypair) {
    int ret;
    const secp384k1_pubkey *pubkey = (const secp384k1_pubkey *)&keypair->data[48];

    /* Need to declassify the pubkey because pubkey_load ARG_CHECKs if it's
     * invalid. */
    secp384k1_declassify(ctx, pubkey, sizeof(*pubkey));
    ret = secp384k1_pubkey_load(ctx, pk, pubkey);
    if (sk != NULL) {
        ret = ret && secp384k1_keypair_seckey_load(ctx, sk, keypair);
    }
    if (!ret) {
        *pk = secp384k1_ge_const_g;
        if (sk != NULL) {
            *sk = secp384k1_scalar_one;
        }
    }
    return ret;
}

int secp384k1_keypair_create(const secp384k1_context* ctx, secp384k1_keypair *keypair, const unsigned char *seckey48) {
    secp384k1_scalar sk;
    secp384k1_ge pk;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(keypair != NULL);
    memset(keypair, 0, sizeof(*keypair));
    ARG_CHECK(secp384k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(seckey48 != NULL);

    ret = secp384k1_ec_pubkey_create_helper(&ctx->ecmult_gen_ctx, &sk, &pk, seckey48);
    secp384k1_keypair_save(keypair, &sk, &pk);
    secp384k1_memczero(keypair, sizeof(*keypair), !ret);

    secp384k1_scalar_clear(&sk);
    return ret;
}

int secp384k1_keypair_sec(const secp384k1_context* ctx, unsigned char *seckey, const secp384k1_keypair *keypair) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);
    memset(seckey, 0, 48);
    ARG_CHECK(keypair != NULL);

    memcpy(seckey, &keypair->data[0], 48);
    return 1;
}

int secp384k1_keypair_pub(const secp384k1_context* ctx, secp384k1_pubkey *pubkey, const secp384k1_keypair *keypair) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    memset(pubkey, 0, sizeof(*pubkey));
    ARG_CHECK(keypair != NULL);

    memcpy(pubkey->data, &keypair->data[48], sizeof(*pubkey));
    return 1;
}

int secp384k1_keypair_xonly_pub(const secp384k1_context* ctx, secp384k1_xonly_pubkey *pubkey, int *pk_parity, const secp384k1_keypair *keypair) {
    secp384k1_ge pk;
    int tmp;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    memset(pubkey, 0, sizeof(*pubkey));
    ARG_CHECK(keypair != NULL);

    if (!secp384k1_keypair_load(ctx, NULL, &pk, keypair)) {
        return 0;
    }
    tmp = secp384k1_extrakeys_ge_even_y(&pk);
    if (pk_parity != NULL) {
        *pk_parity = tmp;
    }
    secp384k1_xonly_pubkey_save(pubkey, &pk);

    return 1;
}

int secp384k1_keypair_xonly_tweak_add(const secp384k1_context* ctx, secp384k1_keypair *keypair, const unsigned char *tweak48) {
    secp384k1_ge pk;
    secp384k1_scalar sk;
    int y_parity;
    int ret;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(keypair != NULL);
    ARG_CHECK(tweak48 != NULL);

    ret = secp384k1_keypair_load(ctx, &sk, &pk, keypair);
    memset(keypair, 0, sizeof(*keypair));

    y_parity = secp384k1_extrakeys_ge_even_y(&pk);
    if (y_parity == 1) {
        secp384k1_scalar_negate(&sk, &sk);
    }

    ret &= secp384k1_ec_seckey_tweak_add_helper(&sk, tweak48);
    ret &= secp384k1_ec_pubkey_tweak_add_helper(&pk, tweak48);

    secp384k1_declassify(ctx, &ret, sizeof(ret));
    if (ret) {
        secp384k1_keypair_save(keypair, &sk, &pk);
    }

    secp384k1_scalar_clear(&sk);
    return ret;
}

#endif
