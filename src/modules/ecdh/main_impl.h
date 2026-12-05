/***********************************************************************
 * Copyright (c) 2015 Andrew Poelstra                                  *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_ECDH_MAIN_H
#define SECP384K1_MODULE_ECDH_MAIN_H

#include "../../../include/secp384k1_ecdh.h"
#include "../../ecmult_const_impl.h"

static int ecdh_hash_function_sha384_impl(const secp384k1_hash_ctx *hash_ctx, unsigned char *output, const unsigned char *x48, const unsigned char *y48, void *data) {
    unsigned char version = (y48[47] & 0x01) | 0x02;
    secp384k1_sha384 sha;
    (void)data;

    secp384k1_sha384_initialize(&sha);
    secp384k1_sha384_write(hash_ctx, &sha, &version, 1);
    secp384k1_sha384_write(hash_ctx, &sha, x48, 48);
    secp384k1_sha384_finalize(hash_ctx, &sha, output);
    secp384k1_sha384_clear(&sha);

    return 1;
}

static int ecdh_hash_function_sha384(unsigned char *output, const unsigned char *x48, const unsigned char *y48, void *data) {
    return ecdh_hash_function_sha384_impl(&secp384k1_context_static->hash_ctx, output, x48, y48, data);
}

const secp384k1_ecdh_hash_function secp384k1_ecdh_hash_function_sha384 = ecdh_hash_function_sha384;
const secp384k1_ecdh_hash_function secp384k1_ecdh_hash_function_default = ecdh_hash_function_sha384;

int secp384k1_ecdh(const secp384k1_context* ctx, unsigned char *output, const secp384k1_pubkey *point, const unsigned char *scalar, secp384k1_ecdh_hash_function hashfp, void *data) {
    int ret = 0;
    int is_sec_valid;
    secp384k1_ge pt;
    secp384k1_scalar s;
    unsigned char x[48];
    unsigned char y[48];

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output != NULL);
    ARG_CHECK(point != NULL);
    ARG_CHECK(scalar != NULL);

    secp384k1_pubkey_load(ctx, &pt, point);
    is_sec_valid = secp384k1_scalar_set_b48_seckey(&s, scalar);
    secp384k1_scalar_cmov(&s, &secp384k1_scalar_one, !is_sec_valid);

    secp384k1_ecmult_const_ge(&pt, &pt, &s);

    /* Compute a hash of the point */
    secp384k1_fe_normalize(&pt.x);
    secp384k1_fe_normalize(&pt.y);
    secp384k1_fe_get_b48(x, &pt.x);
    secp384k1_fe_get_b48(y, &pt.y);

    if (hashfp == NULL || hashfp == secp384k1_ecdh_hash_function_sha384) {
        /* Use ctx-aware function by default */
        ret = ecdh_hash_function_sha384_impl(&ctx->hash_ctx, output, x, y, data);
    } else {
        ret = hashfp(output, x, y, data);
    }

    secp384k1_memclear_explicit(x, sizeof(x));
    secp384k1_memclear_explicit(y, sizeof(y));
    secp384k1_scalar_clear(&s);
    secp384k1_ge_clear(&pt);

    return (!!ret) & is_sec_valid;
}

#endif /* SECP384K1_MODULE_ECDH_MAIN_H */
