/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_ELLSWIFT_TESTS_EXHAUSTIVE_H
#define SECP384K1_MODULE_ELLSWIFT_TESTS_EXHAUSTIVE_H

#include "../../../include/secp384k1_ellswift.h"
#include "main_impl.h"

static void test_exhaustive_ellswift(const secp384k1_context *ctx, const secp384k1_ge *group) {
    int i;

    /* Note that SwiftEC/ElligatorSwift are inherently curve operations, not
     * group operations, and this test only checks the curve points which are in
     * a tiny subgroup. In that sense it can't be really seen as exhaustive as
     * it doesn't (and for computational reasons obviously cannot) test the
     * entire domain ellswift operates under. */
    for (i = 1; i < EXHAUSTIVE_TEST_ORDER; i++) {
        secp384k1_scalar scalar_i;
        unsigned char sec48[48];
        unsigned char ell96[96];
        secp384k1_pubkey pub_decoded;
        secp384k1_ge ge_decoded;

        /* Construct ellswift pubkey from exhaustive loop scalar i. */
        secp384k1_scalar_set_int(&scalar_i, i);
        secp384k1_scalar_get_b48(sec48, &scalar_i);
        CHECK(secp384k1_ellswift_create(ctx, ell96, sec48, NULL));

        /* Decode ellswift pubkey and check that it matches the precomputed group element. */
        CHECK(secp384k1_ellswift_decode(ctx, &pub_decoded, ell96) == 1);
        CHECK(secp384k1_pubkey_load(ctx, &ge_decoded, &pub_decoded) == 1);
        CHECK(secp384k1_ge_eq_var(&ge_decoded, &group[i]));
    }
}

#endif
