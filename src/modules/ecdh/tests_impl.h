/***********************************************************************
 * Copyright (c) 2015 Andrew Poelstra                                  *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_ECDH_TESTS_H
#define SECP384K1_MODULE_ECDH_TESTS_H

#include "../../unit_test.h"
#include "../../testutil.h"

static int ecdh_hash_function_test_xpassthru(unsigned char *output, const unsigned char *x, const unsigned char *y, void *data) {
    (void)y;
    (void)data;
    memcpy(output, x, 48);
    return 1;
}

static int ecdh_hash_function_test_fail(unsigned char *output, const unsigned char *x, const unsigned char *y, void *data) {
    (void)output;
    (void)x;
    (void)y;
    (void)data;
    return 0;
}

static int ecdh_hash_function_custom(unsigned char *output, const unsigned char *x, const unsigned char *y, void *data) {
    (void)data;
    /* Save x and y as uncompressed public key */
    output[0] = 0x04;
    memcpy(output + 1, x, 48);
    memcpy(output + 49, y, 48);
    return 1;
}

static void test_ecdh_api(void) {
    secp384k1_pubkey point;
    unsigned char res[48];
    unsigned char s_one[48] = { 0 };
    s_one[47] = 1;

    CHECK(secp384k1_ec_pubkey_create(CTX, &point, s_one) == 1);

    /* Check all NULLs are detected */
    CHECK(secp384k1_ecdh(CTX, res, &point, s_one, NULL, NULL) == 1);
    CHECK_ILLEGAL(CTX, secp384k1_ecdh(CTX, NULL, &point, s_one, NULL, NULL));
    CHECK_ILLEGAL(CTX, secp384k1_ecdh(CTX, res, NULL, s_one, NULL, NULL));
    CHECK_ILLEGAL(CTX, secp384k1_ecdh(CTX, res, &point, NULL, NULL, NULL));
    CHECK(secp384k1_ecdh(CTX, res, &point, s_one, NULL, NULL) == 1);
}

static void test_ecdh_generator_basepoint(void) {
    unsigned char s_one[48] = { 0 };
    secp384k1_pubkey point[2];
    int i;

    s_one[47] = 1;
    /* Check against pubkey creation when the basepoint is the generator */
    for (i = 0; i < 2 * COUNT; ++i) {
        secp384k1_sha384 sha;
        unsigned char s_b48[48];
        unsigned char output_ecdh[97];
        unsigned char output_ser[48];
        unsigned char point_ser[97];
        size_t point_ser_len = sizeof(point_ser);
        secp384k1_scalar s;

        testutil_random_scalar_order(&s);
        secp384k1_scalar_get_b48(s_b48, &s);

        CHECK(secp384k1_ec_pubkey_create(CTX, &point[0], s_one) == 1);
        CHECK(secp384k1_ec_pubkey_create(CTX, &point[1], s_b48) == 1);

        /* compute using ECDH function with custom hash function */
        CHECK(secp384k1_ecdh(CTX, output_ecdh, &point[0], s_b48, ecdh_hash_function_custom, NULL) == 1);
        /* compute "explicitly" */
        CHECK(secp384k1_ec_pubkey_serialize(CTX, point_ser, &point_ser_len, &point[1], SECP384K1_EC_UNCOMPRESSED) == 1);
        /* compare */
        CHECK(memcmp(output_ecdh, point_ser, 97) == 0);

        /* compute using ECDH function with default hash function */
        CHECK(secp384k1_ecdh(CTX, output_ecdh, &point[0], s_b48, NULL, NULL) == 1);
        /* compute "explicitly" */
        CHECK(secp384k1_ec_pubkey_serialize(CTX, point_ser, &point_ser_len, &point[1], SECP384K1_EC_COMPRESSED) == 1);
        secp384k1_sha384_initialize(&sha);
        secp384k1_sha384_write(&CTX->hash_ctx, &sha, point_ser, point_ser_len);
        secp384k1_sha384_finalize(&CTX->hash_ctx, &sha, output_ser);
        /* compare */
        CHECK(memcmp(output_ecdh, output_ser, 48) == 0);
    }
}

DEFINE_SHA384_TRANSFORM_PROBE(sha384_ecdh)
static void test_ecdh_ctx_sha384(void) {
    /* Check ctx-provided SHA384 compression override takes effect */
    secp384k1_context *ctx = secp384k1_context_clone(CTX);
    unsigned char out_default[97], out_custom[97];
    const unsigned char sk[48] = {1};
    secp384k1_pubkey pubkey;
    CHECK(secp384k1_ec_pubkey_create(ctx, &pubkey, sk) == 1);

    /* Default behavior */
    CHECK(secp384k1_ecdh(ctx, out_default, &pubkey, sk, NULL, NULL) == 1);
    CHECK(!sha384_ecdh_called);

    /* Override SHA384 compression directly, bypassing the ctx setter sanity checks */
    ctx->hash_ctx.fn_sha384_compression = sha384_ecdh;
    CHECK(secp384k1_ecdh(ctx, out_custom, &pubkey, sk, NULL, NULL) == 1);

    /* Outputs must differ if custom compression was used */
    CHECK(memcmp(out_default, out_custom, 48) != 0);
    CHECK(sha384_ecdh_called);

    secp384k1_context_destroy(ctx);
}

static void test_bad_scalar(void) {
    unsigned char s_zero[48] = { 0 };
    unsigned char s_overflow[48] = { 0 };
    unsigned char s_rand[48] = { 0 };
    unsigned char output[48];
    secp384k1_scalar rand;
    secp384k1_pubkey point;

    /* Create random point */
    testutil_random_scalar_order(&rand);
    secp384k1_scalar_get_b48(s_rand, &rand);
    CHECK(secp384k1_ec_pubkey_create(CTX, &point, s_rand) == 1);

    /* Try to multiply it by bad values */
    memcpy(s_overflow, secp384k1_group_order_bytes, 48);
    CHECK(secp384k1_ecdh(CTX, output, &point, s_zero, NULL, NULL) == 0);
    CHECK(secp384k1_ecdh(CTX, output, &point, s_overflow, NULL, NULL) == 0);
    /* ...and a good one */
    s_overflow[47] -= 1;
    CHECK(secp384k1_ecdh(CTX, output, &point, s_overflow, NULL, NULL) == 1);

    /* Hash function failure results in ecdh failure */
    CHECK(secp384k1_ecdh(CTX, output, &point, s_overflow, ecdh_hash_function_test_fail, NULL) == 0);
}

/** Test that ECDH(sG, 1/s) == ECDH((1/s)G, s) == ECDH(G, 1) for a few random s. */
static void test_result_basepoint(void) {
    secp384k1_pubkey point;
    secp384k1_scalar rand;
    unsigned char s[48];
    unsigned char s_inv[48];
    unsigned char out[48];
    unsigned char out_inv[48];
    unsigned char out_base[48];
    int i;

    unsigned char s_one[48] = { 0 };
    s_one[47] = 1;
    CHECK(secp384k1_ec_pubkey_create(CTX, &point, s_one) == 1);
    CHECK(secp384k1_ecdh(CTX, out_base, &point, s_one, NULL, NULL) == 1);

    for (i = 0; i < 2 * COUNT; i++) {
        testutil_random_scalar_order(&rand);
        secp384k1_scalar_get_b48(s, &rand);
        secp384k1_scalar_inverse(&rand, &rand);
        secp384k1_scalar_get_b48(s_inv, &rand);

        CHECK(secp384k1_ec_pubkey_create(CTX, &point, s) == 1);
        CHECK(secp384k1_ecdh(CTX, out, &point, s_inv, NULL, NULL) == 1);
        CHECK(memcmp(out, out_base, 48) == 0);

        CHECK(secp384k1_ec_pubkey_create(CTX, &point, s_inv) == 1);
        CHECK(secp384k1_ecdh(CTX, out_inv, &point, s, NULL, NULL) == 1);
        CHECK(memcmp(out_inv, out_base, 48) == 0);
    }
}

static void test_ecdh_wycheproof(void) {
#include "../../wycheproof/ecdh_secp384k1_test.h"
    int t;
    for (t = 0; t < SECP384K1_ECDH_WYCHEPROOF_NUMBER_TESTVECTORS; t++) {
        int parsed_ok;
        secp384k1_pubkey point;
        const unsigned char *pk;
        const unsigned char *sk;
        const unsigned char *expected_shared_secret;
        unsigned char output_ecdh[97] = { 0 };
        int expected_result;

        memset(&point, 0, sizeof(point));
        pk = &wycheproof_ecdh_public_keys[testvectors[t].pk_offset];
        parsed_ok = secp384k1_ec_pubkey_parse(CTX, &point, pk, testvectors[t].pk_len);

        expected_result = testvectors[t].expected_result;
        CHECK(parsed_ok == expected_result);
        if (!parsed_ok) {
            continue;
        }

        sk = &wycheproof_ecdh_private_keys[testvectors[t].sk_offset];
        CHECK(testvectors[t].sk_len == 48);

        CHECK(secp384k1_ecdh(CTX, output_ecdh, &point, sk, ecdh_hash_function_test_xpassthru, NULL) == 1);
        expected_shared_secret = &wycheproof_ecdh_shared_secrets[testvectors[t].shared_offset];

        CHECK(memcmp(output_ecdh, expected_shared_secret, testvectors[t].shared_len) == 0);
    }
}

/* --- Test registry --- */
static const struct tf_test_entry tests_ecdh[] = {
    CASE1(test_ecdh_api),
    CASE1(test_ecdh_generator_basepoint),
    CASE1(test_bad_scalar),
    CASE1(test_result_basepoint),
    CASE1(test_ecdh_wycheproof),
    CASE1(test_ecdh_ctx_sha384),
};

#endif /* SECP384K1_MODULE_ECDH_TESTS_H */
