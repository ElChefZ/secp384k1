/***********************************************************************
 * Copyright (c) 2020 Jonas Nick                                       *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_EXTRAKEYS_TESTS_H
#define SECP384K1_MODULE_EXTRAKEYS_TESTS_H

#include "../../../include/secp384k1_extrakeys.h"
#include "../../unit_test.h"

static void test_xonly_pubkey(void) {
    secp384k1_pubkey pk;
    secp384k1_xonly_pubkey xonly_pk, xonly_pk_tmp;
    secp384k1_ge pk1;
    secp384k1_ge pk2;
    secp384k1_fe y;
    unsigned char sk[48];
    unsigned char xy_sk[48];
    unsigned char buf48[48];
    unsigned char ones48[48];
    unsigned char zeros96[96] = { 0 };
    int pk_parity;
    int i;

    testrand384(sk);
    memset(ones48, 0xFF, 48);
    testrand384(xy_sk);
    CHECK(secp384k1_ec_pubkey_create(CTX, &pk, sk) == 1);
    CHECK(secp384k1_xonly_pubkey_from_pubkey(CTX, &xonly_pk, &pk_parity, &pk) == 1);

    /* Test xonly_pubkey_from_pubkey */
    CHECK(secp384k1_xonly_pubkey_from_pubkey(CTX, &xonly_pk, &pk_parity, &pk) == 1);
    CHECK_ILLEGAL(CTX, secp384k1_xonly_pubkey_from_pubkey(CTX, NULL, &pk_parity, &pk));
    CHECK(secp384k1_xonly_pubkey_from_pubkey(CTX, &xonly_pk, NULL, &pk) == 1);
    CHECK_ILLEGAL(CTX, secp384k1_xonly_pubkey_from_pubkey(CTX, &xonly_pk, &pk_parity, NULL));
    memset(&pk, 0, sizeof(pk));
    CHECK_ILLEGAL(CTX, secp384k1_xonly_pubkey_from_pubkey(CTX, &xonly_pk, &pk_parity, &pk));

    /* Choose a secret key such that the resulting pubkey and xonly_pubkey match (even Y). */
    memset(sk, 0, sizeof(sk));
    sk[0] = 1;
    CHECK(secp384k1_ec_pubkey_create(CTX, &pk, sk) == 1);
    CHECK(secp384k1_xonly_pubkey_from_pubkey(CTX, &xonly_pk, &pk_parity, &pk) == 1);
    CHECK(memcmp(&pk, &xonly_pk, sizeof(pk)) == 0);
    CHECK(pk_parity == 0);

    /* Choose a secret key such that pubkey and xonly_pubkey are each others negation (odd Y). */
    sk[0] = 4;
    CHECK(secp384k1_ec_pubkey_create(CTX, &pk, sk) == 1);
    CHECK(secp384k1_xonly_pubkey_from_pubkey(CTX, &xonly_pk, &pk_parity, &pk) == 1);
    CHECK(memcmp(&xonly_pk, &pk, sizeof(xonly_pk)) != 0);
    CHECK(pk_parity == 1);
    CHECK(secp384k1_pubkey_load(CTX, &pk1, &pk) == 1);
    CHECK(secp384k1_pubkey_load(CTX, &pk2, (secp384k1_pubkey *) &xonly_pk) == 1);
    CHECK(secp384k1_fe_equal(&pk1.x, &pk2.x) == 1);
    secp384k1_fe_negate(&y, &pk2.y, 1);
    CHECK(secp384k1_fe_equal(&pk1.y, &y) == 1);

    /* Test xonly_pubkey_serialize and xonly_pubkey_parse */
    CHECK_ILLEGAL(CTX, secp384k1_xonly_pubkey_serialize(CTX, NULL, &xonly_pk));
    CHECK_ILLEGAL(CTX, secp384k1_xonly_pubkey_serialize(CTX, buf48, NULL));
    CHECK(memcmp(buf48, zeros96, 48) == 0);
    {
        /* A pubkey filled with 0s will fail to serialize due to pubkey_load special casing. */
        secp384k1_xonly_pubkey pk_tmp;
        memset(&pk_tmp, 0, sizeof(pk_tmp));
        /* pubkey_load calls illegal callback */
        CHECK_ILLEGAL(CTX, secp384k1_xonly_pubkey_serialize(CTX, buf48, &pk_tmp));
    }

    CHECK(secp384k1_xonly_pubkey_serialize(CTX, buf48, &xonly_pk) == 1);
    CHECK_ILLEGAL(CTX, secp384k1_xonly_pubkey_parse(CTX, NULL, buf48));
    CHECK_ILLEGAL(CTX, secp384k1_xonly_pubkey_parse(CTX, &xonly_pk, NULL));

    /* Serialization and parse roundtrip */
    CHECK(secp384k1_xonly_pubkey_from_pubkey(CTX, &xonly_pk, NULL, &pk) == 1);
    CHECK(secp384k1_xonly_pubkey_serialize(CTX, buf48, &xonly_pk) == 1);
    CHECK(secp384k1_xonly_pubkey_parse(CTX, &xonly_pk_tmp, buf48) == 1);
    CHECK(memcmp(&xonly_pk, &xonly_pk_tmp, sizeof(xonly_pk)) == 0);

    /* Test parsing invalid field elements */
    memset(&xonly_pk, 1, sizeof(xonly_pk));
    /* Overflowing field element */
    CHECK(secp384k1_xonly_pubkey_parse(CTX, &xonly_pk, ones48) == 0);
    CHECK(memcmp(&xonly_pk, zeros96, sizeof(xonly_pk)) == 0);
    memset(&xonly_pk, 1, sizeof(xonly_pk));
    /* There's no point with x-coordinate 0 on secp384k1 */
    CHECK(secp384k1_xonly_pubkey_parse(CTX, &xonly_pk, zeros96) == 0);
    CHECK(memcmp(&xonly_pk, zeros96, sizeof(xonly_pk)) == 0);
    for (i = 0; i < COUNT; i++) {
        unsigned char rand49[49];
        testrand384(&rand49[1]);
        rand49[0] = SECP384K1_TAG_PUBKEY_EVEN;
        if (!secp384k1_ec_pubkey_parse(CTX, &pk, rand49, 49)) {
            memset(&xonly_pk, 1, sizeof(xonly_pk));
            CHECK(secp384k1_xonly_pubkey_parse(CTX, &xonly_pk, &rand49[1]) == 0);
            CHECK(memcmp(&xonly_pk, zeros96, sizeof(xonly_pk)) == 0);
        } else {
            CHECK(secp384k1_xonly_pubkey_parse(CTX, &xonly_pk, &rand49[1]) == 1);
        }
    }
}

static void test_xonly_pubkey_comparison(void) {
    unsigned char pk1_ser[48] = {
        0xB3, 0xA5, 0xAB, 0x06, 0xE2, 0x0C, 0xDD, 0x14,
        0xC3, 0xCB, 0x8F, 0x5A, 0x78, 0xB7, 0x4A, 0xE8,
        0xBD, 0xE5, 0x93, 0xEC, 0x2A, 0x05, 0xD5, 0x90,
        0x99, 0xEB, 0x4F, 0x33, 0xDF, 0x15, 0x91, 0xDB,
        0x5E, 0x47, 0x33, 0x70, 0x21, 0xA9, 0x30, 0xA6,
        0x4D, 0x6A, 0x11, 0xFE, 0x62, 0xD2, 0xD2, 0x74
    };
    const unsigned char pk2_ser[48] = {
        0xE9, 0x01, 0xE5, 0xC6, 0x1D, 0xAE, 0x2E, 0xE2,
        0x45, 0xA3, 0xE8, 0xA0, 0x03, 0x74, 0x78, 0x05,
        0x3E, 0xD7, 0x24, 0x3D, 0x78, 0x0A, 0xD9, 0x14,
        0x8B, 0x94, 0x61, 0x21, 0x6F, 0xA6, 0x54, 0xE7,
        0xFE, 0x7E, 0x6A, 0x48, 0x03, 0x14, 0x27, 0xCA,
        0x24, 0x9C, 0x02, 0xAF, 0x63, 0xF9, 0x6C, 0xCC
    };
    secp384k1_xonly_pubkey pk1;
    secp384k1_xonly_pubkey pk2;

    CHECK(secp384k1_xonly_pubkey_parse(CTX, &pk1, pk1_ser) == 1);
    CHECK(secp384k1_xonly_pubkey_parse(CTX, &pk2, pk2_ser) == 1);

    CHECK_ILLEGAL_VOID(CTX, CHECK(secp384k1_xonly_pubkey_cmp(CTX, NULL, &pk2) < 0));
    CHECK_ILLEGAL_VOID(CTX, CHECK(secp384k1_xonly_pubkey_cmp(CTX, &pk1, NULL) > 0));
    CHECK(secp384k1_xonly_pubkey_cmp(CTX, &pk1, &pk2) < 0);
    CHECK(secp384k1_xonly_pubkey_cmp(CTX, &pk2, &pk1) > 0);
    CHECK(secp384k1_xonly_pubkey_cmp(CTX, &pk1, &pk1) == 0);
    CHECK(secp384k1_xonly_pubkey_cmp(CTX, &pk2, &pk2) == 0);
    memset(&pk1, 0, sizeof(pk1)); /* illegal pubkey */
    CHECK_ILLEGAL_VOID(CTX, CHECK(secp384k1_xonly_pubkey_cmp(CTX, &pk1, &pk2) < 0));
    {
        int32_t ecount = 0;
        secp384k1_context_set_illegal_callback(CTX, counting_callback_fn, &ecount);
        CHECK(secp384k1_xonly_pubkey_cmp(CTX, &pk1, &pk1) == 0);
        CHECK(ecount == 2);
        secp384k1_context_set_illegal_callback(CTX, NULL, NULL);
    }
    CHECK_ILLEGAL_VOID(CTX, CHECK(secp384k1_xonly_pubkey_cmp(CTX, &pk2, &pk1) > 0));
}

static void test_xonly_pubkey_tweak(void) {
    unsigned char zeros96[96] = { 0 };
    unsigned char overflows[48];
    unsigned char sk[48];
    secp384k1_pubkey internal_pk;
    secp384k1_xonly_pubkey internal_xonly_pk;
    secp384k1_pubkey output_pk;
    int pk_parity;
    unsigned char tweak[48];
    int i;

    memset(overflows, 0xff, sizeof(overflows));
    testrand384(tweak);
    testrand384(sk);
    CHECK(secp384k1_ec_pubkey_create(CTX, &internal_pk, sk) == 1);
    CHECK(secp384k1_xonly_pubkey_from_pubkey(CTX, &internal_xonly_pk, &pk_parity, &internal_pk) == 1);

    CHECK(secp384k1_xonly_pubkey_tweak_add(CTX, &output_pk, &internal_xonly_pk, tweak) == 1);
    CHECK(secp384k1_xonly_pubkey_tweak_add(CTX, &output_pk, &internal_xonly_pk, tweak) == 1);
    CHECK(secp384k1_xonly_pubkey_tweak_add(CTX, &output_pk, &internal_xonly_pk, tweak) == 1);
    CHECK_ILLEGAL(CTX, secp384k1_xonly_pubkey_tweak_add(CTX, NULL, &internal_xonly_pk, tweak));
    CHECK_ILLEGAL(CTX, secp384k1_xonly_pubkey_tweak_add(CTX, &output_pk, NULL, tweak));
    /* NULL internal_xonly_pk zeroes the output_pk */
    CHECK(memcmp(&output_pk, zeros96, sizeof(output_pk)) == 0);
    CHECK_ILLEGAL(CTX, secp384k1_xonly_pubkey_tweak_add(CTX, &output_pk, &internal_xonly_pk, NULL));
    /* NULL tweak zeroes the output_pk */
    CHECK(memcmp(&output_pk, zeros96, sizeof(output_pk)) == 0);

    /* Invalid tweak zeroes the output_pk */
    CHECK(secp384k1_xonly_pubkey_tweak_add(CTX, &output_pk, &internal_xonly_pk, overflows) == 0);
    CHECK(memcmp(&output_pk, zeros96, sizeof(output_pk)) == 0);

    /* A zero tweak is fine */
    CHECK(secp384k1_xonly_pubkey_tweak_add(CTX, &output_pk, &internal_xonly_pk, zeros96) == 1);

    /* Fails if the resulting key was infinity */
    for (i = 0; i < COUNT; i++) {
        secp384k1_scalar scalar_tweak;
        /* Because sk may be negated before adding, we need to try with tweak = sk as well as tweak = -sk. */
        secp384k1_scalar_set_b48(&scalar_tweak, sk, NULL);
        secp384k1_scalar_negate(&scalar_tweak, &scalar_tweak);
        secp384k1_scalar_get_b48(tweak, &scalar_tweak);
        CHECK((secp384k1_xonly_pubkey_tweak_add(CTX, &output_pk, &internal_xonly_pk, sk) == 0)
              || (secp384k1_xonly_pubkey_tweak_add(CTX, &output_pk, &internal_xonly_pk, tweak) == 0));
        CHECK(memcmp(&output_pk, zeros96, sizeof(output_pk)) == 0);
    }

    /* Invalid pk with a valid tweak */
    memset(&internal_xonly_pk, 0, sizeof(internal_xonly_pk));
    testrand384(tweak);
    CHECK_ILLEGAL(CTX, secp384k1_xonly_pubkey_tweak_add(CTX, &output_pk, &internal_xonly_pk, tweak));
    CHECK(memcmp(&output_pk, zeros96, sizeof(output_pk)) == 0);
}

static void test_xonly_pubkey_tweak_check(void) {
    unsigned char zeros96[96] = { 0 };
    unsigned char overflows[48];
    unsigned char sk[48];
    secp384k1_pubkey internal_pk;
    secp384k1_xonly_pubkey internal_xonly_pk;
    secp384k1_pubkey output_pk;
    secp384k1_xonly_pubkey output_xonly_pk;
    unsigned char output_pk48[48];
    unsigned char buf48[48];
    int pk_parity;
    unsigned char tweak[48];

    memset(overflows, 0xff, sizeof(overflows));
    testrand384(tweak);
    testrand384(sk);
    CHECK(secp384k1_ec_pubkey_create(CTX, &internal_pk, sk) == 1);
    CHECK(secp384k1_xonly_pubkey_from_pubkey(CTX, &internal_xonly_pk, &pk_parity, &internal_pk) == 1);

    CHECK(secp384k1_xonly_pubkey_tweak_add(CTX, &output_pk, &internal_xonly_pk, tweak) == 1);
    CHECK(secp384k1_xonly_pubkey_from_pubkey(CTX, &output_xonly_pk, &pk_parity, &output_pk) == 1);
    CHECK(secp384k1_xonly_pubkey_serialize(CTX, buf48, &output_xonly_pk) == 1);
    CHECK(secp384k1_xonly_pubkey_tweak_add_check(CTX, buf48, pk_parity, &internal_xonly_pk, tweak) == 1);
    CHECK(secp384k1_xonly_pubkey_tweak_add_check(CTX, buf48, pk_parity, &internal_xonly_pk, tweak) == 1);
    CHECK(secp384k1_xonly_pubkey_tweak_add_check(CTX, buf48, pk_parity, &internal_xonly_pk, tweak) == 1);
    CHECK_ILLEGAL(CTX, secp384k1_xonly_pubkey_tweak_add_check(CTX, NULL, pk_parity, &internal_xonly_pk, tweak));
    /* invalid pk_parity value */
    CHECK(secp384k1_xonly_pubkey_tweak_add_check(CTX, buf48, 2, &internal_xonly_pk, tweak) == 0);
    CHECK_ILLEGAL(CTX, secp384k1_xonly_pubkey_tweak_add_check(CTX, buf48, pk_parity, NULL, tweak));
    CHECK_ILLEGAL(CTX, secp384k1_xonly_pubkey_tweak_add_check(CTX, buf48, pk_parity, &internal_xonly_pk, NULL));

    memset(tweak, 1, sizeof(tweak));
    CHECK(secp384k1_xonly_pubkey_from_pubkey(CTX, &internal_xonly_pk, NULL, &internal_pk) == 1);
    CHECK(secp384k1_xonly_pubkey_tweak_add(CTX, &output_pk, &internal_xonly_pk, tweak) == 1);
    CHECK(secp384k1_xonly_pubkey_from_pubkey(CTX, &output_xonly_pk, &pk_parity, &output_pk) == 1);
    CHECK(secp384k1_xonly_pubkey_serialize(CTX, output_pk48, &output_xonly_pk) == 1);
    CHECK(secp384k1_xonly_pubkey_tweak_add_check(CTX, output_pk48, pk_parity, &internal_xonly_pk, tweak) == 1);

    /* Wrong pk_parity */
    CHECK(secp384k1_xonly_pubkey_tweak_add_check(CTX, output_pk48, !pk_parity, &internal_xonly_pk, tweak) == 0);
    /* Wrong public key */
    CHECK(secp384k1_xonly_pubkey_serialize(CTX, buf48, &internal_xonly_pk) == 1);
    CHECK(secp384k1_xonly_pubkey_tweak_add_check(CTX, buf48, pk_parity, &internal_xonly_pk, tweak) == 0);

    /* Overflowing tweak not allowed */
    CHECK(secp384k1_xonly_pubkey_tweak_add_check(CTX, output_pk48, pk_parity, &internal_xonly_pk, overflows) == 0);
    CHECK(secp384k1_xonly_pubkey_tweak_add(CTX, &output_pk, &internal_xonly_pk, overflows) == 0);
    CHECK(memcmp(&output_pk, zeros96, sizeof(output_pk)) == 0);
}

#define N_PUBKEYS 32
static void test_xonly_pubkey_tweak_recursive(void) {
    unsigned char sk[48];
    secp384k1_pubkey pk[N_PUBKEYS];
    unsigned char pk_serialized[48];
    unsigned char tweak[N_PUBKEYS - 1][48];
    int i;

    testrand384(sk);
    CHECK(secp384k1_ec_pubkey_create(CTX, &pk[0], sk) == 1);
    /* Add tweaks */
    for (i = 0; i < N_PUBKEYS - 1; i++) {
        secp384k1_xonly_pubkey xonly_pk;
        memset(tweak[i], i + 1, sizeof(tweak[i]));
        CHECK(secp384k1_xonly_pubkey_from_pubkey(CTX, &xonly_pk, NULL, &pk[i]) == 1);
        CHECK(secp384k1_xonly_pubkey_tweak_add(CTX, &pk[i + 1], &xonly_pk, tweak[i]) == 1);
    }

    /* Verify tweaks */
    for (i = N_PUBKEYS - 1; i > 0; i--) {
        secp384k1_xonly_pubkey xonly_pk;
        int pk_parity;
        CHECK(secp384k1_xonly_pubkey_from_pubkey(CTX, &xonly_pk, &pk_parity, &pk[i]) == 1);
        CHECK(secp384k1_xonly_pubkey_serialize(CTX, pk_serialized, &xonly_pk) == 1);
        CHECK(secp384k1_xonly_pubkey_from_pubkey(CTX, &xonly_pk, NULL, &pk[i - 1]) == 1);
        CHECK(secp384k1_xonly_pubkey_tweak_add_check(CTX, pk_serialized, pk_parity, &xonly_pk, tweak[i - 1]) == 1);
    }
}
#undef N_PUBKEYS

static void test_keypair(void) {
    unsigned char sk[48];
    unsigned char sk_tmp[48];
    unsigned char zeros144[144] = { 0 };
    unsigned char overflows[48];
    secp384k1_keypair keypair;
    secp384k1_pubkey pk, pk_tmp;
    secp384k1_xonly_pubkey xonly_pk, xonly_pk_tmp;
    int pk_parity, pk_parity_tmp;

    CHECK(sizeof(zeros144) == sizeof(keypair));
    memset(overflows, 0xFF, sizeof(overflows));

    /* Test keypair_create */
    testrand384(sk);
    CHECK(secp384k1_keypair_create(CTX, &keypair, sk) == 1);
    CHECK(memcmp(zeros144, &keypair, sizeof(keypair)) != 0);
    CHECK(secp384k1_keypair_create(CTX, &keypair, sk) == 1);
    CHECK(memcmp(zeros144, &keypair, sizeof(keypair)) != 0);
    CHECK_ILLEGAL(CTX, secp384k1_keypair_create(CTX, NULL, sk));
    CHECK_ILLEGAL(CTX, secp384k1_keypair_create(CTX, &keypair, NULL));
    CHECK(memcmp(zeros144, &keypair, sizeof(keypair)) == 0);
    CHECK(secp384k1_keypair_create(CTX, &keypair, sk) == 1);
    CHECK_ILLEGAL(STATIC_CTX, secp384k1_keypair_create(STATIC_CTX, &keypair, sk));
    CHECK(memcmp(zeros144, &keypair, sizeof(keypair)) == 0);

    /* Invalid secret key */
    CHECK(secp384k1_keypair_create(CTX, &keypair, zeros144) == 0);
    CHECK(memcmp(zeros144, &keypair, sizeof(keypair)) == 0);
    CHECK(secp384k1_keypair_create(CTX, &keypair, overflows) == 0);
    CHECK(memcmp(zeros144, &keypair, sizeof(keypair)) == 0);

    /* Test keypair_pub */
    testrand384(sk);
    CHECK(secp384k1_keypair_create(CTX, &keypair, sk) == 1);
    CHECK(secp384k1_keypair_pub(CTX, &pk, &keypair) == 1);
    CHECK_ILLEGAL(CTX, secp384k1_keypair_pub(CTX, NULL, &keypair));
    CHECK_ILLEGAL(CTX, secp384k1_keypair_pub(CTX, &pk, NULL));
    CHECK(memcmp(zeros144, &pk, sizeof(pk)) == 0);

    /* Using an invalid keypair is fine for keypair_pub */
    memset(&keypair, 0, sizeof(keypair));
    CHECK(secp384k1_keypair_pub(CTX, &pk, &keypair) == 1);
    CHECK(memcmp(zeros144, &pk, sizeof(pk)) == 0);

    /* keypair holds the same pubkey as pubkey_create */
    CHECK(secp384k1_ec_pubkey_create(CTX, &pk, sk) == 1);
    CHECK(secp384k1_keypair_create(CTX, &keypair, sk) == 1);
    CHECK(secp384k1_keypair_pub(CTX, &pk_tmp, &keypair) == 1);
    CHECK(memcmp(&pk, &pk_tmp, sizeof(pk)) == 0);

    /** Test keypair_xonly_pub **/
    testrand384(sk);
    CHECK(secp384k1_keypair_create(CTX, &keypair, sk) == 1);
    CHECK(secp384k1_keypair_xonly_pub(CTX, &xonly_pk, &pk_parity, &keypair) == 1);
    CHECK_ILLEGAL(CTX, secp384k1_keypair_xonly_pub(CTX, NULL, &pk_parity, &keypair));
    CHECK(secp384k1_keypair_xonly_pub(CTX, &xonly_pk, NULL, &keypair) == 1);
    CHECK_ILLEGAL(CTX, secp384k1_keypair_xonly_pub(CTX, &xonly_pk, &pk_parity, NULL));
    CHECK(memcmp(zeros144, &xonly_pk, sizeof(xonly_pk)) == 0);
    /* Using an invalid keypair will set the xonly_pk to 0 (first reset xonly_pk). */
    CHECK(secp384k1_keypair_xonly_pub(CTX, &xonly_pk, &pk_parity, &keypair) == 1);
    memset(&keypair, 0, sizeof(keypair));
    CHECK_ILLEGAL(CTX, secp384k1_keypair_xonly_pub(CTX, &xonly_pk, &pk_parity, &keypair));
    CHECK(memcmp(zeros144, &xonly_pk, sizeof(xonly_pk)) == 0);

    /** keypair holds the same xonly pubkey as pubkey_create **/
    CHECK(secp384k1_ec_pubkey_create(CTX, &pk, sk) == 1);
    CHECK(secp384k1_xonly_pubkey_from_pubkey(CTX, &xonly_pk, &pk_parity, &pk) == 1);
    CHECK(secp384k1_keypair_create(CTX, &keypair, sk) == 1);
    CHECK(secp384k1_keypair_xonly_pub(CTX, &xonly_pk_tmp, &pk_parity_tmp, &keypair) == 1);
    CHECK(memcmp(&xonly_pk, &xonly_pk_tmp, sizeof(pk)) == 0);
    CHECK(pk_parity == pk_parity_tmp);

    /* Test keypair_seckey */
    testrand384(sk);
    CHECK(secp384k1_keypair_create(CTX, &keypair, sk) == 1);
    CHECK(secp384k1_keypair_sec(CTX, sk_tmp, &keypair) == 1);
    CHECK_ILLEGAL(CTX, secp384k1_keypair_sec(CTX, NULL, &keypair));
    CHECK_ILLEGAL(CTX, secp384k1_keypair_sec(CTX, sk_tmp, NULL));
    CHECK(memcmp(zeros144, sk_tmp, sizeof(sk_tmp)) == 0);

    /* keypair returns the same seckey it got */
    CHECK(secp384k1_keypair_create(CTX, &keypair, sk) == 1);
    CHECK(secp384k1_keypair_sec(CTX, sk_tmp, &keypair) == 1);
    CHECK(memcmp(sk, sk_tmp, sizeof(sk_tmp)) == 0);

    /* Using an invalid keypair is fine for keypair_seckey */
    memset(&keypair, 0, sizeof(keypair));
    CHECK(secp384k1_keypair_sec(CTX, sk_tmp, &keypair) == 1);
    CHECK(memcmp(zeros144, sk_tmp, sizeof(sk_tmp)) == 0);
}

static void test_keypair_add(void) {
    unsigned char sk[48];
    secp384k1_keypair keypair;
    unsigned char overflows[48];
    unsigned char zeros144[144] = { 0 };
    unsigned char tweak[48];
    int i;

    CHECK(sizeof(zeros144) == sizeof(keypair));
    testrand384(sk);
    testrand384(tweak);
    memset(overflows, 0xFF, 48);
    CHECK(secp384k1_keypair_create(CTX, &keypair, sk) == 1);

    CHECK(secp384k1_keypair_xonly_tweak_add(CTX, &keypair, tweak) == 1);
    CHECK(secp384k1_keypair_xonly_tweak_add(CTX, &keypair, tweak) == 1);
    CHECK(secp384k1_keypair_xonly_tweak_add(CTX, &keypair, tweak) == 1);
    CHECK_ILLEGAL(CTX, secp384k1_keypair_xonly_tweak_add(CTX, NULL, tweak));
    CHECK_ILLEGAL(CTX, secp384k1_keypair_xonly_tweak_add(CTX, &keypair, NULL));
    /* This does not set the keypair to zeroes */
    CHECK(memcmp(&keypair, zeros144, sizeof(keypair)) != 0);

    /* Invalid tweak zeroes the keypair */
    CHECK(secp384k1_keypair_create(CTX, &keypair, sk) == 1);
    CHECK(secp384k1_keypair_xonly_tweak_add(CTX, &keypair, overflows) == 0);
    CHECK(memcmp(&keypair, zeros144, sizeof(keypair)) == 0);

    /* A zero tweak is fine */
    CHECK(secp384k1_keypair_create(CTX, &keypair, sk) == 1);
    CHECK(secp384k1_keypair_xonly_tweak_add(CTX, &keypair, zeros144) == 1);

    /* Fails if the resulting keypair was (sk=0, pk=infinity) */
    for (i = 0; i < COUNT; i++) {
        secp384k1_scalar scalar_tweak;
        secp384k1_keypair keypair_tmp;
        testrand384(sk);
        CHECK(secp384k1_keypair_create(CTX, &keypair, sk) == 1);
        memcpy(&keypair_tmp, &keypair, sizeof(keypair));
        secp384k1_scalar_set_b48(&scalar_tweak, sk, NULL);
        secp384k1_scalar_negate(&scalar_tweak, &scalar_tweak);
        secp384k1_scalar_get_b48(tweak, &scalar_tweak);
        CHECK((secp384k1_keypair_xonly_tweak_add(CTX, &keypair, sk) == 0)
              || (secp384k1_keypair_xonly_tweak_add(CTX, &keypair_tmp, tweak) == 0));
        CHECK(memcmp(&keypair, zeros144, sizeof(keypair)) == 0
              || memcmp(&keypair_tmp, zeros144, sizeof(keypair_tmp)) == 0);
    }

    /* Invalid keypair with a valid tweak */
    memset(&keypair, 0, sizeof(keypair));
    testrand384(tweak);
    CHECK_ILLEGAL(CTX, secp384k1_keypair_xonly_tweak_add(CTX, &keypair, tweak));
    CHECK(memcmp(&keypair, zeros144, sizeof(keypair)) == 0);
    /* Only seckey part of keypair invalid */
    CHECK(secp384k1_keypair_create(CTX, &keypair, sk) == 1);
    memset(&keypair, 0, 48);
    CHECK_ILLEGAL(CTX, secp384k1_keypair_xonly_tweak_add(CTX, &keypair, tweak));
    /* Only pubkey part of keypair invalid */
    CHECK(secp384k1_keypair_create(CTX, &keypair, sk) == 1);
    memset(&keypair.data[48], 0, 96);
    CHECK_ILLEGAL(CTX, secp384k1_keypair_xonly_tweak_add(CTX, &keypair, tweak));

    /* Check that the keypair_tweak_add implementation is correct */
    CHECK(secp384k1_keypair_create(CTX, &keypair, sk) == 1);
    for (i = 0; i < COUNT; i++) {
        secp384k1_xonly_pubkey internal_pk;
        secp384k1_xonly_pubkey output_pk;
        secp384k1_pubkey output_pk_xy;
        secp384k1_pubkey output_pk_expected;
        unsigned char pk48[48];
        unsigned char sk48[48];
        int pk_parity;

        testrand384(tweak);
        CHECK(secp384k1_keypair_xonly_pub(CTX, &internal_pk, NULL, &keypair) == 1);
        CHECK(secp384k1_keypair_xonly_tweak_add(CTX, &keypair, tweak) == 1);
        CHECK(secp384k1_keypair_xonly_pub(CTX, &output_pk, &pk_parity, &keypair) == 1);

        /* Check that it passes xonly_pubkey_tweak_add_check */
        CHECK(secp384k1_xonly_pubkey_serialize(CTX, pk48, &output_pk) == 1);
        CHECK(secp384k1_xonly_pubkey_tweak_add_check(CTX, pk48, pk_parity, &internal_pk, tweak) == 1);

        /* Check that the resulting pubkey matches xonly_pubkey_tweak_add */
        CHECK(secp384k1_keypair_pub(CTX, &output_pk_xy, &keypair) == 1);
        CHECK(secp384k1_xonly_pubkey_tweak_add(CTX, &output_pk_expected, &internal_pk, tweak) == 1);
        CHECK(memcmp(&output_pk_xy, &output_pk_expected, sizeof(output_pk_xy)) == 0);

        /* Check that the secret key in the keypair is tweaked correctly */
        CHECK(secp384k1_keypair_sec(CTX, sk48, &keypair) == 1);
        CHECK(secp384k1_ec_pubkey_create(CTX, &output_pk_expected, sk48) == 1);
        CHECK(memcmp(&output_pk_xy, &output_pk_expected, sizeof(output_pk_xy)) == 0);
    }
}

/* --- Test registry --- */
static const struct tf_test_entry tests_extrakeys[] = {
    /* xonly key test cases */
    CASE1(test_xonly_pubkey),
    CASE1(test_xonly_pubkey_tweak),
    CASE1(test_xonly_pubkey_tweak_check),
    CASE1(test_xonly_pubkey_tweak_recursive),
    CASE1(test_xonly_pubkey_comparison),
    /* keypair tests */
    CASE1(test_keypair),
    CASE1(test_keypair_add),
};

#endif
