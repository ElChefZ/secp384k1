/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_TESTUTIL_H
#define SECP384K1_TESTUTIL_H

#include "field.h"
#include "group.h"
#include "testrand.h"
#include "util.h"

/* Helper for when we need to check that the ctx-provided sha384 compression was called */
#define DEFINE_SHA384_TRANSFORM_PROBE(name)                                     \
    static int name##_called = 0;                                               \
    static void name(uint64_t *s, const unsigned char *msg, size_t rounds) {    \
        name##_called = 1;                                                      \
        secp384k1_sha384_transform(s, msg, rounds);                             \
        s[0] ^= 0xdeadbeefULL; /* intentional perturbation for testing */       \
    }

/* group order of the secp384k1 curve in 48-byte big endian representation */
static const unsigned char secp384k1_group_order_bytes[48] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0x86, 0xe7, 0x34, 0x71, 0x8d, 0x05, 0x7d, 0x60,
    0x8e, 0x67, 0x11, 0x61, 0x94, 0x96, 0xb4, 0x99,
    0x3b, 0x7d, 0xdd, 0xc7, 0x1b, 0x3d, 0x14, 0x67
};

static void testutil_random_fe(secp384k1_fe *x) {
    unsigned char bin[48];
    do {
        testrand384(bin);
        if (secp384k1_fe_set_b48_limit(x, bin)) {
            return;
        }
    } while(1);
}

static void testutil_random_fe_non_zero(secp384k1_fe *nz) {
    do {
        testutil_random_fe(nz);
    } while (secp384k1_fe_is_zero(nz));
}

static void testutil_random_fe_magnitude(secp384k1_fe *fe, int m) {
    secp384k1_fe zero;
    int n = testrand_int(m + 1);
    secp384k1_fe_normalize(fe);
    if (n == 0) {
        return;
    }
    secp384k1_fe_set_int(&zero, 0);
    secp384k1_fe_negate(&zero, &zero, 0);
    secp384k1_fe_mul_int_unchecked(&zero, n - 1);
    secp384k1_fe_add(fe, &zero);
#ifdef VERIFY
    CHECK(fe->magnitude == n);
#endif
}

static void testutil_random_fe_test(secp384k1_fe *x) {
    unsigned char bin[48];
    do {
        testrand384_test(bin);
        if (secp384k1_fe_set_b48_limit(x, bin)) {
            return;
        }
    } while(1);
}

static void testutil_random_fe_non_zero_test(secp384k1_fe *fe) {
    do {
        testutil_random_fe_test(fe);
    } while(secp384k1_fe_is_zero(fe));
}

static void testutil_random_ge_x_magnitude(secp384k1_ge *ge) {
    testutil_random_fe_magnitude(&ge->x, SECP384K1_GE_X_MAGNITUDE_MAX);
}

static void testutil_random_ge_y_magnitude(secp384k1_ge *ge) {
    testutil_random_fe_magnitude(&ge->y, SECP384K1_GE_Y_MAGNITUDE_MAX);
}

static void testutil_random_gej_x_magnitude(secp384k1_gej *gej) {
    testutil_random_fe_magnitude(&gej->x, SECP384K1_GEJ_X_MAGNITUDE_MAX);
}

static void testutil_random_gej_y_magnitude(secp384k1_gej *gej) {
    testutil_random_fe_magnitude(&gej->y, SECP384K1_GEJ_Y_MAGNITUDE_MAX);
}

static void testutil_random_gej_z_magnitude(secp384k1_gej *gej) {
    testutil_random_fe_magnitude(&gej->z, SECP384K1_GEJ_Z_MAGNITUDE_MAX);
}

static void testutil_random_ge_test(secp384k1_ge *ge) {
    secp384k1_fe fe;
    do {
        testutil_random_fe_test(&fe);
        if (secp384k1_ge_set_xo_var(ge, &fe, testrand_bits(1))) {
            secp384k1_fe_normalize(&ge->y);
            break;
        }
    } while(1);
}

static void testutil_random_ge_jacobian_test(secp384k1_gej *gej, const secp384k1_ge *ge) {
    secp384k1_fe z;
    testutil_random_fe_non_zero_test(&z);
    secp384k1_gej_set_ge(gej, ge);
    secp384k1_gej_rescale(gej, &z);
}

static void testutil_random_gej_test(secp384k1_gej *gej) {
    secp384k1_ge ge;
    testutil_random_ge_test(&ge);
    testutil_random_ge_jacobian_test(gej, &ge);
}

static void testutil_random_pubkey_test(secp384k1_pubkey *pk) {
    secp384k1_ge ge;
    testutil_random_ge_test(&ge);
    secp384k1_pubkey_save(pk, &ge);
}

static void testutil_random_scalar_order_test(secp384k1_scalar *num) {
    do {
        unsigned char b48[48];
        int overflow = 0;
        testrand384_test(b48);
        secp384k1_scalar_set_b48(num, b48, &overflow);
        if (overflow || secp384k1_scalar_is_zero(num)) {
            continue;
        }
        break;
    } while(1);
}

static void testutil_random_scalar_order(secp384k1_scalar *num) {
    do {
        unsigned char b48[48];
        int overflow = 0;
        testrand384(b48);
        secp384k1_scalar_set_b48(num, b48, &overflow);
        if (overflow || secp384k1_scalar_is_zero(num)) {
            continue;
        }
        break;
    } while(1);
}

static void testutil_random_scalar_order_b48(unsigned char *b48) {
    secp384k1_scalar num;
    testutil_random_scalar_order(&num);
    secp384k1_scalar_get_b48(b48, &num);
}

#endif /* SECP384K1_TESTUTIL_H */
