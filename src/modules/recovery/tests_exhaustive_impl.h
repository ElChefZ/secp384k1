/***********************************************************************
 * Copyright (c) 2016 Andrew Poelstra                                  *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_RECOVERY_EXHAUSTIVE_TESTS_H
#define SECP384K1_MODULE_RECOVERY_EXHAUSTIVE_TESTS_H

#include "main_impl.h"
#include "../../../include/secp384k1_recovery.h"

static void test_exhaustive_recovery_sign(const secp384k1_context *ctx, const secp384k1_ge *group) {
    int i, j, k;
    uint64_t iter = 0;

    /* Loop */
    for (i = 1; i < EXHAUSTIVE_TEST_ORDER; i++) {  /* message */
        for (j = 1; j < EXHAUSTIVE_TEST_ORDER; j++) {  /* key */
            if (skip_section(&iter)) continue;
            for (k = 1; k < EXHAUSTIVE_TEST_ORDER; k++) {  /* nonce */
                const int starting_k = k;
                secp384k1_fe r_dot_y_normalized;
                secp384k1_ecdsa_recoverable_signature rsig;
                secp384k1_ecdsa_signature sig;
                secp384k1_scalar sk, msg, r, s, expected_r;
                unsigned char sk48[48], msg48[48];
                int expected_recid;
                int recid;
                int overflow;
                secp384k1_scalar_set_int(&msg, i);
                secp384k1_scalar_set_int(&sk, j);
                secp384k1_scalar_get_b48(sk48, &sk);
                secp384k1_scalar_get_b48(msg48, &msg);

                CHECK(secp384k1_ecdsa_sign_recoverable(ctx, &rsig, msg48, sk48, secp384k1_nonce_function_smallint, &k) == 1);

                /* Check directly */
                secp384k1_ecdsa_recoverable_signature_load(ctx, &r, &s, &recid, &rsig);
                r_from_k(&expected_r, group, k, &overflow);
                CHECK(r == expected_r);
                CHECK((k * s) % EXHAUSTIVE_TEST_ORDER == (i + r * j) % EXHAUSTIVE_TEST_ORDER ||
                      (k * (EXHAUSTIVE_TEST_ORDER - s)) % EXHAUSTIVE_TEST_ORDER == (i + r * j) % EXHAUSTIVE_TEST_ORDER);
                expected_recid = overflow ? 2 : 0;
                r_dot_y_normalized = group[k].y;
                secp384k1_fe_normalize(&r_dot_y_normalized);
                /* Also the recovery id is flipped depending if we hit the low-s branch */
                if ((k * s) % EXHAUSTIVE_TEST_ORDER == (i + r * j) % EXHAUSTIVE_TEST_ORDER) {
                    expected_recid |= secp384k1_fe_is_odd(&r_dot_y_normalized);
                } else {
                    expected_recid |= !secp384k1_fe_is_odd(&r_dot_y_normalized);
                }
                CHECK(recid == expected_recid);

                /* Convert to a standard sig then check */
                CHECK(secp384k1_ecdsa_recoverable_signature_convert(ctx, &sig, &rsig) == 1);
                secp384k1_ecdsa_signature_load(ctx, &r, &s, &sig);
                r_from_k(&expected_r, group, k, NULL);
                CHECK(r == expected_r);
                CHECK((k * s) % EXHAUSTIVE_TEST_ORDER == (i + r * j) % EXHAUSTIVE_TEST_ORDER ||
                      (k * (EXHAUSTIVE_TEST_ORDER - s)) % EXHAUSTIVE_TEST_ORDER == (i + r * j) % EXHAUSTIVE_TEST_ORDER);

                /* Overflow means we've tried every possible nonce */
                if (k < starting_k) {
                    break;
                }
            }
        }
    }
}

static void test_exhaustive_recovery_verify(const secp384k1_context *ctx, const secp384k1_ge *group) {
    /* This is essentially a copy of test_exhaustive_verify, with recovery added */
    int s, r, msg, key;
    uint64_t iter = 0;
    for (s = 1; s < EXHAUSTIVE_TEST_ORDER; s++) {
        for (r = 1; r < EXHAUSTIVE_TEST_ORDER; r++) {
            for (msg = 1; msg < EXHAUSTIVE_TEST_ORDER; msg++) {
                for (key = 1; key < EXHAUSTIVE_TEST_ORDER; key++) {
                    secp384k1_ge nonconst_ge;
                    secp384k1_ecdsa_recoverable_signature rsig;
                    secp384k1_ecdsa_signature sig;
                    secp384k1_pubkey pk;
                    secp384k1_scalar sk_s, msg_s, r_s, s_s;
                    secp384k1_scalar s_times_k_s, msg_plus_r_times_sk_s;
                    int recid = 0;
                    int k, should_verify;
                    unsigned char msg48[48];

                    if (skip_section(&iter)) continue;

                    secp384k1_scalar_set_int(&s_s, s);
                    secp384k1_scalar_set_int(&r_s, r);
                    secp384k1_scalar_set_int(&msg_s, msg);
                    secp384k1_scalar_set_int(&sk_s, key);
                    secp384k1_scalar_get_b48(msg48, &msg_s);

                    /* Verify by hand */
                    should_verify = 0;
                    for (k = 0; k < EXHAUSTIVE_TEST_ORDER; k++) {
                        secp384k1_scalar check_x_s;
                        r_from_k(&check_x_s, group, k, NULL);
                        if (r_s == check_x_s) {
                            secp384k1_scalar_set_int(&s_times_k_s, k);
                            secp384k1_scalar_mul(&s_times_k_s, &s_times_k_s, &s_s);
                            secp384k1_scalar_mul(&msg_plus_r_times_sk_s, &r_s, &sk_s);
                            secp384k1_scalar_add(&msg_plus_r_times_sk_s, &msg_plus_r_times_sk_s, &msg_s);
                            should_verify |= secp384k1_scalar_eq(&s_times_k_s, &msg_plus_r_times_sk_s);
                        }
                    }
                    /* nb we have a "high s" rule */
                    should_verify &= !secp384k1_scalar_is_high(&s_s);

                    /* Verify by converting to a standard signature and calling verify */
                    secp384k1_ecdsa_recoverable_signature_save(&rsig, &r_s, &s_s, recid);
                    CHECK(secp384k1_ecdsa_recoverable_signature_convert(ctx, &sig, &rsig) == 1);
                    memcpy(&nonconst_ge, &group[sk_s], sizeof(nonconst_ge));
                    secp384k1_pubkey_save(&pk, &nonconst_ge);
                    CHECK(should_verify ==
                          secp384k1_ecdsa_verify(ctx, &sig, msg48, &pk));
                }
            }
        }
    }
}

static void test_exhaustive_recovery(const secp384k1_context *ctx, const secp384k1_ge *group) {
    test_exhaustive_recovery_sign(ctx, group);
    test_exhaustive_recovery_verify(ctx, group);
}

#endif /* SECP384K1_MODULE_RECOVERY_EXHAUSTIVE_TESTS_H */
