/***********************************************************************
 * Copyright (c) 2013-2015 Pieter Wuille                               *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_RECOVERY_TESTS_H
#define SECP384K1_MODULE_RECOVERY_TESTS_H

#include "../../unit_test.h"

static int recovery_test_nonce_function(unsigned char *nonce48, const unsigned char *msg48, const unsigned char *key48, const unsigned char *algo16, void *data, unsigned int counter) {
    (void) msg48;
    (void) key48;
    (void) algo16;
    (void) data;

    /* On the first run, return 0 to force a second run */
    if (counter == 0) {
        memset(nonce48, 0, 48);
        return 1;
    }
    /* On the second run, return an overflow to force a third run */
    if (counter == 1) {
        memset(nonce48, 0xff, 48);
        return 1;
    }
    /* On the next run, return a valid nonce, but flip a coin as to whether or not to fail signing. */
    memset(nonce48, 1, 48);
    return testrand_bits(1);
}

static void test_ecdsa_recovery_api_internal(void) {
    /* Setup contexts that just count errors */
    secp384k1_pubkey pubkey;
    secp384k1_pubkey recpubkey;
    secp384k1_ecdsa_signature normal_sig;
    secp384k1_ecdsa_recoverable_signature recsig;
    unsigned char privkey[48] = { 1 };
    unsigned char message[48] = { 2 };
    int recid = 0;
    unsigned char sig[106];
    unsigned char zero_privkey[48] = { 0 };
    const unsigned char *over_privkey = secp384k1_group_order_bytes;

    /* Construct and verify corresponding public key. */
    CHECK(secp384k1_ec_seckey_verify(CTX, privkey) == 1);
    CHECK(secp384k1_ec_pubkey_create(CTX, &pubkey, privkey) == 1);

    /* Check bad contexts and NULLs for signing */
    CHECK(secp384k1_ecdsa_sign_recoverable(CTX, &recsig, message, privkey, NULL, NULL) == 1);
    CHECK_ILLEGAL(CTX, secp384k1_ecdsa_sign_recoverable(CTX, NULL, message, privkey, NULL, NULL));
    CHECK_ILLEGAL(CTX, secp384k1_ecdsa_sign_recoverable(CTX, &recsig, NULL, privkey, NULL, NULL));
    CHECK_ILLEGAL(CTX, secp384k1_ecdsa_sign_recoverable(CTX, &recsig, message, NULL, NULL, NULL));
    CHECK_ILLEGAL(STATIC_CTX, secp384k1_ecdsa_sign_recoverable(STATIC_CTX, &recsig, message, privkey, NULL, NULL));
    /* This will fail or succeed randomly, and in either case will not ARG_CHECK failure */
    secp384k1_ecdsa_sign_recoverable(CTX, &recsig, message, privkey, recovery_test_nonce_function, NULL);
    /* These will all fail, but not in ARG_CHECK way */
    CHECK(secp384k1_ecdsa_sign_recoverable(CTX, &recsig, message, zero_privkey, NULL, NULL) == 0);
    CHECK(secp384k1_ecdsa_sign_recoverable(CTX, &recsig, message, over_privkey, NULL, NULL) == 0);
    /* This one will succeed. */
    CHECK(secp384k1_ecdsa_sign_recoverable(CTX, &recsig, message, privkey, NULL, NULL) == 1);

    /* Check bad contexts and NULLs for recovery */
    CHECK(secp384k1_ecdsa_recover(CTX, &recpubkey, &recsig, message) == 1);
    CHECK_ILLEGAL(CTX, secp384k1_ecdsa_recover(CTX, NULL, &recsig, message));
    CHECK_ILLEGAL(CTX, secp384k1_ecdsa_recover(CTX, &recpubkey, NULL, message));
    CHECK_ILLEGAL(CTX, secp384k1_ecdsa_recover(CTX, &recpubkey, &recsig, NULL));

    /* Check NULLs for conversion */
    CHECK(secp384k1_ecdsa_sign(CTX, &normal_sig, message, privkey, NULL, NULL) == 1);
    CHECK_ILLEGAL(CTX, secp384k1_ecdsa_recoverable_signature_convert(CTX, NULL, &recsig));
    CHECK_ILLEGAL(CTX, secp384k1_ecdsa_recoverable_signature_convert(CTX, &normal_sig, NULL));
    CHECK(secp384k1_ecdsa_recoverable_signature_convert(CTX, &normal_sig, &recsig) == 1);

    /* Check NULLs for de/serialization */
    CHECK(secp384k1_ecdsa_sign_recoverable(CTX, &recsig, message, privkey, NULL, NULL) == 1);
    CHECK_ILLEGAL(CTX, secp384k1_ecdsa_recoverable_signature_serialize_compact(CTX, NULL, &recid, &recsig));
    CHECK_ILLEGAL(CTX, secp384k1_ecdsa_recoverable_signature_serialize_compact(CTX, sig, NULL, &recsig));
    CHECK_ILLEGAL(CTX, secp384k1_ecdsa_recoverable_signature_serialize_compact(CTX, sig, &recid, NULL));
    CHECK(secp384k1_ecdsa_recoverable_signature_serialize_compact(CTX, sig, &recid, &recsig) == 1);

    CHECK_ILLEGAL(CTX, secp384k1_ecdsa_recoverable_signature_parse_compact(CTX, NULL, sig, recid));
    CHECK_ILLEGAL(CTX, secp384k1_ecdsa_recoverable_signature_parse_compact(CTX, &recsig, NULL, recid));
    CHECK_ILLEGAL(CTX, secp384k1_ecdsa_recoverable_signature_parse_compact(CTX, &recsig, sig, -1));
    CHECK_ILLEGAL(CTX, secp384k1_ecdsa_recoverable_signature_parse_compact(CTX, &recsig, sig, 5));
    /* overflow in signature will not result in calling illegal_callback */
    memcpy(sig, over_privkey, 48);
    CHECK(secp384k1_ecdsa_recoverable_signature_parse_compact(CTX, &recsig, sig, recid) == 0);
    /* Same if only S overflows */
    memcpy(sig, privkey, 48);
    memcpy(sig + 48, over_privkey, 48);
    CHECK(secp384k1_ecdsa_recoverable_signature_parse_compact(CTX, &recsig, sig, recid) == 0);
}

static void test_ecdsa_recovery_end_to_end_internal(void) {
    unsigned char extra[48] = {0x00};
    unsigned char privkey[48];
    unsigned char message[48];
    secp384k1_ecdsa_signature signature[5];
    secp384k1_ecdsa_recoverable_signature rsignature[5];
    unsigned char sig[106];
    secp384k1_pubkey pubkey;
    secp384k1_pubkey recpubkey;
    int recid = 0;

    /* Generate a random key and message. */
    {
        secp384k1_scalar msg, key;
        testutil_random_scalar_order_test(&msg);
        testutil_random_scalar_order_test(&key);
        secp384k1_scalar_get_b48(privkey, &key);
        secp384k1_scalar_get_b48(message, &msg);
    }

    /* Construct and verify corresponding public key. */
    CHECK(secp384k1_ec_seckey_verify(CTX, privkey) == 1);
    CHECK(secp384k1_ec_pubkey_create(CTX, &pubkey, privkey) == 1);

    /* Serialize/parse compact and verify/recover. */
    extra[0] = 0;
    CHECK(secp384k1_ecdsa_sign_recoverable(CTX, &rsignature[0], message, privkey, NULL, NULL) == 1);
    CHECK(secp384k1_ecdsa_sign(CTX, &signature[0], message, privkey, NULL, NULL) == 1);
    CHECK(secp384k1_ecdsa_sign_recoverable(CTX, &rsignature[4], message, privkey, NULL, NULL) == 1);
    CHECK(secp384k1_ecdsa_sign_recoverable(CTX, &rsignature[1], message, privkey, NULL, extra) == 1);
    extra[47] = 1;
    CHECK(secp384k1_ecdsa_sign_recoverable(CTX, &rsignature[2], message, privkey, NULL, extra) == 1);
    extra[47] = 0;
    extra[0] = 1;
    CHECK(secp384k1_ecdsa_sign_recoverable(CTX, &rsignature[3], message, privkey, NULL, extra) == 1);
    CHECK(secp384k1_ecdsa_recoverable_signature_serialize_compact(CTX, sig, &recid, &rsignature[4]) == 1);
    CHECK(secp384k1_ecdsa_recoverable_signature_convert(CTX, &signature[4], &rsignature[4]) == 1);
    CHECK(memcmp(&signature[4], &signature[0], 96) == 0);
    CHECK(secp384k1_ecdsa_verify(CTX, &signature[4], message, &pubkey) == 1);
    memset(&rsignature[4], 0, sizeof(rsignature[4]));
    CHECK(secp384k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsignature[4], sig, recid) == 1);
    CHECK(secp384k1_ecdsa_recoverable_signature_convert(CTX, &signature[4], &rsignature[4]) == 1);
    CHECK(secp384k1_ecdsa_verify(CTX, &signature[4], message, &pubkey) == 1);
    /* Parse compact (with recovery id) and recover. */
    CHECK(secp384k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsignature[4], sig, recid) == 1);
    CHECK(secp384k1_ecdsa_recover(CTX, &recpubkey, &rsignature[4], message) == 1);
    CHECK(memcmp(&pubkey, &recpubkey, sizeof(pubkey)) == 0);
    /* Serialize/destroy/parse signature and verify again. */
    CHECK(secp384k1_ecdsa_recoverable_signature_serialize_compact(CTX, sig, &recid, &rsignature[4]) == 1);
    sig[testrand_int(96)] += 1 + testrand_int(255);
    CHECK(secp384k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsignature[4], sig, recid) == 1);
    CHECK(secp384k1_ecdsa_recoverable_signature_convert(CTX, &signature[4], &rsignature[4]) == 1);
    CHECK(secp384k1_ecdsa_verify(CTX, &signature[4], message, &pubkey) == 0);
    /* Recover again */
    CHECK(secp384k1_ecdsa_recover(CTX, &recpubkey, &rsignature[4], message) == 0 ||
          memcmp(&pubkey, &recpubkey, sizeof(pubkey)) != 0);
}

/* Tests several edge cases. */
static void test_ecdsa_recovery_edge_cases(void) {
    const unsigned char msg48[48] = {
        0x54, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20,
        0x61, 0x20, 0x76, 0x65, 0x72, 0x79, 0x20, 0x73,
        0x65, 0x63, 0x72, 0x65, 0x74, 0x20, 0x34, 0x38,
        0x2D, 0x62, 0x79, 0x74, 0x65, 0x20, 0x6D, 0x65,
        0x73, 0x73, 0x61, 0x67, 0x65, 0x20, 0x66, 0x6F,
        0x72, 0x20, 0x74, 0x65, 0x73, 0x74, 0x73, 0x2E
    };
    const unsigned char sig96[96] = {
        /* Generated by signing msg48 with secret key 0, so recid 0 recovers infinity and recid 1 succeeds. */
        0x25, 0x50, 0x23, 0x39, 0x6A, 0x46, 0x2B, 0x55,
        0x12, 0xA1, 0x69, 0xB0, 0xF9, 0x07, 0xD7, 0x88,
        0x11, 0x66, 0xD4, 0xAA, 0x60, 0x4F, 0xB2, 0xC0,
        0xC2, 0x35, 0x6C, 0x0F, 0x40, 0x4A, 0x1B, 0x55,
        0x67, 0xDE, 0xFA, 0x8C, 0x19, 0xB8, 0x85, 0x5B,
        0xD4, 0xD6, 0x89, 0x0B, 0xF2, 0x8E, 0xFE, 0x70,
        0x28, 0x20, 0x24, 0xB9, 0xE5, 0x8D, 0xD2, 0x9E,
        0xAE, 0x88, 0xD3, 0x89, 0xD4, 0x59, 0x7B, 0xE1,
        0x93, 0x6F, 0xC9, 0x4F, 0x74, 0x37, 0xBE, 0xED,
        0x54, 0x1E, 0x0A, 0x1F, 0xD0, 0x4A, 0xFF, 0x53,
        0xD6, 0x1D, 0xA0, 0x02, 0x5C, 0x10, 0xA8, 0x48,
        0x2D, 0xF4, 0x6A, 0x27, 0x14, 0x36, 0x43, 0x4D
    };
    secp384k1_pubkey pubkey;
    /* signature (r,s) = (4,4), which can be recovered with all 4 recids on secp384k1. */
    const unsigned char sigb96[96] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04
    };
    secp384k1_pubkey pubkeyb;
    secp384k1_ecdsa_recoverable_signature rsig;
    secp384k1_ecdsa_signature sig;
    int recid;

    CHECK(secp384k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsig, sig96, 0));
    CHECK(!secp384k1_ecdsa_recover(CTX, &pubkey, &rsig, msg48));
    CHECK(secp384k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsig, sig96, 1));
    CHECK(secp384k1_ecdsa_recover(CTX, &pubkey, &rsig, msg48));
    CHECK(secp384k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsig, sig96, 2));
    CHECK(!secp384k1_ecdsa_recover(CTX, &pubkey, &rsig, msg48));
    CHECK(secp384k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsig, sig96, 3));
    CHECK(!secp384k1_ecdsa_recover(CTX, &pubkey, &rsig, msg48));

    for (recid = 0; recid < 4; recid++) {
        int i;
        int recid2;
        /* (4,4) encoded in DER. */
        unsigned char sigbder[8] = {0x30, 0x06, 0x02, 0x01, 0x04, 0x02, 0x01, 0x04};
        unsigned char sigcder_zr[7] = {0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01};
        unsigned char sigcder_zs[7] = {0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x00};
        unsigned char sigbderalt1[55] = {
            0x30, 0x35, 0x02, 0x30, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x04, 0x02, 0x01, 0x04
        };
        unsigned char sigbderalt2[55] = {
            0x30, 0x35, 0x02, 0x01, 0x04, 0x02, 0x30, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04
        };
        unsigned char sigbderalt3[56] = {
            0x30, 0x36, 0x02, 0x31, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x04, 0x02, 0x01, 0x04
        };
        unsigned char sigbderalt4[56] = {
            0x30, 0x36, 0x02, 0x01, 0x04, 0x02, 0x31, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04
        };
        /* (order + 4, 4) encoded in DER. */
        unsigned char sigbderlong[56] = {
            0x30, 0x36, 0x02, 0x31, 0x00, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0x86, 0xE7, 0x34,
            0x71, 0x8D, 0x05, 0x7D, 0x60, 0x8E, 0x67, 0x11,
            0x61, 0x94, 0x96, 0xB4, 0x99, 0x3B, 0x7D, 0xDD,
            0xC7, 0x1B, 0x3D, 0x14, 0x6B, 0x02, 0x01, 0x04
        };
        CHECK(secp384k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsig, sigb96, recid) == 1);
        CHECK(secp384k1_ecdsa_recover(CTX, &pubkeyb, &rsig, msg48) == 1);
        CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, sigbder, sizeof(sigbder)) == 1);
        CHECK(secp384k1_ecdsa_verify(CTX, &sig, msg48, &pubkeyb) == 1);
        for (recid2 = 0; recid2 < 4; recid2++) {
            secp384k1_pubkey pubkey2b;
            CHECK(secp384k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsig, sigb96, recid2) == 1);
            CHECK(secp384k1_ecdsa_recover(CTX, &pubkey2b, &rsig, msg48) == 1);
            /* Verifying with (order + r, 4) should always fail. */
            CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, sigbderlong, sizeof(sigbderlong)) == 1);
            CHECK(secp384k1_ecdsa_verify(CTX, &sig, msg48, &pubkeyb) == 0);
        }
        /* DER parsing tests. */
        /* Zero length r/s. */
        CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, sigcder_zr, sizeof(sigcder_zr)) == 0);
        CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, sigcder_zs, sizeof(sigcder_zs)) == 0);
        /* Leading zeros. */
        CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, sigbderalt1, sizeof(sigbderalt1)) == 0);
        CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, sigbderalt2, sizeof(sigbderalt2)) == 0);
        CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, sigbderalt3, sizeof(sigbderalt3)) == 0);
        CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, sigbderalt4, sizeof(sigbderalt4)) == 0);
        sigbderalt3[4] = 1;
        CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, sigbderalt3, sizeof(sigbderalt3)) == 1);
        CHECK(secp384k1_ecdsa_verify(CTX, &sig, msg48, &pubkeyb) == 0);
        sigbderalt4[7] = 1;
        CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, sigbderalt4, sizeof(sigbderalt4)) == 1);
        CHECK(secp384k1_ecdsa_verify(CTX, &sig, msg48, &pubkeyb) == 0);
        /* Damage signature. */
        sigbder[7]++;
        CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, sigbder, sizeof(sigbder)) == 1);
        CHECK(secp384k1_ecdsa_verify(CTX, &sig, msg48, &pubkeyb) == 0);
        sigbder[7]--;
        CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, sigbder, 6) == 0);
        CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, sigbder, sizeof(sigbder) - 1) == 0);
        for (i = 0; i < 8; i++) {
            int c;
            unsigned char orig = sigbder[i];
            /* Try every single-byte change. */
            for (c = 0; c < 256; c++) {
                if (c == orig) {
                    continue;
                }
                sigbder[i] = c;
                CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, sigbder, sizeof(sigbder)) == 0 || secp384k1_ecdsa_verify(CTX, &sig, msg48, &pubkeyb) == 0);
            }
            sigbder[i] = orig;
        }
    }

    /* Test r/s equal to zero */
    {
        /* (4,1) encoded in DER (x=4 is on secp384k1). */
        unsigned char sigcder[8] = {0x30, 0x06, 0x02, 0x01, 0x04, 0x02, 0x01, 0x01};
        unsigned char sigc96[96] = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
        };
        secp384k1_pubkey pubkeyc;
        CHECK(secp384k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsig, sigc96, 0) == 1);
        CHECK(secp384k1_ecdsa_recover(CTX, &pubkeyc, &rsig, msg48) == 1);
        CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, sigcder, sizeof(sigcder)) == 1);
        CHECK(secp384k1_ecdsa_verify(CTX, &sig, msg48, &pubkeyc) == 1);
        sigcder[4] = 0;
        sigc96[47] = 0;
        CHECK(secp384k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsig, sigc96, 0) == 1);
        CHECK(secp384k1_ecdsa_recover(CTX, &pubkeyb, &rsig, msg48) == 0);
        CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, sigcder, sizeof(sigcder)) == 1);
        CHECK(secp384k1_ecdsa_verify(CTX, &sig, msg48, &pubkeyc) == 0);
        sigcder[4] = 4;
        sigcder[7] = 0;
        sigc96[47] = 4;
        sigc96[95] = 0;
        CHECK(secp384k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsig, sigc96, 0) == 1);
        CHECK(secp384k1_ecdsa_recover(CTX, &pubkeyb, &rsig, msg48) == 0);
        CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, sigcder, sizeof(sigcder)) == 1);
        CHECK(secp384k1_ecdsa_verify(CTX, &sig, msg48, &pubkeyc) == 0);
    }
}

/* --- Test registry --- */
REPEAT_TEST(test_ecdsa_recovery_api)
REPEAT_TEST_MULT(test_ecdsa_recovery_end_to_end, 64)

static const struct tf_test_entry tests_recovery[] = {
    CASE1(test_ecdsa_recovery_api),
    CASE1(test_ecdsa_recovery_end_to_end),
    CASE1(test_ecdsa_recovery_edge_cases)
};

#endif /* SECP384K1_MODULE_RECOVERY_TESTS_H */
