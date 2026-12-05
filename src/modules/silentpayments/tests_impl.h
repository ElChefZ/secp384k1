/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_SILENTPAYMENTS_TESTS_H
#define SECP384K1_MODULE_SILENTPAYMENTS_TESTS_H

#include "../../../include/secp384k1_silentpayments.h"
#include "../../unit_test.h"
#include "../../util.h"
#include "../../../src/modules/silentpayments/vectors.h"

static unsigned char MALFORMED_SECKEY[48] = { 0x00 };
static unsigned char BOB_ADDRESS[2][49] = {
    {0x02,0x06,0x97,0xdb,0x14,0x00,0x72,0x58,0x0f,0xca,0x26,0x97,0xd2,0x99,0xd0,0x2a,0x31,0x7b,0x80,0xec,0xc3,0x37,0x2a,0x3b,0x56,0xbd,0x63,0xdb,0xd0,0x2b,0xcb,0x43,0x7e,0x78,0xc3,0xa8,0x52,0x7b,0x89,0xd2,0x5a,0x32,0x44,0xe7,0xff,0x0e,0x3a,0xa9,0x66},
    {0x02,0xcc,0xe2,0x13,0x15,0xf6,0x20,0x1a,0x28,0xc2,0xa6,0x03,0x51,0x57,0x57,0x19,0x75,0xcd,0x09,0x59,0x2a,0x9b,0xc8,0x2b,0xa7,0xc4,0x67,0x54,0x2a,0x05,0xce,0x52,0x07,0xbc,0xda,0xe4,0x2e,0x05,0xf8,0x99,0x45,0xf5,0x85,0x21,0x11,0xf5,0xc9,0x36,0x6e}
};
static unsigned char CAROL_ADDRESS[2][49] = {
    {0x03,0xab,0xdb,0xc0,0x47,0x23,0x81,0xc2,0x01,0x2e,0xca,0xa0,0xec,0x10,0x81,0xdc,0xeb,0x26,0xb9,0xf7,0x9d,0x16,0xb8,0x9c,0xdf,0xb8,0x1f,0xcf,0xef,0xf2,0xd4,0x39,0x41,0xde,0x32,0x5d,0x2a,0x08,0xf9,0x9b,0x5a,0x54,0x0b,0x74,0x28,0x51,0xa3,0xb7,0x01},
    {0x03,0x5f,0x02,0x68,0xda,0xa1,0x9f,0x29,0xe1,0x18,0xe1,0x2a,0x51,0x4e,0x48,0x9e,0xa0,0xe8,0x8f,0x3f,0x24,0x45,0xa0,0xf5,0x5f,0x29,0xbf,0x59,0xb9,0x15,0x3c,0x78,0x55,0x11,0xae,0x40,0xe9,0x7b,0x98,0xdc,0x93,0x64,0x28,0x2b,0xc0,0x6e,0xe4,0x84,0xe6}
};
static unsigned char BOB_OUTPUT[48] = {0xc6,0xe9,0x15,0x5b,0x6a,0xd5,0xdc,0x43,0x9e,0xee,0xec,0x2d,0xf6,0xc6,0x02,0xa6,0xaf,0x5a,0x9e,0x43,0xc2,0x29,0xc4,0x2c,0xaf,0xa8,0xfe,0x38,0x2c,0x82,0xf8,0xe9,0xea,0x98,0xd1,0x0f,0x55,0xc2,0x9c,0x12,0x2b,0x8c,0xf5,0xa1,0x00,0x65,0xb7,0x1d};
static unsigned char CAROL_OUTPUT_ONE[48] = {0xd8,0x2c,0x96,0xe8,0xcb,0xe9,0x0c,0x49,0x7c,0x31,0x77,0x7d,0x16,0xf4,0x05,0xf8,0xdf,0x73,0x43,0xe0,0xbc,0xce,0x5b,0xe4,0xf7,0x43,0x50,0xeb,0x53,0x21,0x71,0xe2,0xa7,0x83,0x88,0x34,0xde,0x3e,0xa6,0x8c,0xfa,0xdb,0x34,0x55,0x31,0xc9,0x18,0xb5};
static unsigned char CAROL_OUTPUT_TWO[48] = {0x54,0xb1,0x53,0x1f,0xb5,0x0a,0xbe,0xce,0x64,0xf3,0x68,0x7e,0xec,0xba,0x1a,0xb4,0x27,0x08,0x84,0xa1,0x24,0x6a,0xeb,0xc0,0x4d,0x00,0xd7,0x44,0x52,0xb3,0x1b,0x80,0xfc,0x3f,0x01,0x45,0x56,0x75,0x97,0xd9,0xb2,0xbf,0xb6,0x62,0x09,0xad,0x15,0xf6};
static unsigned char SMALLEST_OUTPOINT[52] = {0x49,0xd0,0x1f,0xef,0xb4,0xe7,0x1d,0xb4,0x8b,0x17,0xe1,0xc7,0x65,0x9f,0x88,0x7e,0xaa,0x14,0xf8,0xa1,0x60,0xee,0xa8,0xcb,0x2f,0x56,0xc5,0x34,0xbf,0x44,0x6e,0x42,0xed,0x80,0xab,0xf8,0x37,0x23,0x64,0x09,0x58,0x1b,0xc2,0x7b,0xeb,0xa4,0xfa,0xf7,0x00,0x00,0x00,0x00};
static unsigned char ALICE_SECKEY[48] = {0xef,0xd9,0xb4,0xf8,0x65,0x71,0x35,0x8b,0xd9,0xe9,0x5c,0x0d,0x46,0x49,0x7d,0x31,0xdd,0x1d,0x82,0xa1,0x9f,0xee,0x3f,0x35,0xe8,0x65,0xc5,0xa6,0x60,0xe9,0xe8,0x8b,0xd2,0xea,0x1b,0xf0,0xef,0x9b,0xef,0xe5,0x95,0x41,0x89,0xb6,0x15,0x5f,0x41,0x1e};
static unsigned char OUTPUT_TWEAK[48] = {0xa3,0x39,0x59,0xb5,0xfc,0xe0,0xba,0x40,0x08,0x7d,0xd1,0x95,0x11,0x91,0x2e,0x60,0x3f,0x51,0x5a,0x07,0xee,0x95,0xa9,0x28,0xcb,0xbe,0x63,0x2b,0x6c,0xff,0xf5,0x32,0xe3,0x0e,0x45,0x9a,0xbc,0x07,0xb3,0xcf,0xdc,0x39,0x3b,0x6a,0x04,0x0f,0x3f,0xa7};

struct label_cache_entry {
    unsigned char label[49];
    unsigned char label_tweak[48];
};
struct labels_cache {
    size_t entries_used;
    struct label_cache_entry entries[10];
};
struct labels_cache labels_cache;
const unsigned char* label_lookup(const unsigned char* key, const void* cache_ptr) {
    const struct labels_cache* cache;
    size_t i;

    if (cache_ptr == NULL) {
        return NULL;
    }
    cache = (const struct labels_cache*)cache_ptr;
    for (i = 0; i < cache->entries_used; i++) {
        if (memcmp(cache->entries[i].label, key, 49) == 0) {
            return cache->entries[i].label_tweak;
        }
    }
    return NULL;
}

static void prevouts_summary_create_bob(secp384k1_silentpayments_prevouts_summary *ps, secp384k1_xonly_pubkey *t, secp384k1_pubkey *p) {
    secp384k1_xonly_pubkey const *tp[1];
    secp384k1_pubkey const *pp[1];

    CHECK(secp384k1_ec_pubkey_parse(CTX, p, BOB_ADDRESS[0], 49));
    CHECK(secp384k1_xonly_pubkey_parse(CTX, t, &BOB_ADDRESS[0][1]));
    tp[0] = t;
    pp[0] = p;
    CHECK(secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, ps, SMALLEST_OUTPOINT, tp, 1, pp, 1));
}

static void labels_cache_set_neg_output_tweak(struct labels_cache *cache) {
    unsigned char neg_output_tweak[48];
    secp384k1_pubkey label_pubkey;
    size_t len = 49;

    memcpy(neg_output_tweak, OUTPUT_TWEAK, 48);
    CHECK(secp384k1_ec_seckey_negate(CTX, neg_output_tweak));
    CHECK(secp384k1_ec_pubkey_create(CTX, &label_pubkey, neg_output_tweak));
    CHECK(secp384k1_ec_pubkey_serialize(CTX, cache->entries[0].label, &len, &label_pubkey, SECP384K1_EC_COMPRESSED));
    memcpy(cache->entries[0].label_tweak, neg_output_tweak, 48);
    cache->entries_used = 1;
}

static void test_recipient_sort_helper(unsigned char (*sp_addresses[3])[2][49], unsigned char (*sp_outputs[3])[48]) {
    unsigned char const *seckey_ptrs[1];
    secp384k1_silentpayments_recipient recipients[3];
    const secp384k1_silentpayments_recipient *recipient_ptrs[3];
    secp384k1_xonly_pubkey generated_outputs[3];
    secp384k1_xonly_pubkey *generated_output_ptrs[3];
    unsigned char xonly_ser[48];
    size_t i;
    int ret;

    seckey_ptrs[0] = ALICE_SECKEY;
    for (i = 0; i < 3; i++) {
        CHECK(secp384k1_ec_pubkey_parse(CTX, &recipients[i].scan_pubkey, (*sp_addresses[i])[0], 49));
        CHECK(secp384k1_ec_pubkey_parse(CTX, &recipients[i].spend_pubkey, (*sp_addresses[i])[1], 49));
        recipients[i].index = i;
        recipient_ptrs[i] = &recipients[i];
        generated_output_ptrs[i] = &generated_outputs[i];
    }
    ret = secp384k1_silentpayments_sender_create_outputs(CTX,
        generated_output_ptrs,
        recipient_ptrs, 3,
        SMALLEST_OUTPOINT,
        NULL, 0,
        seckey_ptrs, 1
    );
    CHECK(ret == 1);
    for (i = 0; i < 3; i++) {
        CHECK(secp384k1_xonly_pubkey_serialize(CTX, xonly_ser, &generated_outputs[i]) == 1);
        CHECK(memcmp(xonly_ser, (*sp_outputs[i]), 48) == 0);
    }
}

static void test_recipient_sort(void) {
    unsigned char (*sp_addresses[3])[2][49];
    unsigned char (*sp_outputs[3])[48];

    sp_addresses[0] = &CAROL_ADDRESS;
    sp_addresses[1] = &BOB_ADDRESS;
    sp_addresses[2] = &CAROL_ADDRESS;

    sp_outputs[0] = &CAROL_OUTPUT_ONE;
    sp_outputs[1] = &BOB_OUTPUT;
    sp_outputs[2] = &CAROL_OUTPUT_TWO;
    test_recipient_sort_helper(sp_addresses, sp_outputs);

    sp_addresses[0] = &CAROL_ADDRESS;
    sp_addresses[1] = &CAROL_ADDRESS;
    sp_addresses[2] = &BOB_ADDRESS;

    sp_outputs[0] = &CAROL_OUTPUT_ONE;
    sp_outputs[1] = &CAROL_OUTPUT_TWO;
    sp_outputs[2] = &BOB_OUTPUT;
    test_recipient_sort_helper(sp_addresses, sp_outputs);

    sp_addresses[0] = &BOB_ADDRESS;
    sp_addresses[1] = &CAROL_ADDRESS;
    sp_addresses[2] = &CAROL_ADDRESS;

    sp_outputs[0] = &BOB_OUTPUT;
    sp_outputs[1] = &CAROL_OUTPUT_ONE;
    sp_outputs[2] = &CAROL_OUTPUT_TWO;
    test_recipient_sort_helper(sp_addresses, sp_outputs);
}

static void test_send_api(void) {
    unsigned char (*sp_addresses[2])[2][49];
    unsigned char const *p[1];
    secp384k1_keypair const *t[1];
    secp384k1_silentpayments_recipient r[2];
    const secp384k1_silentpayments_recipient *rp[2];
    secp384k1_xonly_pubkey o[2];
    secp384k1_xonly_pubkey *op[2];
    secp384k1_keypair taproot;
    size_t i;

    /* Set up Bob and Carol as the recipients */
    sp_addresses[0] = &BOB_ADDRESS;
    sp_addresses[1] = &CAROL_ADDRESS;
    for (i = 0; i < 2; i++) {
        CHECK(secp384k1_ec_pubkey_parse(CTX, &r[i].scan_pubkey, (*sp_addresses[i])[0], 49));
        CHECK(secp384k1_ec_pubkey_parse(CTX, &r[i].spend_pubkey, (*sp_addresses[i])[1], 49));
        /* Set the index value incorrectly */
        r[i].index = 0;
        rp[i] = &r[i];
        op[i] = &o[i];
    }
    /* Set up a taproot key and a plain key for Alice */
    CHECK(secp384k1_keypair_create(CTX, &taproot, ALICE_SECKEY));
    t[0] = &taproot;
    p[0] = ALICE_SECKEY;

    /* Fails if the index is set incorrectly */
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1));

    /* Set the index correctly for the next tests */
    for (i = 0; i < 2; i++) {
        r[i].index = i;
    }
    CHECK(secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1));

    /* Check that NULL in "array of pointers" arguments is not allowed */
    for (i = 0; i < 2; i++) {
        secp384k1_xonly_pubkey *original_ptr_xpk = op[i];
        const secp384k1_silentpayments_recipient *original_ptr_rec = rp[i];

        op[i] = NULL;
        CHECK_ILLEGAL(CTX, secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1));
        op[i] = original_ptr_xpk;

        rp[i] = NULL;
        CHECK_ILLEGAL(CTX, secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1));
        rp[i] = original_ptr_rec;
    }
    {
        secp384k1_keypair const *original_ptr = t[0];
        t[0] = NULL;
        CHECK_ILLEGAL(CTX, secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, t, 1, NULL, 0));
        t[0] = original_ptr;
    }
    {
        unsigned char const *original_ptr = p[0];
        p[0] = NULL;
        CHECK_ILLEGAL(CTX, secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1));
        p[0] = original_ptr;
    }

    /* Check that null arguments are handled */
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_sender_create_outputs(CTX, NULL, rp, 2, SMALLEST_OUTPOINT, t, 1, p, 1));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_sender_create_outputs(CTX, op, NULL, 2, SMALLEST_OUTPOINT, t, 1, p, 1));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, NULL, t, 1, p, 1));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 1, p, 1));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, t, 1, NULL, 1));

    /* Check correct context is used */
    CHECK_ILLEGAL(STATIC_CTX, secp384k1_silentpayments_sender_create_outputs(STATIC_CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1));

    /* Check that array arguments are verified */
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, NULL, 0));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 0, SMALLEST_OUTPOINT, NULL, 0, p, 1));
    /* Empty key arrays can have both NULL or non-NULL as pointer value */
    CHECK(secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1));
    CHECK(secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, t, 0, p, 1));
    CHECK(secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, t, 1, NULL, 0));
    CHECK(secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, t, 1, p, 0));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, t, 0, NULL, 1));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 1, p, 0));

    /* Create malformed keys for Alice by using a key that will overflow */
    CHECK(secp384k1_ec_seckey_verify(CTX, secp384k1_group_order_bytes) == 0);
    p[0] = secp384k1_group_order_bytes;
    CHECK(secp384k1_keypair_create(CTX, &taproot, ALICE_SECKEY));
    memset(&taproot.data[0], 0, 48);
    CHECK(secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1) == 0);
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, t, 1, NULL, 0));
    p[0] = MALFORMED_SECKEY;
    CHECK(secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1) == 0);
    p[0] = ALICE_SECKEY;
    {
        unsigned char const *p2[2];
        p2[0] = ALICE_SECKEY;
        p2[1] = MALFORMED_SECKEY;
        CHECK(secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p2, 2) == 0);
        p2[1] = secp384k1_group_order_bytes;
        CHECK(secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p2, 2) == 0);
        p2[0] = MALFORMED_SECKEY;
        p2[1] = ALICE_SECKEY;
        CHECK(secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p2, 2) == 0);
        p2[0] = secp384k1_group_order_bytes;
        CHECK(secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p2, 2) == 0);
    }
    {
        secp384k1_keypair valid_keypair;
        secp384k1_keypair invalid_keypair;
        secp384k1_keypair const *t2[2];
        CHECK(secp384k1_keypair_create(CTX, &valid_keypair, ALICE_SECKEY));
        invalid_keypair = valid_keypair;
        memset(&invalid_keypair.data[0], 0, 48);
        t2[0] = &valid_keypair;
        t2[1] = &invalid_keypair;
        CHECK_ILLEGAL(CTX, secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, t2, 2, NULL, 0));
        t2[0] = &invalid_keypair;
        t2[1] = &valid_keypair;
        CHECK_ILLEGAL(CTX, secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, t2, 2, NULL, 0));
    }
    {
         secp384k1_pubkey tmp = r[1].spend_pubkey;
         memset(&r[1].spend_pubkey, 0, sizeof(r[1].spend_pubkey));
         CHECK_ILLEGAL(CTX, secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1));
         r[1].spend_pubkey = tmp;
    }
    {
        secp384k1_pubkey tmp = r[1].scan_pubkey;
        int32_t ecount = 0;

        memset(&r[1].scan_pubkey, 0, sizeof(r[1].scan_pubkey));
        secp384k1_context_set_illegal_callback(CTX, counting_callback_fn, &ecount);
        CHECK(secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1) == 0);
        CHECK(ecount == 2);
        secp384k1_context_set_illegal_callback(CTX, NULL, NULL);
        r[1].scan_pubkey = tmp;
    }
    {
        unsigned char malformed_spend_key[48] = {0xaf,0x97,0x57,0x9e,0x82,0x61,0xc8,0x0d,0x4f,0x45,0x50,0x8b,0xac,0x4d,0x7a,0xa0,0xd1,0x73,0x61,0x1b,0xba,0x39,0x18,0x28,0x8e,0xdd,0x54,0x4c,0x45,0xb3,0xb0,0xf6,0xcc,0x61,0xb4,0x4e,0x71,0x1d,0xee,0x43,0x17,0xfa,0xd9,0x51,0x70,0x47,0x7a,0xcc};
        secp384k1_pubkey neg_spend_pubkey;
        CHECK(secp384k1_ec_pubkey_create(CTX, &neg_spend_pubkey, malformed_spend_key));
        CHECK(secp384k1_ec_pubkey_negate(CTX, &neg_spend_pubkey));
        r[0].spend_pubkey = neg_spend_pubkey;
        for (i = 0; i < 2; i++) {
            r[i].index = i;
            rp[i] = &r[i];
        }
        CHECK(secp384k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1) == 0);
    }

    /* check that sending API respects the per-group recipient limit (K_max) */
    {
        const size_t total_recipients = 10 * SECP384K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT;
        secp384k1_silentpayments_recipient *recipients = checked_malloc(&CTX->error_callback, sizeof(*recipients) * total_recipients);
        const secp384k1_silentpayments_recipient **recipients_ptrs = checked_malloc(&CTX->error_callback, sizeof(*recipients_ptrs) * total_recipients);
        secp384k1_xonly_pubkey *outputs = checked_malloc(&CTX->error_callback, sizeof(*outputs) * total_recipients);
        secp384k1_xonly_pubkey **outputs_ptrs = checked_malloc(&CTX->error_callback, sizeof(*outputs_ptrs) * total_recipients);
        size_t test_num_recipients;

        for (i = 0; i < total_recipients; i++) {
            recipients[i].scan_pubkey = r[1].scan_pubkey;
            recipients[i].spend_pubkey = r[1].spend_pubkey;
            recipients[i].index = i;
            recipients_ptrs[i] = &recipients[i];
            outputs_ptrs[i] = &outputs[i];
        }

        test_num_recipients = SECP384K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT;
        CHECK(secp384k1_silentpayments_sender_create_outputs(CTX, outputs_ptrs, recipients_ptrs,
            test_num_recipients, SMALLEST_OUTPOINT, NULL, 0, p, 1) == 1);

        test_num_recipients = SECP384K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT + 1;
        CHECK(secp384k1_silentpayments_sender_create_outputs(CTX, outputs_ptrs, recipients_ptrs,
            test_num_recipients, SMALLEST_OUTPOINT, NULL, 0, p, 1) == 0);

        for (i = 0; i < total_recipients; i++) {
            uint32_t tweak_value = i / SECP384K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT;
            unsigned char tweak[48] = {0};
            secp384k1_write_be32(&tweak[44], tweak_value);
            CHECK(secp384k1_ec_pubkey_tweak_add(CTX, &recipients[i].scan_pubkey, tweak) == 1);
        }
        test_num_recipients = total_recipients;
        CHECK(secp384k1_silentpayments_sender_create_outputs(CTX, outputs_ptrs, recipients_ptrs,
            test_num_recipients, SMALLEST_OUTPOINT, NULL, 0, p, 1) == 1);

        for (i = 0; i < total_recipients; i++) {
            recipients_ptrs[i] = &recipients[i];
        }
        recipients[SECP384K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT].scan_pubkey =
            recipients[SECP384K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT-1].scan_pubkey;
        test_num_recipients = total_recipients;
        CHECK(secp384k1_silentpayments_sender_create_outputs(CTX, outputs_ptrs, recipients_ptrs,
            test_num_recipients, SMALLEST_OUTPOINT, NULL, 0, p, 1) == 0);

        free(outputs_ptrs);
        free(outputs);
        free(recipients_ptrs);
        free(recipients);
    }
}

static void test_label_api(void) {
    secp384k1_silentpayments_label l;
    secp384k1_pubkey s, ls, e;
    unsigned char lt[48];
    unsigned char label_ser[49];
    const unsigned char expected[49] = {0x02,0x35,0x60,0xf0,0xcb,0x9b,0x67,0xf0,0x71,0xe3,0x48,0x45,0x12,0x38,0xe3,0x13,0x46,0xe3,0x71,0x87,0xf1,0x82,0x59,0x00,0x8e,0xca,0x59,0xca,0x4c,0x51,0xc9,0xb6,0xb8,0x1a,0xc6,0xcb,0x50,0xb0,0x67,0xc6,0x73,0xb4,0x80,0x2b,0x5a,0x5a,0x23,0x82,0xfd};

    CHECK(secp384k1_ec_pubkey_parse(CTX, &s, BOB_ADDRESS[1], 49));
    CHECK(secp384k1_silentpayments_recipient_label_create(CTX, &l, lt, ALICE_SECKEY, 1));
    CHECK(secp384k1_silentpayments_recipient_create_labeled_spend_pubkey(CTX, &ls, &s, &l));
    CHECK(secp384k1_ec_pubkey_parse(CTX, &e, expected, 49));
    CHECK(secp384k1_ec_pubkey_cmp(CTX, &ls, &e) == 0);

    {
        secp384k1_silentpayments_label parsed_label;
        unsigned char parsed_label_ser[49];
        static const unsigned char invalid_label_ser[49] = {0};

        CHECK(secp384k1_silentpayments_recipient_label_serialize(CTX, label_ser, &l));
        CHECK(secp384k1_silentpayments_recipient_label_parse(CTX, &parsed_label, label_ser));
        CHECK(secp384k1_silentpayments_recipient_label_serialize(CTX, parsed_label_ser, &parsed_label));
        CHECK(memcmp(label_ser, parsed_label_ser, 49) == 0);

        CHECK(secp384k1_silentpayments_recipient_label_parse(CTX, &parsed_label, invalid_label_ser) == 0);
        CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_label_serialize(CTX, parsed_label_ser, &parsed_label));
    }

    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_label_create(CTX, NULL, lt, ALICE_SECKEY, 1));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_label_create(CTX, &l, NULL, ALICE_SECKEY, 1));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_label_create(CTX, &l, lt, NULL, 1));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_label_parse(CTX, NULL, expected));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_label_parse(CTX, &l, NULL));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_label_serialize(CTX, NULL, &l));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_label_serialize(CTX, label_ser, NULL));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_create_labeled_spend_pubkey(CTX, NULL, &s, &l));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_create_labeled_spend_pubkey(CTX, &ls, NULL, &l));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_create_labeled_spend_pubkey(CTX, &ls, &s, NULL));
    CHECK(secp384k1_silentpayments_recipient_label_create(CTX, &l, lt, MALFORMED_SECKEY, 1) == 0);
    CHECK(secp384k1_silentpayments_recipient_label_create(CTX, &l, lt, secp384k1_group_order_bytes, 1) == 0);
    {
        secp384k1_pubkey neg_spend_pubkey = s;
        unsigned char neg_spend_label_ser[49];
        size_t serlen = 49;
        secp384k1_silentpayments_label neg_spend_label;

        CHECK(secp384k1_ec_pubkey_negate(CTX, &neg_spend_pubkey));
        CHECK(secp384k1_ec_pubkey_serialize(CTX, neg_spend_label_ser, &serlen, &neg_spend_pubkey, SECP384K1_EC_COMPRESSED));
        CHECK(secp384k1_silentpayments_recipient_label_parse(CTX, &neg_spend_label, neg_spend_label_ser));

        CHECK(secp384k1_silentpayments_recipient_create_labeled_spend_pubkey(CTX, &ls, &s, &neg_spend_label) == 0);
        memset(&s, 0, sizeof(s));
        CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_create_labeled_spend_pubkey(CTX, &ls, &s, &neg_spend_label));
        CHECK(secp384k1_ec_pubkey_parse(CTX, &s, BOB_ADDRESS[1], 49));
        memset(&l, 0, sizeof(l));
        CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_create_labeled_spend_pubkey(CTX, &ls, &s, &l));
        CHECK(secp384k1_silentpayments_recipient_label_create(CTX, &l, lt, ALICE_SECKEY, 1));
        memset(&s, 0, sizeof(s));
        CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_create_labeled_spend_pubkey(CTX, &ls, &s, &l));
    }
}

static void test_recipient_api(void) {
    secp384k1_silentpayments_prevouts_summary ps;
    secp384k1_silentpayments_found_output f;
    secp384k1_silentpayments_found_output *fp[1];
    secp384k1_xonly_pubkey t;
    secp384k1_xonly_pubkey malformed_t;
    secp384k1_xonly_pubkey const *tp[1];
    secp384k1_pubkey p;
    secp384k1_pubkey malformed_p;
    secp384k1_pubkey const *pp[1];
    uint32_t n_f;

    memset(&malformed_p, 0, sizeof(malformed_p));
    memset(&malformed_t, 0, sizeof(malformed_t));
    prevouts_summary_create_bob(&ps, &t, &p);
    tp[0] = &t;
    pp[0] = &p;
    fp[0] = &f;
    {
        secp384k1_pubkey neg_p = p;
        secp384k1_pubkey const *pp_sum_zero[2];

        CHECK(secp384k1_ec_pubkey_negate(CTX, &neg_p));
        pp_sum_zero[0] = &p;
        pp_sum_zero[1] = &neg_p;
        CHECK(secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, NULL, 0, pp_sum_zero, 2) == 0);
        CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &p, NULL, NULL));
        CHECK(secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 1, pp, 1));
    }
    pp[0] = &malformed_p;
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 1, pp, 1));
    pp[0] = &p;
    tp[0] = &malformed_t;
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 1, pp, 1));
    tp[0] = &t;

    {
        secp384k1_xonly_pubkey const *original_ptr = tp[0];
        tp[0] = NULL;
        CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 1, pp, 1));
        tp[0] = original_ptr;
    }
    {
        secp384k1_pubkey const *original_ptr = pp[0];
        pp[0] = NULL;
        CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 1, pp, 1));
        pp[0] = original_ptr;
    }

    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, NULL, SMALLEST_OUTPOINT, tp, 1, pp, 1));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, NULL, tp, 1, pp, 1));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, NULL, 1, pp, 1));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 1, NULL, 1));

    CHECK(secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, NULL, 0, pp, 1));
    CHECK(secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 0, pp, 1));
    CHECK(secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 1, NULL, 0));
    CHECK(secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 1, pp, 0));
    CHECK(secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, NULL, 0, pp, 0) == 0);
    CHECK(secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 0, pp, 0) == 0);
    CHECK(secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, NULL, 0, NULL, 0) == 0);
    CHECK(secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 1, pp, 1));

    {
        secp384k1_pubkey neg_spend_pubkey;
        CHECK(secp384k1_ec_pubkey_create(CTX, &neg_spend_pubkey, OUTPUT_TWEAK));
        CHECK(secp384k1_ec_pubkey_negate(CTX, &neg_spend_pubkey));
        CHECK(secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &neg_spend_pubkey, &label_lookup, &labels_cache) == 0);
    }
    {
        static const unsigned char zero[48] = {0};
        secp384k1_pubkey spk;
        secp384k1_xonly_pubkey output_xonly;
        secp384k1_xonly_pubkey const *output_xonly_ptrs[1];
        uint32_t found;
        CHECK(secp384k1_ec_pubkey_parse(CTX, &spk, BOB_ADDRESS[0], 49));
        CHECK(secp384k1_xonly_pubkey_from_pubkey(CTX, &output_xonly, NULL, &spk));
        output_xonly_ptrs[0] = &output_xonly;
        labels_cache_set_neg_output_tweak(&labels_cache);
        found = 0;
        CHECK(secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &found, output_xonly_ptrs, 1, ALICE_SECKEY, &ps, &spk, &label_lookup, &labels_cache));
        CHECK(found == 1);
        CHECK(memcmp(fp[0]->tweak, zero, 48) == 0);
        CHECK(fp[0]->found_with_label == 1);
        {
            unsigned char found_label_ser[49];
            CHECK(secp384k1_silentpayments_recipient_label_serialize(CTX, found_label_ser, &fp[0]->label));
            CHECK(memcmp(found_label_ser, labels_cache.entries[0].label, 49) == 0);
        }
        memcpy(labels_cache.entries[0].label_tweak, secp384k1_group_order_bytes, 48);
        CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &found, output_xonly_ptrs, 1, ALICE_SECKEY, &ps, &spk, &label_lookup, &labels_cache));
    }

    n_f = 0;
    labels_cache.entries_used = 0;
    CHECK(secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &p, &label_lookup, &labels_cache));
    CHECK(secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &p, &label_lookup, NULL));
    CHECK(secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &p, NULL, NULL));

    {
        secp384k1_silentpayments_found_output *original_ptr = fp[0];
        fp[0] = NULL;
        CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &p, NULL, NULL));
        fp[0] = original_ptr;
    }
    {
        secp384k1_xonly_pubkey const *original_ptr = tp[0];
        tp[0] = NULL;
        CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &p, NULL, NULL));
        tp[0] = original_ptr;
    }

    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_scan_outputs(CTX, NULL, &n_f, tp, 1, ALICE_SECKEY, &ps, &p, &label_lookup, &labels_cache));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, NULL, tp, 1, ALICE_SECKEY, &ps, &p, &label_lookup, &labels_cache));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, NULL, 1, ALICE_SECKEY, &ps, &p, &label_lookup, &labels_cache));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, NULL, &ps, &p, &label_lookup, &labels_cache));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, NULL, &p, &label_lookup, &labels_cache));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, NULL, &label_lookup, &labels_cache));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &p, NULL, &labels_cache));
    n_f = 1;
    CHECK(secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 0, ALICE_SECKEY, &ps, &p, &label_lookup, &labels_cache) == 0);
    CHECK(n_f == 0);
    n_f = 1;
    CHECK(secp384k1_silentpayments_recipient_scan_outputs(CTX, NULL, &n_f, NULL, 0, ALICE_SECKEY, &ps, &p, &label_lookup, &labels_cache) == 0);
    CHECK(n_f == 0);

    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &malformed_p, NULL, NULL));
    CHECK(secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, MALFORMED_SECKEY, &ps, &p, NULL, NULL) == 0);
    memset(&ps, 0, sizeof(ps));
    CHECK_ILLEGAL(CTX, secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &p, NULL, NULL));
}

static void test_recipient_scan_label_precedes_direct_match(void) {
    static const unsigned char sender_seckey[48] = { 1 };
    static const unsigned char scan_seckey[48] = { 2 };
    static const unsigned char spend_seckey[48] = { 3 };
    secp384k1_pubkey sender_pubkey, scan_pubkey, unlabeled_spend_pubkey, labeled_spend_pubkey;
    const secp384k1_pubkey *prevout_pubkeys[1];
    const unsigned char *sender_seckeys[1];
    secp384k1_silentpayments_prevouts_summary prevouts_summary;
    secp384k1_silentpayments_label label;
    secp384k1_silentpayments_recipient recipient;
    const secp384k1_silentpayments_recipient *recipients[1];
    secp384k1_xonly_pubkey labeled_output, direct_output;
    secp384k1_xonly_pubkey *generated_outputs[1];
    const secp384k1_xonly_pubkey *tx_outputs[2];
    secp384k1_silentpayments_found_output found_output[2];
    secp384k1_silentpayments_found_output *found_outputs[2];
    struct labels_cache cache;
    unsigned char found_label[49];
    uint32_t n_found_outputs;

    CHECK(secp384k1_ec_pubkey_create(CTX, &sender_pubkey, sender_seckey));
    CHECK(secp384k1_ec_pubkey_create(CTX, &scan_pubkey, scan_seckey));
    CHECK(secp384k1_ec_pubkey_create(CTX, &unlabeled_spend_pubkey, spend_seckey));
    prevout_pubkeys[0] = &sender_pubkey;
    sender_seckeys[0] = sender_seckey;
    CHECK(secp384k1_silentpayments_recipient_prevouts_summary_create(
        CTX, &prevouts_summary, SMALLEST_OUTPOINT, NULL, 0, prevout_pubkeys, 1));

    memset(&cache, 0, sizeof(cache));
    CHECK(secp384k1_silentpayments_recipient_label_create(
        CTX, &label, cache.entries[0].label_tweak, scan_seckey, 1));
    CHECK(secp384k1_silentpayments_recipient_label_serialize(CTX, cache.entries[0].label, &label));
    cache.entries_used = 1;
    CHECK(secp384k1_silentpayments_recipient_create_labeled_spend_pubkey(
        CTX, &labeled_spend_pubkey, &unlabeled_spend_pubkey, &label));

    recipient.scan_pubkey = scan_pubkey;
    recipient.spend_pubkey = labeled_spend_pubkey;
    recipient.index = 0;
    recipients[0] = &recipient;
    generated_outputs[0] = &labeled_output;
    CHECK(secp384k1_silentpayments_sender_create_outputs(
        CTX, generated_outputs, recipients, 1, SMALLEST_OUTPOINT, NULL, 0, sender_seckeys, 1));
    recipient.spend_pubkey = unlabeled_spend_pubkey;
    generated_outputs[0] = &direct_output;
    CHECK(secp384k1_silentpayments_sender_create_outputs(
        CTX, generated_outputs, recipients, 1, SMALLEST_OUTPOINT, NULL, 0, sender_seckeys, 1));
    CHECK(secp384k1_xonly_pubkey_cmp(CTX, &labeled_output, &direct_output) != 0);

    tx_outputs[0] = &labeled_output;
    tx_outputs[1] = &direct_output;
    found_outputs[0] = &found_output[0];
    found_outputs[1] = &found_output[1];
    CHECK(secp384k1_silentpayments_recipient_scan_outputs(
        CTX, found_outputs, &n_found_outputs, tx_outputs, 2, scan_seckey, &prevouts_summary,
        &unlabeled_spend_pubkey, label_lookup, &cache));
    CHECK(n_found_outputs == 1);
    CHECK(secp384k1_xonly_pubkey_cmp(CTX, &found_output[0].output, &labeled_output) == 0);
    CHECK(found_output[0].found_with_label);
    CHECK(secp384k1_silentpayments_recipient_label_serialize(CTX, found_label, &found_output[0].label));
    CHECK(memcmp(found_label, cache.entries[0].label, sizeof(found_label)) == 0);
}

static void test_recipient_scan_label_batch_index(void) {
    enum { N_OUTPUTS = 2 * LABEL_BATCH_SIZE + 1 };
    secp384k1_silentpayments_prevouts_summary ps;
    secp384k1_silentpayments_found_output f[N_OUTPUTS];
    secp384k1_silentpayments_found_output *fp[N_OUTPUTS];
    secp384k1_xonly_pubkey t, filler;
    secp384k1_xonly_pubkey const *tp[N_OUTPUTS];
    secp384k1_pubkey p, filler_p;
    secp384k1_pubkey p_neg;
    struct labels_cache cache;
    uint32_t n_f;
    size_t i, k;

    prevouts_summary_create_bob(&ps, &t, &p);
    labels_cache_set_neg_output_tweak(&cache);

    CHECK(secp384k1_ec_pubkey_create(CTX, &filler_p, ALICE_SECKEY));
    CHECK(secp384k1_xonly_pubkey_from_pubkey(CTX, &filler, NULL, &filler_p));
    p_neg = p;
    CHECK(secp384k1_ec_pubkey_negate(CTX, &p_neg));
    for (i = 0; i < N_OUTPUTS; i++) {
        fp[i] = &f[i];
    }
    for (k = 0; k < N_OUTPUTS; k++) {
        for (i = 0; i < N_OUTPUTS; i++) {
            tp[i] = &filler;
        }
        tp[k] = &t;
        CHECK(secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, N_OUTPUTS, ALICE_SECKEY, &ps, &p, &label_lookup, &cache));
        CHECK(n_f == 1);
        CHECK(secp384k1_xonly_pubkey_cmp(CTX, &f[0].output, &t) == 0);
        CHECK(f[0].found_with_label);
        CHECK(secp384k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, N_OUTPUTS, ALICE_SECKEY, &ps, &p_neg, &label_lookup, &cache));
        CHECK(n_f == 1);
        CHECK(secp384k1_xonly_pubkey_cmp(CTX, &f[0].output, &t) == 0);
        CHECK(f[0].found_with_label);
    }
}

void run_silentpayments_test_vector_send(const struct bip352_test_vector *test) {
    static secp384k1_silentpayments_recipient recipients[MAX_OUTPUTS_PER_TEST_CASE];
    static const secp384k1_silentpayments_recipient *recipient_ptrs[MAX_OUTPUTS_PER_TEST_CASE];
    static secp384k1_xonly_pubkey generated_outputs[MAX_OUTPUTS_PER_TEST_CASE];
    static secp384k1_xonly_pubkey *generated_output_ptrs[MAX_OUTPUTS_PER_TEST_CASE];
    static secp384k1_keypair keypairs[MAX_INPUTS_PER_TEST_CASE];
    static secp384k1_keypair const *keypair_ptrs[MAX_INPUTS_PER_TEST_CASE];
    static unsigned char const *seckeys[MAX_INPUTS_PER_TEST_CASE];
    unsigned char created_output[48];
    size_t i, j, k;
    int match, ret;

    j = 0;
    for (i = 0; i < test->num_recipient_entries; i++) {
        size_t c;
        secp384k1_pubkey scan_pubkey, spend_pubkey;
        CHECK(secp384k1_ec_pubkey_parse(CTX, &scan_pubkey, test->recipient_pubkeys[i].scan_pubkey, 49));
        CHECK(secp384k1_ec_pubkey_parse(CTX, &spend_pubkey, test->recipient_pubkeys[i].spend_pubkey, 49));
        for (c = 0; c < test->recipient_pubkeys[i].count; c++) {
            recipients[j].scan_pubkey = scan_pubkey;
            recipients[j].spend_pubkey = spend_pubkey;
            recipients[j].index = j;
            recipient_ptrs[j] = &recipients[j];
            generated_output_ptrs[j] = &generated_outputs[j];
            j++;
        }
    }
    CHECK(j == test->num_outputs);
    for (i = 0; i < test->num_plain_inputs; i++) {
        seckeys[i] = test->plain_seckeys[i];
    }
    for (i = 0; i < test->num_taproot_inputs; i++) {
        CHECK(secp384k1_keypair_create(CTX, &keypairs[i], test->taproot_seckeys[i]));
        keypair_ptrs[i] = &keypairs[i];
    }
    {
        int32_t ecount = 0;
        secp384k1_context_set_illegal_callback(CTX, counting_callback_fn, &ecount);
        ret = secp384k1_silentpayments_sender_create_outputs(CTX,
            generated_output_ptrs,
            recipient_ptrs,
            test->num_outputs,
            test->outpoint_smallest,
            test->num_taproot_inputs > 0 ? keypair_ptrs : NULL, test->num_taproot_inputs,
            test->num_plain_inputs > 0 ? seckeys : NULL, test->num_plain_inputs
        );
        secp384k1_context_set_illegal_callback(CTX, NULL, NULL);
        CHECK(ecount == ((test->num_taproot_inputs + test->num_plain_inputs) == 0));
    }
    if (test->num_recipient_outputs == 0) {
        CHECK(!ret);
        return;
    }
    CHECK(ret);

    match = 0;
    for (i = 0; i < test->num_output_sets; i++) {
        size_t n_matches = 0;
        for (j = 0; j < test->num_outputs; j++) {
            CHECK(secp384k1_xonly_pubkey_serialize(CTX, created_output, &generated_outputs[j]));
            for (k = 0; k < test->num_recipient_outputs; k++) {
                if (memcmp(created_output, test->recipient_outputs[i][k], 48) == 0) {
                    n_matches++;
                    break;
                }
            }
        }
        if (n_matches == test->num_recipient_outputs) {
            match = 1;
            break;
        }
    }
    CHECK(match);
}

void run_silentpayments_test_vector_receive(const struct bip352_test_vector *test, const struct bip352_receive_subtest *subtest) {
    static secp384k1_pubkey pubkeys_objs[MAX_INPUTS_PER_TEST_CASE];
    static secp384k1_xonly_pubkey xonly_pubkeys_objs[MAX_INPUTS_PER_TEST_CASE];
    static secp384k1_xonly_pubkey tx_output_objs[MAX_OUTPUTS_PER_TEST_CASE];
    static secp384k1_silentpayments_found_output found_output_objs[MAX_OUTPUTS_PER_TEST_CASE];
    static secp384k1_pubkey const *pubkeys[MAX_INPUTS_PER_TEST_CASE];
    static secp384k1_xonly_pubkey const *xonly_pubkeys[MAX_INPUTS_PER_TEST_CASE];
    static secp384k1_xonly_pubkey const *tx_outputs[MAX_OUTPUTS_PER_TEST_CASE];
    static secp384k1_silentpayments_found_output *found_outputs[MAX_OUTPUTS_PER_TEST_CASE];
    secp384k1_pubkey recipient_scan_pubkey;
    secp384k1_pubkey recipient_spend_pubkey;
    secp384k1_silentpayments_label label;
    size_t i, j;
    int ret;
    uint32_t n_found = 0;
    unsigned char found_output[48];
    secp384k1_silentpayments_prevouts_summary prevouts_summary;

    for (i = 0; i < test->num_plain_inputs; i++) {
        CHECK(secp384k1_ec_pubkey_parse(CTX, &pubkeys_objs[i], test->plain_pubkeys[i], 49));
        pubkeys[i] = &pubkeys_objs[i];
    }
    for (i = 0; i < test->num_taproot_inputs; i++) {
        CHECK(secp384k1_xonly_pubkey_parse(CTX, &xonly_pubkeys_objs[i], test->xonly_pubkeys[i]));
        xonly_pubkeys[i] = &xonly_pubkeys_objs[i];
    }
    ret = secp384k1_silentpayments_recipient_prevouts_summary_create(CTX, &prevouts_summary,
        test->outpoint_smallest,
        xonly_pubkeys, test->num_taproot_inputs,
        pubkeys, test->num_plain_inputs
    );
    if (!ret) {
        CHECK(subtest->num_found_output_pubkeys == 0);
        return;
    }
    for (i = 0; i < subtest->num_to_scan_outputs; i++) {
        CHECK(secp384k1_xonly_pubkey_parse(CTX, &tx_output_objs[i], subtest->to_scan_outputs[i]));
        tx_outputs[i] = &tx_output_objs[i];
        found_outputs[i] = &found_output_objs[i];
    }

    CHECK(secp384k1_ec_pubkey_create(CTX, &recipient_scan_pubkey, subtest->scan_seckey));
    CHECK(secp384k1_ec_pubkey_create(CTX, &recipient_spend_pubkey, subtest->spend_seckey));

    labels_cache.entries_used = 0;
    for (i = 0; i < subtest->num_labels; i++) {
        unsigned int m = subtest->label_integers[i];
        struct label_cache_entry *cache_entry = &labels_cache.entries[labels_cache.entries_used];
        CHECK(secp384k1_silentpayments_recipient_label_create(CTX, &label, cache_entry->label_tweak, subtest->scan_seckey, m));
        CHECK(secp384k1_silentpayments_recipient_label_serialize(CTX, cache_entry->label, &label));
        labels_cache.entries_used++;
    }
    CHECK(secp384k1_silentpayments_recipient_scan_outputs(CTX,
        found_outputs, &n_found,
        tx_outputs, subtest->num_to_scan_outputs,
        subtest->scan_seckey,
        &prevouts_summary,
        &recipient_spend_pubkey,
        label_lookup, &labels_cache)
    );
    if (subtest->full_check) {
#ifdef ENABLE_MODULE_SCHNORRSIG
        static unsigned char found_signatures[MAX_OUTPUTS_PER_TEST_CASE][96];
        /* sha384("message") */
        static unsigned char MSG48[48] = {0x35,0x3e,0xb7,0x51,0x6a,0x27,0xef,0x92,0xe9,0x6d,0x1a,0x31,0x97,0x12,0xd8,0x4b,0x90,0x2e,0xaa,0x82,0x88,0x19,0xe5,0x3a,0x8b,0x09,0xaf,0x70,0x28,0x10,0x3a,0x99,0x78,0xba,0x8f,0xeb,0x61,0x61,0xe3,0x3c,0x36,0x19,0xc5,0xda,0x4c,0x46,0x66,0xa5};
        /* sha384("random auxiliary data") */
        static unsigned char AUX48[48] = {0x7c,0x55,0xd6,0x23,0x40,0x43,0xb2,0x4f,0x60,0x9f,0xc9,0x06,0x3e,0xf8,0x2f,0x64,0xe9,0x17,0x97,0xaa,0xfb,0x84,0x0c,0x13,0x24,0x50,0xfb,0xe8,0xfe,0x7d,0xd8,0x9f,0x5c,0xcf,0xd3,0x66,0x8e,0xff,0x05,0xab,0xc4,0x7c,0xea,0xb4,0xfa,0x52,0x94,0x8d};
        for (i = 0; i < n_found; i++) {
            unsigned char full_seckey[48];
            secp384k1_keypair keypair;
            unsigned char signature[96];
            memcpy(&full_seckey, subtest->spend_seckey, 48);
            CHECK(secp384k1_ec_seckey_tweak_add(CTX, full_seckey, found_outputs[i]->tweak));
            CHECK(secp384k1_keypair_create(CTX, &keypair, full_seckey));
            CHECK(secp384k1_schnorrsig_sign48(CTX, signature, MSG48, &keypair, AUX48));
            memcpy(found_signatures[i], signature, 96);
        }
#endif

        for (i = 0; i < n_found; i++) {
            int match = 0;
            CHECK(secp384k1_xonly_pubkey_serialize(CTX, found_output, &found_outputs[i]->output));
            for (j = 0; j < subtest->num_found_output_pubkeys; j++) {
                if (memcmp(&found_output, subtest->found_output_pubkeys[j], 48) == 0) {
                    CHECK(memcmp(found_outputs[i]->tweak, subtest->found_seckey_tweaks[j], 48) == 0);
#ifdef ENABLE_MODULE_SCHNORRSIG
                    CHECK(memcmp(found_signatures[i], subtest->found_signatures[j], 96) == 0);
#endif
                    match = 1;
                    break;
                }
            }
            CHECK(match);

            if (subtest->num_labels == 0) {
                CHECK(!found_outputs[i]->found_with_label);
            } else if (found_outputs[i]->found_with_label) {
                unsigned char found_label_ser[49];
                const unsigned char *found_label_tweak;
                CHECK(secp384k1_silentpayments_recipient_label_serialize(CTX, found_label_ser, &found_outputs[i]->label));
                found_label_tweak = label_lookup(found_label_ser, &labels_cache);
                CHECK(found_label_tweak != NULL);
            }
        }
    } else {
        for (i = 0; i < n_found; i++) {
            for (j = i + 1; j < n_found; j++) {
                CHECK(secp384k1_xonly_pubkey_cmp(CTX, &found_outputs[i]->output, &found_outputs[j]->output) != 0);
            }
        }
    }
    CHECK(n_found == subtest->num_found_output_pubkeys);
}

static void silentpayments_sha384_tag_test(void) {
    secp384k1_sha384 sha;
    {
        /* "BIP0352-384/Inputs" */
        static const unsigned char tag[] = {'B','I','P','0','3','5','2','-','3','8','4','/','I','n','p','u','t','s'};
        secp384k1_silentpayments_sha384_init_inputs(&sha);
        test_sha384_tag_midstate(&CTX->hash_ctx, &sha, tag, sizeof(tag));
    }
    {
        /* "BIP0352-384/SharedSecret" */
        static const unsigned char tag[] = {'B','I','P','0','3','5','2','-','3','8','4','/','S','h','a','r','e','d','S','e','c','r','e','t'};
        secp384k1_silentpayments_sha384_init_sharedsecret(&sha);
        test_sha384_tag_midstate(&CTX->hash_ctx, &sha, tag, sizeof(tag));
    }
    {
        /* "BIP0352-384/Label" */
        static const unsigned char tag[] = {'B','I','P','0','3','5','2','-','3','8','4','/','L','a','b','e','l'};
        secp384k1_silentpayments_sha384_init_label(&sha);
        test_sha384_tag_midstate(&CTX->hash_ctx, &sha, tag, sizeof(tag));
    }
}

void run_silentpayments_test_vectors(void) {
    size_t i, j;

    for (i = 0; i < ARRAY_SIZE(bip352_test_vectors); i++) {
        const struct bip352_test_vector *test = &bip352_test_vectors[i];
        run_silentpayments_test_vector_send(test);
        for (j = 0; j < test->num_receive_subtests; j++) {
            run_silentpayments_test_vector_receive(test, &test->receive_subtests[j]);
        }
    }
}

/* --- Test registry --- */
static const struct tf_test_entry tests_silentpayments[] = {
    CASE1(test_recipient_sort),
    CASE1(test_send_api),
    CASE1(test_label_api),
    CASE1(test_recipient_api),
    CASE1(test_recipient_scan_label_precedes_direct_match),
    CASE1(test_recipient_scan_label_batch_index),
    CASE1(run_silentpayments_test_vectors),
    CASE1(silentpayments_sha384_tag_test),
};

#endif
