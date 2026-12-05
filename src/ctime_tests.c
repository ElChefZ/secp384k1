/***********************************************************************
 * Copyright (c) 2020 Gregory Maxwell                                  *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../include/secp384k1.h"
#include "assumptions.h"
#include "checkmem.h"

#if !SECP384K1_CHECKMEM_ENABLED
#  error "This tool cannot be compiled without memory-checking interface (valgrind or msan)"
#endif

#ifdef ENABLE_MODULE_ECDH
# include "../include/secp384k1_ecdh.h"
#endif

#ifdef ENABLE_MODULE_RECOVERY
# include "../include/secp384k1_recovery.h"
#endif

#ifdef ENABLE_MODULE_EXTRAKEYS
# include "../include/secp384k1_extrakeys.h"
#endif

#ifdef ENABLE_MODULE_SCHNORRSIG
#include "../include/secp384k1_schnorrsig.h"
#endif

#ifdef ENABLE_MODULE_MUSIG
#include "../include/secp384k1_musig.h"
#endif

#ifdef ENABLE_MODULE_ELLSWIFT
#include "../include/secp384k1_ellswift.h"
#endif

#ifdef ENABLE_MODULE_SILENTPAYMENTS
#include "../include/secp384k1_silentpayments.h"

static int label_lookups;

static const unsigned char *label_lookup_none(const unsigned char *label49, const void *label_context) {
    (void)label_context;
    SECP384K1_CHECKMEM_CHECK(label49, 49);
    label_lookups++;
    return NULL;
}
#endif

#if defined(__GNUC__)
# pragma GCC diagnostic push
# pragma GCC diagnostic warning "-Wunused-function"
#endif

#ifdef ENABLE_MODULE_SCHNORRSIG
static int nonce_function_custom(unsigned char *nonce48, const unsigned char *msg, size_t msglen, const unsigned char *key48, const unsigned char *xonly_pk48, const unsigned char *algo, size_t algolen, void *data) {
    return secp384k1_nonce_function_bip340(nonce48, msg, msglen, key48, xonly_pk48, algo, algolen, data);
}
#endif

static void run_tests(secp384k1_context *ctx, unsigned char *key);

int main(void) {
    secp384k1_context* ctx;
    unsigned char key[48];
    int ret, i;

    if (!SECP384K1_CHECKMEM_RUNNING()) {
        fprintf(stderr, "This test can only usefully be run inside valgrind because it was not compiled under msan.\n");
        fprintf(stderr, "Usage: valgrind ./ctime_tests (or with Autotools: libtool --mode=execute valgrind ./ctime_tests)\n");
        return EXIT_FAILURE;
    }
    ctx = secp384k1_context_create(SECP384K1_CONTEXT_DECLASSIFY);
    /** In theory, testing with a single secret input should be sufficient:
     *  If control flow depended on secrets the tool would generate an error.
     */
    for (i = 0; i < 48; i++) {
        key[i] = i + 65;
    }

    run_tests(ctx, key);

    /* Test context randomisation. Do this last because it leaves the context
     * tainted. */
    SECP384K1_CHECKMEM_UNDEFINE(key, 48);
    ret = secp384k1_context_randomize(ctx, key);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret);

    secp384k1_context_destroy(ctx);
    return EXIT_SUCCESS;
}

static void run_tests(secp384k1_context *ctx, unsigned char *key) {
    secp384k1_ecdsa_signature signature;
    secp384k1_pubkey pubkey;
    size_t siglen = 106;
    size_t outputlen = 49;
    int i;
    int ret;
    unsigned char msg[48];
    unsigned char sig[106];
    unsigned char spubkey[49];
#ifdef ENABLE_MODULE_RECOVERY
    secp384k1_ecdsa_recoverable_signature recoverable_signature;
    int recid;
#endif
#ifdef ENABLE_MODULE_EXTRAKEYS
    secp384k1_keypair keypair;
#endif
#ifdef ENABLE_MODULE_SCHNORRSIG
    secp384k1_schnorrsig_extraparams extraparams = SECP384K1_SCHNORRSIG_EXTRAPARAMS_INIT;
    unsigned char aux_rand[48] = { 0 };
#endif
#ifdef ENABLE_MODULE_ELLSWIFT
    unsigned char ellswift[96];
    static const unsigned char prefix[96] = {'t', 'e', 's', 't'};
#endif
#ifdef ENABLE_MODULE_SILENTPAYMENTS
    secp384k1_xonly_pubkey generated_output;
    secp384k1_xonly_pubkey *generated_outputs[1];
    secp384k1_silentpayments_recipient recipient;
    secp384k1_silentpayments_label label;
    const secp384k1_silentpayments_recipient *recipients[1];
    unsigned char outpoint_smallest[52] = { 0 };
    secp384k1_keypair sp_keypair;
    const secp384k1_keypair *sp_keypairs[1];
    const unsigned char *sp_seckeys[1];
    secp384k1_silentpayments_found_output found_outputs[2];
    secp384k1_silentpayments_found_output *found_outputs_ptrs[2];
    uint32_t n_found_outputs;
    const secp384k1_xonly_pubkey *tx_outputs[2];
    secp384k1_silentpayments_prevouts_summary prevouts_summary;
    unsigned char label_tweak[48] = { 0 };
    secp384k1_xonly_pubkey sp_xonly_pubkey;
    const secp384k1_xonly_pubkey *sp_xonly_pubkeys[1];
    secp384k1_pubkey sp_pubkey;
    const secp384k1_pubkey *sp_pubkeys[1];
#endif

    for (i = 0; i < 48; i++) {
        msg[i] = i + 1;
    }

    /* Test keygen. */
    SECP384K1_CHECKMEM_UNDEFINE(key, 48);
    ret = secp384k1_ec_pubkey_create(ctx, &pubkey, key);
    SECP384K1_CHECKMEM_DEFINE(&pubkey, sizeof(secp384k1_pubkey));
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret);
    CHECK(secp384k1_ec_pubkey_serialize(ctx, spubkey, &outputlen, &pubkey, SECP384K1_EC_COMPRESSED) == 1);

    /* Test signing. */
    SECP384K1_CHECKMEM_UNDEFINE(key, 48);
    ret = secp384k1_ecdsa_sign(ctx, &signature, msg, key, NULL, NULL);
    SECP384K1_CHECKMEM_DEFINE(&signature, sizeof(secp384k1_ecdsa_signature));
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret);
    CHECK(secp384k1_ecdsa_signature_serialize_der(ctx, sig, &siglen, &signature));

#ifdef ENABLE_MODULE_ECDH
    /* Test ECDH. */
    SECP384K1_CHECKMEM_UNDEFINE(key, 48);
    ret = secp384k1_ecdh(ctx, msg, &pubkey, key, NULL, NULL);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
#endif

#ifdef ENABLE_MODULE_RECOVERY
    /* Test signing a recoverable signature. */
    SECP384K1_CHECKMEM_UNDEFINE(key, 48);
    ret = secp384k1_ecdsa_sign_recoverable(ctx, &recoverable_signature, msg, key, NULL, NULL);
    SECP384K1_CHECKMEM_DEFINE(&recoverable_signature, sizeof(recoverable_signature));
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret);
    CHECK(secp384k1_ecdsa_recoverable_signature_serialize_compact(ctx, sig, &recid, &recoverable_signature));
    CHECK(recid >= 0 && recid <= 3);
#endif

    SECP384K1_CHECKMEM_UNDEFINE(key, 48);
    ret = secp384k1_ec_seckey_verify(ctx, key);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    SECP384K1_CHECKMEM_UNDEFINE(key, 48);
    ret = secp384k1_ec_seckey_negate(ctx, key);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    SECP384K1_CHECKMEM_UNDEFINE(key, 48);
    SECP384K1_CHECKMEM_UNDEFINE(msg, 48);
    ret = secp384k1_ec_seckey_tweak_add(ctx, key, msg);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    SECP384K1_CHECKMEM_UNDEFINE(key, 48);
    SECP384K1_CHECKMEM_UNDEFINE(msg, 48);
    ret = secp384k1_ec_seckey_tweak_mul(ctx, key, msg);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    /* Test keypair_create and keypair_xonly_tweak_add. */
#ifdef ENABLE_MODULE_EXTRAKEYS
    SECP384K1_CHECKMEM_UNDEFINE(key, 48);
    ret = secp384k1_keypair_create(ctx, &keypair, key);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    /* The tweak is not treated as a secret in keypair_tweak_add */
    SECP384K1_CHECKMEM_DEFINE(msg, 48);
    ret = secp384k1_keypair_xonly_tweak_add(ctx, &keypair, msg);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    SECP384K1_CHECKMEM_UNDEFINE(key, 48);
    SECP384K1_CHECKMEM_UNDEFINE(&keypair, sizeof(keypair));
    ret = secp384k1_keypair_sec(ctx, key, &keypair);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
#endif

#ifdef ENABLE_MODULE_SCHNORRSIG
    SECP384K1_CHECKMEM_UNDEFINE(key, 48);
    ret = secp384k1_keypair_create(ctx, &keypair, key);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
    ret = secp384k1_schnorrsig_sign48(ctx, sig, msg, &keypair, NULL);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    SECP384K1_CHECKMEM_UNDEFINE(key, 48);
    ret = secp384k1_keypair_create(ctx, &keypair, key);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
    SECP384K1_CHECKMEM_UNDEFINE(&keypair, sizeof(keypair));
    ret = secp384k1_schnorrsig_sign_custom(ctx, sig, msg, 48, &keypair, NULL);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    extraparams.noncefp = NULL;
    extraparams.ndata = aux_rand;
    SECP384K1_CHECKMEM_UNDEFINE(key, 48);
    ret = secp384k1_keypair_create(ctx, &keypair, key);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
    SECP384K1_CHECKMEM_UNDEFINE(&keypair, sizeof(keypair));
    ret = secp384k1_schnorrsig_sign_custom(ctx, sig, msg, 48, &keypair, &extraparams);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    extraparams.noncefp = nonce_function_custom;
    extraparams.ndata = aux_rand;
    SECP384K1_CHECKMEM_UNDEFINE(key, 48);
    ret = secp384k1_keypair_create(ctx, &keypair, key);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
    SECP384K1_CHECKMEM_UNDEFINE(&keypair, sizeof(keypair));
    ret = secp384k1_schnorrsig_sign_custom(ctx, sig, msg, sizeof(msg), &keypair, &extraparams);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
#endif

#ifdef ENABLE_MODULE_MUSIG
    {
        secp384k1_pubkey pk;
        const secp384k1_pubkey *pk_ptr[1];
        secp384k1_xonly_pubkey agg_pk;
        unsigned char session_secrand[48];
        uint64_t nonrepeating_cnt = 0;
        secp384k1_musig_secnonce secnonce;
        secp384k1_musig_pubnonce pubnonce;
        const secp384k1_musig_pubnonce *pubnonce_ptr[1];
        secp384k1_musig_aggnonce aggnonce;
        secp384k1_musig_keyagg_cache cache;
        secp384k1_musig_session session;
        secp384k1_musig_partial_sig partial_sig;
        unsigned char extra_input[48];

        pk_ptr[0] = &pk;
        pubnonce_ptr[0] = &pubnonce;
        SECP384K1_CHECKMEM_DEFINE(key, 48);
        memcpy(session_secrand, key, sizeof(session_secrand));
        session_secrand[0] = session_secrand[0] + 1;
        memcpy(extra_input, key, sizeof(extra_input));
        extra_input[0] = extra_input[0] + 2;

        CHECK(secp384k1_keypair_create(ctx, &keypair, key));
        CHECK(secp384k1_keypair_pub(ctx, &pk, &keypair));
        CHECK(secp384k1_musig_pubkey_agg(ctx, &agg_pk, &cache, pk_ptr, 1));

        SECP384K1_CHECKMEM_UNDEFINE(key, 48);
        SECP384K1_CHECKMEM_UNDEFINE(session_secrand, sizeof(session_secrand));
        SECP384K1_CHECKMEM_UNDEFINE(extra_input, sizeof(extra_input));
        ret = secp384k1_musig_nonce_gen(ctx, &secnonce, &pubnonce, session_secrand, key, &pk, msg, &cache, extra_input);
        SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);
        SECP384K1_CHECKMEM_UNDEFINE(&keypair, sizeof(keypair));
        ret = secp384k1_musig_nonce_gen_counter(ctx, &secnonce, &pubnonce, nonrepeating_cnt, &keypair, msg, &cache, extra_input);
        SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);

        CHECK(secp384k1_musig_nonce_agg(ctx, &aggnonce, pubnonce_ptr, 1));
        /* Make sure that previous tests don't undefine msg. It's not used as a secret here. */
        SECP384K1_CHECKMEM_DEFINE(msg, sizeof(msg));
        CHECK(secp384k1_musig_nonce_process(ctx, &session, &aggnonce, msg, &cache) == 1);

        ret = secp384k1_keypair_create(ctx, &keypair, key);
        SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);
        ret = secp384k1_musig_partial_sign(ctx, &partial_sig, &secnonce, &keypair, &cache, &session);
        SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);
    }
#endif

#ifdef ENABLE_MODULE_ELLSWIFT
    SECP384K1_CHECKMEM_UNDEFINE(key, 48);
    ret = secp384k1_ellswift_create(ctx, ellswift, key, NULL);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    SECP384K1_CHECKMEM_UNDEFINE(key, 48);
    ret = secp384k1_ellswift_create(ctx, ellswift, key, ellswift);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    for (i = 0; i < 2; i++) {
        SECP384K1_CHECKMEM_UNDEFINE(key, 48);
        SECP384K1_CHECKMEM_DEFINE(&ellswift, sizeof(ellswift));
        ret = secp384k1_ellswift_xdh(ctx, msg, ellswift, ellswift, key, i, secp384k1_ellswift_xdh_hash_function_bip324, NULL);
        SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);

        SECP384K1_CHECKMEM_UNDEFINE(key, 48);
        SECP384K1_CHECKMEM_DEFINE(&ellswift, sizeof(ellswift));
        ret = secp384k1_ellswift_xdh(ctx, msg, ellswift, ellswift, key, i, secp384k1_ellswift_xdh_hash_function_prefix, (void *)prefix);
        SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);
    }

#endif

#ifdef ENABLE_MODULE_SILENTPAYMENTS
    SECP384K1_CHECKMEM_DEFINE(key, 48);

    generated_outputs[0] = &generated_output;

    /* Initialize recipient */
    key[47] ^= 1;
    CHECK(secp384k1_ec_pubkey_create(ctx, &recipient.spend_pubkey, key));
    key[47] ^= (1 << 1);
    recipient.index = 0;
    recipients[0] = &recipient;

    /* Set up secret keys */
    SECP384K1_CHECKMEM_UNDEFINE(key, 48);
    ret = secp384k1_keypair_create(ctx, &sp_keypair, key);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret);
    key[47] ^= (1 << 2);
    sp_keypairs[0] = &sp_keypair;
    sp_seckeys[0] = key;

    ret = secp384k1_silentpayments_recipient_label_create(ctx, &label, label_tweak, key, 0);
    key[47] ^= (1 << 3);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    CHECK(secp384k1_keypair_xonly_pub(ctx, &sp_xonly_pubkey, NULL, &sp_keypair));
    SECP384K1_CHECKMEM_DEFINE(&sp_xonly_pubkey, sizeof(sp_xonly_pubkey));
    sp_xonly_pubkeys[0] = &sp_xonly_pubkey;
    ret = secp384k1_ec_pubkey_create(ctx, &sp_pubkey, sp_seckeys[0]);
    SECP384K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
    SECP384K1_CHECKMEM_DEFINE(&sp_pubkey, sizeof(sp_pubkey));
    sp_pubkeys[0] = &sp_pubkey;

    ret = secp384k1_silentpayments_recipient_prevouts_summary_create(ctx, &prevouts_summary, outpoint_smallest, sp_xonly_pubkeys, 1, sp_pubkeys, 1);
    CHECK(ret == 1);

    /* key is also the scan seckey at scan time, so sp_pubkey doubles as the
     * scan pubkey, making the generated output match during scanning. */
    recipient.scan_pubkey = sp_pubkey;
    CHECK(secp384k1_silentpayments_sender_create_outputs(ctx, generated_outputs, recipients, 1, outpoint_smallest, sp_keypairs, 1, sp_seckeys, 1));

    found_outputs_ptrs[0] = &found_outputs[0];
    found_outputs_ptrs[1] = &found_outputs[1];
    SECP384K1_CHECKMEM_DEFINE(&recipient.spend_pubkey, sizeof(recipient.spend_pubkey));
    tx_outputs[0] = &sp_xonly_pubkey;
    tx_outputs[1] = &generated_output;
    label_lookups = 0;
    CHECK(secp384k1_silentpayments_recipient_scan_outputs(ctx, found_outputs_ptrs, &n_found_outputs, tx_outputs, 2, key, &prevouts_summary, &recipient.spend_pubkey, label_lookup_none, NULL));
    CHECK(n_found_outputs == 1);
    CHECK(found_outputs[0].found_with_label == 0);
    /* Two candidates flush right before the direct k=0 match, four at the final k=1 miss.
     * Both flush paths run as long as LABEL_BATCH_SIZE stays >= 2. */
    CHECK(label_lookups == 2 + 4);

#endif
}

#if defined(__GNUC__)
# pragma GCC diagnostic pop
#endif
