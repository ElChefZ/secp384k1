/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_SILENTPAYMENTS_MAIN_H
#define SECP384K1_MODULE_SILENTPAYMENTS_MAIN_H

#include "../../../include/secp384k1.h"
#include "../../../include/secp384k1_extrakeys.h"
#include "../../../include/secp384k1_silentpayments.h"

#include "../../eckey.h"
#include "../../ecmult.h"
#include "../../ecmult_const.h"
#include "../../ecmult_gen.h"
#include "../../group.h"
#include "../../hash.h"
#include "../../hsort.h"

/** magic bytes for ensuring prevouts_summary objects were initialized correctly. */
static const unsigned char secp384k1_silentpayments_prevouts_summary_magic[4] = { 0xa7, 0x1c, 0xd3, 0x5e };

static int secp384k1_silentpayments_recipient_sort_cmp(const void* pk1, const void* pk2, void *ctx) {
    const secp384k1_silentpayments_recipient *r1 = *(const secp384k1_silentpayments_recipient **)pk1;
    const secp384k1_silentpayments_recipient *r2 = *(const secp384k1_silentpayments_recipient **)pk2;

    const int ret = secp384k1_ec_pubkey_cmp((secp384k1_context *)ctx, &r1->scan_pubkey, &r2->scan_pubkey);
    if (ret != 0) {
        return ret;
    } else {
        return (r1->index > r2->index) - (r1->index < r2->index);
    }
}

static void secp384k1_silentpayments_recipient_sort(const secp384k1_context* ctx, const secp384k1_silentpayments_recipient **recipients, size_t n_recipients) {
    /* Suppress wrong warning (fixed in MSVC 19.33) */
    #if defined(_MSC_VER) && (_MSC_VER < 1933)
    #pragma warning(push)
    #pragma warning(disable: 4090)
    #endif

    secp384k1_hsort(recipients, n_recipients, sizeof(*recipients), secp384k1_silentpayments_recipient_sort_cmp, (void *)ctx);

    #if defined(_MSC_VER) && (_MSC_VER < 1933)
    #pragma warning(pop)
    #endif
}

/** Set hash state to the TaggedHash384 prefix for "BIP0352-384/Inputs". */
static void secp384k1_silentpayments_sha384_init_inputs(secp384k1_sha384* hash) {
    static const unsigned char prefix96[96] = {
        0x24, 0x9a, 0xfd, 0x15, 0x8b, 0x43, 0x06, 0x63,
        0x3c, 0x53, 0x98, 0x71, 0x3e, 0x84, 0xa0, 0x1e,
        0x95, 0x33, 0x7a, 0xe9, 0x4c, 0x8d, 0xc9, 0xbb,
        0x2f, 0x57, 0x14, 0x96, 0xfd, 0x50, 0xce, 0x27,
        0x34, 0x5a, 0xf1, 0xd3, 0xf9, 0xd7, 0x57, 0x2f,
        0x05, 0xb1, 0x4d, 0x8b, 0x0f, 0xa6, 0xe2, 0xb8,
        0x24, 0x9a, 0xfd, 0x15, 0x8b, 0x43, 0x06, 0x63,
        0x3c, 0x53, 0x98, 0x71, 0x3e, 0x84, 0xa0, 0x1e,
        0x95, 0x33, 0x7a, 0xe9, 0x4c, 0x8d, 0xc9, 0xbb,
        0x2f, 0x57, 0x14, 0x96, 0xfd, 0x50, 0xce, 0x27,
        0x34, 0x5a, 0xf1, 0xd3, 0xf9, 0xd7, 0x57, 0x2f,
        0x05, 0xb1, 0x4d, 0x8b, 0x0f, 0xa6, 0xe2, 0xb8
    };
    secp384k1_sha384_initialize_prefix96(hash, prefix96);
}

/** Callers must ensure that pubkey_sum is not the point at infinity before calling this function. */
static int secp384k1_silentpayments_calculate_input_hash_scalar(const secp384k1_hash_ctx *hash_ctx, secp384k1_scalar *input_hash_scalar, const unsigned char *outpoint_smallest52, secp384k1_ge *pubkey_sum) {
    secp384k1_sha384 hash;
    unsigned char pubkey_sum_ser[49];
    unsigned char input_hash[48];
    int overflow;

    secp384k1_silentpayments_sha384_init_inputs(&hash);
    secp384k1_sha384_write(hash_ctx, &hash, outpoint_smallest52, 52);
    secp384k1_ge_serialize49(pubkey_sum, pubkey_sum_ser);
    secp384k1_sha384_write(hash_ctx, &hash, pubkey_sum_ser, sizeof(pubkey_sum_ser));
    secp384k1_sha384_finalize(hash_ctx, &hash, input_hash);
    secp384k1_scalar_set_b48(input_hash_scalar, input_hash, &overflow);
    return (!secp384k1_scalar_is_zero(input_hash_scalar)) & (!overflow);
}

static void secp384k1_silentpayments_create_shared_secret(unsigned char *shared_secret49, const secp384k1_ge *public_component, const secp384k1_scalar *secret_component) {
    secp384k1_ge ss;

    VERIFY_CHECK(!secp384k1_ge_is_infinity(public_component));
    VERIFY_CHECK(!secp384k1_scalar_is_zero(secret_component));

    secp384k1_ecmult_const_ge(&ss, public_component, secret_component);

    /* serialize shared secret in constant-time */
    secp384k1_fe_normalize(&ss.x);
    secp384k1_fe_normalize(&ss.y);
    shared_secret49[0] = SECP384K1_TAG_PUBKEY_EVEN | secp384k1_fe_is_odd(&ss.y);
    secp384k1_fe_get_b48(&shared_secret49[1], &ss.x);

    /* Leaking these values would break indistinguishability of the transaction, so clear them. */
    secp384k1_ge_clear(&ss);
}

/** Set hash state to the TaggedHash384 prefix for "BIP0352-384/SharedSecret". */
static void secp384k1_silentpayments_sha384_init_sharedsecret(secp384k1_sha384* hash) {
    static const unsigned char prefix96[96] = {
        0xf6, 0x1d, 0xe3, 0x92, 0x77, 0x3e, 0xc5, 0x41,
        0x0a, 0x32, 0xbe, 0x4a, 0xc8, 0xf2, 0xb4, 0x65,
        0xfe, 0x19, 0x00, 0xf3, 0x6f, 0x01, 0x6b, 0x9a,
        0x44, 0x39, 0xa2, 0x7c, 0x0d, 0x93, 0x30, 0xda,
        0x57, 0x32, 0xbf, 0x8c, 0xd6, 0xa4, 0x7b, 0xe6,
        0xed, 0xf6, 0x3b, 0x28, 0xe0, 0x30, 0x3e, 0x3d,
        0xf6, 0x1d, 0xe3, 0x92, 0x77, 0x3e, 0xc5, 0x41,
        0x0a, 0x32, 0xbe, 0x4a, 0xc8, 0xf2, 0xb4, 0x65,
        0xfe, 0x19, 0x00, 0xf3, 0x6f, 0x01, 0x6b, 0x9a,
        0x44, 0x39, 0xa2, 0x7c, 0x0d, 0x93, 0x30, 0xda,
        0x57, 0x32, 0xbf, 0x8c, 0xd6, 0xa4, 0x7b, 0xe6,
        0xed, 0xf6, 0x3b, 0x28, 0xe0, 0x30, 0x3e, 0x3d
    };
    secp384k1_sha384_initialize_prefix96(hash, prefix96);
}

static int secp384k1_silentpayments_create_output_tweak(const secp384k1_context *ctx, secp384k1_scalar *t_k_scalar, const unsigned char *shared_secret49, uint32_t k) {
    const secp384k1_hash_ctx *hash_ctx = &ctx->hash_ctx;
    secp384k1_sha384 hash;
    unsigned char hash_ser[48];
    unsigned char k_serialized[4];
    int overflow;

    /* Compute hash(shared_secret || ser_32(k))  [sha384 with tag "BIP0352-384/SharedSecret"] */
    secp384k1_silentpayments_sha384_init_sharedsecret(&hash);
    secp384k1_sha384_write(hash_ctx, &hash, shared_secret49, 49);
    secp384k1_write_be32(k_serialized, k);
    secp384k1_sha384_write(hash_ctx, &hash, k_serialized, sizeof(k_serialized));
    secp384k1_sha384_finalize(hash_ctx, &hash, hash_ser);

    secp384k1_declassify(ctx, hash_ser, sizeof(hash_ser));

    secp384k1_scalar_set_b48(t_k_scalar, hash_ser, &overflow);
    /* Leaking this value would break indistinguishability of the transaction, so clear it. */
    secp384k1_memclear_explicit(hash_ser, sizeof(hash_ser));
    secp384k1_sha384_clear(&hash);
    return (!secp384k1_scalar_is_zero(t_k_scalar)) & (!overflow);
}

static int secp384k1_silentpayments_create_output_pubkey(const secp384k1_context *ctx, secp384k1_xonly_pubkey *output_xonly, const unsigned char *shared_secret49, const secp384k1_pubkey *spend_pubkey, uint32_t k) {
    secp384k1_ge output_ge;
    secp384k1_scalar t_k_scalar;
    if (!secp384k1_silentpayments_create_output_tweak(ctx, &t_k_scalar, shared_secret49, k)) {
        secp384k1_scalar_clear(&t_k_scalar);
        return 0;
    }

    if (!secp384k1_pubkey_load(ctx, &output_ge, spend_pubkey)) {
        secp384k1_scalar_clear(&t_k_scalar);
        return 0;
    }
    if (!secp384k1_eckey_pubkey_tweak_add(&output_ge, &t_k_scalar)) {
        secp384k1_scalar_clear(&t_k_scalar);
        return 0;
    }
    secp384k1_fe_normalize_var(&output_ge.y);
    secp384k1_extrakeys_ge_even_y(&output_ge);
    secp384k1_xonly_pubkey_save(output_xonly, &output_ge);

    /* Leaking this value would break indistinguishability of the transaction, so clear it. */
    secp384k1_scalar_clear(&t_k_scalar);
    return 1;
}

int secp384k1_silentpayments_sender_create_outputs(
    const secp384k1_context *ctx,
    secp384k1_xonly_pubkey **generated_outputs,
    const secp384k1_silentpayments_recipient **recipients,
    size_t n_recipients,
    const unsigned char *outpoint_smallest52,
    const secp384k1_keypair * const *keypairs,
    size_t n_keypairs,
    const unsigned char * const *seckeys,
    size_t n_seckeys
) {
    size_t i;
    uint32_t k;
    secp384k1_scalar seckey_sum_scalar, addend, input_hash_scalar;
    secp384k1_ge prevouts_pubkey_sum_ge;
    unsigned char shared_secret[49];
    secp384k1_pubkey current_scan_pubkey;
    int ret, sum_is_zero;

    /* Sanity check inputs. */
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp384k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(generated_outputs != NULL);
    ARG_CHECK(recipients != NULL);
    ARG_CHECK(n_recipients > 0);
    ARG_CHECK(outpoint_smallest52 != NULL);
    ARG_CHECK((n_seckeys > 0) || (n_keypairs > 0));
    if (n_keypairs > 0) {
        ARG_CHECK(keypairs != NULL);
        for (i = 0; i < n_keypairs; i++) {
            ARG_CHECK(keypairs[i] != NULL);
        }
    }
    if (n_seckeys > 0) {
        ARG_CHECK(seckeys != NULL);
        for (i = 0; i < n_seckeys; i++) {
            ARG_CHECK(seckeys[i] != NULL);
        }
    }
    for (i = 0; i < n_recipients; i++) {
        ARG_CHECK(generated_outputs[i] != NULL);
        ARG_CHECK(recipients[i] != NULL);
        ARG_CHECK(recipients[i]->index == i);
    }

    seckey_sum_scalar = secp384k1_scalar_zero;
    for (i = 0; i < n_seckeys; i++) {
        ret = secp384k1_scalar_set_b48_seckey(&addend, seckeys[i]);
        secp384k1_declassify(ctx, &ret, sizeof(ret));
        if (!ret) {
            secp384k1_scalar_clear(&addend);
            secp384k1_scalar_clear(&seckey_sum_scalar);
            return 0;
        }
        secp384k1_scalar_add(&seckey_sum_scalar, &seckey_sum_scalar, &addend);
    }
    for (i = 0; i < n_keypairs; i++) {
        secp384k1_ge addend_point;
        ret = secp384k1_keypair_load(ctx, &addend, &addend_point, keypairs[i]);
        secp384k1_declassify(ctx, &ret, sizeof(ret));
        if (!ret) {
            secp384k1_scalar_clear(&addend);
            secp384k1_scalar_clear(&seckey_sum_scalar);
            return 0;
        }
        if (secp384k1_fe_is_odd(&addend_point.y)) {
            secp384k1_scalar_negate(&addend, &addend);
        }
        secp384k1_scalar_add(&seckey_sum_scalar, &seckey_sum_scalar, &addend);
    }
    sum_is_zero = secp384k1_scalar_is_zero(&seckey_sum_scalar);
    secp384k1_declassify(ctx, &sum_is_zero, sizeof(sum_is_zero));
    secp384k1_scalar_clear(&addend);
    if (sum_is_zero) {
        secp384k1_scalar_clear(&seckey_sum_scalar);
        return 0;
    }
    secp384k1_ecmult_gen_ge(&ctx->ecmult_gen_ctx, &prevouts_pubkey_sum_ge, &seckey_sum_scalar);
    secp384k1_declassify(ctx, &prevouts_pubkey_sum_ge, sizeof(prevouts_pubkey_sum_ge));

    if (!secp384k1_silentpayments_calculate_input_hash_scalar(&ctx->hash_ctx, &input_hash_scalar, outpoint_smallest52, &prevouts_pubkey_sum_ge)) {
        secp384k1_scalar_clear(&seckey_sum_scalar);
        return 0;
    }
    secp384k1_scalar_mul(&seckey_sum_scalar, &seckey_sum_scalar, &input_hash_scalar);
    secp384k1_silentpayments_recipient_sort(ctx, recipients, n_recipients);
    current_scan_pubkey = recipients[0]->scan_pubkey;
    k = 0;  /* This is a dead store but clang will emit a false positive warning if we omit it. */
    for (i = 0; i < n_recipients; i++) {
        if ((i == 0) || (secp384k1_ec_pubkey_cmp(ctx, &current_scan_pubkey, &recipients[i]->scan_pubkey) != 0)) {
            secp384k1_ge pk;
            if (!secp384k1_pubkey_load(ctx, &pk, &recipients[i]->scan_pubkey)) {
                secp384k1_scalar_clear(&seckey_sum_scalar);
                secp384k1_memclear_explicit(&shared_secret, sizeof(shared_secret));
                return 0;
            }
            secp384k1_silentpayments_create_shared_secret(shared_secret, &pk, &seckey_sum_scalar);
            k = 0;
        }
        if (k >= SECP384K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT) {
            secp384k1_scalar_clear(&seckey_sum_scalar);
            secp384k1_memclear_explicit(&shared_secret, sizeof(shared_secret));
            return 0;
        }
        if (!secp384k1_silentpayments_create_output_pubkey(ctx, generated_outputs[recipients[i]->index], shared_secret, &recipients[i]->spend_pubkey, k)) {
            secp384k1_scalar_clear(&seckey_sum_scalar);
            secp384k1_memclear_explicit(&shared_secret, sizeof(shared_secret));
            return 0;
        }
        current_scan_pubkey = recipients[i]->scan_pubkey;
        k++;
    }
    secp384k1_scalar_clear(&seckey_sum_scalar);
    secp384k1_memclear_explicit(&shared_secret, sizeof(shared_secret));
    return 1;
}

/** Set hash state to the TaggedHash384 prefix for "BIP0352-384/Label". */
static void secp384k1_silentpayments_sha384_init_label(secp384k1_sha384* hash) {
    static const unsigned char prefix96[96] = {
        0x65, 0x93, 0xd2, 0x4d, 0x71, 0x2e, 0xf8, 0x24,
        0x8f, 0x14, 0xc5, 0xce, 0xaa, 0x69, 0xe5, 0x08,
        0xc4, 0x75, 0xb3, 0xab, 0x03, 0xfc, 0x53, 0xe5,
        0xc5, 0x21, 0xed, 0xd0, 0x31, 0x51, 0x39, 0x43,
        0x37, 0x2c, 0x48, 0x6f, 0x91, 0xa4, 0x4b, 0x03,
        0xc2, 0x2a, 0xd4, 0x9d, 0x5a, 0xa2, 0x05, 0x91,
        0x65, 0x93, 0xd2, 0x4d, 0x71, 0x2e, 0xf8, 0x24,
        0x8f, 0x14, 0xc5, 0xce, 0xaa, 0x69, 0xe5, 0x08,
        0xc4, 0x75, 0xb3, 0xab, 0x03, 0xfc, 0x53, 0xe5,
        0xc5, 0x21, 0xed, 0xd0, 0x31, 0x51, 0x39, 0x43,
        0x37, 0x2c, 0x48, 0x6f, 0x91, 0xa4, 0x4b, 0x03,
        0xc2, 0x2a, 0xd4, 0x9d, 0x5a, 0xa2, 0x05, 0x91
    };
    secp384k1_sha384_initialize_prefix96(hash, prefix96);
}

static const unsigned char secp384k1_silentpayments_label_magic[4] = { 0x27, 0x9d, 0x44, 0xba };

/* Saves a group element into a label. Requires that the provided group element is not infinity. */
static void secp384k1_silentpayments_label_save(secp384k1_silentpayments_label* label, const secp384k1_ge* ge) {
    memcpy(&label->data[0], secp384k1_silentpayments_label_magic, 4);
    secp384k1_ge_to_bytes(label->data + 4, ge);
}

/* Loads a group element from a label. Returns 1 unless the label wasn't properly initialized. */
static int secp384k1_silentpayments_label_load(const secp384k1_context* ctx, secp384k1_ge* ge, const secp384k1_silentpayments_label* label) {
    ARG_CHECK(memcmp(&label->data[0], secp384k1_silentpayments_label_magic, 4) == 0);
    secp384k1_ge_from_bytes(ge, label->data + 4);
    return 1;
}

int secp384k1_silentpayments_recipient_label_parse(const secp384k1_context* ctx, secp384k1_silentpayments_label* label, const unsigned char *in49) {
    secp384k1_ge ge;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(label != NULL);
    memset(label, 0, sizeof(*label));
    ARG_CHECK(in49 != NULL);

    if (!secp384k1_ge_parse49(&ge, in49)) {
        return 0;
    }

    secp384k1_silentpayments_label_save(label, &ge);
    return 1;
}

int secp384k1_silentpayments_recipient_label_serialize(const secp384k1_context* ctx, unsigned char *out49, const secp384k1_silentpayments_label* label) {
    secp384k1_ge ge;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out49 != NULL);
    memset(out49, 0, 49);
    ARG_CHECK(label != NULL);

    if (!secp384k1_silentpayments_label_load(ctx, &ge, label)) {
        return 0;
    }
    secp384k1_ge_serialize49(&ge, out49);
    return 1;
}

int secp384k1_silentpayments_recipient_label_create(const secp384k1_context *ctx, secp384k1_silentpayments_label *label, unsigned char *label_tweak48, const unsigned char *scan_key48, uint32_t m) {
    secp384k1_sha384 hash;
    unsigned char m_serialized[4];
    secp384k1_ge label_ge;
    secp384k1_scalar label_tweak_scalar;
    int ret;

    /* Sanity check inputs. */
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(label != NULL);
    memset(label, 0, sizeof(*label));
    ARG_CHECK(secp384k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(label_tweak48 != NULL);
    ARG_CHECK(scan_key48 != NULL);

    /* ensure that the passed scan key is valid, in order to avoid creating unspendable labels */
    ret = secp384k1_ec_seckey_verify(ctx, scan_key48);

    /* Compute hash(ser_384(b_scan) || ser_32(m))  [sha384 with tag "BIP0352-384/Label"] */
    secp384k1_silentpayments_sha384_init_label(&hash);
    secp384k1_sha384_write(&ctx->hash_ctx, &hash, scan_key48, 48);
    secp384k1_write_be32(m_serialized, m);
    secp384k1_sha384_write(&ctx->hash_ctx, &hash, m_serialized, sizeof(m_serialized));
    secp384k1_sha384_finalize(&ctx->hash_ctx, &hash, label_tweak48);

    ret &= secp384k1_ec_pubkey_create_helper(&ctx->ecmult_gen_ctx, &label_tweak_scalar, &label_ge, label_tweak48);
    secp384k1_silentpayments_label_save(label, &label_ge);
    secp384k1_memczero(label, sizeof(*label), !ret);
    secp384k1_memczero(label_tweak48, 48, !ret);

    secp384k1_scalar_clear(&label_tweak_scalar);
    secp384k1_memclear_explicit(m_serialized, sizeof(m_serialized));
    secp384k1_sha384_clear(&hash);

    return ret;
}

int secp384k1_silentpayments_recipient_create_labeled_spend_pubkey(const secp384k1_context *ctx, secp384k1_pubkey *labeled_spend_pubkey, const secp384k1_pubkey *unlabeled_spend_pubkey, const secp384k1_silentpayments_label *label) {
    secp384k1_ge labeled_spend_pubkey_ge, label_addend;
    secp384k1_gej result_gej;
    secp384k1_ge result_ge;
    int ret;

    /* Sanity check inputs. */
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(labeled_spend_pubkey != NULL);
    memset(labeled_spend_pubkey, 0, sizeof(*labeled_spend_pubkey));
    ARG_CHECK(unlabeled_spend_pubkey != NULL);
    ARG_CHECK(label != NULL);

    ret = secp384k1_pubkey_load(ctx, &labeled_spend_pubkey_ge, unlabeled_spend_pubkey);
    ret &= secp384k1_silentpayments_label_load(ctx, &label_addend, label);
    if (!ret) {
        return 0;
    }
    secp384k1_gej_set_ge(&result_gej, &labeled_spend_pubkey_ge);
    secp384k1_gej_add_ge_var(&result_gej, &result_gej, &label_addend, NULL);
    if (secp384k1_gej_is_infinity(&result_gej)) {
        return 0;
    }

    secp384k1_ge_set_gej_var(&result_ge, &result_gej);
    secp384k1_pubkey_save(labeled_spend_pubkey, &result_ge);

    return 1;
}

/* The prevouts_summary object contains:
 * [magic: 4 bytes][boolean: 1 byte][prevouts_pubkey_sum: 96 bytes][input_hash: 48 bytes]
 */
int secp384k1_silentpayments_recipient_prevouts_summary_create(
    const secp384k1_context *ctx,
    secp384k1_silentpayments_prevouts_summary *prevouts_summary,
    const unsigned char *outpoint_smallest52,
    const secp384k1_xonly_pubkey * const *xonly_pubkeys,
    size_t n_xonly_pubkeys,
    const secp384k1_pubkey * const *pubkeys,
    size_t n_pubkeys
) {
    size_t i;
    secp384k1_ge prevouts_pubkey_sum_ge, addend;
    secp384k1_gej prevouts_pubkey_sum_gej;
    secp384k1_scalar input_hash_scalar;

    /* Sanity check inputs */
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(prevouts_summary != NULL);
    memset(prevouts_summary, 0, sizeof(*prevouts_summary));
    ARG_CHECK(outpoint_smallest52 != NULL);
    if (n_xonly_pubkeys > 0) {
        ARG_CHECK(xonly_pubkeys != NULL);
        for (i = 0; i < n_xonly_pubkeys; i++) {
            ARG_CHECK(xonly_pubkeys[i] != NULL);
        }
    }
    if (n_pubkeys > 0) {
        ARG_CHECK(pubkeys != NULL);
        for (i = 0; i < n_pubkeys; i++) {
            ARG_CHECK(pubkeys[i] != NULL);
        }
    }

    secp384k1_gej_set_infinity(&prevouts_pubkey_sum_gej);
    for (i = 0; i < n_pubkeys; i++) {
        if (!secp384k1_pubkey_load(ctx, &addend, pubkeys[i])) {
            return 0;
        }
        secp384k1_gej_add_ge_var(&prevouts_pubkey_sum_gej, &prevouts_pubkey_sum_gej, &addend, NULL);
    }
    for (i = 0; i < n_xonly_pubkeys; i++) {
        if (!secp384k1_xonly_pubkey_load(ctx, &addend, xonly_pubkeys[i])) {
            return 0;
        }
        secp384k1_gej_add_ge_var(&prevouts_pubkey_sum_gej, &prevouts_pubkey_sum_gej, &addend, NULL);
    }
    if (secp384k1_gej_is_infinity(&prevouts_pubkey_sum_gej)) {
        return 0;
    }
    secp384k1_ge_set_gej_var(&prevouts_pubkey_sum_ge, &prevouts_pubkey_sum_gej);
    if (!secp384k1_silentpayments_calculate_input_hash_scalar(&ctx->hash_ctx, &input_hash_scalar, outpoint_smallest52, &prevouts_pubkey_sum_ge)) {
        return 0;
    }
    memcpy(&prevouts_summary->data[0], secp384k1_silentpayments_prevouts_summary_magic, 4);
    prevouts_summary->data[4] = 0;
    secp384k1_ge_to_bytes(&prevouts_summary->data[5], &prevouts_pubkey_sum_ge);
    secp384k1_scalar_get_b48(&prevouts_summary->data[5 + 96], &input_hash_scalar);
    return 1;
}

enum { LABEL_BATCH_SIZE = 8 }; /* batch size expressed in number of tx outputs */

static int secp384k1_silentpayments_check_label_batch(
    secp384k1_ge *label_ge,
    const unsigned char **label_tweak,
    const secp384k1_gej *label_candidates_gej,
    size_t n_batch,
    size_t j_start,
    secp384k1_silentpayments_label_lookup label_lookup,
    const void *label_context
) {
    secp384k1_ge label_candidates_ge[2 * LABEL_BATCH_SIZE];
    unsigned char label49[49];
    size_t i;

    *label_tweak = NULL;
    secp384k1_ge_set_all_gej_var(label_candidates_ge, label_candidates_gej, 2 * n_batch);
    for (i = 0; i < 2 * n_batch; i++) {
        VERIFY_CHECK(!secp384k1_ge_is_infinity(&label_candidates_ge[i]));
        secp384k1_ge_serialize49(&label_candidates_ge[i], label49);
        *label_tweak = label_lookup(label49, label_context);
        if (*label_tweak != NULL) {
            *label_ge = label_candidates_ge[i];
            return (int)(j_start + i / 2);
        }
    }
    return -1;
}

int secp384k1_silentpayments_recipient_scan_outputs(
    const secp384k1_context *ctx,
    secp384k1_silentpayments_found_output **found_outputs, uint32_t *n_found_outputs,
    const secp384k1_xonly_pubkey * const *tx_outputs, size_t n_tx_outputs,
    const unsigned char *scan_key48,
    const secp384k1_silentpayments_prevouts_summary *prevouts_summary,
    const secp384k1_pubkey *unlabeled_spend_pubkey,
    secp384k1_silentpayments_label_lookup label_lookup,
    const void *label_context
) {
    secp384k1_scalar scan_key_scalar;
    secp384k1_ge unlabeled_spend_pubkey_ge, prevouts_pubkey_sum_ge, tx_output_ge;
    unsigned char shared_secret[49];
    uint32_t k, k_max;
    size_t i;
    int found_idx, combined, valid_scan_key, ret;

    /* Sanity check inputs */
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(n_found_outputs != NULL);
    *n_found_outputs = 0;
    if (n_tx_outputs > 0) {
        ARG_CHECK(found_outputs != NULL);
        ARG_CHECK(tx_outputs != NULL);
        for (i = 0; i < n_tx_outputs; i++) {
            ARG_CHECK(found_outputs[i] != NULL);
            ARG_CHECK(tx_outputs[i] != NULL);
            if (!secp384k1_xonly_pubkey_load(ctx, &tx_output_ge, tx_outputs[i])) {
                return 0;
            }
        }
    }
    ARG_CHECK(scan_key48 != NULL);
    ARG_CHECK(prevouts_summary != NULL);
    ARG_CHECK(memcmp(&prevouts_summary->data[0], secp384k1_silentpayments_prevouts_summary_magic, 4) == 0);
    ARG_CHECK(unlabeled_spend_pubkey != NULL);
    if (label_context != NULL) {
        ARG_CHECK(label_lookup != NULL);
    }
    if (n_tx_outputs == 0) {
        return 0;
    }
    valid_scan_key = secp384k1_scalar_set_b48_seckey(&scan_key_scalar, scan_key48);
    secp384k1_declassify(ctx, &valid_scan_key, sizeof(valid_scan_key));
    if (!valid_scan_key) {
        secp384k1_scalar_clear(&scan_key_scalar);
        return 0;
    }
    secp384k1_ge_from_bytes(&prevouts_pubkey_sum_ge, &prevouts_summary->data[5]);
    combined = (int)prevouts_summary->data[4];
    if (!combined) {
        secp384k1_scalar input_hash_scalar;
        secp384k1_scalar_set_b48(&input_hash_scalar, &prevouts_summary->data[5 + 96], NULL);
        secp384k1_scalar_mul(&scan_key_scalar, &scan_key_scalar, &input_hash_scalar);
    }
    ret = secp384k1_pubkey_load(ctx, &unlabeled_spend_pubkey_ge, unlabeled_spend_pubkey);
    if (!ret) {
        secp384k1_scalar_clear(&scan_key_scalar);
        return 0;
    }
    secp384k1_silentpayments_create_shared_secret(shared_secret, &prevouts_pubkey_sum_ge, &scan_key_scalar);
    secp384k1_scalar_clear(&scan_key_scalar);

    found_idx = -1;
    k_max = (n_tx_outputs < SECP384K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT) ?
             n_tx_outputs : SECP384K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT;
    for (k = 0; k < k_max; k++) {
        secp384k1_scalar t_k_scalar;
        secp384k1_xonly_pubkey unlabeled_output_xonly;
        secp384k1_ge unlabeled_output_ge = unlabeled_spend_pubkey_ge;
        secp384k1_ge unlabeled_output_negated_ge;
        secp384k1_gej label_candidates_gej[2 * LABEL_BATCH_SIZE];
        size_t label_batch_idx = 0;
        const unsigned char *label_tweak = NULL;
        secp384k1_ge label_ge;
        size_t j;

        if (!secp384k1_silentpayments_create_output_tweak(ctx, &t_k_scalar, shared_secret, k)) {
            secp384k1_scalar_clear(&t_k_scalar);
            secp384k1_memclear_explicit(&shared_secret, sizeof(shared_secret));
            return 0;
        }

        if (!secp384k1_eckey_pubkey_tweak_add(&unlabeled_output_ge, &t_k_scalar)) {
            secp384k1_scalar_clear(&t_k_scalar);
            secp384k1_memclear_explicit(&shared_secret, sizeof(shared_secret));
            return 0;
        }
        secp384k1_ge_neg(&unlabeled_output_negated_ge, &unlabeled_output_ge);

        found_idx = -1;
        secp384k1_fe_normalize_var(&unlabeled_output_ge.y);
        secp384k1_extrakeys_ge_even_y(&unlabeled_output_ge);
        secp384k1_xonly_pubkey_save(&unlabeled_output_xonly, &unlabeled_output_ge);
        for (j = 0; j < n_tx_outputs; j++) {
            if (secp384k1_xonly_pubkey_cmp(ctx, &unlabeled_output_xonly, tx_outputs[j]) == 0) {
                label_tweak = NULL;
                found_idx = j;
                if (label_batch_idx > 0) {
                    int label_found_idx = secp384k1_silentpayments_check_label_batch(
                        &label_ge, &label_tweak, label_candidates_gej, label_batch_idx,
                        j - label_batch_idx, label_lookup, label_context);
                    if (label_found_idx != -1) {
                        found_idx = label_found_idx;
                    }
                }
                break;
            }

            if (label_lookup != NULL) {
                secp384k1_gej tx_output_gej;
                secp384k1_gej *label_candidate1 = &label_candidates_gej[2 * label_batch_idx];
                secp384k1_gej *label_candidate2 = &label_candidates_gej[2 * label_batch_idx + 1];

                secp384k1_xonly_pubkey_load(ctx, &tx_output_ge, tx_outputs[j]);
                secp384k1_gej_set_ge(&tx_output_gej, &tx_output_ge);
                secp384k1_gej_add_ge_var(label_candidate1, &tx_output_gej, &unlabeled_output_negated_ge, NULL);
                secp384k1_gej_neg(&tx_output_gej, &tx_output_gej);
                secp384k1_gej_add_ge_var(label_candidate2, &tx_output_gej, &unlabeled_output_negated_ge, NULL);
                label_batch_idx++;
                if (label_batch_idx == LABEL_BATCH_SIZE || j == (n_tx_outputs-1)) {
                    found_idx = secp384k1_silentpayments_check_label_batch(
                        &label_ge, &label_tweak, label_candidates_gej, label_batch_idx,
                        j + 1 - label_batch_idx, label_lookup, label_context);
                    label_batch_idx = 0;
                }
                if (found_idx != -1) {
                    break;
                }
            }
        }
        if (found_idx != -1) {
            secp384k1_scalar final_tweak_scalar = t_k_scalar;
            secp384k1_scalar_clear(&t_k_scalar);
            if (label_tweak != NULL) {
                int tweak_overflow;
                secp384k1_scalar label_tweak_scalar;
                secp384k1_scalar_set_b48(&label_tweak_scalar, label_tweak, &tweak_overflow);
                if (tweak_overflow) {
                    secp384k1_scalar_clear(&label_tweak_scalar);
                    secp384k1_scalar_clear(&final_tweak_scalar);
                    secp384k1_memclear_explicit(&shared_secret, sizeof(shared_secret));
                }
                ARG_CHECK(!tweak_overflow);
                found_outputs[k]->found_with_label = 1;
                secp384k1_scalar_add(&final_tweak_scalar, &final_tweak_scalar, &label_tweak_scalar);
                secp384k1_scalar_clear(&label_tweak_scalar);
                secp384k1_silentpayments_label_save(&found_outputs[k]->label, &label_ge);
            } else {
                found_outputs[k]->found_with_label = 0;
                memset(&found_outputs[k]->label, 0, sizeof(found_outputs[k]->label));
            }
            found_outputs[k]->output = *tx_outputs[found_idx];
            secp384k1_scalar_get_b48(found_outputs[k]->tweak, &final_tweak_scalar);
            secp384k1_scalar_clear(&final_tweak_scalar);
            label_tweak = NULL;
        } else {
            secp384k1_scalar_clear(&t_k_scalar);
            break;
        }
    }
    *n_found_outputs = k;

    secp384k1_memclear_explicit(shared_secret, sizeof(shared_secret));
    return 1;
}

#endif
