/***********************************************************************
 * Copyright (c) 2013-2015 Pieter Wuille                               *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* This is a C project. It should not be compiled with a C++ compiler,
 * and we error out if we detect one.
 *
 * We still want to be able to test the project with a C++ compiler
 * because it is still good to know if this will lead to real trouble, so
 * there is a possibility to override the check. But be warned that
 * compiling with a C++ compiler is not supported. */
#if defined(__cplusplus) && !defined(SECP384K1_CPLUSPLUS_TEST_OVERRIDE)
#error Trying to compile a C project with a C++ compiler.
#endif

#define SECP384K1_BUILD

#include "../include/secp384k1.h"
#include "../include/secp384k1_preallocated.h"

#include "assumptions.h"
#include "checkmem.h"
#include "util.h"

#include "field_impl.h"
#include "scalar_impl.h"
#include "group_impl.h"
#include "ecmult_impl.h"
#include "ecmult_const_impl.h"
#include "ecmult_gen_impl.h"
#include "ecdsa_impl.h"
#include "eckey_impl.h"
#include "hash_impl.h"
#include "int128_impl.h"
#include "scratch_impl.h"
#include "selftest.h"
#include "hsort_impl.h"

#ifdef SECP384K1_NO_BUILD
# error "secp384k1.h processed without SECP384K1_BUILD defined while building secp384k1.c"
#endif

#define ARG_CHECK(cond) do { \
    if (EXPECT(!(cond), 0)) { \
        secp384k1_callback_call(&ctx->illegal_callback, #cond); \
        return 0; \
    } \
} while(0)

#define ARG_CHECK_VOID(cond) do { \
    if (EXPECT(!(cond), 0)) { \
        secp384k1_callback_call(&ctx->illegal_callback, #cond); \
        return; \
    } \
} while(0)

/* Note that whenever you change the context struct, you must also change the
 * context_eq function. */
struct secp384k1_context_struct {
    secp384k1_ecmult_gen_context ecmult_gen_ctx;
    secp384k1_hash_ctx hash_ctx;
    secp384k1_callback illegal_callback;
    secp384k1_callback error_callback;
    int declassify;
};

static const secp384k1_context secp384k1_context_static_ = {
    { 0 },
    { secp384k1_sha384_transform },
    { secp384k1_default_illegal_callback_fn, 0 },
    { secp384k1_default_error_callback_fn, 0 },
    0
};
const secp384k1_context * const secp384k1_context_static = &secp384k1_context_static_;

/* Helper function that determines if a context is proper, i.e., is not the static context or a copy thereof.
 *
 * This is intended for "context" functions such as secp384k1_context_clone. Functions that need specific
 * features of a context should still check for these features directly. For example, a function that needs
 * ecmult_gen should directly check for the existence of the ecmult_gen context. */
static int secp384k1_context_is_proper(const secp384k1_context* ctx) {
    return secp384k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx);
}

void secp384k1_selftest(void) {
    if (!secp384k1_selftest_passes()) {
        secp384k1_callback_call(&default_error_callback, "self test failed");
    }
}

size_t secp384k1_context_preallocated_size(unsigned int flags) {
    size_t ret = sizeof(secp384k1_context);
    /* A return value of 0 is reserved as an indicator for errors when we call this function internally. */
    VERIFY_CHECK(ret != 0);

    if (EXPECT((flags & SECP384K1_FLAGS_TYPE_MASK) != SECP384K1_FLAGS_TYPE_CONTEXT, 0)) {
            secp384k1_callback_call(&default_illegal_callback,
                                    "Invalid flags");
            return 0;
    }

    if (EXPECT(!SECP384K1_CHECKMEM_RUNNING() && (flags & SECP384K1_FLAGS_BIT_CONTEXT_DECLASSIFY), 0)) {
            secp384k1_callback_call(&default_illegal_callback,
                                    "Declassify flag requires running with memory checking");
            return 0;
    }

    return ret;
}

size_t secp384k1_context_preallocated_clone_size(const secp384k1_context* ctx) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp384k1_context_is_proper(ctx));
    return sizeof(secp384k1_context);
}

secp384k1_context* secp384k1_context_preallocated_create(void* prealloc, unsigned int flags) {
    size_t prealloc_size;
    secp384k1_context* ret;

    secp384k1_selftest();

    prealloc_size = secp384k1_context_preallocated_size(flags);
    if (prealloc_size == 0) {
        return NULL;
    }
    VERIFY_CHECK(prealloc != NULL);
    ret = (secp384k1_context*)prealloc;
    ret->illegal_callback = default_illegal_callback;
    ret->error_callback = default_error_callback;
    secp384k1_hash_ctx_init(&ret->hash_ctx);

    /* Flags have been checked by secp384k1_context_preallocated_size. */
    VERIFY_CHECK((flags & SECP384K1_FLAGS_TYPE_MASK) == SECP384K1_FLAGS_TYPE_CONTEXT);
    secp384k1_ecmult_gen_context_build(&ret->ecmult_gen_ctx, &ret->hash_ctx);
    ret->declassify = !!(flags & SECP384K1_FLAGS_BIT_CONTEXT_DECLASSIFY);

    return ret;
}

secp384k1_context* secp384k1_context_create(unsigned int flags) {
    size_t const prealloc_size = secp384k1_context_preallocated_size(flags);
    secp384k1_context* ctx = checked_malloc(&default_error_callback, prealloc_size);
    if (EXPECT(secp384k1_context_preallocated_create(ctx, flags) == NULL, 0)) {
        free(ctx);
        return NULL;
    }

    return ctx;
}

secp384k1_context* secp384k1_context_preallocated_clone(const secp384k1_context* ctx, void* prealloc) {
    secp384k1_context* ret;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(prealloc != NULL);
    ARG_CHECK(secp384k1_context_is_proper(ctx));

    ret = (secp384k1_context*)prealloc;
    *ret = *ctx;
    return ret;
}

secp384k1_context* secp384k1_context_clone(const secp384k1_context* ctx) {
    secp384k1_context* ret;
    size_t prealloc_size;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp384k1_context_is_proper(ctx));

    prealloc_size = secp384k1_context_preallocated_clone_size(ctx);
    ret = checked_malloc(&ctx->error_callback, prealloc_size);
    ret = secp384k1_context_preallocated_clone(ctx, ret);
    return ret;
}

void secp384k1_context_preallocated_destroy(secp384k1_context* ctx) {
    ARG_CHECK_VOID(ctx == NULL || secp384k1_context_is_proper(ctx));

    /* Defined as noop */
    if (ctx == NULL) {
        return;
    }

    secp384k1_ecmult_gen_context_clear(&ctx->ecmult_gen_ctx);
}

void secp384k1_context_destroy(secp384k1_context* ctx) {
    ARG_CHECK_VOID(ctx == NULL || secp384k1_context_is_proper(ctx));

    /* Defined as noop */
    if (ctx == NULL) {
        return;
    }

    secp384k1_context_preallocated_destroy(ctx);
    free(ctx);
}

void secp384k1_context_set_illegal_callback(secp384k1_context* ctx, void (*fun)(const char* message, void* data), const void* data) {
    /* We compare pointers instead of checking secp384k1_context_is_proper() here
       because setting callbacks is allowed on *copies* of the static context:
       it's harmless and makes testing easier. */
    ARG_CHECK_VOID(ctx != secp384k1_context_static);
    if (fun == NULL) {
        fun = secp384k1_default_illegal_callback_fn;
    }
    ctx->illegal_callback.fn = fun;
    ctx->illegal_callback.data = data;
}

void secp384k1_context_set_error_callback(secp384k1_context* ctx, void (*fun)(const char* message, void* data), const void* data) {
    /* We compare pointers instead of checking secp384k1_context_is_proper() here
       because setting callbacks is allowed on *copies* of the static context:
       it's harmless and makes testing easier. */
    ARG_CHECK_VOID(ctx != secp384k1_context_static);
    if (fun == NULL) {
        fun = secp384k1_default_error_callback_fn;
    }
    ctx->error_callback.fn = fun;
    ctx->error_callback.data = data;
}

void secp384k1_context_set_sha384_compression(secp384k1_context *ctx, secp384k1_sha384_compression_function fn_compression) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK_VOID(secp384k1_context_is_proper(ctx));
    if (!fn_compression) { /* Reset hash context */
        secp384k1_hash_ctx_init(&ctx->hash_ctx);
        return;
    }
    /* Check and set */
    ARG_CHECK_VOID(secp384k1_selftest_sha384(fn_compression));
    ctx->hash_ctx.fn_sha384_compression = fn_compression;
}

static secp384k1_scratch_space* secp384k1_scratch_space_create(const secp384k1_context* ctx, size_t max_size) {
    VERIFY_CHECK(ctx != NULL);
    return secp384k1_scratch_create(&ctx->error_callback, max_size);
}

static void secp384k1_scratch_space_destroy(const secp384k1_context *ctx, secp384k1_scratch_space* scratch) {
    VERIFY_CHECK(ctx != NULL);
    secp384k1_scratch_destroy(&ctx->error_callback, scratch);
}

/* Mark memory as no-longer-secret for the purpose of analysing constant-time behaviour
 *  of the software.
 */
static SECP384K1_INLINE void secp384k1_declassify(const secp384k1_context* ctx, const void *p, size_t len) {
    if (EXPECT(ctx->declassify, 0)) SECP384K1_CHECKMEM_DEFINE(p, len);
}

static int secp384k1_pubkey_load(const secp384k1_context* ctx, secp384k1_ge* ge, const secp384k1_pubkey* pubkey) {
    secp384k1_ge_from_bytes(ge, pubkey->data);
    ARG_CHECK(!secp384k1_fe_is_zero(&ge->x));
    return 1;
}

static void secp384k1_pubkey_save(secp384k1_pubkey* pubkey, secp384k1_ge* ge) {
    secp384k1_ge_to_bytes(pubkey->data, ge);
}

int secp384k1_ec_pubkey_parse(const secp384k1_context* ctx, secp384k1_pubkey* pubkey, const unsigned char *input, size_t inputlen) {
    secp384k1_ge Q;
    int is_pubkey_valid;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    memset(pubkey, 0, sizeof(*pubkey));
    ARG_CHECK(input != NULL);
    switch (inputlen) {
        case 49: is_pubkey_valid = secp384k1_ge_parse49(&Q, input); break;
        case 97: is_pubkey_valid = secp384k1_ge_parse_with_hybrid97(&Q, input); break;
        default: is_pubkey_valid = 0;
    }
    if (!is_pubkey_valid) {
        return 0;
    }
    if (!secp384k1_ge_is_in_correct_subgroup(&Q)) {
        return 0;
    }
    secp384k1_pubkey_save(pubkey, &Q);
    secp384k1_ge_clear(&Q);
    return 1;
}

int secp384k1_ec_pubkey_serialize(const secp384k1_context* ctx, unsigned char *output, size_t *outputlen, const secp384k1_pubkey* pubkey, unsigned int flags) {
    secp384k1_ge Q;
    size_t len;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(outputlen != NULL);
    ARG_CHECK(*outputlen >= ((flags & SECP384K1_FLAGS_BIT_COMPRESSION) ? 49u : 97u));
    len = *outputlen;
    *outputlen = 0;
    ARG_CHECK(output != NULL);
    memset(output, 0, len);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK((flags & SECP384K1_FLAGS_TYPE_MASK) == SECP384K1_FLAGS_TYPE_COMPRESSION);
    if (secp384k1_pubkey_load(ctx, &Q, pubkey)) {
        if (flags & SECP384K1_FLAGS_BIT_COMPRESSION) {
            secp384k1_ge_serialize49(&Q, output);
            *outputlen = 49;
        } else {
            secp384k1_ge_serialize97(&Q, output);
            *outputlen = 97;
        }
        return 1;
    }
    return 0;
}

int secp384k1_ec_pubkey_cmp(const secp384k1_context* ctx, const secp384k1_pubkey* pubkey0, const secp384k1_pubkey* pubkey1) {
    unsigned char out[2][49];
    const secp384k1_pubkey* pk[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    pk[0] = pubkey0; pk[1] = pubkey1;
    for (i = 0; i < 2; i++) {
        size_t out_size = sizeof(out[i]);
        /* If the public key is NULL or invalid, ec_pubkey_serialize will call
         * the illegal_callback and return 0. In that case we will serialize the
         * key as all zeros which is less than any valid public key. This
         * results in consistent comparisons even if NULL or invalid pubkeys are
         * involved and prevents edge cases such as sorting algorithms that use
         * this function and do not terminate as a result. */
        if (!secp384k1_ec_pubkey_serialize(ctx, out[i], &out_size, pk[i], SECP384K1_EC_COMPRESSED)) {
            /* Note that ec_pubkey_serialize should already set the output to
             * zero in that case, but it's not guaranteed by the API, we can't
             * test it and writing a VERIFY_CHECK is more complex than
             * explicitly memsetting (again). */
            memset(out[i], 0, sizeof(out[i]));
        }
    }
    return memcmp(out[0], out[1], sizeof(out[0]));
}

static int secp384k1_ec_pubkey_sort_cmp(const void* pk1, const void* pk2, void *ctx) {
    return secp384k1_ec_pubkey_cmp((secp384k1_context *)ctx,
                                     *(secp384k1_pubkey **)pk1,
                                     *(secp384k1_pubkey **)pk2);
}

int secp384k1_ec_pubkey_sort(const secp384k1_context* ctx, const secp384k1_pubkey **pubkeys, size_t n_pubkeys) {
    size_t i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkeys != NULL);
    for (i = 0; i < n_pubkeys; i++) {
        ARG_CHECK(pubkeys[i] != NULL);
    }

    /* Suppress wrong warning (fixed in MSVC 19.33) */
    #if defined(_MSC_VER) && (_MSC_VER < 1933)
    #pragma warning(push)
    #pragma warning(disable: 4090)
    #endif

    /* Casting away const is fine because neither secp384k1_hsort nor
     * secp384k1_ec_pubkey_sort_cmp modify the data pointed to by the cmp_data
     * argument. */
    secp384k1_hsort(pubkeys, n_pubkeys, sizeof(*pubkeys), secp384k1_ec_pubkey_sort_cmp, (void *)ctx);

    #if defined(_MSC_VER) && (_MSC_VER < 1933)
    #pragma warning(pop)
    #endif

    return 1;
}

static void secp384k1_ecdsa_signature_load(const secp384k1_context* ctx, secp384k1_scalar* r, secp384k1_scalar* s, const secp384k1_ecdsa_signature* sig) {
    (void)ctx;
    if (sizeof(secp384k1_scalar) == 48) {
        /* When the secp384k1_scalar type is exactly 48 byte, use its
         * representation inside secp384k1_ecdsa_signature, as conversion is very fast.
         * Note that secp384k1_ecdsa_signature_save must use the same representation. */
        memcpy(r, &sig->data[0], 48);
        memcpy(s, &sig->data[48], 48);
    } else {
        secp384k1_scalar_set_b48(r, &sig->data[0], NULL);
        secp384k1_scalar_set_b48(s, &sig->data[48], NULL);
    }
}

static void secp384k1_ecdsa_signature_save(secp384k1_ecdsa_signature* sig, const secp384k1_scalar* r, const secp384k1_scalar* s) {
    if (sizeof(secp384k1_scalar) == 48) {
        memcpy(&sig->data[0], r, 48);
        memcpy(&sig->data[48], s, 48);
    } else {
        secp384k1_scalar_get_b48(&sig->data[0], r);
        secp384k1_scalar_get_b48(&sig->data[48], s);
    }
}

int secp384k1_ecdsa_signature_parse_der(const secp384k1_context* ctx, secp384k1_ecdsa_signature* sig, const unsigned char *input, size_t inputlen) {
    secp384k1_scalar r, s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(input != NULL);

    if (secp384k1_ecdsa_sig_parse(&r, &s, input, inputlen)) {
        secp384k1_ecdsa_signature_save(sig, &r, &s);
        return 1;
    } else {
        memset(sig, 0, sizeof(*sig));
        return 0;
    }
}

int secp384k1_ecdsa_signature_parse_compact(const secp384k1_context* ctx, secp384k1_ecdsa_signature* sig, const unsigned char *input96) {
    secp384k1_scalar r, s;
    int ret = 1;
    int overflow = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(input96 != NULL);

    secp384k1_scalar_set_b48(&r, &input96[0], &overflow);
    ret &= !overflow;
    secp384k1_scalar_set_b48(&s, &input96[48], &overflow);
    ret &= !overflow;
    if (ret) {
        secp384k1_ecdsa_signature_save(sig, &r, &s);
    } else {
        memset(sig, 0, sizeof(*sig));
    }
    return ret;
}

int secp384k1_ecdsa_signature_serialize_der(const secp384k1_context* ctx, unsigned char *output, size_t *outputlen, const secp384k1_ecdsa_signature* sig) {
    secp384k1_scalar r, s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output != NULL);
    ARG_CHECK(outputlen != NULL);
    ARG_CHECK(sig != NULL);

    secp384k1_ecdsa_signature_load(ctx, &r, &s, sig);
    return secp384k1_ecdsa_sig_serialize(output, outputlen, &r, &s);
}

int secp384k1_ecdsa_signature_serialize_compact(const secp384k1_context* ctx, unsigned char *output96, const secp384k1_ecdsa_signature* sig) {
    secp384k1_scalar r, s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output96 != NULL);
    ARG_CHECK(sig != NULL);

    secp384k1_ecdsa_signature_load(ctx, &r, &s, sig);
    secp384k1_scalar_get_b48(&output96[0], &r);
    secp384k1_scalar_get_b48(&output96[48], &s);
    return 1;
}

int secp384k1_ecdsa_signature_normalize(const secp384k1_context* ctx, secp384k1_ecdsa_signature *sigout, const secp384k1_ecdsa_signature *sigin) {
    secp384k1_scalar r, s;
    int ret = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sigin != NULL);

    secp384k1_ecdsa_signature_load(ctx, &r, &s, sigin);
    ret = secp384k1_scalar_is_high(&s);
    if (sigout != NULL) {
        if (ret) {
            secp384k1_scalar_negate(&s, &s);
        }
        secp384k1_ecdsa_signature_save(sigout, &r, &s);
    }

    return ret;
}

int secp384k1_ecdsa_verify(const secp384k1_context* ctx, const secp384k1_ecdsa_signature *sig, const unsigned char *msghash48, const secp384k1_pubkey *pubkey) {
    secp384k1_ge q;
    secp384k1_scalar r, s;
    secp384k1_scalar m;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(msghash48 != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(pubkey != NULL);

    secp384k1_scalar_set_b48(&m, msghash48, NULL);
    secp384k1_ecdsa_signature_load(ctx, &r, &s, sig);
    return (!secp384k1_scalar_is_high(&s) &&
            secp384k1_pubkey_load(ctx, &q, pubkey) &&
            secp384k1_ecdsa_sig_verify(&r, &s, &q, &m));
}

static SECP384K1_INLINE void buffer_append(unsigned char *buf, unsigned int *offset, const void *data, unsigned int len) {
    memcpy(buf + *offset, data, len);
    *offset += len;
}

static int nonce_function_rfc6979_impl(const secp384k1_hash_ctx *hash_ctx, unsigned char *nonce48, const unsigned char *msg48, const unsigned char *key48, const unsigned char *algo16, void *data, unsigned int counter) {
   unsigned char keydata[160];
   unsigned int offset = 0;
   secp384k1_rfc6979_hmac_sha384 rng;
   unsigned int i;
   secp384k1_scalar msg;
   unsigned char msgmod48[48];
   secp384k1_scalar_set_b48(&msg, msg48, NULL);
   secp384k1_scalar_get_b48(msgmod48, &msg);
   /* We feed a byte array to the PRNG as input, consisting of:
    * - the private key (48 bytes) and reduced message (48 bytes), see RFC 6979 3.2d.
    * - optionally 48 extra bytes of data, see RFC 6979 3.6 Additional Data.
    * - optionally 16 extra bytes with the algorithm name.
    * Because the arguments have distinct fixed lengths it is not possible for
    *  different argument mixtures to emulate each other and result in the same
    *  nonces.
    */
   buffer_append(keydata, &offset, key48, 48);
   buffer_append(keydata, &offset, msgmod48, 48);
   if (data != NULL) {
       buffer_append(keydata, &offset, data, 48);
   }
   if (algo16 != NULL) {
       buffer_append(keydata, &offset, algo16, 16);
   }
   secp384k1_rfc6979_hmac_sha384_initialize(hash_ctx, &rng, keydata, offset);
   for (i = 0; ; i++) {
       secp384k1_rfc6979_hmac_sha384_generate(hash_ctx, &rng, nonce48, 48);
       if (i == counter) break;
   }
   secp384k1_rfc6979_hmac_sha384_finalize(&rng);

   secp384k1_memclear_explicit(keydata, sizeof(keydata));
   secp384k1_rfc6979_hmac_sha384_clear(&rng);
   return 1;
}

static int nonce_function_rfc6979(unsigned char *nonce48, const unsigned char *msg48, const unsigned char *key48, const unsigned char *algo16, void *data, unsigned int counter) {
    return nonce_function_rfc6979_impl(&secp384k1_context_static->hash_ctx, nonce48, msg48, key48, algo16, data, counter);
}

const secp384k1_nonce_function secp384k1_nonce_function_rfc6979 = nonce_function_rfc6979;
const secp384k1_nonce_function secp384k1_nonce_function_default = nonce_function_rfc6979;

static int secp384k1_ecdsa_sign_inner(const secp384k1_context* ctx, secp384k1_scalar* r, secp384k1_scalar* s, int* recid, const unsigned char *msg48, const unsigned char *seckey, secp384k1_nonce_function noncefp, const void* noncedata) {
    secp384k1_scalar sec, non, msg;
    int ret = 0;
    int is_sec_valid;
    unsigned char nonce48[48];
    unsigned int count = 0;
    /* Default initialization here is important so we won't pass uninit values to the cmov in the end */
    *r = secp384k1_scalar_zero;
    *s = secp384k1_scalar_zero;
    if (recid) {
        *recid = 0;
    }

    /* Fail if the secret key is invalid. */
    is_sec_valid = secp384k1_scalar_set_b48_seckey(&sec, seckey);
    secp384k1_scalar_cmov(&sec, &secp384k1_scalar_one, !is_sec_valid);
    secp384k1_scalar_set_b48(&msg, msg48, NULL);
    while (1) {
        int is_nonce_valid;

        if (noncefp == NULL || noncefp == secp384k1_nonce_function_rfc6979) {
            /* Use ctx-aware function by default */
            ret = nonce_function_rfc6979_impl(&ctx->hash_ctx, nonce48, msg48, seckey, NULL, (void*)noncedata, count);
        } else {
            ret = !!noncefp(nonce48, msg48, seckey, NULL, (void*)noncedata, count);
        }

        if (!ret) {
            break;
        }
        is_nonce_valid = secp384k1_scalar_set_b48_seckey(&non, nonce48);
        /* The nonce is still secret here, but the chance of it being invalid is about 1:2^191 (2^384 - n is a 193-bit number). */
        secp384k1_declassify(ctx, &is_nonce_valid, sizeof(is_nonce_valid));
        if (is_nonce_valid) {
            ret = secp384k1_ecdsa_sig_sign(&ctx->ecmult_gen_ctx, r, s, &sec, &msg, &non, recid);
            /* The final signature is no longer a secret, nor is the fact that we were successful or not. */
            secp384k1_declassify(ctx, &ret, sizeof(ret));
            if (ret) {
                break;
            }
        }
        count++;
    }
    /* We don't want to declassify is_sec_valid and therefore the range of
     * seckey. As a result is_sec_valid is included in ret only after ret was
     * used as a branching variable. */
    ret &= is_sec_valid;
    secp384k1_memclear_explicit(nonce48, sizeof(nonce48));
    secp384k1_scalar_clear(&msg);
    secp384k1_scalar_clear(&non);
    secp384k1_scalar_clear(&sec);
    secp384k1_scalar_cmov(r, &secp384k1_scalar_zero, !ret);
    secp384k1_scalar_cmov(s, &secp384k1_scalar_zero, !ret);
    if (recid) {
        const int zero = 0;
        secp384k1_int_cmov(recid, &zero, !ret);
    }
    return ret;
}

int secp384k1_ecdsa_sign(const secp384k1_context* ctx, secp384k1_ecdsa_signature *signature, const unsigned char *msghash48, const unsigned char *seckey, secp384k1_nonce_function noncefp, const void* noncedata) {
    secp384k1_scalar r, s;
    int ret;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp384k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(msghash48 != NULL);
    ARG_CHECK(signature != NULL);
    ARG_CHECK(seckey != NULL);

    ret = secp384k1_ecdsa_sign_inner(ctx, &r, &s, NULL, msghash48, seckey, noncefp, noncedata);
    secp384k1_ecdsa_signature_save(signature, &r, &s);
    return ret;
}

int secp384k1_ec_seckey_verify(const secp384k1_context* ctx, const unsigned char *seckey) {
    secp384k1_scalar sec;
    int ret;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);

    ret = secp384k1_scalar_set_b48_seckey(&sec, seckey);
    secp384k1_scalar_clear(&sec);
    return ret;
}

static int secp384k1_ec_pubkey_create_helper(const secp384k1_ecmult_gen_context *ecmult_gen_ctx, secp384k1_scalar *seckey_scalar, secp384k1_ge *p, const unsigned char *seckey) {
    int ret;

    ret = secp384k1_scalar_set_b48_seckey(seckey_scalar, seckey);
    secp384k1_scalar_cmov(seckey_scalar, &secp384k1_scalar_one, !ret);

    secp384k1_ecmult_gen_ge(ecmult_gen_ctx, p, seckey_scalar);
    return ret;
}

int secp384k1_ec_pubkey_create(const secp384k1_context* ctx, secp384k1_pubkey *pubkey, const unsigned char *seckey) {
    secp384k1_ge p;
    secp384k1_scalar seckey_scalar;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    memset(pubkey, 0, sizeof(*pubkey));
    ARG_CHECK(secp384k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(seckey != NULL);

    ret = secp384k1_ec_pubkey_create_helper(&ctx->ecmult_gen_ctx, &seckey_scalar, &p, seckey);
    secp384k1_pubkey_save(pubkey, &p);
    secp384k1_memczero(pubkey, sizeof(*pubkey), !ret);

    secp384k1_scalar_clear(&seckey_scalar);
    return ret;
}

int secp384k1_ec_seckey_negate(const secp384k1_context* ctx, unsigned char *seckey) {
    secp384k1_scalar sec;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);

    ret = secp384k1_scalar_set_b48_seckey(&sec, seckey);
    secp384k1_scalar_cmov(&sec, &secp384k1_scalar_zero, !ret);
    secp384k1_scalar_negate(&sec, &sec);
    secp384k1_scalar_get_b48(seckey, &sec);

    secp384k1_scalar_clear(&sec);
    return ret;
}

int secp384k1_ec_pubkey_negate(const secp384k1_context* ctx, secp384k1_pubkey *pubkey) {
    int ret = 0;
    secp384k1_ge p;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);

    ret = secp384k1_pubkey_load(ctx, &p, pubkey);
    memset(pubkey, 0, sizeof(*pubkey));
    if (ret) {
        secp384k1_ge_neg(&p, &p);
        secp384k1_pubkey_save(pubkey, &p);
    }
    return ret;
}


static int secp384k1_ec_seckey_tweak_add_helper(secp384k1_scalar *sec, const unsigned char *tweak48) {
    secp384k1_scalar term;
    int overflow = 0;
    int ret = 0;

    secp384k1_scalar_set_b48(&term, tweak48, &overflow);
    ret = (!overflow) & secp384k1_eckey_seckey_tweak_add(sec, &term);
    secp384k1_scalar_clear(&term);
    return ret;
}

int secp384k1_ec_seckey_tweak_add(const secp384k1_context* ctx, unsigned char *seckey, const unsigned char *tweak48) {
    secp384k1_scalar sec;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);
    ARG_CHECK(tweak48 != NULL);

    ret = secp384k1_scalar_set_b48_seckey(&sec, seckey);
    ret &= secp384k1_ec_seckey_tweak_add_helper(&sec, tweak48);
    secp384k1_scalar_cmov(&sec, &secp384k1_scalar_zero, !ret);
    secp384k1_scalar_get_b48(seckey, &sec);

    secp384k1_scalar_clear(&sec);
    return ret;
}

static int secp384k1_ec_pubkey_tweak_add_helper(secp384k1_ge *p, const unsigned char *tweak48) {
    secp384k1_scalar term;
    int overflow = 0;
    secp384k1_scalar_set_b48(&term, tweak48, &overflow);
    return !overflow && secp384k1_eckey_pubkey_tweak_add(p, &term);
}

int secp384k1_ec_pubkey_tweak_add(const secp384k1_context* ctx, secp384k1_pubkey *pubkey, const unsigned char *tweak48) {
    secp384k1_ge p;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(tweak48 != NULL);

    ret = secp384k1_pubkey_load(ctx, &p, pubkey);
    memset(pubkey, 0, sizeof(*pubkey));
    ret = ret && secp384k1_ec_pubkey_tweak_add_helper(&p, tweak48);
    if (ret) {
        secp384k1_pubkey_save(pubkey, &p);
    }

    return ret;
}

int secp384k1_ec_seckey_tweak_mul(const secp384k1_context* ctx, unsigned char *seckey, const unsigned char *tweak48) {
    secp384k1_scalar factor;
    secp384k1_scalar sec;
    int ret = 0;
    int overflow = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);
    ARG_CHECK(tweak48 != NULL);

    secp384k1_scalar_set_b48(&factor, tweak48, &overflow);
    ret = secp384k1_scalar_set_b48_seckey(&sec, seckey);
    ret &= (!overflow) & secp384k1_eckey_seckey_tweak_mul(&sec, &factor);
    secp384k1_scalar_cmov(&sec, &secp384k1_scalar_zero, !ret);
    secp384k1_scalar_get_b48(seckey, &sec);

    secp384k1_scalar_clear(&sec);
    secp384k1_scalar_clear(&factor);
    return ret;
}

int secp384k1_ec_pubkey_tweak_mul(const secp384k1_context* ctx, secp384k1_pubkey *pubkey, const unsigned char *tweak48) {
    secp384k1_ge p;
    secp384k1_scalar factor;
    int ret = 0;
    int overflow = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(tweak48 != NULL);

    secp384k1_scalar_set_b48(&factor, tweak48, &overflow);
    ret = !overflow && secp384k1_pubkey_load(ctx, &p, pubkey);
    memset(pubkey, 0, sizeof(*pubkey));
    if (ret) {
        if (secp384k1_eckey_pubkey_tweak_mul(&p, &factor)) {
            secp384k1_pubkey_save(pubkey, &p);
        } else {
            ret = 0;
        }
    }

    return ret;
}

int secp384k1_context_randomize(secp384k1_context* ctx, const unsigned char *seed48) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp384k1_context_is_proper(ctx));

    if (secp384k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx)) {
        secp384k1_ecmult_gen_blind(&ctx->ecmult_gen_ctx, &ctx->hash_ctx, seed48);
    }
    return 1;
}

int secp384k1_ec_pubkey_combine(const secp384k1_context* ctx, secp384k1_pubkey *pubnonce, const secp384k1_pubkey * const *pubnonces, size_t n) {
    size_t i;
    secp384k1_gej Qj;
    secp384k1_ge Q;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubnonce != NULL);
    memset(pubnonce, 0, sizeof(*pubnonce));
    ARG_CHECK(n >= 1);
    ARG_CHECK(pubnonces != NULL);

    secp384k1_gej_set_infinity(&Qj);

    for (i = 0; i < n; i++) {
        ARG_CHECK(pubnonces[i] != NULL);
        secp384k1_pubkey_load(ctx, &Q, pubnonces[i]);
        secp384k1_gej_add_ge(&Qj, &Qj, &Q);
    }
    if (secp384k1_gej_is_infinity(&Qj)) {
        return 0;
    }
    secp384k1_ge_set_gej(&Q, &Qj);
    secp384k1_pubkey_save(pubnonce, &Q);
    return 1;
}

int secp384k1_tagged_sha384(const secp384k1_context* ctx, unsigned char *hash48, const unsigned char *tag, size_t taglen, const unsigned char *msg, size_t msglen) {
    secp384k1_sha384 sha;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(hash48 != NULL);
    ARG_CHECK(tag != NULL);
    ARG_CHECK(msg != NULL);

    secp384k1_sha384_initialize_tagged(&ctx->hash_ctx, &sha, tag, taglen);
    secp384k1_sha384_write(&ctx->hash_ctx, &sha, msg, msglen);
    secp384k1_sha384_finalize(&ctx->hash_ctx, &sha, hash48);
    secp384k1_sha384_clear(&sha);
    return 1;
}

#ifdef ENABLE_MODULE_ECDH
# include "modules/ecdh/main_impl.h"
#endif

#ifdef ENABLE_MODULE_RECOVERY
# include "modules/recovery/main_impl.h"
#endif

#ifdef ENABLE_MODULE_EXTRAKEYS
# include "modules/extrakeys/main_impl.h"
#endif

#ifdef ENABLE_MODULE_SCHNORRSIG
# include "modules/schnorrsig/main_impl.h"
#endif

#ifdef ENABLE_MODULE_MUSIG
# include "modules/musig/main_impl.h"
#endif

#ifdef ENABLE_MODULE_ELLSWIFT
# include "modules/ellswift/main_impl.h"
#endif

#ifdef ENABLE_MODULE_SILENTPAYMENTS
# include "modules/silentpayments/main_impl.h"
#endif
