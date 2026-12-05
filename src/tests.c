/***********************************************************************
 * Copyright (c) 2013, 2014, 2015 Pieter Wuille, Gregory Maxwell       *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include <time.h>

#ifdef USE_EXTERNAL_DEFAULT_CALLBACKS
    #pragma message("Ignoring USE_EXTERNAL_CALLBACKS in tests.")
    #undef USE_EXTERNAL_DEFAULT_CALLBACKS
#endif
#if defined(VERIFY) && defined(COVERAGE)
    #pragma message("Defining VERIFY for tests being built for coverage analysis support is meaningless.")
#endif
#include "secp384k1.c"

#include "../include/secp384k1.h"
#include "../include/secp384k1_preallocated.h"
#include "testrand_impl.h"
#include "checkmem.h"
#include "testutil.h"
#include "util.h"
#include "unit_test.h"
#include "unit_test.c"

#include "../contrib/lax_der_parsing.c"
#include "../contrib/lax_der_privatekey_parsing.c"

#include "modinv32_impl.h"
#ifdef SECP384K1_WIDEMUL_INT128
#include "modinv64_impl.h"
#include "int128_impl.h"
#endif

#if defined(__GNUC__)
# pragma GCC diagnostic push
# pragma GCC diagnostic warning "-Wunused-function"
#endif

#define CONDITIONAL_TEST(cnt, nam) if (COUNT < (cnt)) { printf("Skipping %s (iteration count too low)\n", nam); } else

static secp384k1_context *CTX = NULL;
static secp384k1_context *STATIC_CTX = NULL;

static int all_bytes_equal(const void* s, unsigned char value, size_t n) {
    const unsigned char *p = s;
    size_t i;

    for (i = 0; i < n; i++) {
        if (p[i] != value) {
            return 0;
        }
    }
    return 1;
}

#define CHECK_COUNTING_CALLBACK_VOID(ctx, expr_or_stmt, callback, callback_setter) do { \
    int32_t _calls_to_callback = 0; \
    secp384k1_callback _saved_callback = ctx->callback; \
    callback_setter(ctx, counting_callback_fn, &_calls_to_callback); \
    { expr_or_stmt; } \
    ctx->callback = _saved_callback; \
    CHECK(_calls_to_callback == 1); \
} while(0);

/* CHECK that expr_or_stmt calls the error or illegal callback of ctx exactly once
 *
 * Useful for checking functions that return void (e.g., API functions that use ARG_CHECK_VOID) */
#define CHECK_ERROR_VOID(ctx, expr_or_stmt) \
    CHECK_COUNTING_CALLBACK_VOID(ctx, expr_or_stmt, error_callback, secp384k1_context_set_error_callback)
#define CHECK_ILLEGAL_VOID(ctx, expr_or_stmt) \
    CHECK_COUNTING_CALLBACK_VOID(ctx, expr_or_stmt, illegal_callback, secp384k1_context_set_illegal_callback)

/* CHECK that
 *  - expr calls the illegal callback of ctx exactly once and,
 *  - expr == 0 (or equivalently, expr == NULL)
 *
 * Useful for checking functions that return an integer or a pointer. */
#define CHECK_ILLEGAL(ctx, expr) CHECK_ILLEGAL_VOID(ctx, CHECK((expr) == 0))
#define CHECK_ERROR(ctx, expr) CHECK_ERROR_VOID(ctx, CHECK((expr) == 0))

static void counting_callback_fn(const char* str, void* data) {
    /* Dummy callback function that just counts. */
    int32_t *p;
    (void)str;
    p = data;
    CHECK(*p != INT32_MAX);
    (*p)++;
}

static void run_xoshiro256pp_tests(void) {
    {
        size_t i;
        /* Sanity check that we run before the actual seeding. */
        for (i = 0; i < ARRAY_SIZE(secp384k1_test_state); i++) {
            CHECK(secp384k1_test_state[i] == 0);
        }
    }
    {
        int i;
        unsigned char buf48[48];
        unsigned char seed16[16] = {
            'C', 'H', 'I', 'C', 'K', 'E', 'N', '!',
            'C', 'H', 'I', 'C', 'K', 'E', 'N', '!',
        };
        unsigned char buf48_expected[48] = {
            0x67, 0xb1, 0x38, 0x4d, 0x34, 0x07, 0x88, 0xb2,
            0xa8, 0x18, 0x4c, 0xc8, 0x68, 0x44, 0xa0, 0x2c,
            0x59, 0x4d, 0x46, 0x82, 0x12, 0x5d, 0x34, 0xea,
            0xfb, 0x6d, 0x49, 0x5b, 0x8a, 0x03, 0xa8, 0xab,
            0xe9, 0x1a, 0x01, 0x72, 0x0f, 0x59, 0x12, 0xcf,
            0x93, 0x3c, 0x36, 0x22, 0x9c, 0xea, 0x91, 0x72
        };
        testrand_seed(seed16);
        for (i = 0; i < 17; i++) {
            testrand384(buf48);
        }
        CHECK(memcmp(buf48, buf48_expected, sizeof(buf48)) == 0);
    }
}

static void run_selftest_tests(void) {
    /* Test public API */
    secp384k1_selftest();
}

static int ecmult_gen_context_eq(const secp384k1_ecmult_gen_context *a, const secp384k1_ecmult_gen_context *b) {
    return a->built == b->built
            && secp384k1_scalar_eq(&a->scalar_offset, &b->scalar_offset)
            && secp384k1_ge_eq_var(&a->ge_offset, &b->ge_offset)
            && secp384k1_fe_equal(&a->proj_blind, &b->proj_blind);
}

static int context_eq(const secp384k1_context *a, const secp384k1_context *b) {
    return a->declassify == b->declassify
            && ecmult_gen_context_eq(&a->ecmult_gen_ctx, &b->ecmult_gen_ctx)
            && a->hash_ctx.fn_sha384_compression == b->hash_ctx.fn_sha384_compression
            && a->illegal_callback.fn == b->illegal_callback.fn
            && a->illegal_callback.data == b->illegal_callback.data
            && a->error_callback.fn == b->error_callback.fn
            && a->error_callback.data == b->error_callback.data;
}

static void run_deprecated_context_flags_test(void) {
    /* Check that a context created with any of the flags in the flags array is
     * identical to the NONE context. */
    unsigned int flags[] = { SECP384K1_CONTEXT_SIGN,
                             SECP384K1_CONTEXT_VERIFY,
                             SECP384K1_CONTEXT_SIGN | SECP384K1_CONTEXT_VERIFY };
    secp384k1_context *none_ctx = secp384k1_context_create(SECP384K1_CONTEXT_NONE);
    int i;
    for (i = 0; i < (int)(ARRAY_SIZE(flags)); i++) {
        secp384k1_context *tmp_ctx;
        CHECK(secp384k1_context_preallocated_size(SECP384K1_CONTEXT_NONE) == secp384k1_context_preallocated_size(flags[i]));
        tmp_ctx = secp384k1_context_create(flags[i]);
        CHECK(context_eq(none_ctx, tmp_ctx));
        secp384k1_context_destroy(tmp_ctx);
    }
    secp384k1_context_destroy(none_ctx);
}

static void run_ec_illegal_argument_tests(void) {
    secp384k1_pubkey pubkey;
    secp384k1_pubkey zero_pubkey;
    secp384k1_ecdsa_signature sig;
    unsigned char ctmp[48];

    /* Setup */
    memset(ctmp, 1, 48);
    memset(&zero_pubkey, 0, sizeof(zero_pubkey));

    /* Verify context-type checking illegal-argument errors. */
    CHECK_ILLEGAL(STATIC_CTX, secp384k1_ec_pubkey_create(STATIC_CTX, &pubkey, ctmp));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_create(CTX, &pubkey, ctmp) == 1);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
    CHECK_ILLEGAL(STATIC_CTX, secp384k1_ecdsa_sign(STATIC_CTX, &sig, ctmp, ctmp, NULL, NULL));
    SECP384K1_CHECKMEM_UNDEFINE(&sig, sizeof(sig));
    CHECK(secp384k1_ecdsa_sign(CTX, &sig, ctmp, ctmp, NULL, NULL) == 1);
    SECP384K1_CHECKMEM_CHECK(&sig, sizeof(sig));
    CHECK(secp384k1_ecdsa_verify(CTX, &sig, ctmp, &pubkey) == 1);
    CHECK(secp384k1_ecdsa_verify(STATIC_CTX, &sig, ctmp, &pubkey) == 1);
    CHECK(secp384k1_ec_pubkey_tweak_add(CTX, &pubkey, ctmp) == 1);
    CHECK(secp384k1_ec_pubkey_tweak_add(STATIC_CTX, &pubkey, ctmp) == 1);
    CHECK(secp384k1_ec_pubkey_tweak_mul(CTX, &pubkey, ctmp) == 1);
    CHECK(secp384k1_ec_pubkey_negate(STATIC_CTX, &pubkey) == 1);
    CHECK(secp384k1_ec_pubkey_negate(CTX, &pubkey) == 1);
    CHECK_ILLEGAL(STATIC_CTX, secp384k1_ec_pubkey_negate(STATIC_CTX, &zero_pubkey));
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_negate(CTX, NULL));
    CHECK(secp384k1_ec_pubkey_tweak_mul(STATIC_CTX, &pubkey, ctmp) == 1);
}

static void run_static_context_tests(int use_prealloc) {
    {
        unsigned char seed[48] = {0x17};

        /* Randomizing secp384k1_context_static is not supported. */
        CHECK_ILLEGAL(STATIC_CTX, secp384k1_context_randomize(STATIC_CTX, seed));
        CHECK_ILLEGAL(STATIC_CTX, secp384k1_context_randomize(STATIC_CTX, NULL));

        /* Destroying or cloning secp384k1_context_static is not supported. */
        if (use_prealloc) {
            CHECK_ILLEGAL(STATIC_CTX, secp384k1_context_preallocated_clone_size(STATIC_CTX));
            {
                secp384k1_context *my_static_ctx = malloc(sizeof(*STATIC_CTX));
                CHECK(my_static_ctx != NULL);
                memset(my_static_ctx, 0x2a, sizeof(*my_static_ctx));
                CHECK_ILLEGAL(STATIC_CTX, secp384k1_context_preallocated_clone(STATIC_CTX, my_static_ctx));
                CHECK(all_bytes_equal(my_static_ctx, 0x2a, sizeof(*my_static_ctx)));
                free(my_static_ctx);
            }
            CHECK_ILLEGAL_VOID(STATIC_CTX, secp384k1_context_preallocated_destroy(STATIC_CTX));
        } else {
            CHECK_ILLEGAL(STATIC_CTX, secp384k1_context_clone(STATIC_CTX));
            CHECK_ILLEGAL_VOID(STATIC_CTX, secp384k1_context_destroy(STATIC_CTX));
        }
    }

    {
        /* Verify that setting and resetting illegal callback works */
        int32_t dummy = 0;
        secp384k1_context_set_illegal_callback(STATIC_CTX, counting_callback_fn, &dummy);
        CHECK(STATIC_CTX->illegal_callback.fn == counting_callback_fn);
        CHECK(STATIC_CTX->illegal_callback.data == &dummy);
        secp384k1_context_set_illegal_callback(STATIC_CTX, NULL, NULL);
        CHECK(STATIC_CTX->illegal_callback.fn == secp384k1_default_illegal_callback_fn);
        CHECK(STATIC_CTX->illegal_callback.data == NULL);
    }
}

static void run_all_static_context_tests(void)
{
    run_static_context_tests(0);
    run_static_context_tests(1);
}

static void run_proper_context_tests(int use_prealloc) {
    int32_t dummy = 0;
    secp384k1_context *my_ctx, *my_ctx_fresh;
    void *my_ctx_prealloc = NULL;
    unsigned char seed[48] = {0x17};

    secp384k1_ge pub;
    secp384k1_scalar msg, key, nonce;
    secp384k1_scalar sigr, sigs;

    /* Fresh reference context for comparison */
    my_ctx_fresh = secp384k1_context_create(SECP384K1_CONTEXT_NONE);

    if (use_prealloc) {
        my_ctx_prealloc = malloc(secp384k1_context_preallocated_size(SECP384K1_CONTEXT_NONE));
        CHECK(my_ctx_prealloc != NULL);
        my_ctx = secp384k1_context_preallocated_create(my_ctx_prealloc, SECP384K1_CONTEXT_NONE);
    } else {
        my_ctx = secp384k1_context_create(SECP384K1_CONTEXT_NONE);
    }

    /* Randomize and reset randomization */
    CHECK(context_eq(my_ctx, my_ctx_fresh));
    CHECK(secp384k1_context_randomize(my_ctx, seed) == 1);
    CHECK(!context_eq(my_ctx, my_ctx_fresh));
    CHECK(secp384k1_context_randomize(my_ctx, NULL) == 1);
    CHECK(context_eq(my_ctx, my_ctx_fresh));

    /* set error callback (to a function that still aborts in case malloc() fails in secp384k1_context_clone() below) */
    secp384k1_context_set_error_callback(my_ctx, secp384k1_default_illegal_callback_fn, NULL);
    CHECK(my_ctx->error_callback.fn != secp384k1_default_error_callback_fn);
    CHECK(my_ctx->error_callback.fn == secp384k1_default_illegal_callback_fn);

    /* check if sizes for cloning are consistent */
    CHECK(secp384k1_context_preallocated_clone_size(my_ctx) == secp384k1_context_preallocated_size(SECP384K1_CONTEXT_NONE));

    /*** clone and destroy all of them to make sure cloning was complete ***/
    {
        secp384k1_context *ctx_tmp;

        if (use_prealloc) {
            /* clone into a non-preallocated context and then again into a new preallocated one. */
            ctx_tmp = my_ctx;
            my_ctx = secp384k1_context_clone(my_ctx);
            CHECK(context_eq(ctx_tmp, my_ctx));
            secp384k1_context_preallocated_destroy(ctx_tmp);

            free(my_ctx_prealloc);
            my_ctx_prealloc = malloc(secp384k1_context_preallocated_size(SECP384K1_CONTEXT_NONE));
            CHECK(my_ctx_prealloc != NULL);
            ctx_tmp = my_ctx;
            my_ctx = secp384k1_context_preallocated_clone(my_ctx, my_ctx_prealloc);
            CHECK(context_eq(ctx_tmp, my_ctx));
            secp384k1_context_destroy(ctx_tmp);
        } else {
            /* clone into a preallocated context and then again into a new non-preallocated one. */
            void *prealloc_tmp;

            prealloc_tmp = malloc(secp384k1_context_preallocated_size(SECP384K1_CONTEXT_NONE));
            CHECK(prealloc_tmp != NULL);
            ctx_tmp = my_ctx;
            my_ctx = secp384k1_context_preallocated_clone(my_ctx, prealloc_tmp);
            CHECK(context_eq(ctx_tmp, my_ctx));
            secp384k1_context_destroy(ctx_tmp);

            ctx_tmp = my_ctx;
            my_ctx = secp384k1_context_clone(my_ctx);
            CHECK(context_eq(ctx_tmp, my_ctx));
            secp384k1_context_preallocated_destroy(ctx_tmp);
            free(prealloc_tmp);
        }
    }

    /* Verify that the error callback makes it across the clone. */
    CHECK(my_ctx->error_callback.fn != secp384k1_default_error_callback_fn);
    CHECK(my_ctx->error_callback.fn == secp384k1_default_illegal_callback_fn);
    /* And that it resets back to default. */
    secp384k1_context_set_error_callback(my_ctx, NULL, NULL);
    CHECK(my_ctx->error_callback.fn == secp384k1_default_error_callback_fn);
    CHECK(context_eq(my_ctx, my_ctx_fresh));

    /* Verify that setting and resetting illegal callback works */
    secp384k1_context_set_illegal_callback(my_ctx, counting_callback_fn, &dummy);
    CHECK(my_ctx->illegal_callback.fn == counting_callback_fn);
    CHECK(my_ctx->illegal_callback.data == &dummy);
    secp384k1_context_set_illegal_callback(my_ctx, NULL, NULL);
    CHECK(my_ctx->illegal_callback.fn == secp384k1_default_illegal_callback_fn);
    CHECK(my_ctx->illegal_callback.data == NULL);
    CHECK(context_eq(my_ctx, my_ctx_fresh));

    /*** attempt to use them ***/
    testutil_random_scalar_order_test(&msg);
    testutil_random_scalar_order_test(&key);
    secp384k1_ecmult_gen_ge(&my_ctx->ecmult_gen_ctx, &pub, &key);

    /* obtain a working nonce */
    do {
        testutil_random_scalar_order_test(&nonce);
    } while(!secp384k1_ecdsa_sig_sign(&my_ctx->ecmult_gen_ctx, &sigr, &sigs, &key, &msg, &nonce, NULL));

    /* try signing */
    CHECK(secp384k1_ecdsa_sig_sign(&my_ctx->ecmult_gen_ctx, &sigr, &sigs, &key, &msg, &nonce, NULL));

    /* try verifying */
    CHECK(secp384k1_ecdsa_sig_verify(&sigr, &sigs, &pub, &msg));

    /* cleanup */
    if (use_prealloc) {
        secp384k1_context_preallocated_destroy(my_ctx);
        free(my_ctx_prealloc);
    } else {
        secp384k1_context_destroy(my_ctx);
    }
    secp384k1_context_destroy(my_ctx_fresh);

    /* Defined as no-op. */
    secp384k1_context_destroy(NULL);
    secp384k1_context_preallocated_destroy(NULL);
}

static void run_all_proper_context_tests(void)
{
    run_proper_context_tests(0);
    run_proper_context_tests(1);
}

static void run_scratch_tests(void) {
    const size_t adj_alloc = ((500 + ALIGNMENT - 1) / ALIGNMENT) * ALIGNMENT;

    size_t checkpoint;
    size_t checkpoint_2;
    secp384k1_scratch_space *scratch;

    /* Test public API */
    scratch = secp384k1_scratch_space_create(CTX, 1000);
    CHECK(scratch != NULL);

    /* Test internal API */
    CHECK(secp384k1_scratch_max_allocation(&CTX->error_callback, scratch, 0) == 1000);
    CHECK(secp384k1_scratch_max_allocation(&CTX->error_callback, scratch, 1) == 1000 - (ALIGNMENT - 1));
    CHECK(scratch->alloc_size == 0);
    CHECK(scratch->alloc_size % ALIGNMENT == 0);

    /* Allocating 500 bytes succeeds */
    checkpoint = secp384k1_scratch_checkpoint(&CTX->error_callback, scratch);
    CHECK(secp384k1_scratch_alloc(&CTX->error_callback, scratch, 500) != NULL);
    CHECK(secp384k1_scratch_max_allocation(&CTX->error_callback, scratch, 0) == 1000 - adj_alloc);
    CHECK(secp384k1_scratch_max_allocation(&CTX->error_callback, scratch, 1) == 1000 - adj_alloc - (ALIGNMENT - 1));
    CHECK(scratch->alloc_size != 0);
    CHECK(scratch->alloc_size % ALIGNMENT == 0);

    /* Allocating another 501 bytes fails */
    CHECK(secp384k1_scratch_alloc(&CTX->error_callback, scratch, 501) == NULL);
    CHECK(secp384k1_scratch_max_allocation(&CTX->error_callback, scratch, 0) == 1000 - adj_alloc);
    CHECK(secp384k1_scratch_max_allocation(&CTX->error_callback, scratch, 1) == 1000 - adj_alloc - (ALIGNMENT - 1));
    CHECK(scratch->alloc_size != 0);
    CHECK(scratch->alloc_size % ALIGNMENT == 0);

    /* ...but it succeeds once we apply the checkpoint to undo it */
    secp384k1_scratch_apply_checkpoint(&CTX->error_callback, scratch, checkpoint);
    CHECK(scratch->alloc_size == 0);
    CHECK(secp384k1_scratch_max_allocation(&CTX->error_callback, scratch, 0) == 1000);
    CHECK(secp384k1_scratch_alloc(&CTX->error_callback, scratch, 500) != NULL);
    CHECK(scratch->alloc_size != 0);

    /* try to apply a bad checkpoint */
    checkpoint_2 = secp384k1_scratch_checkpoint(&CTX->error_callback, scratch);
    secp384k1_scratch_apply_checkpoint(&CTX->error_callback, scratch, checkpoint);
    CHECK_ERROR_VOID(CTX, secp384k1_scratch_apply_checkpoint(&CTX->error_callback, scratch, checkpoint_2)); /* checkpoint_2 is after checkpoint */
    CHECK_ERROR_VOID(CTX, secp384k1_scratch_apply_checkpoint(&CTX->error_callback, scratch, (size_t) -1)); /* this is just wildly invalid */

    /* Test that large integers do not wrap around in a bad way */
    /* Try max allocation with a large number of objects. Only makes sense if
     * ALIGNMENT is greater than 1 because otherwise the objects take no extra
     * space. */
    CHECK(ALIGNMENT <= 1 || !secp384k1_scratch_max_allocation(&CTX->error_callback, scratch, (SIZE_MAX / (ALIGNMENT - 1)) + 1));
    /* Try allocating SIZE_MAX to test wrap around which only happens if
     * ALIGNMENT > 1, otherwise it returns NULL anyway because the scratch
     * space is too small. */
    CHECK(secp384k1_scratch_alloc(&CTX->error_callback, scratch, SIZE_MAX) == NULL);
    secp384k1_scratch_space_destroy(CTX, scratch);

    /* Creating a scratch space whose size would wrap around when the aligned
     * header size is added to it fails, both for SIZE_MAX and for the smallest
     * size that still wraps. */
    CHECK(secp384k1_scratch_space_create(CTX, SIZE_MAX) == NULL);
    CHECK(secp384k1_scratch_space_create(CTX, SIZE_MAX - ROUND_TO_ALIGN(sizeof(secp384k1_scratch)) + 1) == NULL);

    /* cleanup */
    secp384k1_scratch_space_destroy(CTX, NULL); /* no-op */
}

/* try to use badly initialized scratch space */
static void run_invalid_scratch_space_tests(void) {
    secp384k1_scratch_space* scratch = checked_malloc(&CTX->error_callback, sizeof(*scratch));
    size_t magic_size = sizeof(scratch->magic);
    memset(scratch, 0, sizeof(*scratch));
    /* catch accesses beyond the magic */
    SECP384K1_CHECKMEM_UNDEFINE((unsigned char*)scratch + magic_size, sizeof(*scratch) - magic_size);

    CHECK_ERROR(CTX, secp384k1_scratch_max_allocation(&CTX->error_callback, scratch, 0));
    CHECK_ERROR(CTX, secp384k1_scratch_alloc(&CTX->error_callback, scratch, 500));
    CHECK_ERROR_VOID(CTX, secp384k1_scratch_space_destroy(CTX, scratch));

    free(scratch);
}

/* A compression function that does nothing */
static void invalid_sha384_compression(uint64_t *s, const unsigned char *msg, size_t rounds) {
    (void)s; (void)msg; (void)rounds;
}

static int own_transform_called = 0;
static void good_sha384_compression(uint64_t *s, const unsigned char *msg, size_t rounds) {
    own_transform_called = 1;
    secp384k1_sha384_transform(s, msg, rounds);
}

static void run_plug_sha384_compression_tests(void) {
    secp384k1_context *ctx, *ctx_cloned;
    secp384k1_sha384 sha;
    unsigned char sha_out[48];
    /* 1) Verify the context is initialized with the default compression function */
    ctx = secp384k1_context_create(SECP384K1_CONTEXT_NONE);
    CHECK(ctx->hash_ctx.fn_sha384_compression == secp384k1_sha384_transform);

    /* 2) Verify providing a bad compression function fails during set */
    CHECK_ILLEGAL_VOID(ctx, secp384k1_context_set_sha384_compression(ctx, invalid_sha384_compression));
    CHECK(ctx->hash_ctx.fn_sha384_compression == secp384k1_sha384_transform);

    /* 3) Provide sha384 to ctx and verify it is called when provided */
    own_transform_called = 0;
    secp384k1_context_set_sha384_compression(ctx, good_sha384_compression);
    CHECK(own_transform_called);

    /* 4) Verify callback makes it across clone */
    ctx_cloned = secp384k1_context_clone(ctx);
    CHECK(ctx_cloned->hash_ctx.fn_sha384_compression == good_sha384_compression);

    /* 5) A hash operation should invoke the installed callback */
    own_transform_called = 0;
    secp384k1_sha384_initialize(&sha);
    secp384k1_sha384_write(&ctx->hash_ctx, &sha, (const unsigned char*)"a", 1);
    secp384k1_sha384_finalize(&ctx->hash_ctx, &sha, sha_out);
    CHECK(own_transform_called);

    /* 6) Unset sha384 and verify the default one is set again */
    secp384k1_context_set_sha384_compression(ctx, NULL);
    CHECK(ctx->hash_ctx.fn_sha384_compression == secp384k1_sha384_transform);

    secp384k1_context_destroy(ctx);
    secp384k1_context_destroy(ctx_cloned);
}

/* Hashes the first block over and over instead of moving on. */
static void sha384_transform_noadvance(uint64_t *s, const unsigned char *chunk, size_t blocks) {
    size_t i;
    for (i = 0; i < blocks; i++) {
        secp384k1_sha384_transform(s, chunk, 1);
    }
}

/* Drops the last block of a multi-block call. */
static void sha384_transform_short(uint64_t *s, const unsigned char *chunk, size_t blocks) {
    secp384k1_sha384_transform(s, chunk, blocks > 0 ? blocks - 1 : 0);
}

/* Starts from the IV instead of the state it was given. */
static void sha384_transform_ivreset(uint64_t *s, const unsigned char *chunk, size_t blocks) {
    secp384k1_sha384 h;
    secp384k1_sha384_initialize(&h);
    memcpy(s, h.s, sizeof(h.s));
    secp384k1_sha384_transform(s, chunk, blocks);
}

/* Correct only on multiples of four blocks. */
static void sha384_transform_batch4(uint64_t *s, const unsigned char *chunk, size_t blocks) {
    secp384k1_sha384_transform(s, chunk, blocks - (blocks & 3));
}

/* Right digest, one bit off. */
static void sha384_transform_corrupt(uint64_t *s, const unsigned char *chunk, size_t blocks) {
    secp384k1_sha384_transform(s, chunk, blocks);
    s[0] ^= 1;
}

#ifdef UINTPTR_MAX

/* Wrong when input is 128-byte aligned, like a broken SIMD fast path. */
static void sha384_transform_align128_fail(uint64_t *s, const unsigned char *chunk, size_t blocks) {
    int aligned = ((uintptr_t)chunk % 128) == 0;
    secp384k1_sha384_transform(s, chunk, blocks);
    if (aligned) s[0] ^= 1;
}

/* Wrong when input is 64-byte aligned but not 128 */
static void sha384_transform_align64_fail(uint64_t *s, const unsigned char *chunk, size_t blocks) {
    int align64_not128 = (((uintptr_t)chunk % 64) == 0) && (((uintptr_t)chunk % 128) != 0);
    secp384k1_sha384_transform(s, chunk, blocks);
    if (align64_not128) {
        s[0] ^= 1;
    }
}

/* Wrong on any unaligned input. */
static void sha384_transform_unaligned_fail(uint64_t *s, const unsigned char *chunk, size_t blocks) {
    int aligned = ((uintptr_t)chunk % 128) == 0;
    secp384k1_sha384_transform(s, chunk, blocks);
    if (!aligned) s[0] ^= 1;
}

#endif /* UINTPTR_MAX */

static void run_sha384_compression_smoke_test_tests(void) {
    CHECK(secp384k1_sha384_smoke_test(sha384_transform_noadvance) == 0);
    CHECK(secp384k1_sha384_smoke_test(sha384_transform_short) == 0);
    CHECK(secp384k1_sha384_smoke_test(sha384_transform_ivreset) == 0);
    CHECK(secp384k1_sha384_smoke_test(sha384_transform_batch4) == 0);
    CHECK(secp384k1_sha384_smoke_test(sha384_transform_corrupt) == 0);
#ifdef UINTPTR_MAX
    CHECK(secp384k1_sha384_smoke_test(sha384_transform_align128_fail) == 0);
    CHECK(secp384k1_sha384_smoke_test(sha384_transform_align64_fail) == 0);
    CHECK(secp384k1_sha384_smoke_test(sha384_transform_unaligned_fail) == 0);
#endif
    CHECK(secp384k1_sha384_smoke_test(good_sha384_compression) == 1);
}

static void run_sha384_multi_block_compression_tests(void) {
    secp384k1_hash_ctx hash_ctx;
    secp384k1_sha384 sha384_one;
    secp384k1_sha384 sha384_two;
    unsigned char out_one[48], out_two[48];

    hash_ctx.fn_sha384_compression = secp384k1_sha384_transform;

    {   /* 1) Writing one 128-byte full block vs two 64-byte blocks */
        unsigned char data[128];
        unsigned char data64[64];
        size_t i;
        for (i = 0; i < 128; i++) data[i] = (unsigned char)(i ^ 0x5a);

        secp384k1_sha384_initialize(&sha384_one);
        secp384k1_sha384_initialize(&sha384_two);

        secp384k1_sha384_write(&hash_ctx, &sha384_one, data, 128);
        secp384k1_sha384_finalize(&hash_ctx, &sha384_one, out_one);

        memcpy(data64, data, 64);
        secp384k1_sha384_write(&hash_ctx, &sha384_two, data64, 64);
        memcpy(data64, data + 64, 64);
        secp384k1_sha384_write(&hash_ctx, &sha384_two, data64, 64);
        secp384k1_sha384_finalize(&hash_ctx, &sha384_two, out_two);

        CHECK(memcmp(out_one, out_two, 48) == 0);
    }

    {   /* 2) Writing one 160-byte block vs two 80-byte blocks */
        unsigned char data[160];
        unsigned char data80[80];
        size_t i;
        for (i = 0; i < 160; i++) data[i] = (unsigned char)(i + 17);

        secp384k1_sha384_initialize(&sha384_one);
        secp384k1_sha384_initialize(&sha384_two);

        secp384k1_sha384_write(&hash_ctx, &sha384_one, data, 160);
        secp384k1_sha384_finalize(&hash_ctx, &sha384_one, out_one);

        memcpy(data80, data, 80);
        secp384k1_sha384_write(&hash_ctx, &sha384_two, data80, 80);
        memcpy(data80, data + 80, 80);
        secp384k1_sha384_write(&hash_ctx, &sha384_two, data80, 80);
        secp384k1_sha384_finalize(&hash_ctx, &sha384_two, out_two);

        CHECK(memcmp(out_one, out_two, 48) == 0);
    }

    {   /* 3) Writing multiple consecutive full blocks in one write (256 bytes) */
        unsigned char data[256];
        size_t i;
        for (i = 0; i < 256; i++) data[i] = (unsigned char)i;

        secp384k1_sha384_initialize(&sha384_one);
        secp384k1_sha384_initialize(&sha384_two);

        secp384k1_sha384_write(&hash_ctx, &sha384_one, data, 256);
        secp384k1_sha384_finalize(&hash_ctx, &sha384_one, out_one);

        secp384k1_sha384_write(&hash_ctx, &sha384_two, data, 128);
        secp384k1_sha384_write(&hash_ctx, &sha384_two, data + 128, 128);
        secp384k1_sha384_finalize(&hash_ctx, &sha384_two, out_two);

        CHECK(memcmp(out_one, out_two, 48) == 0);
    }

    {   /* 4) Mixed small + large writes in sequence */
        unsigned char data[300];
        size_t i;
        for (i = 0; i < 300; i++) data[i] = (unsigned char)i;

        secp384k1_sha384_initialize(&sha384_one);
        secp384k1_sha384_initialize(&sha384_two);

        secp384k1_sha384_write(&hash_ctx, &sha384_one, data, 300);
        secp384k1_sha384_finalize(&hash_ctx, &sha384_one, out_one);

        secp384k1_sha384_write(&hash_ctx, &sha384_two, data, 20);
        secp384k1_sha384_write(&hash_ctx, &sha384_two, data + 20, 128);
        secp384k1_sha384_write(&hash_ctx, &sha384_two, data + 148, 128);
        secp384k1_sha384_write(&hash_ctx, &sha384_two, data + 276, 24);
        secp384k1_sha384_finalize(&hash_ctx, &sha384_two, out_two);

        CHECK(memcmp(out_one, out_two, 48) == 0);
    }
}

static void run_ctz_tests(void) {
    static const uint32_t b32[] = {1, 0xffffffff, 0x5e56968f, 0xe0d63129};
    static const uint64_t b64[] = {1, 0xffffffffffffffffULL, 0xbcd02462139b3fc3ULL, 0x98b5f80c769693efULL};
    int shift;
    unsigned i;
    for (i = 0; i < ARRAY_SIZE(b32); ++i) {
        for (shift = 0; shift < 32; ++shift) {
            CHECK(secp384k1_ctz32_var_debruijn(b32[i] << shift) == shift);
            CHECK(secp384k1_ctz32_var(b32[i] << shift) == shift);
        }
    }
    for (i = 0; i < ARRAY_SIZE(b64); ++i) {
        for (shift = 0; shift < 64; ++shift) {
            CHECK(secp384k1_ctz64_var_debruijn(b64[i] << shift) == shift);
            CHECK(secp384k1_ctz64_var(b64[i] << shift) == shift);
        }
    }
}

/***** HASH TESTS *****/

static void run_sha384_known_output_tests(void) {
    const secp384k1_hash_ctx *hash_ctx = &CTX->hash_ctx;
    static const char *inputs[] = {
        "", "abc", "message digest", "secure hash algorithm", "SHA384 is considered to be safe",
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        "For this sample, this 127-byte string will be used as input data to exercise the exact two-block padding boundary of SHA-384!!?",
        "This is exactly 128 bytes long, not counting the terminating NUL byte, exercising a full single SHA-384 compression block here!!",
        "aaaaa",
    };
    static const unsigned int repeat[] = {
        1, 1, 1, 1, 1, 1, 1, 1, 1000000/5
    };
    static const unsigned char outputs[][48] = {
        {0x38, 0xb0, 0x60, 0xa7, 0x51, 0xac, 0x96, 0x38, 0x4c, 0xd9, 0x32, 0x7e, 0xb1, 0xb1, 0xe3, 0x6a, 0x21, 0xfd, 0xb7, 0x11, 0x14, 0xbe, 0x07, 0x43, 0x4c, 0x0c, 0xc7, 0xbf, 0x63, 0xf6, 0xe1, 0xda, 0x27, 0x4e, 0xde, 0xbf, 0xe7, 0x6f, 0x65, 0xfb, 0xd5, 0x1a, 0xd2, 0xf1, 0x48, 0x98, 0xb9, 0x5b},
        {0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50, 0x07, 0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed, 0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7},
        {0x47, 0x3e, 0xd3, 0x51, 0x67, 0xec, 0x1f, 0x5d, 0x8e, 0x55, 0x03, 0x68, 0xa3, 0xdb, 0x39, 0xbe, 0x54, 0x63, 0x9f, 0x82, 0x88, 0x68, 0xe9, 0x45, 0x4c, 0x23, 0x9f, 0xc8, 0xb5, 0x2e, 0x3c, 0x61, 0xdb, 0xd0, 0xd8, 0xb4, 0xde, 0x13, 0x90, 0xc2, 0x56, 0xdc, 0xbb, 0x5d, 0x5f, 0xd9, 0x9c, 0xd5},
        {0x7b, 0x6e, 0x57, 0x33, 0x55, 0x66, 0x42, 0x55, 0x57, 0x55, 0x70, 0xbc, 0x47, 0x3f, 0xd4, 0xfc, 0x55, 0x70, 0xaf, 0x9d, 0xaa, 0x38, 0x3e, 0x85, 0xea, 0x5b, 0xd8, 0x35, 0x9f, 0x08, 0xe4, 0x4c, 0x4a, 0x4c, 0x10, 0xba, 0x5a, 0xdb, 0xa0, 0x0d, 0x05, 0x09, 0x0f, 0x71, 0x35, 0x00, 0xba, 0xd3},
        {0xa6, 0xbe, 0x2f, 0x7f, 0xbf, 0xed, 0x8e, 0x1a, 0xff, 0x56, 0xeb, 0xaa, 0xc5, 0x33, 0x88, 0x51, 0xa5, 0xcf, 0xaf, 0x4c, 0x55, 0x74, 0x4f, 0x31, 0x31, 0xfd, 0x9e, 0xbb, 0xfc, 0x17, 0xca, 0xcd, 0x6f, 0x42, 0x7e, 0x06, 0xfa, 0xdc, 0xeb, 0x94, 0xa7, 0x48, 0x47, 0x83, 0xd2, 0x89, 0x84, 0x58},
        {0x09, 0x33, 0x0c, 0x33, 0xf7, 0x11, 0x47, 0xe8, 0x3d, 0x19, 0x2f, 0xc7, 0x82, 0xcd, 0x1b, 0x47, 0x53, 0x11, 0x1b, 0x17, 0x3b, 0x3b, 0x05, 0xd2, 0x2f, 0xa0, 0x80, 0x86, 0xe3, 0xb0, 0xf7, 0x12, 0xfc, 0xc7, 0xc7, 0x1a, 0x55, 0x7e, 0x2d, 0xb9, 0x66, 0xc3, 0xe9, 0xfa, 0x91, 0x74, 0x60, 0x39},
        {0xd4, 0x81, 0x75, 0x4d, 0xf0, 0x47, 0xcf, 0xc5, 0xf4, 0x45, 0xf8, 0x5c, 0xa7, 0xf5, 0x9b, 0x45, 0x19, 0x2d, 0x90, 0xe4, 0x21, 0xb7, 0x63, 0xef, 0x70, 0xed, 0x58, 0x00, 0xba, 0xc6, 0x29, 0xd4, 0x3f, 0x77, 0xfa, 0x14, 0x35, 0x26, 0x08, 0x1d, 0xc8, 0xb2, 0x54, 0x0a, 0x97, 0x69, 0x8b, 0xe6},
        {0xe3, 0x8c, 0xf3, 0x9f, 0xf2, 0x4e, 0x22, 0x2d, 0x65, 0x72, 0x16, 0x16, 0x38, 0x97, 0x06, 0x28, 0xdf, 0x5b, 0xea, 0xd5, 0xb6, 0x75, 0xbb, 0x99, 0x93, 0x51, 0xbf, 0x1e, 0x17, 0x24, 0x49, 0xe7, 0xbb, 0x04, 0x93, 0xa8, 0xa4, 0xb2, 0x0d, 0x46, 0xb7, 0x32, 0x90, 0x54, 0x78, 0x41, 0x6f, 0xa9},
        {0x9d, 0x0e, 0x18, 0x09, 0x71, 0x64, 0x74, 0xcb, 0x08, 0x6e, 0x83, 0x4e, 0x31, 0x0a, 0x4a, 0x1c, 0xed, 0x14, 0x9e, 0x9c, 0x00, 0xf2, 0x48, 0x52, 0x79, 0x72, 0xce, 0xc5, 0x70, 0x4c, 0x2a, 0x5b, 0x07, 0xb8, 0xb3, 0xdc, 0x38, 0xec, 0xc4, 0xeb, 0xae, 0x97, 0xdd, 0xd8, 0x7f, 0x3d, 0x89, 0x85}
    };
    unsigned int i, ninputs;

    /* Skip last input vector for low iteration counts */
    ninputs = ARRAY_SIZE(inputs) - 1;
    CONDITIONAL_TEST(16, "run_sha384_known_output_tests 1000000") ninputs++;

    for (i = 0; i < ninputs; i++) {
        unsigned char out[48];
        secp384k1_sha384 hasher;
        unsigned int j;
        j = repeat[i];
        secp384k1_sha384_initialize(&hasher);
        while (j > 0) {
            secp384k1_sha384_write(hash_ctx, &hasher, (const unsigned char*)(inputs[i]), strlen(inputs[i]));
            j--;
        }
        secp384k1_sha384_finalize(hash_ctx, &hasher, out);
        CHECK(memcmp(out, outputs[i], 48) == 0);
        if (strlen(inputs[i]) > 0) {
            int split = testrand_int(strlen(inputs[i]));
            secp384k1_sha384_initialize(&hasher);
            j = repeat[i];
            while (j > 0) {
                secp384k1_sha384_write(hash_ctx, &hasher, (const unsigned char*)(inputs[i]), split);
                secp384k1_sha384_write(hash_ctx, &hasher, (const unsigned char*)(inputs[i] + split), strlen(inputs[i]) - split);
                j--;
            }
            secp384k1_sha384_finalize(hash_ctx, &hasher, out);
            CHECK(memcmp(out, outputs[i], 48) == 0);
        }
    }
}

/* SHA-384 counter tests across 2^20..2^34 and 2^60..2^63 byte boundaries
 * (exercising both 32-bit boundaries and the 128-bit bit-length split at 2^61 bytes). */
static void run_sha384_counter_tests(void) {
    static const char *input = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoabcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno";
    static const secp384k1_sha384 midstates[] = {
        {{0x099b0c558d4cf8f8ULL, 0x121c1828d41ed038ULL, 0x110d31966401b001ULL, 0xab949b654054b20fULL, 0xdb7eb9dcaccafccdULL, 0xe1780639b1c8d0dcULL, 0x67056ccf99a0ac3fULL, 0x656867a0ca914e5eULL},
         {0x00}, 0xfff80ULL},
        {{0xee1b3efb13081a04ULL, 0x312b605f4a0f8037ULL, 0xa0fa47a5e755d854ULL, 0x3894313dd66d8579ULL, 0xdd61ddd5b367368fULL, 0x2c86208f5691a65cULL, 0x1cdaa019e257a2caULL, 0x43558821eb5860f3ULL},
         {0x00}, 0x1fff80ULL},
        {{0x28170a3efaad94a5ULL, 0x5c9e2ee98a5855b6ULL, 0xbe3a002d14a0d1e1ULL, 0xfdc576814ed0938aULL, 0x34cc5ba3e916583bULL, 0x3799bba9a97621c1ULL, 0xf2060d1b224b3afeULL, 0x3c2de601dd79be01ULL},
         {0x00}, 0x3fff80ULL},
        {{0x5fcfdc344c2cf9e0ULL, 0x8c1221a7eaa23e0bULL, 0xaf65f07bf92946ffULL, 0x3c4dbf5d35cad39dULL, 0xfb9530145f2bfee5ULL, 0xed4fdb35dab8710dULL, 0x18d2e4b1a78e0102ULL, 0x76b552532229604cULL},
         {0x00}, 0x7fff80ULL},
        {{0xbcdf292e31848b93ULL, 0x8e2300d66ae8666cULL, 0x1cc5022f8fc4f616ULL, 0x03bd61dbafda48abULL, 0xf1ff7f1a2ff36e26ULL, 0x7867265d4abb63a2ULL, 0xfe251232bc14e791ULL, 0x14a314ff0eafea9fULL},
         {0x00}, 0xffff80ULL},
        {{0x1db2469b27ccdb39ULL, 0x5b470726ee979a01ULL, 0xa59cfa8f099d337dULL, 0xdb00e75b93c5924aULL, 0x9895a15c4fc57625ULL, 0x16641f002961a210ULL, 0x5589896e7eb794e1ULL, 0x84ad4f3ed53bb234ULL},
         {0x00}, 0x1ffff80ULL},
        {{0x0da76f0d79c35320ULL, 0x28fa092de1ed3d1cULL, 0x898d28df7f649c4cULL, 0xb82ad9c3fe38325eULL, 0xf402f882edcec8f8ULL, 0x451cc72e084fa94dULL, 0xc953b2a50a55445fULL, 0xe029091080d8fb80ULL},
         {0x00}, 0x3ffff80ULL},
        {{0xb248b194b414db38ULL, 0x09a3ebfa176d64ccULL, 0xcb7c5dc68321d2acULL, 0x6a3331079b63480cULL, 0xfd1c8c2bfefb5070ULL, 0x8f82029b6bf6718eULL, 0x43a38a9c7e026388ULL, 0x0f637c867d03cef8ULL},
         {0x00}, 0x7ffff80ULL},
        {{0xcb454e7d0f290065ULL, 0x721fb83682790d5bULL, 0x227822329be0c89aULL, 0xce1a2cdf1aac77f2ULL, 0x9edc1e5fa4d267bcULL, 0xb1e5b925d7381168ULL, 0x6c967e7280c3ffe4ULL, 0xb1a18c0bb65d35e4ULL},
         {0x00}, 0xfffff80ULL},
        {{0x537d464feb3a3f06ULL, 0x5753238e4a212a54ULL, 0x0ce9253a4d91ff43ULL, 0x3951865dda13b7eeULL, 0x5c43f6668b50e63eULL, 0x6e510a4061db8d35ULL, 0x6bbdf07eff0f1843ULL, 0xe47e34f170f7bb53ULL},
         {0x00}, 0x1fffff80ULL},
        {{0x883f761795e87803ULL, 0x457e5a736060a90fULL, 0x4947eb066c505673ULL, 0x3004c393035b84a8ULL, 0xb0808af64c319defULL, 0xd62b8af0d0e0cbf1ULL, 0x6e97990f0d040504ULL, 0xc71a0b9a88448787ULL},
         {0x00}, 0x3fffff80ULL},
        {{0xe811cbf43cb2779fULL, 0xf893c8020ee28190ULL, 0xb8ea33ef469335ecULL, 0x4af82f9eb262e8f7ULL, 0xb15633a57fa93862ULL, 0x594252818ece45f5ULL, 0x7447a872812c8ab5ULL, 0xd31bf48484f14721ULL},
         {0x00}, 0x7fffff80ULL},
        {{0x7dda8a90b4322a02ULL, 0xed60f2140a1fcb1fULL, 0x364a9273565ae12fULL, 0xea030c64d6b4a048ULL, 0xa0721b3e254e63f6ULL, 0x8716cb8c21d5c423ULL, 0xc444249568ac51f7ULL, 0x555466fafc657552ULL},
         {0x00}, 0xffffff80ULL},
        {{0x716678c9c7c5ec23ULL, 0x9754d5730d2e5297ULL, 0x4592f7d27f4c4a62ULL, 0xd80467d6ed956b05ULL, 0x5d65e239923761d1ULL, 0x456aa1369e354c6eULL, 0xeaea15132cb1111fULL, 0x90d8dc0352878512ULL},
         {0x00}, 0x1ffffff80ULL},
        {{0x9faaee072a5320eeULL, 0x33cf6234381c96d1ULL, 0xbd2de564cc697758ULL, 0x38490084b927d3feULL, 0x1ddb65fe5a8f6cb9ULL, 0x8ad67a7125d7b6f0ULL, 0x52f3a40dcd5c2bc9ULL, 0x39594642a180f318ULL},
         {0x00}, 0x3ffffff80ULL},
        {{0x2625a0a5fe0abfb1ULL, 0xef7139942a1c233fULL, 0x2f26b73553079045ULL, 0x076d2fade2dbba7dULL, 0xe6c5bf6d98230260ULL, 0x565ed177d1ca08a1ULL, 0x997de2ea05b4bb90ULL, 0x121b715fba7c2a26ULL},
         {0x00}, 0xfffffffffffff80ULL},
        {{0x01b2926580fcacaaULL, 0x9f314ff60c820df1ULL, 0x15f49e83252f7349ULL, 0x0940d044774a285fULL, 0xd7048817c4a7c931ULL, 0xf18c1d7f53bfc553ULL, 0x113ac47aef0358e6ULL, 0xefff8feda4703207ULL},
         {0x00}, 0x1fffffffffffff80ULL},
        {{0x9f27baaf740494e2ULL, 0xf9b0b2550b10a1d9ULL, 0x78b6936936a22cceULL, 0x5c7a3d947605a10fULL, 0x92a91a2c175f1093ULL, 0x8598e94b8190790fULL, 0x45ad2d28b454c37cULL, 0x72fbb302797e9d2aULL},
         {0x00}, 0x3fffffffffffff80ULL},
        {{0xf2a23f16dfcb7c98ULL, 0x7b4ff89a2af0337eULL, 0x1184083fc3721a5fULL, 0xce08dea1b42e71e1ULL, 0x548c849814778f5aULL, 0xc690f29e646abff2ULL, 0x95e4e99904a53b75ULL, 0x8aa79ce9d1841f55ULL},
         {0x00}, 0x7fffffffffffff80ULL}
    };
    static const unsigned char outputs[][48] = {
        {0x9a, 0xc9, 0xf6, 0x20, 0x95, 0x93, 0x07, 0x52, 0x4c, 0x2d, 0x58, 0x0d, 0x30, 0x78, 0x89, 0xee, 0x46, 0x56, 0xf5, 0xc9, 0x48, 0xaf, 0x41, 0x0c, 0xe2, 0x08, 0xe4, 0xce, 0x75, 0xdd, 0x73, 0x6d, 0xcb, 0xee, 0x7f, 0x8d, 0x35, 0x99, 0xc0, 0xde, 0x2a, 0x7e, 0x92, 0x1b, 0xd8, 0x23, 0x4c, 0x5b},
        {0xdf, 0xef, 0x7b, 0x3a, 0xdc, 0x64, 0x29, 0xe1, 0x16, 0x9a, 0xde, 0xc8, 0x59, 0x07, 0x4a, 0xff, 0x7c, 0x9c, 0x78, 0xda, 0xf2, 0xb8, 0xc7, 0x88, 0xf8, 0x7a, 0xd0, 0x34, 0xd6, 0xab, 0x58, 0x85, 0x6a, 0xb3, 0xac, 0xde, 0xb5, 0x83, 0x8b, 0x6f, 0x19, 0x27, 0x8c, 0xf0, 0x25, 0x7c, 0x98, 0x00},
        {0x8d, 0x56, 0x57, 0x49, 0x1f, 0x01, 0x52, 0xc8, 0xb9, 0x5d, 0xa6, 0x06, 0x51, 0x3e, 0xea, 0x43, 0xd3, 0xc5, 0x9b, 0x18, 0x95, 0xe1, 0x33, 0x23, 0xff, 0x93, 0xcd, 0xb5, 0xd1, 0xb4, 0x9c, 0x9b, 0xf1, 0xf7, 0x0d, 0x5d, 0x37, 0x7d, 0x35, 0xb8, 0x5a, 0x7f, 0xe5, 0xb9, 0x85, 0x12, 0x8b, 0xa5},
        {0xed, 0xbb, 0xdd, 0x3c, 0xa5, 0xc0, 0x31, 0xe1, 0xaa, 0x50, 0x60, 0x17, 0x1c, 0xd9, 0xf1, 0x35, 0x95, 0x0e, 0x6d, 0x5b, 0xe6, 0x4f, 0x06, 0x17, 0xc7, 0xd3, 0x12, 0x4b, 0x42, 0x6a, 0xe2, 0x84, 0xa1, 0xca, 0xb1, 0x65, 0xa7, 0x63, 0xba, 0x31, 0x6c, 0x46, 0x7d, 0xde, 0x88, 0x94, 0x6c, 0xc5},
        {0xb9, 0x6d, 0xe7, 0x8b, 0x0e, 0x2b, 0xd6, 0xd8, 0xce, 0xbc, 0x81, 0xd6, 0x20, 0x9a, 0xa0, 0x00, 0x32, 0xec, 0xb2, 0x5a, 0x30, 0xe6, 0x20, 0x94, 0xde, 0x7e, 0xdf, 0x70, 0x42, 0xba, 0x38, 0x1b, 0x15, 0xa8, 0x23, 0x67, 0x23, 0x65, 0x0a, 0xe6, 0xad, 0xa1, 0xd9, 0x79, 0x43, 0x4c, 0x59, 0x59},
        {0x55, 0x94, 0x3d, 0x70, 0xe2, 0x41, 0x52, 0xbd, 0x7c, 0x04, 0xbf, 0x79, 0x42, 0xe4, 0x11, 0xcc, 0xf2, 0xd8, 0xbe, 0x23, 0x77, 0xb8, 0x81, 0x1a, 0x0b, 0xbe, 0x36, 0xd0, 0xbb, 0x81, 0x67, 0xd9, 0xb7, 0x2b, 0xf5, 0xf2, 0x6a, 0x07, 0xc0, 0xf7, 0x9a, 0x49, 0x71, 0xd8, 0xcb, 0x57, 0xc4, 0xbd},
        {0x83, 0xe8, 0x94, 0x8a, 0x98, 0xdb, 0x53, 0x60, 0x72, 0xa7, 0x83, 0x45, 0x59, 0xe1, 0x01, 0x95, 0x2b, 0x99, 0x8b, 0x46, 0x69, 0x61, 0x15, 0x1d, 0xc1, 0xfa, 0xd9, 0x50, 0xf0, 0x70, 0x65, 0xe8, 0x57, 0xdb, 0xe2, 0x33, 0x19, 0x20, 0x61, 0x77, 0x6b, 0x86, 0xe4, 0xa0, 0x35, 0xc6, 0xae, 0x28},
        {0xef, 0x32, 0xa9, 0x8d, 0xc7, 0x51, 0xf4, 0x51, 0x1d, 0x36, 0x4f, 0xd5, 0xe7, 0x33, 0xe2, 0xc5, 0x22, 0x9b, 0x61, 0x38, 0xde, 0xf7, 0x38, 0xef, 0xd7, 0xc0, 0x03, 0xc6, 0x13, 0xa2, 0x18, 0x88, 0x25, 0x43, 0xb4, 0xfd, 0xfb, 0xc9, 0xca, 0xf0, 0x54, 0x1c, 0x12, 0xab, 0x5a, 0x87, 0x18, 0x8f},
        {0x5f, 0x2e, 0x8e, 0x57, 0x7a, 0xe5, 0x6f, 0x9b, 0x6c, 0x12, 0x9d, 0xe0, 0xaa, 0x89, 0xfa, 0x5a, 0x1c, 0x76, 0xa7, 0xa8, 0xcc, 0xb0, 0x51, 0xe0, 0x65, 0x29, 0xbc, 0xc6, 0x2b, 0xe0, 0x65, 0xbd, 0xa8, 0xd0, 0xcf, 0x3f, 0xed, 0xbd, 0x9b, 0xe4, 0xa7, 0xac, 0x2d, 0x4b, 0x1d, 0x55, 0xa3, 0x35},
        {0xa3, 0x3b, 0xbb, 0x31, 0xce, 0xa8, 0xb6, 0xfd, 0x83, 0xbd, 0x54, 0xb3, 0x7f, 0x38, 0xd4, 0x63, 0x5b, 0xe7, 0x13, 0x58, 0xed, 0xa1, 0xf3, 0xd7, 0x81, 0x5d, 0xa0, 0x5d, 0x37, 0x49, 0x00, 0xd7, 0x58, 0xe9, 0xba, 0xf6, 0x05, 0x6d, 0x93, 0x12, 0x64, 0x75, 0xfa, 0xb8, 0xdb, 0x03, 0xbc, 0x9a},
        {0x09, 0x17, 0xee, 0xac, 0x31, 0xdd, 0x52, 0x96, 0x5a, 0xed, 0xa9, 0xe3, 0x1c, 0x5c, 0x67, 0x08, 0x4c, 0xdb, 0x66, 0x78, 0x1a, 0x79, 0xc1, 0x1d, 0xd3, 0x1d, 0xda, 0xd7, 0x50, 0x0a, 0xb4, 0x82, 0x4c, 0x24, 0xc4, 0xe2, 0xcc, 0x0d, 0x25, 0xdc, 0x12, 0x38, 0x24, 0xc6, 0x3b, 0x48, 0x9b, 0x8d},
        {0x19, 0x19, 0xf6, 0x80, 0x37, 0x02, 0x35, 0xe8, 0x81, 0x92, 0xfc, 0x27, 0x0f, 0x6c, 0x65, 0x39, 0xc9, 0x81, 0xca, 0xc8, 0xa7, 0x9e, 0xee, 0x1b, 0x78, 0xeb, 0xdf, 0x90, 0x33, 0x9a, 0xbf, 0x41, 0x90, 0x90, 0x03, 0xac, 0xe8, 0x56, 0x9b, 0x7f, 0x2f, 0x08, 0xef, 0x55, 0x14, 0xb1, 0xcc, 0x1a},
        {0x7c, 0x1b, 0x93, 0xdd, 0x01, 0x1c, 0xc7, 0x92, 0x65, 0x33, 0x09, 0x2b, 0x6e, 0xad, 0x80, 0x04, 0x58, 0xf2, 0x31, 0xd1, 0xd3, 0xd7, 0x00, 0x80, 0x06, 0xe4, 0xaf, 0xb9, 0x73, 0x70, 0x7d, 0x5c, 0xd8, 0x0c, 0x4c, 0x1b, 0x8f, 0x75, 0x21, 0x8e, 0xfb, 0x92, 0x1d, 0x39, 0x99, 0x2a, 0x0d, 0x26},
        {0x7f, 0x78, 0x89, 0xcc, 0x06, 0xaf, 0x2c, 0x2c, 0x34, 0x7b, 0x34, 0x25, 0x56, 0x40, 0x2e, 0x78, 0xb7, 0x79, 0x59, 0xff, 0x95, 0xab, 0x9b, 0x56, 0x93, 0xf5, 0x2c, 0x4d, 0x97, 0x08, 0x77, 0xd7, 0x84, 0xee, 0xbe, 0xda, 0x29, 0xd3, 0xe0, 0x57, 0xe7, 0x72, 0xd5, 0x48, 0x94, 0x7a, 0xbb, 0x26},
        {0xe5, 0x6e, 0x96, 0xc7, 0x44, 0xe2, 0x3a, 0x03, 0x42, 0x4d, 0x50, 0xe4, 0x50, 0x84, 0x39, 0x4c, 0xa0, 0x35, 0x8b, 0x81, 0xcb, 0xd5, 0x79, 0xfb, 0x33, 0x2a, 0x9a, 0x8a, 0x90, 0xc5, 0xbd, 0x1d, 0x7e, 0x30, 0xf8, 0xb7, 0xe7, 0x10, 0x04, 0x53, 0x55, 0x20, 0x09, 0x33, 0x83, 0x0c, 0xe8, 0xa8},
        {0x51, 0xe3, 0xf1, 0xb8, 0x9c, 0xc5, 0x68, 0xc3, 0x68, 0xd6, 0x8b, 0x41, 0xc5, 0x09, 0x09, 0xe4, 0x88, 0x86, 0x45, 0xda, 0x46, 0xc8, 0x7c, 0x0f, 0xf8, 0xea, 0x37, 0x0a, 0xc6, 0x5d, 0x5a, 0x4d, 0xd3, 0xf5, 0xab, 0x0e, 0xe9, 0x16, 0x07, 0x1f, 0xc2, 0x28, 0x36, 0xb4, 0xac, 0x41, 0x02, 0xba},
        {0x18, 0x51, 0xc3, 0x21, 0xa3, 0x1e, 0x17, 0x51, 0x11, 0xbb, 0x16, 0x16, 0x81, 0x1f, 0xcb, 0x2a, 0x4b, 0xea, 0x26, 0x77, 0x3f, 0x6d, 0x57, 0x04, 0x90, 0xf6, 0x47, 0x1c, 0xfe, 0xb8, 0x8f, 0x3a, 0x2f, 0x7c, 0x7c, 0x58, 0x7e, 0xe3, 0xa1, 0x8b, 0x58, 0x18, 0xa6, 0x55, 0x2f, 0x70, 0xf7, 0x51},
        {0x7b, 0x0f, 0xfe, 0xe9, 0x69, 0xe0, 0xed, 0xd6, 0x4a, 0x8f, 0x06, 0x30, 0x58, 0xf1, 0x04, 0x16, 0x5b, 0x91, 0x3c, 0xff, 0x71, 0x08, 0x81, 0x89, 0x2e, 0xd4, 0xeb, 0x9c, 0x77, 0xa5, 0xe6, 0x60, 0x14, 0x55, 0x29, 0x1a, 0x1d, 0xed, 0x22, 0x6f, 0x15, 0x63, 0x81, 0xae, 0x4c, 0x3b, 0xfc, 0x53},
        {0xda, 0x7b, 0x48, 0xe0, 0x64, 0x82, 0x62, 0xea, 0x7f, 0x34, 0xa0, 0xbb, 0x09, 0x12, 0x82, 0xd7, 0xfb, 0x71, 0x8d, 0x07, 0x9d, 0xaf, 0xd4, 0xff, 0xa6, 0x7f, 0x87, 0x1f, 0xce, 0x5b, 0x7b, 0xf4, 0xfd, 0x94, 0x20, 0x9f, 0xd8, 0x1b, 0xde, 0x21, 0xa3, 0x38, 0xa1, 0x1c, 0xfc, 0x73, 0xa3, 0x88}
    };
    const secp384k1_hash_ctx *hash_ctx = &CTX->hash_ctx;
    unsigned int i;
    for (i = 0; i < ARRAY_SIZE(midstates); i++) {
        unsigned char out[48];
        secp384k1_sha384 hasher = midstates[i];
        secp384k1_sha384_write(hash_ctx, &hasher, (const unsigned char*)input, strlen(input));
        secp384k1_sha384_finalize(hash_ctx, &hasher, out);
        CHECK(memcmp(out, outputs[i], 48) == 0);
    }
}

/* Tests for the equality of two sha384 structs (including buffered prefix bytes). */
static void test_sha384_eq(const secp384k1_sha384 *sha1, const secp384k1_sha384 *sha2) {
    size_t bufsize = sha1->bytes & 0x7F;
    CHECK(sha1->bytes == sha2->bytes);
    CHECK(memcmp(sha1->s, sha2->s, sizeof(sha1->s)) == 0);
    CHECK(memcmp(sha1->buf, sha2->buf, bufsize) == 0);
}

/* Convenience function for verifying a precomputed tagged SHA-384 state/prefix96. */
static void test_sha384_tag_midstate(const secp384k1_hash_ctx *hash_ctx, secp384k1_sha384 *sha_tagged, const unsigned char *tag, size_t taglen) {
    secp384k1_sha384 sha;
    secp384k1_sha384_initialize_tagged(hash_ctx, &sha, tag, taglen);
    test_sha384_eq(&sha, sha_tagged);
}

/* RFC 4231 HMAC-SHA-384 test vectors (including 131-byte keys > 128-byte SHA-384 block size). */
static void run_hmac_sha384_tests(void) {
    static const char *keys[6] = {
        "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b",
        "\x4a\x65\x66\x65",
        "\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa",
        "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19",
        "\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa",
        "\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa"
    };
    static const char *inputs[6] = {
        "\x48\x69\x20\x54\x68\x65\x72\x65",
        "\x77\x68\x61\x74\x20\x64\x6f\x20\x79\x61\x20\x77\x61\x6e\x74\x20\x66\x6f\x72\x20\x6e\x6f\x74\x68\x69\x6e\x67\x3f",
        "\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd",
        "\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd\xcd",
        "\x54\x65\x73\x74\x20\x55\x73\x69\x6e\x67\x20\x4c\x61\x72\x67\x65\x72\x20\x54\x68\x61\x6e\x20\x42\x6c\x6f\x63\x6b\x2d\x53\x69\x7a\x65\x20\x4b\x65\x79\x20\x2d\x20\x48\x61\x73\x68\x20\x4b\x65\x79\x20\x46\x69\x72\x73\x74",
        "\x54\x68\x69\x73\x20\x69\x73\x20\x61\x20\x74\x65\x73\x74\x20\x75\x73\x69\x6e\x67\x20\x61\x20\x6c\x61\x72\x67\x65\x72\x20\x74\x68\x61\x6e\x20\x62\x6c\x6f\x63\x6b\x2d\x73\x69\x7a\x65\x20\x6b\x65\x79\x20\x61\x6e\x64\x20\x61\x20\x6c\x61\x72\x67\x65\x72\x20\x74\x68\x61\x6e\x20\x62\x6c\x6f\x63\x6b\x2d\x73\x69\x7a\x65\x20\x64\x61\x74\x61\x2e\x20\x54\x68\x65\x20\x6b\x65\x79\x20\x6e\x65\x65\x64\x73\x20\x74\x6f\x20\x62\x65\x20\x68\x61\x73\x68\x65\x64\x20\x62\x65\x66\x6f\x72\x65\x20\x62\x65\x69\x6e\x67\x20\x75\x73\x65\x64\x20\x62\x79\x20\x74\x68\x65\x20\x48\x4d\x41\x43\x20\x61\x6c\x67\x6f\x72\x69\x74\x68\x6d\x2e"
    };
    static const unsigned char outputs[6][48] = {
        {0xaf, 0xd0, 0x39, 0x44, 0xd8, 0x48, 0x95, 0x62, 0x6b, 0x08, 0x25, 0xf4, 0xab, 0x46, 0x90, 0x7f, 0x15, 0xf9, 0xda, 0xdb, 0xe4, 0x10, 0x1e, 0xc6, 0x82, 0xaa, 0x03, 0x4c, 0x7c, 0xeb, 0xc5, 0x9c, 0xfa, 0xea, 0x9e, 0xa9, 0x07, 0x6e, 0xde, 0x7f, 0x4a, 0xf1, 0x52, 0xe8, 0xb2, 0xfa, 0x9c, 0xb6},
        {0xaf, 0x45, 0xd2, 0xe3, 0x76, 0x48, 0x40, 0x31, 0x61, 0x7f, 0x78, 0xd2, 0xb5, 0x8a, 0x6b, 0x1b, 0x9c, 0x7e, 0xf4, 0x64, 0xf5, 0xa0, 0x1b, 0x47, 0xe4, 0x2e, 0xc3, 0x73, 0x63, 0x22, 0x44, 0x5e, 0x8e, 0x22, 0x40, 0xca, 0x5e, 0x69, 0xe2, 0xc7, 0x8b, 0x32, 0x39, 0xec, 0xfa, 0xb2, 0x16, 0x49},
        {0x88, 0x06, 0x26, 0x08, 0xd3, 0xe6, 0xad, 0x8a, 0x0a, 0xa2, 0xac, 0xe0, 0x14, 0xc8, 0xa8, 0x6f, 0x0a, 0xa6, 0x35, 0xd9, 0x47, 0xac, 0x9f, 0xeb, 0xe8, 0x3e, 0xf4, 0xe5, 0x59, 0x66, 0x14, 0x4b, 0x2a, 0x5a, 0xb3, 0x9d, 0xc1, 0x38, 0x14, 0xb9, 0x4e, 0x3a, 0xb6, 0xe1, 0x01, 0xa3, 0x4f, 0x27},
        {0x3e, 0x8a, 0x69, 0xb7, 0x78, 0x3c, 0x25, 0x85, 0x19, 0x33, 0xab, 0x62, 0x90, 0xaf, 0x6c, 0xa7, 0x7a, 0x99, 0x81, 0x48, 0x08, 0x50, 0x00, 0x9c, 0xc5, 0x57, 0x7c, 0x6e, 0x1f, 0x57, 0x3b, 0x4e, 0x68, 0x01, 0xdd, 0x23, 0xc4, 0xa7, 0xd6, 0x79, 0xcc, 0xf8, 0xa3, 0x86, 0xc6, 0x74, 0xcf, 0xfb},
        {0x4e, 0xce, 0x08, 0x44, 0x85, 0x81, 0x3e, 0x90, 0x88, 0xd2, 0xc6, 0x3a, 0x04, 0x1b, 0xc5, 0xb4, 0x4f, 0x9e, 0xf1, 0x01, 0x2a, 0x2b, 0x58, 0x8f, 0x3c, 0xd1, 0x1f, 0x05, 0x03, 0x3a, 0xc4, 0xc6, 0x0c, 0x2e, 0xf6, 0xab, 0x40, 0x30, 0xfe, 0x82, 0x96, 0x24, 0x8d, 0xf1, 0x63, 0xf4, 0x49, 0x52},
        {0x66, 0x17, 0x17, 0x8e, 0x94, 0x1f, 0x02, 0x0d, 0x35, 0x1e, 0x2f, 0x25, 0x4e, 0x8f, 0xd3, 0x2c, 0x60, 0x24, 0x20, 0xfe, 0xb0, 0xb8, 0xfb, 0x9a, 0xdc, 0xce, 0xbb, 0x82, 0x46, 0x1e, 0x99, 0xc5, 0xa6, 0x78, 0xcc, 0x31, 0xe7, 0x99, 0x17, 0x6d, 0x38, 0x60, 0xe6, 0x11, 0x0c, 0x46, 0x52, 0x3e}
    };
    int i;
    const secp384k1_hash_ctx *hash_ctx = &CTX->hash_ctx;
    for (i = 0; i < 6; i++) {
        secp384k1_hmac_sha384 hasher;
        unsigned char out[48];
        secp384k1_hmac_sha384_initialize(hash_ctx, &hasher, (const unsigned char*)(keys[i]), strlen(keys[i]));
        secp384k1_hmac_sha384_write(hash_ctx, &hasher, (const unsigned char*)(inputs[i]), strlen(inputs[i]));
        secp384k1_hmac_sha384_finalize(hash_ctx, &hasher, out);
        CHECK(memcmp(out, outputs[i], 48) == 0);
        if (strlen(inputs[i]) > 0) {
            int split = testrand_int(strlen(inputs[i]));
            secp384k1_hmac_sha384_initialize(hash_ctx, &hasher, (const unsigned char*)(keys[i]), strlen(keys[i]));
            secp384k1_hmac_sha384_write(hash_ctx, &hasher, (const unsigned char*)(inputs[i]), split);
            secp384k1_hmac_sha384_write(hash_ctx, &hasher, (const unsigned char*)(inputs[i] + split), strlen(inputs[i]) - split);
            secp384k1_hmac_sha384_finalize(hash_ctx, &hasher, out);
            CHECK(memcmp(out, outputs[i], 48) == 0);
        }
    }
}

static void run_rfc6979_hmac_sha384_tests(void) {
    static const unsigned char key1[97] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x00, 0x76, 0x84, 0x12, 0x32, 0x0f, 0x7b, 0x0a, 0xa5, 0x81, 0x2f, 0xce, 0x42, 0x8d, 0xc4, 0x70, 0x6b, 0x3c, 0xae, 0x50, 0xe0, 0x2a, 0x64, 0xca, 0xa1, 0x6a, 0x78, 0x22, 0x49, 0xbf, 0xe8, 0xef, 0xc4, 0xb7, 0xef, 0x1c, 0xcb, 0x12, 0x62, 0x55, 0xd1, 0x96, 0x04, 0x7d, 0xfe, 0xdf, 0x17, 0xa0, 0xa9, 0x00};
    static const unsigned char out1[3][48] = {
        {0xd6, 0x76, 0xb6, 0xe5, 0x1e, 0xbf, 0xe5, 0xb0, 0x02, 0x2e, 0x7a, 0xa5, 0x47, 0x42, 0x6b, 0x03, 0x23, 0x92, 0xa5, 0x73, 0xab, 0x1b, 0x24, 0x2a, 0xd3, 0x87, 0x91, 0x37, 0xf8, 0xce, 0xf6, 0xbb, 0x83, 0xf1, 0x77, 0xc8, 0x2c, 0x6b, 0x61, 0xf4, 0x1e, 0x93, 0xe7, 0x9e, 0xc8, 0x84, 0xb1, 0x69},
        {0xac, 0x89, 0x08, 0x58, 0x22, 0xc6, 0x9f, 0x36, 0xeb, 0xb8, 0xd7, 0x18, 0x98, 0xe8, 0x13, 0x78, 0x8f, 0x3d, 0xd5, 0xfd, 0x7b, 0x50, 0x2d, 0x23, 0x1f, 0xf4, 0xd5, 0x6d, 0x03, 0x91, 0xa5, 0xb3, 0xa0, 0x4b, 0x35, 0x29, 0xd2, 0x34, 0x15, 0xdd, 0xfc, 0x3e, 0x94, 0x8e, 0x6c, 0x7c, 0xb0, 0xda},
        {0x71, 0x32, 0x3e, 0x8b, 0x24, 0x7e, 0x9b, 0x64, 0xd9, 0x6c, 0x8d, 0x8f, 0xc5, 0xc2, 0xee, 0x31, 0xf2, 0x30, 0x8a, 0x62, 0xc0, 0x10, 0xc0, 0x28, 0xda, 0x9c, 0xcc, 0x11, 0xb2, 0x26, 0x5a, 0xc6, 0x73, 0xec, 0x0c, 0x4a, 0xc9, 0x84, 0x12, 0x2e, 0x12, 0xb1, 0x78, 0xcc, 0xcf, 0x2a, 0xbd, 0x5e}
    };

    static const unsigned char key2[96] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x38, 0xb0, 0x60, 0xa7, 0x51, 0xac, 0x96, 0x38, 0x4c, 0xd9, 0x32, 0x7e, 0xb1, 0xb1, 0xe3, 0x6a, 0x21, 0xfd, 0xb7, 0x11, 0x14, 0xbe, 0x07, 0x43, 0x4c, 0x0c, 0xc7, 0xbf, 0x63, 0xf6, 0xe1, 0xda, 0x27, 0x4e, 0xde, 0xbf, 0xe7, 0x6f, 0x65, 0xfb, 0xd5, 0x1a, 0xd2, 0xf1, 0x48, 0x98, 0xb9, 0x5b};
    static const unsigned char out2[3][48] = {
        {0xab, 0x86, 0x77, 0x1c, 0x1e, 0x7a, 0x6d, 0xce, 0x55, 0x53, 0x5b, 0x97, 0xd7, 0xdb, 0xce, 0xd6, 0x86, 0x15, 0x71, 0xbd, 0x34, 0x97, 0x4a, 0x75, 0x57, 0xba, 0x3f, 0x59, 0xd1, 0x60, 0x61, 0x53, 0x56, 0xd0, 0x48, 0x3e, 0x84, 0xa3, 0xff, 0x98, 0x47, 0x29, 0x95, 0x45, 0x97, 0x79, 0x8c, 0x4a},
        {0x0b, 0x9d, 0xe4, 0x72, 0x9e, 0x44, 0x33, 0x40, 0xc1, 0x38, 0x62, 0x88, 0x48, 0xff, 0x7e, 0x2a, 0xfd, 0x7f, 0x4f, 0xfc, 0xf5, 0x52, 0x65, 0xa8, 0x27, 0x79, 0xaf, 0xbc, 0x68, 0xfa, 0x52, 0xf9, 0x80, 0x0c, 0xce, 0x6d, 0x7a, 0x14, 0x45, 0x96, 0x3b, 0x95, 0xd7, 0x7d, 0x16, 0x76, 0xce, 0x1d},
        {0x9c, 0x0c, 0xeb, 0x89, 0x5d, 0xf8, 0xc6, 0x8b, 0xbe, 0xa3, 0xa8, 0xee, 0x32, 0xd3, 0xdd, 0xe9, 0x9d, 0x8e, 0x6b, 0xee, 0x00, 0x8a, 0x11, 0x5a, 0x65, 0x59, 0x47, 0x30, 0xc2, 0xf5, 0xe7, 0x8f, 0x98, 0x2a, 0x31, 0x71, 0xdd, 0x74, 0xe0, 0x2a, 0x92, 0x40, 0x68, 0x85, 0x3c, 0x82, 0x7a, 0x84}
    };

    const secp384k1_hash_ctx *hash_ctx = &CTX->hash_ctx;
    secp384k1_rfc6979_hmac_sha384 rng;
    unsigned char out[48];
    int i;

    secp384k1_rfc6979_hmac_sha384_initialize(hash_ctx, &rng, key1, 96);
    for (i = 0; i < 3; i++) {
        secp384k1_rfc6979_hmac_sha384_generate(hash_ctx, &rng, out, 48);
        CHECK(memcmp(out, out1[i], 48) == 0);
    }
    secp384k1_rfc6979_hmac_sha384_finalize(&rng);

    secp384k1_rfc6979_hmac_sha384_initialize(hash_ctx, &rng, key1, 97);
    for (i = 0; i < 3; i++) {
        secp384k1_rfc6979_hmac_sha384_generate(hash_ctx, &rng, out, 48);
        CHECK(memcmp(out, out1[i], 48) != 0);
    }
    secp384k1_rfc6979_hmac_sha384_finalize(&rng);

    secp384k1_rfc6979_hmac_sha384_initialize(hash_ctx, &rng, key2, 96);
    for (i = 0; i < 3; i++) {
        secp384k1_rfc6979_hmac_sha384_generate(hash_ctx, &rng, out, 48);
        CHECK(memcmp(out, out2[i], 48) == 0);
    }
    secp384k1_rfc6979_hmac_sha384_finalize(&rng);
}

static void run_tagged_sha384_tests(void) {
    unsigned char tag[48] = { 0 };
    unsigned char msg[48] = { 0 };
    unsigned char hash48[48];
    unsigned char hash_expected[48] = {
        0x3f, 0x0f, 0xa4, 0x0c, 0x70, 0x08, 0x39, 0x7b,
        0xf7, 0xae, 0x95, 0xe4, 0xbd, 0x74, 0x6e, 0xed,
        0xab, 0x42, 0x25, 0x71, 0x0d, 0x5d, 0xc2, 0x65,
        0x3d, 0x96, 0xb3, 0xb2, 0x61, 0x13, 0x9f, 0x1a,
        0x05, 0xc4, 0xe8, 0xc2, 0x04, 0x4e, 0x84, 0x79,
        0x2b, 0xfe, 0x96, 0x81, 0x6d, 0x97, 0x98, 0xe0
    };

    /* API test */
    CHECK(secp384k1_tagged_sha384(CTX, hash48, tag, sizeof(tag), msg, sizeof(msg)) == 1);
    CHECK_ILLEGAL(CTX, secp384k1_tagged_sha384(CTX, NULL, tag, sizeof(tag), msg, sizeof(msg)));
    CHECK_ILLEGAL(CTX, secp384k1_tagged_sha384(CTX, hash48, NULL, 0, msg, sizeof(msg)));
    CHECK_ILLEGAL(CTX, secp384k1_tagged_sha384(CTX, hash48, tag, sizeof(tag), NULL, 0));

    /* Static test vector */
    memcpy(tag, "tag", 3);
    memcpy(msg, "msg", 3);
    CHECK(secp384k1_tagged_sha384(CTX, hash48, tag, 3, msg, 3) == 1);
    CHECK(memcmp(hash48, hash_expected, sizeof(hash48)) == 0);
}

static void run_sha384_initialize_midstate_tests(void) {
    static const unsigned char block128[] =
        "secp384k1_sha384_midstate_block!secp384k1_sha384_midstate_block!"
        "secp384k1_sha384_midstate_block!secp384k1_sha384_midstate_block!";
    static const uint64_t midstate[8] = {
        0x37983427d3c2ce51ULL, 0x0b506a8d230e8c96ULL, 0xf766fb9245f4d8cfULL, 0xf5cd3c9b5cf7a2d5ULL,
        0x95f25535e252a834ULL, 0x2cf80b4b4dabb54dULL, 0x417cd2bd419330b7ULL, 0x8a1bee33c3409558ULL
    };
    static const unsigned char tag[] = "sha384_prefix96_test_tag";
    static const unsigned char prefix96[96] = {
        0x50, 0x4d, 0x01, 0x18, 0xa8, 0x5f, 0x29, 0x41,
        0x9e, 0xde, 0x65, 0xee, 0xc3, 0x37, 0xd2, 0x66,
        0x47, 0x65, 0x19, 0x74, 0x76, 0x20, 0xff, 0x1c,
        0x7a, 0x33, 0xda, 0xd1, 0x07, 0xa9, 0xbc, 0x61,
        0xa4, 0xe2, 0xf3, 0x07, 0xee, 0x85, 0x48, 0xd7,
        0x11, 0x41, 0x5e, 0xe5, 0x22, 0x07, 0xf5, 0x16,
        0x50, 0x4d, 0x01, 0x18, 0xa8, 0x5f, 0x29, 0x41,
        0x9e, 0xde, 0x65, 0xee, 0xc3, 0x37, 0xd2, 0x66,
        0x47, 0x65, 0x19, 0x74, 0x76, 0x20, 0xff, 0x1c,
        0x7a, 0x33, 0xda, 0xd1, 0x07, 0xa9, 0xbc, 0x61,
        0xa4, 0xe2, 0xf3, 0x07, 0xee, 0x85, 0x48, 0xd7,
        0x11, 0x41, 0x5e, 0xe5, 0x22, 0x07, 0xf5, 0x16
    };
    const secp384k1_hash_ctx *hash_ctx = &CTX->hash_ctx;
    secp384k1_sha384 sha, sha_ref;

    secp384k1_sha384_initialize_midstate(&sha, 128, midstate);
    secp384k1_sha384_initialize(&sha_ref);
    secp384k1_sha384_write(hash_ctx, &sha_ref, block128, 128);
    test_sha384_eq(&sha_ref, &sha);

    secp384k1_sha384_initialize_prefix96(&sha, prefix96);
    test_sha384_tag_midstate(hash_ctx, &sha, tag, sizeof(tag) - 1);
}

/***** MODINV TESTS *****/

/* Compute the modular inverse of (odd) x mod 2^64. */
static uint64_t modinv2p64(uint64_t x) {
    /* If w = 1/x mod 2^(2^L), then w*(2 - w*x) = 1/x mod 2^(2^(L+1)). See
     * Hacker's Delight second edition, Henry S. Warren, Jr., pages 245-247 for
     * why. Start with L=0, for which it is true for every odd x that
     * 1/x=1 mod 2. Iterating 6 times gives us 1/x mod 2^64. */
    int l;
    uint64_t w = 1;
    CHECK(x & 1);
    for (l = 0; l < 6; ++l) w *= (2 - w*x);
    return w;
}


#ifdef SECP384K1_WIDEMUL_INT128
/* compute out = (a*b) mod m; if b=NULL, treat b=1; if m=NULL, treat m=infinity.
 *
 * Out is a 512-bit number (represented as 32 uint16_t's in LE order). The other
 * arguments are 256-bit numbers (represented as 16 uint16_t's in LE order). */
static void mulmod256(uint16_t* out, const uint16_t* a, const uint16_t* b, const uint16_t* m) {
    uint16_t mul[32];
    uint64_t c = 0;
    int i, j;
    int m_bitlen = 0;
    int mul_bitlen = 0;

    if (b != NULL) {
        /* Compute the product of a and b, and put it in mul. */
        for (i = 0; i < 32; ++i) {
            for (j = i <= 15 ? 0 : i - 15; j <= i && j <= 15; j++) {
                c += (uint64_t)a[j] * b[i - j];
            }
            mul[i] = c & 0xFFFF;
            c >>= 16;
        }
        CHECK(c == 0);

        /* compute the highest set bit in mul */
        for (i = 511; i >= 0; --i) {
            if ((mul[i >> 4] >> (i & 15)) & 1) {
                mul_bitlen = i;
                break;
            }
        }
    } else {
        /* if b==NULL, set mul=a. */
        memcpy(mul, a, 32);
        memset(mul + 16, 0, 32);
        /* compute the highest set bit in mul */
        for (i = 255; i >= 0; --i) {
            if ((mul[i >> 4] >> (i & 15)) & 1) {
                mul_bitlen = i;
                break;
            }
        }
    }

    if (m) {
        /* Compute the highest set bit in m. */
        for (i = 255; i >= 0; --i) {
            if ((m[i >> 4] >> (i & 15)) & 1) {
                m_bitlen = i;
                break;
            }
        }

        /* Try do mul -= m<<i, for i going down to 0, whenever the result is not negative */
        for (i = mul_bitlen - m_bitlen; i >= 0; --i) {
            uint16_t mul2[32];
            int64_t cs;

            /* Compute mul2 = mul - m<<i. */
            cs = 0; /* accumulator */
            for (j = 0; j < 32; ++j) { /* j loops over the output limbs in mul2. */
                /* Compute sub: the 16 bits in m that will be subtracted from mul2[j]. */
                uint16_t sub = 0;
                int p;
                for (p = 0; p < 16; ++p) { /* p loops over the bit positions in mul2[j]. */
                    int bitpos = j * 16 - i + p; /* bitpos is the correspond bit position in m. */
                    if (bitpos >= 0 && bitpos < 256) {
                        sub |= ((m[bitpos >> 4] >> (bitpos & 15)) & 1) << p;
                    }
                }
                /* Add mul[j]-sub to accumulator, and shift bottom 16 bits out to mul2[j]. */
                cs += mul[j];
                cs -= sub;
                mul2[j] = (cs & 0xFFFF);
                cs >>= 16;
            }
            /* If remainder of subtraction is 0, set mul = mul2. */
            if (cs == 0) {
                memcpy(mul, mul2, sizeof(mul));
            }
        }
        /* Sanity check: test that all limbs higher than m's highest are zero */
        for (i = (m_bitlen >> 4) + 1; i < 32; ++i) {
            CHECK(mul[i] == 0);
        }
    }
    memcpy(out, mul, 32);
}
#endif

/* compute out = (a*b) mod m for 384-bit numbers (24 uint16_t's in LE order; out is 48 uint16_t's). */
static void mulmod384(uint16_t* out, const uint16_t* a, const uint16_t* b, const uint16_t* m) {
    uint16_t mul[48];
    uint64_t c = 0;
    int i, j;
    int m_bitlen = 0;
    int mul_bitlen = 0;

    if (b != NULL) {
        for (i = 0; i < 48; ++i) {
            for (j = i <= 23 ? 0 : i - 23; j <= i && j <= 23; j++) {
                c += (uint64_t)a[j] * b[i - j];
            }
            mul[i] = c & 0xFFFF;
            c >>= 16;
        }
        CHECK(c == 0);

        for (i = 767; i >= 0; --i) {
            if ((mul[i >> 4] >> (i & 15)) & 1) {
                mul_bitlen = i;
                break;
            }
        }
    } else {
        memcpy(mul, a, 48);
        memset(mul + 24, 0, 48);
        for (i = 383; i >= 0; --i) {
            if ((mul[i >> 4] >> (i & 15)) & 1) {
                mul_bitlen = i;
                break;
            }
        }
    }

    if (m) {
        for (i = 383; i >= 0; --i) {
            if ((m[i >> 4] >> (i & 15)) & 1) {
                m_bitlen = i;
                break;
            }
        }

        for (i = mul_bitlen - m_bitlen; i >= 0; --i) {
            uint16_t mul2[48];
            int64_t cs = 0;
            for (j = 0; j < 48; ++j) {
                uint16_t sub = 0;
                int p;
                for (p = 0; p < 16; ++p) {
                    int bitpos = j * 16 - i + p;
                    if (bitpos >= 0 && bitpos < 384) {
                        sub |= ((m[bitpos >> 4] >> (bitpos & 15)) & 1) << p;
                    }
                }
                cs += mul[j];
                cs -= sub;
                mul2[j] = (cs & 0xFFFF);
                cs >>= 16;
            }
            if (cs == 0) {
                memcpy(mul, mul2, sizeof(mul));
            }
        }
        for (i = (m_bitlen >> 4) + 1; i < 48; ++i) {
            CHECK(mul[i] == 0);
        }
    }
    memcpy(out, mul, 48);
}

/* Convert a 384-bit number represented as 24 uint16_t's to signed30 notation. */
static void uint16_to_signed30(secp384k1_modinv32_signed30* out, const uint16_t* in) {
    int i;
    memset(out->v, 0, sizeof(out->v));
    for (i = 0; i < 384; ++i) {
        out->v[i / 30] |= (int32_t)(((in[i >> 4]) >> (i & 15)) & 1) << (i % 30);
    }
}

/* Convert a 384-bit number in signed30 notation to a representation as 24 uint16_t's. */
static void signed30_to_uint16(uint16_t* out, const secp384k1_modinv32_signed30* in) {
    int i;
    memset(out, 0, 48);
    for (i = 0; i < 384; ++i) {
        out[i >> 4] |= (((in->v[i / 30]) >> (i % 30)) & 1) << (i & 15);
    }
}

/* Randomly mutate the sign of limbs in signed30 representation, without changing the value. */
static void mutate_sign_signed30(secp384k1_modinv32_signed30* x) {
    int i;
    for (i = 0; i < 24; ++i) {
        int pos = testrand_int(12);
        if (x->v[pos] > 0 && x->v[pos + 1] <= 0x3fffffff) {
            x->v[pos] -= 0x40000000;
            x->v[pos + 1] += 1;
        } else if (x->v[pos] < 0 && x->v[pos + 1] >= -0x3fffffff) {
            x->v[pos] += 0x40000000;
            x->v[pos + 1] -= 1;
        }
    }
}

/* Test secp384k1_modinv32{_var}, using inputs in 16-bit limb format, and returning inverse. */
static void test_modinv32_uint16(uint16_t* out, const uint16_t* in, const uint16_t* mod) {
    uint16_t tmp[48];
    secp384k1_modinv32_signed30 x;
    secp384k1_modinv32_modinfo m;
    int i, vartime, nonzero;

    uint16_to_signed30(&x, in);
    nonzero = (x.v[0] | x.v[1] | x.v[2] | x.v[3] | x.v[4] | x.v[5] | x.v[6] | x.v[7] | x.v[8] | x.v[9] | x.v[10] | x.v[11] | x.v[12]) != 0;
    uint16_to_signed30(&m.modulus, mod);

    m.modulus_inv30 = modinv2p64(m.modulus.v[0]) & 0x3fffffff;
    CHECK(((m.modulus_inv30 * m.modulus.v[0]) & 0x3fffffff) == 1);

    if (nonzero) {
        int jac;
        uint16_t sqr[48], negone[24];
        mulmod384(sqr, in, in, mod);
        uint16_to_signed30(&x, sqr);
        jac = secp384k1_jacobi32_maybe_var(&x, &m);
        CHECK(jac == 0 || jac == 1);
        negone[0] = mod[0] - 1;
        for (i = 1; i < 24; ++i) negone[i] = mod[i];
        mulmod384(sqr, sqr, negone, mod);
        uint16_to_signed30(&x, sqr);
        jac = secp384k1_jacobi32_maybe_var(&x, &m);
        CHECK(jac == 0 || jac == 1 - (mod[0] & 2));
    }

    uint16_to_signed30(&x, in);
    mutate_sign_signed30(&m.modulus);
    for (vartime = 0; vartime < 2; ++vartime) {
        (vartime ? secp384k1_modinv32_var : secp384k1_modinv32)(&x, &m);
        signed30_to_uint16(out, &x);

        mulmod384(tmp, out, in, mod);
        CHECK(tmp[0] == nonzero);
        for (i = 1; i < 24; ++i) CHECK(tmp[i] == 0);

        (vartime ? secp384k1_modinv32_var : secp384k1_modinv32)(&x, &m);
        signed30_to_uint16(tmp, &x);
        for (i = 0; i < 24; ++i) CHECK(tmp[i] == in[i]);
    }
}

#ifdef SECP384K1_WIDEMUL_INT128
/* Convert a 384-bit number represented as 24 uint16_t's to signed62 notation. */
static void uint16_to_signed62(secp384k1_modinv64_signed62* out, const uint16_t* in) {
    int i;
    memset(out->v, 0, sizeof(out->v));
    for (i = 0; i < 384; ++i) {
        out->v[i / 62] |= (int64_t)(((in[i >> 4]) >> (i & 15)) & 1) << (i % 62);
    }
}

/* Convert a 384-bit number in signed62 notation to a representation as 24 uint16_t's. */
static void signed62_to_uint16(uint16_t* out, const secp384k1_modinv64_signed62* in) {
    int i;
    memset(out, 0, 48);
    for (i = 0; i < 384; ++i) {
        out[i >> 4] |= (((in->v[i / 62]) >> (i % 62)) & 1) << (i & 15);
    }
}

/* Randomly mutate the sign of limbs in signed62 representation, without changing the value. */
static void mutate_sign_signed62(secp384k1_modinv64_signed62* x) {
    static const int64_t M62 = (int64_t)(UINT64_MAX >> 2);
    int i;
    for (i = 0; i < 12; ++i) {
        int pos = testrand_int(6);
        if (x->v[pos] > 0 && x->v[pos + 1] <= M62) {
            x->v[pos] -= (M62 + 1);
            x->v[pos + 1] += 1;
        } else if (x->v[pos] < 0 && x->v[pos + 1] >= -M62) {
            x->v[pos] += (M62 + 1);
            x->v[pos + 1] -= 1;
        }
    }
}

/* Test secp384k1_modinv64{_var}, using inputs in 16-bit limb format, and returning inverse. */
static void test_modinv64_uint16(uint16_t* out, const uint16_t* in, const uint16_t* mod) {
    static const int64_t M62 = (int64_t)(UINT64_MAX >> 2);
    uint16_t tmp[48];
    secp384k1_modinv64_signed62 x;
    secp384k1_modinv64_modinfo m;
    int i, vartime, nonzero;

    uint16_to_signed62(&x, in);
    nonzero = (x.v[0] | x.v[1] | x.v[2] | x.v[3] | x.v[4] | x.v[5] | x.v[6]) != 0;
    uint16_to_signed62(&m.modulus, mod);

    m.modulus_inv62 = modinv2p64(m.modulus.v[0]) & M62;
    CHECK(((m.modulus_inv62 * m.modulus.v[0]) & M62) == 1);

    if (nonzero) {
        int jac;
        uint16_t sqr[48], negone[24];
        mulmod384(sqr, in, in, mod);
        uint16_to_signed62(&x, sqr);
        jac = secp384k1_jacobi64_maybe_var(&x, &m);
        CHECK(jac == 0 || jac == 1);
        negone[0] = mod[0] - 1;
        for (i = 1; i < 24; ++i) negone[i] = mod[i];
        mulmod384(sqr, sqr, negone, mod);
        uint16_to_signed62(&x, sqr);
        jac = secp384k1_jacobi64_maybe_var(&x, &m);
        CHECK(jac == 0 || jac == 1 - (mod[0] & 2));
    }

    uint16_to_signed62(&x, in);
    mutate_sign_signed62(&m.modulus);
    for (vartime = 0; vartime < 2; ++vartime) {
        (vartime ? secp384k1_modinv64_var : secp384k1_modinv64)(&x, &m);
        signed62_to_uint16(out, &x);

        mulmod384(tmp, out, in, mod);
        CHECK(tmp[0] == nonzero);
        for (i = 1; i < 24; ++i) CHECK(tmp[i] == 0);

        (vartime ? secp384k1_modinv64_var : secp384k1_modinv64)(&x, &m);
        signed62_to_uint16(tmp, &x);
        for (i = 0; i < 24; ++i) CHECK(tmp[i] == in[i]);
    }
}
#endif

/* test if 384-bit a and b are coprime */
static int coprime(const uint16_t* a, const uint16_t* b) {
    uint16_t x[24], y[24], t[48];
    int i;
    int iszero;
    memcpy(x, a, 48);
    memcpy(y, b, 48);

    while (1) {
        iszero = 1;
        for (i = 0; i < 24; ++i) {
            if (x[i] != 0) {
                iszero = 0;
                break;
            }
        }
        if (iszero) break;
        mulmod384(t, y, NULL, x);
        memcpy(y, x, 48);
        memcpy(x, t, 48);
    }

    if (y[0] != 1) return 0;
    for (i = 1; i < 24; ++i) {
        if (y[i] != 0) return 0;
    }
    return 1;
}

static void run_modinv_tests(void) {
    /* Fixed 384-bit test cases: (input, modulus, output), each as 24x16 bits in LE order. */
    static const uint16_t CASES[][3][24] = {
        {{
          0x0000, 0x0000, 0x0000, 0x0000, 0x3fae, 0x870c, 0x7539, 0x80fc,
          0x8e68, 0xad69, 0x129c, 0x4436, 0xfe32, 0xf1b4, 0x5970, 0x9a79,
          0xab19, 0xe74e, 0xa813, 0xdb30, 0xa86a, 0xc9c2, 0xb835, 0x08d4
         },
         {
          0xaf2f, 0x8b45, 0x2227, 0x46f1, 0x70ad, 0x4b30, 0x9950, 0x5416,
          0x8ce1, 0xde88, 0x2725, 0xeabc, 0x4c77, 0x08ee, 0xf7a5, 0xa425,
          0x39f2, 0x7ef1, 0x9eb3, 0x66af, 0xadb2, 0xaec5, 0x7a7e, 0x8efe
         },
         {
          0x01c5, 0x0aaa, 0x9aca, 0xb7bf, 0x61d8, 0x4ad7, 0x1098, 0xe14a,
          0xb7e2, 0x85fd, 0x758a, 0x77a0, 0x614f, 0x2c03, 0x117a, 0xd43a,
          0x6792, 0x4f4c, 0xa575, 0x66b9, 0x7d33, 0xcd79, 0x1356, 0x85af
         }},
        {{
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x5800,
          0x25b3, 0x64e6, 0xf015, 0x2ae9, 0xa451, 0xed0a, 0x70fa, 0xab6e,
          0xd959, 0x89a2, 0x7ea6, 0xa490, 0x8df0, 0xb9a9, 0x4326, 0xdb6c
         },
         {
          0x2be5, 0xc632, 0x57ae, 0x6bc0, 0xe934, 0x3cda, 0x99a6, 0x9879,
          0x66dc, 0xeeee, 0x65a5, 0x60d3, 0xee72, 0x67ae, 0x052e, 0x036d,
          0xa4fc, 0xfa31, 0xe207, 0x868d, 0x3263, 0x3f13, 0xd11c, 0xe8df
         },
         {
          0x6a4d, 0x0faa, 0x7d8b, 0xee6d, 0xab06, 0x18dd, 0x78ff, 0x3262,
          0x480d, 0xf4d6, 0xd7c3, 0x74cd, 0xc49b, 0xe048, 0x49db, 0xae2a,
          0x752f, 0x0064, 0xa413, 0x35ba, 0x67fd, 0x122c, 0xb25c, 0x69ed
         }},
        {{
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0xa400,
          0xcaa2, 0x798e, 0xd995, 0x4f25, 0xa4c1, 0x5ccc, 0xb4f8, 0x07d6
         },
         {
          0x718f, 0x4d6c, 0xfdc3, 0x3744, 0xb9fa, 0x886c, 0x21a4, 0x11d1,
          0x258b, 0x31d4, 0x54ec, 0x6d11, 0x5d11, 0xf898, 0x5fd6, 0x974f,
          0xb1aa, 0xa972, 0x107c, 0xf6d3, 0x4f95, 0xca95, 0x489e, 0xc41e
         },
         {
          0xecfa, 0x2e84, 0x04cd, 0x170d, 0x7431, 0x84d6, 0x17d6, 0x6946,
          0xf06b, 0x96a1, 0xcfda, 0xc635, 0x51b6, 0x1614, 0x64c7, 0x8814,
          0x1f05, 0x04f4, 0x0bd5, 0x02fc, 0x7b7b, 0x273f, 0xb70f, 0x6294
         }},
        {{
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x4b50, 0x1762, 0x8739
         },
         {
          0x0bb5, 0x8f0c, 0xa634, 0x0bd1, 0x6a57, 0x752c, 0x7633, 0xc6da,
          0x1bca, 0x5c97, 0x3f8c, 0x6fcf, 0x26b6, 0x08ae, 0xb6f3, 0x2462,
          0x073a, 0xb73f, 0x312d, 0xa422, 0x7d69, 0xd549, 0xc2e9, 0xedb7
         },
         {
          0x75a4, 0xe455, 0xe78e, 0x77d1, 0x3ed2, 0x15dc, 0xf37f, 0xcea2,
          0x4304, 0xd900, 0x97ab, 0x4360, 0x8116, 0xe743, 0x1b67, 0xd6ee,
          0x76f6, 0x28a2, 0x0c82, 0x439e, 0xb167, 0x49ca, 0xb4f3, 0x5420
         }},
        {{
          0xc4c6, 0x3992, 0x63c1, 0x8c54, 0xb39e, 0x1f7b, 0x42fa, 0xa199,
          0x397c, 0xdb6b, 0x8014, 0xc321, 0x0f7e, 0x2176, 0xdf28, 0x1734,
          0x99af, 0xb62f, 0xf157, 0xd382, 0xdffe, 0x7239, 0xc6b8, 0x9372
         },
         {
          0xc4c7, 0x3992, 0x63c1, 0x8c54, 0xb39e, 0x1f7b, 0x42fa, 0xa199,
          0x397c, 0xdb6b, 0x8014, 0xc321, 0x0f7e, 0x2176, 0xdf28, 0x1734,
          0x99af, 0xb62f, 0xf157, 0xd382, 0xdffe, 0x7239, 0xc6b8, 0x9372
         },
         {
          0xc4c6, 0x3992, 0x63c1, 0x8c54, 0xb39e, 0x1f7b, 0x42fa, 0xa199,
          0x397c, 0xdb6b, 0x8014, 0xc321, 0x0f7e, 0x2176, 0xdf28, 0x1734,
          0x99af, 0xb62f, 0xf157, 0xd382, 0xdffe, 0x7239, 0xc6b8, 0x9372
         }},
        {{
          0x5739, 0x8ea7, 0xd1de, 0xc79c, 0x62d8, 0xb5df, 0x56f2, 0x65b5,
          0x8e81, 0x29a0, 0x63dd, 0xfcc7, 0xc062, 0x27ad, 0x4ade, 0xb45b,
          0xbfc5, 0x0ece, 0x98a8, 0x36b8, 0x0948, 0x5a36, 0x5f45, 0x8e77
         },
         {
          0x573b, 0x8ea7, 0xd1de, 0xc79c, 0x62d8, 0xb5df, 0x56f2, 0x65b5,
          0x8e81, 0x29a0, 0x63dd, 0xfcc7, 0xc062, 0x27ad, 0x4ade, 0xb45b,
          0xbfc5, 0x0ece, 0x98a8, 0x36b8, 0x0948, 0x5a36, 0x5f45, 0x8e77
         },
         {
          0xab9d, 0x4753, 0x68ef, 0x63ce, 0xb16c, 0x5aef, 0xab79, 0xb2da,
          0x4740, 0x94d0, 0xb1ee, 0x7e63, 0xe031, 0x13d6, 0xa56f, 0xda2d,
          0x5fe2, 0x0767, 0x4c54, 0x1b5c, 0x04a4, 0xad1b, 0xafa2, 0x473b
         }},
        {{
          0x61c1, 0xaa4f, 0x6c94, 0x0df3, 0x50d8, 0x2c37, 0x14be, 0xeb59,
          0x0b61, 0x4550, 0x2697, 0x609a, 0xfe91, 0x91f6, 0x6510, 0x632d,
          0x3f68, 0x005a, 0x5475, 0xe450, 0x6c69, 0xa33f, 0x4b15, 0xc321
         },
         {
          0x61c5, 0xaa4f, 0x6c94, 0x0df3, 0x50d8, 0x2c37, 0x14be, 0xeb59,
          0x0b61, 0x4550, 0x2697, 0x609a, 0xfe91, 0x91f6, 0x6510, 0x632d,
          0x3f68, 0x005a, 0x5475, 0xe450, 0x6c69, 0xa33f, 0x4b15, 0xc321
         },
         {
          0xd871, 0x2a93, 0xdb25, 0x037c, 0xd436, 0x8b0d, 0x452f, 0x7ad6,
          0x02d8, 0xd154, 0x89a5, 0x5826, 0xbfa4, 0x247d, 0x5944, 0x18cb,
          0x8fda, 0x4016, 0x151d, 0x7914, 0xdb1a, 0x68cf, 0x52c5, 0x30c8
         }},
        {{
          0x8d80, 0xddcd, 0x75bd, 0x50ac, 0x51d6, 0xf375, 0x6328, 0x3708,
          0x1e1c, 0xc1ac, 0x73ad, 0xdf19, 0x8955, 0x3dc8, 0x87b5, 0x81b4,
          0x8981, 0x63de, 0xea19, 0xdc46, 0x66e1, 0x84ca, 0x95ca, 0x8026
         },
         {
          0x8d83, 0xddcd, 0x75bd, 0x50ac, 0x51d6, 0xf375, 0x6328, 0x3808,
          0x1e1c, 0xc1ac, 0x73ad, 0xdf19, 0x8955, 0x3dc8, 0x87b5, 0x81b4,
          0x8981, 0x63de, 0xea19, 0xdc46, 0x66e1, 0x84ca, 0x95ca, 0x8026
         },
         {
          0x75db, 0x0a00, 0x2a2b, 0xe71f, 0x7c31, 0x3c44, 0xcc4b, 0x93ad,
          0xb5e8, 0x42bc, 0xac38, 0x5ef5, 0x66b3, 0x9ba0, 0x2332, 0x25cb,
          0xa61f, 0x3bf3, 0x716d, 0x4d96, 0x572c, 0x80db, 0x530b, 0x1c64
         }},
        {{
          0xffff, 0x8000, 0xa75c, 0xffff, 0x8000, 0x0001, 0x7fff, 0x0001,
          0x7fff, 0x7fff, 0xfffe, 0xffff, 0x0001, 0x7fff, 0x0000, 0x7fff,
          0x7fff, 0x0001, 0xffff, 0xfffe, 0x8000, 0x0000, 0x9fce, 0x7fff
         },
         {
          0x0001, 0xf31b, 0x0001, 0xa458, 0x7297, 0x8001, 0x7fff, 0x87b2,
          0x8001, 0xffff, 0xf64f, 0x7fff, 0xffff, 0x0001, 0x8001, 0x7fff,
          0x7fff, 0xffff, 0x7fff, 0xffff, 0x7fff, 0x7fff, 0x8001, 0xffff
         },
         {
          0xb6a2, 0x48df, 0x0731, 0x2d08, 0x70cd, 0x7794, 0x9f30, 0xbf0c,
          0xcc49, 0x2af1, 0x830e, 0x08b3, 0x63a2, 0x9a07, 0x8aa1, 0x9f9b,
          0xaf57, 0x73e5, 0x340d, 0x0ab8, 0xf0b4, 0x6710, 0x38c8, 0xdcda
         }},
        {{
          0xfffe, 0x8000, 0xfffe, 0xffff, 0x7fff, 0x8000, 0x0001, 0xffff,
          0xfffe, 0x8000, 0xffff, 0x6c43, 0x8000, 0xffff, 0x7fff, 0x0001,
          0x8000, 0xea49, 0x0000, 0x0000, 0x8000, 0x8000, 0x0000, 0x0001
         },
         {
          0x0001, 0x7fff, 0x46f6, 0xcddf, 0x8001, 0x6ffe, 0x7fff, 0x42bf,
          0x8001, 0xb524, 0x0001, 0x7fff, 0x0001, 0x07d2, 0xb031, 0x0001,
          0x8c7d, 0x7fff, 0x8001, 0xffff, 0xffff, 0xe0cb, 0xae4e, 0xffff
         },
         {
          0x9034, 0xbb8e, 0xe465, 0xf6d1, 0xea21, 0xc082, 0x7c69, 0x9dcb,
          0x80b1, 0x2904, 0x8987, 0x72df, 0x69d3, 0x1aa8, 0xca43, 0xb9f7,
          0x19f9, 0x58bb, 0x8df4, 0xb479, 0x7597, 0xd89d, 0xf612, 0x50f1
         }},
        {{
          0x7fff, 0x95f7, 0xeda6, 0x7ffd, 0x739b, 0x7ffe, 0x1ead, 0x0000,
          0xd723, 0x7ffc, 0x8263, 0x8002, 0x0001, 0x6382, 0x8a8a, 0xfffe,
          0x1eac, 0x068d, 0x7ffd, 0xffff, 0x7ffe, 0xffff, 0x7ffd, 0x13be
         },
         {
          0x0001, 0x6a0a, 0x9259, 0x0001, 0x8c65, 0x0001, 0xe153, 0xffff,
          0x7fff, 0x8001, 0x64d3, 0x7fff, 0xffff, 0x7fff, 0x7574, 0x8001,
          0x8001, 0x8001, 0x8001, 0x8001, 0x8001, 0x0001, 0x8001, 0x8001
         },
         {
          0x9865, 0x4d4b, 0xabbe, 0xff49, 0x2155, 0x5538, 0x9afc, 0x35a5,
          0x0c0c, 0x48f1, 0xd88a, 0xc1a6, 0xd7d1, 0x474b, 0x027b, 0x221c,
          0xf803, 0x9bed, 0xd172, 0x9c8e, 0x374b, 0x1408, 0x09bc, 0x5a00
         }},
        {{
          0x8000, 0xa90e, 0x7ffc, 0x8000, 0x7ffe, 0xdeff, 0x7fff, 0x2d85,
          0x0002, 0x7fff, 0x8001, 0x7fff, 0x0001, 0x7ffc, 0x8001, 0x8000,
          0xa685, 0xffff, 0x7fff, 0xffff, 0x85ce, 0xe97f, 0x7fff, 0x07f8
         },
         {
          0x7fff, 0xd6f1, 0x8001, 0x8001, 0x8001, 0x20fe, 0x8001, 0xd279,
          0xffff, 0x7fff, 0xffff, 0x7fff, 0xffff, 0x8001, 0xffff, 0xffff,
          0xffff, 0xffff, 0x8001, 0x7fff, 0x7fff, 0x167e, 0x8001, 0xf805
         },
         {
          0x20ee, 0x49cb, 0x670f, 0x0d2a, 0x257f, 0x38c2, 0xb420, 0xbebc,
          0x452b, 0xff1a, 0x1012, 0xf1aa, 0xa742, 0x0656, 0x93c9, 0x88d0,
          0x4ad0, 0xc90f, 0x2b72, 0x30a1, 0x799c, 0x7fc0, 0x0fa8, 0x7c63
         }},
        {{
          0x0000, 0x8000, 0x7fff, 0x0000, 0xfffe, 0x25f3, 0x0000, 0x0001,
          0x7fff, 0x7fff, 0x8000, 0x10cf, 0xfffe, 0x8000, 0x0000, 0x0001,
          0x0001, 0x7e0a, 0x0000, 0x7fff, 0xffff, 0x0001, 0x8000, 0x0001
         },
         {
          0xce69, 0x7263, 0xca29, 0xffff, 0x8001, 0x0001, 0x406e, 0x0001,
          0x7fff, 0x969d, 0x0001, 0x3bf6, 0xffff, 0x8001, 0x1ba1, 0x8001,
          0x7fff, 0x7fff, 0x8001, 0x7a8b, 0xaaa1, 0x0001, 0x0001, 0xffff
         },
         {
          0x9390, 0x2c47, 0x81b6, 0x7cad, 0xc321, 0xdba0, 0x692d, 0xd645,
          0xc6e1, 0xca07, 0x9c13, 0x80ff, 0x1443, 0xb912, 0xfcbe, 0x5b63,
          0x9c40, 0xf31a, 0x3c17, 0x90bb, 0x2de1, 0x3ae0, 0xabc1, 0x5d5f
         }},
        {{
          0x7fff, 0x0000, 0xffff, 0x7fff, 0x0000, 0xfffe, 0x24ef, 0xffff,
          0x0001, 0x7fff, 0xfffe, 0x8000, 0x7fff, 0x0000, 0xf6e8, 0xffff,
          0x0000, 0xfffe, 0xfffe, 0x7fff, 0x7fff, 0xffff, 0xfffe, 0x0000
         },
         {
          0xffff, 0x8001, 0xffff, 0x7fff, 0xffff, 0xd4f9, 0x8001, 0x0001,
          0x2ea5, 0x0001, 0x0001, 0xffff, 0x0001, 0xffff, 0x896d, 0xffff,
          0x683e, 0x8001, 0x8001, 0x7fff, 0x7fff, 0x8001, 0x0001, 0xffff
         },
         {
          0xfaf5, 0x0540, 0xc321, 0x0d6f, 0xd026, 0x6fbb, 0xf029, 0x5bf6,
          0x6656, 0x91d9, 0xd53a, 0x29e8, 0x200d, 0x60fb, 0x0dda, 0x0f02,
          0x41e4, 0x4be6, 0x2373, 0x98a3, 0x6294, 0x2d16, 0xd22a, 0x612f
         }},
        {{
          0x7fff, 0x0739, 0x7ffd, 0x0002, 0x7ffe, 0x7ffd, 0x0002, 0xfffe,
          0x4912, 0xec8e, 0x7fff, 0x7ffe, 0x7ffe, 0x8000, 0xfffd, 0x8001,
          0xfffe, 0xfffc, 0x0000, 0x0001, 0xfffe, 0xffff, 0xffff, 0x3e41
         },
         {
          0x7fff, 0x0001, 0x8001, 0xffff, 0x7fff, 0x8001, 0xffff, 0x8001,
          0x7fff, 0x1373, 0x7fff, 0x0001, 0x0001, 0x8001, 0x0001, 0x7fff,
          0x8001, 0x0001, 0x7fff, 0x7fff, 0x8001, 0xffff, 0xffff, 0x8001
         },
         {
          0x34f5, 0xe229, 0xf87a, 0x7f3c, 0x4820, 0x99d8, 0x9ba7, 0x61ec,
          0x2dce, 0x59d1, 0xb158, 0x4d67, 0x6dd8, 0xc08f, 0xaabb, 0x3228,
          0xe5de, 0x6dc7, 0xb198, 0x46a7, 0x39ce, 0xb744, 0xa136, 0x164c
         }},
        {{
          0x8000, 0x8000, 0xffff, 0x7fff, 0x7fff, 0x0000, 0xfbcf, 0x8000,
          0x6d33, 0x0000, 0x7fff, 0x7ffd, 0x0001, 0x8002, 0x695a, 0xfffd,
          0x0001, 0x7ffe, 0xfffe, 0x7ffd, 0x90f4, 0x03b8, 0x8002, 0x5e63
         },
         {
          0x8001, 0x7fff, 0xffff, 0x8001, 0x7fff, 0xffff, 0x8431, 0x7fff,
          0x92cb, 0x7fff, 0x8001, 0x8001, 0x7fff, 0x7fff, 0xffff, 0x0001,
          0x7fff, 0x0001, 0x8001, 0x0001, 0xffff, 0x0001, 0x7fff, 0x8001
         },
         {
          0x750e, 0x26b7, 0x0861, 0xa043, 0xcbcd, 0x07bd, 0x7d6e, 0xc8b7,
          0x7c53, 0x5a68, 0xaac4, 0x9979, 0x2b54, 0xbf00, 0x2751, 0x3144,
          0x90f4, 0xdec9, 0xb320, 0xe37b, 0x9e5f, 0x8a16, 0x280d, 0x4977
         }},
        {{
          0xfffe, 0x0001, 0x0001, 0xfffe, 0xffff, 0xfffe, 0xffff, 0x7fff,
          0x0001, 0x0000, 0xfffe, 0xfffe, 0x0000, 0x8000, 0x7fff, 0x0000,
          0x8000, 0x8000, 0x0001, 0x0a29, 0x0001, 0x8000, 0x0000, 0x0000
         },
         {
          0x8001, 0xffff, 0xffff, 0x7fff, 0xd0ac, 0x12d2, 0x8001, 0x7fff,
          0xffff, 0xffff, 0x7fff, 0xffff, 0x8001, 0x8001, 0x0001, 0x8001,
          0x7fff, 0xffff, 0x0001, 0xbceb, 0x0001, 0x8001, 0x8001, 0xdfb7
         },
         {
          0x190a, 0xf91d, 0xb7d7, 0xa541, 0x74c3, 0xe348, 0xe3ea, 0xf33b,
          0x0628, 0x0806, 0x919e, 0x0102, 0xcbe3, 0x519f, 0x4109, 0x4a09,
          0x61ae, 0x4edc, 0x8593, 0x5810, 0x1bf5, 0xf772, 0xbc0f, 0xdf66
         }},
        {{
          0x0001, 0xdc98, 0x9413, 0xffff, 0x0001, 0xffff, 0x2c84, 0x0000,
          0x6ed0, 0x0ca7, 0x7fff, 0x0001, 0x8000, 0xffff, 0x8000, 0xfffe,
          0x0001, 0xfffe, 0x7fff, 0xfffe, 0xfffe, 0x0001, 0xffff, 0x0000
         },
         {
          0x8001, 0x0001, 0x8001, 0x0cf9, 0xffff, 0x0001, 0x0001, 0x8001,
          0x0001, 0xfc80, 0x5fd8, 0x7fff, 0x7fff, 0x8001, 0x7fff, 0x8001,
          0x7fff, 0x0001, 0x84fe, 0x8001, 0x7c95, 0x0001, 0x8001, 0xe116
         },
         {
          0xbaef, 0xeb8b, 0x004c, 0x4954, 0xa839, 0x7ff8, 0x842a, 0xc061,
          0xff4c, 0x1e90, 0xd0a9, 0x1bb7, 0x9143, 0xb3f9, 0x9db3, 0xd4f3,
          0xcc2a, 0x76d3, 0x762c, 0xab96, 0x687d, 0x844a, 0x200f, 0x38fd
         }},
        {{
          0x6e96, 0x9ea3, 0x5211, 0x609e, 0x37da, 0xc8f3, 0x5660, 0x6600,
          0xaaf8, 0xa1ae, 0xb97c, 0xcaae, 0xf882, 0xd54e, 0x0ef4, 0x39f6,
          0x6e63, 0x6614, 0xb8b3, 0x58fc, 0x714e, 0x738e, 0xa355, 0x2be7
         },
         {
          0x1467, 0x1b3d, 0xddc7, 0x3b7d, 0xb499, 0x9496, 0x1161, 0x8e67,
          0x7d60, 0x8d05, 0x3471, 0x86e7, 0xfffe, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         },
         {
          0x21cf, 0xf4c0, 0x9f51, 0x943b, 0xe2bc, 0x7e8e, 0x868a, 0xd1e5,
          0x7cb2, 0x3999, 0x71bd, 0x9a4b, 0x80da, 0x9d98, 0xe728, 0xa3de,
          0xe579, 0x745f, 0x89ae, 0x971e, 0xa492, 0xaedc, 0xbb87, 0x9b86
         }},
        {{
          0x7a85, 0x73a5, 0xdd7d, 0xeaf7, 0x8a27, 0xc0a8, 0x7ad9, 0x5414,
          0x6c9a, 0x5821, 0x7463, 0xd42e, 0x3d75, 0xd845, 0x694b, 0x30b4,
          0xe41e, 0xd006, 0x298c, 0x2eb3, 0x7081, 0x263d, 0x69dc, 0xc564
         },
         {
          0x1467, 0x1b3d, 0xddc7, 0x3b7d, 0xb499, 0x9496, 0x1161, 0x8e67,
          0x7d60, 0x8d05, 0x3471, 0x86e7, 0xfffe, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         },
         {
          0x66c0, 0x3222, 0x5c4d, 0xf57a, 0x1ff2, 0x4e46, 0xf71c, 0xa589,
          0x1dc8, 0x3016, 0x54d5, 0x0b67, 0x3f4e, 0x482b, 0xb115, 0x1a2e,
          0xc0c0, 0x0e53, 0x96df, 0x9b07, 0x88e2, 0x63cc, 0x50cf, 0xe93d
         }},
        {{
          0x88bb, 0x3de1, 0x4cf0, 0x265e, 0x3540, 0xcdcb, 0x8352, 0x03ad,
          0x57b6, 0xf31c, 0x6a87, 0x4148, 0x2271, 0x7232, 0x2ada, 0x9687,
          0x87df, 0x5cc2, 0xd5f2, 0xdad3, 0xc249, 0xdad1, 0x61b9, 0x692d
         },
         {
          0x1467, 0x1b3d, 0xddc7, 0x3b7d, 0xb499, 0x9496, 0x1161, 0x8e67,
          0x7d60, 0x8d05, 0x3471, 0x86e7, 0xfffe, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         },
         {
          0x3b10, 0x13c8, 0xcca4, 0x9c97, 0xa5f4, 0x729e, 0xd9ce, 0xe403,
          0x6287, 0x0901, 0x8755, 0x52d6, 0x967e, 0x4609, 0x88a0, 0x65e6,
          0x21c3, 0xf5f7, 0xf822, 0xfbcc, 0xae60, 0xd658, 0xb748, 0xea1b
         }},
        {{
          0xba0e, 0x038a, 0x58dd, 0xedac, 0xac06, 0x5b3c, 0x1931, 0xee64,
          0x894d, 0x431f, 0x23e8, 0x12bb, 0xbe7a, 0x82ff, 0x9820, 0x8586,
          0xc65c, 0x9ac5, 0x368b, 0x5654, 0x0c0e, 0x8431, 0x2a5c, 0xc2d6
         },
         {
          0x1467, 0x1b3d, 0xddc7, 0x3b7d, 0xb499, 0x9496, 0x1161, 0x8e67,
          0x7d60, 0x8d05, 0x3471, 0x86e7, 0xfffe, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         },
         {
          0x2802, 0xb522, 0x1c99, 0xcb91, 0xb672, 0x6c03, 0x37ff, 0x1285,
          0x71dc, 0x3441, 0xdfa5, 0x4ef3, 0x83ae, 0x6a01, 0x2b0b, 0x36d8,
          0x19fc, 0x9a5a, 0xe953, 0x5d19, 0xad88, 0x060c, 0xd007, 0xbb0e
         }},
        {{
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
         },
         {
          0x1467, 0x1b3d, 0xddc7, 0x3b7d, 0xb499, 0x9496, 0x1161, 0x8e67,
          0x7d60, 0x8d05, 0x3471, 0x86e7, 0xfffe, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         },
         {
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
         }},
        {{
          0x0001, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
         },
         {
          0x1467, 0x1b3d, 0xddc7, 0x3b7d, 0xb499, 0x9496, 0x1161, 0x8e67,
          0x7d60, 0x8d05, 0x3471, 0x86e7, 0xfffe, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         },
         {
          0x0001, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
         }},
        {{
          0x0002, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
         },
         {
          0x1467, 0x1b3d, 0xddc7, 0x3b7d, 0xb499, 0x9496, 0x1161, 0x8e67,
          0x7d60, 0x8d05, 0x3471, 0x86e7, 0xfffe, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         },
         {
          0x8a34, 0x8d9e, 0xeee3, 0x9dbe, 0x5a4c, 0xca4b, 0x88b0, 0x4733,
          0xbeb0, 0xc682, 0x9a38, 0x4373, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0x7fff
         }},
        {{
          0x1466, 0x1b3d, 0xddc7, 0x3b7d, 0xb499, 0x9496, 0x1161, 0x8e67,
          0x7d60, 0x8d05, 0x3471, 0x86e7, 0xfffe, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         },
         {
          0x1467, 0x1b3d, 0xddc7, 0x3b7d, 0xb499, 0x9496, 0x1161, 0x8e67,
          0x7d60, 0x8d05, 0x3471, 0x86e7, 0xfffe, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         },
         {
          0x1466, 0x1b3d, 0xddc7, 0x3b7d, 0xb499, 0x9496, 0x1161, 0x8e67,
          0x7d60, 0x8d05, 0x3471, 0x86e7, 0xfffe, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         }},
        {{
          0xc541, 0x377b, 0x53ab, 0xd8dc, 0xac78, 0xea67, 0xd167, 0x8b54,
          0x9e3d, 0x284a, 0x947e, 0x90b4, 0x94d7, 0xf9c1, 0xfa8f, 0x5517,
          0x3edb, 0x38b9, 0x20ee, 0x6443, 0xcd0d, 0xdfff, 0xcf73, 0x394a
         },
         {
          0x984b, 0xfe7b, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         },
         {
          0x1e4e, 0x88d2, 0x9fd7, 0xdfa7, 0x72cb, 0x70a7, 0x1da1, 0xc092,
          0x4f33, 0xfa29, 0xc701, 0x6efa, 0xa4d4, 0x6aab, 0x554e, 0xb4ea,
          0x6b61, 0x8c36, 0xeffe, 0xdf9b, 0x7275, 0x6f2c, 0xac70, 0xc7a3
         }},
        {{
          0x4fee, 0xeac5, 0xb4ed, 0xb9c1, 0x3d5f, 0xdc9d, 0xe5f2, 0xcf85,
          0xabc8, 0xf5f7, 0x354d, 0xb0a3, 0xb5be, 0xea34, 0x3184, 0x8b2f,
          0xfdb2, 0xfb42, 0xe21d, 0xaa34, 0xb764, 0xec0a, 0x1819, 0xe209
         },
         {
          0x984b, 0xfe7b, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         },
         {
          0xd944, 0x74a5, 0xf107, 0x50de, 0xbbae, 0x98aa, 0x990d, 0x4132,
          0xeb11, 0xeeed, 0xa584, 0xd32c, 0x302a, 0x969b, 0xf5bb, 0xa55c,
          0x2eb3, 0xe113, 0x3e08, 0xe0ed, 0x68db, 0x7430, 0x5961, 0x7e20
         }},
        {{
          0x39b3, 0xd7a6, 0x0aae, 0xae85, 0x5ad6, 0x6b62, 0x0c7a, 0x4407,
          0xb6fb, 0x948c, 0xdedb, 0xad31, 0x554b, 0x6691, 0x1d5c, 0x9942,
          0x107a, 0x88a9, 0x914c, 0x208b, 0xf8bc, 0x3092, 0x7ae6, 0xa059
         },
         {
          0x984b, 0xfe7b, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         },
         {
          0x8a02, 0x35d5, 0xa89b, 0x20a6, 0x13c8, 0x59ea, 0xccab, 0x121a,
          0x97b3, 0x3ee0, 0xb943, 0xe443, 0xc9db, 0x1475, 0x1ea3, 0x3590,
          0xd89f, 0xd4a3, 0x6f93, 0xc52f, 0x052a, 0xe11c, 0x4c99, 0xb84c
         }},
        {{
          0x4475, 0xd530, 0x2fe6, 0x250a, 0x1263, 0x1c17, 0x2767, 0xcadb,
          0x4d66, 0xf54f, 0x928e, 0x81cf, 0x59c2, 0x88f0, 0x8966, 0xba41,
          0x575b, 0xdb56, 0x6240, 0x5e12, 0x7160, 0xcd92, 0x43fb, 0x4e16
         },
         {
          0x984b, 0xfe7b, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         },
         {
          0xa0da, 0x07ae, 0xe888, 0x80ca, 0xbf3e, 0x5c6d, 0x3e24, 0x96d7,
          0x6b3c, 0x857f, 0xd7e1, 0xb8d7, 0x4573, 0x11f7, 0x28a2, 0xa243,
          0x29b2, 0x4e86, 0xa527, 0x6ad5, 0x7dad, 0xa042, 0x280a, 0xbe94
         }},
        {{
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
         },
         {
          0x984b, 0xfe7b, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         },
         {
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
         }},
        {{
          0x0001, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
         },
         {
          0x984b, 0xfe7b, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         },
         {
          0x0001, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
         }},
        {{
          0x0002, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
          0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
         },
         {
          0x984b, 0xfe7b, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         },
         {
          0xcc26, 0xff3d, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0x7fff
         }},
        {{
          0x984a, 0xfe7b, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         },
         {
          0x984b, 0xfe7b, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         },
         {
          0x984a, 0xfe7b, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
          0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
         }}
    };

    int i, j, ok;

    for (i = 0; (size_t)i < ARRAY_SIZE(CASES); ++i) {
        uint16_t out[24];
        test_modinv32_uint16(out, CASES[i][0], CASES[i][1]);
        for (j = 0; j < 24; ++j) CHECK(out[j] == CASES[i][2][j]);
#ifdef SECP384K1_WIDEMUL_INT128
        test_modinv64_uint16(out, CASES[i][0], CASES[i][1]);
        for (j = 0; j < 24; ++j) CHECK(out[j] == CASES[i][2][j]);
#endif
    }

    for (i = 0; i < 100 * COUNT; ++i) {
        static const uint16_t ZERO[24] = {0};
        uint16_t xd[24];
        uint16_t md[24];
        uint16_t id[24];
        uint16_t tmp48[48];

        do {
            testrand384_test((unsigned char*)xd);
            testrand384_test((unsigned char*)md);
            md[0] |= 1;
            ok = md[0] != 1;
            for (j = 1; j < 24; ++j) ok |= md[j] != 0;
            mulmod384(tmp48, xd, NULL, md);
            memcpy(xd, tmp48, 48);
        } while (!(ok && coprime(xd, md)));

        test_modinv32_uint16(id, xd, md);
#ifdef SECP384K1_WIDEMUL_INT128
        test_modinv64_uint16(id, xd, md);
#endif

        if (i < COUNT) {
            test_modinv32_uint16(id, ZERO, md);
#ifdef SECP384K1_WIDEMUL_INT128
            test_modinv64_uint16(id, ZERO, md);
#endif
        }
    }
}

/***** INT128 TESTS *****/

#ifdef SECP384K1_WIDEMUL_INT128
/* Add two 256-bit numbers (represented as 16 uint16_t's in LE order) together mod 2^256. */
static void add256(uint16_t* out, const uint16_t* a, const uint16_t* b) {
    int i;
    uint32_t carry = 0;
    for (i = 0; i < 16; ++i) {
        carry += a[i];
        carry += b[i];
        out[i] = carry;
        carry >>= 16;
    }
}

/* Negate a 256-bit number (represented as 16 uint16_t's in LE order) mod 2^256. */
static void neg256(uint16_t* out, const uint16_t* a) {
    int i;
    uint32_t carry = 1;
    for (i = 0; i < 16; ++i) {
        carry += (uint16_t)~a[i];
        out[i] = carry;
        carry >>= 16;
    }
}

/* Right-shift a 256-bit number (represented as 16 uint16_t's in LE order). */
static void rshift256(uint16_t* out, const uint16_t* a, int n, int sign_extend) {
    uint16_t sign = sign_extend && (a[15] >> 15);
    int i, j;
    for (i = 15; i >= 0; --i) {
        uint16_t v = 0;
        for (j = 0; j < 16; ++j) {
            int frompos = i*16 + j + n;
            if (frompos >= 256) {
                v |= sign << j;
            } else {
                v |= ((uint16_t)((a[frompos >> 4] >> (frompos & 15)) & 1)) << j;
            }
        }
        out[i] = v;
    }
}

/* Load a 64-bit unsigned integer into an array of 16 uint16_t's in LE order representing a 256-bit value. */
static void load256u64(uint16_t* out, uint64_t v, int is_signed) {
    int i;
    uint64_t sign = is_signed && (v >> 63) ? UINT64_MAX : 0;
    for (i = 0; i < 4; ++i) {
        out[i] = v >> (16 * i);
    }
    for (i = 4; i < 16; ++i) {
        out[i] = sign;
    }
}

/* Load a 128-bit unsigned integer into an array of 16 uint16_t's in LE order representing a 256-bit value. */
static void load256two64(uint16_t* out, uint64_t hi, uint64_t lo, int is_signed) {
    int i;
    uint64_t sign = is_signed && (hi >> 63) ? UINT64_MAX : 0;
    for (i = 0; i < 4; ++i) {
        out[i] = lo >> (16 * i);
    }
    for (i = 4; i < 8; ++i) {
        out[i] = hi >> (16 * (i - 4));
    }
    for (i = 8; i < 16; ++i) {
        out[i] = sign;
    }
}

/* Check whether the 256-bit value represented by array of 16-bit values is in range -2^127 < v < 2^127. */
static int int256is127(const uint16_t* v) {
    int all_0 = ((v[7] & 0x8000) == 0), all_1 = ((v[7] & 0x8000) == 0x8000);
    int i;
    for (i = 8; i < 16; ++i) {
        if (v[i] != 0) all_0 = 0;
        if (v[i] != 0xffff) all_1 = 0;
    }
    return all_0 || all_1;
}

static void load256u128(uint16_t* out, const secp384k1_uint128* v) {
    uint64_t lo = secp384k1_u128_to_u64(v), hi = secp384k1_u128_hi_u64(v);
    load256two64(out, hi, lo, 0);
}

static void load256i128(uint16_t* out, const secp384k1_int128* v) {
    uint64_t lo;
    int64_t hi;
    secp384k1_int128 c = *v;
    lo = secp384k1_i128_to_u64(&c);
    secp384k1_i128_rshift(&c, 64);
    hi = secp384k1_i128_to_i64(&c);
    load256two64(out, hi, lo, 1);
}

static void run_int128_test_case(void) {
    unsigned char buf[32];
    uint64_t v[4];
    secp384k1_int128 swa, swz;
    secp384k1_uint128 uwa, uwz;
    uint64_t ub, uc;
    int64_t sb, sc;
    uint16_t rswa[16], rswz[32], rswr[32], ruwa[16], ruwz[32], ruwr[32];
    uint16_t rub[16], ruc[16], rsb[16], rsc[16];
    int i;

    /* Generate 32-byte random value. */
    testrand256_test(buf);
    /* Convert into 4 64-bit integers. */
    for (i = 0; i < 4; ++i) {
        uint64_t vi = 0;
        int j;
        for (j = 0; j < 8; ++j) vi = (vi << 8) + buf[8*i + j];
        v[i] = vi;
    }
    /* Convert those into a 128-bit value and two 64-bit values (signed and unsigned). */
    secp384k1_u128_load(&uwa, v[1], v[0]);
    secp384k1_i128_load(&swa, v[1], v[0]);
    ub = v[2];
    sb = v[2];
    uc = v[3];
    sc = v[3];
    /* Load those also into 16-bit array representations. */
    load256u128(ruwa, &uwa);
    load256i128(rswa, &swa);
    load256u64(rub, ub, 0);
    load256u64(rsb, sb, 1);
    load256u64(ruc, uc, 0);
    load256u64(rsc, sc, 1);
    /* test secp384k1_u128_mul */
    mulmod256(ruwr, rub, ruc, NULL);
    secp384k1_u128_mul(&uwz, ub, uc);
    load256u128(ruwz, &uwz);
    CHECK(memcmp(ruwr, ruwz, 16) == 0);
    /* test secp384k1_u128_accum_mul */
    mulmod256(ruwr, rub, ruc, NULL);
    add256(ruwr, ruwr, ruwa);
    uwz = uwa;
    secp384k1_u128_accum_mul(&uwz, ub, uc);
    load256u128(ruwz, &uwz);
    CHECK(memcmp(ruwr, ruwz, 16) == 0);
    /* test secp384k1_u128_accum_u64 */
    add256(ruwr, rub, ruwa);
    uwz = uwa;
    secp384k1_u128_accum_u64(&uwz, ub);
    load256u128(ruwz, &uwz);
    CHECK(memcmp(ruwr, ruwz, 16) == 0);
    /* test secp384k1_u128_rshift */
    rshift256(ruwr, ruwa, uc % 128, 0);
    uwz = uwa;
    secp384k1_u128_rshift(&uwz, uc % 128);
    load256u128(ruwz, &uwz);
    CHECK(memcmp(ruwr, ruwz, 16) == 0);
    /* test secp384k1_u128_to_u64 */
    CHECK(secp384k1_u128_to_u64(&uwa) == v[0]);
    /* test secp384k1_u128_hi_u64 */
    CHECK(secp384k1_u128_hi_u64(&uwa) == v[1]);
    /* test secp384k1_u128_from_u64 */
    secp384k1_u128_from_u64(&uwz, ub);
    load256u128(ruwz, &uwz);
    CHECK(memcmp(rub, ruwz, 16) == 0);
    /* test secp384k1_u128_check_bits */
    {
        int uwa_bits = 0;
        int j;
        for (j = 0; j < 128; ++j) {
            if (ruwa[j / 16] >> (j % 16)) uwa_bits = 1 + j;
        }
        for (j = 0; j < 128; ++j) {
            CHECK(secp384k1_u128_check_bits(&uwa, j) == (uwa_bits <= j));
        }
    }
    /* test secp384k1_i128_mul */
    mulmod256(rswr, rsb, rsc, NULL);
    secp384k1_i128_mul(&swz, sb, sc);
    load256i128(rswz, &swz);
    CHECK(memcmp(rswr, rswz, 16) == 0);
    /* test secp384k1_i128_accum_mul */
    mulmod256(rswr, rsb, rsc, NULL);
    add256(rswr, rswr, rswa);
    if (int256is127(rswr)) {
        swz = swa;
        secp384k1_i128_accum_mul(&swz, sb, sc);
        load256i128(rswz, &swz);
        CHECK(memcmp(rswr, rswz, 16) == 0);
    }
    /* test secp384k1_i128_det */
    {
        uint16_t rsd[16], rse[16], rst[32];
        int64_t sd = v[0], se = v[1];
        load256u64(rsd, sd, 1);
        load256u64(rse, se, 1);
        mulmod256(rst, rsc, rsd, NULL);
        neg256(rst, rst);
        mulmod256(rswr, rsb, rse, NULL);
        add256(rswr, rswr, rst);
        secp384k1_i128_det(&swz, sb, sc, sd, se);
        load256i128(rswz, &swz);
        CHECK(memcmp(rswr, rswz, 16) == 0);
    }
    /* test secp384k1_i128_rshift */
    rshift256(rswr, rswa, uc % 127, 1);
    swz = swa;
    secp384k1_i128_rshift(&swz, uc % 127);
    load256i128(rswz, &swz);
    CHECK(memcmp(rswr, rswz, 16) == 0);
    /* test secp384k1_i128_to_u64 */
    CHECK(secp384k1_i128_to_u64(&swa) == v[0]);
    /* test secp384k1_i128_from_i64 */
    secp384k1_i128_from_i64(&swz, sb);
    load256i128(rswz, &swz);
    CHECK(memcmp(rsb, rswz, 16) == 0);
    /* test secp384k1_i128_to_i64 */
    CHECK(secp384k1_i128_to_i64(&swz) == sb);
    /* test secp384k1_i128_eq_var */
    {
        int expect = (uc & 1);
        swz = swa;
        if (!expect) {
            /* Make sure swz != swa */
            uint64_t v0c = v[0], v1c = v[1];
            if (ub & 64) {
                v1c ^= (((uint64_t)1) << (ub & 63));
            } else {
                v0c ^= (((uint64_t)1) << (ub & 63));
            }
            secp384k1_i128_load(&swz, v1c, v0c);
        }
        CHECK(secp384k1_i128_eq_var(&swa, &swz) == expect);
    }
    /* test secp384k1_i128_check_pow2 (sign == 1) */
    {
        int expect = (uc & 1);
        int pos = ub % 127;
        if (expect) {
            /* If expect==1, set swz to exactly 2^pos. */
            uint64_t hi = 0;
            uint64_t lo = 0;
            if (pos >= 64) {
                hi = (((uint64_t)1) << (pos & 63));
            } else {
                lo = (((uint64_t)1) << (pos & 63));
            }
            secp384k1_i128_load(&swz, hi, lo);
        } else {
            /* If expect==0, set swz = swa, but update expect=1 if swa happens to equal 2^pos. */
            if (pos >= 64) {
                if ((v[1] == (((uint64_t)1) << (pos & 63))) && v[0] == 0) expect = 1;
            } else {
                if ((v[0] == (((uint64_t)1) << (pos & 63))) && v[1] == 0) expect = 1;
            }
            swz = swa;
        }
        CHECK(secp384k1_i128_check_pow2(&swz, pos, 1) == expect);
    }
    /* test secp384k1_i128_check_pow2 (sign == -1) */
    {
        int expect = (uc & 1);
        int pos = ub % 127;
        if (expect) {
            /* If expect==1, set swz to exactly -2^pos. */
            uint64_t hi = ~(uint64_t)0;
            uint64_t lo = ~(uint64_t)0;
            if (pos >= 64) {
                hi <<= (pos & 63);
                lo = 0;
            } else {
                lo <<= (pos & 63);
            }
            secp384k1_i128_load(&swz, hi, lo);
        } else {
            /* If expect==0, set swz = swa, but update expect=1 if swa happens to equal -2^pos. */
            if (pos >= 64) {
                if ((v[1] == ((~(uint64_t)0) << (pos & 63))) && v[0] == 0) expect = 1;
            } else {
                if ((v[0] == ((~(uint64_t)0) << (pos & 63))) && v[1] == ~(uint64_t)0) expect = 1;
            }
            swz = swa;
        }
        CHECK(secp384k1_i128_check_pow2(&swz, pos, -1) == expect);
    }
}

static void run_int128_tests(void) {
    {   /* secp384k1_u128_accum_mul */
        secp384k1_uint128 res;

        /* Check secp384k1_u128_accum_mul overflow */
        secp384k1_u128_mul(&res, UINT64_MAX, UINT64_MAX);
        secp384k1_u128_accum_mul(&res, UINT64_MAX, UINT64_MAX);
        CHECK(secp384k1_u128_to_u64(&res) == 2);
        CHECK(secp384k1_u128_hi_u64(&res) == 18446744073709551612U);
    }
    {   /* secp384k1_u128_accum_mul */
        secp384k1_int128 res;

        /* Compute INT128_MAX = 2^127 - 1 with secp384k1_i128_accum_mul */
        secp384k1_i128_mul(&res, INT64_MAX, INT64_MAX);
        secp384k1_i128_accum_mul(&res, INT64_MAX, INT64_MAX);
        CHECK(secp384k1_i128_to_u64(&res) == 2);
        secp384k1_i128_accum_mul(&res, 4, 9223372036854775807);
        secp384k1_i128_accum_mul(&res, 1, 1);
        CHECK(secp384k1_i128_to_u64(&res) == UINT64_MAX);
        secp384k1_i128_rshift(&res, 64);
        CHECK(secp384k1_i128_to_i64(&res) == INT64_MAX);

        /* Compute INT128_MIN = - 2^127 with secp384k1_i128_accum_mul */
        secp384k1_i128_mul(&res, INT64_MAX, INT64_MIN);
        CHECK(secp384k1_i128_to_u64(&res) == (uint64_t)INT64_MIN);
        secp384k1_i128_accum_mul(&res, INT64_MAX, INT64_MIN);
        CHECK(secp384k1_i128_to_u64(&res) == 0);
        secp384k1_i128_accum_mul(&res, 2, INT64_MIN);
        CHECK(secp384k1_i128_to_u64(&res) == 0);
        secp384k1_i128_rshift(&res, 64);
        CHECK(secp384k1_i128_to_i64(&res) == INT64_MIN);
    }
    {
        /* Randomized tests. */
        int i;
        for (i = 0; i < 256 * COUNT; ++i) run_int128_test_case();
    }
}
#endif

/***** SCALAR TESTS *****/

static void scalar_test(void) {
    secp384k1_scalar s;
    secp384k1_scalar s1;
    secp384k1_scalar s2;
    unsigned char c[48];

    testutil_random_scalar_order_test(&s);
    testutil_random_scalar_order_test(&s1);
    testutil_random_scalar_order_test(&s2);
    secp384k1_scalar_get_b48(c, &s2);

    {
        int i;
        secp384k1_scalar n;
        secp384k1_scalar_set_int(&n, 0);
        for (i = 0; i < 384; i += 4) {
            secp384k1_scalar t;
            int j;
            secp384k1_scalar_set_int(&t, secp384k1_scalar_get_bits_limb32(&s, 384 - 4 - i, 4));
            for (j = 0; j < 4; j++) {
                secp384k1_scalar_add(&n, &n, &n);
            }
            secp384k1_scalar_add(&n, &n, &t);
        }
        CHECK(secp384k1_scalar_eq(&n, &s));
    }

    {
        secp384k1_scalar n;
        int i = 0;
        secp384k1_scalar_set_int(&n, 0);
        while (i < 384) {
            secp384k1_scalar t;
            int j;
            int now = testrand_int(15) + 1;
            if (now + i > 384) {
                now = 384 - i;
            }
            secp384k1_scalar_set_int(&t, secp384k1_scalar_get_bits_var(&s, 384 - now - i, now));
            for (j = 0; j < now; j++) {
                secp384k1_scalar_add(&n, &n, &n);
            }
            secp384k1_scalar_add(&n, &n, &t);
            i += now;
        }
        CHECK(secp384k1_scalar_eq(&n, &s));
    }

    {
        secp384k1_scalar r1, r2;
        secp384k1_scalar_add(&r1, &s1, &s2);
        secp384k1_scalar_add(&r2, &s2, &s1);
        CHECK(secp384k1_scalar_eq(&r1, &r2));
    }

    {
        secp384k1_scalar r1, r2;
        secp384k1_scalar b;
        int i;
        int bit = testrand_int(384);
        secp384k1_scalar_set_int(&b, 1);
        CHECK(secp384k1_scalar_is_one(&b));
        for (i = 0; i < bit; i++) {
            secp384k1_scalar_add(&b, &b, &b);
        }
        r1 = s1;
        r2 = s1;
        if (!secp384k1_scalar_add(&r1, &r1, &b)) {
            secp384k1_scalar_cadd_bit(&r2, bit, 1);
            CHECK(secp384k1_scalar_eq(&r1, &r2));
            secp384k1_scalar_cadd_bit(&r2, bit, 0);
            CHECK(secp384k1_scalar_eq(&r1, &r2));
        }
    }

    {
        secp384k1_scalar r1, r2;
        secp384k1_scalar_mul(&r1, &s1, &s2);
        secp384k1_scalar_mul(&r2, &s2, &s1);
        CHECK(secp384k1_scalar_eq(&r1, &r2));
    }

    {
        secp384k1_scalar r1, r2;
        secp384k1_scalar_add(&r1, &s1, &s2);
        secp384k1_scalar_add(&r1, &r1, &s);
        secp384k1_scalar_add(&r2, &s2, &s);
        secp384k1_scalar_add(&r2, &s1, &r2);
        CHECK(secp384k1_scalar_eq(&r1, &r2));
    }

    {
        secp384k1_scalar r1, r2;
        secp384k1_scalar_mul(&r1, &s1, &s2);
        secp384k1_scalar_mul(&r1, &r1, &s);
        secp384k1_scalar_mul(&r2, &s2, &s);
        secp384k1_scalar_mul(&r2, &s1, &r2);
        CHECK(secp384k1_scalar_eq(&r1, &r2));
    }

    {
        secp384k1_scalar r1, r2, t;
        secp384k1_scalar_add(&r1, &s1, &s2);
        secp384k1_scalar_mul(&r1, &r1, &s);
        secp384k1_scalar_mul(&r2, &s1, &s);
        secp384k1_scalar_mul(&t, &s2, &s);
        secp384k1_scalar_add(&r2, &r2, &t);
        CHECK(secp384k1_scalar_eq(&r1, &r2));
    }

    {
        secp384k1_scalar r1;
        secp384k1_scalar_mul(&r1, &s1, &secp384k1_scalar_one);
        CHECK(secp384k1_scalar_eq(&r1, &s1));
    }

    {
        secp384k1_scalar r1;
        secp384k1_scalar_add(&r1, &s1, &secp384k1_scalar_zero);
        CHECK(secp384k1_scalar_eq(&r1, &s1));
    }

    {
        secp384k1_scalar r1;
        secp384k1_scalar_mul(&r1, &s1, &secp384k1_scalar_zero);
        CHECK(secp384k1_scalar_eq(&r1, &secp384k1_scalar_zero));
    }

    {
        secp384k1_scalar r;
        secp384k1_scalar_add(&r, &s, &s);
        secp384k1_scalar_half(&r, &r);
        CHECK(secp384k1_scalar_eq(&r, &s));
    }
}

static void run_scalar_set_b48_seckey_tests(void) {
    unsigned char b48[48];
    secp384k1_scalar s1;
    secp384k1_scalar s2;

    testutil_random_scalar_order_b48(b48);
    secp384k1_scalar_set_b48(&s1, b48, NULL);
    CHECK(secp384k1_scalar_set_b48_seckey(&s2, b48) == 1);
    CHECK(secp384k1_scalar_eq(&s1, &s2) == 1);

    memset(b48, 0, sizeof(b48));
    CHECK(secp384k1_scalar_set_b48_seckey(&s2, b48) == 0);
    memset(b48, 0xFF, sizeof(b48));
    CHECK(secp384k1_scalar_set_b48_seckey(&s2, b48) == 0);
}

static void test_scalar_check_overflow(void) {
    secp384k1_scalar s;
    const secp384k1_scalar n_minus_1 = SECP384K1_SCALAR_CONST(
        0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL,
        0xffffffffUL, 0xfffffffeUL, 0x86e73471UL, 0x8d057d60UL,
        0x8e671161UL, 0x9496b499UL, 0x3b7dddc7UL, 0x1b3d1466UL
    );
    const secp384k1_scalar n = SECP384K1_SCALAR_CONST(
        0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL,
        0xffffffffUL, 0xfffffffeUL, 0x86e73471UL, 0x8d057d60UL,
        0x8e671161UL, 0x9496b499UL, 0x3b7dddc7UL, 0x1b3d1467UL
    );
    const secp384k1_scalar n_plus_1 = SECP384K1_SCALAR_CONST(
        0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL,
        0xffffffffUL, 0xfffffffeUL, 0x86e73471UL, 0x8d057d60UL,
        0x8e671161UL, 0x9496b499UL, 0x3b7dddc7UL, 0x1b3d1468UL
    );
    const secp384k1_scalar max = SECP384K1_SCALAR_CONST(
        0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL,
        0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL,
        0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL
    );

    int i;

    secp384k1_scalar_set_int(&s, 0);
    CHECK(secp384k1_scalar_check_overflow(&s) == 0);
    CHECK(secp384k1_scalar_check_overflow(&n_minus_1) == 0);
    CHECK(secp384k1_scalar_check_overflow(&n) == 1);
    CHECK(secp384k1_scalar_check_overflow(&n_plus_1) == 1);
    CHECK(secp384k1_scalar_check_overflow(&max) == 1);

    for (i = 0; i < 2 * COUNT; i++) {
        int expected_overflow;
        int overflow = 0;
        unsigned char b48[48];

        testrand384(b48);

        if (i % 2 == 0) {
            memset(b48, 0xFF, 24);
        }

        expected_overflow = (memcmp(b48, secp384k1_group_order_bytes, 48) >= 0);

        secp384k1_scalar_set_b48(&s, b48, &overflow);
        CHECK(overflow == expected_overflow);
    }
}

static void run_scalar_tests(void) {
    int i;

    test_scalar_check_overflow();

    for (i = 0; i < 128 * COUNT; i++) {
        scalar_test();
    }
    for (i = 0; i < COUNT; i++) {
        run_scalar_set_b48_seckey_tests();
    }

    {
        secp384k1_scalar zero, one;

        CHECK(secp384k1_scalar_is_zero(&secp384k1_scalar_zero));
        secp384k1_scalar_set_int(&zero, 0);
        CHECK(secp384k1_scalar_eq(&zero, &secp384k1_scalar_zero));

        CHECK(secp384k1_scalar_is_one(&secp384k1_scalar_one));
        secp384k1_scalar_set_int(&one, 1);
        CHECK(secp384k1_scalar_eq(&one, &secp384k1_scalar_one));
    }

    {
        secp384k1_scalar o;
        secp384k1_scalar_negate(&o, &secp384k1_scalar_one);
        secp384k1_scalar_add(&o, &o, &secp384k1_scalar_one);
        CHECK(secp384k1_scalar_is_zero(&o));
        secp384k1_scalar_negate(&o, &o);
        CHECK(secp384k1_scalar_is_zero(&o));
    }

    {
        static const secp384k1_scalar HALF_TESTS[] = {
            SECP384K1_SCALAR_CONST(0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL),
            SECP384K1_SCALAR_CONST(0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000001UL),
            SECP384K1_SCALAR_CONST(0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xfffffffeUL, 0x86e73471UL, 0x8d057d60UL, 0x8e671161UL, 0x9496b499UL, 0x3b7dddc7UL, 0x1b3d1466UL),
            SECP384K1_SCALAR_CONST(0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xfffffffeUL, 0x86e73471UL, 0x8d057d60UL, 0x8e671161UL, 0x9496b499UL, 0x3b7dddc7UL, 0x1b3d1465UL),
            SECP384K1_SCALAR_CONST(0x7fffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0x43739a38UL, 0xc682beb0UL, 0x473388b0UL, 0xca4b5a4cUL, 0x9dbeeee3UL, 0x8d9e8a33UL),
            SECP384K1_SCALAR_CONST(0x7fffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0x43739a38UL, 0xc682beb0UL, 0x473388b0UL, 0xca4b5a4cUL, 0x9dbeeee3UL, 0x8d9e8a34UL),
            SECP384K1_SCALAR_CONST(0x80000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL),
            SECP384K1_SCALAR_CONST(0x7fffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL)
        };
        unsigned n;
        for (n = 0; n < ARRAY_SIZE(HALF_TESTS); ++n) {
            secp384k1_scalar s;
            secp384k1_scalar_half(&s, &HALF_TESTS[n]);
            secp384k1_scalar_add(&s, &s, &s);
            CHECK(secp384k1_scalar_eq(&s, &HALF_TESTS[n]));
            secp384k1_scalar_add(&s, &s, &s);
            secp384k1_scalar_half(&s, &s);
            CHECK(secp384k1_scalar_eq(&s, &HALF_TESTS[n]));
        }
    }

    {
        secp384k1_scalar x;
        secp384k1_scalar y;
        secp384k1_scalar z;
        secp384k1_scalar zz;
        secp384k1_scalar r1;
        secp384k1_scalar r2;
        secp384k1_scalar zzv;
        int overflow;
        unsigned char chal[33][2][48] = {
            {{
              0x1f, 0xfc, 0x00, 0x7f, 0x7f, 0x80, 0xe0, 0x1f,
              0xfe, 0x01, 0x00, 0x7f, 0x7f, 0x03, 0x7f, 0xff,
              0xff, 0x01, 0x7f, 0xfe, 0x00, 0x1f, 0x01, 0xff,
              0xfe, 0x03, 0xe0, 0x03, 0xfc, 0xfc, 0x01, 0x7f,
              0xe0, 0xfe, 0x03, 0xe0, 0xff, 0xfe, 0x7f, 0x00,
              0xe0, 0xe0, 0x1f, 0xff, 0x03, 0xfe, 0x80, 0x1f
             },
             {
              0xe0, 0xff, 0x7f, 0x03, 0xfe, 0xfc, 0xe0, 0x80,
              0x7f, 0x1f, 0xfc, 0xfc, 0x00, 0xfc, 0x80, 0xfc,
              0xff, 0x7f, 0x7f, 0x03, 0xe0, 0x80, 0xfc, 0x03,
              0xe0, 0x00, 0x80, 0xfe, 0x1f, 0xff, 0xe0, 0x1f,
              0x1f, 0xe0, 0x1f, 0xff, 0x7f, 0x80, 0xff, 0xfe,
              0x01, 0x01, 0x01, 0x01, 0x01, 0x7f, 0x80, 0xe0
             }},
            {{
              0x7f, 0xe0, 0x03, 0xfc, 0xe0, 0x03, 0x03, 0x01,
              0xff, 0xfe, 0xfc, 0x03, 0x00, 0xfe, 0x1f, 0xff,
              0x01, 0xe0, 0xff, 0x00, 0x1f, 0x00, 0xe0, 0x7f,
              0xff, 0x00, 0xfe, 0xff, 0x80, 0xff, 0x01, 0x00,
              0x7f, 0xfc, 0xfc, 0xe0, 0x00, 0x7f, 0x80, 0xff,
              0xe0, 0x00, 0x01, 0xfc, 0x80, 0x1f, 0x03, 0x1f
             },
             {
              0x7f, 0xff, 0xff, 0x1f, 0xfc, 0x01, 0x80, 0x7f,
              0x00, 0x80, 0x7f, 0x01, 0x01, 0x03, 0x03, 0x80,
              0xfc, 0x1f, 0xe0, 0xff, 0xff, 0x80, 0xe0, 0xfc,
              0x01, 0xfc, 0xe0, 0x1f, 0xfe, 0x7f, 0xe0, 0x7f,
              0xff, 0xfc, 0xff, 0x01, 0x80, 0xfe, 0x80, 0x7f,
              0x80, 0xe0, 0x00, 0xe0, 0xfc, 0xff, 0xfe, 0xfe
             }},
            {{
              0xfe, 0xfe, 0x80, 0xe0, 0xff, 0x1f, 0xfc, 0x7f,
              0x80, 0xff, 0x03, 0xff, 0x00, 0xfc, 0xfe, 0xe0,
              0xe0, 0x00, 0x03, 0x03, 0x80, 0x03, 0x00, 0xfc,
              0x01, 0x01, 0xe0, 0x80, 0x03, 0xfc, 0x1f, 0x00,
              0xe0, 0x1f, 0xfc, 0x01, 0x1f, 0xff, 0xfe, 0x01,
              0x7f, 0x01, 0xfe, 0x03, 0xff, 0x03, 0xfe, 0x00
             },
             {
              0xe0, 0x00, 0x7f, 0x80, 0xfe, 0x7f, 0x03, 0x03,
              0x00, 0xe0, 0x7f, 0x03, 0x7f, 0x80, 0x00, 0x1f,
              0x00, 0xfe, 0xe0, 0x80, 0xe0, 0xff, 0xfe, 0x7f,
              0x7f, 0xfc, 0xe0, 0x80, 0x00, 0x7f, 0x80, 0x03,
              0x7f, 0x03, 0xfc, 0x03, 0x03, 0x01, 0x03, 0x01,
              0x03, 0x7f, 0xff, 0xe0, 0x1f, 0xfc, 0x00, 0xff
             }},
            {{
              0x80, 0xff, 0xfc, 0x00, 0xfe, 0x1f, 0x7f, 0x1f,
              0xfe, 0x1f, 0xfc, 0xfc, 0xfc, 0x80, 0xfe, 0x7f,
              0xfc, 0xfe, 0xff, 0x00, 0xfe, 0xfe, 0xfc, 0x03,
              0x03, 0x1f, 0x80, 0x80, 0x80, 0xe0, 0x7f, 0xfe,
              0x7f, 0xfe, 0x00, 0x01, 0x00, 0x7f, 0x80, 0xe0,
              0x1f, 0xfe, 0xfe, 0x03, 0x01, 0xfc, 0xe0, 0x7f
             },
             {
              0x7f, 0xe0, 0xfe, 0x01, 0xfe, 0xe0, 0x01, 0xe0,
              0x01, 0xfe, 0x80, 0xff, 0x80, 0xfe, 0x1f, 0xfc,
              0xff, 0xe0, 0xff, 0xe0, 0xff, 0x00, 0xfc, 0xfc,
              0x03, 0x7f, 0xfe, 0x7f, 0x03, 0x00, 0x03, 0x00,
              0xfe, 0x1f, 0x7f, 0xfe, 0x03, 0x01, 0xfe, 0xff,
              0x01, 0x1f, 0xe0, 0xff, 0x7f, 0xff, 0x00, 0xfc
             }},
            {{
              0xe0, 0x01, 0xe0, 0x7f, 0x80, 0xfe, 0xfe, 0x80,
              0xfc, 0xff, 0x1f, 0x03, 0x01, 0x1f, 0xfe, 0xfe,
              0xff, 0x03, 0xe0, 0x80, 0xfc, 0xe0, 0x03, 0xfc,
              0x00, 0x03, 0x00, 0xff, 0x7f, 0xfe, 0x7f, 0x03,
              0x03, 0x7f, 0x80, 0xff, 0xfc, 0xe0, 0x1f, 0x01,
              0xfc, 0xfc, 0xff, 0x80, 0xff, 0x1f, 0xff, 0xfe
             },
             {
              0x1f, 0x7f, 0x00, 0x00, 0xff, 0xfc, 0x1f, 0xfe,
              0xff, 0xfe, 0x03, 0x80, 0x01, 0x01, 0x00, 0x01,
              0x7f, 0x7f, 0xfe, 0xe0, 0x1f, 0xfc, 0x03, 0x80,
              0x01, 0xff, 0x80, 0x7f, 0x1f, 0xfc, 0x00, 0xff,
              0x80, 0xfe, 0xfe, 0x00, 0xe0, 0x00, 0xff, 0x80,
              0x7f, 0x01, 0x00, 0x03, 0xff, 0xfc, 0xfc, 0x7f
             }},
            {{
              0xe0, 0xfe, 0xfc, 0x7f, 0x80, 0x00, 0xfc, 0x03,
              0xfe, 0x7f, 0x01, 0x1f, 0x00, 0x01, 0x03, 0xe0,
              0x80, 0x80, 0x80, 0xff, 0x00, 0x00, 0xe0, 0xfc,
              0xfe, 0xfc, 0x03, 0x1f, 0x80, 0x00, 0x00, 0xfe,
              0x01, 0x00, 0x80, 0x01, 0xe0, 0x00, 0x80, 0xe0,
              0xfc, 0xfc, 0xfe, 0x01, 0xff, 0x01, 0x80, 0x00
             },
             {
              0xe0, 0x1f, 0x01, 0xfc, 0x80, 0xfe, 0xff, 0xff,
              0xfe, 0x01, 0x01, 0x00, 0x7f, 0x7f, 0x7f, 0x7f,
              0xff, 0x1f, 0xe0, 0xe0, 0x80, 0xe0, 0x01, 0xfc,
              0x03, 0x80, 0x1f, 0x7f, 0x00, 0x03, 0xe0, 0x80,
              0xfc, 0x03, 0x03, 0x01, 0x01, 0xff, 0x03, 0x00,
              0x80, 0xfe, 0x7f, 0xe0, 0x03, 0x01, 0x80, 0x03
             }},
            {{
              0x80, 0x1f, 0xfe, 0x1f, 0x03, 0x03, 0x01, 0xff,
              0x03, 0xfc, 0x7f, 0xe0, 0xff, 0x7f, 0x01, 0xfe,
              0xfc, 0x7f, 0xe0, 0x01, 0x7f, 0x01, 0x03, 0xfc,
              0xff, 0xfe, 0x7f, 0x03, 0x80, 0x1f, 0x01, 0x7f,
              0xe0, 0x1f, 0x03, 0xe0, 0x00, 0x1f, 0x03, 0x7f,
              0xff, 0x00, 0xe0, 0x1f, 0xfe, 0x80, 0x7f, 0x80
             },
             {
              0x00, 0xe0, 0x00, 0xfc, 0xfc, 0x1f, 0xfe, 0x01,
              0xfc, 0xfc, 0xfc, 0xfe, 0xff, 0xe0, 0xe0, 0x03,
              0x1f, 0xff, 0xfc, 0x1f, 0x1f, 0x7f, 0x80, 0xfe,
              0xfc, 0xfe, 0x7f, 0xfc, 0xe0, 0x80, 0x80, 0xfc,
              0xfc, 0xe0, 0x80, 0x01, 0x03, 0x01, 0xfe, 0x7f,
              0x1f, 0x80, 0xe0, 0xfc, 0x03, 0x01, 0x00, 0x00
             }},
            {{
              0x01, 0x00, 0x1f, 0x01, 0x00, 0xfc, 0x1f, 0x1f,
              0xe0, 0xfe, 0x1f, 0x03, 0xff, 0xfe, 0x03, 0x03,
              0xfe, 0x80, 0x80, 0xe0, 0x03, 0x01, 0x80, 0x1f,
              0x03, 0xe0, 0x1f, 0x03, 0x80, 0xff, 0x03, 0x7f,
              0x7f, 0xff, 0x03, 0x1f, 0x03, 0x80, 0xff, 0x80,
              0x03, 0xfe, 0xff, 0x03, 0xe0, 0x80, 0x00, 0xff
             },
             {
              0x1f, 0x00, 0x1f, 0x7f, 0xfe, 0x00, 0xe0, 0x80,
              0x80, 0xe0, 0x01, 0x00, 0xfc, 0x03, 0xfc, 0x01,
              0xfc, 0x7f, 0xfe, 0x01, 0xfc, 0x7f, 0xfe, 0xff,
              0x80, 0xfc, 0x1f, 0xfc, 0x03, 0x03, 0x01, 0x00,
              0xfe, 0x80, 0x7f, 0xe0, 0xff, 0x1f, 0x7f, 0x03,
              0x00, 0x1f, 0x80, 0xe0, 0x80, 0xfe, 0xff, 0x00
             }},
            {{
              0xe0, 0x03, 0x7f, 0x1f, 0x01, 0x01, 0xff, 0x7f,
              0x03, 0xe0, 0x03, 0x7f, 0xe0, 0x1f, 0x80, 0x00,
              0x7f, 0xfc, 0x1f, 0xe0, 0x03, 0xfe, 0x80, 0x00,
              0x03, 0xff, 0x1f, 0x1f, 0xe0, 0x00, 0x03, 0x1f,
              0x7f, 0xff, 0x01, 0x01, 0x80, 0x1f, 0xfe, 0xff,
              0x1f, 0xfc, 0x01, 0xfe, 0xfe, 0xfe, 0x1f, 0xfc
             },
             {
              0xfc, 0x03, 0x03, 0x00, 0x7f, 0x80, 0xfe, 0x03,
              0x1f, 0xfe, 0xfe, 0x01, 0xff, 0xe0, 0xfe, 0x1f,
              0x80, 0x80, 0xfe, 0x03, 0x03, 0xff, 0x03, 0x03,
              0xfc, 0x00, 0xfe, 0xfc, 0xe0, 0xfe, 0x7f, 0xe0,
              0x03, 0xfc, 0xe0, 0xfc, 0x00, 0xff, 0xfe, 0x80,
              0x03, 0x03, 0x00, 0xff, 0xff, 0x00, 0x80, 0x00
             }},
            {{
              0x01, 0x00, 0x1f, 0xfc, 0x1f, 0xe0, 0x7f, 0x01,
              0x1f, 0x7f, 0xff, 0x01, 0x03, 0x1f, 0x00, 0x80,
              0xe0, 0x1f, 0x80, 0x7f, 0x00, 0x00, 0x80, 0x01,
              0xff, 0x00, 0x1f, 0x80, 0xfc, 0xfc, 0xfe, 0x01,
              0x1f, 0xff, 0x7f, 0xfc, 0xfc, 0x1f, 0x03, 0xe0,
              0x1f, 0x80, 0x7f, 0xfc, 0x1f, 0xe0, 0x01, 0x00
             },
             {
              0xfc, 0xff, 0x7f, 0x1f, 0xff, 0x80, 0x03, 0xe0,
              0x1f, 0x01, 0x00, 0xfc, 0x7f, 0xfe, 0x80, 0x80,
              0x1f, 0x00, 0xff, 0x1f, 0xfc, 0xfe, 0xff, 0x80,
              0xfc, 0x1f, 0x7f, 0xff, 0xe0, 0x7f, 0xe0, 0x00,
              0x01, 0x1f, 0xe0, 0xff, 0xfc, 0x00, 0x00, 0x01,
              0xfc, 0xfc, 0x1f, 0x01, 0x7f, 0x03, 0x01, 0x01
             }},
            {{
              0x80, 0x7f, 0x80, 0x01, 0xff, 0x01, 0xff, 0x01,
              0x1f, 0x01, 0x03, 0xe0, 0x00, 0x03, 0x03, 0xff,
              0x1f, 0x7f, 0x7f, 0x00, 0x7f, 0x7f, 0xff, 0x00,
              0x00, 0xfc, 0x01, 0x00, 0x80, 0xfe, 0xff, 0x80,
              0xe0, 0xe0, 0x00, 0xfc, 0xe0, 0x1f, 0xfe, 0xfe,
              0x1f, 0x7f, 0xfe, 0x03, 0x80, 0x1f, 0x00, 0x1f
             },
             {
              0xfc, 0xfe, 0x01, 0xff, 0xfc, 0xfe, 0x80, 0x00,
              0x1f, 0x80, 0x80, 0x80, 0x00, 0x1f, 0x03, 0x01,
              0x80, 0xe0, 0xe0, 0x01, 0xff, 0xfe, 0xfe, 0x00,
              0xff, 0x7f, 0x1f, 0x80, 0xe0, 0xfc, 0xe0, 0x03,
              0xff, 0x80, 0x00, 0xfc, 0x7f, 0xfe, 0x7f, 0x03,
              0x1f, 0xe0, 0xe0, 0xfe, 0x1f, 0xfc, 0xfc, 0x1f
             }},
            {{
              0x03, 0x1f, 0x1f, 0xe0, 0x03, 0x7f, 0x80, 0xfe,
              0x7f, 0xff, 0xe0, 0x03, 0x1f, 0xff, 0x00, 0x03,
              0x7f, 0xfe, 0x80, 0xfe, 0x00, 0xe0, 0x1f, 0x00,
              0x00, 0x7f, 0x00, 0x7f, 0xff, 0xfe, 0x1f, 0xfe,
              0x00, 0xfc, 0x00, 0xfe, 0x80, 0x1f, 0xff, 0x00,
              0x00, 0x1f, 0xfe, 0xfe, 0x00, 0xff, 0x00, 0xfe
             },
             {
              0xfc, 0xff, 0xff, 0xff, 0xe0, 0xff, 0x1f, 0xff,
              0xe0, 0x01, 0x03, 0x03, 0xff, 0x00, 0xff, 0x1f,
              0xfc, 0xfe, 0x00, 0xff, 0x00, 0x80, 0x03, 0x80,
              0xe0, 0x7f, 0x03, 0xfe, 0xe0, 0xfc, 0x80, 0x7f,
              0x01, 0x03, 0xfe, 0x00, 0x1f, 0x80, 0x03, 0x7f,
              0xfe, 0x80, 0xfe, 0x7f, 0xff, 0x01, 0xfc, 0xfe
             }},
            {{
              0xff, 0xff, 0xfc, 0x01, 0xfe, 0x80, 0x7f, 0x03,
              0x03, 0x80, 0x80, 0xfe, 0x7f, 0xff, 0x1f, 0xfc,
              0x7f, 0x1f, 0xfc, 0x01, 0x80, 0x80, 0xe0, 0x01,
              0x80, 0x7f, 0x03, 0x01, 0xff, 0xfe, 0xfe, 0xff,
              0x7f, 0x03, 0x7f, 0xfe, 0xe0, 0xfe, 0x00, 0xfe,
              0xe0, 0xfe, 0x03, 0x00, 0xe0, 0x03, 0x1f, 0xe0
             },
             {
              0xfe, 0xfc, 0xfe, 0x00, 0x1f, 0x7f, 0xe0, 0xfe,
              0x7f, 0x01, 0x03, 0x03, 0xff, 0x01, 0xff, 0x03,
              0x7f, 0x80, 0x1f, 0x1f, 0x7f, 0x03, 0xe0, 0x1f,
              0x03, 0x01, 0xfc, 0x7f, 0x03, 0x01, 0xff, 0xfc,
              0x00, 0x7f, 0x03, 0xfc, 0x03, 0xfe, 0xfe, 0xe0,
              0x01, 0xfe, 0xfc, 0xe0, 0x01, 0x00, 0x7f, 0xfc
             }},
            {{
              0xff, 0xfe, 0xff, 0x7f, 0x00, 0x03, 0x00, 0xff,
              0xff, 0x7f, 0xff, 0x03, 0x00, 0x00, 0xff, 0xff,
              0x00, 0x00, 0x00, 0xfc, 0xfc, 0x01, 0x80, 0x7f,
              0x00, 0x1f, 0x7f, 0x80, 0x1f, 0x7f, 0x80, 0xe0,
              0xff, 0xff, 0x03, 0x80, 0x01, 0x7f, 0x03, 0xe0,
              0x00, 0x01, 0x03, 0xfc, 0xff, 0x1f, 0xff, 0x80
             },
             {
              0x01, 0xfc, 0xe0, 0x03, 0x7f, 0xfe, 0x03, 0xe0,
              0x7f, 0xe0, 0xfe, 0xff, 0xfe, 0x00, 0x03, 0x7f,
              0x00, 0xfc, 0x1f, 0xfc, 0x00, 0xfe, 0x01, 0xfe,
              0xff, 0xe0, 0x01, 0x80, 0xfc, 0xfe, 0x1f, 0x1f,
              0xff, 0xfc, 0x1f, 0x01, 0x7f, 0xff, 0xe0, 0xfe,
              0x00, 0x7f, 0x7f, 0x7f, 0xfc, 0x01, 0xfe, 0x7f
             }},
            {{
              0x01, 0xff, 0xff, 0xfc, 0xff, 0x1f, 0x03, 0x03,
              0x01, 0x03, 0xfe, 0xfe, 0x1f, 0xfc, 0x7f, 0x01,
              0xfc, 0x00, 0xe0, 0xff, 0xff, 0xfc, 0xfe, 0x1f,
              0xe0, 0x00, 0x00, 0x7f, 0x00, 0xfc, 0xfe, 0x1f,
              0x00, 0x00, 0xff, 0x80, 0x80, 0xfe, 0x7f, 0x80,
              0x03, 0x7f, 0x80, 0xff, 0x01, 0xe0, 0x03, 0x80
             },
             {
              0x01, 0x80, 0xfc, 0x03, 0x7f, 0x1f, 0x01, 0xfc,
              0x03, 0x80, 0x01, 0x00, 0x03, 0x80, 0x01, 0xfe,
              0xff, 0xe0, 0x00, 0x01, 0xe0, 0x7f, 0xff, 0x00,
              0x00, 0xfc, 0x00, 0xfe, 0xfe, 0x1f, 0xfe, 0xff,
              0xfe, 0x00, 0x1f, 0xe0, 0xfe, 0x01, 0x01, 0x00,
              0x01, 0x7f, 0xfe, 0x01, 0x01, 0x01, 0xfe, 0x01
             }},
            {{
              0xfc, 0xff, 0xff, 0xfe, 0xfc, 0x03, 0xfc, 0x7f,
              0xe0, 0x03, 0x1f, 0xfc, 0xe0, 0x1f, 0x80, 0xfe,
              0x01, 0xe0, 0xfc, 0xe0, 0xff, 0x00, 0xfe, 0x1f,
              0xff, 0xfc, 0x01, 0xe0, 0x03, 0x1f, 0x00, 0x7f,
              0xfc, 0x7f, 0x1f, 0x7f, 0xe0, 0x03, 0x1f, 0x00,
              0x7f, 0x80, 0x00, 0x7f, 0xff, 0x80, 0x80, 0x03
             },
             {
              0x00, 0x01, 0xfe, 0xfe, 0xfe, 0x7f, 0x00, 0x01,
              0xff, 0x03, 0x1f, 0xff, 0xe0, 0xe0, 0x7f, 0xff,
              0xe0, 0xfc, 0x00, 0xe0, 0x03, 0x03, 0x7f, 0x03,
              0xe0, 0xff, 0x03, 0xff, 0x1f, 0xfe, 0xff, 0x80,
              0xe0, 0x1f, 0xe0, 0x1f, 0xff, 0x80, 0x80, 0x03,
              0x80, 0xff, 0xff, 0x7f, 0x00, 0x1f, 0x00, 0x1f
             }},
            {{
              0x00, 0x01, 0x7f, 0x01, 0xff, 0x03, 0x03, 0xfc,
              0x1f, 0x03, 0x1f, 0xfc, 0x01, 0x7f, 0x03, 0x03,
              0x00, 0xe0, 0x00, 0x7f, 0x80, 0x1f, 0x1f, 0x03,
              0xfc, 0xfe, 0xff, 0xfc, 0xfe, 0x01, 0xff, 0xfc,
              0x00, 0x1f, 0xfe, 0xe0, 0xfc, 0x03, 0xe0, 0xfc,
              0x7f, 0x7f, 0x00, 0x80, 0x00, 0x7f, 0xe0, 0xfc
             },
             {
              0x00, 0x01, 0xfc, 0x01, 0x1f, 0xfe, 0x00, 0x00,
              0x03, 0xfc, 0x80, 0x7f, 0x01, 0xfe, 0x1f, 0xfc,
              0x03, 0x1f, 0xfe, 0xfe, 0x80, 0xfc, 0x80, 0x00,
              0x00, 0x1f, 0x80, 0x7f, 0x80, 0x7f, 0x01, 0x00,
              0xfc, 0xe0, 0x7f, 0xff, 0xe0, 0x01, 0x1f, 0xfe,
              0x01, 0x00, 0x1f, 0xfc, 0x1f, 0x00, 0xfc, 0x7f
             }},
            {{
              0xe0, 0xe0, 0x80, 0x7f, 0x00, 0xe0, 0xfe, 0xff,
              0xfe, 0x80, 0x7f, 0xfc, 0x80, 0xe0, 0x03, 0x00,
              0x7f, 0x00, 0xe0, 0xfc, 0x80, 0x7f, 0xfc, 0xfe,
              0x1f, 0x7f, 0x1f, 0xff, 0x03, 0x00, 0xff, 0x00,
              0xfc, 0xff, 0x1f, 0xfc, 0x7f, 0xfe, 0xfe, 0xff,
              0xfe, 0xfe, 0x1f, 0x03, 0xff, 0xfc, 0xfe, 0x00
             },
             {
              0x1f, 0xff, 0xfc, 0x7f, 0xe0, 0x7f, 0x7f, 0x1f,
              0xfc, 0xe0, 0x7f, 0x01, 0x80, 0xfc, 0x80, 0x00,
              0x00, 0x7f, 0x01, 0xe0, 0xfe, 0x00, 0x7f, 0xfc,
              0x01, 0x80, 0x80, 0x01, 0x01, 0x03, 0xff, 0x7f,
              0x1f, 0x7f, 0x01, 0x03, 0x01, 0xfe, 0x00, 0xff,
              0xff, 0xff, 0x80, 0x7f, 0x01, 0x7f, 0xe0, 0xfe
             }},
            {{
              0x1f, 0x7f, 0x1f, 0x80, 0xfe, 0x00, 0x03, 0xff,
              0x1f, 0xfc, 0x00, 0x7f, 0x00, 0x01, 0x7f, 0x03,
              0x01, 0xfe, 0x7f, 0x01, 0xfe, 0x7f, 0xff, 0xfc,
              0xff, 0xfe, 0x1f, 0xff, 0xff, 0x80, 0xfe, 0x7f,
              0x01, 0x01, 0xfe, 0xe0, 0x80, 0x01, 0x1f, 0x01,
              0x1f, 0x7f, 0x7f, 0xe0, 0x01, 0x1f, 0x7f, 0x7f
             },
             {
              0x7f, 0xfe, 0x1f, 0x01, 0x1f, 0xfe, 0x00, 0x01,
              0xff, 0xe0, 0x00, 0x03, 0xfe, 0x00, 0xfe, 0x03,
              0x03, 0x00, 0xff, 0x00, 0x00, 0x80, 0xff, 0xff,
              0x7f, 0x1f, 0x00, 0x00, 0xff, 0x7f, 0xfe, 0x80,
              0xe0, 0x00, 0xe0, 0xfc, 0xe0, 0xfc, 0x1f, 0xff,
              0xfe, 0x01, 0xff, 0xfc, 0x03, 0xfc, 0x01, 0x7f
             }},
            {{
              0x03, 0x03, 0xfe, 0x7f, 0x00, 0x00, 0xe0, 0x01,
              0x1f, 0x7f, 0xe0, 0xfe, 0x00, 0x1f, 0x00, 0x03,
              0x7f, 0xfe, 0xe0, 0xff, 0xe0, 0x01, 0x1f, 0x01,
              0x1f, 0x00, 0xe0, 0x80, 0xe0, 0x80, 0x7f, 0x03,
              0x80, 0x7f, 0x01, 0x80, 0xfc, 0x1f, 0x00, 0xe0,
              0xe0, 0x00, 0x03, 0x80, 0x1f, 0xe0, 0x1f, 0x1f
             },
             {
              0x80, 0xff, 0xff, 0xe0, 0x7f, 0x7f, 0x03, 0x1f,
              0x7f, 0xfe, 0xff, 0x01, 0x1f, 0x80, 0xfc, 0xff,
              0xfc, 0x7f, 0x01, 0xe0, 0xfc, 0x01, 0x7f, 0x80,
              0x00, 0x01, 0x03, 0x1f, 0x80, 0x00, 0x7f, 0x80,
              0xff, 0xff, 0x01, 0x03, 0x7f, 0x01, 0xfc, 0x03,
              0x1f, 0x00, 0xe0, 0xe0, 0x7f, 0x80, 0xfc, 0xe0
             }},
            {{
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
             },
             {
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
              0x86, 0xe7, 0x34, 0x71, 0x8d, 0x05, 0x7d, 0x60,
              0x8e, 0x67, 0x11, 0x61, 0x94, 0x96, 0xb4, 0x99,
              0x3b, 0x7d, 0xdd, 0xc7, 0x1b, 0x3d, 0x14, 0x66
             }},
            {{
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
             },
             {
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
             }},
            {{
              0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
             },
             {
              0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
             }},
            {{
              0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0xff, 0x00
             },
             {
              0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0xff
             }},
            {{
              0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
             },
             {
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02
             }},
            {{
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
              0x86, 0xe7, 0x34, 0x71, 0x8d, 0x05, 0x7d, 0x60,
              0x8e, 0x67, 0x11, 0x61, 0x94, 0x96, 0xb4, 0x99,
              0x3b, 0x7d, 0xdd, 0xc7, 0x1b, 0x3d, 0x14, 0x66
             },
             {
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
             }},
            {{
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
              0x79, 0x18, 0xcb, 0x8e, 0x72, 0xfa, 0x82, 0x9f,
              0x71, 0x98, 0xee, 0x9e, 0x6b, 0x69, 0x4b, 0x66,
              0xc4, 0x82, 0x22, 0x38, 0xe4, 0xc2, 0xeb, 0x99
             },
             {
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
              0x79, 0x18, 0xcb, 0x8e, 0x72, 0xfa, 0x82, 0x9f,
              0x71, 0x98, 0xee, 0x9e, 0x6b, 0x69, 0x4b, 0x66,
              0xc4, 0x82, 0x22, 0x38, 0xe4, 0xc2, 0xeb, 0x99
             }},
            {{
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
             },
             {
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
             }},
            {{
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
             },
             {
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
             }},
            {{
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
             },
             {
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
             }},
            {{
              0x64, 0x17, 0xe7, 0x72, 0x52, 0xcb, 0xc9, 0x28,
              0xb6, 0xa9, 0x0c, 0xd6, 0x52, 0xf3, 0x6b, 0xb0,
              0xb6, 0x4e, 0xed, 0x39, 0xbc, 0xd2, 0x9d, 0x27,
              0x07, 0x4e, 0x3e, 0x53, 0x6b, 0xaf, 0x28, 0xa6,
              0x75, 0x54, 0xcd, 0xe7, 0xaa, 0xe2, 0x2a, 0xd4,
              0xd7, 0x45, 0x1e, 0x98, 0x6a, 0xa8, 0x07, 0xc8
             },
             {
              0x64, 0x17, 0xe7, 0x72, 0x52, 0xcb, 0xc9, 0x28,
              0xb6, 0xa9, 0x0c, 0xd6, 0x52, 0xf3, 0x6b, 0xb0,
              0xb6, 0x4e, 0xed, 0x39, 0xbc, 0xd2, 0x9d, 0x27,
              0x07, 0x4e, 0x3e, 0x53, 0x6b, 0xaf, 0x28, 0xa6,
              0x75, 0x54, 0xcd, 0xe7, 0xaa, 0xe2, 0x2a, 0xd4,
              0xd7, 0x45, 0x1e, 0x98, 0x6a, 0xa8, 0x07, 0xc8
             }},
            {{
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
              0x86, 0xe7, 0x34, 0x71, 0x8d, 0x05, 0x7d, 0x60,
              0x8e, 0x67, 0x11, 0x61, 0x94, 0x96, 0xb4, 0x99,
              0x3b, 0x7d, 0xdd, 0xc7, 0x1b, 0x3d, 0x14, 0x65
             },
             {
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
              0x86, 0xe7, 0x34, 0x71, 0x8d, 0x05, 0x7d, 0x60,
              0x8e, 0x67, 0x11, 0x61, 0x94, 0x96, 0xb4, 0x99,
              0x3b, 0x7d, 0xdd, 0xc7, 0x1b, 0x3d, 0x14, 0x65
             }},
            {{
              0xe3, 0x0b, 0x85, 0xa1, 0xf2, 0x43, 0xaf, 0x09,
              0x65, 0x47, 0xa2, 0xe2, 0x52, 0x67, 0xa9, 0xf0,
              0xf0, 0x8d, 0xf0, 0x4f, 0x39, 0x96, 0xd1, 0x75,
              0x37, 0x76, 0xfa, 0xcc, 0x24, 0xe4, 0xe1, 0x66,
              0xc8, 0xe3, 0x1c, 0xf5, 0x24, 0xca, 0x5b, 0x84,
              0xff, 0x6d, 0xcf, 0x98, 0x97, 0xa6, 0x12, 0xd6
             },
             {
              0xf6, 0x82, 0x73, 0x6b, 0x7e, 0x0c, 0xd4, 0xb3,
              0x72, 0xab, 0x08, 0xc8, 0x4c, 0x40, 0x41, 0x37,
              0x4c, 0xf2, 0xa1, 0x8b, 0x94, 0x43, 0xb7, 0x24,
              0xe3, 0x2a, 0xb5, 0x0d, 0xbd, 0x33, 0xbe, 0x4c,
              0x03, 0x8a, 0xe8, 0xe0, 0xee, 0x7a, 0xd7, 0x18,
              0xc9, 0x5b, 0xdf, 0xee, 0x1e, 0xaa, 0x76, 0xd3
             }}
        };
        unsigned char res[33][2][48] = {
            {{
              0xbb, 0x7d, 0xc8, 0x91, 0xc1, 0x9d, 0x2a, 0x31,
              0xc0, 0x51, 0xd8, 0xac, 0x76, 0x3f, 0xd2, 0xce,
              0xf0, 0x12, 0xd8, 0x8d, 0x5f, 0xa9, 0xb9, 0x36,
              0xba, 0x67, 0x19, 0x69, 0xcf, 0x78, 0x60, 0xa8,
              0x4e, 0x94, 0x13, 0xff, 0x0b, 0x32, 0x13, 0x82,
              0xad, 0x1a, 0x90, 0x20, 0xa5, 0x31, 0x31, 0x7d
             },
             {
              0xce, 0xc2, 0x0c, 0xd4, 0x8a, 0xc6, 0xd1, 0xe7,
              0xcc, 0x92, 0x0c, 0x02, 0xde, 0xb4, 0x33, 0xcd,
              0xb9, 0xa7, 0x85, 0x25, 0x60, 0xe8, 0xe0, 0x81,
              0x5e, 0x18, 0x6d, 0x2b, 0x30, 0x54, 0x82, 0xf8,
              0x1b, 0xa0, 0x78, 0xf0, 0xed, 0xb7, 0xb3, 0x24,
              0x36, 0xc8, 0x9f, 0xe0, 0x92, 0x82, 0xb7, 0x79
             }},
            {{
              0x3e, 0x28, 0xa6, 0x9e, 0xfc, 0x83, 0x0f, 0x4b,
              0x1c, 0xa2, 0xe4, 0xc8, 0x90, 0x8b, 0x27, 0x09,
              0x99, 0xa1, 0x0b, 0x5f, 0xbb, 0x43, 0x98, 0x30,
              0x76, 0x79, 0x8a, 0x6f, 0x65, 0x12, 0x89, 0xf8,
              0x29, 0xe5, 0xf8, 0x4f, 0xe1, 0x35, 0xe6, 0x7a,
              0x69, 0x19, 0x31, 0x7a, 0x89, 0xa7, 0x97, 0x96
             },
             {
              0xc8, 0x5d, 0x3b, 0x99, 0x34, 0x0f, 0x16, 0xa8,
              0x07, 0x87, 0x9b, 0x96, 0x9c, 0x40, 0x79, 0x41,
              0x5a, 0x78, 0x85, 0x14, 0x0f, 0x7a, 0xc4, 0x3b,
              0x8e, 0x1d, 0x2b, 0xe5, 0x0c, 0xcc, 0xb5, 0xe2,
              0x16, 0xc9, 0x0b, 0x50, 0xde, 0xa4, 0x82, 0xae,
              0x3d, 0x99, 0x57, 0x35, 0x41, 0x49, 0x60, 0xf9
             }},
            {{
              0x93, 0x40, 0x57, 0x93, 0xfa, 0x39, 0xa3, 0x64,
              0x11, 0x38, 0xba, 0xfe, 0xd4, 0x1d, 0x26, 0xfb,
              0x4b, 0x19, 0x99, 0x1c, 0x77, 0x12, 0x1e, 0xf9,
              0x09, 0x42, 0x3f, 0x87, 0x17, 0x7c, 0x1d, 0x0e,
              0x23, 0x90, 0xa8, 0xa3, 0x42, 0x7f, 0xa9, 0x17,
              0x37, 0x55, 0x04, 0x76, 0x18, 0x1c, 0x17, 0x0d
             },
             {
              0x82, 0x21, 0x38, 0xa7, 0xdd, 0x93, 0xb6, 0xce,
              0x2e, 0xbe, 0xf7, 0x1b, 0x79, 0x28, 0x46, 0x1d,
              0x62, 0x06, 0xec, 0xab, 0xba, 0xf7, 0xdb, 0xe5,
              0x2c, 0xb9, 0x24, 0xa2, 0xb5, 0x3c, 0x9e, 0xc5,
              0x8e, 0x10, 0x22, 0x33, 0xd1, 0xda, 0x80, 0xad,
              0x5f, 0x1c, 0xf8, 0x97, 0x55, 0x7a, 0xb1, 0x99
             }},
            {{
              0x8b, 0x16, 0x15, 0xcd, 0x09, 0x2b, 0x08, 0x08,
              0xd0, 0x97, 0xe9, 0x25, 0x88, 0xfb, 0xbc, 0x9d,
              0xf1, 0xde, 0xe8, 0xfc, 0x77, 0x0e, 0x3c, 0x51,
              0xd9, 0x09, 0x8f, 0x96, 0xdc, 0xb8, 0x9c, 0xd9,
              0xa4, 0x58, 0xd7, 0xff, 0xd1, 0x18, 0x6e, 0x0c,
              0x36, 0x9b, 0x47, 0x1a, 0x75, 0x1c, 0x6b, 0x73
             },
             {
              0x24, 0x8a, 0xd1, 0x97, 0x68, 0x11, 0x0f, 0xd2,
              0x3b, 0x43, 0x8f, 0xb9, 0xf9, 0xd2, 0xf1, 0x41,
              0x89, 0x6f, 0x80, 0xf5, 0xce, 0x47, 0x03, 0xc7,
              0x9b, 0x79, 0xe2, 0xd7, 0xc1, 0x67, 0x23, 0x8b,
              0x80, 0xfd, 0x85, 0xe1, 0x57, 0xb3, 0x87, 0xd9,
              0x93, 0xb8, 0x3a, 0x78, 0x51, 0x31, 0x27, 0xf1
             }},
            {{
              0x64, 0x1c, 0x0e, 0x28, 0xcf, 0x0c, 0x6d, 0x36,
              0x70, 0x68, 0x24, 0x9d, 0x08, 0x70, 0x98, 0x93,
              0x01, 0xf0, 0x1a, 0x21, 0x37, 0x0e, 0xb8, 0x13,
              0x73, 0x94, 0x4c, 0x92, 0x5b, 0xdc, 0x4f, 0x6f,
              0x93, 0xd8, 0x17, 0x72, 0x25, 0x65, 0x5d, 0xdc,
              0x1c, 0x26, 0x35, 0x32, 0x6e, 0x33, 0xcf, 0x63
             },
             {
              0x96, 0x8e, 0x76, 0x35, 0x21, 0x0e, 0xd8, 0x38,
              0xc2, 0xfd, 0xa4, 0x21, 0xe7, 0x93, 0x8c, 0x2e,
              0x4e, 0x56, 0x90, 0xe6, 0x41, 0x00, 0x01, 0xf6,
              0x4d, 0xd2, 0xaf, 0xd2, 0x9d, 0x84, 0x11, 0xb6,
              0xde, 0x2a, 0x79, 0x98, 0x28, 0xbb, 0xed, 0xc0,
              0x08, 0x08, 0x82, 0xc0, 0x3f, 0xad, 0x0a, 0xb4
             }},
            {{
              0xc9, 0x62, 0x38, 0xb8, 0xc2, 0x53, 0x89, 0xbb,
              0x35, 0x69, 0x77, 0x39, 0x66, 0x09, 0x58, 0xb5,
              0xc5, 0x59, 0x63, 0x88, 0x0f, 0x60, 0x54, 0x62,
              0xb0, 0x6d, 0x45, 0x06, 0x9c, 0x31, 0xbf, 0x98,
              0x6c, 0x98, 0xb5, 0x9d, 0x97, 0x56, 0x56, 0x02,
              0x45, 0x58, 0x54, 0x93, 0x04, 0x47, 0xaf, 0x84
             },
             {
              0xa9, 0xa5, 0x6b, 0xa1, 0x41, 0xa6, 0x37, 0x0e,
              0x3c, 0x1c, 0xbd, 0x5b, 0x44, 0x57, 0xfa, 0x19,
              0x0b, 0x7e, 0x35, 0x92, 0x65, 0x78, 0xb9, 0x5b,
              0x0f, 0x4e, 0xe2, 0x88, 0x6d, 0xbb, 0xe8, 0xc4,
              0x16, 0x4a, 0xc4, 0x36, 0x8d, 0xa9, 0x35, 0x6a,
              0x35, 0x50, 0x70, 0x28, 0x8e, 0x5b, 0xf9, 0x91
             }},
            {{
              0xb0, 0x61, 0x00, 0xf7, 0x9f, 0x25, 0x69, 0x0c,
              0x03, 0x8a, 0xbe, 0xfa, 0x1e, 0xf6, 0xb5, 0x99,
              0xd0, 0x98, 0xbe, 0xec, 0x15, 0xed, 0x51, 0x48,
              0xb2, 0x0f, 0xde, 0xf6, 0x6c, 0x89, 0x3b, 0x4e,
              0xd1, 0x05, 0xc3, 0x44, 0xb4, 0x61, 0x53, 0x27,
              0x83, 0x6a, 0xca, 0x7d, 0xfc, 0xbd, 0x30, 0x12
             },
             {
              0x83, 0xa5, 0xfb, 0x0c, 0x1a, 0x20, 0x80, 0x3d,
              0x03, 0x17, 0x8a, 0x80, 0x39, 0x01, 0xf7, 0x7e,
              0xf0, 0x59, 0x7b, 0x2b, 0x35, 0xe1, 0x50, 0xd4,
              0x98, 0xc0, 0xc9, 0x07, 0x63, 0xdc, 0xae, 0x39,
              0xf5, 0x31, 0xb6, 0x88, 0x35, 0xe7, 0xe6, 0x8c,
              0x31, 0x6e, 0x74, 0x91, 0x97, 0xf3, 0x42, 0x1d
             }},
            {{
              0xde, 0xed, 0x71, 0x1e, 0x8e, 0x95, 0xe5, 0x74,
              0x3c, 0x4d, 0x92, 0x70, 0x20, 0x90, 0x08, 0xd8,
              0x88, 0x4a, 0xd8, 0xcd, 0xec, 0x03, 0x21, 0xd7,
              0x10, 0x86, 0xb8, 0x3a, 0xa1, 0x81, 0xe8, 0xfe,
              0x06, 0xa8, 0x42, 0x45, 0x17, 0x77, 0x79, 0x6d,
              0x5a, 0x12, 0x42, 0x50, 0x3c, 0x95, 0x74, 0x17
             },
             {
              0x7b, 0x71, 0x42, 0x66, 0xfb, 0x05, 0xdf, 0x11,
              0xf0, 0xe5, 0x65, 0x8e, 0xcb, 0x45, 0x2e, 0xfd,
              0xfd, 0x8e, 0x60, 0xb8, 0x14, 0xfa, 0xdb, 0xeb,
              0x74, 0x1b, 0xb7, 0x33, 0x8b, 0xc0, 0x9e, 0xc7,
              0x6e, 0x35, 0xb5, 0x5a, 0x65, 0xb6, 0x34, 0x41,
              0xd5, 0x5f, 0x4c, 0xd9, 0x7e, 0xdc, 0x59, 0xf4
             }},
            {{
              0x74, 0x31, 0x61, 0xe4, 0xd5, 0xde, 0x87, 0xc8,
              0xc4, 0x65, 0x1d, 0xcc, 0x37, 0x97, 0x58, 0x31,
              0x96, 0x59, 0xf4, 0x32, 0x32, 0x01, 0xc1, 0x17,
              0x97, 0x5d, 0x75, 0xc6, 0xc4, 0xf1, 0x18, 0x74,
              0x41, 0xe4, 0xb8, 0x5d, 0xc0, 0x2e, 0x61, 0xc3,
              0x85, 0x5c, 0x9d, 0x1b, 0xee, 0x70, 0xb2, 0xb8
             },
             {
              0x80, 0x02, 0x57, 0x85, 0xf4, 0xfa, 0x27, 0x26,
              0x39, 0xc0, 0xee, 0x7f, 0x42, 0x04, 0x6a, 0xdd,
              0xa0, 0x78, 0x5b, 0x08, 0xb9, 0xdc, 0xc1, 0x84,
              0x61, 0x68, 0xba, 0xa4, 0x91, 0x42, 0x7e, 0x65,
              0x54, 0xa0, 0x9f, 0x3c, 0x43, 0x13, 0x59, 0xc7,
              0x1a, 0x24, 0x2b, 0x61, 0x1c, 0xd8, 0x00, 0xdc
             }},
            {{
              0x8a, 0x88, 0xec, 0x09, 0xea, 0xb3, 0x6a, 0x0d,
              0x0c, 0xe1, 0x5d, 0x51, 0x5b, 0x6f, 0xac, 0x9b,
              0xa8, 0xeb, 0x07, 0xac, 0xb9, 0xda, 0x1c, 0x5d,
              0xb3, 0x05, 0x3d, 0x14, 0x3a, 0x6d, 0x70, 0x0b,
              0xb2, 0xa8, 0x73, 0x78, 0x8b, 0x7c, 0xdf, 0x52,
              0x40, 0xb7, 0xb3, 0xe5, 0x75, 0x33, 0x9a, 0x4c
             },
             {
              0xc9, 0x97, 0x44, 0xdc, 0xe7, 0x6b, 0x71, 0x3f,
              0x69, 0x2d, 0x5e, 0x75, 0x32, 0x83, 0x82, 0xca,
              0xf0, 0x73, 0x4b, 0xb8, 0x78, 0xa4, 0xd1, 0x98,
              0xb9, 0x77, 0xc0, 0x74, 0xa3, 0x29, 0x55, 0x47,
              0x79, 0xcf, 0x34, 0x24, 0xb7, 0xd7, 0xb2, 0x9e,
              0x02, 0xee, 0x58, 0xe9, 0x94, 0x37, 0xb9, 0x7e
             }},
            {{
              0x26, 0x53, 0xf4, 0xb4, 0x96, 0x4a, 0x27, 0xa8,
              0xd7, 0xfb, 0x2d, 0x95, 0x8b, 0xcf, 0x6b, 0x05,
              0x8d, 0x3d, 0xed, 0xf9, 0x68, 0x95, 0x54, 0x49,
              0xae, 0xa7, 0x5c, 0x38, 0xf3, 0xf4, 0xf2, 0x6c,
              0xed, 0xfa, 0x05, 0xdb, 0xa2, 0xe7, 0xd1, 0xb8,
              0x42, 0xcb, 0xf6, 0x05, 0x44, 0x25, 0x99, 0xb5
             },
             {
              0xf4, 0x11, 0x70, 0x5f, 0x1b, 0x89, 0x0b, 0x90,
              0x48, 0x57, 0xbf, 0xdf, 0x8d, 0x21, 0x32, 0xf9,
              0xe1, 0x12, 0xc2, 0x58, 0x69, 0xe3, 0x7b, 0x8d,
              0xb7, 0xe8, 0x20, 0xc2, 0x40, 0x2e, 0xb3, 0x0c,
              0xfe, 0xc3, 0xc9, 0x16, 0x6f, 0x64, 0xf4, 0xa3,
              0x99, 0xa7, 0x52, 0xd6, 0x3e, 0x6b, 0x02, 0xde
             }},
            {{
              0x86, 0xb0, 0x3c, 0x44, 0x51, 0x82, 0x20, 0x64,
              0x9b, 0xeb, 0x01, 0x28, 0x84, 0x4c, 0x29, 0x9c,
              0x20, 0xe3, 0x66, 0x6b, 0xd4, 0xcc, 0x17, 0x52,
              0x6d, 0x6d, 0x13, 0xfa, 0x15, 0x5c, 0xc2, 0xa2,
              0xf2, 0x0b, 0x37, 0xe4, 0xac, 0x5f, 0x6b, 0xc4,
              0x54, 0xf6, 0xc7, 0x2f, 0x72, 0x00, 0x96, 0xa4
             },
             {
              0xed, 0xab, 0x96, 0x83, 0xf9, 0x91, 0xc5, 0xac,
              0x9e, 0x20, 0x7f, 0xf0, 0x4f, 0xc5, 0xad, 0x13,
              0x58, 0x36, 0xa3, 0x02, 0xdd, 0x0f, 0x71, 0xd6,
              0x36, 0x13, 0x7e, 0x6b, 0xf3, 0x11, 0xbb, 0xcf,
              0x03, 0x6c, 0x09, 0xd5, 0x27, 0xc2, 0x40, 0xfb,
              0xdf, 0x16, 0xf7, 0xed, 0x07, 0x46, 0x1c, 0x21
             }},
            {{
              0x50, 0x50, 0xb3, 0xc4, 0xe7, 0x13, 0xab, 0x70,
              0xe5, 0xa1, 0xfe, 0x06, 0x1b, 0x32, 0x8f, 0x0a,
              0x69, 0xba, 0x44, 0xb2, 0xb5, 0x2f, 0x8e, 0x84,
              0xa3, 0xbe, 0xee, 0x88, 0xcf, 0x18, 0xf2, 0x3a,
              0x4a, 0x97, 0x1d, 0x0a, 0x98, 0x5b, 0x4e, 0x5e,
              0x57, 0x16, 0x73, 0xc2, 0x4f, 0x39, 0x03, 0x76
             },
             {
              0x53, 0x86, 0x67, 0xe5, 0xd1, 0xae, 0xe6, 0xc0,
              0xcf, 0x41, 0xb1, 0xc3, 0x46, 0x22, 0xe9, 0x8d,
              0xf7, 0xa0, 0x23, 0xf1, 0xe2, 0x6c, 0x8d, 0x15,
              0x0e, 0xe7, 0x43, 0x89, 0x1b, 0x7a, 0xf4, 0x8e,
              0x16, 0x34, 0xc1, 0x27, 0x97, 0xcc, 0x5e, 0x1c,
              0x4e, 0x8f, 0x5b, 0xf8, 0xc4, 0x50, 0x5f, 0xbe
             }},
            {{
              0x7c, 0x91, 0x77, 0x67, 0xcb, 0xd0, 0xfa, 0x79,
              0xce, 0x57, 0xd2, 0x04, 0x6c, 0x83, 0x9b, 0xca,
              0xe6, 0xc1, 0x69, 0xd7, 0x58, 0x6b, 0xaa, 0xa5,
              0x29, 0xf0, 0x7f, 0x6d, 0x7c, 0x7c, 0xdf, 0x38,
              0x51, 0x3a, 0x51, 0xb5, 0xc5, 0x3a, 0xef, 0x9e,
              0x86, 0x6b, 0xb0, 0x5c, 0x4a, 0xe3, 0x04, 0xb1
             },
             {
              0x1a, 0x9f, 0xb2, 0x24, 0x18, 0x49, 0xc5, 0x32,
              0x56, 0x1d, 0xda, 0xc0, 0xb7, 0x1c, 0xbf, 0xf2,
              0x0a, 0x55, 0x5c, 0x8d, 0x42, 0x71, 0x7e, 0x8c,
              0xf6, 0x45, 0xca, 0xe7, 0x10, 0x1d, 0x26, 0xab,
              0x35, 0xcd, 0x18, 0xa4, 0x1b, 0xa0, 0x69, 0x1c,
              0x05, 0x16, 0xb4, 0xd6, 0x6c, 0xb2, 0x79, 0x20
             }},
            {{
              0xb2, 0x59, 0x80, 0x15, 0x71, 0x20, 0x2b, 0x26,
              0xf4, 0x7e, 0x5d, 0xfb, 0xd2, 0xa1, 0x1a, 0x0e,
              0x53, 0x68, 0xa5, 0x19, 0xcd, 0x30, 0x4b, 0x97,
              0xd2, 0xa8, 0xec, 0xf8, 0xe7, 0x0b, 0x30, 0x3e,
              0x0c, 0x96, 0x5d, 0xb0, 0x8e, 0x87, 0xb4, 0xa3,
              0xec, 0x51, 0x3d, 0xe2, 0x5e, 0x98, 0x6b, 0xed
             },
             {
              0xd5, 0x3b, 0xf8, 0x42, 0xdf, 0xe0, 0xca, 0x18,
              0xde, 0x88, 0x09, 0x6a, 0x3d, 0x0f, 0x9f, 0xf7,
              0xc2, 0xcd, 0xd2, 0xb3, 0x72, 0x86, 0xdd, 0xc8,
              0x26, 0xfd, 0xe1, 0x03, 0x5b, 0xb3, 0x10, 0xec,
              0xab, 0xdf, 0xfa, 0x0f, 0x84, 0x49, 0x83, 0x4c,
              0xbd, 0x44, 0x44, 0xd2, 0x6f, 0x40, 0x1f, 0x5f
             }},
            {{
              0xed, 0x41, 0xa6, 0x78, 0x7e, 0xa4, 0x09, 0x38,
              0xbf, 0x23, 0xa0, 0x78, 0xf6, 0x6e, 0x37, 0xb9,
              0x13, 0xcb, 0x99, 0x65, 0x1c, 0xb4, 0xf4, 0x13,
              0x15, 0xb9, 0xbd, 0xee, 0x9c, 0x8e, 0xdf, 0xbd,
              0xc8, 0x1a, 0xf7, 0x6d, 0xbc, 0x28, 0xaa, 0x3a,
              0x48, 0xa6, 0xda, 0xc2, 0xb9, 0xc4, 0x8d, 0xe8
             },
             {
              0x11, 0xca, 0x44, 0xc3, 0xc7, 0x3f, 0x7c, 0x6c,
              0xc1, 0xa4, 0x65, 0x4c, 0x14, 0xd5, 0xb6, 0xa1,
              0x0c, 0xa5, 0x2c, 0x68, 0x85, 0x8a, 0xef, 0x1a,
              0x75, 0x09, 0x5d, 0xa4, 0x47, 0x71, 0x02, 0xea,
              0x9a, 0xdf, 0xf5, 0x30, 0xaa, 0x86, 0x99, 0x21,
              0xc9, 0x45, 0x69, 0xd7, 0x03, 0xe5, 0x48, 0xde
             }},
            {{
              0xbb, 0x3c, 0x6a, 0x92, 0x6e, 0x8a, 0x1b, 0x73,
              0xb3, 0xa6, 0xee, 0x66, 0x81, 0xa5, 0x0b, 0xf3,
              0x67, 0x99, 0x8c, 0xa0, 0x32, 0x67, 0xdd, 0x8d,
              0xfe, 0x06, 0xa1, 0x05, 0xd6, 0x90, 0x2c, 0xdc,
              0xf4, 0xe2, 0x0a, 0x3a, 0xf4, 0x16, 0xe7, 0xf5,
              0x1c, 0x59, 0x1b, 0x67, 0x55, 0x66, 0xce, 0x00
             },
             {
              0x19, 0x98, 0xbe, 0x9b, 0x42, 0x3b, 0x73, 0xf5,
              0x88, 0xf0, 0xc0, 0xb9, 0x48, 0xfe, 0x57, 0x66,
              0x42, 0x7f, 0x00, 0xfe, 0x3c, 0xa0, 0xcb, 0x87,
              0x92, 0xf8, 0x3b, 0x32, 0x7f, 0x2d, 0xaa, 0x36,
              0x3f, 0x18, 0x1d, 0x85, 0xa2, 0xd0, 0x13, 0xe3,
              0x4d, 0xb2, 0xc4, 0xa1, 0x34, 0x3b, 0x2b, 0x57
             }},
            {{
              0x79, 0x69, 0x67, 0x6f, 0x69, 0x51, 0xf2, 0xa2,
              0xc4, 0x65, 0x4f, 0x29, 0xa6, 0x13, 0x0a, 0x87,
              0x9b, 0x58, 0x98, 0x55, 0x65, 0x19, 0x8c, 0x2e,
              0xb4, 0x0e, 0xc2, 0xb8, 0x25, 0x67, 0x06, 0x2c,
              0xf7, 0x4a, 0x31, 0x16, 0x01, 0xa7, 0x13, 0xb9,
              0x1a, 0x45, 0x3d, 0xc5, 0x47, 0xab, 0x60, 0x3a
             },
             {
              0xdd, 0x39, 0xcc, 0x93, 0x45, 0x1a, 0xfc, 0x44,
              0x9d, 0x5a, 0xf0, 0x9c, 0x4f, 0x03, 0x69, 0x82,
              0xea, 0xa6, 0x3a, 0xaa, 0x55, 0xa0, 0x82, 0x88,
              0x5f, 0x34, 0x94, 0x02, 0x0d, 0x57, 0x37, 0x14,
              0x8e, 0x93, 0x45, 0x6e, 0xbf, 0x5f, 0x7c, 0x87,
              0x26, 0x28, 0x61, 0x61, 0x3c, 0xd7, 0xeb, 0x6d
             }},
            {{
              0x20, 0x1d, 0x7e, 0xbc, 0x3a, 0xd6, 0xfc, 0x44,
              0x51, 0x34, 0x84, 0xb9, 0x92, 0x5b, 0xb6, 0xda,
              0xa6, 0xf8, 0xed, 0x12, 0x70, 0x56, 0x47, 0x40,
              0xcc, 0xb5, 0x62, 0xea, 0x15, 0x1a, 0x57, 0x0f,
              0xbc, 0x01, 0x4b, 0x52, 0x81, 0xbc, 0xd4, 0xc1,
              0x0a, 0xbc, 0xce, 0x99, 0xdf, 0x95, 0xfa, 0xf5
             },
             {
              0xee, 0x97, 0xeb, 0xb5, 0x7b, 0xca, 0x12, 0xe2,
              0x49, 0x27, 0x04, 0x00, 0x18, 0xb2, 0x6d, 0xeb,
              0xfb, 0xba, 0x48, 0x14, 0x19, 0x92, 0x42, 0xf4,
              0xbd, 0x67, 0x9d, 0x0f, 0x75, 0x86, 0x37, 0xb9,
              0x37, 0x82, 0xcd, 0xec, 0x34, 0x73, 0x18, 0x0a,
              0x62, 0xef, 0xe2, 0x56, 0xd7, 0xa8, 0x8e, 0x88
             }},
            {{
              0xb5, 0x41, 0x39, 0x86, 0x3f, 0xf4, 0xd3, 0x8e,
              0x94, 0x36, 0x39, 0x21, 0xb5, 0x31, 0x61, 0x1a,
              0x02, 0x89, 0xd2, 0xd5, 0xca, 0x7f, 0x1b, 0x9e,
              0xc3, 0x39, 0xa4, 0x72, 0x38, 0x01, 0xdd, 0x11,
              0x00, 0x0c, 0x7f, 0x17, 0xa0, 0xf9, 0xd1, 0x83,
              0xe9, 0x97, 0xd1, 0x7f, 0x22, 0x2d, 0xff, 0x11
             },
             {
              0xeb, 0x3e, 0x7e, 0xac, 0x48, 0x65, 0x43, 0x4d,
              0xbe, 0xf5, 0x39, 0xbb, 0xe5, 0xb2, 0x38, 0x97,
              0x57, 0x57, 0x2e, 0x13, 0x41, 0x13, 0xb8, 0x57,
              0x75, 0x11, 0x5e, 0x85, 0x9d, 0x3d, 0x8d, 0x71,
              0xeb, 0x55, 0xbd, 0x99, 0x88, 0x20, 0x0f, 0xa8,
              0x30, 0x25, 0x04, 0x79, 0x0d, 0xb5, 0x59, 0xbd
             }},
            {{
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
             },
             {
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
             }},
            {{
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
             },
             {
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
             }},
            {{
              0xca, 0xde, 0x82, 0x7c, 0x16, 0xcd, 0xa7, 0x53,
              0xc9, 0xcb, 0xe4, 0xff, 0xd2, 0x59, 0x27, 0xf3,
              0xef, 0x8f, 0x7f, 0xe3, 0x67, 0x63, 0x98, 0x65,
              0x3c, 0x47, 0x14, 0x34, 0x22, 0xf9, 0xa7, 0x6e,
              0xdf, 0xb7, 0x57, 0xa2, 0x5d, 0x9e, 0x38, 0xc3,
              0x18, 0x48, 0x34, 0xf9, 0x7f, 0x39, 0xe9, 0xde
             },
             {
              0xca, 0xde, 0x82, 0x7c, 0x16, 0xcd, 0xa7, 0x53,
              0xc9, 0xcb, 0xe4, 0xff, 0xd2, 0x59, 0x27, 0xf3,
              0xef, 0x8f, 0x7f, 0xe3, 0x67, 0x63, 0x98, 0x65,
              0x3c, 0x47, 0x14, 0x34, 0x22, 0xf9, 0xa7, 0x6e,
              0xdf, 0xb7, 0x57, 0xa2, 0x5d, 0x9e, 0x38, 0xc3,
              0x18, 0x48, 0x34, 0xf9, 0x7f, 0x39, 0xe9, 0xde
             }},
            {{
              0x4a, 0xde, 0x82, 0x7c, 0x16, 0xcd, 0xa7, 0x53,
              0xc9, 0xcb, 0xe4, 0xff, 0xd2, 0x59, 0x27, 0xf3,
              0xef, 0x8f, 0x7f, 0xe3, 0x66, 0xa7, 0x0c, 0x00,
              0xee, 0x26, 0x62, 0x81, 0x46, 0x3b, 0x5d, 0x97,
              0x02, 0x1a, 0x91, 0x9b, 0x15, 0xa5, 0x43, 0x18,
              0xc0, 0x57, 0xf6, 0xba, 0x9a, 0x7a, 0xd6, 0x76
             },
             {
              0xca, 0xde, 0x82, 0x7c, 0x16, 0xcd, 0xa7, 0x53,
              0xc9, 0xcb, 0xe4, 0xff, 0xd2, 0x59, 0x27, 0xf3,
              0xef, 0x8f, 0x7f, 0xe3, 0x65, 0xeb, 0xf7, 0x3a,
              0xd9, 0xaf, 0xc9, 0xc7, 0x7e, 0x9f, 0x63, 0x47,
              0x08, 0x94, 0xa9, 0xf3, 0x44, 0x5e, 0x5f, 0xc5,
              0x43, 0xfd, 0x3e, 0x27, 0xf1, 0xab, 0x3c, 0x76
             }},
            {{
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
              0x79, 0x18, 0xcb, 0x8e, 0x72, 0xfa, 0x82, 0x9f,
              0x71, 0x98, 0xee, 0x9e, 0x6b, 0x69, 0x4b, 0x66,
              0xc4, 0x82, 0x22, 0x38, 0xe4, 0xc2, 0xeb, 0x97
             },
             {
              0xca, 0xde, 0x82, 0x7c, 0x16, 0xcd, 0xa7, 0x53,
              0xc9, 0xcb, 0xe4, 0xff, 0xd2, 0x59, 0x27, 0xf3,
              0xef, 0x8f, 0x7f, 0xe3, 0x67, 0x63, 0x98, 0x65,
              0x3c, 0x47, 0x14, 0x34, 0x22, 0xf9, 0xa7, 0x6e,
              0xdf, 0xb7, 0x57, 0xa2, 0x5d, 0x9e, 0x38, 0xc3,
              0x18, 0x48, 0x34, 0xf9, 0x7f, 0x39, 0xe9, 0xde
             }},
            {{
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
              0x86, 0xe7, 0x34, 0x71, 0x8d, 0x05, 0x7d, 0x60,
              0x8e, 0x67, 0x11, 0x61, 0x94, 0x96, 0xb4, 0x99,
              0x3b, 0x7d, 0xdd, 0xc7, 0x1b, 0x3d, 0x14, 0x66
             },
             {
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
             }},
            {{
              0x2b, 0x7a, 0x09, 0xf0, 0x5b, 0x36, 0x9d, 0x4f,
              0x27, 0x2f, 0x93, 0xff, 0x49, 0x64, 0x9f, 0xcf,
              0xbe, 0x3d, 0xff, 0x8d, 0x9d, 0x8e, 0x61, 0x9f,
              0x40, 0xc9, 0xe1, 0xb5, 0xb0, 0xc0, 0x30, 0x17,
              0x9a, 0x0b, 0xe4, 0xde, 0x66, 0x59, 0xf2, 0xdb,
              0xc0, 0xaf, 0xc3, 0x74, 0x3e, 0x3c, 0x18, 0xa3
             },
             {
              0x2b, 0x7a, 0x09, 0xf0, 0x5b, 0x36, 0x9d, 0x4f,
              0x27, 0x2f, 0x93, 0xff, 0x49, 0x64, 0x9f, 0xcf,
              0xbe, 0x3d, 0xff, 0x8d, 0x9d, 0x8e, 0x61, 0x9f,
              0x40, 0xc9, 0xe1, 0xb5, 0xb0, 0xc0, 0x30, 0x17,
              0x9a, 0x0b, 0xe4, 0xde, 0x66, 0x59, 0xf2, 0xdb,
              0xc0, 0xaf, 0xc3, 0x74, 0x3e, 0x3c, 0x18, 0xa3
             }},
            {{
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
              0x79, 0x18, 0xcb, 0x8e, 0x72, 0xfa, 0x82, 0x9f,
              0x71, 0x98, 0xee, 0x9e, 0x6b, 0x69, 0x4b, 0x66,
              0xc4, 0x82, 0x22, 0x38, 0xe4, 0xc2, 0xeb, 0x98
             },
             {
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
             }},
            {{
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
              0x79, 0x18, 0xcb, 0x8e, 0x72, 0xfa, 0x82, 0x9f,
              0x71, 0x98, 0xee, 0x9e, 0x6b, 0x69, 0x4b, 0x66,
              0xc4, 0x82, 0x22, 0x38, 0xe4, 0xc2, 0xeb, 0x99
             },
             {
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
              0x79, 0x18, 0xcb, 0x8e, 0x72, 0xfa, 0x82, 0x9f,
              0x71, 0x98, 0xee, 0x9e, 0x6b, 0x69, 0x4b, 0x66,
              0xc4, 0x82, 0x22, 0x38, 0xe4, 0xc2, 0xeb, 0x99
             }},
            {{
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
              0x79, 0x18, 0xcb, 0x8e, 0x72, 0xfa, 0x82, 0x9e,
              0x71, 0x98, 0xee, 0x9e, 0x6b, 0x69, 0x4b, 0x66,
              0xc4, 0x82, 0x22, 0x38, 0xe4, 0xc2, 0xeb, 0x98
             },
             {
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
              0x79, 0x18, 0xcb, 0x8e, 0x72, 0xfa, 0x82, 0x9d,
              0x71, 0x98, 0xee, 0x9e, 0x6b, 0x69, 0x4b, 0x66,
              0xc4, 0x82, 0x22, 0x38, 0xe4, 0xc2, 0xeb, 0x99,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
             }},
            {{
              0x9b, 0xe8, 0x18, 0x8d, 0xad, 0x34, 0x36, 0xd7,
              0x49, 0x56, 0xf3, 0x29, 0xad, 0x0c, 0x94, 0x4f,
              0x49, 0xb1, 0x12, 0xc6, 0x43, 0x2d, 0x62, 0xd7,
              0x7f, 0x98, 0xf6, 0x1e, 0x21, 0x56, 0x54, 0xba,
              0x19, 0x12, 0x43, 0x79, 0xe9, 0xb4, 0x89, 0xc4,
              0x64, 0x38, 0xbf, 0x2e, 0xb0, 0x95, 0x0c, 0x9e
             },
             {
              0x9b, 0xe8, 0x18, 0x8d, 0xad, 0x34, 0x36, 0xd7,
              0x49, 0x56, 0xf3, 0x29, 0xad, 0x0c, 0x94, 0x4f,
              0x49, 0xb1, 0x12, 0xc6, 0x43, 0x2d, 0x62, 0xd7,
              0x7f, 0x98, 0xf6, 0x1e, 0x21, 0x56, 0x54, 0xba,
              0x19, 0x12, 0x43, 0x79, 0xe9, 0xb4, 0x89, 0xc4,
              0x64, 0x38, 0xbf, 0x2e, 0xb0, 0x95, 0x0c, 0x9e
             }},
            {{
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04
             },
             {
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04
             }},
            {{
              0x2b, 0x5b, 0x50, 0x49, 0xb1, 0xc7, 0xa2, 0x7f,
              0x29, 0xf6, 0x7a, 0x9c, 0xee, 0x5c, 0xc8, 0x38,
              0xb2, 0x5d, 0x31, 0x61, 0x92, 0x09, 0x65, 0x05,
              0x2e, 0x54, 0x53, 0xf0, 0x8f, 0x56, 0x9e, 0x54,
              0x6d, 0xa3, 0xa8, 0x02, 0xe3, 0x70, 0x7b, 0xc8,
              0xbe, 0xa1, 0x4d, 0xbf, 0x32, 0x2b, 0xef, 0x2e
             },
             {
              0xff, 0x5a, 0x28, 0x4d, 0x36, 0xd3, 0x47, 0x80,
              0x19, 0xa6, 0x70, 0x81, 0xe5, 0xdf, 0x87, 0xfb,
              0x20, 0x71, 0xe9, 0x03, 0x99, 0x2b, 0x7f, 0x93,
              0xdd, 0xd4, 0x07, 0x5b, 0xe8, 0xb1, 0xb9, 0x67,
              0x0f, 0x3c, 0x0a, 0x5c, 0xbd, 0x7f, 0xc1, 0x92,
              0xb7, 0x5a, 0xd5, 0x96, 0x59, 0x42, 0xae, 0xb0
             }}
        };
        for (i = 0; i < 33; i++) {
            secp384k1_scalar_set_b48(&x, chal[i][0], &overflow);
            CHECK(!overflow);
            secp384k1_scalar_set_b48(&y, chal[i][1], &overflow);
            CHECK(!overflow);
            secp384k1_scalar_set_b48(&r1, res[i][0], &overflow);
            CHECK(!overflow);
            secp384k1_scalar_set_b48(&r2, res[i][1], &overflow);
            CHECK(!overflow);
            secp384k1_scalar_mul(&z, &x, &y);
            CHECK(secp384k1_scalar_eq(&r1, &z));
            if (!secp384k1_scalar_is_zero(&y)) {
                secp384k1_scalar_inverse(&zz, &y);
                secp384k1_scalar_inverse_var(&zzv, &y);
                CHECK(secp384k1_scalar_eq(&zzv, &zz));
                secp384k1_scalar_mul(&z, &z, &zz);
                CHECK(secp384k1_scalar_eq(&x, &z));
                secp384k1_scalar_mul(&zz, &zz, &y);
                CHECK(secp384k1_scalar_eq(&secp384k1_scalar_one, &zz));
            }
            secp384k1_scalar_mul(&z, &x, &x);
            CHECK(secp384k1_scalar_eq(&r2, &z));
        }
    }
}

/***** FIELD TESTS *****/

static void random_fe_non_square(secp384k1_fe *ns) {
    secp384k1_fe r;
    testutil_random_fe_non_zero(ns);
    if (secp384k1_fe_sqrt(&r, ns)) {
        secp384k1_fe_negate(ns, ns, 1);
    }
}

static int fe_equal(const secp384k1_fe *a, const secp384k1_fe *b) {
    secp384k1_fe an = *a;
    secp384k1_fe bn = *b;
    secp384k1_fe_normalize_weak(&an);
    return secp384k1_fe_equal(&an, &bn);
}

static void run_fe_equal_magnitude_boundaries(void) {
    int i;
    secp384k1_fe a, b;
    for (i = 0; i < 100 * COUNT; ++i) {
        testutil_random_fe(&a);
        b = a;
        testutil_random_fe_magnitude(&a, 1);
        testutil_random_fe_magnitude(&b, 30);
        CHECK(secp384k1_fe_equal(&a, &b));
    }
}

static void run_field_convert(void) {
    static const unsigned char b48[48] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29,
        0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x40,
        0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
        0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c
    };
    static const secp384k1_fe_storage fes = SECP384K1_FE_STORAGE_CONST(
        0x00010203UL, 0x04050607UL, 0x11121314UL, 0x15161718UL,
        0x22232425UL, 0x26272829UL, 0x33343536UL, 0x37383940UL,
        0x44454647UL, 0x48494a4bUL, 0x55565758UL, 0x595a5b5cUL
    );
    static const secp384k1_fe fe = SECP384K1_FE_CONST(
        0x00010203UL, 0x04050607UL, 0x11121314UL, 0x15161718UL,
        0x22232425UL, 0x26272829UL, 0x33343536UL, 0x37383940UL,
        0x44454647UL, 0x48494a4bUL, 0x55565758UL, 0x595a5b5cUL
    );
    secp384k1_fe fe2;
    unsigned char b482[48];
    secp384k1_fe_storage fes2;
    CHECK(secp384k1_fe_set_b48_limit(&fe2, b48));
    CHECK(secp384k1_fe_equal(&fe, &fe2));
    secp384k1_fe_from_storage(&fe2, &fes);
    CHECK(secp384k1_fe_equal(&fe, &fe2));
    secp384k1_fe_get_b48(b482, &fe);
    CHECK(memcmp(b482, b48, 48) == 0);
    secp384k1_fe_to_storage(&fes2, &fe);
    CHECK(memcmp(&fes2, &fes, sizeof(fes)) == 0);
}

static void run_field_be48_overflow(void) {
    {
        static const unsigned char zero_overflow[48] = {
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xfe, 0x7b, 0x98, 0x4b
        };
        static const unsigned char zero[48] = { 0x00 };
        unsigned char out[48];
        secp384k1_fe fe;
        CHECK(secp384k1_fe_set_b48_limit(&fe, zero_overflow) == 0);
        secp384k1_fe_set_b48_mod(&fe, zero_overflow);
        CHECK(secp384k1_fe_normalizes_to_zero(&fe) == 1);
        secp384k1_fe_normalize(&fe);
        CHECK(secp384k1_fe_is_zero(&fe) == 1);
        secp384k1_fe_get_b48(out, &fe);
        CHECK(memcmp(out, zero, 48) == 0);
    }
    {
        static const unsigned char one_overflow[48] = {
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xfe, 0x7b, 0x98, 0x4c
        };
        static const unsigned char one[48] = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
        };
        unsigned char out[48];
        secp384k1_fe fe;
        CHECK(secp384k1_fe_set_b48_limit(&fe, one_overflow) == 0);
        secp384k1_fe_set_b48_mod(&fe, one_overflow);
        secp384k1_fe_normalize(&fe);
        CHECK(secp384k1_fe_cmp_var(&fe, &secp384k1_fe_one) == 0);
        secp384k1_fe_get_b48(out, &fe);
        CHECK(memcmp(out, one, 48) == 0);
    }
    {
        static const unsigned char ff_overflow[48] = {
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
        };
        static const unsigned char ff[48] = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x01, 0x84, 0x67, 0xb4
        };
        unsigned char out[48];
        secp384k1_fe fe;
        const secp384k1_fe fe_ff = SECP384K1_FE_CONST(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x018467b4UL);
        CHECK(secp384k1_fe_set_b48_limit(&fe, ff_overflow) == 0);
        secp384k1_fe_set_b48_mod(&fe, ff_overflow);
        secp384k1_fe_normalize(&fe);
        CHECK(secp384k1_fe_cmp_var(&fe, &fe_ff) == 0);
        secp384k1_fe_get_b48(out, &fe);
        CHECK(memcmp(out, ff, 48) == 0);
    }
}

/* Returns true if two field elements have the same representation. */
static int fe_identical(const secp384k1_fe *a, const secp384k1_fe *b) {
    int ret = 1;
    /* Compare the struct member that holds the limbs. */
    ret &= (memcmp(a->n, b->n, sizeof(a->n)) == 0);
    return ret;
}

static void run_field_half(void) {
    secp384k1_fe t, u;
    int m;

    /* Check magnitude 0 input */
    secp384k1_fe_get_bounds(&t, 0);
    secp384k1_fe_half(&t);
#ifdef VERIFY
    CHECK(t.magnitude == 1);
    CHECK(t.normalized == 0);
#endif
    CHECK(secp384k1_fe_normalizes_to_zero(&t));

    /* Check non-zero magnitudes in the supported range */
    for (m = 1; m < 32; m++) {
        /* Check max-value input */
        secp384k1_fe_get_bounds(&t, m);

        u = t;
        secp384k1_fe_half(&u);
#ifdef VERIFY
        CHECK(u.magnitude == (m >> 1) + 1);
        CHECK(u.normalized == 0);
#endif
        secp384k1_fe_normalize_weak(&u);
        secp384k1_fe_add(&u, &u);
        CHECK(fe_equal(&t, &u));

        /* Check worst-case input: ensure the LSB is 1 so that P will be added,
         * which will also cause all carries to be 1, since all limbs that can
         * generate a carry are initially even and all limbs of P are odd in
         * every existing field implementation. */
        secp384k1_fe_get_bounds(&t, m);
        CHECK(t.n[0] > 0);
        CHECK((t.n[0] & 1) == 0);
        --t.n[0];

        u = t;
        secp384k1_fe_half(&u);
#ifdef VERIFY
        CHECK(u.magnitude == (m >> 1) + 1);
        CHECK(u.normalized == 0);
#endif
        secp384k1_fe_normalize_weak(&u);
        secp384k1_fe_add(&u, &u);
        CHECK(fe_equal(&t, &u));
    }
}

static void run_field_misc(void) {
    secp384k1_fe x;
    secp384k1_fe y;
    secp384k1_fe z;
    secp384k1_fe q;
    int v;
    secp384k1_fe fe5 = SECP384K1_FE_CONST(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5);
    int i, j;
    for (i = 0; i < 1000 * COUNT; i++) {
        secp384k1_fe_storage xs, ys, zs;
        if (i & 1) {
            testutil_random_fe(&x);
        } else {
            testutil_random_fe_test(&x);
        }
        testutil_random_fe_non_zero(&y);
        v = testrand_bits(15);
        /* Test that fe_add_int is equivalent to fe_set_int + fe_add. */
        secp384k1_fe_set_int_unchecked(&q, v); /* q = v */
        z = x; /* z = x */
        secp384k1_fe_add(&z, &q); /* z = x+v */
        q = x; /* q = x */
        secp384k1_fe_add_int(&q, v); /* q = x+v */
        CHECK(fe_equal(&q, &z));
        /* Test the fe equality and comparison operations. */
        CHECK(secp384k1_fe_cmp_var(&x, &x) == 0);
        CHECK(secp384k1_fe_equal(&x, &x));
        z = x;
        secp384k1_fe_add(&z,&y);
        /* Test fe conditional move; z is not normalized here. */
        q = x;
        secp384k1_fe_cmov(&x, &z, 0);
#ifdef VERIFY
        CHECK(!x.normalized);
        CHECK((x.magnitude == q.magnitude) || (x.magnitude == z.magnitude));
        CHECK((x.magnitude >= q.magnitude) && (x.magnitude >= z.magnitude));
#endif
        x = q;
        secp384k1_fe_cmov(&x, &x, 1);
        CHECK(!fe_identical(&x, &z));
        CHECK(fe_identical(&x, &q));
        secp384k1_fe_cmov(&q, &z, 1);
#ifdef VERIFY
        CHECK(!q.normalized);
        CHECK((q.magnitude == x.magnitude) || (q.magnitude == z.magnitude));
        CHECK((q.magnitude >= x.magnitude) && (q.magnitude >= z.magnitude));
#endif
        CHECK(fe_identical(&q, &z));
        q = z;
        secp384k1_fe_normalize_var(&x);
        secp384k1_fe_normalize_var(&z);
        CHECK(!secp384k1_fe_equal(&x, &z));
        secp384k1_fe_normalize_var(&q);
        secp384k1_fe_cmov(&q, &z, (i&1));
#ifdef VERIFY
        CHECK(q.normalized && q.magnitude == 1);
#endif
        for (j = 0; j < 6; j++) {
            secp384k1_fe_negate_unchecked(&z, &z, j+1);
            secp384k1_fe_normalize_var(&q);
            secp384k1_fe_cmov(&q, &z, (j&1));
#ifdef VERIFY
            CHECK(!q.normalized && q.magnitude == z.magnitude);
#endif
        }
        secp384k1_fe_normalize_var(&z);
        /* Test storage conversion and conditional moves. */
        secp384k1_fe_to_storage(&xs, &x);
        secp384k1_fe_to_storage(&ys, &y);
        secp384k1_fe_to_storage(&zs, &z);
        secp384k1_fe_storage_cmov(&zs, &xs, 0);
        secp384k1_fe_storage_cmov(&zs, &zs, 1);
        CHECK(memcmp(&xs, &zs, sizeof(xs)) != 0);
        secp384k1_fe_storage_cmov(&ys, &xs, 1);
        CHECK(memcmp(&xs, &ys, sizeof(xs)) == 0);
        secp384k1_fe_from_storage(&x, &xs);
        secp384k1_fe_from_storage(&y, &ys);
        secp384k1_fe_from_storage(&z, &zs);
        /* Test that mul_int, mul, and add agree. */
        secp384k1_fe_add(&y, &x);
        secp384k1_fe_add(&y, &x);
        z = x;
        secp384k1_fe_mul_int(&z, 3);
        CHECK(fe_equal(&y, &z));
        secp384k1_fe_add(&y, &x);
        secp384k1_fe_add(&z, &x);
        CHECK(fe_equal(&z, &y));
        z = x;
        secp384k1_fe_mul_int(&z, 5);
        secp384k1_fe_mul(&q, &x, &fe5);
        CHECK(fe_equal(&z, &q));
        secp384k1_fe_negate(&x, &x, 1);
        secp384k1_fe_add(&z, &x);
        secp384k1_fe_add(&q, &x);
        CHECK(fe_equal(&y, &z));
        CHECK(fe_equal(&q, &y));
        /* Check secp384k1_fe_half. */
        z = x;
        secp384k1_fe_half(&z);
        secp384k1_fe_add(&z, &z);
        CHECK(fe_equal(&x, &z));
        secp384k1_fe_add(&z, &z);
        secp384k1_fe_half(&z);
        CHECK(fe_equal(&x, &z));
    }
}

static void test_fe_mul(const secp384k1_fe* a, const secp384k1_fe* b, int use_sqr)
{
    secp384k1_fe c, an, bn;
    unsigned char a48[48], b48[48], c48[48];
    uint16_t a16[24], b16[24], c16[24];
    static const uint16_t m16[24] = {
        0x984b, 0xfe7b, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
    };
    uint16_t t16[48];
    int i;

    c = *a;
    if (use_sqr) {
        secp384k1_fe_sqr(&c, &c);
    } else {
        secp384k1_fe_mul(&c, &c, b);
    }

    an = *a;
    bn = *b;
    secp384k1_fe_normalize_var(&c);
    secp384k1_fe_normalize_var(&an);
    secp384k1_fe_normalize_var(&bn);
    secp384k1_fe_get_b48(a48, &an);
    secp384k1_fe_get_b48(b48, &bn);
    secp384k1_fe_get_b48(c48, &c);
    for (i = 0; i < 24; ++i) {
        a16[i] = a48[47 - 2*i] + ((uint16_t)a48[46 - 2*i] << 8);
        b16[i] = b48[47 - 2*i] + ((uint16_t)b48[46 - 2*i] << 8);
        c16[i] = c48[47 - 2*i] + ((uint16_t)c48[46 - 2*i] << 8);
    }
    mulmod384(t16, a16, b16, m16);
    CHECK(memcmp(t16, c16, 48) == 0);
}

static void run_fe_mul(void) {
    int i;
    for (i = 0; i < 100 * COUNT; ++i) {
        secp384k1_fe a, b, c, d;
        testutil_random_fe(&a);
        testutil_random_fe_magnitude(&a, 8);
        testutil_random_fe(&b);
        testutil_random_fe_magnitude(&b, 8);
        testutil_random_fe_test(&c);
        testutil_random_fe_magnitude(&c, 8);
        testutil_random_fe_test(&d);
        testutil_random_fe_magnitude(&d, 8);
        test_fe_mul(&a, &a, 1);
        test_fe_mul(&c, &c, 1);
        test_fe_mul(&a, &b, 0);
        test_fe_mul(&a, &c, 0);
        test_fe_mul(&c, &b, 0);
        test_fe_mul(&c, &d, 0);
    }
}

static void run_sqr(void) {
    int i;
    secp384k1_fe x, y, lhs, rhs, tmp;

    secp384k1_fe_set_int(&x, 1);
    secp384k1_fe_negate(&x, &x, 1);

    for (i = 1; i <= 768; ++i) {
        secp384k1_fe_mul_int(&x, 2);
        secp384k1_fe_normalize(&x);

        /* Check that (x+y)*(x-y) = x^2 - y*2 for some random values y */
        testutil_random_fe_test(&y);

        lhs = x;
        secp384k1_fe_add(&lhs, &y);         /* lhs = x+y */
        secp384k1_fe_negate(&tmp, &y, 1);   /* tmp = -y */
        secp384k1_fe_add(&tmp, &x);         /* tmp = x-y */
        secp384k1_fe_mul(&lhs, &lhs, &tmp); /* lhs = (x+y)*(x-y) */

        secp384k1_fe_sqr(&rhs, &x);         /* rhs = x^2 */
        secp384k1_fe_sqr(&tmp, &y);         /* tmp = y^2 */
        secp384k1_fe_negate(&tmp, &tmp, 1); /* tmp = -y^2 */
        secp384k1_fe_add(&rhs, &tmp);       /* rhs = x^2 - y^2 */

        CHECK(fe_equal(&lhs, &rhs));
    }
}

static void test_sqrt(const secp384k1_fe *a, const secp384k1_fe *k) {
    secp384k1_fe r1, r2;
    int v = secp384k1_fe_sqrt(&r1, a);
    CHECK((v == 0) == (k == NULL));

    if (k != NULL) {
        /* Check that the returned root is +/- the given known answer */
        secp384k1_fe_negate(&r2, &r1, 1);
        secp384k1_fe_add(&r1, k); secp384k1_fe_add(&r2, k);
        secp384k1_fe_normalize(&r1); secp384k1_fe_normalize(&r2);
        CHECK(secp384k1_fe_is_zero(&r1) || secp384k1_fe_is_zero(&r2));
    }
}

static void run_sqrt(void) {
    secp384k1_fe ns, x, s, t;
    int i;

    /* Check sqrt(0) is 0 */
    secp384k1_fe_set_int(&x, 0);
    secp384k1_fe_sqr(&s, &x);
    test_sqrt(&s, &x);

    /* Check sqrt of small squares (and their negatives) */
    for (i = 1; i <= 100; i++) {
        secp384k1_fe_set_int_unchecked(&x, i);
        secp384k1_fe_sqr(&s, &x);
        test_sqrt(&s, &x);
        secp384k1_fe_negate(&t, &s, 1);
        test_sqrt(&t, NULL);
    }

    /* Consistency checks for large random values */
    for (i = 0; i < 10; i++) {
        int j;
        random_fe_non_square(&ns);
        for (j = 0; j < COUNT; j++) {
            testutil_random_fe(&x);
            secp384k1_fe_sqr(&s, &x);
            CHECK(secp384k1_fe_is_square_var(&s));
            test_sqrt(&s, &x);
            secp384k1_fe_negate(&t, &s, 1);
            CHECK(!secp384k1_fe_is_square_var(&t));
            test_sqrt(&t, NULL);
            secp384k1_fe_mul(&t, &s, &ns);
            test_sqrt(&t, NULL);
        }
    }
}

/***** FIELD/SCALAR INVERSE TESTS *****/

static const secp384k1_scalar scalar_minus_one = SECP384K1_SCALAR_CONST(
        0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL,
        0xffffffffUL, 0xfffffffeUL, 0x86e73471UL, 0x8d057d60UL,
        0x8e671161UL, 0x9496b499UL, 0x3b7dddc7UL, 0x1b3d1466UL
);

static const secp384k1_fe fe_minus_one = SECP384K1_FE_CONST(
        0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL,
        0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL,
        0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xfe7b984aUL
);

static void test_inverse_scalar(secp384k1_scalar* out, const secp384k1_scalar* x, int var)
{
    secp384k1_scalar l, r, t;

    (var ? secp384k1_scalar_inverse_var : secp384k1_scalar_inverse)(&l, x);
    if (out) *out = l;
    if (secp384k1_scalar_is_zero(x)) {
        CHECK(secp384k1_scalar_is_zero(&l));
        return;
    }
    secp384k1_scalar_mul(&t, x, &l);
    CHECK(secp384k1_scalar_is_one(&t));
    secp384k1_scalar_add(&r, x, &scalar_minus_one);
    if (secp384k1_scalar_is_zero(&r)) return;
    (var ? secp384k1_scalar_inverse_var : secp384k1_scalar_inverse)(&r, &r);
    secp384k1_scalar_add(&l, &scalar_minus_one, &l);
    (var ? secp384k1_scalar_inverse_var : secp384k1_scalar_inverse)(&l, &l);
    secp384k1_scalar_add(&l, &l, &secp384k1_scalar_one);
    secp384k1_scalar_add(&l, &r, &l);
    CHECK(secp384k1_scalar_is_zero(&l));
}

static void test_inverse_field(secp384k1_fe* out, const secp384k1_fe* x, int var)
{
    secp384k1_fe l, r, t;

    (var ? secp384k1_fe_inv_var : secp384k1_fe_inv)(&l, x);
    if (out) *out = l;
    t = *x;
    if (secp384k1_fe_normalizes_to_zero_var(&t)) {
        CHECK(secp384k1_fe_normalizes_to_zero(&l));
        return;
    }
    secp384k1_fe_mul(&t, x, &l);
    secp384k1_fe_add(&t, &fe_minus_one);
    CHECK(secp384k1_fe_normalizes_to_zero(&t));
    r = *x;
    secp384k1_fe_add(&r, &fe_minus_one);
    if (secp384k1_fe_normalizes_to_zero_var(&r)) return;
    (var ? secp384k1_fe_inv_var : secp384k1_fe_inv)(&r, &r);
    secp384k1_fe_add(&l, &fe_minus_one);
    (var ? secp384k1_fe_inv_var : secp384k1_fe_inv)(&l, &l);
    secp384k1_fe_add_int(&l, 1);
    secp384k1_fe_add(&l, &r);
    CHECK(secp384k1_fe_normalizes_to_zero_var(&l));
}

static void run_inverse_tests(void)
{
    static const secp384k1_fe fe_cases[][2] = {
        {SECP384K1_FE_CONST(0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL),
         SECP384K1_FE_CONST(0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL)},
        {SECP384K1_FE_CONST(0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000001UL),
         SECP384K1_FE_CONST(0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000001UL)},
        {SECP384K1_FE_CONST(0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xfe7b984aUL),
         SECP384K1_FE_CONST(0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xfe7b984aUL)},
        {SECP384K1_FE_CONST(0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000002UL),
         SECP384K1_FE_CONST(0x7fffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xff3dcc26UL)},
        {SECP384K1_FE_CONST(0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000001UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL),
         SECP384K1_FE_CONST(0x6518b876UL, 0x4dd7c6b1UL, 0xcfd1983dUL, 0x11ad559dUL, 0xb0d6ab48UL, 0x1eee8e9cUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xff669d94UL)},
        {SECP384K1_FE_CONST(0xfd555c6aUL, 0x4f68ff0cUL, 0x6d755a83UL, 0x54984168UL, 0xedfc9a3eUL, 0x962a52f1UL, 0x71bf6ebeUL, 0x1418be85UL, 0xc51d1e52UL, 0xa9ff5c4fUL, 0xdf2e6459UL, 0x20891f0dUL),
         SECP384K1_FE_CONST(0x02aaa395UL, 0xb09700f3UL, 0x928aa57cUL, 0xab67be97UL, 0x120365c1UL, 0x69d5ad0eUL, 0x8e409141UL, 0xebe7417aUL, 0x3ae2e1adUL, 0x5600a3b0UL, 0x20d19ba6UL, 0xddf2793dUL)},
        {SECP384K1_FE_CONST(0x2cc1adafUL, 0x7675e328UL, 0x167626b2UL, 0x18ff8a00UL, 0x0f6f9d9dUL, 0x03dd7073UL, 0xb40a3fa7UL, 0xa49ea56fUL, 0xfb555896UL, 0x6c449d98UL, 0x12879b8dUL, 0xa25a2ed4UL),
         SECP384K1_FE_CONST(0x196fb2afUL, 0xa45bfa30UL, 0x4228902eUL, 0x45ddd9cfUL, 0xfb6779b6UL, 0x5d1acdaaUL, 0xb88f99d0UL, 0x0f9f12e7UL, 0xa1afa72cUL, 0x38b74ebfUL, 0xa24a90f8UL, 0xb06637bdUL)},
        {SECP384K1_FE_CONST(0x2e41f748UL, 0x9cd7b59fUL, 0x586cda2bUL, 0xb54d9271UL, 0x02ea1358UL, 0x6eb47269UL, 0x720285d0UL, 0x0f924025UL, 0x983e12f7UL, 0x0631aafeUL, 0x82413607UL, 0xb2c2ff3bUL),
         SECP384K1_FE_CONST(0x47db3ec7UL, 0x9014d7f4UL, 0x3a505852UL, 0x683a862fUL, 0x128584acUL, 0xd3f7f744UL, 0xd0ba7793UL, 0x40124bedUL, 0x2e490818UL, 0x953a9904UL, 0xdabb2abcUL, 0x5bab8b2fUL)},
        {SECP384K1_FE_CONST(0x837008e1UL, 0xe7366e65UL, 0x19deb178UL, 0xf734dbf0UL, 0xfd3c44d9UL, 0x57781fa3UL, 0x38ae50e8UL, 0x5e2ff936UL, 0x861537c5UL, 0x833070b7UL, 0x15ef9853UL, 0x5831aa2fUL),
         SECP384K1_FE_CONST(0x4ad24e10UL, 0xc60f6473UL, 0x9f91c002UL, 0x2a1598b2UL, 0xcf4e158cUL, 0x33260792UL, 0x3b918ef9UL, 0x68af9ab3UL, 0xee870866UL, 0x88699ef7UL, 0x24211547UL, 0x83a0cf33UL)},
        {SECP384K1_FE_CONST(0x07cfb9f9UL, 0x30b2829eUL, 0xee131dacUL, 0xa520161cUL, 0x6ca5b21eUL, 0x4f564a48UL, 0x746949b1UL, 0x7f34c44fUL, 0x1bcb40f6UL, 0xa9aa5d44UL, 0xe2e75c3aUL, 0xac626fcaUL),
         SECP384K1_FE_CONST(0xb788aef8UL, 0xfdb4295bUL, 0xdaa21d39UL, 0xbcac7e61UL, 0xe53e3ea5UL, 0x3f1e7d12UL, 0x07f627a7UL, 0x40c0f153UL, 0x407dbea9UL, 0x31f22878UL, 0x5dd64f2dUL, 0x09b7a262UL)},
        {SECP384K1_FE_CONST(0x15b494f9UL, 0x9ced5555UL, 0xf006ad04UL, 0xf79f54a3UL, 0x3c1bf870UL, 0xf4f5151bUL, 0xbff3a42eUL, 0x6ad82311UL, 0xf7f1823dUL, 0x674251beUL, 0x06e51907UL, 0x1b76588aUL),
         SECP384K1_FE_CONST(0x2f3b00e6UL, 0x1c0d2d45UL, 0x81ed7465UL, 0x42bc24b9UL, 0x3b588a72UL, 0xfa69606bUL, 0xc54debc6UL, 0x6088fb22UL, 0xace2a542UL, 0xad79dda7UL, 0x18ce0118UL, 0x762238bdUL)},
        {SECP384K1_FE_CONST(0x801fa833UL, 0x2420bcf2UL, 0x4bd33531UL, 0x95672e15UL, 0x96447d8aUL, 0xcef264dfUL, 0x0ee612faUL, 0x6f48e60eUL, 0xe10d4cb6UL, 0x213b7a8bUL, 0x7c0a6f51UL, 0x749e507fUL),
         SECP384K1_FE_CONST(0x4b22adcdUL, 0x8b401202UL, 0x405805fdUL, 0x0c901208UL, 0x66381addUL, 0xdf1b8f25UL, 0xd2d7e7a6UL, 0x9d6d32c5UL, 0x4c1a919cUL, 0x2722a3c4UL, 0x86c49f09UL, 0xa20f183cUL)},
        {SECP384K1_FE_CONST(0xdf567089UL, 0x09d7bea9UL, 0x672bb84aUL, 0x47f646daUL, 0x2b1b79fdUL, 0x6b59eec4UL, 0xf818084bUL, 0xf4589479UL, 0xfdf2cbe8UL, 0x68dcfd8bUL, 0x2286d73dUL, 0x9c5070a9UL),
         SECP384K1_FE_CONST(0x621710d9UL, 0x9c0575baUL, 0x7b2b399aUL, 0x812420aeUL, 0xa66e774bUL, 0xfe949106UL, 0x43834ac0UL, 0x761191bfUL, 0xcc66ec57UL, 0x0684cd06UL, 0x01f7d2a1UL, 0x6ddc375eUL)},
        {SECP384K1_FE_CONST(0xff7ed97dUL, 0xe6b028e9UL, 0x1dd63c88UL, 0xc33e3b23UL, 0x4e79920fUL, 0x78f6bda5UL, 0xea37206cUL, 0xac1b0738UL, 0x83f4adf3UL, 0xad0f991bUL, 0xca410f11UL, 0x516bc690UL),
         SECP384K1_FE_CONST(0xa4b591a6UL, 0xc0a2499bUL, 0x429d3968UL, 0xf3edbdb0UL, 0xb9eb1859UL, 0x58771debUL, 0xd919783dUL, 0xaee2598bUL, 0xd7080d5cUL, 0xb12bf356UL, 0x6019cff8UL, 0x7086a69fUL)},
        {SECP384K1_FE_CONST(0x356414a6UL, 0xf5cfcacdUL, 0x1250565eUL, 0x1348da2aUL, 0xf5f2d490UL, 0x6b49ff0eUL, 0xfb84f559UL, 0xa4b33dfeUL, 0xfa81ceb1UL, 0xb48304ecUL, 0xe1038cdaUL, 0x5f7acae5UL),
         SECP384K1_FE_CONST(0x2de29126UL, 0xf0e79d9eUL, 0xc2ff02e6UL, 0xf2130992UL, 0x77d38836UL, 0x3366ba5fUL, 0xd5c9138eUL, 0x7a4b2f85UL, 0xa08a1dafUL, 0x662b7866UL, 0x17f22d67UL, 0x6e018338UL)},
        {SECP384K1_FE_CONST(0xa65226e6UL, 0x1c1edaafUL, 0xb2684282UL, 0x30d55922UL, 0x543a71eeUL, 0x419d2c05UL, 0x48b6ba02UL, 0x3f5e28d5UL, 0x287f4543UL, 0xcabd5c70UL, 0xbfe5b9e7UL, 0xd39c4d43UL),
         SECP384K1_FE_CONST(0xfb43a688UL, 0x1b0855f7UL, 0xe423dbd4UL, 0xbceba0c9UL, 0xfd2c2a5fUL, 0x5db158d2UL, 0x44e7db77UL, 0xb80f090eUL, 0xb2007000UL, 0x50a7a828UL, 0x7c9fb3beUL, 0xf4d9a7c6UL)},
        {SECP384K1_FE_CONST(0x24909222UL, 0xed8d319eUL, 0xa3d06593UL, 0x156e53c1UL, 0x4be9e97bUL, 0x5672cb36UL, 0x31873684UL, 0xfc7990e5UL, 0xb73ae41aUL, 0xda3274d3UL, 0x454293e8UL, 0x64f21ab6UL),
         SECP384K1_FE_CONST(0x4dffaf53UL, 0x7a1e3733UL, 0x5ca804beUL, 0xa91bebadUL, 0x2cc4499eUL, 0x76944fcaUL, 0x0c4381eaUL, 0x659dfcefUL, 0xcc272897UL, 0x8c7770caUL, 0x317b6b97UL, 0xb760da80UL)},
        {SECP384K1_FE_CONST(0xe79056edUL, 0x47d3318cUL, 0x5378d9e2UL, 0x9019e532UL, 0x6e5f2b4eUL, 0x9e53cc50UL, 0xb8e6a197UL, 0x6f83e81bUL, 0x2abd2d3aUL, 0x2aabf493UL, 0x319927fcUL, 0xa600dd39UL),
         SECP384K1_FE_CONST(0x4eaeaa73UL, 0x08bd3ae0UL, 0x5249f2f4UL, 0x90cbef27UL, 0xdb0c5e18UL, 0xb3adca9cUL, 0xe18b67a7UL, 0xd7048fb0UL, 0xd28456ffUL, 0x14015172UL, 0x263094bcUL, 0xc894872bUL)},
        {SECP384K1_FE_CONST(0xb1ab69b4UL, 0x55f0ec2dUL, 0x52158659UL, 0xb0a971bfUL, 0xe4e31e52UL, 0xeba76dffUL, 0x85a8d7d4UL, 0x6dbfc41aUL, 0x702c8a9bUL, 0xe8422280UL, 0x07fe493cUL, 0x23594843UL),
         SECP384K1_FE_CONST(0x04f020a3UL, 0xfeb9a3ddUL, 0x09d140f5UL, 0x444ec943UL, 0x574ac876UL, 0xb2322658UL, 0x68503283UL, 0xc6b4d7e8UL, 0x8d814cccUL, 0x8abefbeaUL, 0x7e0d8acfUL, 0xfc07c036UL)},
        {SECP384K1_FE_CONST(0x15f4f29bUL, 0x54e17852UL, 0xf45b755eUL, 0xac4e0814UL, 0xb36ac4e9UL, 0x4eb6cadaUL, 0x9fb83a68UL, 0x856328a6UL, 0x3d1421a9UL, 0x14c09cb8UL, 0xe813e44cUL, 0x3b19f5feUL),
         SECP384K1_FE_CONST(0x39f5bb36UL, 0x4bf665e8UL, 0xeb91fa0cUL, 0xd48d1f6eUL, 0x9502da08UL, 0x6f09a741UL, 0x3c5c199fUL, 0x930205c7UL, 0x48a30e8cUL, 0x74660a50UL, 0xe5a3cd00UL, 0x6b8c3097UL)},
        {SECP384K1_FE_CONST(0x11e38230UL, 0xb52f52cbUL, 0x700bac89UL, 0x916af91fUL, 0x623d7115UL, 0xffa81919UL, 0xa657f7b0UL, 0x10a04725UL, 0x97525238UL, 0x0d7c937dUL, 0x084f86caUL, 0xbe115f35UL),
         SECP384K1_FE_CONST(0x80a80ac3UL, 0x6492686dUL, 0x032fc3c1UL, 0x524045d6UL, 0x284f0f9eUL, 0xc11ecc1bUL, 0x2a04b9ebUL, 0x106673d2UL, 0x24082565UL, 0xf9202588UL, 0x11e9506eUL, 0xd47c7915UL)},
        {SECP384K1_FE_CONST(0x3d1b21ccUL, 0x43d758daUL, 0x598f71eeUL, 0x311a6e9eUL, 0x133326c1UL, 0xce4454a9UL, 0x8551b216UL, 0xb68e6e13UL, 0xeac76cefUL, 0xd502c55fUL, 0xc8027d84UL, 0x8503bd35UL),
         SECP384K1_FE_CONST(0xa1649d86UL, 0xf75d0019UL, 0x3d23f7bbUL, 0x7118d59aUL, 0x12c8f8a3UL, 0x061261b6UL, 0xdb54cef4UL, 0x2f6dba91UL, 0xbf43c521UL, 0xd0917783UL, 0xb16538a4UL, 0x92dbf960UL)},
        {SECP384K1_FE_CONST(0xa0fc920fUL, 0x2076e430UL, 0xda850c06UL, 0x55b58d33UL, 0xd62562d7UL, 0x40ee3e87UL, 0xb038f10cUL, 0x690202aaUL, 0x527aa0ebUL, 0xdc20ebd2UL, 0xe5c76751UL, 0x388dbceeUL),
         SECP384K1_FE_CONST(0xe9e2295eUL, 0x3ab8d31bUL, 0x9be4d091UL, 0xbc542b0aUL, 0xfd103e3fUL, 0x086619baUL, 0x37a7f9f8UL, 0xe3b00936UL, 0x68c6e445UL, 0x995311fdUL, 0x0550c5ecUL, 0x2f6b4c44UL)},
        {SECP384K1_FE_CONST(0x09853736UL, 0xf2e9bf46UL, 0xe54b955aUL, 0xc576c6beUL, 0x1b3bb553UL, 0x4edb84ffUL, 0x42e8173dUL, 0x0f86c098UL, 0x93304694UL, 0x10389429UL, 0xf9c11cacUL, 0x3606be1aUL),
         SECP384K1_FE_CONST(0x58c165f9UL, 0x20c90018UL, 0x0a0b557aUL, 0xc1030fb9UL, 0xaefd107eUL, 0x14ed3696UL, 0xc57883baUL, 0x86769ec1UL, 0xd65a4209UL, 0xd2bd823cUL, 0x9f987634UL, 0x2a835c9cUL)},
        {SECP384K1_FE_CONST(0x349735f3UL, 0x767ad77fUL, 0x020096edUL, 0x52852472UL, 0x8a41cad6UL, 0xd819d5b9UL, 0x3e1c5802UL, 0x9a12b193UL, 0x7c63d7d4UL, 0x78bf9d5eUL, 0x69aeac7cUL, 0x44a95742UL),
         SECP384K1_FE_CONST(0x893bff43UL, 0x365f17f3UL, 0x55dec648UL, 0x7831870eUL, 0x643b61e8UL, 0x257a31a2UL, 0x2d1fc937UL, 0x55a71985UL, 0xaa2e7b16UL, 0xd743c040UL, 0xc6c09f47UL, 0x0c0ffb76UL)},
        {SECP384K1_FE_CONST(0x7fdbeec4UL, 0xe10b98b8UL, 0x571e3b6bUL, 0x37e18c03UL, 0x64df9222UL, 0xb5b66a1fUL, 0x2a62fe40UL, 0x7ec5c111UL, 0x802c3e36UL, 0xbd70a41bUL, 0xed70ae75UL, 0x14154111UL),
         SECP384K1_FE_CONST(0x512454c9UL, 0xa91cca56UL, 0xacc6c1c7UL, 0x795def1aUL, 0xb670614cUL, 0x5ad31764UL, 0x4009ec27UL, 0xd566b699UL, 0x26e1d7f1UL, 0xb2a6e3e3UL, 0x0ec421b7UL, 0x96dcc70cUL)}
    };
    static const secp384k1_scalar scalar_cases[][2] = {
        {SECP384K1_SCALAR_CONST(0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL),
         SECP384K1_SCALAR_CONST(0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL)},
        {SECP384K1_SCALAR_CONST(0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000001UL),
         SECP384K1_SCALAR_CONST(0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000001UL)},
        {SECP384K1_SCALAR_CONST(0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xfffffffeUL, 0x86e73471UL, 0x8d057d60UL, 0x8e671161UL, 0x9496b499UL, 0x3b7dddc7UL, 0x1b3d1466UL),
         SECP384K1_SCALAR_CONST(0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xfffffffeUL, 0x86e73471UL, 0x8d057d60UL, 0x8e671161UL, 0x9496b499UL, 0x3b7dddc7UL, 0x1b3d1466UL)},
        {SECP384K1_SCALAR_CONST(0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000002UL),
         SECP384K1_SCALAR_CONST(0x7fffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0x43739a38UL, 0xc682beb0UL, 0x473388b0UL, 0xca4b5a4cUL, 0x9dbeeee3UL, 0x8d9e8a34UL)},
        {SECP384K1_SCALAR_CONST(0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000001UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL),
         SECP384K1_SCALAR_CONST(0x08e1a332UL, 0x12d962f2UL, 0xea44b35fUL, 0x4170f283UL, 0x1a2741bcUL, 0xebb138a8UL, 0xf2eada74UL, 0x17fdb2a0UL, 0x5fef7395UL, 0x4fc8ef30UL, 0x1c9264f7UL, 0x4db9fa83UL)},
        {SECP384K1_SCALAR_CONST(0x6417e772UL, 0x52cbc928UL, 0xb6a90cd6UL, 0x52f36bb0UL, 0xb64eed39UL, 0xbcd29d27UL, 0x074e3e53UL, 0x6baf28a6UL, 0x7554cde7UL, 0xaae22ad4UL, 0xd7451e98UL, 0x6aa807c8UL),
         SECP384K1_SCALAR_CONST(0x9be8188dUL, 0xad3436d7UL, 0x4956f329UL, 0xad0c944fUL, 0x49b112c6UL, 0x432d62d7UL, 0x7f98f61eUL, 0x215654baUL, 0x19124379UL, 0xe9b489c4UL, 0x6438bf2eUL, 0xb0950c9eUL)},
        {SECP384K1_SCALAR_CONST(0x015277ceUL, 0x774d77afUL, 0xa6cad84dUL, 0x9324553aUL, 0x5780e0abUL, 0x8acc1465UL, 0xbca497f6UL, 0x323301b4UL, 0xad8bd4b1UL, 0xd49bc691UL, 0xac996fb4UL, 0xf4a307f7UL),
         SECP384K1_SCALAR_CONST(0x53d19bf9UL, 0x2c2a71ebUL, 0xf1e5dbefUL, 0x01fd216fUL, 0xef990097UL, 0x11ceab47UL, 0x423f93e2UL, 0xefb899feUL, 0xbb92d160UL, 0x10b17c52UL, 0xc02deabeUL, 0xbcd1f5a0UL)},
        {SECP384K1_SCALAR_CONST(0x3f4ae731UL, 0xf8a4a9feUL, 0x2da27472UL, 0x64e995f1UL, 0x31d1fe3dUL, 0x2f3cd7fcUL, 0xa2304a9aUL, 0x6f91573eUL, 0x377f7d5cUL, 0x4513849bUL, 0xc646d344UL, 0xb438fbf0UL),
         SECP384K1_SCALAR_CONST(0x2fd409adUL, 0xb7b7c2daUL, 0x2ec90447UL, 0xe70f4e58UL, 0x3d7f3369UL, 0xebf9bbfeUL, 0x9aab6709UL, 0xe93b1ddbUL, 0x1f28bb68UL, 0x8e68a0f0UL, 0xc7f284a6UL, 0x5b6924edUL)},
        {SECP384K1_SCALAR_CONST(0xd5c9bd6cUL, 0xca7037d1UL, 0x50d07f3bUL, 0x301269fdUL, 0x7176037bUL, 0x5d2c2593UL, 0x6eed6b6eUL, 0xad5f901bUL, 0x451b4f68UL, 0x933bf417UL, 0x7251deecUL, 0x8518a99aUL),
         SECP384K1_SCALAR_CONST(0xfdfb60adUL, 0x3701f13dUL, 0x957248e6UL, 0x45a6e9fbUL, 0x228f6a6cUL, 0x886c882fUL, 0x3f4a0e96UL, 0xaeb2a868UL, 0x86017b3aUL, 0x0b801ddaUL, 0x1af3a2eeUL, 0x60aa87dbUL)},
        {SECP384K1_SCALAR_CONST(0x68ad6730UL, 0x62a7b920UL, 0x798b7334UL, 0x9bbe65ebUL, 0x53264e5bUL, 0x8cd3821aUL, 0x95df86b4UL, 0xd6bd8099UL, 0x6e5988bbUL, 0xe0cf5bc5UL, 0x20c474edUL, 0x4c4b742eUL),
         SECP384K1_SCALAR_CONST(0x7636e898UL, 0x23bd8c16UL, 0x03330c0dUL, 0xdb0715aeUL, 0xa4fa87a3UL, 0xfde95e31UL, 0xdbc5bb60UL, 0x29dfbfcfUL, 0xb5298a32UL, 0x3a92b03bUL, 0xbe7712d9UL, 0x5da5ba87UL)},
        {SECP384K1_SCALAR_CONST(0x3d515e2cUL, 0x1eacc946UL, 0xebe1dcdaUL, 0x5b2422ddUL, 0xbbef53d1UL, 0xab4aa2caUL, 0x7107890cUL, 0xe1ed4b77UL, 0xedaeac83UL, 0x1b5bc1bdUL, 0x78c43ac2UL, 0xb7a97253UL),
         SECP384K1_SCALAR_CONST(0x6f03209eUL, 0x206b6718UL, 0x7e70afb5UL, 0xe7f4918fUL, 0x3e6b44d2UL, 0xe154fb5dUL, 0x77345ae8UL, 0x86729082UL, 0x8afa598eUL, 0xe9f77525UL, 0x112da4eaUL, 0xc1a2d14dUL)},
        {SECP384K1_SCALAR_CONST(0x19f9249cUL, 0xded805fdUL, 0xfde4d7b0UL, 0xde3b1c24UL, 0xa0f60cdfUL, 0x6c0be98eUL, 0x6323050cUL, 0x945c6a6fUL, 0x6e42c1a3UL, 0x085feab6UL, 0x32701b8aUL, 0x2f061d2fUL),
         SECP384K1_SCALAR_CONST(0xe10b2e77UL, 0x075c3b43UL, 0x5c570c2eUL, 0xeea41b63UL, 0xa2aab790UL, 0x5513d271UL, 0xe6c59b69UL, 0x0928252aUL, 0x395bc167UL, 0xac7c8112UL, 0x8d1e02c1UL, 0xfb0423c3UL)},
        {SECP384K1_SCALAR_CONST(0x92971850UL, 0xcf23b319UL, 0xb4e0ff5fUL, 0xa54b9624UL, 0x20a273d6UL, 0xb1da11e7UL, 0xdbb61104UL, 0xab6265f9UL, 0x3037748dUL, 0x7d7aeb25UL, 0x7979ca83UL, 0x8b83e2b0UL),
         SECP384K1_SCALAR_CONST(0xabe3c4a2UL, 0x0e006a0cUL, 0x30504beeUL, 0x21b5d52bUL, 0xcfe0926cUL, 0x03810b12UL, 0xb304230cUL, 0x45322e9cUL, 0x3016fa2dUL, 0x20c26729UL, 0x7803116bUL, 0x26d31839UL)},
        {SECP384K1_SCALAR_CONST(0xb1689099UL, 0x1ffa00faUL, 0x18892dccUL, 0xb7ac6716UL, 0x14d052b3UL, 0x855ccb8dUL, 0x463e71a1UL, 0xb4b234a0UL, 0xb949fb20UL, 0xc26c1b6bUL, 0x84fe2a11UL, 0x7f79eeacUL),
         SECP384K1_SCALAR_CONST(0xcd89b860UL, 0x05371385UL, 0xc95cca3eUL, 0xc1caa4ccUL, 0x21c32856UL, 0x6511dc75UL, 0xf68ae19bUL, 0xeffeabb6UL, 0x4eaf9861UL, 0x7febf62fUL, 0xe9955e4fUL, 0xa0e4d7d4UL)},
        {SECP384K1_SCALAR_CONST(0x40fd1382UL, 0x28cc8ed5UL, 0x62484564UL, 0x7e8f1b7fUL, 0x7fbb55a0UL, 0xb57280d3UL, 0x0ce6cd65UL, 0x5e75cc1cUL, 0x9d1b0f69UL, 0x55ca4d4eUL, 0x5209b7cbUL, 0xc174752eUL),
         SECP384K1_SCALAR_CONST(0x54c1cf61UL, 0x4066b5f1UL, 0x5ab44465UL, 0x85882b1cUL, 0x8ffe3391UL, 0x724ef464UL, 0x0178c2adUL, 0x26589f8dUL, 0x7086e3cbUL, 0x30648b99UL, 0x9fe466c8UL, 0xb5654f29UL)},
        {SECP384K1_SCALAR_CONST(0xfe533d7cUL, 0x02293d03UL, 0x0fd470c0UL, 0x14d311ebUL, 0x94058dc7UL, 0x2964d996UL, 0xda9dd515UL, 0x403518a4UL, 0xf061e122UL, 0xcc67c50aUL, 0x86f1b4d9UL, 0x0da416cbUL),
         SECP384K1_SCALAR_CONST(0x25f69742UL, 0x92e62e45UL, 0xc32a0490UL, 0x113ba7faUL, 0x8e10cbfdUL, 0x7bc8a0a4UL, 0x50a005aaUL, 0x9bde6a67UL, 0xfb905e27UL, 0x3b7738f5UL, 0xe14d492aUL, 0xdfa08457UL)},
        {SECP384K1_SCALAR_CONST(0xbf0ab948UL, 0x32711c0cUL, 0x0c8ca5aeUL, 0xca2433b1UL, 0xa0c124f9UL, 0x8e22aeedUL, 0x9fe5b7e1UL, 0x4a58b9a2UL, 0x8e7faf0dUL, 0x1d180847UL, 0x6ff41854UL, 0x135ac39cUL),
         SECP384K1_SCALAR_CONST(0xb31d38daUL, 0xfc8c1de2UL, 0xe2c5ed32UL, 0x479c5dfcUL, 0xff23d7ceUL, 0xbdbeb218UL, 0x02ecea82UL, 0xb62fec0dUL, 0x5fc183e0UL, 0xfd606082UL, 0x412995ceUL, 0x218816dcUL)},
        {SECP384K1_SCALAR_CONST(0x1df2bbccUL, 0x3d442044UL, 0x2fbb7421UL, 0xc6d06931UL, 0x2d187aeaUL, 0xf61a7726UL, 0x43fb309fUL, 0xe5568529UL, 0x9170003dUL, 0x625156c0UL, 0x7e73d9a9UL, 0x5b8401a2UL),
         SECP384K1_SCALAR_CONST(0x3dcbb1a1UL, 0x31eafae0UL, 0xb19e3e13UL, 0xfa381a11UL, 0x1aa50965UL, 0x32e9a6c8UL, 0x9fa83af3UL, 0x4554bdf4UL, 0x8dfd2138UL, 0x89053982UL, 0x006d4748UL, 0xb9443290UL)},
        {SECP384K1_SCALAR_CONST(0x1ff4a731UL, 0xd60b9d92UL, 0x8d8d6a01UL, 0xefcec198UL, 0xeaa9f6a0UL, 0x64f6fc42UL, 0x307115b1UL, 0x53f7285dUL, 0x378909a7UL, 0x87d9de8aUL, 0xc6c36202UL, 0x7152bb6eUL),
         SECP384K1_SCALAR_CONST(0x760cd2d8UL, 0x2f9db1cfUL, 0x8262c91eUL, 0xc01e60c2UL, 0xb493c8fdUL, 0xe2089432UL, 0x5354cc8aUL, 0x2ebdfc95UL, 0x0417693cUL, 0x6a75ab0fUL, 0x81e8cfe6UL, 0xdcdf6bfaUL)},
        {SECP384K1_SCALAR_CONST(0x630694b5UL, 0x9a731833UL, 0x7da10963UL, 0x70df169bUL, 0xe41f2818UL, 0x6e1d4a8cUL, 0x06651444UL, 0x8cd822a9UL, 0x6d28174bUL, 0x55af9093UL, 0xe71727eeUL, 0x6b16223dUL),
         SECP384K1_SCALAR_CONST(0x2698e3dfUL, 0x4f056755UL, 0xf21772bbUL, 0xc0dca34aUL, 0x60d0de6fUL, 0x16fb5d74UL, 0x75e6a1c6UL, 0xa000cbc8UL, 0x532c4a73UL, 0x7429e406UL, 0xafa6d510UL, 0xc4daf7cdUL)},
        {SECP384K1_SCALAR_CONST(0x890b4d27UL, 0xf5a0c7f4UL, 0x58e978b5UL, 0xf2fcd4edUL, 0xe58b5ddaUL, 0x667ea591UL, 0xd0b0b7d8UL, 0x92d97373UL, 0xcb7d673bUL, 0xa78e78c9UL, 0xf630cf60UL, 0xad6a25a1UL),
         SECP384K1_SCALAR_CONST(0x854d7b33UL, 0xfbc7cc2cUL, 0xf36f7a85UL, 0x736deb7bUL, 0x8452102dUL, 0x49a9737eUL, 0x708f7672UL, 0x111711fcUL, 0x16879dd9UL, 0x3f5c890dUL, 0xfe364f04UL, 0x80be1441UL)},
        {SECP384K1_SCALAR_CONST(0x5ac2b426UL, 0x728f45a4UL, 0x5a1794caUL, 0xf85b2f22UL, 0xf0fd8b99UL, 0xaf474034UL, 0x6f3246e8UL, 0xe838b760UL, 0xa3eb43e7UL, 0x9c322aa2UL, 0xc90f5e2eUL, 0x6cc06ef2UL),
         SECP384K1_SCALAR_CONST(0x5d6f2028UL, 0x2f256cbaUL, 0xd99fb8ffUL, 0x6aaad842UL, 0x3a599793UL, 0x63b6a205UL, 0xc23f1707UL, 0x467be153UL, 0xeea1b26fUL, 0xcc4ab277UL, 0x9b46ece2UL, 0x8cfe0b8dUL)},
        {SECP384K1_SCALAR_CONST(0xa65d8f94UL, 0x7c648910UL, 0x79b62150UL, 0x2eb1c9e8UL, 0x40641cabUL, 0xf2bf7b1dUL, 0xdd8bcaf6UL, 0x66b1c678UL, 0xd98c50a7UL, 0xaccb5c85UL, 0x3138a44fUL, 0x52e3dad8UL),
         SECP384K1_SCALAR_CONST(0xc96d5843UL, 0xa9b4ccd3UL, 0xf5fca3d1UL, 0x0508e337UL, 0x2e772aa9UL, 0x490efd3eUL, 0xe9fba194UL, 0x48200921UL, 0xba50427bUL, 0x0da0b34cUL, 0xab64de0eUL, 0xcff63125UL)},
        {SECP384K1_SCALAR_CONST(0x739a6d6fUL, 0x67c3478dUL, 0x5113ef89UL, 0x610a4c32UL, 0xbccb53c6UL, 0xa38d1a34UL, 0x05ac43d5UL, 0xf90374b2UL, 0xb49867a6UL, 0xc3704beaUL, 0xfb6c08c3UL, 0x31d247a3UL),
         SECP384K1_SCALAR_CONST(0x0ecd9777UL, 0x46c7f9c0UL, 0x746055e2UL, 0x0ac9e9ceUL, 0x008e4288UL, 0x611265d0UL, 0x4fe3aba7UL, 0x6038e0bbUL, 0x16bdd323UL, 0x8897dc89UL, 0x0f3783e7UL, 0x7ab59b4bUL)},
        {SECP384K1_SCALAR_CONST(0xb32e0f02UL, 0x93cc7203UL, 0x2c1dba7cUL, 0x49f64c3fUL, 0x959e7220UL, 0x62c80baeUL, 0xbe3f2965UL, 0x5c930409UL, 0xd927153eUL, 0x7d00338fUL, 0x282658ebUL, 0x758c3b93UL),
         SECP384K1_SCALAR_CONST(0xac1adfcfUL, 0x5f353daaUL, 0x9d494614UL, 0x79cee142UL, 0x4962a73aUL, 0xcb51470cUL, 0xf4e107daUL, 0xa73bd44cUL, 0xe2b11e0fUL, 0x20dcafa1UL, 0x9bf78c86UL, 0x2697fd02UL)},
        {SECP384K1_SCALAR_CONST(0x2dca20d2UL, 0xcc4e410aUL, 0x516a62fdUL, 0x5a57776eUL, 0x9751c2f1UL, 0x3b4cc4beUL, 0x1bc5ef79UL, 0x59c813adUL, 0xe7cbc00fUL, 0x93526c77UL, 0x385a1743UL, 0x3b2d5a58UL),
         SECP384K1_SCALAR_CONST(0xaa40cc97UL, 0xe23eee36UL, 0x8b7c58f1UL, 0x931ab5bcUL, 0x04b20267UL, 0x33036630UL, 0x4df344a5UL, 0xfe794533UL, 0xa522e1f3UL, 0x7d671875UL, 0x61711b94UL, 0xc581bb06UL)}
    };
    int i, var, testrand;
    unsigned char b48[48];
    secp384k1_fe x_fe;
    secp384k1_scalar x_scalar;
    memset(b48, 0, sizeof(b48));
    for (i = 0; (size_t)i < ARRAY_SIZE(fe_cases); ++i) {
        for (var = 0; var <= 1; ++var) {
            test_inverse_field(&x_fe, &fe_cases[i][0], var);
            CHECK(fe_equal(&x_fe, &fe_cases[i][1]));
            test_inverse_field(&x_fe, &fe_cases[i][1], var);
            CHECK(fe_equal(&x_fe, &fe_cases[i][0]));
        }
    }
    for (i = 0; (size_t)i < ARRAY_SIZE(scalar_cases); ++i) {
        for (var = 0; var <= 1; ++var) {
            test_inverse_scalar(&x_scalar, &scalar_cases[i][0], var);
            CHECK(secp384k1_scalar_eq(&x_scalar, &scalar_cases[i][1]));
            test_inverse_scalar(&x_scalar, &scalar_cases[i][1], var);
            CHECK(secp384k1_scalar_eq(&x_scalar, &scalar_cases[i][0]));
        }
    }
    for (i = 0; i < 1000; ++i) {
        b48[47] = i & 0xff;
        b48[46] = (i >> 8) & 0xff;
        secp384k1_scalar_set_b48(&x_scalar, b48, NULL);
        secp384k1_fe_set_b48_mod(&x_fe, b48);
        for (var = 0; var <= 1; ++var) {
            test_inverse_scalar(NULL, &x_scalar, var);
            test_inverse_field(NULL, &x_fe, var);
        }
        secp384k1_scalar_negate(&x_scalar, &x_scalar);
        secp384k1_fe_negate(&x_fe, &x_fe, 1);
        for (var = 0; var <= 1; ++var) {
            test_inverse_scalar(NULL, &x_scalar, var);
            test_inverse_field(NULL, &x_fe, var);
        }
    }
    for (testrand = 0; testrand <= 1; ++testrand) {
        for (i = 0; i < 64 * COUNT; ++i) {
            (testrand ? testrand384_test : testrand384)(b48);
            secp384k1_scalar_set_b48(&x_scalar, b48, NULL);
            secp384k1_fe_set_b48_mod(&x_fe, b48);
            for (var = 0; var <= 1; ++var) {
                test_inverse_scalar(NULL, &x_scalar, var);
                test_inverse_field(NULL, &x_fe, var);
            }
        }
    }
}

/***** HSORT TESTS *****/

static void test_heap_swap(void) {
    unsigned char a[600];
    unsigned char e[sizeof(a)];
    memset(a,       21, 200);
    memset(a + 200, 99, 200);
    memset(a + 400, 42, 200);
    memset(e,       42, 200);
    memset(e + 200, 99, 200);
    memset(e + 400, 21, 200);
    secp384k1_heap_swap(a, 0, 2, 200);
    CHECK(memcmp(a, e, sizeof(a)) == 0);
}

static void test_hsort_is_sorted(unsigned char *elements, size_t n, size_t len) {
    size_t i;
    for (i = 1; i < n; i++) {
        CHECK(memcmp(&elements[(i-1) * len], &elements[i * len], len) <= 0);
    }
}

struct test_hsort_cmp_data {
    size_t counter;
    size_t element_len;
};


static int test_hsort_cmp(const void *ele1, const void *ele2, void *data) {
  struct test_hsort_cmp_data *d = (struct test_hsort_cmp_data *) data;
    d->counter += 1;
    return memcmp((unsigned char *)ele1, (unsigned char *)ele2, d->element_len);
}

#define NUM 97
#define MAX_ELEMENT_LEN 97
static void test_hsort(size_t element_len) {
    unsigned char elements[NUM * MAX_ELEMENT_LEN] = { 0 };
    struct test_hsort_cmp_data data;
    int i;

    VERIFY_CHECK(element_len <= MAX_ELEMENT_LEN);
    data.counter = 0;
    data.element_len = element_len;

    secp384k1_hsort(elements, 0, element_len, test_hsort_cmp, &data);
    CHECK(data.counter == 0);
    secp384k1_hsort(elements, 1, element_len, test_hsort_cmp, &data);
    CHECK(data.counter == 0);
    secp384k1_hsort(elements, NUM, element_len, test_hsort_cmp, &data);
    CHECK(data.counter >= NUM - 1);
    test_hsort_is_sorted(elements, NUM, element_len);

    /* Test hsort with array of random length n */
    for (i = 0; i < COUNT; i++) {
        int n = testrand_int(NUM);
        testrand_bytes_test(elements, n*element_len);
        secp384k1_hsort(elements, n, element_len, test_hsort_cmp, &data);
        test_hsort_is_sorted(elements, n, element_len);
    }
}
#undef NUM
#undef MAX_ELEMENT_LEN


static void run_hsort_tests(void) {
    test_heap_swap();
    test_hsort(1);
    test_hsort(96);
    test_hsort(97);
}

/***** GROUP TESTS *****/

/* This compares jacobian points including their Z, not just their geometric meaning. */
static int gej_xyz_equals_gej(const secp384k1_gej *a, const secp384k1_gej *b) {
    secp384k1_gej a2;
    secp384k1_gej b2;
    int ret = 1;
    ret &= a->infinity == b->infinity;
    if (ret && !a->infinity) {
        a2 = *a;
        b2 = *b;
        secp384k1_fe_normalize(&a2.x);
        secp384k1_fe_normalize(&a2.y);
        secp384k1_fe_normalize(&a2.z);
        secp384k1_fe_normalize(&b2.x);
        secp384k1_fe_normalize(&b2.y);
        secp384k1_fe_normalize(&b2.z);
        ret &= secp384k1_fe_cmp_var(&a2.x, &b2.x) == 0;
        ret &= secp384k1_fe_cmp_var(&a2.y, &b2.y) == 0;
        ret &= secp384k1_fe_cmp_var(&a2.z, &b2.z) == 0;
    }
    return ret;
}

static void test_ge(void) {
    int i, i1;
    int runs = 6;
    /* 25 points are used:
     * - infinity
     * - for each of four random points p1 p2 p3 p4, we add the point, its
     *   negation, and then those two again but with randomized Z coordinate.
     * - The same is then done for lambda*p1 and lambda^2*p1.
     */
    secp384k1_ge *ge = checked_malloc(&CTX->error_callback, sizeof(secp384k1_ge) * (1 + 4 * runs));
    secp384k1_gej *gej = checked_malloc(&CTX->error_callback, sizeof(secp384k1_gej) * (1 + 4 * runs));
    secp384k1_fe zf, r;
    secp384k1_fe zfi2, zfi3;

    secp384k1_gej_set_infinity(&gej[0]);
    secp384k1_ge_set_infinity(&ge[0]);
    for (i = 0; i < runs; i++) {
        int j, k;
        secp384k1_ge g;
        testutil_random_ge_test(&g);
        if (i >= runs - 2) {
            secp384k1_ge_mul_lambda(&g, &ge[1]);
            CHECK(!secp384k1_ge_eq_var(&g, &ge[1]));
        }
        if (i >= runs - 1) {
            secp384k1_ge_mul_lambda(&g, &g);
        }
        ge[1 + 4 * i] = g;
        ge[2 + 4 * i] = g;
        secp384k1_ge_neg(&ge[3 + 4 * i], &g);
        secp384k1_ge_neg(&ge[4 + 4 * i], &g);
        secp384k1_gej_set_ge(&gej[1 + 4 * i], &ge[1 + 4 * i]);
        testutil_random_ge_jacobian_test(&gej[2 + 4 * i], &ge[2 + 4 * i]);
        secp384k1_gej_set_ge(&gej[3 + 4 * i], &ge[3 + 4 * i]);
        testutil_random_ge_jacobian_test(&gej[4 + 4 * i], &ge[4 + 4 * i]);
        for (j = 0; j < 4; j++) {
            testutil_random_ge_x_magnitude(&ge[1 + j + 4 * i]);
            testutil_random_ge_y_magnitude(&ge[1 + j + 4 * i]);
            testutil_random_gej_x_magnitude(&gej[1 + j + 4 * i]);
            testutil_random_gej_y_magnitude(&gej[1 + j + 4 * i]);
            testutil_random_gej_z_magnitude(&gej[1 + j + 4 * i]);
        }

        for (j = 0; j < 4; ++j) {
            for (k = 0; k < 4; ++k) {
                int expect_equal = (j >> 1) == (k >> 1);
                CHECK(secp384k1_ge_eq_var(&ge[1 + j + 4 * i], &ge[1 + k + 4 * i]) == expect_equal);
                CHECK(secp384k1_gej_eq_var(&gej[1 + j + 4 * i], &gej[1 + k + 4 * i]) == expect_equal);
                CHECK(secp384k1_gej_eq_ge_var(&gej[1 + j + 4 * i], &ge[1 + k + 4 * i]) == expect_equal);
                CHECK(secp384k1_gej_eq_ge_var(&gej[1 + k + 4 * i], &ge[1 + j + 4 * i]) == expect_equal);
            }
        }
    }

    /* Generate random zf, and zfi2 = 1/zf^2, zfi3 = 1/zf^3 */
    testutil_random_fe_non_zero_test(&zf);
    testutil_random_fe_magnitude(&zf, 8);
    secp384k1_fe_inv_var(&zfi3, &zf);
    secp384k1_fe_sqr(&zfi2, &zfi3);
    secp384k1_fe_mul(&zfi3, &zfi3, &zfi2);

    /* Generate random r */
    testutil_random_fe_non_zero_test(&r);

    for (i1 = 0; i1 < 1 + 4 * runs; i1++) {
        int i2;
        for (i2 = 0; i2 < 1 + 4 * runs; i2++) {
            /* Compute reference result using gej + gej (var). */
            secp384k1_gej refj, resj;
            secp384k1_ge ref;
            secp384k1_fe zr;
            secp384k1_gej_add_var(&refj, &gej[i1], &gej[i2], secp384k1_gej_is_infinity(&gej[i1]) ? NULL : &zr);
            /* Check Z ratio. */
            if (!secp384k1_gej_is_infinity(&gej[i1]) && !secp384k1_gej_is_infinity(&refj)) {
                secp384k1_fe zrz; secp384k1_fe_mul(&zrz, &zr, &gej[i1].z);
                CHECK(secp384k1_fe_equal(&zrz, &refj.z));
            }
            secp384k1_ge_set_gej_var(&ref, &refj);

            /* Test gej + ge with Z ratio result (var). */
            secp384k1_gej_add_ge_var(&resj, &gej[i1], &ge[i2], secp384k1_gej_is_infinity(&gej[i1]) ? NULL : &zr);
            CHECK(secp384k1_gej_eq_ge_var(&resj, &ref));
            if (!secp384k1_gej_is_infinity(&gej[i1]) && !secp384k1_gej_is_infinity(&resj)) {
                secp384k1_fe zrz; secp384k1_fe_mul(&zrz, &zr, &gej[i1].z);
                CHECK(secp384k1_fe_equal(&zrz, &resj.z));
            }

            /* Test gej + ge (var, with additional Z factor). */
            {
                secp384k1_ge ge2_zfi = ge[i2]; /* the second term with x and y rescaled for z = 1/zf */
                secp384k1_fe_mul(&ge2_zfi.x, &ge2_zfi.x, &zfi2);
                secp384k1_fe_mul(&ge2_zfi.y, &ge2_zfi.y, &zfi3);
                testutil_random_ge_x_magnitude(&ge2_zfi);
                testutil_random_ge_y_magnitude(&ge2_zfi);
                secp384k1_gej_add_zinv_var(&resj, &gej[i1], &ge2_zfi, &zf);
                CHECK(secp384k1_gej_eq_ge_var(&resj, &ref));
            }

            /* Test gej + ge (const). */
            if (i2 != 0) {
                /* secp384k1_gej_add_ge does not support its second argument being infinity. */
                secp384k1_gej_add_ge(&resj, &gej[i1], &ge[i2]);
                CHECK(secp384k1_gej_eq_ge_var(&resj, &ref));
            }

            /* Test doubling (var). */
            if ((i1 == 0 && i2 == 0) || ((i1 + 3)/4 == (i2 + 3)/4 && ((i1 + 3)%4)/2 == ((i2 + 3)%4)/2)) {
                secp384k1_fe zr2;
                /* Normal doubling with Z ratio result. */
                secp384k1_gej_double_var(&resj, &gej[i1], &zr2);
                CHECK(secp384k1_gej_eq_ge_var(&resj, &ref));
                /* Check Z ratio. */
                secp384k1_fe_mul(&zr2, &zr2, &gej[i1].z);
                CHECK(secp384k1_fe_equal(&zr2, &resj.z));
                /* Normal doubling. */
                secp384k1_gej_double_var(&resj, &gej[i2], NULL);
                CHECK(secp384k1_gej_eq_ge_var(&resj, &ref));
                /* Constant-time doubling. */
                secp384k1_gej_double(&resj, &gej[i2]);
                CHECK(secp384k1_gej_eq_ge_var(&resj, &ref));
            }

            /* Test adding opposites. */
            if ((i1 == 0 && i2 == 0) || ((i1 + 3)/4 == (i2 + 3)/4 && ((i1 + 3)%4)/2 != ((i2 + 3)%4)/2)) {
                CHECK(secp384k1_ge_is_infinity(&ref));
            }

            /* Test adding infinity. */
            if (i1 == 0) {
                CHECK(secp384k1_ge_is_infinity(&ge[i1]));
                CHECK(secp384k1_gej_is_infinity(&gej[i1]));
                CHECK(secp384k1_gej_eq_ge_var(&gej[i2], &ref));
            }
            if (i2 == 0) {
                CHECK(secp384k1_ge_is_infinity(&ge[i2]));
                CHECK(secp384k1_gej_is_infinity(&gej[i2]));
                CHECK(secp384k1_gej_eq_ge_var(&gej[i1], &ref));
            }
        }
    }

    /* Test adding all points together in random order equals infinity. */
    {
        secp384k1_gej sum = SECP384K1_GEJ_CONST_INFINITY;
        secp384k1_gej *gej_shuffled = checked_malloc(&CTX->error_callback, (4 * runs + 1) * sizeof(secp384k1_gej));
        for (i = 0; i < 4 * runs + 1; i++) {
            gej_shuffled[i] = gej[i];
        }
        for (i = 0; i < 4 * runs + 1; i++) {
            int swap = i + testrand_int(4 * runs + 1 - i);
            if (swap != i) {
                secp384k1_gej t = gej_shuffled[i];
                gej_shuffled[i] = gej_shuffled[swap];
                gej_shuffled[swap] = t;
            }
        }
        for (i = 0; i < 4 * runs + 1; i++) {
            secp384k1_gej_add_var(&sum, &sum, &gej_shuffled[i], NULL);
        }
        CHECK(secp384k1_gej_is_infinity(&sum));
        free(gej_shuffled);
    }

    /* Test batch gej -> ge conversion without known z ratios. */
    {
        secp384k1_ge *ge_set_all_var = checked_malloc(&CTX->error_callback, (4 * runs + 1) * sizeof(secp384k1_ge));
        secp384k1_ge *ge_set_all = checked_malloc(&CTX->error_callback, (4 * runs + 1) * sizeof(secp384k1_ge));
        secp384k1_ge_set_all_gej_var(&ge_set_all_var[0], &gej[0], 4 * runs + 1);
        for (i = 0; i < 4 * runs + 1; i++) {
            secp384k1_fe s;
            testutil_random_fe_non_zero(&s);
            secp384k1_gej_rescale(&gej[i], &s);
            CHECK(secp384k1_gej_eq_ge_var(&gej[i], &ge_set_all_var[i]));
        }

        /* Skip infinity at &gej[0]. */
        secp384k1_ge_set_all_gej(&ge_set_all[1], &gej[1], 4 * runs);
        for (i = 1; i < 4 * runs + 1; i++) {
            secp384k1_fe s;
            testutil_random_fe_non_zero(&s);
            secp384k1_gej_rescale(&gej[i], &s);
            CHECK(secp384k1_gej_eq_ge_var(&gej[i], &ge_set_all[i]));
            CHECK(secp384k1_ge_eq_var(&ge_set_all_var[i], &ge_set_all[i]));
        }

        /* Test with an array of length 1. */
        secp384k1_ge_set_all_gej_var(ge_set_all_var, &gej[1], 1);
        secp384k1_ge_set_all_gej(ge_set_all, &gej[1], 1);
        CHECK(secp384k1_gej_eq_ge_var(&gej[1], &ge_set_all_var[1]));
        CHECK(secp384k1_gej_eq_ge_var(&gej[1], &ge_set_all[1]));
        CHECK(secp384k1_ge_eq_var(&ge_set_all_var[1], &ge_set_all[1]));

        /* Test with an array of length 0. */
        secp384k1_ge_set_all_gej_var(NULL, NULL, 0);
        secp384k1_ge_set_all_gej(NULL, NULL, 0);

        free(ge_set_all_var);
        free(ge_set_all);
    }

    /* Test that all elements have X coordinates on the curve. */
    for (i = 1; i < 4 * runs + 1; i++) {
        secp384k1_fe n;
        CHECK(secp384k1_ge_x_on_curve_var(&ge[i].x));
        /* And the same holds after random rescaling. */
        secp384k1_fe_mul(&n, &zf, &ge[i].x);
        CHECK(secp384k1_ge_x_frac_on_curve_var(&n, &zf));
    }

    /* Test correspondence of secp384k1_ge_x{,_frac}_on_curve_var with ge_set_xo. */
    {
        secp384k1_fe n;
        secp384k1_ge q;
        int ret_on_curve, ret_frac_on_curve, ret_set_xo;
        secp384k1_fe_mul(&n, &zf, &r);
        ret_on_curve = secp384k1_ge_x_on_curve_var(&r);
        ret_frac_on_curve = secp384k1_ge_x_frac_on_curve_var(&n, &zf);
        ret_set_xo = secp384k1_ge_set_xo_var(&q, &r, 0);
        CHECK(ret_on_curve == ret_frac_on_curve);
        CHECK(ret_on_curve == ret_set_xo);
        if (ret_set_xo) CHECK(secp384k1_fe_equal(&r, &q.x));
    }

    /* Test batch gej -> ge conversion with many infinities. */
    for (i = 0; i < 4 * runs + 1; i++) {
        int odd;
        testutil_random_ge_test(&ge[i]);
        odd = secp384k1_fe_is_odd(&ge[i].x);
        CHECK(odd == 0 || odd == 1);
        /* randomly set half the points to infinity */
        if (odd == i % 2) {
            secp384k1_ge_set_infinity(&ge[i]);
        }
        secp384k1_gej_set_ge(&gej[i], &ge[i]);
    }
    /* batch convert */
    secp384k1_ge_set_all_gej_var(ge, gej, 4 * runs + 1);
    /* check result */
    for (i = 0; i < 4 * runs + 1; i++) {
        CHECK(secp384k1_gej_eq_ge_var(&gej[i], &ge[i]));
    }

    /* Test batch gej -> ge conversion with all infinities. */
    for (i = 0; i < 4 * runs + 1; i++) {
        secp384k1_gej_set_infinity(&gej[i]);
    }
    /* batch convert */
    secp384k1_ge_set_all_gej_var(ge, gej, 4 * runs + 1);
    /* check result */
    for (i = 0; i < 4 * runs + 1; i++) {
        CHECK(secp384k1_ge_is_infinity(&ge[i]));
    }

    free(ge);
    free(gej);
}

static void test_initialized_inf(void) {
    secp384k1_ge p;
    secp384k1_gej pj, npj, infj1, infj2, infj3;
    secp384k1_fe zinv;

    /* Test that adding P+(-P) results in a fully initialized infinity*/
    testutil_random_ge_test(&p);
    secp384k1_gej_set_ge(&pj, &p);
    secp384k1_gej_neg(&npj, &pj);

    secp384k1_gej_add_var(&infj1, &pj, &npj, NULL);
    CHECK(secp384k1_gej_is_infinity(&infj1));
    CHECK(secp384k1_fe_is_zero(&infj1.x));
    CHECK(secp384k1_fe_is_zero(&infj1.y));
    CHECK(secp384k1_fe_is_zero(&infj1.z));

    secp384k1_gej_add_ge_var(&infj2, &npj, &p, NULL);
    CHECK(secp384k1_gej_is_infinity(&infj2));
    CHECK(secp384k1_fe_is_zero(&infj2.x));
    CHECK(secp384k1_fe_is_zero(&infj2.y));
    CHECK(secp384k1_fe_is_zero(&infj2.z));

    secp384k1_fe_set_int(&zinv, 1);
    secp384k1_gej_add_zinv_var(&infj3, &npj, &p, &zinv);
    CHECK(secp384k1_gej_is_infinity(&infj3));
    CHECK(secp384k1_fe_is_zero(&infj3.x));
    CHECK(secp384k1_fe_is_zero(&infj3.y));
    CHECK(secp384k1_fe_is_zero(&infj3.z));


}

static void test_add_neg_y_diff_x(void) {
    /* The point of this test is to check that we can add two points
     * whose y-coordinates are negatives of each other but whose x
     * coordinates differ. If the x-coordinates were the same, these
     * points would be negatives of each other and their sum is
     * infinity. This is cool because it "covers up" any degeneracy
     * in the addition algorithm that would cause the xy coordinates
     * of the sum to be wrong (since infinity has no xy coordinates).
     * HOWEVER, if the x-coordinates are different, infinity is the
     * wrong answer, and such degeneracies are exposed. This is the
     * root of https://github.com/bitcoin-core/secp256k1/issues/257
     * which this test is a regression test for.
     *
     * These points were generated in sage as
     *
     * load("secp384k1_params.sage")
     *
     * # random "bad pair"
     * P = C.random_element()
     * Q = -int(LAMBDA) * P
     * print("    P: %x %x" % P.xy())
     * print("    Q: %x %x" % Q.xy())
     * print("P + Q: %x %x" % (P + Q).xy())
     */
    secp384k1_gej aj = SECP384K1_GEJ_CONST(
        0x8ede73d2UL, 0x6c8b9b96UL, 0x1cfa1982UL, 0x0b67e1d1UL,
        0x6779fee9UL, 0xcf5c6be0UL, 0xe3d3c8e9UL, 0xd1c6de0aUL,
        0x874e1510UL, 0x84f27462UL, 0x3e93c867UL, 0x3c8299bbUL,
        0x66a2ef15UL, 0xe13d768dUL, 0x5f14e3edUL, 0xd7f937acUL,
        0xbeefeebeUL, 0xaf0f993bUL, 0x5d83352dUL, 0xe7636c5fUL,
        0x0f2ca3d3UL, 0xed911f57UL, 0xbc48d8a8UL, 0x886ea538UL
    );
    secp384k1_gej bj = SECP384K1_GEJ_CONST(
        0x34e85bbdUL, 0xbf751a96UL, 0xda704c0eUL, 0x38fdfa69UL,
        0x4cd3b482UL, 0xe2a70336UL, 0x896137eaUL, 0x0dcde90cUL,
        0xb12ff271UL, 0x822329a3UL, 0x52eb3d6bUL, 0xdd6c1206UL,
        0x995d10eaUL, 0x1ec28972UL, 0xa0eb1c12UL, 0x2806c853UL,
        0x41101141UL, 0x50f066c4UL, 0xa27ccad2UL, 0x189c93a0UL,
        0xf0d35c2cUL, 0x126ee0a8UL, 0x43b72757UL, 0x760cf313UL
    );
    secp384k1_gej sumj = SECP384K1_GEJ_CONST(
        0xdf9718f4UL, 0x158a33f7UL, 0xc91aa69aUL, 0xe9c49a90UL,
        0xea5526ebUL, 0x33f0f959UL, 0x3d5815f2UL, 0xfb993e2bUL,
        0xc7ac5c07UL, 0x1a5ef1bbUL, 0x23020e43UL, 0x991d4487UL,
        0x499fde79UL, 0x04a7fa19UL, 0xb9ef49a2UL, 0x31a39b80UL,
        0x9a9693d8UL, 0xd4708228UL, 0xca54bd5cUL, 0x709d6289UL,
        0x4356cb65UL, 0x1042f35bUL, 0xf080bba6UL, 0x0fefe497UL
    );
    secp384k1_ge b;
    secp384k1_gej resj;
    secp384k1_ge res;
    secp384k1_ge_set_gej(&b, &bj);

    secp384k1_gej_add_var(&resj, &aj, &bj, NULL);
    secp384k1_ge_set_gej(&res, &resj);
    CHECK(secp384k1_gej_eq_ge_var(&sumj, &res));

    secp384k1_gej_add_ge(&resj, &aj, &b);
    secp384k1_ge_set_gej(&res, &resj);
    CHECK(secp384k1_gej_eq_ge_var(&sumj, &res));

    secp384k1_gej_add_ge_var(&resj, &aj, &b, NULL);
    secp384k1_ge_set_gej(&res, &resj);
    CHECK(secp384k1_gej_eq_ge_var(&sumj, &res));
}

static void test_ge_bytes(void) {
    int i;

    for (i = 0; i < COUNT + 1; i++) {
        unsigned char buf[96];
        secp384k1_ge p, q;

        if (i == 0) {
            secp384k1_ge_set_infinity(&p);
        } else {
            testutil_random_ge_test(&p);
        }

        if (!secp384k1_ge_is_infinity(&p)) {
            secp384k1_ge_to_bytes(buf, &p);

            secp384k1_ge_from_bytes(&q, buf);
            CHECK(secp384k1_ge_eq_var(&p, &q));

            secp384k1_ge_from_bytes_ext(&q, buf);
            CHECK(secp384k1_ge_eq_var(&p, &q));
        }
        secp384k1_ge_to_bytes_ext(buf, &p);
        secp384k1_ge_from_bytes_ext(&q, buf);
        CHECK(secp384k1_ge_eq_var(&p, &q));
    }
}

static void run_ge(void) {
    int i;
    for (i = 0; i < COUNT * 32; i++) {
        test_ge();
    }
    test_add_neg_y_diff_x();
    test_initialized_inf();
    test_ge_bytes();
}

static void test_gej_cmov(const secp384k1_gej *a, const secp384k1_gej *b) {
    secp384k1_gej t = *a;
    secp384k1_gej_cmov(&t, b, 0);
    CHECK(gej_xyz_equals_gej(&t, a));
    secp384k1_gej_cmov(&t, b, 1);
    CHECK(gej_xyz_equals_gej(&t, b));
}

static void run_gej(void) {
    int i;
    secp384k1_gej a, b;

    /* Tests for secp384k1_gej_cmov */
    for (i = 0; i < COUNT; i++) {
        secp384k1_gej_set_infinity(&a);
        secp384k1_gej_set_infinity(&b);
        test_gej_cmov(&a, &b);

        testutil_random_gej_test(&a);
        test_gej_cmov(&a, &b);
        test_gej_cmov(&b, &a);

        b = a;
        test_gej_cmov(&a, &b);

        testutil_random_gej_test(&b);
        test_gej_cmov(&a, &b);
        test_gej_cmov(&b, &a);
    }

    /* Tests for secp384k1_gej_eq_var */
    for (i = 0; i < COUNT; i++) {
        secp384k1_fe fe;
        testutil_random_gej_test(&a);
        testutil_random_gej_test(&b);
        CHECK(!secp384k1_gej_eq_var(&a, &b));

        b = a;
        testutil_random_fe_non_zero_test(&fe);
        secp384k1_gej_rescale(&a, &fe);
        CHECK(secp384k1_gej_eq_var(&a, &b));
    }
}

static void test_ec_combine(void) {
    secp384k1_scalar sum = secp384k1_scalar_zero;
    secp384k1_pubkey data[6];
    const secp384k1_pubkey* d[6];
    secp384k1_pubkey sd;
    secp384k1_pubkey sd2;
    secp384k1_ge Q;
    int i;
    for (i = 1; i <= 6; i++) {
        secp384k1_scalar s;
        testutil_random_scalar_order_test(&s);
        secp384k1_scalar_add(&sum, &sum, &s);
        secp384k1_ecmult_gen_ge(&CTX->ecmult_gen_ctx, &Q, &s);
        secp384k1_pubkey_save(&data[i - 1], &Q);
        d[i - 1] = &data[i - 1];
        secp384k1_ecmult_gen_ge(&CTX->ecmult_gen_ctx, &Q, &sum);
        secp384k1_pubkey_save(&sd, &Q);
        CHECK(secp384k1_ec_pubkey_combine(CTX, &sd2, d, i) == 1);
        CHECK(memcmp(&sd, &sd2, sizeof(sd)) == 0);
    }
}

static void run_ec_combine(void) {
    int i;
    for (i = 0; i < COUNT * 8; i++) {
         test_ec_combine();
    }
}

static void test_group_decompress(const secp384k1_fe* x) {
    /* The input itself, normalized. */
    secp384k1_fe fex = *x;
    /* Results of set_xo_var(..., 0), set_xo_var(..., 1). */
    secp384k1_ge ge_even, ge_odd;
    /* Return values of the above calls. */
    int res_even, res_odd;

    secp384k1_fe_normalize_var(&fex);

    res_even = secp384k1_ge_set_xo_var(&ge_even, &fex, 0);
    res_odd = secp384k1_ge_set_xo_var(&ge_odd, &fex, 1);

    CHECK(res_even == res_odd);

    if (res_even) {
        secp384k1_fe_normalize_var(&ge_odd.x);
        secp384k1_fe_normalize_var(&ge_even.x);
        secp384k1_fe_normalize_var(&ge_odd.y);
        secp384k1_fe_normalize_var(&ge_even.y);

        /* No infinity allowed. */
        CHECK(!secp384k1_ge_is_infinity(&ge_even));
        CHECK(!secp384k1_ge_is_infinity(&ge_odd));

        /* Check that the x coordinates check out. */
        CHECK(secp384k1_fe_equal(&ge_even.x, x));
        CHECK(secp384k1_fe_equal(&ge_odd.x, x));

        /* Check odd/even Y in ge_odd, ge_even. */
        CHECK(secp384k1_fe_is_odd(&ge_odd.y));
        CHECK(!secp384k1_fe_is_odd(&ge_even.y));
    }
}

static void run_group_decompress(void) {
    int i;
    for (i = 0; i < COUNT * 4; i++) {
        secp384k1_fe fe;
        testutil_random_fe_test(&fe);
        test_group_decompress(&fe);
    }
}

/***** ECMULT TESTS *****/

static void test_pre_g_table(const secp384k1_ge_storage * pre_g, size_t n) {
    /* Tests the pre_g / pre_g_128 tables for consistency.
     * For independent verification we take a "geometric" approach to verification.
     * We check that every entry is on-curve.
     * We check that for consecutive entries p and q, that p + gg - q = 0 by checking
     *  (1) p, gg, and -q are colinear.
     *  (2) p, gg, and -q are all distinct.
     * where gg is twice the generator, where the generator is the first table entry.
     *
     * Checking the table's generators are correct is done in run_ecmult_pre_g.
     */
    secp384k1_gej g2;
    secp384k1_ge p, q, gg;
    secp384k1_fe dpx, dpy, dqx, dqy;
    size_t i;

    CHECK(0 < n);

    secp384k1_ge_from_storage(&p, &pre_g[0]);
    CHECK(secp384k1_ge_is_valid_var(&p));

    secp384k1_gej_set_ge(&g2, &p);
    secp384k1_gej_double_var(&g2, &g2, NULL);
    secp384k1_ge_set_gej_var(&gg, &g2);
    for (i = 1; i < n; ++i) {
        secp384k1_fe_negate(&dpx, &p.x, 1); secp384k1_fe_add(&dpx, &gg.x); secp384k1_fe_normalize_weak(&dpx);
        secp384k1_fe_negate(&dpy, &p.y, 1); secp384k1_fe_add(&dpy, &gg.y); secp384k1_fe_normalize_weak(&dpy);
        /* Check that p is not equal to gg */
        CHECK(!secp384k1_fe_normalizes_to_zero_var(&dpx) || !secp384k1_fe_normalizes_to_zero_var(&dpy));

        secp384k1_ge_from_storage(&q, &pre_g[i]);
        CHECK(secp384k1_ge_is_valid_var(&q));

        secp384k1_fe_negate(&dqx, &q.x, 1); secp384k1_fe_add(&dqx, &gg.x);
        dqy = q.y; secp384k1_fe_add(&dqy, &gg.y);
        /* Check that -q is not equal to gg */
        CHECK(!secp384k1_fe_normalizes_to_zero_var(&dqx) || !secp384k1_fe_normalizes_to_zero_var(&dqy));

        /* Check that -q is not equal to p */
        CHECK(!secp384k1_fe_equal(&dpx, &dqx) || !secp384k1_fe_equal(&dpy, &dqy));

        /* Check that p, -q and gg are colinear */
        secp384k1_fe_mul(&dpx, &dpx, &dqy);
        secp384k1_fe_mul(&dpy, &dpy, &dqx);
        CHECK(secp384k1_fe_equal(&dpx, &dpy));

        p = q;
    }
}

static void run_ecmult_pre_g(void) {
    secp384k1_ge_storage gs;
    secp384k1_gej gj;
    secp384k1_ge g;
    size_t i;

    test_pre_g_table(secp384k1_pre_g, ECMULT_TABLE_SIZE(WINDOW_G));
    test_pre_g_table(secp384k1_pre_g_192, ECMULT_TABLE_SIZE(WINDOW_G));

    secp384k1_ge_to_storage(&gs, &secp384k1_ge_const_g);
    CHECK(memcmp(&gs, &secp384k1_pre_g[0], sizeof(gs)) == 0);

    secp384k1_gej_set_ge(&gj, &secp384k1_ge_const_g);
    for (i = 0; i < 192; ++i) {
      secp384k1_gej_double_var(&gj, &gj, NULL);
    }
    secp384k1_ge_set_gej(&g, &gj);
    secp384k1_ge_to_storage(&gs, &g);
    CHECK(memcmp(&gs, &secp384k1_pre_g_192[0], sizeof(gs)) == 0);
}

static void run_ecmult_chain(void) {
    secp384k1_gej a = SECP384K1_GEJ_CONST(
        0xefc90ebdUL, 0xaf3d0048UL, 0xa17743b4UL, 0x1a00ffe7UL,
        0x93f3c27fUL, 0x35332602UL, 0x5160dac7UL, 0x071ac849UL,
        0x5042e14aUL, 0x8064469dUL, 0x699f0546UL, 0xc4f98c4eUL,
        0xfc74285fUL, 0x3f497aa5UL, 0xd7bf8549UL, 0x9453fc11UL,
        0x5e4abb6dUL, 0xa15dd280UL, 0x56cb135fUL, 0x62277bfdUL,
        0xd7cb2360UL, 0x8d7a04f6UL, 0x99cf167cUL, 0x9f1dccf0UL
    );
    secp384k1_scalar xn = SECP384K1_SCALAR_CONST(
        0x9cdc8139UL, 0x6e21bcdeUL, 0x9f389326UL, 0xbdc84160UL,
        0x36e34f12UL, 0x639df2ccUL, 0x8d0e1384UL, 0xb514f3c3UL,
        0x882ed7a3UL, 0xa5771c76UL, 0x7fc5812cUL, 0x69759c94UL
    );
    secp384k1_scalar gn = SECP384K1_SCALAR_CONST(
        0xc1c12ea7UL, 0x9ed87438UL, 0xc2e0bc53UL, 0x53682ea1UL,
        0xe8e18eceUL, 0xe60ab54dUL, 0xff3ea64aUL, 0xb7f00ed8UL,
        0x840c6650UL, 0xc5f207e6UL, 0xcb8a08f5UL, 0x7a8133cbUL
    );
    static const secp384k1_scalar xf = SECP384K1_SCALAR_CONST(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x1337);
    static const secp384k1_scalar gf = SECP384K1_SCALAR_CONST(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x7113);
    secp384k1_scalar ae = secp384k1_scalar_one;
    secp384k1_scalar ge = secp384k1_scalar_zero;
    secp384k1_gej x;
    secp384k1_gej x2;
    int i;

    x = a;
    for (i = 0; i < 200*COUNT; i++) {
        secp384k1_ecmult(&x, &x, &xn, &gn);
        secp384k1_scalar_mul(&ae, &ae, &xn);
        secp384k1_scalar_mul(&ge, &ge, &xn);
        secp384k1_scalar_add(&ge, &ge, &gn);
        secp384k1_scalar_mul(&xn, &xn, &xf);
        secp384k1_scalar_mul(&gn, &gn, &gf);

        if (i == 19999) {
            secp384k1_gej rp = SECP384K1_GEJ_CONST(
                0xd186e698UL, 0x40852339UL, 0xcb6b72b5UL, 0xf9375d75UL,
                0x6acfe077UL, 0x1651211bUL, 0x36e55e4aUL, 0xc2c28e05UL,
                0xa27cf01eUL, 0xbaaedb83UL, 0x03454782UL, 0x4ca5f1b4UL,
                0xad714cecUL, 0x22aa446fUL, 0x321931b8UL, 0xe5ecaa94UL,
                0xcca3e043UL, 0x277ed6f4UL, 0x2ac828a5UL, 0x622e0347UL,
                0x629adcc2UL, 0x9006c210UL, 0x43fccdc9UL, 0x38e50034UL
            );
            CHECK(secp384k1_gej_eq_var(&rp, &x));
        }
    }
    secp384k1_ecmult(&x2, &a, &ae, &ge);
    CHECK(secp384k1_gej_eq_var(&x, &x2));
}

static void test_point_times_order(const secp384k1_gej *point) {
    /* X * (point + G) + (order-X) * (pointer + G) = 0 */
    secp384k1_scalar x;
    secp384k1_scalar nx;
    secp384k1_gej res1, res2;
    secp384k1_ge res3;
    testutil_random_scalar_order_test(&x);
    secp384k1_scalar_negate(&nx, &x);
    secp384k1_ecmult(&res1, point, &x, &x); /* calc res1 = x * point + x * G; */
    secp384k1_ecmult(&res2, point, &nx, &nx); /* calc res2 = (order - x) * point + (order - x) * G; */
    secp384k1_gej_add_var(&res1, &res1, &res2, NULL);
    CHECK(secp384k1_gej_is_infinity(&res1));
    secp384k1_ge_set_gej(&res3, &res1);
    CHECK(secp384k1_ge_is_infinity(&res3));
    CHECK(secp384k1_ge_is_valid_var(&res3) == 0);
    /* check zero/one edge cases */
    secp384k1_ecmult(&res1, point, &secp384k1_scalar_zero, &secp384k1_scalar_zero);
    secp384k1_ecmult(&res2, point, &secp384k1_scalar_zero, NULL);
    secp384k1_ge_set_gej(&res3, &res1);
    CHECK(secp384k1_gej_is_infinity(&res1));
    CHECK(secp384k1_gej_is_infinity(&res2));
    CHECK(secp384k1_ge_is_infinity(&res3));

    secp384k1_ecmult(&res1, point, &secp384k1_scalar_one, &secp384k1_scalar_zero);
    secp384k1_ecmult(&res2, point, &secp384k1_scalar_one, NULL);
    secp384k1_ge_set_gej(&res3, &res1);
    CHECK(secp384k1_gej_eq_ge_var(point, &res3));
    secp384k1_ge_set_gej(&res3, &res2);
    CHECK(secp384k1_gej_eq_ge_var(point, &res3));

    secp384k1_ecmult(&res1, point, &secp384k1_scalar_zero, &secp384k1_scalar_one);
    secp384k1_ge_set_gej(&res3, &res1);
    CHECK(secp384k1_ge_eq_var(&secp384k1_ge_const_g, &res3));
}

/* These scalars reach large (in absolute value) outputs when fed to secp384k1_scalar_split_lambda.
 *
 * They are computed as:
 * - For a in [-2, -1, 0, 1, 2]:
 *   - For b in [-3, -1, 1, 3]:
 *     - Output (a*LAMBDA + (ORDER+b)/2) % ORDER
 */
static void fill_scalars_near_split_bounds(secp384k1_scalar scalars20[20]) {
    static const int a_values[] = {-2, -1, 0, 1, 2};
    static const int b_values[] = {-3, -1, 1, 3};
    size_t i, j;
    for (i = 0; i < ARRAY_SIZE(a_values); ++i) {
        for (j = 0; j < ARRAY_SIZE(b_values); ++j) {
            secp384k1_scalar a, b;
            secp384k1_scalar_set_int(&a, a_values[i] < 0 ? -a_values[i] : a_values[i]);
            if (a_values[i] < 0) {
                secp384k1_scalar_negate(&a, &a);
            }
            secp384k1_scalar_mul(&a, &a, &secp384k1_const_lambda);
            secp384k1_scalar_set_int(&b, b_values[j] < 0 ? -b_values[j] : b_values[j]);
            if (b_values[j] < 0) {
                secp384k1_scalar_negate(&b, &b);
            }
            secp384k1_scalar_half(&b, &b);
            secp384k1_scalar_add(&scalars20[i * ARRAY_SIZE(b_values) + j], &a, &b);
        }
    }
}

static void test_ecmult_target(const secp384k1_scalar* target, int mode) {
    /* Mode: 0=ecmult_gen, 1=ecmult, 2=ecmult_const */
    secp384k1_scalar n1, n2;
    secp384k1_ge p;
    secp384k1_gej pj, p1j, p2j, ptj;

    /* Generate random n1,n2 such that n1+n2 = -target. */
    testutil_random_scalar_order_test(&n1);
    secp384k1_scalar_add(&n2, &n1, target);
    secp384k1_scalar_negate(&n2, &n2);

    /* Generate a random input point. */
    if (mode != 0) {
        testutil_random_ge_test(&p);
        secp384k1_gej_set_ge(&pj, &p);
    }

    /* EC multiplications */
    if (mode == 0) {
        secp384k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &p1j, &n1);
        secp384k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &p2j, &n2);
        secp384k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &ptj, target);
    } else if (mode == 1) {
        secp384k1_ecmult(&p1j, &pj, &n1, &secp384k1_scalar_zero);
        secp384k1_ecmult(&p2j, &pj, &n2, &secp384k1_scalar_zero);
        secp384k1_ecmult(&ptj, &pj, target, &secp384k1_scalar_zero);
    } else {
        secp384k1_ecmult_const_gej(&p1j, &p, &n1);
        secp384k1_ecmult_const_gej(&p2j, &p, &n2);
        secp384k1_ecmult_const_gej(&ptj, &p, target);
    }

    /* Add them all up: n1*P + n2*P + target*P = (n1+n2+target)*P = (n1+n1-n1-n2)*P = 0. */
    secp384k1_gej_add_var(&ptj, &ptj, &p1j, NULL);
    secp384k1_gej_add_var(&ptj, &ptj, &p2j, NULL);
    CHECK(secp384k1_gej_is_infinity(&ptj));
}

static void run_ecmult_near_split_bound(void) {
    int i;
    unsigned j;
    secp384k1_scalar scalars_near_split_bounds[20];
    fill_scalars_near_split_bounds(scalars_near_split_bounds);
    for (i = 0; i < 4*COUNT; ++i) {
        for (j = 0; j < ARRAY_SIZE(scalars_near_split_bounds); ++j) {
            test_ecmult_target(&scalars_near_split_bounds[j], 0);
            test_ecmult_target(&scalars_near_split_bounds[j], 1);
            test_ecmult_target(&scalars_near_split_bounds[j], 2);
        }
    }
}

static void run_point_times_order(void) {
    int i;
    secp384k1_fe x = SECP384K1_FE_CONST(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2);
    static const secp384k1_fe xr = SECP384K1_FE_CONST(
        0x303468b8UL, 0xf54ef29eUL, 0x2020c1c3UL, 0xe1876635UL,
        0x8dd652c4UL, 0xbee6a931UL, 0x5c7e0a78UL, 0xb6e077f7UL,
        0x4ea4ed57UL, 0xffed67daUL, 0x3e9141f0UL, 0x2da22a42UL
    );
    for (i = 0; i < 500; i++) {
        secp384k1_ge p;
        if (secp384k1_ge_set_xo_var(&p, &x, 1)) {
            secp384k1_gej j;
            CHECK(secp384k1_ge_is_valid_var(&p));
            secp384k1_gej_set_ge(&j, &p);
            test_point_times_order(&j);
        }
        secp384k1_fe_sqr(&x, &x);
    }
    secp384k1_fe_normalize_var(&x);
    CHECK(secp384k1_fe_equal(&x, &xr));
}

static void ecmult_const_random_mult(void) {
    secp384k1_ge a = SECP384K1_GE_CONST(
        0x517cdf9bUL, 0xf3e18c03UL, 0xf321a94bUL, 0xf7d3688aUL,
        0x50f6757fUL, 0x5179eb50UL, 0xe6f89727UL, 0x4562c72eUL,
        0x5b50e15bUL, 0x5103712dUL, 0x432e2bb8UL, 0xcdab8f1fUL,
        0x322b569eUL, 0x40bfe087UL, 0xc24894d1UL, 0x31fbf27fUL,
        0x6cb8022dUL, 0xb51a4039UL, 0x16d8f724UL, 0x537dd1a9UL,
        0x0e84c943UL, 0xe39b4e1dUL, 0x99ec6cd4UL, 0x20b37de4UL
    );
    secp384k1_scalar xn = SECP384K1_SCALAR_CONST(
        0x67936d81UL, 0x4f105c30UL, 0xff786ab8UL, 0xdfdbc89dUL,
        0x1a6de46eUL, 0xebcda4cbUL, 0x7f683982UL, 0x563c7d7fUL,
        0x890593d1UL, 0xfff5d6c7UL, 0xc3ebe239UL, 0xda0c9c6cUL
    );
    secp384k1_ge expected_b = SECP384K1_GE_CONST(
        0x44686fe0UL, 0x45e64474UL, 0x8096292aUL, 0x5a61b86aUL,
        0x65ffa79dUL, 0x663705ebUL, 0x02388df1UL, 0x1573f75fUL,
        0xdbbaed60UL, 0x5026706cUL, 0x2c748dceUL, 0x49c727c3UL,
        0x2e9e0746UL, 0xb8318bc4UL, 0x92fdc2a6UL, 0x2cab6d15UL,
        0x8e97b0c4UL, 0x3bdb12d7UL, 0xeecd7f9fUL, 0x0bfc77cdUL,
        0xa116a3c4UL, 0x369f75dcUL, 0xfc3eab50UL, 0x4a4be46bUL
    );
    secp384k1_gej b;
    secp384k1_ecmult_const_gej(&b, &a, &xn);

    CHECK(secp384k1_ge_is_valid_var(&a));
    CHECK(secp384k1_gej_eq_ge_var(&b, &expected_b));
}

static void ecmult_const_commutativity(void) {
    secp384k1_scalar a;
    secp384k1_scalar b;
    secp384k1_ge mid1;
    secp384k1_ge mid2;
    testutil_random_scalar_order_test(&a);
    testutil_random_scalar_order_test(&b);

    secp384k1_ecmult_const_ge(&mid1, &secp384k1_ge_const_g, &a);
    secp384k1_ecmult_const_ge(&mid2, &secp384k1_ge_const_g, &b);
    secp384k1_ecmult_const_ge(&mid1, &mid1, &b);
    secp384k1_ecmult_const_ge(&mid2, &mid2, &a);
    CHECK(secp384k1_ge_eq_var(&mid1, &mid2));
}

static void ecmult_const_mult_zero_one(void) {
    secp384k1_scalar s;
    secp384k1_scalar negone;
    secp384k1_gej res1;
    secp384k1_ge res2;
    secp384k1_ge point;
    secp384k1_ge inf;

    testutil_random_scalar_order_test(&s);
    secp384k1_scalar_negate(&negone, &secp384k1_scalar_one);
    testutil_random_ge_test(&point);
    secp384k1_ge_set_infinity(&inf);

    /* 0*point */
    secp384k1_ecmult_const_gej(&res1, &point, &secp384k1_scalar_zero);
    CHECK(secp384k1_gej_is_infinity(&res1));

    /* s*inf */
    secp384k1_ecmult_const_gej(&res1, &inf, &s);
    CHECK(secp384k1_gej_is_infinity(&res1));

    /* 1*point */
    secp384k1_ecmult_const_gej(&res1, &point, &secp384k1_scalar_one);
    secp384k1_ge_set_gej(&res2, &res1);
    CHECK(secp384k1_ge_eq_var(&res2, &point));

    /* -1*point */
    secp384k1_ecmult_const_gej(&res1, &point, &negone);
    secp384k1_gej_neg(&res1, &res1);
    secp384k1_ge_set_gej(&res2, &res1);
    CHECK(secp384k1_ge_eq_var(&res2, &point));
}

static void ecmult_const_check_result(const secp384k1_ge *A, const secp384k1_scalar* q, const secp384k1_gej *res) {
    secp384k1_gej pointj, res2j;
    secp384k1_ge res2;
    secp384k1_gej_set_ge(&pointj, A);
    secp384k1_ecmult(&res2j, &pointj, q, &secp384k1_scalar_zero);
    secp384k1_ge_set_gej(&res2, &res2j);
    CHECK(secp384k1_gej_eq_ge_var(res, &res2));
}

static void ecmult_const_edges(void) {
    secp384k1_scalar q;
    secp384k1_ge point;
    secp384k1_gej res;
    size_t i;
    size_t cases;
    secp384k1_scalar scalars_near_split_bounds[20];
    fill_scalars_near_split_bounds(scalars_near_split_bounds);
    cases = 1 + ARRAY_SIZE(scalars_near_split_bounds);

    /* We are trying to reach the following edge cases (variables are defined as
     * in ecmult_const_impl.h):
     *   1. i = 0: s = 0 <=> q = -K
     *   2. i > 0: v1, v2 large values
     *               <=> s1, s2 large values
     *               <=> s = scalars_near_split_bounds[i]
     *               <=> q = 2*scalars_near_split_bounds[i] - K
     */
    for (i = 0; i < cases; ++i) {
        secp384k1_scalar_negate(&q, &secp384k1_ecmult_const_K);
        if (i > 0) {
            secp384k1_scalar_add(&q, &q, &scalars_near_split_bounds[i - 1]);
            secp384k1_scalar_add(&q, &q, &scalars_near_split_bounds[i - 1]);
        }
        testutil_random_ge_test(&point);
        secp384k1_ecmult_const_gej(&res, &point, &q);
        ecmult_const_check_result(&point, &q, &res);
    }
}

static void ecmult_const_mult_xonly(void) {
    int i;

    /* Test correspondence between secp384k1_ecmult_const and secp384k1_ecmult_const_xonly. */
    for (i = 0; i < 2*COUNT; ++i) {
        secp384k1_ge base;
        secp384k1_gej basej, resj;
        secp384k1_fe n, d, resx, v;
        secp384k1_scalar q;
        int res;
        /* Random base point. */
        testutil_random_ge_test(&base);
        /* Random scalar to multiply it with. */
        testutil_random_scalar_order_test(&q);
        /* If i is odd, n=d*base.x for random non-zero d */
        if (i & 1) {
            testutil_random_fe_non_zero_test(&d);
            secp384k1_fe_mul(&n, &base.x, &d);
        } else {
            n = base.x;
        }
        /* Perform x-only multiplication. */
        res = secp384k1_ecmult_const_xonly(&resx, &n, (i & 1) ? &d : NULL, &q, i & 2);
        CHECK(res);
        /* Perform normal multiplication. */
        secp384k1_gej_set_ge(&basej, &base);
        secp384k1_ecmult(&resj, &basej, &q, NULL);
        /* Check that resj's X coordinate corresponds with resx. */
        secp384k1_fe_sqr(&v, &resj.z);
        secp384k1_fe_mul(&v, &v, &resx);
        CHECK(fe_equal(&v, &resj.x));
    }

    /* Test that secp384k1_ecmult_const_xonly correctly rejects X coordinates not on curve. */
    for (i = 0; i < 2*COUNT; ++i) {
        secp384k1_fe x, n, d, r;
        int res;
        secp384k1_scalar q;
        testutil_random_scalar_order_test(&q);
        /* Generate random X coordinate not on the curve. */
        do {
            testutil_random_fe_test(&x);
        } while (secp384k1_ge_x_on_curve_var(&x));
        /* If i is odd, n=d*x for random non-zero d. */
        if (i & 1) {
            testutil_random_fe_non_zero_test(&d);
            secp384k1_fe_mul(&n, &x, &d);
        } else {
            n = x;
        }
        res = secp384k1_ecmult_const_xonly(&r, &n, (i & 1) ? &d : NULL, &q, 0);
        CHECK(res == 0);
    }
}

static void ecmult_const_chain_multiply(void) {
    const secp384k1_scalar scalar = SECP384K1_SCALAR_CONST(
        0x4ea35cc7UL, 0xcc1daa10UL, 0x5971e226UL, 0xdf81f611UL,
        0x21b5c2ccUL, 0xb92eb506UL, 0x5eb97017UL, 0xd18b20c8UL,
        0xd9f8acdaUL, 0x7bbd5c76UL, 0xcefa69c2UL, 0x82b12fddUL
    );
    const secp384k1_gej expected_point = SECP384K1_GEJ_CONST(
        0x83a950f8UL, 0x3dceb2b0UL, 0xc621f39aUL, 0x82d8b631UL,
        0x295bef49UL, 0xfc9e0acbUL, 0xebfeb8adUL, 0x3a27147aUL,
        0xe0223de0UL, 0x7583b329UL, 0xd66ce26dUL, 0x4f722e71UL,
        0x5c9d6e14UL, 0x9a44fa86UL, 0x586898a5UL, 0x829c46b4UL,
        0x7c244772UL, 0x8a43c157UL, 0xd074a1b8UL, 0x4edc4a17UL,
        0x49a9604eUL, 0x351a2c90UL, 0xdbecaf7bUL, 0x373d3202UL
    );
    secp384k1_ge res = secp384k1_ge_const_g;
    int i;

    for (i = 0; i < 100; ++i) {
        secp384k1_ecmult_const_ge(&res, &res, &scalar);
    }
    CHECK(secp384k1_gej_eq_ge_var(&expected_point, &res));
}

static void run_ecmult_const_tests(void) {
    ecmult_const_mult_zero_one();
    ecmult_const_edges();
    ecmult_const_random_mult();
    ecmult_const_commutativity();
    ecmult_const_chain_multiply();
    ecmult_const_mult_xonly();
}

typedef struct {
    secp384k1_scalar *sc;
    secp384k1_ge *pt;
} ecmult_multi_data;

static int ecmult_multi_callback(secp384k1_scalar *sc, secp384k1_ge *pt, size_t idx, void *cbdata) {
    ecmult_multi_data *data = (ecmult_multi_data*) cbdata;
    *sc = data->sc[idx];
    *pt = data->pt[idx];
    return 1;
}

static int ecmult_multi_false_callback(secp384k1_scalar *sc, secp384k1_ge *pt, size_t idx, void *cbdata) {
    (void)sc;
    (void)pt;
    (void)idx;
    (void)cbdata;
    return 0;
}

static void test_ecmult_multi(secp384k1_scratch *scratch, secp384k1_ecmult_multi_func ecmult_multi) {
    int ncount;
    secp384k1_scalar sc[32];
    secp384k1_ge pt[32];
    secp384k1_gej r;
    secp384k1_gej r2;
    ecmult_multi_data data;

    data.sc = sc;
    data.pt = pt;

    /* No points to multiply */
    CHECK(ecmult_multi(&CTX->error_callback, scratch, &r, NULL, ecmult_multi_callback, &data, 0));

    /* Check 1- and 2-point multiplies against ecmult */
    for (ncount = 0; ncount < COUNT; ncount++) {
        secp384k1_ge ptg;
        secp384k1_gej ptgj;
        testutil_random_scalar_order(&sc[0]);
        testutil_random_scalar_order(&sc[1]);

        testutil_random_ge_test(&ptg);
        secp384k1_gej_set_ge(&ptgj, &ptg);
        pt[0] = ptg;
        pt[1] = secp384k1_ge_const_g;

        /* only G scalar */
        secp384k1_ecmult(&r2, &ptgj, &secp384k1_scalar_zero, &sc[0]);
        CHECK(ecmult_multi(&CTX->error_callback, scratch, &r, &sc[0], ecmult_multi_callback, &data, 0));
        CHECK(secp384k1_gej_eq_var(&r, &r2));

        /* 1-point */
        secp384k1_ecmult(&r2, &ptgj, &sc[0], &secp384k1_scalar_zero);
        CHECK(ecmult_multi(&CTX->error_callback, scratch, &r, &secp384k1_scalar_zero, ecmult_multi_callback, &data, 1));
        CHECK(secp384k1_gej_eq_var(&r, &r2));

        /* Try to multiply 1 point, but callback returns false */
        CHECK(!ecmult_multi(&CTX->error_callback, scratch, &r, &secp384k1_scalar_zero, ecmult_multi_false_callback, &data, 1));

        /* 2-point */
        secp384k1_ecmult(&r2, &ptgj, &sc[0], &sc[1]);
        CHECK(ecmult_multi(&CTX->error_callback, scratch, &r, &secp384k1_scalar_zero, ecmult_multi_callback, &data, 2));
        CHECK(secp384k1_gej_eq_var(&r, &r2));

        /* 2-point with G scalar */
        secp384k1_ecmult(&r2, &ptgj, &sc[0], &sc[1]);
        CHECK(ecmult_multi(&CTX->error_callback, scratch, &r, &sc[1], ecmult_multi_callback, &data, 1));
        CHECK(secp384k1_gej_eq_var(&r, &r2));
    }

    /* Check infinite outputs of various forms */
    for (ncount = 0; ncount < COUNT; ncount++) {
        secp384k1_ge ptg;
        size_t i, j;
        size_t sizes[] = { 2, 10, 32 };

        for (j = 0; j < 3; j++) {
            for (i = 0; i < 32; i++) {
                testutil_random_scalar_order(&sc[i]);
                secp384k1_ge_set_infinity(&pt[i]);
            }
            CHECK(ecmult_multi(&CTX->error_callback, scratch, &r, &secp384k1_scalar_zero, ecmult_multi_callback, &data, sizes[j]));
            CHECK(secp384k1_gej_is_infinity(&r));
        }

        for (j = 0; j < 3; j++) {
            for (i = 0; i < 32; i++) {
                testutil_random_ge_test(&ptg);
                pt[i] = ptg;
                secp384k1_scalar_set_int(&sc[i], 0);
            }
            CHECK(ecmult_multi(&CTX->error_callback, scratch, &r, &secp384k1_scalar_zero, ecmult_multi_callback, &data, sizes[j]));
            CHECK(secp384k1_gej_is_infinity(&r));
        }

        for (j = 0; j < 3; j++) {
            testutil_random_ge_test(&ptg);
            for (i = 0; i < 16; i++) {
                testutil_random_scalar_order(&sc[2*i]);
                secp384k1_scalar_negate(&sc[2*i + 1], &sc[2*i]);
                pt[2 * i] = ptg;
                pt[2 * i + 1] = ptg;
            }

            CHECK(ecmult_multi(&CTX->error_callback, scratch, &r, &secp384k1_scalar_zero, ecmult_multi_callback, &data, sizes[j]));
            CHECK(secp384k1_gej_is_infinity(&r));

            testutil_random_scalar_order(&sc[0]);
            for (i = 0; i < 16; i++) {
                testutil_random_ge_test(&ptg);

                sc[2*i] = sc[0];
                sc[2*i+1] = sc[0];
                pt[2 * i] = ptg;
                secp384k1_ge_neg(&pt[2*i+1], &pt[2*i]);
            }

            CHECK(ecmult_multi(&CTX->error_callback, scratch, &r, &secp384k1_scalar_zero, ecmult_multi_callback, &data, sizes[j]));
            CHECK(secp384k1_gej_is_infinity(&r));
        }

        testutil_random_ge_test(&ptg);
        secp384k1_scalar_set_int(&sc[0], 0);
        pt[0] = ptg;
        for (i = 1; i < 32; i++) {
            pt[i] = ptg;

            testutil_random_scalar_order(&sc[i]);
            secp384k1_scalar_add(&sc[0], &sc[0], &sc[i]);
            secp384k1_scalar_negate(&sc[i], &sc[i]);
        }

        CHECK(ecmult_multi(&CTX->error_callback, scratch, &r, &secp384k1_scalar_zero, ecmult_multi_callback, &data, 32));
        CHECK(secp384k1_gej_is_infinity(&r));
    }

    /* Check random points, constant scalar */
    for (ncount = 0; ncount < COUNT; ncount++) {
        size_t i;
        secp384k1_gej_set_infinity(&r);

        testutil_random_scalar_order(&sc[0]);
        for (i = 0; i < 20; i++) {
            secp384k1_ge ptg;
            sc[i] = sc[0];
            testutil_random_ge_test(&ptg);
            pt[i] = ptg;
            secp384k1_gej_add_ge_var(&r, &r, &pt[i], NULL);
        }

        secp384k1_ecmult(&r2, &r, &sc[0], &secp384k1_scalar_zero);
        CHECK(ecmult_multi(&CTX->error_callback, scratch, &r, &secp384k1_scalar_zero, ecmult_multi_callback, &data, 20));
        CHECK(secp384k1_gej_eq_var(&r, &r2));
    }

    /* Check random scalars, constant point */
    for (ncount = 0; ncount < COUNT; ncount++) {
        size_t i;
        secp384k1_ge ptg;
        secp384k1_gej p0j;
        secp384k1_scalar rs;
        secp384k1_scalar_set_int(&rs, 0);

        testutil_random_ge_test(&ptg);
        for (i = 0; i < 20; i++) {
            testutil_random_scalar_order(&sc[i]);
            pt[i] = ptg;
            secp384k1_scalar_add(&rs, &rs, &sc[i]);
        }

        secp384k1_gej_set_ge(&p0j, &pt[0]);
        secp384k1_ecmult(&r2, &p0j, &rs, &secp384k1_scalar_zero);
        CHECK(ecmult_multi(&CTX->error_callback, scratch, &r, &secp384k1_scalar_zero, ecmult_multi_callback, &data, 20));
        CHECK(secp384k1_gej_eq_var(&r, &r2));
    }

    /* Sanity check that zero scalars don't cause problems */
    for (ncount = 0; ncount < 20; ncount++) {
        testutil_random_scalar_order(&sc[ncount]);
        testutil_random_ge_test(&pt[ncount]);
    }

    secp384k1_scalar_set_int(&sc[0], 0);
    CHECK(ecmult_multi(&CTX->error_callback, scratch, &r, &secp384k1_scalar_zero, ecmult_multi_callback, &data, 20));
    secp384k1_scalar_set_int(&sc[1], 0);
    secp384k1_scalar_set_int(&sc[2], 0);
    secp384k1_scalar_set_int(&sc[3], 0);
    secp384k1_scalar_set_int(&sc[4], 0);
    CHECK(ecmult_multi(&CTX->error_callback, scratch, &r, &secp384k1_scalar_zero, ecmult_multi_callback, &data, 6));
    CHECK(ecmult_multi(&CTX->error_callback, scratch, &r, &secp384k1_scalar_zero, ecmult_multi_callback, &data, 5));
    CHECK(secp384k1_gej_is_infinity(&r));

    /* Run through s0*(t0*P) + s1*(t1*P) exhaustively for many small values of s0, s1, t0, t1 */
    {
        const size_t TOP = 8;
        size_t s0i, s1i;
        size_t t0i, t1i;
        secp384k1_ge ptg;
        secp384k1_gej ptgj;

        testutil_random_ge_test(&ptg);
        secp384k1_gej_set_ge(&ptgj, &ptg);

        for(t0i = 0; t0i < TOP; t0i++) {
            for(t1i = 0; t1i < TOP; t1i++) {
                secp384k1_gej t0p, t1p;
                secp384k1_scalar t0, t1;

                secp384k1_scalar_set_int(&t0, (t0i + 1) / 2);
                secp384k1_scalar_cond_negate(&t0, t0i & 1);
                secp384k1_scalar_set_int(&t1, (t1i + 1) / 2);
                secp384k1_scalar_cond_negate(&t1, t1i & 1);

                secp384k1_ecmult(&t0p, &ptgj, &t0, &secp384k1_scalar_zero);
                secp384k1_ecmult(&t1p, &ptgj, &t1, &secp384k1_scalar_zero);

                for(s0i = 0; s0i < TOP; s0i++) {
                    for(s1i = 0; s1i < TOP; s1i++) {
                        secp384k1_scalar tmp1, tmp2;
                        secp384k1_gej expected, actual;

                        secp384k1_ge_set_gej(&pt[0], &t0p);
                        secp384k1_ge_set_gej(&pt[1], &t1p);

                        secp384k1_scalar_set_int(&sc[0], (s0i + 1) / 2);
                        secp384k1_scalar_cond_negate(&sc[0], s0i & 1);
                        secp384k1_scalar_set_int(&sc[1], (s1i + 1) / 2);
                        secp384k1_scalar_cond_negate(&sc[1], s1i & 1);

                        secp384k1_scalar_mul(&tmp1, &t0, &sc[0]);
                        secp384k1_scalar_mul(&tmp2, &t1, &sc[1]);
                        secp384k1_scalar_add(&tmp1, &tmp1, &tmp2);

                        secp384k1_ecmult(&expected, &ptgj, &tmp1, &secp384k1_scalar_zero);
                        CHECK(ecmult_multi(&CTX->error_callback, scratch, &actual, &secp384k1_scalar_zero, ecmult_multi_callback, &data, 2));
                        CHECK(secp384k1_gej_eq_var(&actual, &expected));
                    }
                }
            }
        }
    }
}

static int test_ecmult_multi_random(secp384k1_scratch *scratch) {
    /* Large random test for ecmult_multi_* functions which exercises:
     * - Few or many inputs (0 up to 128, roughly exponentially distributed).
     * - Few or many 0*P or a*INF inputs (roughly uniformly distributed).
     * - Including or excluding an nonzero a*G term (or such a term at all).
     * - Final expected result equal to infinity or not (roughly 50%).
     * - ecmult_multi_var, ecmult_strauss_single_batch, ecmult_pippenger_single_batch
     */

    /* These 4 variables define the eventual input to the ecmult_multi function.
     * g_scalar is the G scalar fed to it (or NULL, possibly, if g_scalar=0), and
     * scalars[0..filled-1] and gejs[0..filled-1] are the scalars and points
     * which form its normal inputs. */
    int filled = 0;
    secp384k1_scalar g_scalar = secp384k1_scalar_zero;
    secp384k1_scalar scalars[128];
    secp384k1_gej gejs[128];
    /* The expected result, and the computed result. */
    secp384k1_gej expected, computed;
    /* Temporaries. */
    secp384k1_scalar sc_tmp;
    secp384k1_ge ge_tmp;
    /* Variables needed for the actual input to ecmult_multi. */
    secp384k1_ge ges[128];
    ecmult_multi_data data;

    int i;
    /* Which multiplication function to use */
    int fn = testrand_int(3);
    secp384k1_ecmult_multi_func ecmult_multi = fn == 0 ? secp384k1_ecmult_multi_var :
                                               fn == 1 ? secp384k1_ecmult_strauss_batch_single :
                                               secp384k1_ecmult_pippenger_batch_single;
    /* Simulate exponentially distributed num. */
    int num_bits = 2 + testrand_int(6);
    /* Number of (scalar, point) inputs (excluding g). */
    int num = testrand_int((1 << num_bits) + 1);
    /* Number of those which are nonzero. */
    int num_nonzero = testrand_int(num + 1);
    /* Whether we're aiming to create an input with nonzero expected result. */
    int nonzero_result = testrand_bits(1);
    /* Whether we will provide nonzero g multiplicand. In some cases our hand
     * is forced here based on num_nonzero and nonzero_result. */
    int g_nonzero = num_nonzero == 0 ? nonzero_result :
                    num_nonzero == 1 && !nonzero_result ? 1 :
                    (int)testrand_bits(1);
    /* Which g_scalar pointer to pass into ecmult_multi(). */
    const secp384k1_scalar* g_scalar_ptr = (g_nonzero || testrand_bits(1)) ? &g_scalar : NULL;
    /* How many EC multiplications were performed in this function. */
    int mults = 0;
    /* How many randomization steps to apply to the input list. */
    int rands = (int)testrand_bits(3);
    if (rands > num_nonzero) rands = num_nonzero;

    secp384k1_gej_set_infinity(&expected);
    secp384k1_gej_set_infinity(&gejs[0]);
    secp384k1_scalar_set_int(&scalars[0], 0);

    if (g_nonzero) {
        /* If g_nonzero, set g_scalar to nonzero value r. */
        testutil_random_scalar_order_test(&g_scalar);
        if (!nonzero_result) {
            /* If expected=0 is desired, add a (a*r, -(1/a)*g) term to compensate. */
            CHECK(num_nonzero > filled);
            testutil_random_scalar_order_test(&sc_tmp);
            secp384k1_scalar_mul(&scalars[filled], &sc_tmp, &g_scalar);
            secp384k1_scalar_inverse_var(&sc_tmp, &sc_tmp);
            secp384k1_scalar_negate(&sc_tmp, &sc_tmp);
            secp384k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &gejs[filled], &sc_tmp);
            ++filled;
            ++mults;
        }
    }

    if (nonzero_result && filled < num_nonzero) {
        /* If a nonzero result is desired, and there is space, add a random nonzero term. */
        testutil_random_scalar_order_test(&scalars[filled]);
        testutil_random_ge_test(&ge_tmp);
        secp384k1_gej_set_ge(&gejs[filled], &ge_tmp);
        ++filled;
    }

    if (nonzero_result) {
        /* Compute the expected result using normal ecmult. */
        CHECK(filled <= 1);
        secp384k1_ecmult(&expected, &gejs[0], &scalars[0], &g_scalar);
        mults += filled + g_nonzero;
    }

    /* At this point we have expected = scalar_g*G + sum(scalars[i]*gejs[i] for i=0..filled-1). */
    CHECK(filled <= 1 + !nonzero_result);
    CHECK(filled <= num_nonzero);

    /* Add entries to scalars,gejs so that there are num of them. All the added entries
     * either have scalar=0 or point=infinity, so these do not change the expected result. */
    while (filled < num) {
        if (testrand_bits(1)) {
            secp384k1_gej_set_infinity(&gejs[filled]);
            testutil_random_scalar_order_test(&scalars[filled]);
        } else {
            secp384k1_scalar_set_int(&scalars[filled], 0);
            testutil_random_ge_test(&ge_tmp);
            secp384k1_gej_set_ge(&gejs[filled], &ge_tmp);
        }
        ++filled;
    }

    /* Now perform cheapish transformations on gejs and scalars, for indices
     * 0..num_nonzero-1, which do not change the expected result, but may
     * convert some of them to be both non-0-scalar and non-infinity-point. */
    for (i = 0; i < rands; ++i) {
        int j;
        secp384k1_scalar v, iv;
        /* Shuffle the entries. */
        for (j = 0; j < num_nonzero; ++j) {
            int k = testrand_int(num_nonzero - j);
            if (k != 0) {
                secp384k1_gej gej = gejs[j];
                secp384k1_scalar sc = scalars[j];
                gejs[j] = gejs[j + k];
                scalars[j] = scalars[j + k];
                gejs[j + k] = gej;
                scalars[j + k] = sc;
            }
        }
        /* Perturb all consecutive pairs of inputs:
         * a*P + b*Q -> (a+b)*P + b*(Q-P). */
        for (j = 0; j + 1 < num_nonzero; j += 2) {
            secp384k1_gej gej;
            secp384k1_scalar_add(&scalars[j], &scalars[j], &scalars[j+1]);
            secp384k1_gej_neg(&gej, &gejs[j]);
            secp384k1_gej_add_var(&gejs[j+1], &gejs[j+1], &gej, NULL);
        }
        /* Transform the last input: a*P -> (v*a) * ((1/v)*P). */
        CHECK(num_nonzero >= 1);
        testutil_random_scalar_order_test(&v);
        secp384k1_scalar_inverse(&iv, &v);
        secp384k1_scalar_mul(&scalars[num_nonzero - 1], &scalars[num_nonzero - 1], &v);
        secp384k1_ecmult(&gejs[num_nonzero - 1], &gejs[num_nonzero - 1], &iv, NULL);
        ++mults;
    }

    /* Shuffle all entries (0..num-1). */
    for (i = 0; i < num; ++i) {
        int j = testrand_int(num - i);
        if (j != 0) {
            secp384k1_gej gej = gejs[i];
            secp384k1_scalar sc = scalars[i];
            gejs[i] = gejs[i + j];
            scalars[i] = scalars[i + j];
            gejs[i + j] = gej;
            scalars[i + j] = sc;
        }
    }

    /* Compute affine versions of all inputs. */
    secp384k1_ge_set_all_gej_var(ges, gejs, filled);
    /* Invoke ecmult_multi code. */
    data.sc = scalars;
    data.pt = ges;
    CHECK(ecmult_multi(&CTX->error_callback, scratch, &computed, g_scalar_ptr, ecmult_multi_callback, &data, filled));
    mults += num_nonzero + g_nonzero;
    /* Compare with expected result. */
    CHECK(secp384k1_gej_eq_var(&computed, &expected));
    return mults;
}

static void test_ecmult_multi_batch_single(secp384k1_ecmult_multi_func ecmult_multi) {
    secp384k1_scalar sc;
    secp384k1_ge pt;
    secp384k1_gej r;
    ecmult_multi_data data;
    secp384k1_scratch *scratch_empty;

    testutil_random_ge_test(&pt);
    testutil_random_scalar_order(&sc);
    data.sc = &sc;
    data.pt = &pt;

    /* Try to multiply 1 point, but scratch space is empty.*/
    scratch_empty = secp384k1_scratch_create(&CTX->error_callback, 0);
    CHECK(!ecmult_multi(&CTX->error_callback, scratch_empty, &r, &secp384k1_scalar_zero, ecmult_multi_callback, &data, 1));
    secp384k1_scratch_destroy(&CTX->error_callback, scratch_empty);
}

static void test_secp384k1_pippenger_bucket_window_inv(void) {
    int i;

    CHECK(secp384k1_pippenger_bucket_window_inv(0) == 0);
    for(i = 1; i <= PIPPENGER_MAX_BUCKET_WINDOW; i++) {
        /* Bucket_window of 8 is not used with endo */
        if (i == 8) {
            continue;
        }
        CHECK(secp384k1_pippenger_bucket_window(secp384k1_pippenger_bucket_window_inv(i)) == i);
        if (i != PIPPENGER_MAX_BUCKET_WINDOW) {
            CHECK(secp384k1_pippenger_bucket_window(secp384k1_pippenger_bucket_window_inv(i)+1) > i);
        }
    }
}

/**
 * Probabilistically test the function returning the maximum number of possible points
 * for a given scratch space.
 */
static void test_ecmult_multi_pippenger_max_points(void) {
    size_t scratch_size = testrand_bits(8);
    size_t max_size = secp384k1_pippenger_scratch_size(secp384k1_pippenger_bucket_window_inv(PIPPENGER_MAX_BUCKET_WINDOW-1)+512, 12);
    secp384k1_scratch *scratch;
    size_t n_points_supported;
    int bucket_window = 0;

    for(; scratch_size < max_size; scratch_size+=256) {
        size_t i;
        size_t total_alloc;
        size_t checkpoint;
        scratch = secp384k1_scratch_create(&CTX->error_callback, scratch_size);
        CHECK(scratch != NULL);
        checkpoint = secp384k1_scratch_checkpoint(&CTX->error_callback, scratch);
        n_points_supported = secp384k1_pippenger_max_points(&CTX->error_callback, scratch);
        if (n_points_supported == 0) {
            secp384k1_scratch_destroy(&CTX->error_callback, scratch);
            continue;
        }
        bucket_window = secp384k1_pippenger_bucket_window(n_points_supported);
        /* allocate `total_alloc` bytes over `PIPPENGER_SCRATCH_OBJECTS` many allocations */
        total_alloc = secp384k1_pippenger_scratch_size(n_points_supported, bucket_window);
        for (i = 0; i < PIPPENGER_SCRATCH_OBJECTS - 1; i++) {
            CHECK(secp384k1_scratch_alloc(&CTX->error_callback, scratch, 1));
            total_alloc--;
        }
        CHECK(secp384k1_scratch_alloc(&CTX->error_callback, scratch, total_alloc));
        secp384k1_scratch_apply_checkpoint(&CTX->error_callback, scratch, checkpoint);
        secp384k1_scratch_destroy(&CTX->error_callback, scratch);
    }
    CHECK(bucket_window == PIPPENGER_MAX_BUCKET_WINDOW);
}

static void test_ecmult_multi_batch_size_helper(void) {
    size_t n_batches, n_batch_points, max_n_batch_points, n;

    max_n_batch_points = 0;
    n = 1;
    CHECK(secp384k1_ecmult_multi_batch_size_helper(&n_batches, &n_batch_points, max_n_batch_points, n) == 0);

    max_n_batch_points = 1;
    n = 0;
    CHECK(secp384k1_ecmult_multi_batch_size_helper(&n_batches, &n_batch_points, max_n_batch_points, n) == 1);
    CHECK(n_batches == 0);
    CHECK(n_batch_points == 0);

    max_n_batch_points = 2;
    n = 5;
    CHECK(secp384k1_ecmult_multi_batch_size_helper(&n_batches, &n_batch_points, max_n_batch_points, n) == 1);
    CHECK(n_batches == 3);
    CHECK(n_batch_points == 2);

    max_n_batch_points = ECMULT_MAX_POINTS_PER_BATCH;
    n = ECMULT_MAX_POINTS_PER_BATCH;
    CHECK(secp384k1_ecmult_multi_batch_size_helper(&n_batches, &n_batch_points, max_n_batch_points, n) == 1);
    CHECK(n_batches == 1);
    CHECK(n_batch_points == ECMULT_MAX_POINTS_PER_BATCH);

    max_n_batch_points = ECMULT_MAX_POINTS_PER_BATCH + 1;
    n = ECMULT_MAX_POINTS_PER_BATCH + 1;
    CHECK(secp384k1_ecmult_multi_batch_size_helper(&n_batches, &n_batch_points, max_n_batch_points, n) == 1);
    CHECK(n_batches == 2);
    CHECK(n_batch_points == ECMULT_MAX_POINTS_PER_BATCH/2 + 1);

    max_n_batch_points = 1;
    n = SIZE_MAX;
    CHECK(secp384k1_ecmult_multi_batch_size_helper(&n_batches, &n_batch_points, max_n_batch_points, n) == 1);
    CHECK(n_batches == SIZE_MAX);
    CHECK(n_batch_points == 1);

    max_n_batch_points = 2;
    n = SIZE_MAX;
    CHECK(secp384k1_ecmult_multi_batch_size_helper(&n_batches, &n_batch_points, max_n_batch_points, n) == 1);
    CHECK(n_batches == SIZE_MAX/2 + 1);
    CHECK(n_batch_points == 2);
}

/**
 * Run secp384k1_ecmult_multi_var with num points and a scratch space restricted to
 * 1 <= i <= num points.
 */
static void test_ecmult_multi_batching(void) {
    static const int n_points = 2*ECMULT_PIPPENGER_THRESHOLD;
    secp384k1_scalar scG;
    secp384k1_scalar *sc = checked_malloc(&CTX->error_callback, sizeof(secp384k1_scalar) * n_points);
    secp384k1_ge *pt = checked_malloc(&CTX->error_callback, sizeof(secp384k1_ge) * n_points);
    secp384k1_gej r;
    secp384k1_gej r2;
    ecmult_multi_data data;
    int i;
    secp384k1_scratch *scratch;

    secp384k1_gej_set_infinity(&r2);

    /* Get random scalars and group elements and compute result */
    testutil_random_scalar_order(&scG);
    secp384k1_ecmult(&r2, &r2, &secp384k1_scalar_zero, &scG);
    for(i = 0; i < n_points; i++) {
        secp384k1_ge ptg;
        secp384k1_gej ptgj;
        testutil_random_ge_test(&ptg);
        secp384k1_gej_set_ge(&ptgj, &ptg);
        pt[i] = ptg;
        testutil_random_scalar_order(&sc[i]);
        secp384k1_ecmult(&ptgj, &ptgj, &sc[i], NULL);
        secp384k1_gej_add_var(&r2, &r2, &ptgj, NULL);
    }
    data.sc = sc;
    data.pt = pt;
    secp384k1_gej_neg(&r2, &r2);

    /* Test with empty scratch space. It should compute the correct result using
     * ecmult_mult_simple algorithm which doesn't require a scratch space. */
    scratch = secp384k1_scratch_create(&CTX->error_callback, 0);
    CHECK(secp384k1_ecmult_multi_var(&CTX->error_callback, scratch, &r, &scG, ecmult_multi_callback, &data, n_points));
    secp384k1_gej_add_var(&r, &r, &r2, NULL);
    CHECK(secp384k1_gej_is_infinity(&r));
    secp384k1_scratch_destroy(&CTX->error_callback, scratch);

    /* Test with space for 1 point in pippenger. That's not enough because
     * ecmult_multi selects strauss which requires more memory. It should
     * therefore select the simple algorithm. */
    scratch = secp384k1_scratch_create(&CTX->error_callback, secp384k1_pippenger_scratch_size(1, 1) + PIPPENGER_SCRATCH_OBJECTS*ALIGNMENT);
    CHECK(secp384k1_ecmult_multi_var(&CTX->error_callback, scratch, &r, &scG, ecmult_multi_callback, &data, n_points));
    secp384k1_gej_add_var(&r, &r, &r2, NULL);
    CHECK(secp384k1_gej_is_infinity(&r));
    secp384k1_scratch_destroy(&CTX->error_callback, scratch);

    for(i = 1; i <= n_points; i++) {
        if (i > ECMULT_PIPPENGER_THRESHOLD) {
            int bucket_window = secp384k1_pippenger_bucket_window(i);
            size_t scratch_size = secp384k1_pippenger_scratch_size(i, bucket_window);
            scratch = secp384k1_scratch_create(&CTX->error_callback, scratch_size + PIPPENGER_SCRATCH_OBJECTS*ALIGNMENT);
        } else {
            size_t scratch_size = secp384k1_strauss_scratch_size(i);
            scratch = secp384k1_scratch_create(&CTX->error_callback, scratch_size + STRAUSS_SCRATCH_OBJECTS*ALIGNMENT);
        }
        CHECK(secp384k1_ecmult_multi_var(&CTX->error_callback, scratch, &r, &scG, ecmult_multi_callback, &data, n_points));
        secp384k1_gej_add_var(&r, &r, &r2, NULL);
        CHECK(secp384k1_gej_is_infinity(&r));
        secp384k1_scratch_destroy(&CTX->error_callback, scratch);
    }
    free(sc);
    free(pt);
}

static void run_ecmult_multi_tests(void) {
    secp384k1_scratch *scratch;
    int64_t todo = (int64_t)320 * COUNT;

    test_secp384k1_pippenger_bucket_window_inv();
    test_ecmult_multi_pippenger_max_points();
    scratch = secp384k1_scratch_create(&CTX->error_callback, 819200);
    test_ecmult_multi(scratch, secp384k1_ecmult_multi_var);
    test_ecmult_multi(NULL, secp384k1_ecmult_multi_var);
    test_ecmult_multi(scratch, secp384k1_ecmult_pippenger_batch_single);
    test_ecmult_multi_batch_single(secp384k1_ecmult_pippenger_batch_single);
    test_ecmult_multi(scratch, secp384k1_ecmult_strauss_batch_single);
    test_ecmult_multi_batch_single(secp384k1_ecmult_strauss_batch_single);
    while (todo > 0) {
        todo -= test_ecmult_multi_random(scratch);
    }
    secp384k1_scratch_destroy(&CTX->error_callback, scratch);

    /* Run test_ecmult_multi with space for exactly one point */
    scratch = secp384k1_scratch_create(&CTX->error_callback, secp384k1_strauss_scratch_size(1) + STRAUSS_SCRATCH_OBJECTS*ALIGNMENT);
    test_ecmult_multi(scratch, secp384k1_ecmult_multi_var);
    secp384k1_scratch_destroy(&CTX->error_callback, scratch);

    test_ecmult_multi_batch_size_helper();
    test_ecmult_multi_batching();
}

static void test_wnaf(const secp384k1_scalar *number, int w) {
    secp384k1_scalar x, two, t;
    int wnaf[384];
    int zeroes = -1;
    int i;
    int bits;
    secp384k1_scalar_set_int(&x, 0);
    secp384k1_scalar_set_int(&two, 2);
    bits = secp384k1_ecmult_wnaf(wnaf, 384, number, w);
    CHECK(bits <= 384);
    for (i = bits-1; i >= 0; i--) {
        int v = wnaf[i];
        secp384k1_scalar_mul(&x, &x, &two);
        if (v) {
            CHECK(zeroes == -1 || zeroes >= w-1); /* check that distance between non-zero elements is at least w-1 */
            zeroes=0;
            CHECK((v & 1) == 1); /* check non-zero elements are odd */
            CHECK(v <= (1 << (w-1)) - 1); /* check range below */
            CHECK(v >= -(1 << (w-1)) - 1); /* check range above */
        } else {
            CHECK(zeroes != -1); /* check that no unnecessary zero padding exists */
            zeroes++;
        }
        if (v >= 0) {
            secp384k1_scalar_set_int(&t, v);
        } else {
            secp384k1_scalar_set_int(&t, -v);
            secp384k1_scalar_negate(&t, &t);
        }
        secp384k1_scalar_add(&x, &x, &t);
    }
    CHECK(secp384k1_scalar_eq(&x, number)); /* check that wnaf represents number */
}

static void test_fixed_wnaf(const secp384k1_scalar *number, int w) {
    secp384k1_scalar x, shift;
    int wnaf[384] = {0};
    int i;
    int skew;
    secp384k1_scalar num, unused;

    secp384k1_scalar_set_int(&x, 0);
    secp384k1_scalar_set_int(&shift, 1 << w);
    /* Make num a 192-bit scalar. */
    secp384k1_scalar_split_192(&num, &unused, number);
    skew = secp384k1_wnaf_fixed(wnaf, &num, w);

    for (i = WNAF_SIZE(w)-1; i >= 0; --i) {
        secp384k1_scalar t;
        int v = wnaf[i];
        CHECK(v == 0 || v & 1);  /* check parity */
        CHECK(v > -(1 << w)); /* check range above */
        CHECK(v < (1 << w));  /* check range below */

        secp384k1_scalar_mul(&x, &x, &shift);
        if (v >= 0) {
            secp384k1_scalar_set_int(&t, v);
        } else {
            secp384k1_scalar_set_int(&t, -v);
            secp384k1_scalar_negate(&t, &t);
        }
        secp384k1_scalar_add(&x, &x, &t);
    }
    /* If skew is 1 then add 1 to num */
    secp384k1_scalar_cadd_bit(&num, 0, skew == 1);
    CHECK(secp384k1_scalar_eq(&x, &num));
}

/* Checks that the first 8 elements of wnaf are equal to wnaf_expected and the
 * rest is 0.*/
static void test_fixed_wnaf_small_helper(int *wnaf, int *wnaf_expected, int w) {
    int i;
    for (i = WNAF_SIZE(w)-1; i >= 8; --i) {
        CHECK(wnaf[i] == 0);
    }
    for (i = 7; i >= 0; --i) {
        CHECK(wnaf[i] == wnaf_expected[i]);
    }
}

static void test_fixed_wnaf_small(void) {
    int w = 4;
    int wnaf[384] = {0};
    int i;
    int skew;
    secp384k1_scalar num;

    secp384k1_scalar_set_int(&num, 0);
    skew = secp384k1_wnaf_fixed(wnaf, &num, w);
    for (i = WNAF_SIZE(w)-1; i >= 0; --i) {
        int v = wnaf[i];
        CHECK(v == 0);
    }
    CHECK(skew == 0);

    secp384k1_scalar_set_int(&num, 1);
    skew = secp384k1_wnaf_fixed(wnaf, &num, w);
    for (i = WNAF_SIZE(w)-1; i >= 1; --i) {
        int v = wnaf[i];
        CHECK(v == 0);
    }
    CHECK(wnaf[0] == 1);
    CHECK(skew == 0);

    {
        int wnaf_expected[8] = { 0xf, 0xf, 0xf, 0xf, 0xf, 0xf, 0xf, 0xf };
        secp384k1_scalar_set_int(&num, 0xffffffff);
        skew = secp384k1_wnaf_fixed(wnaf, &num, w);
        test_fixed_wnaf_small_helper(wnaf, wnaf_expected, w);
        CHECK(skew == 0);
    }
    {
        int wnaf_expected[8] = { -1, -1, -1, -1, -1, -1, -1, 0xf };
        secp384k1_scalar_set_int(&num, 0xeeeeeeee);
        skew = secp384k1_wnaf_fixed(wnaf, &num, w);
        test_fixed_wnaf_small_helper(wnaf, wnaf_expected, w);
        CHECK(skew == 1);
    }
    {
        int wnaf_expected[8] = { 1, 0, 1, 0, 1, 0, 1, 0 };
        secp384k1_scalar_set_int(&num, 0x01010101);
        skew = secp384k1_wnaf_fixed(wnaf, &num, w);
        test_fixed_wnaf_small_helper(wnaf, wnaf_expected, w);
        CHECK(skew == 0);
    }
    {
        int wnaf_expected[8] = { -0xf, 0, 0xf, -0xf, 0, 0xf, 1, 0 };
        secp384k1_scalar_set_int(&num, 0x01ef1ef1);
        skew = secp384k1_wnaf_fixed(wnaf, &num, w);
        test_fixed_wnaf_small_helper(wnaf, wnaf_expected, w);
        CHECK(skew == 0);
    }
}

static void run_wnaf(void) {
    int i;
    secp384k1_scalar n;

    /* Test 0 for fixed wnaf */
    test_fixed_wnaf_small();
    /* Random tests */
    for (i = 0; i < COUNT; i++) {
        testutil_random_scalar_order(&n);
        test_wnaf(&n, 4+(i%10));
        test_fixed_wnaf(&n, 4 + (i % 10));
    }
    secp384k1_scalar_set_int(&n, 0);
    CHECK(secp384k1_scalar_cond_negate(&n, 1) == -1);
    CHECK(secp384k1_scalar_is_zero(&n));
    CHECK(secp384k1_scalar_cond_negate(&n, 0) == 1);
    CHECK(secp384k1_scalar_is_zero(&n));
}

static int test_ecmult_accumulate_cb(secp384k1_scalar* sc, secp384k1_ge* pt, size_t idx, void* data) {
    const secp384k1_scalar* indata = (const secp384k1_scalar*)data;
    *sc = *indata;
    *pt = secp384k1_ge_const_g;
    CHECK(idx == 0);
    return 1;
}

static void test_ecmult_accumulate(secp384k1_sha384* acc, const secp384k1_scalar* x, secp384k1_scratch* scratch) {
    secp384k1_gej gj, infj;
    secp384k1_ge r;
    secp384k1_gej rj[7];
    unsigned char bytes[97];
    size_t i;
    secp384k1_gej_set_ge(&gj, &secp384k1_ge_const_g);
    secp384k1_gej_set_infinity(&infj);
    secp384k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &rj[0], x);
    secp384k1_ecmult(&rj[1], &gj, x, NULL);
    secp384k1_ecmult(&rj[2], &gj, x, &secp384k1_scalar_zero);
    secp384k1_ecmult(&rj[3], &infj, &secp384k1_scalar_zero, x);
    CHECK(secp384k1_ecmult_multi_var(&CTX->error_callback, scratch, &rj[4], x, NULL, NULL, 0));
    CHECK(secp384k1_ecmult_multi_var(&CTX->error_callback, scratch, &rj[5], &secp384k1_scalar_zero, test_ecmult_accumulate_cb, (void*)x, 1));
    secp384k1_ecmult_const_gej(&rj[6], &secp384k1_ge_const_g, x);
    secp384k1_ge_set_gej_var(&r, &rj[0]);
    for (i = 0; i < ARRAY_SIZE(rj); i++) {
        CHECK(secp384k1_gej_eq_ge_var(&rj[i], &r));
    }
    if (secp384k1_ge_is_infinity(&r)) {
        const unsigned char zerobyte[1] = {0};
        secp384k1_sha384_write(&CTX->hash_ctx, acc, zerobyte, 1);
    } else {
        secp384k1_ge_serialize97(&r, bytes);
        secp384k1_sha384_write(&CTX->hash_ctx, acc, bytes, sizeof(bytes));
    }
}

static void test_ecmult_constants_2bit(void) {
    secp384k1_scalar x;
    secp384k1_sha384 acc;
    unsigned char b48[48];
    int i, j;
    secp384k1_scratch_space *scratch = secp384k1_scratch_space_create(CTX, 131072);

    static const unsigned char expected48[48] = {
        0x42, 0x66, 0xc3, 0x10, 0x0e, 0xea, 0x3c, 0x69,
        0x9f, 0x53, 0x16, 0x7a, 0x04, 0x51, 0x41, 0x28,
        0xc2, 0x1d, 0x27, 0x40, 0x93, 0x91, 0x9d, 0xb9,
        0x8d, 0x64, 0xe9, 0x5d, 0xbc, 0x99, 0xa2, 0x25,
        0xde, 0x01, 0x6d, 0x28, 0x3a, 0xc6, 0x84, 0x73,
        0x08, 0xa5, 0x6f, 0xc7, 0x1e, 0xe2, 0x91, 0x1d
    };
    secp384k1_sha384_initialize(&acc);
    for (i = 0; i <= 36; ++i) {
        secp384k1_scalar_set_int(&x, i);
        test_ecmult_accumulate(&acc, &x, scratch);
        secp384k1_scalar_negate(&x, &x);
        test_ecmult_accumulate(&acc, &x, scratch);
    }
    for (i = 0; i < 384; ++i) {
        for (j = 1; j < 256; j += 2) {
            int k;
            secp384k1_scalar_set_int(&x, j);
            for (k = 0; k < i; ++k) secp384k1_scalar_add(&x, &x, &x);
            test_ecmult_accumulate(&acc, &x, scratch);
        }
    }
    secp384k1_sha384_finalize(&CTX->hash_ctx, &acc, b48);
    CHECK(memcmp(b48, expected48, 48) == 0);

    secp384k1_scratch_space_destroy(CTX, scratch);
}

static void test_ecmult_constants_sha(uint32_t prefix, size_t iter, const unsigned char* expected48) {
    secp384k1_scalar x;
    secp384k1_sha384 acc;
    unsigned char b48[48];
    unsigned char inp[6];
    size_t i;
    const secp384k1_hash_ctx *hash_ctx = &CTX->hash_ctx;
    secp384k1_scratch_space *scratch = secp384k1_scratch_space_create(CTX, 131072);

    inp[0] = prefix & 0xFF;
    inp[1] = (prefix >> 8) & 0xFF;
    inp[2] = (prefix >> 16) & 0xFF;
    inp[3] = (prefix >> 24) & 0xFF;
    secp384k1_sha384_initialize(&acc);
    secp384k1_scalar_set_int(&x, 0);
    test_ecmult_accumulate(&acc, &x, scratch);
    secp384k1_scalar_set_int(&x, 1);
    test_ecmult_accumulate(&acc, &x, scratch);
    secp384k1_scalar_negate(&x, &x);
    test_ecmult_accumulate(&acc, &x, scratch);

    for (i = 0; i < iter; ++i) {
        secp384k1_sha384 gen;
        inp[4] = i & 0xff;
        inp[5] = (i >> 8) & 0xff;
        secp384k1_sha384_initialize(&gen);
        secp384k1_sha384_write(hash_ctx, &gen, inp, sizeof(inp));
        secp384k1_sha384_finalize(hash_ctx, &gen, b48);
        secp384k1_scalar_set_b48(&x, b48, NULL);
        test_ecmult_accumulate(&acc, &x, scratch);
    }
    secp384k1_sha384_finalize(hash_ctx, &acc, b48);
    CHECK(memcmp(b48, expected48, 48) == 0);

    secp384k1_scratch_space_destroy(CTX, scratch);
}

static void run_ecmult_constants(void) {
    static const unsigned char expected48_6bit20[48] = {
        0x6a, 0xcd, 0x1f, 0xf7, 0x3b, 0xab, 0x19, 0xc7,
        0xd7, 0x9c, 0x90, 0x59, 0x27, 0x31, 0x4d, 0xcb,
        0x28, 0x3e, 0x23, 0xa3, 0x42, 0xba, 0x0b, 0x6f,
        0x95, 0x19, 0x56, 0xfd, 0x8a, 0xad, 0xe7, 0xd2,
        0xda, 0x7f, 0x15, 0xf3, 0x1e, 0xd5, 0xd1, 0x6f,
        0xd6, 0x4f, 0x11, 0x36, 0x8b, 0xbd, 0x69, 0x0f
    };
    static const unsigned char expected48_8bit8[48] = {
        0x6b, 0xe8, 0x5f, 0x0c, 0x96, 0x51, 0x7b, 0xe4,
        0x14, 0x51, 0x10, 0xc0, 0xac, 0xa1, 0x46, 0x3f,
        0x3d, 0x83, 0xb6, 0xdb, 0xa5, 0xd9, 0xdf, 0xdb,
        0xf0, 0x5a, 0x83, 0x54, 0x87, 0xb4, 0x93, 0x05,
        0x7b, 0x15, 0x66, 0x80, 0xd6, 0x99, 0xe3, 0x97,
        0xc7, 0xd0, 0x50, 0xe7, 0x3d, 0xe0, 0x56, 0x18
    };
    CONDITIONAL_TEST(1, "test_ecmult_constants_sha 1024") {
        test_ecmult_constants_sha(4808378u, 1024, expected48_6bit20);
    }

    CONDITIONAL_TEST(3, "test_ecmult_constants_sha 2048") {
        test_ecmult_constants_sha(1607366309u, 2048, expected48_8bit8);
    }

    CONDITIONAL_TEST(16, "test_ecmult_constants_2bit") {
        test_ecmult_constants_2bit();
    }
}

static void run_ecmult_gen_ge(void) {
    /* Test that secp384k1_ecmult_gen_ge result matches secp384k1_ecmult_gen_gej with
     * manual Jacobian-to-affine conversion (secp384k1_ge_set_gej) over random scalars */
    int i;

    for (i = 0; i < COUNT; i++) {
        secp384k1_scalar scalar;
        secp384k1_gej result_gej;
        secp384k1_ge result_ge, expected_ge;

        testutil_random_scalar_order_test(&scalar);
        secp384k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &result_gej, &scalar);
        secp384k1_ge_set_gej(&expected_ge, &result_gej);
        secp384k1_ecmult_gen_ge(&CTX->ecmult_gen_ctx, &result_ge, &scalar);

        CHECK(secp384k1_ge_eq_var(&result_ge, &expected_ge));
    }
}

static void test_ecmult_gen_blind(void) {
    /* Test ecmult_gen() blinding and confirm that the blinding changes, the affine points match, and the z's don't match. */
    secp384k1_scalar key;
    secp384k1_scalar b;
    unsigned char seed48[48];
    secp384k1_gej pgej;
    secp384k1_gej pgej2;
    secp384k1_ge p;
    secp384k1_ge pge;
    testutil_random_scalar_order_test(&key);
    secp384k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &pgej, &key);
    testrand384(seed48);
    b = CTX->ecmult_gen_ctx.scalar_offset;
    p = CTX->ecmult_gen_ctx.ge_offset;
    secp384k1_ecmult_gen_blind(&CTX->ecmult_gen_ctx, &CTX->hash_ctx, seed48);
    CHECK(!secp384k1_scalar_eq(&b, &CTX->ecmult_gen_ctx.scalar_offset));
    secp384k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &pgej2, &key);
    CHECK(!gej_xyz_equals_gej(&pgej, &pgej2));
    CHECK(!secp384k1_ge_eq_var(&p, &CTX->ecmult_gen_ctx.ge_offset));
    secp384k1_ge_set_gej(&pge, &pgej);
    CHECK(secp384k1_gej_eq_ge_var(&pgej2, &pge));
}

static void test_ecmult_gen_blind_reset(void) {
    /* Test ecmult_gen() blinding reset and confirm that the blinding is consistent. */
    secp384k1_scalar b;
    secp384k1_ge p1, p2;
    secp384k1_ecmult_gen_blind(&CTX->ecmult_gen_ctx, &CTX->hash_ctx, 0);
    b = CTX->ecmult_gen_ctx.scalar_offset;
    p1 = CTX->ecmult_gen_ctx.ge_offset;
    secp384k1_ecmult_gen_blind(&CTX->ecmult_gen_ctx, &CTX->hash_ctx, 0);
    CHECK(secp384k1_scalar_eq(&b, &CTX->ecmult_gen_ctx.scalar_offset));
    p2 = CTX->ecmult_gen_ctx.ge_offset;
    CHECK(secp384k1_ge_eq_var(&p1, &p2));
}

/* Verify that ecmult_gen for scalars gn for which gn + scalar_offset = {-1,0,1}. */
static void test_ecmult_gen_edge_cases(void) {
    int i;
    secp384k1_gej res1, res2, res3;
    secp384k1_scalar gn = secp384k1_scalar_one; /* gn = 1 */
    secp384k1_scalar_add(&gn, &gn, &CTX->ecmult_gen_ctx.scalar_offset); /* gn = 1 + scalar_offset */
    secp384k1_scalar_negate(&gn, &gn); /* gn = -1 - scalar_offset */

    for (i = -1; i < 2; ++i) {
        /* Run test with gn = i - scalar_offset (so that the ecmult_gen recoded value represents i). */
        secp384k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &res1, &gn);
        secp384k1_ecmult(&res2, NULL, &secp384k1_scalar_zero, &gn);
        secp384k1_ecmult_const_gej(&res3, &secp384k1_ge_const_g, &gn);
        CHECK(secp384k1_gej_eq_var(&res1, &res2));
        CHECK(secp384k1_gej_eq_var(&res1, &res3));
        secp384k1_scalar_add(&gn, &gn, &secp384k1_scalar_one);
    }
}

static void run_ecmult_gen_blind(void) {
    int i;
    test_ecmult_gen_blind_reset();
    test_ecmult_gen_edge_cases();
    for (i = 0; i < 10; i++) {
        test_ecmult_gen_blind();
    }
}

/***** ENDOMORPHISH TESTS *****/
static void test_scalar_split(const secp384k1_scalar* full) {
    secp384k1_scalar s, s1, slam;
    const unsigned char zero[48] = {0};
    unsigned char tmp[48];

    secp384k1_scalar_split_lambda(&s1, &slam, full);

    /* check slam*lambda + s1 == full */
    secp384k1_scalar_mul(&s, &secp384k1_const_lambda, &slam);
    secp384k1_scalar_add(&s, &s, &s1);
    CHECK(secp384k1_scalar_eq(&s, full));

    /* check that both are < 2^192 in magnitude */
    if (secp384k1_scalar_is_high(&s1)) {
        secp384k1_scalar_negate(&s1, &s1);
    }
    if (secp384k1_scalar_is_high(&slam)) {
        secp384k1_scalar_negate(&slam, &slam);
    }

    secp384k1_scalar_get_b48(tmp, &s1);
    CHECK(memcmp(zero, tmp, 24) == 0);
    secp384k1_scalar_get_b48(tmp, &slam);
    CHECK(memcmp(zero, tmp, 24) == 0);
}


static void run_endomorphism_tests(void) {
    unsigned i;
    static secp384k1_scalar s;
    secp384k1_scalar scalars_near_split_bounds[20];
    fill_scalars_near_split_bounds(scalars_near_split_bounds);
    test_scalar_split(&secp384k1_scalar_zero);
    test_scalar_split(&secp384k1_scalar_one);
    secp384k1_scalar_negate(&s,&secp384k1_scalar_one);
    test_scalar_split(&s);
    test_scalar_split(&secp384k1_const_lambda);
    secp384k1_scalar_add(&s, &secp384k1_const_lambda, &secp384k1_scalar_one);
    test_scalar_split(&s);

    for (i = 0; i < 100U * COUNT; ++i) {
        secp384k1_scalar full;
        testutil_random_scalar_order_test(&full);
        test_scalar_split(&full);
    }
    for (i = 0; i < ARRAY_SIZE(scalars_near_split_bounds); ++i) {
        test_scalar_split(&scalars_near_split_bounds[i]);
    }
}

static void ec_pubkey_parse_pointtest(const unsigned char *input, int xvalid, int yvalid) {
    unsigned char pubkeyc[97];
    secp384k1_pubkey pubkey;
    secp384k1_ge ge;
    size_t pubkeyclen;

    for (pubkeyclen = 3; pubkeyclen <= 97; pubkeyclen++) {
        int32_t i;
        memcpy(&pubkeyc[1], input, 96);
        SECP384K1_CHECKMEM_UNDEFINE(&pubkeyc[pubkeyclen], 97 - pubkeyclen);
        for (i = 0; i < 256; i++) {
            int xpass;
            int ypass;
            int ysign;
            pubkeyc[0] = i;
            ysign = (input[95] & 1) + 2;
            xpass = xvalid && (pubkeyclen == 49) && ((i & 254) == 2);
            ypass = xvalid && yvalid && ((i & 4) == ((pubkeyclen == 97) << 2)) &&
                ((i == 4) || ((i & 251) == ysign)) && ((pubkeyclen == 49) || (pubkeyclen == 97));
            if (xpass || ypass) {
                unsigned char pubkeyo[97];
                size_t outl;
                memset(&pubkey, 0, sizeof(pubkey));
                SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
                CHECK(secp384k1_ec_pubkey_parse(CTX, &pubkey, pubkeyc, pubkeyclen) == 1);
                SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
                outl = 97;
                SECP384K1_CHECKMEM_UNDEFINE(pubkeyo, 97);
                CHECK(secp384k1_ec_pubkey_serialize(CTX, pubkeyo, &outl, &pubkey, SECP384K1_EC_COMPRESSED) == 1);
                SECP384K1_CHECKMEM_CHECK(pubkeyo, outl);
                CHECK(outl == 49);
                CHECK(memcmp(&pubkeyo[1], &pubkeyc[1], 48) == 0);
                CHECK((pubkeyclen != 49) || (pubkeyo[0] == pubkeyc[0]));
                if (ypass) {
                    CHECK(pubkeyo[0] == ysign);
                    CHECK(secp384k1_pubkey_load(CTX, &ge, &pubkey) == 1);
                    memset(&pubkey, 0, sizeof(pubkey));
                    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
                    secp384k1_pubkey_save(&pubkey, &ge);
                    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
                    outl = 97;
                    SECP384K1_CHECKMEM_UNDEFINE(pubkeyo, 97);
                    CHECK(secp384k1_ec_pubkey_serialize(CTX, pubkeyo, &outl, &pubkey, SECP384K1_EC_UNCOMPRESSED) == 1);
                    SECP384K1_CHECKMEM_CHECK(pubkeyo, outl);
                    CHECK(outl == 97);
                    CHECK(pubkeyo[0] == 4);
                    CHECK(memcmp(&pubkeyo[1], input, 96) == 0);
                }
            } else {
                memset(&pubkey, 0xfe, sizeof(pubkey));
                SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
                CHECK(secp384k1_ec_pubkey_parse(CTX, &pubkey, pubkeyc, pubkeyclen) == 0);
                SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
                CHECK_ILLEGAL(CTX, secp384k1_pubkey_load(CTX, &ge, &pubkey));
            }
        }
    }
}

static void run_ec_pubkey_parse_test(void) {
#define SECP384K1_EC_PARSE_TEST_NVALID (12)
    const unsigned char valid[SECP384K1_EC_PARSE_TEST_NVALID][96] = {
        {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x80, 0x12, 0x00,
            0x00, 0x23, 0x9e, 0xa1, 0x66, 0xf4, 0x34, 0x46, 0x54, 0xe4, 0x27, 0x4c, 0x92, 0x65, 0xff, 0xf3,
            0x53, 0xde, 0xb9, 0xbf, 0xe0, 0xc9, 0xba, 0xb7, 0xb4, 0xc7, 0x2f, 0x34, 0x3d, 0x92, 0xd7, 0x34,
            0xe1, 0xa7, 0x93, 0x03, 0x1e, 0xf1, 0xa1, 0x67, 0x48, 0x21, 0x73, 0x07, 0xe9, 0x7d, 0x08, 0x00
        },
        {
            0xf5, 0x55, 0x71, 0xa9, 0x3d, 0xa3, 0xfc, 0x31, 0xb5, 0xd5, 0x6a, 0x0d, 0x52, 0x61, 0x05, 0xa3,
            0xb7, 0xf2, 0x68, 0xfa, 0x58, 0xa9, 0x4b, 0xc5, 0xc6, 0xfd, 0xba, 0xf8, 0x50, 0x62, 0xfa, 0x17,
            0x14, 0x74, 0x79, 0x4a, 0xa7, 0xfd, 0x71, 0x3f, 0x7c, 0xb9, 0x91, 0x64, 0x86, 0xb1, 0xb3, 0x53,
            0xbb, 0xfb, 0x3d, 0x7f, 0xdb, 0x18, 0xea, 0x17, 0xab, 0xa7, 0xd2, 0xe4, 0x0f, 0xc6, 0x76, 0x71,
            0xf3, 0xe6, 0x83, 0x36, 0x64, 0xfc, 0x27, 0xa1, 0x9f, 0x89, 0x10, 0x85, 0x1d, 0xf7, 0x39, 0xfd,
            0x6b, 0x78, 0x34, 0xf1, 0x22, 0x69, 0x88, 0xe5, 0x3c, 0xd2, 0x7c, 0xa4, 0xcb, 0xc0, 0xd9, 0x9e
        },
        {
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x7b, 0x98, 0x4a,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x7b, 0x98, 0x48
        },
        {
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x7b, 0x98, 0x4a,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03
        },
        {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
            0xbb, 0xfb, 0x3d, 0x7f, 0xdb, 0x18, 0xea, 0x17, 0xab, 0xa7, 0xd2, 0xe4, 0x0f, 0xc6, 0x76, 0x71,
            0xf3, 0xe6, 0x83, 0x36, 0x64, 0xfc, 0x27, 0xa1, 0x9f, 0x89, 0x10, 0x85, 0x1d, 0xf7, 0x39, 0xfd,
            0x6b, 0x78, 0x34, 0xf1, 0x22, 0x69, 0x88, 0xe5, 0x3c, 0xd2, 0x7c, 0xa4, 0xcb, 0xc0, 0xd9, 0x9e
        },
        {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
            0x44, 0x04, 0xc2, 0x80, 0x24, 0xe7, 0x15, 0xe8, 0x54, 0x58, 0x2d, 0x1b, 0xf0, 0x39, 0x89, 0x8e,
            0x0c, 0x19, 0x7c, 0xc9, 0x9b, 0x03, 0xd8, 0x5e, 0x60, 0x76, 0xef, 0x7a, 0xe2, 0x08, 0xc6, 0x02,
            0x94, 0x87, 0xcb, 0x0e, 0xdd, 0x96, 0x77, 0x1a, 0xc3, 0x2d, 0x83, 0x5b, 0x32, 0xba, 0xbe, 0xad
        },
        {
            0x4f, 0x4f, 0xb1, 0x43, 0xe4, 0xd0, 0x12, 0x2d, 0xe8, 0xff, 0xc0, 0x41, 0x02, 0xae, 0x41, 0x48,
            0x00, 0xef, 0x28, 0xce, 0xa7, 0xa3, 0xca, 0xe0, 0x50, 0xf0, 0xe4, 0x7c, 0x4f, 0xfe, 0x4c, 0x81,
            0x17, 0xae, 0xf0, 0x0e, 0x75, 0xd6, 0xf7, 0xa6, 0xaa, 0x92, 0xa3, 0x46, 0x66, 0x44, 0x03, 0x73,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x7b, 0x98, 0x4a
        },
        {
            0x29, 0x51, 0x0f, 0x7b, 0xeb, 0x7e, 0x01, 0x70, 0xf2, 0xb0, 0x54, 0xbd, 0x87, 0x68, 0x15, 0x76,
            0x5b, 0x67, 0xa0, 0xb7, 0xfc, 0x1d, 0xee, 0xf3, 0xdb, 0x02, 0xad, 0x28, 0xdb, 0xb9, 0xe1, 0x94,
            0x75, 0xf1, 0xf0, 0x9a, 0x55, 0xe6, 0x0d, 0x4e, 0x70, 0x87, 0x54, 0x03, 0x45, 0x9e, 0x9e, 0x93,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x7b, 0x98, 0x4a
        },
        {
            0x87, 0x5f, 0x3f, 0x40, 0x2f, 0xb1, 0xec, 0x61, 0x24, 0x4f, 0xeb, 0x01, 0x75, 0xe9, 0xa9, 0x41,
            0xa3, 0xa9, 0x36, 0x79, 0x5c, 0x3e, 0x46, 0x2b, 0xd4, 0x0c, 0x6e, 0x5a, 0xd4, 0x47, 0xd1, 0xea,
            0x72, 0x5f, 0x1f, 0x57, 0x34, 0x42, 0xfb, 0x0a, 0xe4, 0xe6, 0x08, 0xb6, 0x52, 0x98, 0xf6, 0x45,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x7b, 0x98, 0x4a
        },
        {
            0x4f, 0x4f, 0xb1, 0x43, 0xe4, 0xd0, 0x12, 0x2d, 0xe8, 0xff, 0xc0, 0x41, 0x02, 0xae, 0x41, 0x48,
            0x00, 0xef, 0x28, 0xce, 0xa7, 0xa3, 0xca, 0xe0, 0x50, 0xf0, 0xe4, 0x7c, 0x4f, 0xfe, 0x4c, 0x81,
            0x17, 0xae, 0xf0, 0x0e, 0x75, 0xd6, 0xf7, 0xa6, 0xaa, 0x92, 0xa3, 0x46, 0x66, 0x44, 0x03, 0x73,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
        },
        {
            0x29, 0x51, 0x0f, 0x7b, 0xeb, 0x7e, 0x01, 0x70, 0xf2, 0xb0, 0x54, 0xbd, 0x87, 0x68, 0x15, 0x76,
            0x5b, 0x67, 0xa0, 0xb7, 0xfc, 0x1d, 0xee, 0xf3, 0xdb, 0x02, 0xad, 0x28, 0xdb, 0xb9, 0xe1, 0x94,
            0x75, 0xf1, 0xf0, 0x9a, 0x55, 0xe6, 0x0d, 0x4e, 0x70, 0x87, 0x54, 0x03, 0x45, 0x9e, 0x9e, 0x93,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
        },
        {
            0x87, 0x5f, 0x3f, 0x40, 0x2f, 0xb1, 0xec, 0x61, 0x24, 0x4f, 0xeb, 0x01, 0x75, 0xe9, 0xa9, 0x41,
            0xa3, 0xa9, 0x36, 0x79, 0x5c, 0x3e, 0x46, 0x2b, 0xd4, 0x0c, 0x6e, 0x5a, 0xd4, 0x47, 0xd1, 0xea,
            0x72, 0x5f, 0x1f, 0x57, 0x34, 0x42, 0xfb, 0x0a, 0xe4, 0xe6, 0x08, 0xb6, 0x52, 0x98, 0xf6, 0x45,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
        }
    };
#define SECP384K1_EC_PARSE_TEST_NXVALID (4)
    const unsigned char onlyxvalid[SECP384K1_EC_PARSE_TEST_NXVALID][96] = {
        {
            0x4f, 0x4f, 0xb1, 0x43, 0xe4, 0xd0, 0x12, 0x2d, 0xe8, 0xff, 0xc0, 0x41, 0x02, 0xae, 0x41, 0x48,
            0x00, 0xef, 0x28, 0xce, 0xa7, 0xa3, 0xca, 0xe0, 0x50, 0xf0, 0xe4, 0x7c, 0x4f, 0xfe, 0x4c, 0x81,
            0x17, 0xae, 0xf0, 0x0e, 0x75, 0xd6, 0xf7, 0xa6, 0xaa, 0x92, 0xa3, 0x46, 0x66, 0x44, 0x03, 0x73,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x7b, 0x98, 0x4c
        },
        {
            0x29, 0x51, 0x0f, 0x7b, 0xeb, 0x7e, 0x01, 0x70, 0xf2, 0xb0, 0x54, 0xbd, 0x87, 0x68, 0x15, 0x76,
            0x5b, 0x67, 0xa0, 0xb7, 0xfc, 0x1d, 0xee, 0xf3, 0xdb, 0x02, 0xad, 0x28, 0xdb, 0xb9, 0xe1, 0x94,
            0x75, 0xf1, 0xf0, 0x9a, 0x55, 0xe6, 0x0d, 0x4e, 0x70, 0x87, 0x54, 0x03, 0x45, 0x9e, 0x9e, 0x93,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x7b, 0x98, 0x4c
        },
        {
            0x87, 0x5f, 0x3f, 0x40, 0x2f, 0xb1, 0xec, 0x61, 0x24, 0x4f, 0xeb, 0x01, 0x75, 0xe9, 0xa9, 0x41,
            0xa3, 0xa9, 0x36, 0x79, 0x5c, 0x3e, 0x46, 0x2b, 0xd4, 0x0c, 0x6e, 0x5a, 0xd4, 0x47, 0xd1, 0xea,
            0x72, 0x5f, 0x1f, 0x57, 0x34, 0x42, 0xfb, 0x0a, 0xe4, 0xe6, 0x08, 0xb6, 0x52, 0x98, 0xf6, 0x45,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x7b, 0x98, 0x4c
        },
        {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03
        }
    };
#define SECP384K1_EC_PARSE_TEST_NINVALID (7)
    const unsigned char invalid[SECP384K1_EC_PARSE_TEST_NINVALID][96] = {
        {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
        },
        {
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x7b, 0x98, 0x4f,
            0xbb, 0xfb, 0x3d, 0x7f, 0xdb, 0x18, 0xea, 0x17, 0xab, 0xa7, 0xd2, 0xe4, 0x0f, 0xc6, 0x76, 0x71,
            0xf3, 0xe6, 0x83, 0x36, 0x64, 0xfc, 0x27, 0xa1, 0x9f, 0x89, 0x10, 0x85, 0x1d, 0xf7, 0x39, 0xfd,
            0x6b, 0x78, 0x34, 0xf1, 0x22, 0x69, 0x88, 0xe5, 0x3c, 0xd2, 0x7c, 0xa4, 0xcb, 0xc0, 0xd9, 0x9e
        },
        {
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x7b, 0x98, 0x4f,
            0x44, 0x04, 0xc2, 0x80, 0x24, 0xe7, 0x15, 0xe8, 0x54, 0x58, 0x2d, 0x1b, 0xf0, 0x39, 0x89, 0x8e,
            0x0c, 0x19, 0x7c, 0xc9, 0x9b, 0x03, 0xd8, 0x5e, 0x60, 0x76, 0xef, 0x7a, 0xe2, 0x08, 0xc6, 0x02,
            0x94, 0x87, 0xcb, 0x0e, 0xdd, 0x96, 0x77, 0x1a, 0xc3, 0x2d, 0x83, 0x5b, 0x32, 0xba, 0xbe, 0xad
        },
        {
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x7b, 0x98, 0x49,
            0xc8, 0xab, 0xcc, 0x64, 0xbd, 0xfb, 0x51, 0xe9, 0xef, 0x10, 0x17, 0xdf, 0xcb, 0xae, 0x68, 0x7c,
            0x83, 0x56, 0xb6, 0x67, 0x5a, 0xca, 0x28, 0x76, 0x7f, 0xb4, 0x86, 0x90, 0xb3, 0xf6, 0xc4, 0xbb,
            0x7f, 0xc6, 0xc7, 0x9d, 0x8c, 0x9f, 0x51, 0x97, 0x73, 0x1b, 0xd4, 0xf9, 0x28, 0x25, 0xd5, 0x61
        },
        {
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x7b, 0x98, 0x49,
            0x37, 0x54, 0x33, 0x9b, 0x42, 0x04, 0xae, 0x16, 0x10, 0xef, 0xe8, 0x20, 0x34, 0x51, 0x97, 0x83,
            0x7c, 0xa9, 0x49, 0x98, 0xa5, 0x35, 0xd7, 0x89, 0x80, 0x4b, 0x79, 0x6f, 0x4c, 0x09, 0x3b, 0x44,
            0x80, 0x39, 0x38, 0x62, 0x73, 0x60, 0xae, 0x68, 0x8c, 0xe4, 0x2b, 0x06, 0xd6, 0x55, 0xc2, 0xea
        },
        {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x79, 0x03, 0x7c, 0x40, 0xe2, 0x3c, 0x44, 0x86, 0x99, 0xb6, 0x92, 0x93, 0x9a, 0x90, 0x89, 0x59,
            0xdc, 0xb7, 0x04, 0x89, 0x0e, 0x14, 0x3b, 0xb7, 0x5c, 0xb9, 0x65, 0xc7, 0x1b, 0xd8, 0x7f, 0xb6,
            0x7e, 0x4b, 0x57, 0x06, 0x6f, 0x90, 0x4d, 0xd7, 0x96, 0x8b, 0x9c, 0xf2, 0xad, 0x22, 0xe1, 0x3b
        },
        {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x86, 0xfc, 0x83, 0xbf, 0x1d, 0xc3, 0xbb, 0x79, 0x66, 0x49, 0x6d, 0x6c, 0x65, 0x6f, 0x76, 0xa6,
            0x23, 0x48, 0xfb, 0x76, 0xf1, 0xeb, 0xc4, 0x48, 0xa3, 0x46, 0x9a, 0x38, 0xe4, 0x27, 0x80, 0x49,
            0x81, 0xb4, 0xa8, 0xf9, 0x90, 0x6f, 0xb2, 0x28, 0x69, 0x74, 0x63, 0x0d, 0x51, 0x58, 0xb7, 0x10
        }
    };
    const unsigned char pubkeyc[98] = {
        0x04, 0xa7, 0xb1, 0xe2, 0x06, 0xf9, 0xd3, 0xd7, 0xf8, 0xa4, 0xf1, 0x9d, 0xe3, 0xde, 0x57, 0xa6,
        0x69, 0x2a, 0x68, 0x77, 0x20, 0x17, 0x01, 0xc7, 0xaf, 0x74, 0x2d, 0xe3, 0x71, 0xbc, 0xbb, 0xa9,
        0xc4, 0xe7, 0x76, 0x34, 0xf3, 0xff, 0x4a, 0xd0, 0xc4, 0xa2, 0xba, 0x9c, 0x39, 0x5c, 0x21, 0xb3,
        0xb7, 0xb0, 0xe8, 0x51, 0x82, 0x3f, 0x76, 0x68, 0x79, 0x91, 0xbe, 0xf6, 0x98, 0xcf, 0x98, 0xc2,
        0x3c, 0x01, 0xa8, 0x52, 0xaf, 0x26, 0xff, 0x38, 0xe5, 0xfb, 0x3b, 0xf8, 0x37, 0x31, 0xa9, 0xae,
        0x40, 0x59, 0x98, 0x18, 0x79, 0x2c, 0xf1, 0xa1, 0x95, 0x25, 0x92, 0x78, 0x9c, 0xa3, 0x5e, 0x1a,
        0xbc, 0x00
    };
    const unsigned char pubkeyc_comp[50] = {
        0x02, 0xa7, 0xb1, 0xe2, 0x06, 0xf9, 0xd3, 0xd7, 0xf8, 0xa4, 0xf1, 0x9d, 0xe3, 0xde, 0x57, 0xa6,
        0x69, 0x2a, 0x68, 0x77, 0x20, 0x17, 0x01, 0xc7, 0xaf, 0x74, 0x2d, 0xe3, 0x71, 0xbc, 0xbb, 0xa9,
        0xc4, 0xe7, 0x76, 0x34, 0xf3, 0xff, 0x4a, 0xd0, 0xc4, 0xa2, 0xba, 0x9c, 0x39, 0x5c, 0x21, 0xb3,
        0xb7, 0x00
    };
    unsigned char sout[97];
    unsigned char shortkey[2] = { 0 };
    secp384k1_ge ge;
    secp384k1_pubkey pubkey;
    size_t len;
    int32_t i;

    SECP384K1_CHECKMEM_UNDEFINE(&pubkeyc[97], 1);
    SECP384K1_CHECKMEM_UNDEFINE(&pubkeyc_comp[49], 1);
    memset(&pubkey, 0xfe, sizeof(pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(shortkey, 2);
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_parse(CTX, &pubkey, shortkey, 0) == 0);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
    CHECK_ILLEGAL(CTX, secp384k1_pubkey_load(CTX, &ge, &pubkey));
    for (i = 0; i < 256 ; i++) {
        memset(&pubkey, 0xfe, sizeof(pubkey));
        shortkey[0] = i;
        SECP384K1_CHECKMEM_UNDEFINE(&shortkey[1], 1);
        SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
        CHECK(secp384k1_ec_pubkey_parse(CTX, &pubkey, shortkey, 1) == 0);
        SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
        CHECK_ILLEGAL(CTX, secp384k1_pubkey_load(CTX, &ge, &pubkey));
    }
    for (i = 0; i < 65536 ; i++) {
        memset(&pubkey, 0xfe, sizeof(pubkey));
        shortkey[0] = i & 255;
        shortkey[1] = i >> 8;
        SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
        CHECK(secp384k1_ec_pubkey_parse(CTX, &pubkey, shortkey, 2) == 0);
        SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
        CHECK_ILLEGAL(CTX, secp384k1_pubkey_load(CTX, &ge, &pubkey));
    }

    /* Uncompressed public key parsing and serialization. */
    memset(&pubkey, 0xfe, sizeof(pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_parse(CTX, &pubkey, pubkeyc, 49) == 0);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
    CHECK_ILLEGAL(CTX, secp384k1_pubkey_load(CTX, &ge, &pubkey));
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_parse(CTX, NULL, pubkeyc, 97));
    memset(&pubkey, 0xfe, sizeof(pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_parse(CTX, &pubkey, NULL, 97));
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
    CHECK_ILLEGAL(CTX, secp384k1_pubkey_load(CTX, &ge, &pubkey));
    memset(&pubkey, 0xfe, sizeof(pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_parse(CTX, &pubkey, pubkeyc, 96) == 0);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
    CHECK_ILLEGAL(CTX, secp384k1_pubkey_load(CTX, &ge, &pubkey));
    memset(&pubkey, 0xfe, sizeof(pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_parse(CTX, &pubkey, pubkeyc, 98) == 0);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
    CHECK_ILLEGAL(CTX, secp384k1_pubkey_load(CTX, &ge, &pubkey));
    memset(&pubkey, 0, sizeof(pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_parse(CTX, &pubkey, pubkeyc, 97) == 1);
    CHECK(secp384k1_ec_pubkey_parse(secp384k1_context_static, &pubkey, pubkeyc, 97) == 1);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&ge, sizeof(ge));
    CHECK(secp384k1_pubkey_load(CTX, &ge, &pubkey) == 1);
    SECP384K1_CHECKMEM_CHECK(&ge.x, sizeof(ge.x));
    SECP384K1_CHECKMEM_CHECK(&ge.y, sizeof(ge.y));
    SECP384K1_CHECKMEM_CHECK(&ge.infinity, sizeof(ge.infinity));
    CHECK(secp384k1_ge_eq_var(&ge, &secp384k1_ge_const_g));
    len = 97;
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_serialize(CTX, NULL, &len, &pubkey, SECP384K1_EC_UNCOMPRESSED));
    CHECK(len == 0);
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_serialize(CTX, sout, NULL, &pubkey, SECP384K1_EC_UNCOMPRESSED));
    len = 97;
    SECP384K1_CHECKMEM_UNDEFINE(sout, 97);
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_serialize(CTX, sout, &len, NULL, SECP384K1_EC_UNCOMPRESSED));
    SECP384K1_CHECKMEM_CHECK(sout, 97);
    CHECK(len == 0);
    len = 97;
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_serialize(CTX, sout, &len, &pubkey, ~0));
    CHECK(len == 0);
    len = 97;
    SECP384K1_CHECKMEM_UNDEFINE(sout, 97);
    CHECK(secp384k1_ec_pubkey_serialize(CTX, sout, &len, &pubkey, SECP384K1_EC_UNCOMPRESSED) == 1);
    SECP384K1_CHECKMEM_CHECK(sout, 97);
    CHECK(len == 97);
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_parse(CTX, NULL, NULL, 97));

    /* Compressed public key parsing and serialization. */
    memset(&pubkey, 0xfe, sizeof(pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_parse(CTX, &pubkey, pubkeyc_comp, 48) == 0);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
    CHECK_ILLEGAL(CTX, secp384k1_pubkey_load(CTX, &ge, &pubkey));
    memset(&pubkey, 0xfe, sizeof(pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_parse(CTX, &pubkey, pubkeyc_comp, 50) == 0);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
    CHECK_ILLEGAL(CTX, secp384k1_pubkey_load(CTX, &ge, &pubkey));
    memset(&pubkey, 0, sizeof(pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_parse(CTX, &pubkey, pubkeyc_comp, 49) == 1);
    CHECK(secp384k1_ec_pubkey_parse(secp384k1_context_static, &pubkey, pubkeyc_comp, 49) == 1);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&ge, sizeof(ge));
    CHECK(secp384k1_pubkey_load(CTX, &ge, &pubkey) == 1);
    SECP384K1_CHECKMEM_CHECK(&ge.x, sizeof(ge.x));
    SECP384K1_CHECKMEM_CHECK(&ge.y, sizeof(ge.y));
    SECP384K1_CHECKMEM_CHECK(&ge.infinity, sizeof(ge.infinity));
    CHECK(secp384k1_ge_eq_var(&ge, &secp384k1_ge_const_g));
    len = 48;
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_serialize(CTX, sout, &len, &pubkey, SECP384K1_EC_COMPRESSED));
    CHECK(len == 48);
    len = 49;
    SECP384K1_CHECKMEM_UNDEFINE(sout, 97);
    CHECK(secp384k1_ec_pubkey_serialize(CTX, sout, &len, &pubkey, SECP384K1_EC_COMPRESSED) == 1);
    SECP384K1_CHECKMEM_CHECK(sout, 49);
    CHECK(len == 49);
    CHECK(memcmp(sout, pubkeyc_comp, 49) == 0);

    for (i = 0; i < SECP384K1_EC_PARSE_TEST_NVALID; i++) {
        ec_pubkey_parse_pointtest(valid[i], 1, 1);
    }
    for (i = 0; i < SECP384K1_EC_PARSE_TEST_NXVALID; i++) {
        ec_pubkey_parse_pointtest(onlyxvalid[i], 1, 0);
    }
    for (i = 0; i < SECP384K1_EC_PARSE_TEST_NINVALID; i++) {
        ec_pubkey_parse_pointtest(invalid[i], 0, 0);
    }
}

static void run_eckey_edge_case_test(void) {
    const unsigned char *orderc = secp384k1_group_order_bytes;
    const unsigned char zeros[sizeof(secp384k1_pubkey)] = {0x00};
    unsigned char ctmp[49];
    unsigned char ctmp2[49];
    secp384k1_pubkey pubkey;
    secp384k1_pubkey pubkey2;
    secp384k1_pubkey pubkey_one;
    secp384k1_pubkey pubkey_negone;
    const secp384k1_pubkey *pubkeys[3];
    size_t len;
    int i;
    CHECK(secp384k1_ec_seckey_verify(CTX, orderc) == 0);
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_create(CTX, &pubkey, orderc) == 0);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
    CHECK(memcmp(&pubkey, zeros, sizeof(secp384k1_pubkey)) == 0);
    memset(ctmp, 255, 48);
    CHECK(secp384k1_ec_seckey_verify(CTX, ctmp) == 0);
    memset(&pubkey, 1, sizeof(pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_create(CTX, &pubkey, ctmp) == 0);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
    CHECK(memcmp(&pubkey, zeros, sizeof(secp384k1_pubkey)) == 0);
    memset(ctmp, 0, 48);
    CHECK(secp384k1_ec_seckey_verify(CTX, ctmp) == 0);
    memset(&pubkey, 1, sizeof(pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_create(CTX, &pubkey, ctmp) == 0);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
    CHECK(memcmp(&pubkey, zeros, sizeof(secp384k1_pubkey)) == 0);
    ctmp[47] = 0x01;
    CHECK(secp384k1_ec_seckey_verify(CTX, ctmp) == 1);
    memset(&pubkey, 0, sizeof(pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_create(CTX, &pubkey, ctmp) == 1);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
    CHECK(memcmp(&pubkey, zeros, sizeof(secp384k1_pubkey)) > 0);
    pubkey_one = pubkey;
    memcpy(ctmp, orderc, 48);
    ctmp[47] = 0x68;
    CHECK(secp384k1_ec_seckey_verify(CTX, ctmp) == 0);
    memset(&pubkey, 1, sizeof(pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_create(CTX, &pubkey, ctmp) == 0);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
    CHECK(memcmp(&pubkey, zeros, sizeof(secp384k1_pubkey)) == 0);
    ctmp[47] = 0x66;
    CHECK(secp384k1_ec_seckey_verify(CTX, ctmp) == 1);
    memset(&pubkey, 0, sizeof(pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_create(CTX, &pubkey, ctmp) == 1);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(pubkey));
    CHECK(memcmp(&pubkey, zeros, sizeof(secp384k1_pubkey)) > 0);
    pubkey_negone = pubkey;
    memset(ctmp2, 0, 48);
    CHECK(secp384k1_ec_seckey_tweak_add(CTX, ctmp, ctmp2) == 1);
    CHECK(memcmp(orderc, ctmp, 47) == 0 && ctmp[47] == 0x66);
    memcpy(&pubkey2, &pubkey, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_tweak_add(CTX, &pubkey, ctmp2) == 1);
    CHECK(memcmp(&pubkey, &pubkey2, sizeof(pubkey)) == 0);
    CHECK(secp384k1_ec_seckey_tweak_mul(CTX, ctmp, ctmp2) == 0);
    CHECK(memcmp(zeros, ctmp, 48) == 0);
    CHECK(secp384k1_ec_pubkey_tweak_mul(CTX, &pubkey, ctmp2) == 0);
    CHECK(memcmp(&pubkey, zeros, sizeof(pubkey)) == 0);
    memcpy(&pubkey, &pubkey2, sizeof(pubkey));
    memcpy(ctmp, orderc, 48);
    memset(ctmp2, 0, 48);
    ctmp2[47] = 0x01;
    CHECK(secp384k1_ec_seckey_verify(CTX, ctmp2) == 1);
    CHECK(secp384k1_ec_seckey_verify(CTX, ctmp) == 0);
    CHECK(secp384k1_ec_seckey_tweak_add(CTX, ctmp, ctmp2) == 0);
    CHECK(memcmp(zeros, ctmp, 48) == 0);
    memcpy(ctmp, orderc, 48);
    CHECK(secp384k1_ec_seckey_tweak_mul(CTX, ctmp, ctmp2) == 0);
    CHECK(memcmp(zeros, ctmp, 48) == 0);
    memcpy(ctmp, orderc, 48);
    ctmp[47] = 0x66;
    CHECK(secp384k1_ec_seckey_tweak_add(CTX, ctmp, orderc) == 0);
    CHECK(memcmp(zeros, ctmp, 48) == 0);
    memcpy(ctmp, orderc, 48);
    ctmp[47] = 0x66;
    CHECK(secp384k1_ec_seckey_tweak_mul(CTX, ctmp, orderc) == 0);
    CHECK(memcmp(zeros, ctmp, 48) == 0);
    memcpy(ctmp, orderc, 48);
    ctmp[47] = 0x66;
    CHECK(secp384k1_ec_pubkey_tweak_add(CTX, &pubkey, orderc) == 0);
    CHECK(memcmp(&pubkey, zeros, sizeof(pubkey)) == 0);
    memcpy(&pubkey, &pubkey2, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_tweak_mul(CTX, &pubkey, orderc) == 0);
    CHECK(memcmp(&pubkey, zeros, sizeof(pubkey)) == 0);
    memcpy(&pubkey, &pubkey2, sizeof(pubkey));
    memcpy(ctmp, orderc, 48);
    ctmp[47] = 0x66;
    memset(ctmp2, 0, 48);
    ctmp2[47] = 1;
    CHECK(secp384k1_ec_seckey_tweak_add(CTX, ctmp2, ctmp) == 0);
    CHECK(memcmp(zeros, ctmp2, 48) == 0);
    ctmp2[47] = 1;
    CHECK(secp384k1_ec_pubkey_tweak_add(CTX, &pubkey, ctmp2) == 0);
    CHECK(memcmp(&pubkey, zeros, sizeof(pubkey)) == 0);
    memcpy(&pubkey, &pubkey2, sizeof(pubkey));
    ctmp2[47] = 2;
    CHECK(secp384k1_ec_seckey_tweak_add(CTX, ctmp2, ctmp) == 1);
    CHECK(memcmp(ctmp2, zeros, 47) == 0 && ctmp2[47] == 1);
    ctmp2[47] = 2;
    CHECK(secp384k1_ec_pubkey_tweak_add(CTX, &pubkey, ctmp2) == 1);
    ctmp2[47] = 1;
    CHECK(secp384k1_ec_pubkey_create(CTX, &pubkey2, ctmp2) == 1);
    CHECK(memcmp(&pubkey, &pubkey2, sizeof(pubkey)) == 0);
    CHECK(secp384k1_ec_pubkey_tweak_add(CTX, &pubkey, ctmp2) == 1);
    ctmp2[47] = 2;
    CHECK(secp384k1_ec_pubkey_tweak_mul(CTX, &pubkey2, ctmp2) == 1);
    CHECK(memcmp(&pubkey, &pubkey2, sizeof(pubkey)) == 0);
    memset(&pubkey, 0, 48);
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_tweak_add(CTX, &pubkey, ctmp2));
    CHECK(memcmp(&pubkey, zeros, sizeof(pubkey)) == 0);
    memcpy(&pubkey, &pubkey2, sizeof(pubkey));
    memset(&pubkey2, 0, 48);
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_tweak_mul(CTX, &pubkey2, ctmp2));
    CHECK(memcmp(&pubkey2, zeros, sizeof(pubkey2)) == 0);
    CHECK(secp384k1_ec_seckey_verify(CTX, ctmp) == 1);
    CHECK_ILLEGAL(CTX, secp384k1_ec_seckey_verify(CTX, NULL));
    memset(ctmp2, 0, 48);
    ctmp2[47] = 4;
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_tweak_add(CTX, NULL, ctmp2));
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_tweak_add(CTX, &pubkey, NULL));
    memset(ctmp2, 0, 48);
    ctmp2[47] = 4;
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_tweak_mul(CTX, NULL, ctmp2));
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_tweak_mul(CTX, &pubkey, NULL));
    memset(ctmp2, 0, 48);
    CHECK_ILLEGAL(CTX, secp384k1_ec_seckey_tweak_add(CTX, NULL, ctmp2));
    CHECK_ILLEGAL(CTX, secp384k1_ec_seckey_tweak_add(CTX, ctmp, NULL));
    memset(ctmp2, 0, 48);
    ctmp2[47] = 1;
    CHECK_ILLEGAL(CTX, secp384k1_ec_seckey_tweak_mul(CTX, NULL, ctmp2));
    CHECK_ILLEGAL(CTX, secp384k1_ec_seckey_tweak_mul(CTX, ctmp, NULL));
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_create(CTX, NULL, ctmp));
    memset(&pubkey, 1, sizeof(pubkey));
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_create(CTX, &pubkey, NULL));
    CHECK(memcmp(&pubkey, zeros, sizeof(secp384k1_pubkey)) == 0);
    pubkeys[0] = &pubkey_one;
    SECP384K1_CHECKMEM_UNDEFINE(&pubkeys[0], sizeof(secp384k1_pubkey *));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkeys[1], sizeof(secp384k1_pubkey *));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkeys[2], sizeof(secp384k1_pubkey *));
    memset(&pubkey, 255, sizeof(secp384k1_pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(secp384k1_pubkey));
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_combine(CTX, &pubkey, pubkeys, 0));
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(secp384k1_pubkey));
    CHECK(memcmp(&pubkey, zeros, sizeof(secp384k1_pubkey)) == 0);
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_combine(CTX, NULL, pubkeys, 1));
    CHECK(memcmp(&pubkey, zeros, sizeof(secp384k1_pubkey)) == 0);
    memset(&pubkey, 255, sizeof(secp384k1_pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(secp384k1_pubkey));
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_combine(CTX, &pubkey, NULL, 1));
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(secp384k1_pubkey));
    CHECK(memcmp(&pubkey, zeros, sizeof(secp384k1_pubkey)) == 0);
    pubkeys[0] = &pubkey_negone;
    memset(&pubkey, 255, sizeof(secp384k1_pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(secp384k1_pubkey));
    CHECK(secp384k1_ec_pubkey_combine(CTX, &pubkey, pubkeys, 1) == 1);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(secp384k1_pubkey));
    CHECK(memcmp(&pubkey, zeros, sizeof(secp384k1_pubkey)) > 0);
    len = 49;
    CHECK(secp384k1_ec_pubkey_serialize(CTX, ctmp, &len, &pubkey, SECP384K1_EC_COMPRESSED) == 1);
    CHECK(secp384k1_ec_pubkey_serialize(CTX, ctmp2, &len, &pubkey_negone, SECP384K1_EC_COMPRESSED) == 1);
    CHECK(memcmp(ctmp, ctmp2, 49) == 0);
    pubkeys[0] = &pubkey_one;
    pubkeys[1] = &pubkey_negone;
    memset(&pubkey, 255, sizeof(secp384k1_pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(secp384k1_pubkey));
    CHECK(secp384k1_ec_pubkey_combine(CTX, &pubkey, pubkeys, 2) == 0);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(secp384k1_pubkey));
    CHECK(memcmp(&pubkey, zeros, sizeof(secp384k1_pubkey)) == 0);
    pubkeys[2] = &pubkey_one;
    memset(&pubkey, 255, sizeof(secp384k1_pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(secp384k1_pubkey));
    CHECK(secp384k1_ec_pubkey_combine(CTX, &pubkey, pubkeys, 3) == 1);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(secp384k1_pubkey));
    CHECK(memcmp(&pubkey, zeros, sizeof(secp384k1_pubkey)) > 0);
    for (i = 0; i < 3; i++) {
        const secp384k1_pubkey *original_ptr = pubkeys[i];
        secp384k1_pubkey result;
        pubkeys[i] = NULL;
        CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_combine(CTX, &result, pubkeys, 3));
        pubkeys[i] = original_ptr;
    }
    len = 49;
    CHECK(secp384k1_ec_pubkey_serialize(CTX, ctmp, &len, &pubkey, SECP384K1_EC_COMPRESSED) == 1);
    CHECK(secp384k1_ec_pubkey_serialize(CTX, ctmp2, &len, &pubkey_one, SECP384K1_EC_COMPRESSED) == 1);
    CHECK(memcmp(ctmp, ctmp2, 49) == 0);
    pubkeys[1] = &pubkey_one;
    memset(&pubkey, 255, sizeof(secp384k1_pubkey));
    SECP384K1_CHECKMEM_UNDEFINE(&pubkey, sizeof(secp384k1_pubkey));
    CHECK(secp384k1_ec_pubkey_combine(CTX, &pubkey, pubkeys, 2) == 1);
    SECP384K1_CHECKMEM_CHECK(&pubkey, sizeof(secp384k1_pubkey));
    CHECK(memcmp(&pubkey, zeros, sizeof(secp384k1_pubkey)) > 0);
}

static void run_eckey_negate_test(void) {
    unsigned char seckey[48];
    unsigned char seckey_tmp[48];

    testutil_random_scalar_order_b48(seckey);
    memcpy(seckey_tmp, seckey, 48);

    CHECK(secp384k1_ec_seckey_negate(CTX, seckey) == 1);
    CHECK(memcmp(seckey, seckey_tmp, 48) != 0);
    CHECK(secp384k1_ec_seckey_negate(CTX, seckey) == 1);
    CHECK(memcmp(seckey, seckey_tmp, 48) == 0);

    memset(seckey, 0, 48);
    memset(seckey_tmp, 0, 48);
    CHECK(secp384k1_ec_seckey_negate(CTX, seckey) == 0);
    CHECK(memcmp(seckey, seckey_tmp, 48) == 0);

    testutil_random_scalar_order_b48(seckey);
    memset(seckey, 0xFF, 24);
    memset(seckey_tmp, 0, 48);
    CHECK(secp384k1_ec_seckey_negate(CTX, seckey) == 0);
    CHECK(memcmp(seckey, seckey_tmp, 48) == 0);
}

static void random_sign(secp384k1_scalar *sigr, secp384k1_scalar *sigs, const secp384k1_scalar *key, const secp384k1_scalar *msg, int *recid) {
    secp384k1_scalar nonce;
    do {
        testutil_random_scalar_order_test(&nonce);
    } while(!secp384k1_ecdsa_sig_sign(&CTX->ecmult_gen_ctx, sigr, sigs, key, msg, &nonce, recid));
}

static void test_ecdsa_sign_verify(void) {
    secp384k1_ge pub;
    secp384k1_scalar one;
    secp384k1_scalar msg, key;
    secp384k1_scalar sigr, sigs;
    int getrec;
    int recid;
    testutil_random_scalar_order_test(&msg);
    testutil_random_scalar_order_test(&key);
    secp384k1_ecmult_gen_ge(&CTX->ecmult_gen_ctx, &pub, &key);
    getrec = testrand_bits(1);
    if (getrec) {
        random_sign(&sigr, &sigs, &key, &msg, &recid);
        CHECK(recid >= 0 && recid < 4);
    } else {
        random_sign(&sigr, &sigs, &key, &msg, NULL);
    }
    CHECK(secp384k1_ecdsa_sig_verify(&sigr, &sigs, &pub, &msg));
    secp384k1_scalar_set_int(&one, 1);
    secp384k1_scalar_add(&msg, &msg, &one);
    CHECK(!secp384k1_ecdsa_sig_verify(&sigr, &sigs, &pub, &msg));
}

static void run_ecdsa_sign_verify(void) {
    int i;
    for (i = 0; i < 10*COUNT; i++) {
        test_ecdsa_sign_verify();
    }
}

static int precomputed_nonce_function(unsigned char *nonce48, const unsigned char *msg48, const unsigned char *key48, const unsigned char *algo16, void *data, unsigned int counter) {
    (void)msg48;
    (void)key48;
    (void)algo16;
    memcpy(nonce48, data, 48);
    return (counter == 0);
}

static int nonce_function_test_fail(unsigned char *nonce48, const unsigned char *msg48, const unsigned char *key48, const unsigned char *algo16, void *data, unsigned int counter) {
    if (counter == 0) {
        return 0;
    }
    return nonce_function_rfc6979(nonce48, msg48, key48, algo16, data, counter - 1);
}

static int nonce_function_test_retry(unsigned char *nonce48, const unsigned char *msg48, const unsigned char *key48, const unsigned char *algo16, void *data, unsigned int counter) {
    if (counter < 3) {
        memset(nonce48, counter==0 ? 0 : 255, 48);
        if (counter == 2) {
            nonce48[47]--;
        }
        return 1;
    }
    if (counter < 5) {
        memcpy(nonce48, secp384k1_group_order_bytes, 48);
        if (counter == 4) {
            nonce48[47]++;
        }
        return 1;
    }
    if (counter > 5) {
        return 0;
    }
    return nonce_function_rfc6979(nonce48, msg48, key48, algo16, data, counter - 5);
}

static int is_empty_signature(const secp384k1_ecdsa_signature *sig) {
    static const unsigned char res[sizeof(secp384k1_ecdsa_signature)] = {0};
    return memcmp(sig, res, sizeof(secp384k1_ecdsa_signature)) == 0;
}

static void test_ecdsa_end_to_end(void) {
    unsigned char extra[48] = {0x00};
    unsigned char privkey[48];
    unsigned char message[48];
    unsigned char privkey2[48];
    secp384k1_ecdsa_signature signature[6];
    secp384k1_scalar r, s;
    unsigned char sig[106];
    size_t siglen = 106;
    unsigned char pubkeyc[97];
    size_t pubkeyclen = 97;
    secp384k1_pubkey pubkey;
    secp384k1_pubkey pubkey_tmp;
    unsigned char seckey[400];
    size_t seckeylen = 400;

    {
        secp384k1_scalar msg, key;
        testutil_random_scalar_order_test(&msg);
        testutil_random_scalar_order_test(&key);
        secp384k1_scalar_get_b48(privkey, &key);
        secp384k1_scalar_get_b48(message, &msg);
    }

    CHECK(secp384k1_ec_seckey_verify(CTX, privkey) == 1);
    CHECK(secp384k1_ec_pubkey_create(CTX, &pubkey, privkey) == 1);

    CHECK(secp384k1_ec_pubkey_serialize(CTX, pubkeyc, &pubkeyclen, &pubkey, testrand_bits(1) == 1 ? SECP384K1_EC_COMPRESSED : SECP384K1_EC_UNCOMPRESSED));
    memset(&pubkey, 0, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_parse(CTX, &pubkey, pubkeyc, pubkeyclen) == 1);

    memcpy(&pubkey_tmp, &pubkey, sizeof(pubkey));
    CHECK(secp384k1_ec_pubkey_negate(CTX, &pubkey_tmp) == 1);
    CHECK(memcmp(&pubkey_tmp, &pubkey, sizeof(pubkey)) != 0);
    CHECK(secp384k1_ec_pubkey_negate(CTX, &pubkey_tmp) == 1);
    CHECK(memcmp(&pubkey_tmp, &pubkey, sizeof(pubkey)) == 0);

    CHECK(ec_privkey_export_der(CTX, seckey, &seckeylen, privkey, testrand_bits(1) == 1));
    CHECK(ec_privkey_import_der(CTX, privkey2, seckey, seckeylen) == 1);
    CHECK(memcmp(privkey, privkey2, 48) == 0);

    if (testrand_int(3) == 0) {
        int ret1;
        int ret2;
        unsigned char rnd[48];
        secp384k1_pubkey pubkey2;
        testrand384_test(rnd);
        ret1 = secp384k1_ec_seckey_tweak_add(CTX, privkey, rnd);
        ret2 = secp384k1_ec_pubkey_tweak_add(CTX, &pubkey, rnd);
        CHECK(ret1 == ret2);
        if (ret1 == 0) {
            return;
        }
        CHECK(secp384k1_ec_pubkey_create(CTX, &pubkey2, privkey) == 1);
        CHECK(memcmp(&pubkey, &pubkey2, sizeof(pubkey)) == 0);
    }

    if (testrand_int(3) == 0) {
        int ret1;
        int ret2;
        unsigned char rnd[48];
        secp384k1_pubkey pubkey2;
        testrand384_test(rnd);
        ret1 = secp384k1_ec_seckey_tweak_mul(CTX, privkey, rnd);
        ret2 = secp384k1_ec_pubkey_tweak_mul(CTX, &pubkey, rnd);
        CHECK(ret1 == ret2);
        if (ret1 == 0) {
            return;
        }
        CHECK(secp384k1_ec_pubkey_create(CTX, &pubkey2, privkey) == 1);
        CHECK(memcmp(&pubkey, &pubkey2, sizeof(pubkey)) == 0);
    }

    CHECK(secp384k1_ecdsa_sign(CTX, &signature[0], message, privkey, NULL, NULL) == 1);
    CHECK(secp384k1_ecdsa_sign(CTX, &signature[4], message, privkey, NULL, NULL) == 1);
    CHECK(secp384k1_ecdsa_sign(CTX, &signature[1], message, privkey, NULL, extra) == 1);
    extra[47] = 1;
    CHECK(secp384k1_ecdsa_sign(CTX, &signature[2], message, privkey, NULL, extra) == 1);
    extra[47] = 0;
    extra[0] = 1;
    CHECK(secp384k1_ecdsa_sign(CTX, &signature[3], message, privkey, NULL, extra) == 1);
    CHECK(memcmp(&signature[0], &signature[4], sizeof(signature[0])) == 0);
    CHECK(memcmp(&signature[0], &signature[1], sizeof(signature[0])) != 0);
    CHECK(memcmp(&signature[0], &signature[2], sizeof(signature[0])) != 0);
    CHECK(memcmp(&signature[0], &signature[3], sizeof(signature[0])) != 0);
    CHECK(memcmp(&signature[1], &signature[2], sizeof(signature[0])) != 0);
    CHECK(memcmp(&signature[1], &signature[3], sizeof(signature[0])) != 0);
    CHECK(memcmp(&signature[2], &signature[3], sizeof(signature[0])) != 0);

    CHECK(secp384k1_ecdsa_verify(CTX, &signature[0], message, &pubkey) == 1);
    CHECK(secp384k1_ecdsa_verify(CTX, &signature[1], message, &pubkey) == 1);
    CHECK(secp384k1_ecdsa_verify(CTX, &signature[2], message, &pubkey) == 1);
    CHECK(secp384k1_ecdsa_verify(CTX, &signature[3], message, &pubkey) == 1);

    CHECK(!secp384k1_ecdsa_signature_normalize(CTX, NULL, &signature[0]));
    secp384k1_ecdsa_signature_load(CTX, &r, &s, &signature[0]);
    secp384k1_scalar_negate(&s, &s);
    secp384k1_ecdsa_signature_save(&signature[5], &r, &s);
    CHECK(secp384k1_ecdsa_verify(CTX, &signature[5], message, &pubkey) == 0);
    CHECK(secp384k1_ecdsa_signature_normalize(CTX, NULL, &signature[5]));
    CHECK(secp384k1_ecdsa_signature_normalize(CTX, &signature[5], &signature[5]));
    CHECK(!secp384k1_ecdsa_signature_normalize(CTX, NULL, &signature[5]));
    CHECK(!secp384k1_ecdsa_signature_normalize(CTX, &signature[5], &signature[5]));
    CHECK(secp384k1_ecdsa_verify(CTX, &signature[5], message, &pubkey) == 1);
    secp384k1_scalar_negate(&s, &s);
    secp384k1_ecdsa_signature_save(&signature[5], &r, &s);
    CHECK(!secp384k1_ecdsa_signature_normalize(CTX, NULL, &signature[5]));
    CHECK(secp384k1_ecdsa_verify(CTX, &signature[5], message, &pubkey) == 1);
    CHECK(memcmp(&signature[5], &signature[0], 96) == 0);

    CHECK(secp384k1_ecdsa_signature_serialize_der(CTX, sig, &siglen, &signature[0]) == 1);
    memset(&signature[0], 0, sizeof(signature[0]));
    CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &signature[0], sig, siglen) == 1);
    CHECK(secp384k1_ecdsa_verify(CTX, &signature[0], message, &pubkey) == 1);
    {
        unsigned char sig2[106];
        size_t siglen2 = siglen;
        CHECK(secp384k1_ecdsa_signature_serialize_der(CTX, sig2, &siglen2, &signature[0]) == 1);
        CHECK(siglen2 == siglen);
        CHECK(memcmp(sig2, sig, siglen) == 0);
        siglen2 = siglen - 1;
        CHECK(secp384k1_ecdsa_signature_serialize_der(CTX, sig2, &siglen2, &signature[0]) == 0);
        CHECK(siglen2 == siglen);
    }
    siglen = 106;
    CHECK(secp384k1_ecdsa_signature_serialize_der(CTX, sig, &siglen, &signature[0]) == 1);
    sig[testrand_int(siglen)] += 1 + testrand_int(255);
    CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &signature[0], sig, siglen) == 0 ||
          secp384k1_ecdsa_verify(CTX, &signature[0], message, &pubkey) == 0);
}

static void test_random_pubkeys(void) {
    secp384k1_ge elem;
    secp384k1_ge elem2;
    unsigned char in[97];
    int res;
    size_t len = testrand_bits(1) == 0 ? 97 : 49;
    if (len == 97) {
        in[0] = testrand_bits(1) ? 4 : (testrand_bits(1) ? 6 : 7);
    } else {
        in[0] = testrand_bits(1) ? 2 : 3;
    }
    if (testrand_bits(3) == 0) {
        in[0] = testrand_bits(8);
    }
    testrand384(&in[1]);
    if (len == 97) {
        testrand384(&in[49]);
    }
    res = (len == 49) ? secp384k1_ge_parse49(&elem, in) : secp384k1_ge_parse_with_hybrid97(&elem, in);
    if (res) {
        unsigned char out[97];
        unsigned char firstb;
        firstb = in[0];
        if (len == 49) {
            secp384k1_ge_serialize49(&elem, out);
        } else {
            secp384k1_ge_serialize97(&elem, out);
        }
        CHECK(memcmp(&in[1], &out[1], len-1) == 0);
        if ((in[0] != 6) && (in[0] != 7)) {
            CHECK(in[0] == out[0]);
        }
        secp384k1_ge_serialize97(&elem, in);
        CHECK(secp384k1_ge_parse97(&elem2, in));
        CHECK(secp384k1_ge_eq_var(&elem2, &elem));
        in[0] = testrand_bits(1) ? 6 : 7;
        CHECK(secp384k1_ge_parse97(&elem2, in) == 0);
        res = secp384k1_ge_parse_with_hybrid97(&elem2, in);
        if (firstb == 2 || firstb == 3) {
            if (in[0] == firstb + 4) {
                CHECK(res);
            } else {
                CHECK(!res);
            }
        }
        if (res) {
            CHECK(secp384k1_ge_eq_var(&elem, &elem2));
            secp384k1_ge_serialize97(&elem, out);
            CHECK(memcmp(&in[1], &out[1], 96) == 0);
        }
    }
}

static void run_pubkey_comparison(void) {
    unsigned char pk1_ser[49] = {
        0x02, 0x7e, 0x1d, 0xc0, 0x40, 0x0b, 0xbf, 0x06, 0x51, 0x0e, 0x7b, 0xbb, 0x7e, 0xd1, 0x59, 0xb9,
        0x29, 0x6f, 0x78, 0xb7, 0xb2, 0xcb, 0xac, 0x2a, 0xad, 0x6c, 0xb4, 0xb0, 0xbc, 0xae, 0xfc, 0x8e,
        0xf5, 0xcb, 0xd5, 0xe6, 0x47, 0xf1, 0x31, 0x5d, 0xef, 0xae, 0x98, 0x3e, 0xbe, 0xab, 0x80, 0x1e,
        0x5d
    };
    const unsigned char pk2_ser[49] = {
        0x02, 0xc8, 0x41, 0x7c, 0xe6, 0x97, 0x34, 0xff, 0xea, 0xe5, 0x4e, 0x38, 0x64, 0xf7, 0x4e, 0xa3,
        0x0d, 0x07, 0x69, 0x09, 0x5c, 0x7a, 0x86, 0x22, 0x2f, 0x97, 0x7f, 0xd1, 0x12, 0xbd, 0x36, 0x58,
        0xa0, 0x75, 0x43, 0xec, 0x66, 0xfd, 0x0b, 0xaa, 0x6b, 0xb1, 0x28, 0x57, 0xdd, 0x79, 0x2f, 0x12,
        0x8c
    };
    secp384k1_pubkey pk1;
    secp384k1_pubkey pk2;

    CHECK(secp384k1_ec_pubkey_parse(CTX, &pk1, pk1_ser, sizeof(pk1_ser)) == 1);
    CHECK(secp384k1_ec_pubkey_parse(CTX, &pk2, pk2_ser, sizeof(pk2_ser)) == 1);

    CHECK_ILLEGAL_VOID(CTX, CHECK(secp384k1_ec_pubkey_cmp(CTX, NULL, &pk2) < 0));
    CHECK_ILLEGAL_VOID(CTX, CHECK(secp384k1_ec_pubkey_cmp(CTX, &pk1, NULL) > 0));
    CHECK(secp384k1_ec_pubkey_cmp(CTX, &pk1, &pk2) < 0);
    CHECK(secp384k1_ec_pubkey_cmp(CTX, &pk2, &pk1) > 0);
    CHECK(secp384k1_ec_pubkey_cmp(CTX, &pk1, &pk1) == 0);
    CHECK(secp384k1_ec_pubkey_cmp(CTX, &pk2, &pk2) == 0);
    {
        secp384k1_pubkey pk_tmp;
        memset(&pk_tmp, 0, sizeof(pk_tmp));
        CHECK_ILLEGAL_VOID(CTX, CHECK(secp384k1_ec_pubkey_cmp(CTX, &pk_tmp, &pk2) < 0));
        {
            int32_t ecount = 0;
            secp384k1_context_set_illegal_callback(CTX, counting_callback_fn, &ecount);
            CHECK(secp384k1_ec_pubkey_cmp(CTX, &pk_tmp, &pk_tmp) == 0);
            CHECK(ecount == 2);
            secp384k1_context_set_illegal_callback(CTX, NULL, NULL);
        }
        CHECK_ILLEGAL_VOID(CTX, CHECK(secp384k1_ec_pubkey_cmp(CTX, &pk2, &pk_tmp) > 0));
    }

    pk1_ser[0] = 3;
    CHECK(secp384k1_ec_pubkey_parse(CTX, &pk2, pk1_ser, sizeof(pk1_ser)) == 1);
    CHECK(secp384k1_ec_pubkey_cmp(CTX, &pk1, &pk2) < 0);
    CHECK(secp384k1_ec_pubkey_cmp(CTX, &pk2, &pk1) > 0);
}

static void test_sort_helper(secp384k1_pubkey *pk, size_t *pk_order, size_t n_pk) {
    size_t i;
    const secp384k1_pubkey *pk_test[5];

    for (i = 0; i < n_pk; i++) {
        pk_test[i] = &pk[pk_order[i]];
    }
    CHECK(secp384k1_ec_pubkey_sort(CTX, pk_test, n_pk) == 1);
    for (i = 0; i < n_pk; i++) {
        CHECK(memcmp(pk_test[i], &pk[i], sizeof(*pk_test[i])) == 0);
    }
}

static void permute(size_t *arr, size_t n) {
    size_t i;
    for (i = n - 1; i >= 1; i--) {
        size_t tmp, j;
        j = testrand_int(i + 1);
        tmp = arr[i];
        arr[i] = arr[j];
        arr[j] = tmp;
    }
}

static void test_sort_api(void) {
    secp384k1_pubkey pks[2];
    const secp384k1_pubkey *pks_ptr[2];
    int i;

    pks_ptr[0] = &pks[0];
    pks_ptr[1] = &pks[1];

    testutil_random_pubkey_test(&pks[0]);
    testutil_random_pubkey_test(&pks[1]);

    CHECK(secp384k1_ec_pubkey_sort(CTX, pks_ptr, 2) == 1);
    for (i = 0; i < 2; i++) {
        const secp384k1_pubkey *original_ptr = pks_ptr[i];
        pks_ptr[i] = NULL;
        CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_sort(CTX, pks_ptr, 2));
        pks_ptr[i] = original_ptr;
    }
    CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_sort(CTX, NULL, 2));
    CHECK(secp384k1_ec_pubkey_sort(CTX, pks_ptr, 0) == 1);
    memset(&pks[0], 0, sizeof(pks[0]));
    CHECK_ILLEGAL_VOID(CTX, CHECK(secp384k1_ec_pubkey_sort(CTX, pks_ptr, 2) == 1));
    memset(&pks[1], 0, sizeof(pks[1]));
    {
        int32_t ecount = 0;
        secp384k1_context_set_illegal_callback(CTX, counting_callback_fn, &ecount);
        CHECK(secp384k1_ec_pubkey_sort(CTX, pks_ptr, 2) == 1);
        CHECK(ecount == 2);
        secp384k1_context_set_illegal_callback(CTX, NULL, NULL);
    }
}

static void test_sort(void) {
    secp384k1_pubkey pk[5];
    unsigned char pk_ser[5][49] = {
        {0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
        {0x02, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
        {0x02, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
        {0x03, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
        {0x03, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
    };
    int i;
    size_t pk_order[5] = { 0, 1, 2, 3, 4 };

    for (i = 0; i < 5; i++) {
        CHECK(secp384k1_ec_pubkey_parse(CTX, &pk[i], pk_ser[i], sizeof(pk_ser[i])));
    }

    permute(pk_order, 1);
    test_sort_helper(pk, pk_order, 1);
    permute(pk_order, 2);
    test_sort_helper(pk, pk_order, 2);
    permute(pk_order, 3);
    test_sort_helper(pk, pk_order, 3);
    for (i = 0; i < COUNT; i++) {
        permute(pk_order, 4);
        test_sort_helper(pk, pk_order, 4);
    }
    for (i = 0; i < COUNT; i++) {
        permute(pk_order, 5);
        test_sort_helper(pk, pk_order, 5);
    }
    for (i = 0; i < COUNT; i++) {
        int j;
        const secp384k1_pubkey *pk_ptr[5];
        for (j = 0; j < 5; j++) {
            testutil_random_pubkey_test(&pk[j]);
            pk_ptr[j] = &pk[j];
        }
        CHECK(secp384k1_ec_pubkey_sort(CTX, pk_ptr, 5) == 1);
        for (j = 1; j < 5; j++) {
            CHECK(secp384k1_ec_pubkey_sort_cmp(&pk_ptr[j - 1], &pk_ptr[j], CTX) <= 0);
        }
    }
}

static void test_sort_vectors(void) {
    enum { N_PUBKEYS = 6 };
    unsigned char pk_ser[N_PUBKEYS][49] = {
        {
          0x02, 0x20, 0x58, 0x80, 0x16, 0xeb, 0x10, 0x04, 0x5d, 0xd8, 0x58, 0x34,
          0xd6, 0x7d, 0x18, 0x7d, 0x6b, 0x97, 0x85, 0x8f, 0x38, 0xc5, 0x8c, 0x69,
          0x03, 0x20, 0xc4, 0xa6, 0x4e, 0x0c, 0x2f, 0x92, 0xee, 0xbd, 0x9f, 0x1b,
          0xd7, 0x4d, 0xe2, 0x56, 0xe8, 0x26, 0x88, 0x15, 0x90, 0x51, 0x59, 0x44,
          0x00
        },
        {
          0x02, 0xf0, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00
        },
        {
          0x03, 0xdf, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00
        },
        {
          0x02, 0x10, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00
        },
        {
          0x02, 0x20, 0x58, 0x80, 0x16, 0xeb, 0x10, 0x04, 0x5d, 0xd8, 0x58, 0x34,
          0xd6, 0x7d, 0x18, 0x7d, 0x6b, 0x97, 0x85, 0x8f, 0x38, 0xc5, 0x8c, 0x69,
          0x03, 0x20, 0xc4, 0xa6, 0x4e, 0x0c, 0x2f, 0x92, 0xee, 0xbd, 0x9f, 0x1b,
          0xd7, 0x4d, 0xe2, 0x56, 0xe8, 0x26, 0x88, 0x15, 0x90, 0x51, 0x59, 0x44,
          0x01
        },
        {
          0x02, 0x20, 0x58, 0x80, 0x16, 0xeb, 0x10, 0x04, 0x5d, 0xd8, 0x58, 0x34,
          0xd6, 0x7d, 0x18, 0x7d, 0x6b, 0x97, 0x85, 0x8f, 0x38, 0xc5, 0x8c, 0x69,
          0x03, 0x20, 0xc4, 0xa6, 0x4e, 0x0c, 0x2f, 0x92, 0xee, 0xbd, 0x9f, 0x1b,
          0xd7, 0x4d, 0xe2, 0x56, 0xe8, 0x26, 0x88, 0x15, 0x90, 0x51, 0x59, 0x44,
          0x00
        }
    };
    secp384k1_pubkey pubkeys[N_PUBKEYS];
    secp384k1_pubkey *sorted[N_PUBKEYS];
    const secp384k1_pubkey *pks_ptr[N_PUBKEYS];
    int i;

    sorted[0] = &pubkeys[3];
    sorted[1] = &pubkeys[0];
    sorted[2] = &pubkeys[0];
    sorted[3] = &pubkeys[4];
    sorted[4] = &pubkeys[1];
    sorted[5] = &pubkeys[2];

    for (i = 0; i < N_PUBKEYS; i++) {
        CHECK(secp384k1_ec_pubkey_parse(CTX, &pubkeys[i], pk_ser[i], sizeof(pk_ser[i])));
        pks_ptr[i] = &pubkeys[i];
    }
    CHECK(secp384k1_ec_pubkey_sort(CTX, pks_ptr, N_PUBKEYS) == 1);
    for (i = 0; i < N_PUBKEYS; i++) {
        CHECK(memcmp(pks_ptr[i], sorted[i], sizeof(secp384k1_pubkey)) == 0);
    }
}

static void run_pubkey_sort(void) {
    test_sort_api();
    test_sort();
    test_sort_vectors();
}

static void run_random_pubkeys(void) {
    int i;
    for (i = 0; i < 10*COUNT; i++) {
        test_random_pubkeys();
    }
}

static void run_ecdsa_end_to_end(void) {
    int i;
    for (i = 0; i < 64*COUNT; i++) {
        test_ecdsa_end_to_end();
    }
}

static int test_ecdsa_der_parse(const unsigned char *sig, size_t siglen, int certainly_der, int certainly_not_der) {
    static const unsigned char zeroes[48] = {0};

    int ret = 0;

    secp384k1_ecdsa_signature sig_der;
    unsigned char roundtrip_der[2048];
    unsigned char compact_der[96];
    size_t len_der = 2048;
    int parsed_der = 0, valid_der = 0, roundtrips_der = 0;

    secp384k1_ecdsa_signature sig_der_lax;
    unsigned char roundtrip_der_lax[2048];
    unsigned char compact_der_lax[96];
    size_t len_der_lax = 2048;
    int parsed_der_lax = 0, valid_der_lax = 0, roundtrips_der_lax = 0;

    parsed_der = secp384k1_ecdsa_signature_parse_der(CTX, &sig_der, sig, siglen);
    if (parsed_der) {
        ret |= (!secp384k1_ecdsa_signature_serialize_compact(CTX, compact_der, &sig_der)) << 0;
        valid_der = (memcmp(compact_der, zeroes, 48) != 0) && (memcmp(compact_der + 48, zeroes, 48) != 0);
    }
    if (valid_der) {
        ret |= (!secp384k1_ecdsa_signature_serialize_der(CTX, roundtrip_der, &len_der, &sig_der)) << 1;
        roundtrips_der = (len_der == siglen) && memcmp(roundtrip_der, sig, siglen) == 0;
    }

    parsed_der_lax = ecdsa_signature_parse_der_lax(CTX, &sig_der_lax, sig, siglen);
    if (parsed_der_lax) {
        ret |= (!secp384k1_ecdsa_signature_serialize_compact(CTX, compact_der_lax, &sig_der_lax)) << 10;
        valid_der_lax = (memcmp(compact_der_lax, zeroes, 48) != 0) && (memcmp(compact_der_lax + 48, zeroes, 48) != 0);
    }
    if (valid_der_lax) {
        ret |= (!secp384k1_ecdsa_signature_serialize_der(CTX, roundtrip_der_lax, &len_der_lax, &sig_der_lax)) << 11;
        roundtrips_der_lax = (len_der_lax == siglen) && memcmp(roundtrip_der_lax, sig, siglen) == 0;
    }

    if (certainly_der) {
        ret |= (!parsed_der) << 2;
    }
    if (certainly_not_der) {
        ret |= (parsed_der) << 17;
    }
    if (valid_der) {
        ret |= (!roundtrips_der) << 3;
    }

    if (valid_der) {
        ret |= (!roundtrips_der_lax) << 12;
        ret |= (len_der != len_der_lax) << 13;
        ret |= ((len_der != len_der_lax) || (memcmp(roundtrip_der_lax, roundtrip_der, len_der) != 0)) << 14;
    }
    ret |= (roundtrips_der != roundtrips_der_lax) << 15;
    if (parsed_der) {
        ret |= (!parsed_der_lax) << 16;
    }

    return ret;
}

static void assign_big_endian(unsigned char *ptr, size_t ptrlen, uint32_t val) {
    size_t i;
    for (i = 0; i < ptrlen; i++) {
        int shift = ptrlen - 1 - i;
        if (shift >= 4) {
            ptr[i] = 0;
        } else {
            ptr[i] = (val >> shift) & 0xFF;
        }
    }
}

static void damage_array(unsigned char *sig, size_t *len) {
    int pos;
    int action = testrand_bits(3);
    if (action < 1 && *len > 3) {
        pos = testrand_int(*len);
        memmove(sig + pos, sig + pos + 1, *len - pos - 1);
        (*len)--;
        return;
    } else if (action < 2 && *len < 2048) {
        pos = testrand_int(1 + *len);
        memmove(sig + pos + 1, sig + pos, *len - pos);
        sig[pos] = testrand_bits(8);
        (*len)++;
        return;
    } else if (action < 4) {
        sig[testrand_int(*len)] += 1 + testrand_int(255);
        return;
    } else {
        sig[testrand_int(*len)] ^= 1 << testrand_bits(3);
        return;
    }
}

static void random_ber_signature(unsigned char *sig, size_t *len, int* certainly_der, int* certainly_not_der) {
    int der;
    int nlow[2], nlen[2], nlenlen[2], nhbit[2], nhbyte[2], nzlen[2];
    size_t tlen, elen, glen;
    int indet;
    int n;

    *len = 0;
    der = testrand_bits(2) == 0;
    *certainly_der = der;
    *certainly_not_der = 0;
    indet = der ? 0 : testrand_int(10) == 0;

    for (n = 0; n < 2; n++) {
        nlow[n] = der ? 1 : (testrand_bits(3) != 0);
        nlen[n] = nlow[n] ? (int)testrand_int(49) : 48 + (int)(testrand_int(200) * testrand_bits(3) / 8);
        CHECK(nlen[n] <= 248);
        nhbit[n] = (nlow[n] == 0 && nlen[n] == 48) ? 1 : (nlen[n] == 0 ? 0 : (int)testrand_bits(1));
        nhbyte[n] = nlen[n] == 0 ? 0 : (nhbit[n] ? 128 + (int)testrand_bits(7) : 1 + (int)testrand_int(127));
        nzlen[n] = der ? ((nlen[n] == 0 || nhbit[n]) ? 1 : 0) : (nlow[n] ? (int)testrand_int(3) : (int)(testrand_int(320 - nlen[n]) * testrand_bits(3) / 8));
        if (nzlen[n] > ((nlen[n] == 0 || nhbit[n]) ? 1 : 0)) {
            *certainly_not_der = 1;
        }
        CHECK(nlen[n] + nzlen[n] <= 320);
        nlenlen[n] = nlen[n] + nzlen[n] < 128 ? 0 : (nlen[n] + nzlen[n] < 256 ? 1 : 2);
        if (!der) {
            int add = testrand_int(127 - nlenlen[n]) * testrand_bits(4) * testrand_bits(4) / 256;
            nlenlen[n] += add;
            if (add != 0) {
                *certainly_not_der = 1;
            }
        }
        CHECK(nlen[n] + nzlen[n] + nlenlen[n] <= 447);
    }

    tlen = 2 + nlenlen[0] + nlen[0] + nzlen[0] + 2 + nlenlen[1] + nlen[1] + nzlen[1];
    CHECK(tlen <= 898);

    elen = (der || indet) ? 0 : testrand_int(980 - tlen) * testrand_bits(3) / 8;
    if (elen != 0) {
        *certainly_not_der = 1;
    }
    tlen += elen;
    CHECK(tlen <= 980);

    glen = der ? 0 : testrand_int(990 - tlen) * testrand_bits(3) / 8;
    if (glen != 0) {
        *certainly_not_der = 1;
    }
    CHECK(tlen + glen <= 990);

    sig[(*len)++] = 0x30;
    if (indet) {
        sig[(*len)++] = 0x80;
        *certainly_not_der = 1;
    } else {
        int tlenlen = tlen < 128 ? 0 : (tlen < 256 ? 1 : 2);
        if (!der) {
            int add = testrand_int(127 - tlenlen) * testrand_bits(4) * testrand_bits(4) / 256;
            tlenlen += add;
            if (add != 0) {
                *certainly_not_der = 1;
            }
        }
        if (tlenlen == 0) {
            sig[(*len)++] = tlen;
        } else {
            sig[(*len)++] = 128 + tlenlen;
            assign_big_endian(sig + *len, tlenlen, tlen);
            *len += tlenlen;
        }
        tlen += tlenlen;
    }
    tlen += 2;
    CHECK(tlen + glen <= 1119);

    for (n = 0; n < 2; n++) {
        sig[(*len)++] = 0x02;
        if (nlenlen[n] == 0) {
            sig[(*len)++] = nlen[n] + nzlen[n];
        } else {
            sig[(*len)++] = 128 + nlenlen[n];
            assign_big_endian(sig + *len, nlenlen[n], nlen[n] + nzlen[n]);
            *len += nlenlen[n];
        }
        while (nzlen[n] > 0) {
            sig[(*len)++] = 0x00;
            nzlen[n]--;
        }
        if (nlen[n] == 48 && !nlow[n]) {
            int i;
            for (i = 0; i < 24; i++) {
                sig[(*len)++] = 0xFF;
            }
            nlen[n] -= 24;
        }
        if (nlen[n] > 0) {
            sig[(*len)++] = nhbyte[n];
            nlen[n]--;
        }
        testrand_bytes_test(sig + *len, nlen[n]);
        *len += nlen[n];
        nlen[n] = 0;
    }

    testrand_bytes_test(sig + *len, elen);
    *len += elen;

    if (indet) {
        sig[(*len)++] = 0;
        sig[(*len)++] = 0;
        tlen += 2;
    }
    CHECK(tlen + glen <= 1121);

    testrand_bytes_test(sig + *len, glen);
    *len += glen;
    tlen += glen;
    CHECK(tlen <= 1121);
    CHECK(tlen == *len);
}

static void run_ecdsa_der_parse(void) {
    int i, j;
    for (i = 0; i < 200 * COUNT; i++) {
        unsigned char buffer[2048];
        size_t buflen = 0;
        int certainly_der = 0;
        int certainly_not_der = 0;
        random_ber_signature(buffer, &buflen, &certainly_der, &certainly_not_der);
        CHECK(buflen <= 2048);
        for (j = 0; j < 16; j++) {
            int ret = 0;
            if (j > 0) {
                damage_array(buffer, &buflen);
                certainly_der = 0;
                certainly_not_der = 0;
            }
            ret = test_ecdsa_der_parse(buffer, buflen, certainly_der, certainly_not_der);
            if (ret != 0) {
                size_t k;
                fprintf(stderr, "Failure %x on ", ret);
                for (k = 0; k < buflen; k++) {
                    fprintf(stderr, "%02x ", buffer[k]);
                }
                fprintf(stderr, "\n");
            }
            CHECK(ret == 0);
        }
    }
}

static size_t der_long_form_body(unsigned char *buf) {
    size_t len = 0;
    size_t i;
    buf[len++] = 0x02;
    buf[len++] = 0x7A;
    for (i = 0; i < 0x7A; i++) {
        buf[len++] = 0x01;
    }
    buf[len++] = 0x02;
    buf[len++] = 0x02;
    buf[len++] = 0x01;
    buf[len++] = 0x23;
    CHECK(len == 128);
    return len;
}

static size_t der_padded_integer(unsigned char *buf) {
    size_t len = 0;
    size_t i;
    buf[len++] = 0x02;
    buf[len++] = 0x31;
    buf[len++] = 0x00;
    buf[len++] = 0x80;
    for (i = 0; i < 47; i++) {
        buf[len++] = 0x01;
    }
    CHECK(len == 51);
    return len;
}

static void der_long_form_check(const secp384k1_ecdsa_signature *sig) {
    static const unsigned char zeroes[94] = {0};
    unsigned char compact[96];
    CHECK(secp384k1_ecdsa_signature_serialize_compact(CTX, compact, sig) == 1);
    CHECK(memcmp(compact, zeroes, 94) == 0);
    CHECK(compact[94] == 0x01);
    CHECK(compact[95] == 0x23);
}

static void run_ecdsa_der_parse_long_form(void) {
    unsigned char buf[256];
    secp384k1_ecdsa_signature sig;
    size_t len;
    size_t i;

    len = 0;
    buf[len++] = 0x30;
    buf[len++] = 0x81;
    buf[len++] = 0x80;
    len += der_long_form_body(buf + len);
    CHECK(len == 131);
    CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, buf, len) == 1);
    der_long_form_check(&sig);

    len = 0;
    buf[len++] = 0x30;
    buf[len++] = 0x81;
    buf[len++] = 0x87;
    buf[len++] = 0x02;
    buf[len++] = 0x81;
    buf[len++] = 0x80;
    for (i = 0; i < 0x80; i++) {
        buf[len++] = 0x01;
    }
    buf[len++] = 0x02;
    buf[len++] = 0x02;
    buf[len++] = 0x01;
    buf[len++] = 0x23;
    CHECK(len == 138);
    CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, buf, len) == 1);
    der_long_form_check(&sig);

    /* Lengths below 128 (2 * 51 = 102 = 0x66) must use the short form. */
    len = 0;
    buf[len++] = 0x30;
    buf[len++] = 0x81;
    buf[len++] = 0x66;
    len += der_padded_integer(buf + len);
    len += der_padded_integer(buf + len);
    CHECK(len == 105);
    CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, buf, len) == 0);
    memmove(buf + 1, buf + 2, len - 2);
    len--;
    CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, buf, len) == 1);

    len = 0;
    buf[len++] = 0x30;
    buf[len++] = 0x82;
    buf[len++] = 0x00;
    buf[len++] = 0x80;
    len += der_long_form_body(buf + len);
    CHECK(len == 132);
    CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, buf, len) == 0);
}

static void run_ecdsa_edge_cases(void) {
    int t;
    secp384k1_ecdsa_signature sig;

    {
        secp384k1_ge key;
        secp384k1_scalar msg;
        secp384k1_scalar sr, ss;
        secp384k1_scalar_set_int(&ss, 1);
        secp384k1_scalar_negate(&ss, &ss);
        secp384k1_scalar_inverse(&ss, &ss);
        secp384k1_scalar_set_int(&sr, 1);
        secp384k1_ecmult_gen_ge(&CTX->ecmult_gen_ctx, &key, &sr);
        msg = ss;
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key, &msg) == 0);
    }

    /* Verify signature with r of zero fails. */
    {
        const unsigned char pubkey_mods_zero[49] = {
            0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x04
        };
        secp384k1_ge key;
        secp384k1_scalar msg;
        secp384k1_scalar sr, ss;
        secp384k1_scalar_set_int(&ss, 1);
        secp384k1_scalar_set_int(&msg, 0);
        secp384k1_scalar_set_int(&sr, 0);
        CHECK(secp384k1_ge_parse49(&key, pubkey_mods_zero));
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key, &msg) == 0);
    }

    /* Verify signature with s of zero fails. */
    {
        const unsigned char pubkey[49] = {
            0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x04
        };
        secp384k1_ge key;
        secp384k1_scalar msg;
        secp384k1_scalar sr, ss;
        secp384k1_scalar_set_int(&ss, 0);
        secp384k1_scalar_set_int(&msg, 0);
        secp384k1_scalar_set_int(&sr, 1);
        CHECK(secp384k1_ge_parse49(&key, pubkey));
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key, &msg) == 0);
    }

    /* Verify signature with message 0 passes (for both x0 and x0 + n). */
    {
        const unsigned char pubkey[49] = {
            0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x04
        };
        const unsigned char pubkey2[49] = {
            0x02, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xfe, 0x86, 0xe7, 0x34, 0x71, 0x8d, 0x05, 0x7d,
            0x60, 0x8e, 0x67, 0x11, 0x61, 0x94, 0x96, 0xb4,
            0x99, 0x3b, 0x7d, 0xdd, 0xc7, 0x1b, 0x3d, 0x14,
            0x6b
        };
        secp384k1_ge key;
        secp384k1_ge key2;
        secp384k1_scalar msg;
        secp384k1_scalar sr, ss;
        secp384k1_scalar_set_int(&ss, 4);
        secp384k1_scalar_set_int(&msg, 0);
        secp384k1_scalar_set_int(&sr, 4);
        CHECK(secp384k1_ge_parse49(&key, pubkey));
        CHECK(secp384k1_ge_parse49(&key2, pubkey2));
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key, &msg) == 1);
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key2, &msg) == 1);
        secp384k1_scalar_negate(&ss, &ss);
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key, &msg) == 1);
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key2, &msg) == 1);
        secp384k1_scalar_set_int(&ss, 5);
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key, &msg) == 0);
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key2, &msg) == 0);
    }

    /* Verify signature with message 1 passes (both sr and sr + n < p). */
    {
        const unsigned char pubkey[49] = {
            0x03, 0x1d, 0x78, 0x60, 0x99, 0x41, 0x51, 0xe8,
            0x41, 0xad, 0x54, 0x05, 0xe4, 0x72, 0x14, 0xe6,
            0x94, 0x63, 0xa0, 0xd7, 0x3e, 0xd7, 0x73, 0x6e,
            0x0b, 0x84, 0xd6, 0x39, 0x44, 0x52, 0x47, 0xca,
            0xb2, 0xa7, 0x95, 0xe9, 0x44, 0xa8, 0xb6, 0xb1,
            0x36, 0xf7, 0x12, 0xcf, 0x18, 0xd8, 0xa6, 0xae,
            0x17
        };
        const unsigned char pubkey2[49] = {
            0x02, 0x6a, 0x64, 0xe4, 0x6a, 0x15, 0x45, 0xa1,
            0xe4, 0xe6, 0x90, 0x96, 0xdd, 0x47, 0x67, 0x03,
            0x86, 0x13, 0x0d, 0x54, 0xc3, 0xde, 0x27, 0xdf,
            0x0d, 0xce, 0x84, 0x80, 0xcd, 0xb3, 0x92, 0xf6,
            0x05, 0xa4, 0x7b, 0xea, 0x0c, 0xf4, 0x2e, 0x88,
            0xe9, 0xfc, 0xdb, 0xfa, 0xe1, 0x6b, 0x9a, 0x10,
            0x08
        };
        const unsigned char csr[48] = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            0x79, 0x18, 0xcb, 0x8e, 0x72, 0xfa, 0x82, 0x9f,
            0x71, 0x98, 0xee, 0x9e, 0x6b, 0x69, 0x4b, 0x66,
            0xc4, 0x82, 0x22, 0x38, 0xe3, 0x3e, 0x83, 0xe3
        };
        secp384k1_ge key;
        secp384k1_ge key2;
        secp384k1_scalar msg;
        secp384k1_scalar sr, ss;
        secp384k1_scalar_set_int(&ss, 1);
        secp384k1_scalar_set_int(&msg, 1);
        secp384k1_scalar_set_b48(&sr, csr, NULL);
        CHECK(secp384k1_ge_parse49(&key, pubkey));
        CHECK(secp384k1_ge_parse49(&key2, pubkey2));
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key, &msg) == 1);
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key2, &msg) == 1);
        secp384k1_scalar_negate(&ss, &ss);
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key, &msg) == 1);
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key2, &msg) == 1);
        secp384k1_scalar_set_int(&ss, 2);
        secp384k1_scalar_inverse_var(&ss, &ss);
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key, &msg) == 0);
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key2, &msg) == 0);
    }

    /* Verify signature with message -1 passes. */
    {
        const unsigned char pubkey[49] = {
            0x02, 0x10, 0xd3, 0x8f, 0xde, 0x5d, 0xe6, 0xc7,
            0x9e, 0x28, 0xaf, 0x8d, 0x67, 0xba, 0x3c, 0xf1,
            0x35, 0x1f, 0x93, 0x0c, 0x4d, 0x47, 0x89, 0x78,
            0xab, 0xb9, 0x62, 0x90, 0x55, 0x82, 0x17, 0xf8,
            0x81, 0x1e, 0xf4, 0x6d, 0x20, 0x0f, 0x14, 0x1f,
            0x61, 0x06, 0x48, 0xf2, 0xb5, 0xee, 0x4b, 0x19,
            0xbf
        };
        const unsigned char csr[48] = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            0x79, 0x18, 0xcb, 0x8e, 0x72, 0xfa, 0x82, 0x9f,
            0x71, 0x98, 0xee, 0x9e, 0x6b, 0x69, 0x4b, 0x66,
            0xc4, 0x82, 0x22, 0x38, 0xe3, 0x3e, 0x83, 0xe4
        };
        secp384k1_ge key;
        secp384k1_scalar msg;
        secp384k1_scalar sr, ss;
        secp384k1_scalar_set_int(&ss, 1);
        secp384k1_scalar_set_int(&msg, 1);
        secp384k1_scalar_negate(&msg, &msg);
        secp384k1_scalar_set_b48(&sr, csr, NULL);
        CHECK(secp384k1_ge_parse49(&key, pubkey));
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key, &msg) == 1);
        secp384k1_scalar_negate(&ss, &ss);
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key, &msg) == 1);
        secp384k1_scalar_set_int(&ss, 3);
        secp384k1_scalar_inverse_var(&ss, &ss);
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key, &msg) == 0);
    }

    /* Verify signature where r + n overflows p fails. */
    {
        const unsigned char csr[48] = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            0x79, 0x18, 0xcb, 0x8e, 0x72, 0xfa, 0x82, 0x9f,
            0x71, 0x98, 0xee, 0x9e, 0x6b, 0x69, 0x4b, 0x66,
            0xc4, 0x82, 0x22, 0x38, 0xe3, 0x3e, 0x83, 0xe8
        };
        const unsigned char pubkey[49] = {
            0x03, 0x99, 0x4e, 0x48, 0xc5, 0x49, 0xdb, 0xec,
            0xba, 0x2b, 0x5e, 0xc8, 0x5d, 0x4c, 0xf5, 0x9e,
            0xe8, 0x85, 0x6e, 0x75, 0xb0, 0x4a, 0xe3, 0xf7,
            0x71, 0x15, 0x78, 0xe0, 0xa2, 0x69, 0xeb, 0x69,
            0xff, 0x84, 0x49, 0x10, 0x72, 0x89, 0x81, 0x38,
            0x86, 0x00, 0xb0, 0xea, 0x69, 0xdd, 0x9b, 0x33,
            0x4a
        };
        secp384k1_ge key;
        secp384k1_scalar msg;
        secp384k1_scalar sr, ss;
        secp384k1_scalar_set_int(&ss, 1);
        secp384k1_scalar_set_int(&msg, 0);
        secp384k1_scalar_set_b48(&sr, csr, NULL);
        CHECK(secp384k1_ge_parse49(&key, pubkey));
        CHECK(secp384k1_ecdsa_sig_verify(&sr, &ss, &key, &msg) == 0);
    }

    /* Signature where s would be zero. */
    {
        secp384k1_pubkey pubkey;
        size_t siglen;
        unsigned char signature[104];
        static const unsigned char nonce[48] = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
        };
        static const unsigned char nonce2[48] = {
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
            0x86, 0xe7, 0x34, 0x71, 0x8d, 0x05, 0x7d, 0x60,
            0x8e, 0x67, 0x11, 0x61, 0x94, 0x96, 0xb4, 0x99,
            0x3b, 0x7d, 0xdd, 0xc7, 0x1b, 0x3d, 0x14, 0x66
        };
        const unsigned char key[48] = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
        };
        unsigned char msg[48] = {
            0x58, 0x4e, 0x1d, 0xf9, 0x06, 0x2c, 0x28, 0x07,
            0x5b, 0x0e, 0x62, 0x1c, 0x21, 0xa8, 0x59, 0x96,
            0xd5, 0x97, 0x88, 0xdf, 0xe8, 0xfe, 0x38, 0x4f,
            0x12, 0xb9, 0x50, 0xff, 0xd0, 0x49, 0xd3, 0x9b,
            0xa6, 0xf0, 0xdc, 0x6d, 0x95, 0x4b, 0xe3, 0xd4,
            0x98, 0xc3, 0x41, 0x8d, 0xbf, 0x1b, 0x60, 0xb0
        };
        CHECK(secp384k1_ecdsa_sign(CTX, &sig, msg, key, precomputed_nonce_function, nonce) == 0);
        CHECK(secp384k1_ecdsa_sign(CTX, &sig, msg, key, precomputed_nonce_function, nonce2) == 0);
        msg[47]++;
        CHECK(secp384k1_ecdsa_sign(CTX, &sig, msg, key, precomputed_nonce_function, nonce) == 1);
        CHECK_ILLEGAL(CTX, secp384k1_ecdsa_sign(CTX, NULL, msg, key, precomputed_nonce_function, nonce2));
        CHECK_ILLEGAL(CTX, secp384k1_ecdsa_sign(CTX, &sig, NULL, key, precomputed_nonce_function, nonce2));
        CHECK_ILLEGAL(CTX, secp384k1_ecdsa_sign(CTX, &sig, msg, NULL, precomputed_nonce_function, nonce2));
        CHECK(secp384k1_ecdsa_sign(CTX, &sig, msg, key, precomputed_nonce_function, nonce2) == 1);
        CHECK(secp384k1_ec_pubkey_create(CTX, &pubkey, key) == 1);
        CHECK_ILLEGAL(CTX, secp384k1_ecdsa_verify(CTX, NULL, msg, &pubkey));
        CHECK_ILLEGAL(CTX, secp384k1_ecdsa_verify(CTX, &sig, NULL, &pubkey));
        CHECK_ILLEGAL(CTX, secp384k1_ecdsa_verify(CTX, &sig, msg, NULL));
        CHECK(secp384k1_ecdsa_verify(CTX, &sig, msg, &pubkey) == 1);
        CHECK_ILLEGAL(CTX, secp384k1_ec_pubkey_create(CTX, &pubkey, NULL));
        CHECK_ILLEGAL(CTX, secp384k1_ecdsa_verify(CTX, &sig, msg, &pubkey));
        siglen = 104;
        CHECK_ILLEGAL(CTX, secp384k1_ecdsa_signature_serialize_der(CTX, NULL, &siglen, &sig));
        CHECK_ILLEGAL(CTX, secp384k1_ecdsa_signature_serialize_der(CTX, signature, NULL, &sig));
        CHECK_ILLEGAL(CTX, secp384k1_ecdsa_signature_serialize_der(CTX, signature, &siglen, NULL));
        CHECK(secp384k1_ecdsa_signature_serialize_der(CTX, signature, &siglen, &sig) == 1);
        CHECK_ILLEGAL(CTX, secp384k1_ecdsa_signature_parse_der(CTX, NULL, signature, siglen));
        CHECK_ILLEGAL(CTX, secp384k1_ecdsa_signature_parse_der(CTX, &sig, NULL, siglen));
        CHECK(secp384k1_ecdsa_signature_parse_der(CTX, &sig, signature, siglen) == 1);
        siglen = 10;
        CHECK(secp384k1_ecdsa_signature_serialize_der(CTX, signature, &siglen, &sig) == 0);
        CHECK_ILLEGAL(CTX, secp384k1_ecdsa_signature_normalize(CTX, NULL, NULL));
        CHECK_ILLEGAL(CTX, secp384k1_ecdsa_signature_serialize_compact(CTX, NULL, &sig));
        CHECK_ILLEGAL(CTX, secp384k1_ecdsa_signature_serialize_compact(CTX, signature, NULL));
        CHECK(secp384k1_ecdsa_signature_serialize_compact(CTX, signature, &sig) == 1);
        CHECK_ILLEGAL(CTX, secp384k1_ecdsa_signature_parse_compact(CTX, NULL, signature));
        CHECK_ILLEGAL(CTX, secp384k1_ecdsa_signature_parse_compact(CTX, &sig, NULL));
        CHECK(secp384k1_ecdsa_signature_parse_compact(CTX, &sig, signature) == 1);
        memset(signature, 255, 96);
        CHECK(secp384k1_ecdsa_signature_parse_compact(CTX, &sig, signature) == 0);
        /* Only R overflows */
        memcpy(signature, secp384k1_group_order_bytes, 48);
        memset(signature + 48, 0, 48);
        signature[95] = 1;
        CHECK(secp384k1_ecdsa_signature_parse_compact(CTX, &sig, signature) == 0);
        /* Only S overflows */
        memset(signature, 0, 48);
        signature[47] = 1;
        memcpy(signature + 48, secp384k1_group_order_bytes, 48);
        CHECK(secp384k1_ecdsa_signature_parse_compact(CTX, &sig, signature) == 0);
    }

    /* Nonce function corner cases. */
    for (t = 0; t < 2; t++) {
        static const unsigned char zero[48] = {0x00};
        int i;
        unsigned char key[48];
        unsigned char msg[48];
        secp384k1_ecdsa_signature sig2;
        secp384k1_scalar sr[512], ss;
        const unsigned char *extra;
        extra = t == 0 ? NULL : zero;
        memset(msg, 0, 48);
        msg[47] = 1;
        memset(key, 0xFF, 48);
        CHECK(secp384k1_ecdsa_sign(CTX, &sig, msg, key, NULL, extra) == 0);
        CHECK(is_empty_signature(&sig));
        memset(key, 0, 48);
        CHECK(secp384k1_ecdsa_sign(CTX, &sig, msg, key, NULL, extra) == 0);
        CHECK(is_empty_signature(&sig));
        key[47] = 1;
        CHECK(secp384k1_ecdsa_sign(CTX, &sig, msg, key, nonce_function_test_fail, extra) == 0);
        CHECK(is_empty_signature(&sig));
        CHECK(secp384k1_ecdsa_sign(CTX, &sig, msg, key, nonce_function_test_retry, extra) == 1);
        CHECK(!is_empty_signature(&sig));
        CHECK(secp384k1_ecdsa_sign(CTX, &sig2, msg, key, nonce_function_rfc6979, extra) == 1);
        CHECK(!is_empty_signature(&sig2));
        CHECK(memcmp(&sig, &sig2, sizeof(sig)) == 0);
        CHECK(secp384k1_ecdsa_sign(CTX, &sig2, msg, key, NULL, extra) == 1);
        CHECK(!is_empty_signature(&sig2));
        CHECK(memcmp(&sig, &sig2, sizeof(sig)) == 0);
        for(i = 0; i < 256; i++) {
            int j;
            msg[0] = i;
            CHECK(secp384k1_ecdsa_sign(CTX, &sig2, msg, key, NULL, extra) == 1);
            CHECK(!is_empty_signature(&sig2));
            secp384k1_ecdsa_signature_load(CTX, &sr[i], &ss, &sig2);
            for (j = 0; j < i; j++) {
                CHECK(!secp384k1_scalar_eq(&sr[i], &sr[j]));
            }
        }
        msg[0] = 0;
        msg[47] = 2;
        for(i = 256; i < 512; i++) {
            int j;
            key[0] = i - 256;
            CHECK(secp384k1_ecdsa_sign(CTX, &sig2, msg, key, NULL, extra) == 1);
            CHECK(!is_empty_signature(&sig2));
            secp384k1_ecdsa_signature_load(CTX, &sr[i], &ss, &sig2);
            for (j = 0; j < i; j++) {
                CHECK(!secp384k1_scalar_eq(&sr[i], &sr[j]));
            }
        }
        key[0] = 0;
    }

    {
        const unsigned char zeros[48] = {0};
        unsigned char nonce[48];
        unsigned char nonce2[48];
        unsigned char nonce3[48];
        unsigned char nonce4[48];
        SECP384K1_CHECKMEM_UNDEFINE(nonce, 48);
        SECP384K1_CHECKMEM_UNDEFINE(nonce2, 48);
        SECP384K1_CHECKMEM_UNDEFINE(nonce3, 48);
        SECP384K1_CHECKMEM_UNDEFINE(nonce4, 48);
        CHECK(nonce_function_rfc6979(nonce, zeros, zeros, NULL, NULL, 0) == 1);
        SECP384K1_CHECKMEM_CHECK(nonce, 48);
        CHECK(nonce_function_rfc6979(nonce2, zeros, zeros, zeros, NULL, 0) == 1);
        SECP384K1_CHECKMEM_CHECK(nonce2, 48);
        CHECK(nonce_function_rfc6979(nonce3, zeros, zeros, NULL, (void *)zeros, 0) == 1);
        SECP384K1_CHECKMEM_CHECK(nonce3, 48);
        CHECK(nonce_function_rfc6979(nonce4, zeros, zeros, zeros, (void *)zeros, 0) == 1);
        SECP384K1_CHECKMEM_CHECK(nonce4, 48);
        CHECK(memcmp(nonce, nonce2, 48) != 0);
        CHECK(memcmp(nonce, nonce3, 48) != 0);
        CHECK(memcmp(nonce, nonce4, 48) != 0);
        CHECK(memcmp(nonce2, nonce3, 48) != 0);
        CHECK(memcmp(nonce2, nonce4, 48) != 0);
        CHECK(memcmp(nonce3, nonce4, 48) != 0);
    }

    {
        unsigned char privkey[400];
        const unsigned char *seckey = secp384k1_group_order_bytes;
        size_t outlen = 400;
        CHECK(!ec_privkey_export_der(CTX, privkey, &outlen, seckey, 0));
        outlen = 400;
        CHECK(!ec_privkey_export_der(CTX, privkey, &outlen, seckey, 1));
    }
}

DEFINE_SHA384_TRANSFORM_PROBE(sha384_ecdsa)
static void ecdsa_ctx_sha384(void) {
    secp384k1_context *ctx = secp384k1_context_clone(CTX);
    secp384k1_ecdsa_signature out_default, out_custom;
    unsigned char sk[48] = {1}, msg48[48] = {1};

    CHECK(secp384k1_ecdsa_sign(ctx, &out_default, msg48, sk, NULL, NULL));
    CHECK(!sha384_ecdsa_called);

    ctx->hash_ctx.fn_sha384_compression = sha384_ecdsa;
    CHECK(secp384k1_ecdsa_sign(ctx, &out_custom, msg48, sk, NULL, NULL));
    CHECK(sha384_ecdsa_called);
    CHECK(memcmp(out_default.data, out_custom.data, 96) != 0);

    secp384k1_context_destroy(ctx);
}

static void test_ecdsa_wycheproof(void) {
#include "wycheproof/ecdsa_secp384k1_sha384_bitcoin_test.h"
    int t;
    const secp384k1_hash_ctx *hash_ctx = &CTX->hash_ctx;
    for (t = 0; t < SECP384K1_ECDSA_WYCHEPROOF_NUMBER_TESTVECTORS; t++) {
        secp384k1_ecdsa_signature signature;
        secp384k1_sha384 hasher;
        secp384k1_pubkey pubkey;
        const unsigned char *msg, *sig, *pk;
        unsigned char out[48] = {0};
        int actual_verify = 0;

        memset(&pubkey, 0, sizeof(pubkey));
        pk = &wycheproof_ecdsa_public_keys[testvectors[t].pk_offset];
        CHECK(secp384k1_ec_pubkey_parse(CTX, &pubkey, pk, 97) == 1);

        secp384k1_sha384_initialize(&hasher);
        msg = &wycheproof_ecdsa_messages[testvectors[t].msg_offset];
        secp384k1_sha384_write(hash_ctx, &hasher, msg, testvectors[t].msg_len);
        secp384k1_sha384_finalize(hash_ctx, &hasher, out);

        sig = &wycheproof_ecdsa_signatures[testvectors[t].sig_offset];
        if (secp384k1_ecdsa_signature_parse_der(CTX, &signature, sig, testvectors[t].sig_len) == 1) {
            actual_verify = secp384k1_ecdsa_verify(CTX, (const secp384k1_ecdsa_signature *)&signature, out, &pubkey);
        }
        CHECK(testvectors[t].expected_verify == actual_verify);
    }
}

static void run_ecdsa_wycheproof(void) {
    test_ecdsa_wycheproof();
}

#ifdef ENABLE_MODULE_ECDH
# include "modules/ecdh/tests_impl.h"
#endif

#ifdef ENABLE_MODULE_RECOVERY
# include "modules/recovery/tests_impl.h"
#endif

#ifdef ENABLE_MODULE_EXTRAKEYS
# include "modules/extrakeys/tests_impl.h"
#endif

#ifdef ENABLE_MODULE_SCHNORRSIG
# include "modules/schnorrsig/tests_impl.h"
#endif

#ifdef ENABLE_MODULE_MUSIG
# include "modules/musig/tests_impl.h"
#endif

#ifdef ENABLE_MODULE_ELLSWIFT
# include "modules/ellswift/tests_impl.h"
#endif

#ifdef ENABLE_MODULE_SILENTPAYMENTS
# include "modules/silentpayments/tests_impl.h"
#endif

static void run_secp384k1_memczero_test(void) {
    unsigned char buf1[6] = {1, 2, 3, 4, 5, 6};
    unsigned char buf2[sizeof(buf1)];

    /* secp384k1_memczero(..., ..., 0) is a noop. */
    memcpy(buf2, buf1, sizeof(buf1));
    secp384k1_memczero(buf1, sizeof(buf1), 0);
    CHECK(memcmp(buf1, buf2, sizeof(buf1)) == 0);

    /* secp384k1_memczero(..., ..., 1) zeros the buffer. */
    memset(buf2, 0, sizeof(buf2));
    secp384k1_memczero(buf1, sizeof(buf1) , 1);
    CHECK(memcmp(buf1, buf2, sizeof(buf1)) == 0);
}


static void run_secp384k1_is_zero_array_test(void) {
    unsigned char buf1[3] = {0, 1};
    unsigned char buf2[3] = {1, 0};

    CHECK(secp384k1_is_zero_array(buf1, 0) == 1);
    CHECK(secp384k1_is_zero_array(buf1, 1) == 1);
    CHECK(secp384k1_is_zero_array(buf1, 2) == 0);
    CHECK(secp384k1_is_zero_array(buf2, 1) == 0);
    CHECK(secp384k1_is_zero_array(buf2, 2) == 0);
}

static void run_secp384k1_byteorder_tests(void) {
    {
        const uint32_t x = 0xFF03AB45;
        const unsigned char x_be[4] = {0xFF, 0x03, 0xAB, 0x45};
        unsigned char buf[4];
        uint32_t x_;

        secp384k1_write_be32(buf, x);
        CHECK(memcmp(buf, x_be, sizeof(buf)) == 0);

        x_ = secp384k1_read_be32(buf);
        CHECK(x == x_);
    }

    {
        const uint64_t x = ((uint64_t)0xCAFE0123UL << 32) | 0xBEEF4567UL;
        const unsigned char x_be[8] = {0xCA, 0xFE, 0x01, 0x23, 0xBE, 0xEF, 0x45, 0x67};
        unsigned char buf[8];
        uint64_t x_;

        secp384k1_write_be64(buf, x);
        CHECK(memcmp(buf, x_be, sizeof(buf)) == 0);

        x_ = secp384k1_read_be64(buf);
        CHECK(x == x_);
    }
}

static void int_cmov_test(void) {
    int r = INT_MAX;
    int a = 0;

    secp384k1_int_cmov(&r, &a, 0);
    CHECK(r == INT_MAX);

    r = 0; a = INT_MAX;
    secp384k1_int_cmov(&r, &a, 1);
    CHECK(r == INT_MAX);

    a = 0;
    secp384k1_int_cmov(&r, &a, 1);
    CHECK(r == 0);

    a = 1;
    secp384k1_int_cmov(&r, &a, 1);
    CHECK(r == 1);

    r = 1; a = 0;
    secp384k1_int_cmov(&r, &a, 0);
    CHECK(r == 1);

}

static void fe_cmov_test(void) {
    static const secp384k1_fe zero = SECP384K1_FE_CONST(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    static const secp384k1_fe one = SECP384K1_FE_CONST(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1);
    static const secp384k1_fe max = SECP384K1_FE_CONST(
        0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL,
        0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL,
        0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL
    );
    secp384k1_fe r = max;
    secp384k1_fe a = zero;

    secp384k1_fe_cmov(&r, &a, 0);
    CHECK(fe_identical(&r, &max));

    r = zero; a = max;
    secp384k1_fe_cmov(&r, &a, 1);
    CHECK(fe_identical(&r, &max));

    a = zero;
    secp384k1_fe_cmov(&r, &a, 1);
    CHECK(fe_identical(&r, &zero));

    a = one;
    secp384k1_fe_cmov(&r, &a, 1);
    CHECK(fe_identical(&r, &one));

    r = one; a = zero;
    secp384k1_fe_cmov(&r, &a, 0);
    CHECK(fe_identical(&r, &one));
}

static void fe_storage_cmov_test(void) {
    static const secp384k1_fe_storage zero = SECP384K1_FE_STORAGE_CONST(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    static const secp384k1_fe_storage one = SECP384K1_FE_STORAGE_CONST(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1);
    static const secp384k1_fe_storage max = SECP384K1_FE_STORAGE_CONST(
        0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL,
        0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL,
        0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL
    );
    secp384k1_fe_storage r = max;
    secp384k1_fe_storage a = zero;

    secp384k1_fe_storage_cmov(&r, &a, 0);
    CHECK(memcmp(&r, &max, sizeof(r)) == 0);

    r = zero; a = max;
    secp384k1_fe_storage_cmov(&r, &a, 1);
    CHECK(memcmp(&r, &max, sizeof(r)) == 0);

    a = zero;
    secp384k1_fe_storage_cmov(&r, &a, 1);
    CHECK(memcmp(&r, &zero, sizeof(r)) == 0);

    a = one;
    secp384k1_fe_storage_cmov(&r, &a, 1);
    CHECK(memcmp(&r, &one, sizeof(r)) == 0);

    r = one; a = zero;
    secp384k1_fe_storage_cmov(&r, &a, 0);
    CHECK(memcmp(&r, &one, sizeof(r)) == 0);
}

static void scalar_cmov_test(void) {
    static const secp384k1_scalar max = SECP384K1_SCALAR_CONST(
        0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL,
        0xffffffffUL, 0xfffffffeUL, 0x86e73471UL, 0x8d057d60UL,
        0x8e671161UL, 0x9496b499UL, 0x3b7dddc7UL, 0x1b3d1466UL
    );
    secp384k1_scalar r = max;
    secp384k1_scalar a = secp384k1_scalar_zero;

    secp384k1_scalar_cmov(&r, &a, 0);
    CHECK(memcmp(&r, &max, sizeof(r)) == 0);

    r = secp384k1_scalar_zero; a = max;
    secp384k1_scalar_cmov(&r, &a, 1);
    CHECK(memcmp(&r, &max, sizeof(r)) == 0);

    a = secp384k1_scalar_zero;
    secp384k1_scalar_cmov(&r, &a, 1);
    CHECK(memcmp(&r, &secp384k1_scalar_zero, sizeof(r)) == 0);

    a = secp384k1_scalar_one;
    secp384k1_scalar_cmov(&r, &a, 1);
    CHECK(memcmp(&r, &secp384k1_scalar_one, sizeof(r)) == 0);

    r = secp384k1_scalar_one; a = secp384k1_scalar_zero;
    secp384k1_scalar_cmov(&r, &a, 0);
    CHECK(memcmp(&r, &secp384k1_scalar_one, sizeof(r)) == 0);
}

static void ge_storage_cmov_test(void) {
    static const secp384k1_ge_storage zero = SECP384K1_GE_STORAGE_CONST(
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    );
    static const secp384k1_ge_storage one = SECP384K1_GE_STORAGE_CONST(
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    );
    static const secp384k1_ge_storage max = SECP384K1_GE_STORAGE_CONST(
        0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL,
        0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL,
        0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL,
        0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL,
        0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL,
        0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL
    );
    secp384k1_ge_storage r = max;
    secp384k1_ge_storage a = zero;

    secp384k1_ge_storage_cmov(&r, &a, 0);
    CHECK(memcmp(&r, &max, sizeof(r)) == 0);

    r = zero; a = max;
    secp384k1_ge_storage_cmov(&r, &a, 1);
    CHECK(memcmp(&r, &max, sizeof(r)) == 0);

    a = zero;
    secp384k1_ge_storage_cmov(&r, &a, 1);
    CHECK(memcmp(&r, &zero, sizeof(r)) == 0);

    a = one;
    secp384k1_ge_storage_cmov(&r, &a, 1);
    CHECK(memcmp(&r, &one, sizeof(r)) == 0);

    r = one; a = zero;
    secp384k1_ge_storage_cmov(&r, &a, 0);
    CHECK(memcmp(&r, &one, sizeof(r)) == 0);
}

static void run_cmov_tests(void) {
    int_cmov_test();
    fe_cmov_test();
    fe_storage_cmov_test();
    scalar_cmov_test();
    ge_storage_cmov_test();
}

/* --------------------------------------------------------- */
/* Test Registry                                             */
/* --------------------------------------------------------- */

static const struct tf_test_entry tests_no_rng[] = {
    CASE(xoshiro256pp_tests),
};
static const struct tf_test_module registry_modules_no_rng = MAKE_TEST_MODULE(no_rng);

static const struct tf_test_entry tests_general[] = {
    CASE(selftest_tests),
    CASE(all_proper_context_tests),
    CASE(all_static_context_tests),
    CASE(deprecated_context_flags_test),
    CASE(scratch_tests),
    CASE(invalid_scratch_space_tests),
    CASE(plug_sha384_compression_tests),
    CASE(sha384_compression_smoke_test_tests),
    CASE(sha384_multi_block_compression_tests),
};

static const struct tf_test_entry tests_integer[] = {
#ifdef SECP384K1_WIDEMUL_INT128
    CASE(int128_tests),
#endif
    CASE(ctz_tests),
    CASE(modinv_tests),
    CASE(inverse_tests),
};

static const struct tf_test_entry tests_hash[] = {
    CASE(sha384_known_output_tests),
    CASE(sha384_counter_tests),
    CASE(hmac_sha384_tests),
    CASE(rfc6979_hmac_sha384_tests),
    CASE(tagged_sha384_tests),
    CASE(sha384_initialize_midstate_tests),
};

static const struct tf_test_entry tests_scalar[] = {
    CASE(scalar_tests),
};

static const struct tf_test_entry tests_field[] = {
    CASE(field_half),
    CASE(field_misc),
    CASE(fe_equal_magnitude_boundaries),
    CASE(field_convert),
    CASE(field_be48_overflow),
    CASE(fe_mul),
    CASE(sqr),
    CASE(sqrt),
};

static const struct tf_test_entry tests_group[] = {
    CASE(ge),
    CASE(gej),
    CASE(group_decompress),
};

static const struct tf_test_entry tests_ecmult[] = {
    CASE(ecmult_pre_g),
    CASE(wnaf),
    CASE(point_times_order),
    CASE(ecmult_near_split_bound),
    CASE(ecmult_chain),
    CASE(ecmult_constants),
    CASE(ecmult_gen_ge),
    CASE(ecmult_gen_blind),
    CASE(ecmult_const_tests),
    CASE(ecmult_multi_tests),
    CASE(ec_combine),
};

static const struct tf_test_entry tests_ec[] = {
    CASE(endomorphism_tests),
    CASE(ec_pubkey_parse_test),
    CASE(eckey_edge_case_test),
    CASE(eckey_negate_test),
};

static const struct tf_test_entry tests_ecdsa[] = {
    CASE(ec_illegal_argument_tests),
    CASE(pubkey_comparison),
    CASE(pubkey_sort),
    CASE(random_pubkeys),
    CASE(ecdsa_der_parse),
    CASE(ecdsa_der_parse_long_form),
    CASE(ecdsa_sign_verify),
    CASE(ecdsa_end_to_end),
    CASE(ecdsa_edge_cases),
    CASE(ecdsa_wycheproof),
    CASE1(ecdsa_ctx_sha384),
};

static const struct tf_test_entry tests_utils[] = {
    CASE(hsort_tests),
    CASE(secp384k1_memczero_test),
    CASE(secp384k1_is_zero_array_test),
    CASE(secp384k1_byteorder_tests),
    CASE(cmov_tests),
};

static const struct tf_test_module registry_modules[] = {
    MAKE_TEST_MODULE(general),
    MAKE_TEST_MODULE(integer),
    MAKE_TEST_MODULE(hash),
    MAKE_TEST_MODULE(scalar),
    MAKE_TEST_MODULE(field),
    MAKE_TEST_MODULE(group),
    MAKE_TEST_MODULE(ecmult),
    MAKE_TEST_MODULE(ec),
#ifdef ENABLE_MODULE_ECDH
    MAKE_TEST_MODULE(ecdh),
#endif
    MAKE_TEST_MODULE(ecdsa),
#ifdef ENABLE_MODULE_RECOVERY
    MAKE_TEST_MODULE(recovery),
#endif
#ifdef ENABLE_MODULE_EXTRAKEYS
    MAKE_TEST_MODULE(extrakeys),
#endif
#ifdef ENABLE_MODULE_SCHNORRSIG
    MAKE_TEST_MODULE(schnorrsig),
#endif
#ifdef ENABLE_MODULE_MUSIG
    MAKE_TEST_MODULE(musig),
#endif
#ifdef ENABLE_MODULE_ELLSWIFT
    MAKE_TEST_MODULE(ellswift),
#endif
#ifdef ENABLE_MODULE_SILENTPAYMENTS
    MAKE_TEST_MODULE(silentpayments),
#endif
    MAKE_TEST_MODULE(utils),
};

static int setup(void) {
    CTX = secp384k1_context_create(SECP384K1_CONTEXT_NONE);
    if (testrand_bits(4)) {
        unsigned char rand48[48];
        testrand384(rand48);
        CHECK(secp384k1_context_randomize(CTX, rand48));
    }
    STATIC_CTX = malloc(sizeof(*secp384k1_context_static));
    CHECK(STATIC_CTX != NULL);
    memcpy(STATIC_CTX, secp384k1_context_static, sizeof(secp384k1_context));
    CHECK(!secp384k1_context_is_proper(STATIC_CTX));
    return 0;
}

static int teardown(void) {
    free(STATIC_CTX);
    secp384k1_context_destroy(CTX);
    return 0;
}

int main(int argc, char **argv) {
    struct tf_framework tf = {0};
    tf.registry_modules = registry_modules;
    tf.num_modules = ARRAY_SIZE(registry_modules);
    tf.registry_no_rng = &registry_modules_no_rng;

    /* Add context creation/destruction functions */
    tf.fn_setup = setup;
    tf.fn_teardown = teardown;

    /* Init and run framework */
    if (tf_init(&tf, argc, argv) != 0) return EXIT_FAILURE;
    return tf_run(&tf);
}

#if defined(__GNUC__)
# pragma GCC diagnostic pop
#endif
