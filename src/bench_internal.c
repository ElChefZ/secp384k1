/***********************************************************************
 * Copyright (c) 2014-2015 Pieter Wuille                               *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/
#include <stdio.h>
#include <stdlib.h>

#include "secp384k1.c"
#include "../include/secp384k1.h"

#include "assumptions.h"
#include "util.h"
#include "hash_impl.h"
#include "field_impl.h"
#include "group_impl.h"
#include "scalar_impl.h"
#include "ecmult_impl.h"
#include "bench.h"

static void help(const char *executable_path, int default_iters) {
    printf("Benchmarks various internal routines.\n");
    printf("\n");
    printf("The default number of iterations for each benchmark is %d. This can be\n", default_iters);
    printf("customized using the SECP384K1_BENCH_ITERS environment variable.\n");
    printf("\n");
    printf("Usage: %s [args]\n", executable_path);
    printf("By default, all benchmarks will be run.\n");
    printf("args:\n");
    printf("    help       : display this help and exit\n");
    printf("    scalar     : all scalar operations (add, half, inverse, mul, negate, split)\n");
    printf("    field      : all field operations (half, inverse, issquare, mul, normalize, sqr, sqrt)\n");
    printf("    group      : all group operations (add, double, to_affine)\n");
    printf("    ecmult     : all point multiplication operations (ecmult_wnaf) \n");
    printf("    hash       : all hash algorithms (hmac, rng6979, sha384)\n");
    printf("    context    : all context object operations (context_create)\n");
    printf("\n");
}

typedef struct {
    const secp384k1_context* ctx;
    secp384k1_scalar scalar[2];
    secp384k1_fe fe[4];
    secp384k1_ge ge[2];
    secp384k1_gej gej[2];
    unsigned char data[96];
    int wnaf[384];
} bench_inv;

static void bench_setup(void* arg) {
    bench_inv *data = (bench_inv*)arg;

    static const unsigned char init[4][48] = {
        /* Initializer for scalar[0], fe[0], first half of data, the X coordinate of ge[0],
           and the (implied affine) X coordinate of gej[0]. */
        {
            0xe6, 0x06, 0x88, 0xe0, 0xa0, 0x19, 0x0d, 0xc9,
            0x75, 0x74, 0x5e, 0xf2, 0x64, 0xb7, 0x98, 0x55,
            0x68, 0xf9, 0x00, 0x81, 0x0a, 0x76, 0x30, 0x2a,
            0x78, 0x12, 0xfd, 0x35, 0x98, 0xdc, 0xc4, 0x36,
            0x94, 0x59, 0xf9, 0xe7, 0x38, 0x20, 0x30, 0xd6,
            0xa0, 0xd7, 0x1d, 0xa7, 0x18, 0x52, 0xcb, 0x4a
        },
        /* Initializer for scalar[1], fe[1], second half of data, the X coordinate of ge[1],
           and the (implied affine) X coordinate of gej[1]. */
        {
            0xf5, 0x3e, 0x84, 0x6d, 0xae, 0x26, 0x54, 0x8f,
            0x4b, 0xcc, 0xd3, 0x48, 0xe5, 0x66, 0xa2, 0x7f,
            0xe2, 0x62, 0x51, 0xf8, 0xc6, 0x44, 0x67, 0x40,
            0x3c, 0x85, 0xcb, 0xc5, 0x12, 0x9c, 0x93, 0xc3,
            0x72, 0x4d, 0xa5, 0xc6, 0x4f, 0xf9, 0x52, 0xd1,
            0x27, 0xc6, 0xe5, 0x96, 0x16, 0xe8, 0x0c, 0x54
        },
        /* Initializer for fe[2] and the Z coordinate of gej[0]. */
        {
            0xb5, 0xfd, 0xcc, 0x9b, 0xb2, 0x34, 0x8d, 0xab,
            0xf2, 0x6e, 0xd6, 0x16, 0x04, 0xf0, 0x2f, 0x4b,
            0xb9, 0xfa, 0xc0, 0xb6, 0x84, 0x81, 0x82, 0xfb,
            0xd3, 0x6f, 0x1a, 0xb4, 0xa8, 0x84, 0x40, 0x11,
            0x82, 0x7c, 0x0f, 0xd4, 0x25, 0xc0, 0xde, 0xe7,
            0x39, 0xfc, 0x1c, 0x37, 0x5f, 0x01, 0xd5, 0x02
        },
        /* Initializer for fe[3] and the Z coordinate of gej[1]. */
        {
            0xb8, 0xa2, 0x37, 0xbd, 0x6a, 0xbc, 0xe1, 0x88,
            0x89, 0x32, 0x1e, 0x94, 0xd1, 0xb4, 0x37, 0x59,
            0xd0, 0x11, 0x7c, 0xb6, 0x9c, 0xff, 0xb2, 0x2f,
            0x4f, 0xe3, 0xaa, 0xf5, 0x1f, 0x67, 0x54, 0xc0,
            0x1b, 0x1f, 0x9b, 0xd6, 0x77, 0x76, 0x11, 0xb2,
            0x0d, 0x84, 0x63, 0x49, 0xf3, 0x37, 0xf0, 0xb8
        }
    };

    /* Customize context if needed */
    data->ctx = secp384k1_context_static;

    secp384k1_scalar_set_b48(&data->scalar[0], init[0], NULL);
    secp384k1_scalar_set_b48(&data->scalar[1], init[1], NULL);
    secp384k1_fe_set_b48_limit(&data->fe[0], init[0]);
    secp384k1_fe_set_b48_limit(&data->fe[1], init[1]);
    secp384k1_fe_set_b48_limit(&data->fe[2], init[2]);
    secp384k1_fe_set_b48_limit(&data->fe[3], init[3]);
    CHECK(secp384k1_ge_set_xo_var(&data->ge[0], &data->fe[0], 0));
    CHECK(secp384k1_ge_set_xo_var(&data->ge[1], &data->fe[1], 1));
    secp384k1_gej_set_ge(&data->gej[0], &data->ge[0]);
    secp384k1_gej_rescale(&data->gej[0], &data->fe[2]);
    secp384k1_gej_set_ge(&data->gej[1], &data->ge[1]);
    secp384k1_gej_rescale(&data->gej[1], &data->fe[3]);
    memcpy(data->data, init[0], 48);
    memcpy(data->data + 48, init[1], 48);
}

static void bench_scalar_add(void* arg, int iters) {
    int i, j = 0;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        j += secp384k1_scalar_add(&data->scalar[0], &data->scalar[0], &data->scalar[1]);
    }
    CHECK(j <= iters);
}

static void bench_scalar_negate(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp384k1_scalar_negate(&data->scalar[0], &data->scalar[0]);
    }
}

static void bench_scalar_half(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;
    secp384k1_scalar s = data->scalar[0];

    for (i = 0; i < iters; i++) {
        secp384k1_scalar_half(&s, &s);
    }

    data->scalar[0] = s;
}

static void bench_scalar_mul(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp384k1_scalar_mul(&data->scalar[0], &data->scalar[0], &data->scalar[1]);
    }
}

static void bench_scalar_split(void* arg, int iters) {
    int i, j = 0;
    bench_inv *data = (bench_inv*)arg;
    secp384k1_scalar tmp;

    for (i = 0; i < iters; i++) {
        secp384k1_scalar_split_lambda(&tmp, &data->scalar[1], &data->scalar[0]);
        j += secp384k1_scalar_add(&data->scalar[0], &tmp, &data->scalar[1]);
    }
    CHECK(j <= iters);
}

static void bench_scalar_inverse(void* arg, int iters) {
    int i, j = 0;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp384k1_scalar_inverse(&data->scalar[0], &data->scalar[0]);
        j += secp384k1_scalar_add(&data->scalar[0], &data->scalar[0], &data->scalar[1]);
    }
    CHECK(j <= iters);
}

static void bench_scalar_inverse_var(void* arg, int iters) {
    int i, j = 0;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp384k1_scalar_inverse_var(&data->scalar[0], &data->scalar[0]);
        j += secp384k1_scalar_add(&data->scalar[0], &data->scalar[0], &data->scalar[1]);
    }
    CHECK(j <= iters);
}

static void bench_field_half(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp384k1_fe_half(&data->fe[0]);
    }
}

static void bench_field_normalize(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp384k1_fe_normalize(&data->fe[0]);
    }
}

static void bench_field_normalize_var(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    /* Note that this benchmark measures the optimistic path. The worst-case path with the final
       reduction is very unlikely to be needed, so this is representative of the common case. */
    for (i = 0; i < iters; i++) {
        secp384k1_fe_normalize_var(&data->fe[0]);
    }
}

static void bench_field_normalize_weak(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp384k1_fe_normalize_weak(&data->fe[0]);
    }
}

static void bench_field_mul(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp384k1_fe_mul(&data->fe[0], &data->fe[0], &data->fe[1]);
    }
}

static void bench_field_sqr(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp384k1_fe_sqr(&data->fe[0], &data->fe[0]);
    }
}

static void bench_field_inverse(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp384k1_fe_inv(&data->fe[0], &data->fe[0]);
        secp384k1_fe_add(&data->fe[0], &data->fe[1]);
    }
}

static void bench_field_inverse_var(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp384k1_fe_inv_var(&data->fe[0], &data->fe[0]);
        secp384k1_fe_add(&data->fe[0], &data->fe[1]);
    }
}

static void bench_field_sqrt(void* arg, int iters) {
    int i, j = 0;
    bench_inv *data = (bench_inv*)arg;
    secp384k1_fe t;

    for (i = 0; i < iters; i++) {
        t = data->fe[0];
        j += secp384k1_fe_sqrt(&data->fe[0], &t);
        secp384k1_fe_add(&data->fe[0], &data->fe[1]);
    }
    CHECK(j <= iters);
}

static void bench_field_is_square_var(void* arg, int iters) {
    int i, j = 0;
    bench_inv *data = (bench_inv*)arg;
    secp384k1_fe t = data->fe[0];

    for (i = 0; i < iters; i++) {
        j += secp384k1_fe_is_square_var(&t);
        secp384k1_fe_add(&t, &data->fe[1]);
        secp384k1_fe_normalize_var(&t);
    }
    CHECK(j <= iters);
}

static void bench_group_double_var(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp384k1_gej_double_var(&data->gej[0], &data->gej[0], NULL);
    }
}

static void bench_group_add_var(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp384k1_gej_add_var(&data->gej[0], &data->gej[0], &data->gej[1], NULL);
    }
}

static void bench_group_add_affine(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp384k1_gej_add_ge(&data->gej[0], &data->gej[0], &data->ge[1]);
    }
}

static void bench_group_add_affine_var(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp384k1_gej_add_ge_var(&data->gej[0], &data->gej[0], &data->ge[1], NULL);
    }
}

static void bench_group_add_zinv_var(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp384k1_gej_add_zinv_var(&data->gej[0], &data->gej[0], &data->ge[1], &data->gej[0].y);
    }
}

static void bench_group_to_affine_var(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; ++i) {
        secp384k1_ge_set_gej_var(&data->ge[1], &data->gej[0]);
        /* Use the output affine X/Y coordinates to vary the input X/Y/Z coordinates.
           Note that the resulting coordinates will generally not correspond to a point
           on the curve, but this is not a problem for the code being benchmarked here.
           Adding and normalizing have less overhead than EC operations (which could
           guarantee the point remains on the curve). */
        secp384k1_fe_add(&data->gej[0].x, &data->ge[1].y);
        secp384k1_fe_add(&data->gej[0].y, &data->fe[2]);
        secp384k1_fe_add(&data->gej[0].z, &data->ge[1].x);
        secp384k1_fe_normalize_var(&data->gej[0].x);
        secp384k1_fe_normalize_var(&data->gej[0].y);
        secp384k1_fe_normalize_var(&data->gej[0].z);
    }
}

static void bench_ecmult_wnaf(void* arg, int iters) {
    int i, bits = 0, overflow = 0;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        bits += secp384k1_ecmult_wnaf(data->wnaf, 384, &data->scalar[0], WINDOW_A);
        overflow += secp384k1_scalar_add(&data->scalar[0], &data->scalar[0], &data->scalar[1]);
    }
    CHECK(overflow >= 0);
    CHECK(bits <= 384*iters);
}

static void bench_sha384(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;
    secp384k1_sha384 sha;
    const secp384k1_hash_ctx *hash_ctx = &data->ctx->hash_ctx;

    for (i = 0; i < iters; i++) {
        secp384k1_sha384_initialize(&sha);
        secp384k1_sha384_write(hash_ctx, &sha, data->data, 48);
        secp384k1_sha384_finalize(hash_ctx, &sha, data->data);
    }
}

static void bench_hmac_sha384(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;
    secp384k1_hmac_sha384 hmac;
    const secp384k1_hash_ctx *hash_ctx = &data->ctx->hash_ctx;

    for (i = 0; i < iters; i++) {
        secp384k1_hmac_sha384_initialize(hash_ctx, &hmac, data->data, 48);
        secp384k1_hmac_sha384_write(hash_ctx, &hmac, data->data, 48);
        secp384k1_hmac_sha384_finalize(hash_ctx, &hmac, data->data);
    }
}

static void bench_rfc6979_hmac_sha384(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;
    secp384k1_rfc6979_hmac_sha384 rng;
    const secp384k1_hash_ctx *hash_ctx = &data->ctx->hash_ctx;

    for (i = 0; i < iters; i++) {
        secp384k1_rfc6979_hmac_sha384_initialize(hash_ctx, &rng, data->data, 96);
        secp384k1_rfc6979_hmac_sha384_generate(hash_ctx, &rng, data->data, 48);
    }
}

static void bench_context(void* arg, int iters) {
    int i;
    (void)arg;
    for (i = 0; i < iters; i++) {
        secp384k1_context_destroy(secp384k1_context_create(SECP384K1_CONTEXT_NONE));
    }
}

int main(int argc, char **argv) {
    bench_inv data;
    int d = argc == 1; /* default */
    int default_iters = 20000;
    int iters = get_iters(default_iters);
    if (iters == 0) {
        help(argv[0], default_iters);
        return EXIT_FAILURE;
    }

    if (argc > 1) {
        if (have_flag(argc, argv, "-h")
           || have_flag(argc, argv, "--help")
           || have_flag(argc, argv, "help")) {
            help(argv[0], default_iters);
            return EXIT_SUCCESS;
        }
    }

    print_output_table_header_row();

    if (d || have_flag(argc, argv, "scalar") || have_flag(argc, argv, "half")) run_benchmark("scalar_half", bench_scalar_half, bench_setup, NULL, &data, 10, iters*100);
    if (d || have_flag(argc, argv, "scalar") || have_flag(argc, argv, "add")) run_benchmark("scalar_add", bench_scalar_add, bench_setup, NULL, &data, 10, iters*100);
    if (d || have_flag(argc, argv, "scalar") || have_flag(argc, argv, "negate")) run_benchmark("scalar_negate", bench_scalar_negate, bench_setup, NULL, &data, 10, iters*100);
    if (d || have_flag(argc, argv, "scalar") || have_flag(argc, argv, "mul")) run_benchmark("scalar_mul", bench_scalar_mul, bench_setup, NULL, &data, 10, iters*10);
    if (d || have_flag(argc, argv, "scalar") || have_flag(argc, argv, "split")) run_benchmark("scalar_split", bench_scalar_split, bench_setup, NULL, &data, 10, iters);
    if (d || have_flag(argc, argv, "scalar") || have_flag(argc, argv, "inverse")) run_benchmark("scalar_inverse", bench_scalar_inverse, bench_setup, NULL, &data, 10, iters);
    if (d || have_flag(argc, argv, "scalar") || have_flag(argc, argv, "inverse")) run_benchmark("scalar_inverse_var", bench_scalar_inverse_var, bench_setup, NULL, &data, 10, iters);

    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "half")) run_benchmark("field_half", bench_field_half, bench_setup, NULL, &data, 10, iters*100);
    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "normalize")) run_benchmark("field_normalize", bench_field_normalize, bench_setup, NULL, &data, 10, iters*100);
    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "normalize")) run_benchmark("field_normalize_var", bench_field_normalize_var, bench_setup, NULL, &data, 10, iters*100);
    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "normalize")) run_benchmark("field_normalize_weak", bench_field_normalize_weak, bench_setup, NULL, &data, 10, iters*100);
    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "sqr")) run_benchmark("field_sqr", bench_field_sqr, bench_setup, NULL, &data, 10, iters*10);
    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "mul")) run_benchmark("field_mul", bench_field_mul, bench_setup, NULL, &data, 10, iters*10);
    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "inverse")) run_benchmark("field_inverse", bench_field_inverse, bench_setup, NULL, &data, 10, iters);
    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "inverse")) run_benchmark("field_inverse_var", bench_field_inverse_var, bench_setup, NULL, &data, 10, iters);
    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "issquare")) run_benchmark("field_is_square_var", bench_field_is_square_var, bench_setup, NULL, &data, 10, iters);
    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "sqrt")) run_benchmark("field_sqrt", bench_field_sqrt, bench_setup, NULL, &data, 10, iters);

    if (d || have_flag(argc, argv, "group") || have_flag(argc, argv, "double")) run_benchmark("group_double_var", bench_group_double_var, bench_setup, NULL, &data, 10, iters*10);
    if (d || have_flag(argc, argv, "group") || have_flag(argc, argv, "add")) run_benchmark("group_add_var", bench_group_add_var, bench_setup, NULL, &data, 10, iters*10);
    if (d || have_flag(argc, argv, "group") || have_flag(argc, argv, "add")) run_benchmark("group_add_affine", bench_group_add_affine, bench_setup, NULL, &data, 10, iters*10);
    if (d || have_flag(argc, argv, "group") || have_flag(argc, argv, "add")) run_benchmark("group_add_affine_var", bench_group_add_affine_var, bench_setup, NULL, &data, 10, iters*10);
    if (d || have_flag(argc, argv, "group") || have_flag(argc, argv, "add")) run_benchmark("group_add_zinv_var", bench_group_add_zinv_var, bench_setup, NULL, &data, 10, iters*10);
    if (d || have_flag(argc, argv, "group") || have_flag(argc, argv, "to_affine")) run_benchmark("group_to_affine_var", bench_group_to_affine_var, bench_setup, NULL, &data, 10, iters);

    if (d || have_flag(argc, argv, "ecmult") || have_flag(argc, argv, "wnaf")) run_benchmark("ecmult_wnaf", bench_ecmult_wnaf, bench_setup, NULL, &data, 10, iters);

    if (d || have_flag(argc, argv, "hash") || have_flag(argc, argv, "sha384")) run_benchmark("hash_sha384", bench_sha384, bench_setup, NULL, &data, 10, iters);
    if (d || have_flag(argc, argv, "hash") || have_flag(argc, argv, "hmac")) run_benchmark("hash_hmac_sha384", bench_hmac_sha384, bench_setup, NULL, &data, 10, iters);
    if (d || have_flag(argc, argv, "hash") || have_flag(argc, argv, "rng6979")) run_benchmark("hash_rfc6979_hmac_sha384", bench_rfc6979_hmac_sha384, bench_setup, NULL, &data, 10, iters);

    if (d || have_flag(argc, argv, "context")) run_benchmark("context_create", bench_context, bench_setup, NULL, &data, 10, iters);

    return EXIT_SUCCESS;
}
