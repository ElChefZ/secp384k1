/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_ELLSWIFT_BENCH_H
#define SECP384K1_MODULE_ELLSWIFT_BENCH_H

#include "../../../include/secp384k1_ellswift.h"

typedef struct {
    secp384k1_context *ctx;
    secp384k1_pubkey point[256];
    unsigned char rnd96[96];
} bench_ellswift_data;

static void bench_ellswift_setup(void *arg) {
    int i;
    bench_ellswift_data *data = (bench_ellswift_data*)arg;
    static const unsigned char init[96] = {
        0x78, 0x1f, 0xb7, 0xd4, 0x67, 0x7f, 0x08, 0x68,
        0xdb, 0xe3, 0x1d, 0x7f, 0x1b, 0xb0, 0xf6, 0x9e,
        0x0a, 0x64, 0xca, 0x32, 0x9e, 0xc6, 0x20, 0x79,
        0x03, 0xf3, 0xd0, 0x46, 0x7a, 0x0f, 0xd2, 0x21,
        0xb0, 0x2c, 0x46, 0xd8, 0xba, 0xca, 0x26, 0x4f,
        0x8f, 0x8c, 0xd4, 0xdd, 0x2d, 0x04, 0xbe, 0x30,
        0x48, 0x51, 0x1e, 0xd4, 0x16, 0xfd, 0x42, 0x85,
        0x62, 0xc9, 0x02, 0xf9, 0x89, 0x84, 0xff, 0xdc,
        0x19, 0x4a, 0x73, 0x2b, 0x55, 0x8e, 0xc1, 0x07,
        0x34, 0x9b, 0xe2, 0x60, 0xad, 0x11, 0x5c, 0x90,
        0x6e, 0x23, 0xd9, 0x41, 0x88, 0xf5, 0x0b, 0x77,
        0xbc, 0x38, 0xa2, 0x5d, 0x14, 0x7e, 0xe9, 0x2c
    };
    memcpy(data->rnd96, init, 96);
    for (i = 0; i < 256; ++i) {
        int j;
        CHECK(secp384k1_ellswift_decode(data->ctx, &data->point[i], data->rnd96));
        for (j = 0; j < 96; ++j) {
            data->rnd96[j] += 1;
        }
    }
    CHECK(secp384k1_ellswift_encode(data->ctx, data->rnd96, &data->point[255], init + 24));
}

static void bench_ellswift_encode(void *arg, int iters) {
    int i;
    bench_ellswift_data *data = (bench_ellswift_data*)arg;

    for (i = 0; i < iters; i++) {
        CHECK(secp384k1_ellswift_encode(data->ctx, data->rnd96, &data->point[i & 255], data->rnd96 + 24));
    }
}

static void bench_ellswift_create(void *arg, int iters) {
    int i;
    bench_ellswift_data *data = (bench_ellswift_data*)arg;

    for (i = 0; i < iters; i++) {
        unsigned char buf[96];
        CHECK(secp384k1_ellswift_create(data->ctx, buf, data->rnd96, data->rnd96 + 48));
        memcpy(data->rnd96, buf, 96);
    }
}

static void bench_ellswift_decode(void *arg, int iters) {
    int i;
    secp384k1_pubkey out;
    size_t len;
    bench_ellswift_data *data = (bench_ellswift_data*)arg;

    for (i = 0; i < iters; i++) {
        CHECK(secp384k1_ellswift_decode(data->ctx, &out, data->rnd96) == 1);
        len = 49;
        CHECK(secp384k1_ec_pubkey_serialize(data->ctx, data->rnd96 + (i % 48), &len, &out, SECP384K1_EC_COMPRESSED));
    }
}

static void bench_ellswift_xdh(void *arg, int iters) {
    int i;
    bench_ellswift_data *data = (bench_ellswift_data*)arg;

    for (i = 0; i < iters; i++) {
        int party = i & 1;
        CHECK(secp384k1_ellswift_xdh(data->ctx,
                                     data->rnd96 + (i % 49),
                                     data->rnd96,
                                     data->rnd96,
                                     data->rnd96 + ((i + 24) % 49),
                                     party,
                                     secp384k1_ellswift_xdh_hash_function_bip324,
                                     NULL) == 1);
    }
}

void run_ellswift_bench(int iters, int argc, char **argv) {
    bench_ellswift_data data;
    int d = argc == 1;

    /* create a context with signing capabilities */
    data.ctx = secp384k1_context_create(SECP384K1_CONTEXT_NONE);

    if (d || have_flag(argc, argv, "ellswift") || have_flag(argc, argv, "encode") || have_flag(argc, argv, "ellswift_encode")) run_benchmark("ellswift_encode", bench_ellswift_encode, bench_ellswift_setup, NULL, &data, 10, iters);
    if (d || have_flag(argc, argv, "ellswift") || have_flag(argc, argv, "decode") || have_flag(argc, argv, "ellswift_decode")) run_benchmark("ellswift_decode", bench_ellswift_decode, bench_ellswift_setup, NULL, &data, 10, iters);
    if (d || have_flag(argc, argv, "ellswift") || have_flag(argc, argv, "keygen") || have_flag(argc, argv, "ellswift_keygen")) run_benchmark("ellswift_keygen", bench_ellswift_create, bench_ellswift_setup, NULL, &data, 10, iters);
    if (d || have_flag(argc, argv, "ellswift") || have_flag(argc, argv, "ecdh") || have_flag(argc, argv, "ellswift_ecdh")) run_benchmark("ellswift_ecdh", bench_ellswift_xdh, bench_ellswift_setup, NULL, &data, 10, iters);

    secp384k1_context_destroy(data.ctx);
}

#endif
