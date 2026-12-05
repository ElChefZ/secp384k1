/***********************************************************************
 * Copyright (c) 2015 Pieter Wuille, Andrew Poelstra                   *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_ECDH_BENCH_H
#define SECP384K1_MODULE_ECDH_BENCH_H

#include "../../../include/secp384k1_ecdh.h"

typedef struct {
    const secp384k1_context *ctx;
    secp384k1_pubkey point;
    unsigned char scalar[48];
} bench_ecdh_data;

static void bench_ecdh_setup(void* arg) {
    int i;
    bench_ecdh_data *data = (bench_ecdh_data*)arg;
    const unsigned char point[] = {
        0x03,
        0x28, 0x82, 0xff, 0x67, 0xbe, 0x51, 0xb9, 0x60,
        0xa6, 0xa0, 0xe5, 0x02, 0xd5, 0x6e, 0x52, 0x0e,
        0x86, 0x05, 0xaf, 0x3a, 0x98, 0xdd, 0x7b, 0x6f,
        0xa2, 0x7b, 0x76, 0xaa, 0xa8, 0x57, 0x0a, 0x32,
        0x49, 0x06, 0xa5, 0x26, 0x00, 0x30, 0x82, 0xd8,
        0x34, 0x42, 0x43, 0xb8, 0x5b, 0x7b, 0x8f, 0xe6
    };

    for (i = 0; i < 48; i++) {
        data->scalar[i] = i + 1;
    }
    CHECK(secp384k1_ec_pubkey_parse(data->ctx, &data->point, point, sizeof(point)) == 1);
}

static void bench_ecdh(void* arg, int iters) {
    int i;
    unsigned char res[48];
    bench_ecdh_data *data = (bench_ecdh_data*)arg;

    for (i = 0; i < iters; i++) {
        CHECK(secp384k1_ecdh(data->ctx, res, &data->point, data->scalar, NULL, NULL) == 1);
    }
}

static void run_ecdh_bench(int iters, int argc, char** argv) {
    bench_ecdh_data data;
    int d = argc == 1;

    data.ctx = secp384k1_context_static;

    if (d || have_flag(argc, argv, "ecdh")) run_benchmark("ecdh", bench_ecdh, bench_ecdh_setup, NULL, &data, 10, iters);
}

#endif /* SECP384K1_MODULE_ECDH_BENCH_H */
