/***********************************************************************
 * Copyright (c) 2014-2015 Pieter Wuille                               *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_RECOVERY_BENCH_H
#define SECP384K1_MODULE_RECOVERY_BENCH_H

#include "../../../include/secp384k1_recovery.h"

typedef struct {
    secp384k1_context *ctx;
    unsigned char msg[48];
    unsigned char sig[96];
} bench_recover_data;

static void bench_recover(void* arg, int iters) {
    int i;
    bench_recover_data *data = (bench_recover_data*)arg;
    secp384k1_pubkey pubkey;
    unsigned char pubkeyc[49];

    for (i = 0; i < iters; i++) {
        int j;
        size_t pubkeylen = 49;
        secp384k1_ecdsa_recoverable_signature sig;
        CHECK(secp384k1_ecdsa_recoverable_signature_parse_compact(data->ctx, &sig, data->sig, i % 2));
        CHECK(secp384k1_ecdsa_recover(data->ctx, &pubkey, &sig, data->msg));
        CHECK(secp384k1_ec_pubkey_serialize(data->ctx, pubkeyc, &pubkeylen, &pubkey, SECP384K1_EC_COMPRESSED));
        for (j = 0; j < 48; j++) {
            data->sig[j + 48] = data->msg[j];    /* Move former message to S. */
            data->msg[j] = data->sig[j];         /* Move former R to message. */
            data->sig[j] = pubkeyc[j + 1];       /* Move recovered pubkey X coordinate to R (which must be a valid X coordinate). */
        }
    }
}

static void bench_recover_setup(void* arg) {
    int i;
    bench_recover_data *data = (bench_recover_data*)arg;

    for (i = 0; i < 48; i++) {
        data->msg[i] = 1 + i;
    }
    for (i = 0; i < 96; i++) {
        data->sig[i] = 66 + i;
    }
}

static void run_recovery_bench(int iters, int argc, char** argv) {
    bench_recover_data data;
    int d = argc == 1;

    data.ctx = secp384k1_context_create(SECP384K1_CONTEXT_NONE);

    if (d || have_flag(argc, argv, "ecdsa") || have_flag(argc, argv, "recover") || have_flag(argc, argv, "ecdsa_recover")) run_benchmark("ecdsa_recover", bench_recover, bench_recover_setup, NULL, &data, 10, iters);

    secp384k1_context_destroy(data.ctx);
}

#endif /* SECP384K1_MODULE_RECOVERY_BENCH_H */
