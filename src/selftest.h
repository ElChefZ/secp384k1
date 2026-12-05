/***********************************************************************
 * Copyright (c) 2020 Pieter Wuille                                    *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_SELFTEST_H
#define SECP384K1_SELFTEST_H

#include "hash.h"

#include <string.h>

/* Check that the compiler does not miscompile memcmp.
 *
 * GCC 9.2 to 9.5, 10.1 and 10.2 may stop comparing at the first zero
 * byte of a constant array when optimizing with -O2 or -O3, see
 * https://gcc.gnu.org/bugzilla/show_bug.cgi?id=95189 (fixed in GCC 10.3).
 * On affected compilers, building with -fno-builtin-memcmp works around
 * the bug.
 */
static int secp384k1_selftest_memcmp(void) {
    char a[] = "\0abc";
    /* volatile is required to trigger the bug. */
    volatile int res = memcmp(a, "\0\0\0\0", 4);
    return res != 0;
}

static int secp384k1_selftest_sha384(secp384k1_sha384_compression_function fn_compression) {
    secp384k1_hash_ctx hash_ctx;
    static const char *input63 = "For this sample, this 63-byte string will be used as input data";
    static const unsigned char output48[48] = {
        0x37, 0xb4, 0x9e, 0xf3, 0xd0, 0x8d, 0xe5, 0x3e, 0x9b, 0xd0, 0x18, 0xb0, 0x63, 0x00, 0x67, 0xbd,
        0x43, 0xd0, 0x9c, 0x42, 0x7d, 0x06, 0xb0, 0x58, 0x12, 0xf4, 0x85, 0x31, 0xbc, 0xe7, 0xd2, 0xa6,
        0x98, 0xee, 0x2d, 0x1e, 0xd1, 0xff, 0xed, 0x46, 0xfd, 0x4c, 0x3b, 0x9f, 0x38, 0xa8, 0xa5, 0x57,
    };
    unsigned char out[48];
    secp384k1_sha384 hasher;
    secp384k1_sha384_initialize(&hasher);
    hash_ctx.fn_sha384_compression = fn_compression;
    secp384k1_sha384_write(&hash_ctx, &hasher, (const unsigned char*)input63, 63);
    secp384k1_sha384_finalize(&hash_ctx, &hasher, out);
    if (memcmp(out, output48, 48) != 0) {
        return 0;
    }
    if (fn_compression != secp384k1_sha384_transform && !secp384k1_sha384_smoke_test(fn_compression)) {
        return 0;
    }
    return 1;
}

static int secp384k1_selftest_passes(void) {
    return secp384k1_selftest_memcmp()
        /* Use default sha384 compression */
        && secp384k1_selftest_sha384(secp384k1_sha384_transform);
}

#endif /* SECP384K1_SELFTEST_H */
