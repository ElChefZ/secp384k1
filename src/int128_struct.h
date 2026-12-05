#ifndef SECP384K1_INT128_STRUCT_H
#define SECP384K1_INT128_STRUCT_H

#include <stdint.h>
#include "util.h"

typedef struct {
  uint64_t lo;
  uint64_t hi;
} secp384k1_uint128;

typedef secp384k1_uint128 secp384k1_int128;

#endif
