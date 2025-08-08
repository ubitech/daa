// SPDX-License-Identifier: MIT
#ifndef __DEFINES_H__
#define __DEFINES_H__

#include <stdint.h>

#define ECP2_FP256BN_LENGTH 129
#define CC_LEN 4

typedef struct issuer_key {
    uint8_t private_key1[32];
    uint8_t public_key1[129];
    uint8_t private_key2[32];
    uint8_t public_key2[129];
    uint8_t generator[129];
} issuer_key;

typedef struct {
    uint8_t A[65];
    uint8_t B[65];
    uint8_t C[65];
    uint8_t D[65];
    uint8_t c[32];
    uint8_t sigma[32];
} DAA_CREDENTIAL;

typedef struct {
    uint8_t       bnp256_p[32];
    uint8_t       BNP256_ORDER[32];
    unsigned char bnp256_a[1];  // A coefficient
    unsigned char bnp256_b[1];  // B coefficient
    unsigned char bnp256_gX[1]; // Generator X
    unsigned char bnp256_gY[1]; // Generator Y
    int           signature_len;
} DAA_CONTEXT;

typedef struct {
    uint8_t coord_x[32];
    uint8_t coord_y[32];
} EC_POINT;

typedef struct {
    uint8_t A_prime[65];
    uint8_t B_prime[65];
    uint8_t C_prime[65];
    uint8_t D_prime[65];
    uint8_t K[65];
    uint8_t L[65];
    uint8_t E[65];
    uint8_t signatureR[32];
    uint8_t signatureS[32];
    uint8_t c[32];
    uint8_t message[32];
} DAA_SIGNATURE;

#endif // __DEFINES_H__