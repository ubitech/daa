// SPDX-License-Identifier: MIT
#ifndef __CRYPTOUTILS_H__
#define __CRYPTOUTILS_H__

#include "defines.h"

#include <mbedtls/ecp.h>
#include <stddef.h>
#include <stdint.h>

/**
 * @brief Generates cryptographically secure random bytes.
 * @param p_rng Optional RNG context (can be NULL).
 * @param output Buffer to fill with random bytes.
 * @param bytes_num Number of bytes to generate.
 * @return 0 on success, non-zero on failure.
 */
int random_bytes(void* p_rng, unsigned char* output, size_t bytes_num);

/**
 * @brief Generates a uniformly random value modulo a specified modulus.
 * @param out Output buffer to hold the result.
 * @param outlen Length of output buffer.
 * @param mod Modulus value.
 * @param modlen Length of modulus in bytes.
 * @return 0 on success, non-zero on failure.
 */
int random_bytes_mod(uint8_t* out, size_t* outlen, const uint8_t* mod, size_t modlen);

/**
 * @brief Retrieves the elliptic curve group for the BNP256 curve.
 * @param ctx DAA context holding curve parameters.
 * @param grp Output pointer to the allocated group.
 * @return 0 on success, non-zero on failure.
 */
int get_ec_group_bnp256(DAA_CONTEXT* ctx, mbedtls_ecp_group** grp);

/**
 * @brief Frees memory allocated to a DAA context.
 * @param ctx Pointer to the context to free.
 */
void free_ec_group_bnp256(mbedtls_ecp_group* grp);

/**
 * @brief Computes the negation of an elliptic curve point.
 * @param grp Elliptic curve group.
 * @param R Output point R = -P.
 * @param P Input point to negate.
 * @return 0 on success, non-zero on failure.
 */
int ecp_negate(const mbedtls_ecp_group* grp, mbedtls_ecp_point* R, mbedtls_ecp_point* P);

#endif // __CRYPTOUTILS_H__