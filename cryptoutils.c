// SPDX-License-Identifier: MIT
/*
MIT License

Copyright (c) 2025 UBITECH Ltd (https://ubitech.eu)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

#include "cryptoutils.h"

#include "daa.h"

#include <mbedtls/bignum.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecp.h>
#include <mbedtls/entropy.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/private_access.h>
#include <mbedtls/version.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if !defined(MBEDTLS_VERSION_NUMBER) || (MBEDTLS_VERSION_NUMBER < 0x03000000)
#error "Mbed TLS 3.x is required (MBEDTLS_VERSION_NUMBER >= 0x03000000)"
#endif

// Thread-safe, long-lived DRBG state
static mbedtls_entropy_context  g_entropy;
static mbedtls_ctr_drbg_context g_ctr_drbg;
static pthread_once_t           g_drbg_once  = PTHREAD_ONCE_INIT;
static pthread_mutex_t          g_drbg_mutex = PTHREAD_MUTEX_INITIALIZER;

static void drbg_cleanup(void) {
    mbedtls_ctr_drbg_free(&g_ctr_drbg);
    mbedtls_entropy_free(&g_entropy);
}

static void drbg_init_once(void) {
    static const char personalization[] = "daa_tcg_rng";
    mbedtls_entropy_init(&g_entropy);
    mbedtls_ctr_drbg_init(&g_ctr_drbg);
    (void)mbedtls_ctr_drbg_seed(&g_ctr_drbg, mbedtls_entropy_func, &g_entropy,
                                (const unsigned char*)personalization, sizeof(personalization) - 1);
    atexit(drbg_cleanup);
}

/**
 * Generate cryptographically secure random bytes using a long-lived CTR_DRBG.
 */
int random_bytes(void* p_rng, unsigned char* output, size_t bytes_num) {
    (void)p_rng;
    int ret = 0;

    pthread_once(&g_drbg_once, drbg_init_once);
    if (pthread_mutex_lock(&g_drbg_mutex) != 0)
        return -1;
    if (mbedtls_ctr_drbg_random(&g_ctr_drbg, output, bytes_num) != 0) {
        ret = -1;
    }
    pthread_mutex_unlock(&g_drbg_mutex);

    return ret;
}

/**
 * Draw a uniformly distributed random integer R in the range [0, N) and
 * export it to big-endian binary form.
 */
int random_bytes_mod(uint8_t* out, size_t* outlen, const uint8_t* mod, size_t modlen) {
    int         ret = 0;
    mbedtls_mpi rand_mpi;
    mbedtls_mpi N;

    mbedtls_mpi_init(&rand_mpi);
    mbedtls_mpi_init(&N);

    if (mbedtls_mpi_read_binary(&N, mod, modlen) != 0) {
        ret = -1;
        goto cleanup;
    }

    pthread_once(&g_drbg_once, drbg_init_once);
    if (pthread_mutex_lock(&g_drbg_mutex) != 0) {
        ret = -1;
        goto cleanup;
    }
    ret = mbedtls_mpi_random(&rand_mpi, 0, &N, mbedtls_ctr_drbg_random, &g_ctr_drbg);
    pthread_mutex_unlock(&g_drbg_mutex);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

    *outlen = mbedtls_mpi_size(&rand_mpi);
    if (mbedtls_mpi_write_binary(&rand_mpi, out, *outlen) != 0) {
        ret = -1;
        goto cleanup;
    }

cleanup:
    // Zeroize and free sensitive data
    mbedtls_mpi_free(&rand_mpi);
    mbedtls_mpi_free(&N);
    return ret;
}

/**
 * Construct an mbedtls_ecp_group structure for the custom BNP256 curve using
 * parameters stored in the provided DAA context.
 *
 * Parameters:
 * - ctx: DAA context containing p, a, b, Gx, Gy and the subgroup order.
 * - grp: Output. On success, set to a newly allocated and initialized group.
 *
 * Returns:
 * - 0 on success; -1 on failure.
 *
 * Ownership:
 * - The caller is responsible for freeing the returned group with
 *   free_ec_group_bnp256().
 *
 * Notes:
 * - Uses MBEDTLS_PRIVATE fields and assumes Mbed TLS 3.x layout.
 */
int get_ec_group_bnp256(DAA_CONTEXT* ctx, mbedtls_ecp_group** grp) {
    int ret = 0;

    mbedtls_mpi* P = (mbedtls_mpi*)calloc(1, sizeof(mbedtls_mpi));
    mbedtls_mpi_init(P);
    mbedtls_mpi* A = (mbedtls_mpi*)calloc(1, sizeof(mbedtls_mpi));
    mbedtls_mpi_init(A);
    mbedtls_mpi* B = (mbedtls_mpi*)calloc(1, sizeof(mbedtls_mpi));
    mbedtls_mpi_init(B);
    mbedtls_mpi* Gx = (mbedtls_mpi*)calloc(1, sizeof(mbedtls_mpi));
    mbedtls_mpi_init(Gx);
    mbedtls_mpi* Gy = (mbedtls_mpi*)calloc(1, sizeof(mbedtls_mpi));
    mbedtls_mpi_init(Gy);
    mbedtls_mpi* N = (mbedtls_mpi*)calloc(1, sizeof(mbedtls_mpi));
    mbedtls_mpi_init(N);
    *grp = (mbedtls_ecp_group*)calloc(1, sizeof(mbedtls_ecp_group));
    mbedtls_ecp_group_init(*grp);

    if ((ret = mbedtls_mpi_read_binary(P, ctx->bnp256_p, sizeof(ctx->bnp256_p))) != 0 ||
        (ret = mbedtls_mpi_read_binary(A, ctx->bnp256_a, sizeof(ctx->bnp256_a))) != 0 ||
        (ret = mbedtls_mpi_read_binary(B, ctx->bnp256_b, sizeof(ctx->bnp256_b))) != 0 ||
        (ret = mbedtls_mpi_read_binary(Gx, ctx->bnp256_gX, sizeof(ctx->bnp256_gX))) != 0 ||
        (ret = mbedtls_mpi_read_binary(Gy, ctx->bnp256_gY, sizeof(ctx->bnp256_gY))) != 0 ||
        (ret = mbedtls_mpi_read_binary(N, ctx->BNP256_ORDER, sizeof(ctx->BNP256_ORDER))) != 0) {
        ret = -1;
        goto cleanup;
    }
    mbedtls_mpi_init(&(**grp).P);
    mbedtls_mpi_init(&(**grp).A);
    mbedtls_mpi_init(&(**grp).B);
    mbedtls_mpi_init(&(**grp).N);

    if ((ret = mbedtls_mpi_copy(&(**grp).P, P)) != 0 ||
        (ret = mbedtls_mpi_copy(&(**grp).A, A)) != 0 ||
        (ret = mbedtls_mpi_copy(&(**grp).B, B)) != 0 ||
        (ret = mbedtls_mpi_copy(&(**grp).N, N)) != 0) {
        ret = -1;
        goto cleanup;
    }

    (**grp).MBEDTLS_PRIVATE(h) = 1;
    (**grp).pbits              = mbedtls_mpi_bitlen(P);
    (**grp).nbits              = mbedtls_mpi_bitlen(N);

    mbedtls_ecp_point_init(&(**grp).G);
    mbedtls_mpi_init(&(**grp).G.MBEDTLS_PRIVATE(X));
    mbedtls_mpi_init(&(**grp).G.MBEDTLS_PRIVATE(Y));
    mbedtls_mpi_init(&(**grp).G.MBEDTLS_PRIVATE(Z));

    if ((ret = mbedtls_mpi_copy(&(**grp).G.MBEDTLS_PRIVATE(X), Gx)) != 0 ||
        (ret = mbedtls_mpi_copy(&(**grp).G.MBEDTLS_PRIVATE(Y), Gy)) != 0 ||
        (ret = mbedtls_mpi_lset(&(**grp).G.MBEDTLS_PRIVATE(Z), 1)) != 0) {
        ret = -1;
        goto cleanup;
    }

cleanup:
    mbedtls_mpi_free(P);
    mbedtls_mpi_free(A);
    mbedtls_mpi_free(B);
    mbedtls_mpi_free(Gx);
    mbedtls_mpi_free(Gy);
    mbedtls_mpi_free(N);
    free(P);
    free(A);
    free(B);
    free(Gx);
    free(Gy);
    free(N);
    P  = NULL;
    A  = NULL;
    B  = NULL;
    Gx = NULL;
    Gy = NULL;
    N  = NULL;
    return ret;
}

/**
 * Free an EC group allocated by get_ec_group_bnp256(). Safe to call with NULL.
 *
 * Parameters:
 * - grp: Group to free. May be NULL.
 */
void free_ec_group_bnp256(mbedtls_ecp_group* grp) {
    if (grp == NULL) {
        return;
    }
    mbedtls_mpi_free(&grp->P);
    mbedtls_mpi_free(&grp->A);
    mbedtls_mpi_free(&grp->B);
    mbedtls_mpi_free(&grp->N);
    mbedtls_mpi_free(&grp->G.MBEDTLS_PRIVATE(X));
    mbedtls_mpi_free(&grp->G.MBEDTLS_PRIVATE(Y));
    mbedtls_mpi_free(&grp->G.MBEDTLS_PRIVATE(Z));
    mbedtls_ecp_point_free(&grp->G);
    mbedtls_ecp_group_free(grp);
    free(grp);
}

/**
 * Compute elliptic-curve point negation R = -P over the prime field for 'grp'.
 * If P is the point at infinity, R is set to P.
 *
 * Parameters:
 * - grp: Elliptic-curve group providing the field modulus (grp->P).
 * - R: Output point.
 * - P: Input point to negate.
 *
 * Returns:
 * - 0 on success; -1 on failure.
 *
 * Notes:
 * - Operates by copying X and Z, and setting Y := (-Y) mod p. Works with affine
 *   or Jacobian representation as long as Z is preserved.
 */
int ecp_negate(const mbedtls_ecp_group* grp, mbedtls_ecp_point* R, mbedtls_ecp_point* P) {
    int         ret = 0;
    mbedtls_mpi temp_y;

    if (mbedtls_ecp_is_zero(P)) {
        return mbedtls_ecp_copy(R, P);
    }

    mbedtls_mpi_init(&temp_y);

    if ((ret = mbedtls_mpi_copy(&R->MBEDTLS_PRIVATE(X), &P->MBEDTLS_PRIVATE(X))) != 0) {
        ret = -1;
        goto cleanup;
    }

    if ((ret = mbedtls_mpi_copy(&R->MBEDTLS_PRIVATE(Z), &P->MBEDTLS_PRIVATE(Z))) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_mpi_sub_mpi(&temp_y, &grp->P, &P->MBEDTLS_PRIVATE(Y))) != 0) {
        ret = -1;
        goto cleanup;
    }

    if ((ret = mbedtls_mpi_mod_mpi(&R->MBEDTLS_PRIVATE(Y), &temp_y, &grp->P)) != 0) {
        ret = -1;
        goto cleanup;
    }
cleanup:
    mbedtls_mpi_free(&temp_y);
    return ret;
}