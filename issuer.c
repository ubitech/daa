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

#include "issuer.h"

#include "cryptoutils.h"
#include "daa.h"

#include <big_256_56.h>
#include <ecp2_FP256BN.h>
#include <mbedtls/ecp.h>
#include <mbedtls/sha256.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/**
 * Generate an issuer key pair for DAA over FP256BN:
 * - Two secrets (private_key1, private_key2) sampled mod curve order
 * - Two corresponding public keys in G2 (public_key1, public_key2)
 * - Generator in G2 stored as bytes in out->generator
 *
 * Parameters:
 * - ctx: DAA context with group parameters.
 * - out: Output issuer_key structure to be filled.
 *
 * Returns:
 * - 0 on success; non-zero on failure.
 */
int create_daa_issuer_key(DAA_CONTEXT* ctx, issuer_key* out) {
    int           ret       = 0;
    ECP2_FP256BN* generator = NULL;
    octet*        oct_gen   = NULL;
    BIG_256_56 *  secret1 = NULL, *secret2 = NULL;
    ECP2_FP256BN *pub1 = NULL, *pub2 = NULL;
    octet *       oct_pub1 = NULL, *oct_pub2 = NULL;
    size_t        outlen = 0;

    // Keypair 1
    ret =
        random_bytes_mod(out->private_key1, &outlen, ctx->BNP256_ORDER, sizeof(out->private_key1));
    if (ret != 0)
        return ret;

    generator = (ECP2_FP256BN*)calloc(1, sizeof(ECP2_FP256BN));
    if (!generator || !ECP2_FP256BN_generator(generator)) {
        ret = -1;
        goto cleanup;
    }

    // Store generator BEFORE multiplication
    oct_gen      = (octet*)calloc(1, sizeof(octet));
    oct_gen->val = (char*)calloc(ECP2_FP256BN_LENGTH, sizeof(char));
    ECP2_FP256BN_toOctet(oct_gen, generator, false);
    memcpy(out->generator, oct_gen->val, oct_gen->len);

    // Compute public_key1 = generator * private_key1
    secret1 = (BIG_256_56*)calloc(1, sizeof(BIG_256_56));
    BIG_256_56_fromBytes(*secret1, (char*)out->private_key1);

    pub1 = (ECP2_FP256BN*)calloc(1, sizeof(ECP2_FP256BN));
    ECP2_FP256BN_copy(pub1, generator); // use copy to preserve original generator
    ECP2_FP256BN_mul(pub1, *secret1);

    oct_pub1      = (octet*)calloc(1, sizeof(octet));
    oct_pub1->val = (char*)calloc(ECP2_FP256BN_LENGTH, sizeof(char));
    ECP2_FP256BN_toOctet(oct_pub1, pub1, false);
    memcpy(out->public_key1, oct_pub1->val, oct_pub1->len);

    // Keypair 2
    ret =
        random_bytes_mod(out->private_key2, &outlen, ctx->BNP256_ORDER, sizeof(out->private_key2));
    if (ret != 0)
        goto cleanup;

    secret2 = (BIG_256_56*)calloc(1, sizeof(BIG_256_56));
    BIG_256_56_fromBytes(*secret2, (char*)out->private_key2);

    pub2 = (ECP2_FP256BN*)calloc(1, sizeof(ECP2_FP256BN));
    ECP2_FP256BN_copy(pub2, generator); // use original generator again
    ECP2_FP256BN_mul(pub2, *secret2);

    oct_pub2      = (octet*)calloc(1, sizeof(octet));
    oct_pub2->val = (char*)calloc(ECP2_FP256BN_LENGTH, sizeof(char));
    ECP2_FP256BN_toOctet(oct_pub2, pub2, false);
    memcpy(out->public_key2, oct_pub2->val, oct_pub2->len);

cleanup:
    if (generator)
        free(generator);
    if (oct_gen) {
        free(oct_gen->val);
        free(oct_gen);
    }
    if (secret1)
        free(secret1);
    if (secret2)
        free(secret2);
    if (pub1)
        free(pub1);
    if (pub2)
        free(pub2);
    if (oct_pub1) {
        free(oct_pub1->val);
        free(oct_pub1);
    }
    if (oct_pub2) {
        free(oct_pub2->val);
        free(oct_pub2);
    }

    return ret;
}

/**
 * Issue a DAA credential (A,B,C,D,c,sigma) to a user public key.
 *
 * Parameters:
 * - ctx: DAA context (by value).
 * - daa_issuer_key: Issuer secret/public material.
 * - daa_public_key: User's EC public key (x,y) on BNP256.
 * - daa_credential: Output credential structure.
 *
 * Returns:
 * - 0 on success; non-zero on failure.
 */
int issue_daa_credentials(DAA_CONTEXT ctx, issuer_key daa_issuer_key, EC_POINT daa_public_key,
                          DAA_CREDENTIAL* daa_credential) {
    int                     ret = 0;
    uint8_t                 temp_bytes[65];
    mbedtls_ecp_group*      grp        = NULL;
    mbedtls_mpi*            a_mpi      = NULL;
    mbedtls_mpi*            y_mpi      = NULL;
    mbedtls_mpi*            x_mpi      = NULL;
    mbedtls_mpi*            k_mpi      = NULL;
    mbedtls_mpi*            c_mpi      = NULL;
    mbedtls_mpi*            tmp_mpi    = NULL;
    mbedtls_ecp_point*      A          = NULL;
    mbedtls_ecp_point*      B          = NULL;
    mbedtls_ecp_point*      C          = NULL;
    mbedtls_ecp_point*      D          = NULL;
    mbedtls_ecp_point*      K          = NULL;
    mbedtls_ecp_point*      tmp_ecp    = NULL;
    mbedtls_sha256_context* sha256_ctx = NULL;
    if ((ret = get_ec_group_bnp256(&ctx, &grp)) != 0) {
        goto cleanup;
    }
    uint8_t a[32];
    uint8_t k[32];
    size_t  outlen = 0;
    if ((ret = random_bytes_mod(a, &outlen, ctx.BNP256_ORDER, 32)) != 0) {
        goto cleanup;
    }
    if ((ret = random_bytes_mod(k, &outlen, ctx.BNP256_ORDER, 32)) != 0) {
        goto cleanup;
    }

    a_mpi = (mbedtls_mpi*)calloc(1, sizeof(mbedtls_mpi));
    mbedtls_mpi_init(a_mpi);
    if ((ret = mbedtls_mpi_read_binary(a_mpi, a, sizeof(a))) != 0) {
        ret = -1;
        goto cleanup;
    }
    A = (mbedtls_ecp_point*)calloc(1, sizeof(mbedtls_ecp_point));
    mbedtls_ecp_point_init(A);
    if ((ret = mbedtls_ecp_mul(grp, A, a_mpi, &grp->G, random_bytes, NULL)) != 0) {
        ret = -1;
        goto cleanup;
    }
    y_mpi = (mbedtls_mpi*)calloc(1, sizeof(mbedtls_mpi));
    mbedtls_mpi_init(y_mpi);
    if ((ret = mbedtls_mpi_read_binary(y_mpi, daa_issuer_key.private_key2,
                                       sizeof(daa_issuer_key.private_key2))) != 0) {
        ret = -1;
        goto cleanup;
    }
    B = (mbedtls_ecp_point*)calloc(1, sizeof(mbedtls_ecp_point));
    mbedtls_ecp_point_init(B);
    if ((ret = mbedtls_ecp_mul(grp, B, y_mpi, A, random_bytes, NULL)) != 0) {
        ret = -1;
        goto cleanup;
    }
    x_mpi = (mbedtls_mpi*)calloc(1, sizeof(mbedtls_mpi));
    mbedtls_mpi_init(x_mpi);
    if ((ret = mbedtls_mpi_read_binary(x_mpi, daa_issuer_key.private_key1,
                                       sizeof(daa_issuer_key.private_key1))) != 0) {
        ret = -1;
        goto cleanup;
    }

    C = (mbedtls_ecp_point*)calloc(1, sizeof(mbedtls_ecp_point));
    mbedtls_ecp_point_init(C);
    temp_bytes[0] = 0x04;
    memcpy(temp_bytes + 1, daa_public_key.coord_x, 32);
    memcpy(temp_bytes + 33, daa_public_key.coord_y, 32);
    if ((ret = mbedtls_ecp_point_read_binary(grp, C, temp_bytes, sizeof(temp_bytes))) != 0) {
        ret = -1;
        goto cleanup;
    }
    tmp_mpi = (mbedtls_mpi*)calloc(1, sizeof(mbedtls_mpi));
    mbedtls_mpi_init(tmp_mpi);
    if ((ret = mbedtls_mpi_mul_mpi(tmp_mpi, a_mpi, y_mpi)) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_mpi_mul_mpi(tmp_mpi, tmp_mpi, x_mpi)) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_mpi_mod_mpi(tmp_mpi, tmp_mpi, &grp->N)) != 0) {
        ret = -1;
        goto cleanup;
    }

    if ((ret = mbedtls_ecp_muladd(grp, C, tmp_mpi, C, x_mpi, A)) != 0) {
        ret = -1;
        goto cleanup;
    }
    D = (mbedtls_ecp_point*)calloc(1, sizeof(mbedtls_ecp_point));
    mbedtls_ecp_point_init(D);
    if ((ret = mbedtls_ecp_point_read_binary(grp, D, temp_bytes, sizeof(temp_bytes))) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_mpi_mul_mpi(tmp_mpi, a_mpi, y_mpi)) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_mpi_mod_mpi(tmp_mpi, tmp_mpi, &grp->N)) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_ecp_mul(grp, D, tmp_mpi, D, random_bytes, NULL)) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_ecp_point_write_binary(grp, A, MBEDTLS_ECP_PF_UNCOMPRESSED, &outlen,
                                              daa_credential->A, sizeof(daa_credential->A))) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_ecp_point_write_binary(grp, B, MBEDTLS_ECP_PF_UNCOMPRESSED, &outlen,
                                              daa_credential->B, sizeof(daa_credential->B))) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_ecp_point_write_binary(grp, C, MBEDTLS_ECP_PF_UNCOMPRESSED, &outlen,
                                              daa_credential->C, sizeof(daa_credential->C))) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_ecp_point_write_binary(grp, D, MBEDTLS_ECP_PF_UNCOMPRESSED, &outlen,
                                              daa_credential->D, sizeof(daa_credential->D))) != 0) {
        ret = -1;
        goto cleanup;
    }
    k_mpi = (mbedtls_mpi*)calloc(1, sizeof(mbedtls_mpi));
    mbedtls_mpi_init(k_mpi);
    if ((ret = mbedtls_mpi_read_binary(k_mpi, k, sizeof(k))) != 0) {
        ret = -1;
        goto cleanup;
    }
    K = (mbedtls_ecp_point*)calloc(1, sizeof(mbedtls_ecp_point));
    mbedtls_ecp_point_init(K);
    if ((ret = mbedtls_ecp_mul(grp, K, k_mpi, &grp->G, random_bytes, NULL)) != 0) {
        ret = -1;
        goto cleanup;
    }
    tmp_ecp = (mbedtls_ecp_point*)calloc(1, sizeof(mbedtls_ecp_point));
    mbedtls_ecp_point_init(tmp_ecp);
    if ((ret = mbedtls_ecp_point_read_binary(grp, tmp_ecp, temp_bytes, sizeof(temp_bytes))) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_ecp_mul(grp, tmp_ecp, k_mpi, tmp_ecp, random_bytes, NULL)) != 0) {
        ret = -1;
        goto cleanup;
    }
    sha256_ctx = calloc(1, sizeof(mbedtls_sha256_context));
    mbedtls_sha256_init(sha256_ctx);
    if ((ret = mbedtls_sha256_starts(sha256_ctx, 0)) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_ecp_point_write_binary(grp, K, MBEDTLS_ECP_PF_UNCOMPRESSED, &outlen,
                                              temp_bytes, sizeof(temp_bytes))) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_sha256_update(sha256_ctx, temp_bytes, outlen)) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_ecp_point_write_binary(grp, tmp_ecp, MBEDTLS_ECP_PF_UNCOMPRESSED, &outlen,
                                              temp_bytes, sizeof(temp_bytes))) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_sha256_update(sha256_ctx, temp_bytes, outlen)) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_sha256_update(sha256_ctx, daa_credential->B, sizeof(daa_credential->B))) !=
        0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_sha256_update(sha256_ctx, daa_credential->D, sizeof(daa_credential->D))) !=
        0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_sha256_finish(sha256_ctx, daa_credential->c)) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_mpi_mul_mpi(tmp_mpi, a_mpi, y_mpi)) != 0) {
        ret = -1;
        goto cleanup;
    }
    c_mpi = (mbedtls_mpi*)calloc(1, sizeof(mbedtls_mpi));
    mbedtls_mpi_init(c_mpi);
    if ((ret = mbedtls_mpi_read_binary(c_mpi, daa_credential->c, sizeof(daa_credential->c))) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_mpi_mul_mpi(tmp_mpi, a_mpi, y_mpi)) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_mpi_mul_mpi(tmp_mpi, tmp_mpi, c_mpi)) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_mpi_sub_mpi(tmp_mpi, k_mpi, tmp_mpi))) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_mpi_mod_mpi(tmp_mpi, tmp_mpi, &grp->N)) != 0) {
        ret = -1;
        goto cleanup;
    }
    if ((ret = mbedtls_mpi_write_binary(tmp_mpi, daa_credential->sigma,
                                        sizeof(daa_credential->sigma))) != 0) {
        ret = -1;
        goto cleanup;
    }

cleanup:
    free_ec_group_bnp256(grp);
    if (A != NULL) {
        mbedtls_ecp_point_free(A);
        free(A);
    }
    if (B != NULL) {
        mbedtls_ecp_point_free(B);
        free(B);
    }
    if (C != NULL) {
        mbedtls_ecp_point_free(C);
        free(C);
    }
    if (D != NULL) {
        mbedtls_ecp_point_free(D);
        free(D);
    }
    if (K != NULL) {
        mbedtls_ecp_point_free(K);
        free(K);
    }
    if (tmp_ecp != NULL) {
        mbedtls_ecp_point_free(tmp_ecp);
        free(tmp_ecp);
    }
    if (a_mpi != NULL) {
        mbedtls_mpi_free(a_mpi);
        free(a_mpi);
    }
    if (x_mpi != NULL) {
        mbedtls_mpi_free(x_mpi);
        free(x_mpi);
    }
    if (y_mpi != NULL) {
        mbedtls_mpi_free(y_mpi);
        free(y_mpi);
    }
    if (k_mpi != NULL) {
        mbedtls_mpi_free(k_mpi);
        free(k_mpi);
    }
    if (tmp_mpi != NULL) {
        mbedtls_mpi_free(tmp_mpi);
        free(tmp_mpi);
    }
    if (c_mpi != NULL) {
        mbedtls_mpi_free(c_mpi);
        free(c_mpi);
    }
    if (sha256_ctx != NULL) {
        mbedtls_sha256_free(sha256_ctx);
        free(sha256_ctx);
    }
    return ret;
}
