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
#include "defines.h"
#include "issuer.h"
#include "templates.h"
#include "tpm_funcs.h"

#include <ibmtss/tss.h>
#include <ibmtss/tssutils.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/**
 * Program entry point: demonstrates DAA flow using a TPM.
 *
 * Flow:
 * - Generates issuer keys, starts TPM, creates DAA key with policy.
 * - Issues credential, verifies it, signs a message, verifies signature.
 *
 * Parameters:
 * - argc: Argument count (expects 2: program and locality string).
 * - argv: Arguments; argv[1] is TPM locality/interface (e.g., "/dev/tpmrm0").
 *
 * Returns:
 * - EXIT_SUCCESS on success; EXIT_FAILURE on error.
 */
int main(int argc, char* argv[]) {
    printf("[UBI CRYPT]\tDAA INIT\n");
    TSS_CONTEXT*   ctx = NULL;
    TPM2B_PUBLIC   daa_public_template;
    DAA_CONTEXT*   daa_ctx = new_daa_context();
    issuer_key     daa_issuer_key;
    EC_POINT       daa_public_key;
    DAA_CREDENTIAL daa_credential;
    uint8_t        message[32] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
                                  0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
                                  0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20};

    if (argc < 2) {
        printf("Usage: %s <locality>\n", argv[0]);
        return EXIT_FAILURE;
    }
    if (create_daa_issuer_key(daa_ctx, &daa_issuer_key) != 0) {
        fprintf(stderr, "Failed to create DAA issuer key\n");
        return EXIT_FAILURE;
    }
    printf("[UBI CRYPT]\tDAA Issuer Key Created\n");
    printf("[UBI CRYPT]\tPrivate Key 1: ");
    for (int i = 0; i < sizeof(daa_issuer_key.private_key1); i++) {
        printf("%02x", daa_issuer_key.private_key1[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tPublic Key 1: ");
    for (int i = 0; i < sizeof(daa_issuer_key.public_key1); i++) {
        printf("%02x", daa_issuer_key.public_key1[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tPrivate Key 2: ");
    for (int i = 0; i < sizeof(daa_issuer_key.private_key2); i++) {
        printf("%02x", daa_issuer_key.private_key2[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tPublic Key 2: ");
    for (int i = 0; i < sizeof(daa_issuer_key.public_key2); i++) {
        printf("%02x", daa_issuer_key.public_key2[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tGenerator Key: ");
    for (int i = 0; i < sizeof(daa_issuer_key.generator); i++) {
        printf("%02x", daa_issuer_key.generator[i]);
    }
    printf("\n");

    ctx = start_tpm(ctx, argv[1]);
    if (ctx == NULL) {
        fprintf(stderr, "Failed to initialize TPM context\n");
        return EXIT_FAILURE;
    }
    daa_key_template(&daa_public_template, NULL);

    create_daa_key_policy(&daa_public_template.publicArea.authPolicy);
    CreatePrimary_Out daa_key = create_primary(ctx, daa_public_template, TPM_RH_OWNER);

    memcpy(daa_public_key.coord_x, daa_key.outPublic.publicArea.unique.ecc.x.b.buffer, 32);
    memcpy(daa_public_key.coord_y, daa_key.outPublic.publicArea.unique.ecc.y.b.buffer, 32);

    issue_daa_credentials(*daa_ctx, daa_issuer_key, daa_public_key, &daa_credential);
    printf("[UBI CRYPT]\tDAA Credential Issued\n");
    printf("[UBI CRYPT]\tA: ");
    for (int i = 0; i < sizeof(daa_credential.A); i++) {
        printf("%02x", daa_credential.A[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tB: ");
    for (int i = 0; i < sizeof(daa_credential.B); i++) {
        printf("%02x", daa_credential.B[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tC: ");
    for (int i = 0; i < sizeof(daa_credential.C); i++) {
        printf("%02x", daa_credential.C[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tD: ");
    for (int i = 0; i < sizeof(daa_credential.D); i++) {
        printf("%02x", daa_credential.D[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tc: ");
    for (int i = 0; i < sizeof(daa_credential.c); i++) {
        printf("%02x", daa_credential.c[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tsigma: ");
    for (int i = 0; i < sizeof(daa_credential.sigma); i++) {
        printf("%02x", daa_credential.sigma[i]);
    }
    printf("\n");

    if (verify_daa_credential(daa_ctx, daa_issuer_key, daa_credential, daa_public_key) != 0) {
        free_daa_context(daa_ctx);
        shutdown_tpm(ctx);
        return EXIT_FAILURE;
    }
    printf("[UBI CRYPT]\tDAA Credential Verified Successfully\n");

    DAA_SIGNATURE daa_signature;

    if (daa_sign(daa_ctx, ctx, daa_credential, daa_key.objectHandle, message, &daa_signature) !=
        0) {
        fprintf(stderr, "Failed to sign DAA credential\n");
        free_daa_context(daa_ctx);
        shutdown_tpm(ctx);
        return EXIT_FAILURE;
    }
    printf("[UBI CRYPT]\tDAA Signature Created\n");
    printf("[UBI CRYPT]\tSignature R: ");
    for (int i = 0; i < sizeof(daa_signature.signatureR); i++) {
        printf("%02x", daa_signature.signatureR[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tSignature S: ");
    for (int i = 0; i < sizeof(daa_signature.signatureS); i++) {
        printf("%02x", daa_signature.signatureS[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tc: ");
    for (int i = 0; i < sizeof(daa_signature.c); i++) {
        printf("%02x", daa_signature.c[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tA Prime: ");
    for (int i = 0; i < sizeof(daa_signature.A_prime); i++) {
        printf("%02x", daa_signature.A_prime[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tB Prime: ");
    for (int i = 0; i < sizeof(daa_signature.B_prime); i++) {
        printf("%02x", daa_signature.B_prime[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tC Prime: ");
    for (int i = 0; i < sizeof(daa_signature.C_prime); i++) {
        printf("%02x", daa_signature.C_prime[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tD Prime: ");
    for (int i = 0; i < sizeof(daa_signature.D_prime); i++) {
        printf("%02x", daa_signature.D_prime[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tK: ");
    for (int i = 0; i < sizeof(daa_signature.K); i++) {
        printf("%02x", daa_signature.K[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tL: ");
    for (int i = 0; i < sizeof(daa_signature.L); i++) {
        printf("%02x", daa_signature.L[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tE: ");
    for (int i = 0; i < sizeof(daa_signature.E); i++) {
        printf("%02x", daa_signature.E[i]);
    }
    printf("\n");
    printf("[UBI CRYPT]\tMessage: ");
    for (int i = 0; i < sizeof(daa_signature.message); i++) {
        printf("%02x", daa_signature.message[i]);
    }
    printf("\n");

    if (verify_daa_signature(daa_ctx, daa_signature) != 0) {
        fprintf(stderr, "Failed to verify DAA signature\n");
        free_daa_context(daa_ctx);
        shutdown_tpm(ctx);
        return EXIT_FAILURE;
    }
    printf("[UBI CRYPT]\tDAA Signature Verified Successfully\n");

    flush_context(ctx, daa_key.objectHandle);
    shutdown_tpm(ctx);
    free_daa_context(daa_ctx);

    return EXIT_SUCCESS;
}
