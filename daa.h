// SPDX-License-Identifier: MIT
#ifndef __DAA_H__
#define __DAA_H__

#include "defines.h"

#include <ibmtss/tss.h>
#include <ibmtss/tssutils.h>
#include <stdint.h>

/**
 * @brief Allocates and initializes a new DAA_CONTEXT object.
 * @return Pointer to the new context or NULL on failure.
 */
DAA_CONTEXT* new_daa_context();

/**
 * @brief Frees memory allocated to a DAA context.
 * @param ctx Pointer to the context to free.
 */
void free_daa_context(DAA_CONTEXT* ctx);

/**
 * @brief Verifies a DAA credential using the issuer's key.
 * @param ctx DAA context.
 * @param daa_issuer_key Issuer public key.
 * @param daa_credential Credential to verify.
 * @param daa_public_key Claimed public key.
 * @return 0 on valid credential, non-zero otherwise.
 */
int verify_daa_credential(DAA_CONTEXT* ctx, issuer_key daa_issuer_key,
                          DAA_CREDENTIAL daa_credential, EC_POINT daa_public_key);

/**
 * @brief Verifies the Schnorr proof inside the DAA credential.
 * @param ctx DAA context.
 * @param daa_credential Credential containing the proof.
 * @param daa_public_key Public key being proven.
 * @return 0 on valid proof, non-zero otherwise.
 */
int verify_schnorr_proof(DAA_CONTEXT* ctx, DAA_CREDENTIAL daa_credential, EC_POINT daa_public_key);

/**
 * @brief Generates a DAA signature for a given message.
 * @param daa_ctx DAA context.
 * @param ctx TSS context for TPM access.
 * @param daa_credential DAA credential.
 * @param daa_handle TPM handle for DAA key.
 * @param message Message to be signed (32 bytes).
 * @param daa_signature Output signature structure.
 * @return 0 on success, non-zero on failure.
 */
int daa_sign(DAA_CONTEXT* daa_ctx, TSS_CONTEXT* ctx, DAA_CREDENTIAL daa_credential,
             TPM_HANDLE daa_handle, uint8_t* message, DAA_SIGNATURE* daa_signature);

/**
 * @brief Creates a new TPM policy digest for DAA keys.
 * @param policy Output buffer for policy digest.
 * @return 0 on success, non-zero on failure.
 */
int create_daa_key_policy(TPM2B_DIGEST* policy);

int sign_policy(TPM2B_DIGEST* policy);

int commit_policy(TPM2B_DIGEST* policy);

/**
 * @brief Verifies a DAA signature.
 * @param daa_ctx DAA context.
 * @param daa_signature Signature to verify.
 * @return 0 if the signature is valid, non-zero otherwise.
 */
int verify_daa_signature(DAA_CONTEXT* daa_ctx, DAA_SIGNATURE daa_signature);

#endif // __DAA_H__
