// SPDX-License-Identifier: MIT
#ifndef __TPM_FUNCS_H__
#define __TPM_FUNCS_H__

#include <ibmtss/tss.h>
#include <ibmtss/tssutils.h>

/**
 * @brief Initializes and starts the TPM (physical or simulator).
 * @param ctx Pointer to TSS context to initialize.
 * @param locality Optional locality string.
 * @return Initialized TSS_CONTEXT*.
 */
TSS_CONTEXT* start_tpm(TSS_CONTEXT* ctx, const char* locality);

/**
 * @brief Shuts down and frees TPM resources.
 * @param ctx TSS context to shut down.
 */
void shutdown_tpm(TSS_CONTEXT* ctx);

/**
 * @brief Creates a primary TPM key.
 * @param ctx TSS context.
 * @param public_template Key template to use.
 * @param Hierarchy TPM hierarchy to create key under.
 * @return Output from TPM2_CreatePrimary.
 */
CreatePrimary_Out create_primary(TSS_CONTEXT* ctx, TPM2B_PUBLIC public_template,
                                 TPMI_RH_HIERARCHY Hierarchy);

/**
 * @brief Executes the TPM2_Commit command for ECC operations.
 */
Commit_Out commit(TSS_CONTEXT* ctx, TPM_HANDLE key, TPM2B_ECC_POINT* point,
                  const TPMI_SH_POLICY session, TPM2B_SENSITIVE_DATA* secret,
                  TPM2B_ECC_PARAMETER* param);

/**
 * @brief Executes the TPM2_Hash command.
 */
Hash_Out hash(TSS_CONTEXT* ctx, TPM2B_MAX_BUFFER* buffer, TPM_HANDLE hierarchy,
              TPMI_ALG_HASH hashAlg);

/**
 * @brief Executes the TPM2_Sign command.
 */
Sign_Out sign(TSS_CONTEXT* ctx, TPM_HANDLE key, StartAuthSession_Out session,
              TPMT_SIG_SCHEME* scheme, Hash_Out hash);

/**
 * @brief Starts an authorization session.
 */
StartAuthSession_Out auth_session(TSS_CONTEXT* ctx, TPMI_SH_POLICY session_type);

/**
 * @brief Flushes a handle from TPM's transient memory.
 */
void flush_context(TSS_CONTEXT* ctx, TPM_HANDLE handle);

/**
 * @brief Applies a TPM2_PolicyCommandCode to a session.
 */
TPM_RC policy_command_code(TSS_CONTEXT* ctx, StartAuthSession_Out session, TPM_CC commandCode);

/**
 * @brief Applies a TPM2_PolicyOR condition on multiple digests.
 */
TPM_RC policy_or(TSS_CONTEXT* ctx, StartAuthSession_Out session, TPM2B_DIGEST* digestArray,
                 size_t len);

#endif // __TPM_FUNCS_H__
