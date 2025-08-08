// SPDX-License-Identifier: MIT
#ifndef __TEMPLATES_H__
#define __TEMPLATES_H__

#include <ibmtss/tss.h>
#include <ibmtss/tssutils.h>

/**
 * @brief Populates a TPM2B_PUBLIC template for DAA key creation.
 * @param public_template Output key template.
 * @param policy_digest Digest to bind into the key.
 */
void daa_key_template(TPM2B_PUBLIC* public_template, TPM2B_DIGEST* policy_digest);

#endif // __TEMPLATES_H__
