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

#include "templates.h"

#include <ibmtss/tss.h>
#include <ibmtss/tssutils.h>

/**
 * Populate a TPM2B_PUBLIC template for an ECDAA key on curve BN_P256.
 *
 * Parameters:
 * - public_template: Output template to be filled.
 * - policy_digest: Optional policy digest; if NULL, no policy is set.
 */
void daa_key_template(TPM2B_PUBLIC* public_template, TPM2B_DIGEST* policy_digest) {

    public_template->publicArea.type                 = TPM_ALG_ECC;
    public_template->publicArea.nameAlg              = TPM_ALG_SHA256;
    public_template->publicArea.objectAttributes.val = TPMA_OBJECT_SENSITIVEDATAORIGIN;
    public_template->publicArea.objectAttributes.val |= TPMA_OBJECT_USERWITHAUTH;
    public_template->publicArea.objectAttributes.val &= ~TPMA_OBJECT_ADMINWITHPOLICY;
    public_template->publicArea.objectAttributes.val |= TPMA_OBJECT_SIGN;
    public_template->publicArea.objectAttributes.val &= ~TPMA_OBJECT_DECRYPT;
    public_template->publicArea.objectAttributes.val |= TPMA_OBJECT_RESTRICTED;

    if (policy_digest == NULL) {
        public_template->publicArea.authPolicy.t.size = 0;
    } else {
        public_template->publicArea.authPolicy = *policy_digest;
    }

    public_template->publicArea.parameters.eccDetail.symmetric.algorithm          = TPM_ALG_NULL;
    public_template->publicArea.parameters.eccDetail.scheme.scheme                = TPM_ALG_ECDAA;
    public_template->publicArea.parameters.eccDetail.scheme.details.ecdaa.hashAlg = TPM_ALG_SHA256;
    public_template->publicArea.parameters.eccDetail.scheme.details.ecdaa.count   = 1;
    public_template->publicArea.parameters.eccDetail.curveID                      = TPM_ECC_BN_P256;
    public_template->publicArea.parameters.eccDetail.kdf.scheme                   = TPM_ALG_NULL;
    public_template->publicArea.unique.ecc.x.t.size                               = 0;
    public_template->publicArea.unique.ecc.y.t.size                               = 0;
}