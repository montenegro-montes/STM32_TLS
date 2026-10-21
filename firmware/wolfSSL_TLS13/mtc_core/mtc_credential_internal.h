#ifndef STM32_MTC_CREDENTIAL_INTERNAL_H
#define STM32_MTC_CREDENTIAL_INTERNAL_H
#include "mtc_credential.h"
/* Private parser boundary. Every field is UNAUTHENTICATED until a public
 * standalone/landmark verifier completes its own root trust checks. This
 * function never sets verified or signer_mask. It must not feed a TLS key
 * importer directly. Inputs/workspace/output must be disjoint and immutable
 * while borrowed views are used. Failure clears all prepared output. */
typedef struct {
    MtcVerifiedCredential candidate;
    MtcSlice proof_wire, inclusion;
    uint64_t start, end;
    size_t entry_len;
} MtcCredentialPrepared;
int mtc_credential_prepare_unverified(const MtcAuthority *authority,
    const uint8_t *certificate, size_t certificate_len,
    const char *expected_dns, size_t expected_dns_len, uint64_t now,
    const MtcCredentialPolicy *policy, MtcCredentialWorkspace *workspace,
    MtcCredentialPrepared *out);
#endif
