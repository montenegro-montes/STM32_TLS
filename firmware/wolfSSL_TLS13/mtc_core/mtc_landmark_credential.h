#ifndef STM32_MTC_LANDMARK_CREDENTIAL_H
#define STM32_MTC_LANDMARK_CREDENTIAL_H
#include "mtc_credential.h"
#include "mtc_landmark.h"
/* Complete restricted landmark credential validation against independently
 * provisioned roots. Reuses standalone identity, purpose, dates, revocation,
 * serial/log/issuer and P-256 SPKI checks. Requires exact individual selection
 * and a signature-free proof; no standalone fallback. Failure clears out.
 * Inputs/policy/store/workspace/output must be disjoint and immutable. Output
 * views borrow certificate storage. signer_mask is ZERO on landmark success:
 * trust came from the pinned root store, not cosignatures on this certificate.
 * verified authenticates this credential only, not TLS possession, actual
 * negotiation, CertificateVerify, Finished or production RP update policy. */
int mtc_landmark_verify_credential(const MtcAuthority *authority,
    const MtcLandmarkStore *store, const uint8_t *selected_id, size_t selected_id_len,
    const uint8_t *certificate, size_t certificate_len,
    const char *expected_dns, size_t expected_dns_len, uint64_t now,
    const MtcCredentialPolicy *policy, MtcCredentialWorkspace *workspace,
    MtcVerifiedCredential *out);
#endif
