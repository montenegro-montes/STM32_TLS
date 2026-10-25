#ifndef STM32_MTC_CREDENTIAL_H
#define STM32_MTC_CREDENTIAL_H
#include "mtc_auth.h"
#define MTC_CRED_MAX_CERT 131072u
#define MTC_CRED_MAX_DNS 253u
#define MTC_CRED_MAX_SAN_NAMES 32u
#define MTC_CRED_MAX_REVOKED_RANGES 16u
#define MTC_CRED_OK 0
#define MTC_CRED_ERR_ARGUMENT (-14601)
#define MTC_CRED_ERR_LIMIT (-14602)
#define MTC_CRED_ERR_FORMAT (-14603)
#define MTC_CRED_ERR_AUTHORITY (-14604)
#define MTC_CRED_ERR_ISSUER (-14605)
#define MTC_CRED_ERR_SERIAL (-14606)
#define MTC_CRED_ERR_DATE (-14607)
#define MTC_CRED_ERR_NAME (-14608)
#define MTC_CRED_ERR_PURPOSE (-14609)
#define MTC_CRED_ERR_POLICY (-14610)
#define MTC_CRED_ERR_REVOKED (-14611)
#define MTC_CRED_ERR_INCLUSION (-14612)
#define MTC_CRED_ERR_SIGNATURE (-14613)
#define MTC_CRED_ERR_KEY (-14614)
#define MTC_CRED_ERR_CRYPTO (-14615)
typedef struct { uint64_t first, last; } MtcRevokedSerialRange;
typedef struct {
    const MtcRevokedSerialRange *revoked;
    size_t revoked_count;
} MtcCredentialPolicy;
typedef struct { uint8_t entry[MTC_MERKLE_MAX_ENTRY_BYTES]; } MtcCredentialWorkspace;
typedef struct {
    uint32_t verified;
    MtcSlice peer_spki, matched_dns;
    uint64_t serial, index, log_number, not_before, not_after;
    uint8_t subtree_root[32];
    unsigned signer_mask;
} MtcVerifiedCredential;

/* Restricted standalone v3/P-256/SHA-256 server credential verifier.
 * Authority must be obtained from mtc_authority_authenticate and kept immutable.
 * expected_dns is an explicit-length ASCII DNS name: no CN fallback, wildcards,
 * IP literals, NULs or trailing dot. Policy is required; an explicit empty list
 * means no locally configured revoked serials, not global revocation assurance.
 * Revoked ranges are inclusive, strictly ordered and disjoint.
 * now is the caller's current trusted/laboratory Unix time, not inferred here.
 * No overlapping buffers. Input certificate stays alive and immutable while
 * output views are used. Failure clears out, including any previously verified
 * key. Success authenticates this credential for this name/time/policy, NOT
 * TLS key possession or Finished/CertificateVerify, and NOT peer negotiation. */
int mtc_standalone_verify_credential(const MtcAuthority *authority,
    const uint8_t *certificate, size_t certificate_len,
    const char *expected_dns, size_t expected_dns_len, uint64_t now,
    const MtcCredentialPolicy *policy, MtcCredentialWorkspace *workspace,
    MtcVerifiedCredential *out);
#endif
