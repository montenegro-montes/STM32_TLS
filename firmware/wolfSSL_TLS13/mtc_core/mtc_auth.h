#ifndef STM32_MTC_AUTH_H
#define STM32_MTC_AUTH_H
#include "mtc_codec.h"
#define MTC_AUTH_MAX_CERT 65536u
#define MTC_AUTH_MAX_CONFIG 8192u
#define MTC_AUTH_MAX_ID_TEXT 80u
#define MTC_AUTH_OK 0
#define MTC_AUTH_ERR_ARGUMENT (-14401)
#define MTC_AUTH_ERR_PIN (-14402)
#define MTC_AUTH_ERR_FORMAT (-14403)
#define MTC_AUTH_ERR_POLICY (-14404)
#define MTC_AUTH_ERR_DATE (-14405)
#define MTC_AUTH_ERR_SIGNATURE (-14406)
#define MTC_AUTH_ERR_CRYPTO (-14407)
#define MTC_AUTH_ERR_LIMIT (-14408)

typedef struct { uint8_t root_sha256[32], authority_sha256[32]; } MtcTrustPins;
typedef struct {
    char text[MTC_AUTH_MAX_ID_TEXT];
    uint8_t binary[MTC_CODEC_MAX_SIGNER_ID]; size_t binary_len;
    MtcSlice spki;
} MtcTrustedSigner;
typedef struct {
    uint32_t authenticated;
    char ca_id[MTC_AUTH_MAX_ID_TEXT];
    uint8_t ca_binary[MTC_CODEC_MAX_SIGNER_ID]; size_t ca_binary_len;
    uint64_t log_number, min_serial, max_serial, valid_from, valid_until;
    MtcTrustedSigner signers[2];
} MtcAuthority;
typedef struct { uint8_t codec_scratch[MTC_MERKLE_MAX_ENTRY_BYTES]; } MtcAuthWorkspace;

/* Trusted pins must be provisioned independently of received data. Restricted
 * direct-root, v3, P-256/SHA-256 profile; exact CA + one distinct signer policy.
 * now is an explicit trusted/laboratory Unix time; no global clock is changed.
 * workspace is caller-owned. All borrowed input buffers must remain immutable
 * for the lifetime of out. Do not serialize/modify out or forge its marker.
 * Failure INVALIDATES out, so an earlier authority cannot be reused by mistake. */
int mtc_authority_authenticate(const uint8_t *root, size_t root_len,
                               const uint8_t *ca, size_t ca_len,
                               const uint8_t *config, size_t config_len,
                               const MtcTrustPins *pins, uint64_t now,
                               MtcAuthWorkspace *workspace, MtcAuthority *out);
/* Read-only marker, scope and validity check; does not authenticate new data. */
int mtc_authority_is_current(const MtcAuthority *authority, uint64_t now);
/* Authenticates signatures on the supplied subtree root, with timestamp zero.
 * This does not establish leaf membership, hostname/leaf validity, revocation
 * policy, checkpoint freshness, or TLS peer authentication. The caller supplies
 * current trusted/laboratory time on each use. Output mask is 3 only on success. */
int mtc_auth_verify_subtree(const MtcAuthority *authority,
                           const uint8_t *proof, size_t proof_len,
                           const uint8_t root[32], uint64_t now, unsigned *verified_mask);
#endif
