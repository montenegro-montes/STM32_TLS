#ifndef STM32_MTC_CODEC_H
#define STM32_MTC_CODEC_H
#include "mtc_merkle.h"

/* Bounded v3/SHA-256 laboratory profile, not a trust or TLS verifier. */
#define MTC_CODEC_MAX_EXTENSIONS 512u
#define MTC_CODEC_MAX_PROOF 131072u
#define MTC_CODEC_MAX_TBS 4096u
#define MTC_CODEC_MAX_SIGNERS 8u
#define MTC_CODEC_MAX_SIGNER_ID 64u
#define MTC_CODEC_MAX_SIGNATURE 50000u
#define MTC_CODEC_MAX_DER_DEPTH 12u
#define MTC_CODEC_MAX_DER_NODES 512u
#define MTC_CODEC_MAX_X509_EXTENSIONS 32u
#define MTC_CODEC_OK 0
#define MTC_CODEC_ERR_ARGUMENT (-14201)
#define MTC_CODEC_ERR_LIMIT (-14202)
#define MTC_CODEC_ERR_WIRE (-14203)
#define MTC_CODEC_ERR_CANONICAL (-14204)
#define MTC_CODEC_ERR_DER (-14205)
#define MTC_CODEC_ERR_PROFILE (-14206)
#define MTC_CODEC_ERR_CAPACITY (-14207)
#define MTC_CODEC_ERR_CRYPTO (-14208)

typedef struct { const uint8_t *data; size_t len; } MtcSlice;
void mtc_codec_set_extended_profile(unsigned enabled);
unsigned mtc_codec_extended_profile(void);
typedef struct { MtcSlice identity, signature; } MtcCosignature;
typedef struct {
    MtcSlice extensions, inclusion;
    uint64_t start, end;
    size_t signature_count;
    MtcCosignature signatures[MTC_CODEC_MAX_SIGNERS];
} MtcProofView;
typedef struct {
    MtcSlice extensions, payload;
    uint16_t entry_type;
} MtcLogEntryView;

/* Views borrow input storage: keep it alive and immutable. On failure neither
 * output structs nor output buffers/lengths are published. Buffers must not
 * overlap. These functions do not authenticate roots, signatures, or identity. */
int mtc_proof_parse(const uint8_t *wire, size_t len, MtcProofView *out);
int mtc_log_entry_parse(const uint8_t *wire, size_t len, MtcLogEntryView *out);
/* tbs is the complete DER TBSCertificate SEQUENCE, not a full Certificate.
 * Retains v3 version, issuer, validity, subject and optional fields byte-for-byte.
 * Omits serial/signature; retains SPKI algorithm and hashes the complete SPKI.
 * mtc_extensions are exact TLS vector contents, without their uint16 prefix. */
int mtc_log_entry_from_tbs(const uint8_t *tbs, size_t tbs_len,
                           const uint8_t *mtc_extensions, size_t extensions_len,
                           uint8_t *out, size_t capacity, size_t *written);
#endif
