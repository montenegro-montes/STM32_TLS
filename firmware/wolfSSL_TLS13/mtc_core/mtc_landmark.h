#ifndef STM32_MTC_LANDMARK_H
#define STM32_MTC_LANDMARK_H
#include "mtc_auth.h"
#define MTC_LANDMARK_MAX_SUBTREES 16u
#define MTC_LANDMARK_MAX_MTS1 (6u+46u*MTC_LANDMARK_MAX_SUBTREES)
#define MTC_LANDMARK_MAX_ID (MTC_CODEC_MAX_SIGNER_ID+11u)
#define MTC_LANDMARK_ERR_ARGUMENT (-15201)
#define MTC_LANDMARK_ERR_LIMIT (-15202)
#define MTC_LANDMARK_ERR_FORMAT (-15203)
#define MTC_LANDMARK_ERR_PIN (-15204)
#define MTC_LANDMARK_ERR_SCOPE (-15205)
#define MTC_LANDMARK_ERR_DATE (-15206)
#define MTC_LANDMARK_ERR_SELECTION (-15207)
#define MTC_LANDMARK_ERR_PROOF (-15208)
#define MTC_LANDMARK_ERR_CRYPTO (-15209)
#define MTC_LANDMARK_ERR_STATE (-15210)
#define MTC_LANDMARK_ERR_PROFILE (-15211)
typedef struct {
    uint8_t ca_binary[MTC_CODEC_MAX_SIGNER_ID], mts1_sha256[32];
    size_t ca_binary_len;
    uint16_t log_number;
    uint64_t retained_landmark, valid_from, valid_until;
} MtcLandmarkProvision;
typedef struct { uint64_t start, end; uint8_t root[32]; } MtcLandmarkSubtree;
typedef struct {
    uint32_t provisioned;
    uint8_t ca_binary[MTC_CODEC_MAX_SIGNER_ID];
    size_t ca_binary_len, count;
    uint16_t log_number;
    uint64_t retained_landmark, valid_from, valid_until;
    MtcLandmarkSubtree subtrees[MTC_LANDMARK_MAX_SUBTREES];
} MtcLandmarkStore;
typedef struct {
    uint32_t verified;
    uint64_t index, start, end;
    uint8_t root[32];
} MtcLandmarkEvidence;
/* Caller provisions ALL metadata and the MTS1 digest independently of the peer.
 * MTS1 is not signed. Its pin does not validate an RP's checkpoint/schedule or
 * bind metadata acquired from a peer. One exact retained landmark per store;
 * its ordered, non-overlapping subtree list must be approved out of band.
 * The public offline fixture is a test provision, not a production RP update.
 * Disjoint immutable inputs; failure invalidates the whole output store. */
int mtc_landmark_import(const MtcAuthority *authority,
    const MtcLandmarkProvision *provision, const uint8_t *mts1, size_t length,
    uint64_t now, MtcLandmarkStore *out);
/* kind 1: exact individual caID.1.N.L; kind 2: request group caID.2.N.L.
 * Success publishes bytes and written; failure leaves bytes untouched and
 * clears written. A group ID is never accepted as an individual selection. */
int mtc_landmark_anchor_id(const MtcLandmarkStore *store, unsigned kind,
    uint64_t now, uint8_t *out, size_t capacity, size_t *written);
/* Membership ONLY for a canonical v3 entry and signature-free landmark proof.
 * Does not validate certificate name/dates/purpose/revocation/SPKI, possession,
 * negotiation, native CertificateVerify or Finished. The selected individual
 * ID is an explicit caller input; this module has no TLS negotiation hook.
 * Authority/store/input buffers must stay immutable. Failure clears evidence. */
int mtc_landmark_verify_entry(const MtcAuthority *authority,
    const MtcLandmarkStore *store, const uint8_t *selected_id, size_t id_len,
    uint64_t index, const uint8_t *entry, size_t entry_len,
    const uint8_t *proof, size_t proof_len, uint64_t now, MtcLandmarkEvidence *out);
#endif
