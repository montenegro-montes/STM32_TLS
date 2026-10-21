#ifndef STM32_MTC_MERKLE_H
#define STM32_MTC_MERKLE_H
#include <stddef.h>
#include <stdint.h>

/* Local bounded primitive, not a certificate verifier or trust decision. */
#define MTC_MERKLE_HASH_SIZE 32u
#define MTC_MERKLE_MAX_NODES 48u
#define MTC_MERKLE_MAX_PROOF_BYTES (MTC_MERKLE_MAX_NODES * MTC_MERKLE_HASH_SIZE)
#define MTC_MERKLE_MAX_ENTRY_BYTES 4096u
#define MTC_MERKLE_UINT48_LIMIT (UINT64_C(1) << 48)

#define MTC_MERKLE_OK              0
#define MTC_MERKLE_ERR_ARGUMENT   (-14001)
#define MTC_MERKLE_ERR_RANGE      (-14002)
#define MTC_MERKLE_ERR_PROOF      (-14003)
#define MTC_MERKLE_ERR_ROOT       (-14004)
#define MTC_MERKLE_ERR_CRYPTO     (-14005)
#define MTC_MERKLE_ERR_ENTRY_SIZE (-14006)

/* SHA256(0x00 || serialized_entry). This does not parse MTCLogEntry.
 * Empty bytes are allowed at this primitive layer, not as an MTC credential.
 * The caller must supply the canonical entry, not certificate DER.
 * Output is written only on success. Buffers must not overlap. */
int mtc_merkle_leaf_hash(const uint8_t *entry, size_t entry_len,
                         uint8_t out[MTC_MERKLE_HASH_SIZE]);

/* proof is a raw concatenation of 32-byte sibling hashes, leaf to root.
 * Input leaf is ALREADY hashed. Bounds are absolute uint48 positions [start,end).
 * start must be aligned to the next power of two >= (end-start).
 * Output is written only on success. Buffers must not overlap. */
int mtc_merkle_evaluate(const uint8_t leaf[MTC_MERKLE_HASH_SIZE],
                        uint64_t index, uint64_t start, uint64_t end,
                        const uint8_t *proof, size_t proof_len,
                        uint8_t out[MTC_MERKLE_HASH_SIZE]);

/* expected_root must come from an independently authenticated source.
 * Equality alone does not establish MTC trust, identity, freshness or policy. */
int mtc_merkle_verify(const uint8_t leaf[MTC_MERKLE_HASH_SIZE],
                      uint64_t index, uint64_t start, uint64_t end,
                      const uint8_t *proof, size_t proof_len,
                      const uint8_t expected_root[MTC_MERKLE_HASH_SIZE]);
#endif
