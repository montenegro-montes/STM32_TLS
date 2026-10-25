#include "mtc_merkle.h"
#include "lab_metrics.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <string.h>

/* No recursion, filesystem, OpenSSL dependency or explicit heap allocation. */
static int hash_parts(uint8_t prefix, const uint8_t *first, size_t first_len,
                      const uint8_t *second, size_t second_len, uint8_t out[32])
{
    LAB_SCOPE(lab_scope, LAB_M_MERKLE_HASH, prefix, 65535u);

    wc_Sha256 sha;
    uint8_t digest[32];
    int result = wc_InitSha256(&sha);
    if (result != 0) return LAB_RETURN(lab_scope, (MTC_MERKLE_ERR_CRYPTO));
    result = wc_Sha256Update(&sha, &prefix, 1);
    if (result == 0 && first_len != 0)
        result = wc_Sha256Update(&sha, first, (word32)first_len);
    if (result == 0 && second_len != 0)
        result = wc_Sha256Update(&sha, second, (word32)second_len);
    if (result == 0) result = wc_Sha256Final(&sha, digest);
    wc_Sha256Free(&sha);
    if (result != 0) return LAB_RETURN(lab_scope, (MTC_MERKLE_ERR_CRYPTO));
    memcpy(out, digest, sizeof(digest));
    return LAB_RETURN(lab_scope, (MTC_MERKLE_OK));
}

int mtc_merkle_leaf_hash(const uint8_t *entry, size_t entry_len, uint8_t out[32])
{
    if (out == NULL || (entry == NULL && entry_len != 0))
        return MTC_MERKLE_ERR_ARGUMENT;
    if (entry_len > MTC_MERKLE_MAX_ENTRY_BYTES) return MTC_MERKLE_ERR_ENTRY_SIZE;
    return hash_parts(0, entry, entry_len, NULL, 0, out);
}

int mtc_merkle_evaluate(const uint8_t leaf[32], uint64_t index,
                        uint64_t start, uint64_t end,
                        const uint8_t *proof, size_t proof_len, uint8_t out[32])
{
    uint64_t alignment = 1, width, fn, sn;
    uint8_t current[32], next[32];
    size_t offset;
    int result;
    if (leaf == NULL || out == NULL || (proof == NULL && proof_len != 0))
        return MTC_MERKLE_ERR_ARGUMENT;
    if (start >= end || end >= MTC_MERKLE_UINT48_LIMIT ||
        index < start || index >= end) return MTC_MERKLE_ERR_RANGE;
    width = end - start;
    while (alignment < width) alignment <<= 1;
    if (start % alignment != 0) return MTC_MERKLE_ERR_RANGE;
    if (proof_len > MTC_MERKLE_MAX_PROOF_BYTES || proof_len % 32 != 0)
        return MTC_MERKLE_ERR_PROOF;
    fn = index - start;
    sn = width - 1;
    memcpy(current, leaf, sizeof(current));
    for (offset = 0; offset < proof_len; offset += 32) {
        if (sn == 0) return MTC_MERKLE_ERR_PROOF;
        if ((fn & 1) != 0 || fn == sn) {
            result = hash_parts(1, proof + offset, 32, current, 32, next);
            /* This branch cannot have fn==0 while sn!=0. */
            while ((fn & 1) == 0) { fn >>= 1; sn >>= 1; }
        } else {
            result = hash_parts(1, current, 32, proof + offset, 32, next);
        }
        if (result != MTC_MERKLE_OK) return result;
        memcpy(current, next, sizeof(current));
        fn >>= 1;
        sn >>= 1;
    }
    if (sn != 0) return MTC_MERKLE_ERR_PROOF;
    memcpy(out, current, sizeof(current));
    return MTC_MERKLE_OK;
}

int mtc_merkle_verify(const uint8_t leaf[32], uint64_t index,
                      uint64_t start, uint64_t end,
                      const uint8_t *proof, size_t proof_len,
                      const uint8_t expected_root[32])
{
    uint8_t root[32];
    int result;
    if (expected_root == NULL) return MTC_MERKLE_ERR_ARGUMENT;
    result = mtc_merkle_evaluate(leaf, index, start, end, proof, proof_len, root);
    if (result != MTC_MERKLE_OK) return result;
    return memcmp(root, expected_root, sizeof(root)) == 0 ?
        MTC_MERKLE_OK : MTC_MERKLE_ERR_ROOT;
}
