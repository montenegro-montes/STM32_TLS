#include "test_mtc_merkle.h"
#include "mtc_merkle.h"
#include "mtc_merkle_vectors.h"
#include <string.h>

volatile uint32_t mtc_selftest_done = 0, mtc_selftest_passed = 0;
volatile uint32_t mtc_selftest_checks = 0;
volatile uint32_t mtc_selftest_expected_checks = MTC_MERKLE_EXPECTED_CHECKS;
volatile uint32_t mtc_selftest_failures = 0, mtc_selftest_first_failure = 0;
volatile int mtc_selftest_result = -999;
volatile int mtc_selftest_expected = -999, mtc_selftest_actual = -999;
/* Test scratch stays off the small target stack. No measurements are taken. */
static uint8_t scratch[MTC_MERKLE_MAX_PROOF_BYTES + 32];

static void check(int actual, int expected)
{
    ++mtc_selftest_checks;
    if (actual != expected) {
        ++mtc_selftest_failures;
        if (mtc_selftest_first_failure == 0) {
            mtc_selftest_first_failure = mtc_selftest_checks;
            mtc_selftest_expected = expected;
            mtc_selftest_actual = actual;
        }
    }
}

int test_mtc_merkle_run(void)
{
    uint32_t i;
    uint8_t output[32], changed[32];
    int result;
    const MtcMerkleVector *v;
    mtc_selftest_done = mtc_selftest_passed = mtc_selftest_checks = 0;
    mtc_selftest_failures = mtc_selftest_first_failure = 0;
    mtc_selftest_result = mtc_selftest_expected = mtc_selftest_actual = -999;
    mtc_selftest_expected_checks = MTC_MERKLE_EXPECTED_CHECKS;
    for (i = 0; i < MTC_MERKLE_VECTOR_COUNT; ++i) {
        v = &mtc_merkle_vectors[i];
        result = mtc_merkle_leaf_hash(v->entry, v->entry_len, output);
        check(result == 0 ? memcmp(output, v->leaf, 32) : result, 0);
        result = mtc_merkle_evaluate(v->leaf, v->index, v->start, v->end,
                                     v->proof, v->proof_len, output);
        check(result == 0 ? memcmp(output, v->root, 32) : result, 0);
        check(mtc_merkle_verify(v->leaf, v->index, v->start, v->end,
                                v->proof, v->proof_len, v->root), 0);
        memcpy(changed, v->leaf, 32); changed[0] ^= 1;
        check(mtc_merkle_verify(changed, v->index, v->start, v->end,
                                v->proof, v->proof_len, v->root), MTC_MERKLE_ERR_ROOT);
        memcpy(changed, v->root, 32); changed[31] ^= 1;
        check(mtc_merkle_verify(v->leaf, v->index, v->start, v->end,
                                v->proof, v->proof_len, changed), MTC_MERKLE_ERR_ROOT);
        memcpy(scratch, v->proof, v->proof_len);
        memset(scratch + v->proof_len, 0, 32);
        check(mtc_merkle_evaluate(v->leaf, v->index, v->start, v->end,
                                  scratch, v->proof_len + 32, output), MTC_MERKLE_ERR_PROOF);
        check(mtc_merkle_evaluate(v->leaf, v->end, v->start, v->end,
                                  v->proof, v->proof_len, output), MTC_MERKLE_ERR_RANGE);
        check(mtc_merkle_evaluate(v->leaf, v->index, v->start, v->start,
                                  v->proof, v->proof_len, output), MTC_MERKLE_ERR_RANGE);
        if (v->proof_len != 0) {
            scratch[0] ^= 1;
            check(mtc_merkle_verify(v->leaf, v->index, v->start, v->end,
                                    scratch, v->proof_len, v->root), MTC_MERKLE_ERR_ROOT);
            check(mtc_merkle_evaluate(v->leaf, v->index, v->start, v->end,
                                      v->proof, v->proof_len - 32, output), MTC_MERKLE_ERR_PROOF);
            check(mtc_merkle_evaluate(v->leaf, v->index, v->start, v->end,
                                      v->proof, v->proof_len - 1, output), MTC_MERKLE_ERR_PROOF);
        }
    }
    v = &mtc_merkle_vectors[0];
    /* Invalid arguments and uint48/alignment boundaries (16 checks). */
    check(mtc_merkle_leaf_hash(NULL, 1, output), MTC_MERKLE_ERR_ARGUMENT);
    check(mtc_merkle_leaf_hash(v->entry, v->entry_len, NULL), MTC_MERKLE_ERR_ARGUMENT);
    check(mtc_merkle_leaf_hash(v->entry, MTC_MERKLE_MAX_ENTRY_BYTES + 1, output),
          MTC_MERKLE_ERR_ENTRY_SIZE);
    check(mtc_merkle_evaluate(NULL, 0, 0, 1, NULL, 0, output), MTC_MERKLE_ERR_ARGUMENT);
    check(mtc_merkle_evaluate(v->leaf, 0, 0, 1, NULL, 0, NULL), MTC_MERKLE_ERR_ARGUMENT);
    check(mtc_merkle_evaluate(v->leaf, 0, 0, 2, NULL, 32, output), MTC_MERKLE_ERR_ARGUMENT);
    check(mtc_merkle_evaluate(v->leaf, 0, 0, 2, scratch,
                              MTC_MERKLE_MAX_PROOF_BYTES + 32, output), MTC_MERKLE_ERR_PROOF);
    check(mtc_merkle_evaluate(v->leaf, 0, 0, MTC_MERKLE_UINT48_LIMIT,
                              NULL, 0, output), MTC_MERKLE_ERR_RANGE);
    check(mtc_merkle_evaluate(v->leaf, 1, 1, 3, scratch, 32, output), MTC_MERKLE_ERR_RANGE);
    check(mtc_merkle_evaluate(v->leaf, 0, 1, 2, NULL, 0, output), MTC_MERKLE_ERR_RANGE);
    check(mtc_merkle_evaluate(v->leaf, 0, 2, 1, NULL, 0, output), MTC_MERKLE_ERR_RANGE);
    check(mtc_merkle_verify(v->leaf, 0, 0, 1, NULL, 0, NULL), MTC_MERKLE_ERR_ARGUMENT);
    check(mtc_merkle_evaluate(v->leaf, MTC_MERKLE_UINT48_LIMIT, 0, 1,
                              NULL, 0, output), MTC_MERKLE_ERR_RANGE);
    check(mtc_merkle_evaluate(v->leaf, 0, 0, 1, NULL, 0, output), 0);
    memset(output, 0xa5, sizeof(output));
    check(mtc_merkle_evaluate(v->leaf, 0, 0, 2, NULL, 0, output), MTC_MERKLE_ERR_PROOF);
    memset(changed, 0xa5, sizeof(changed));
    check(memcmp(output, changed, sizeof(output)), 0);
    mtc_selftest_passed = mtc_selftest_failures == 0 &&
        mtc_selftest_checks == MTC_MERKLE_EXPECTED_CHECKS;
    mtc_selftest_result = mtc_selftest_passed ? 0 : -14100;
    mtc_selftest_done = 1;
    return mtc_selftest_result;
}
