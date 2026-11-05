#include "test_mtc_codec.h"
#include "mtc_codec.h"
#include "test_mtc_merkle.h"
#include "mtc_codec_vectors.h"
#include <string.h>

volatile uint32_t mtc_codec_done = 0, mtc_codec_passed = 0;
volatile uint32_t mtc_codec_checks = 0, mtc_codec_expected_checks = MTC_CODEC_EXPECTED_CHECKS;
volatile uint32_t mtc_codec_failures = 0, mtc_codec_first_failure = 0;
volatile uint32_t mtc_codec_phase = 0, mtc_codec_vector = 0, mtc_codec_offset = 0;
volatile uint32_t mtc_codec_failure_phase = 0, mtc_codec_failure_vector = 0, mtc_codec_failure_offset = 0;
volatile int mtc_codec_result = -999, mtc_codec_expected = -999, mtc_codec_actual = -999;
volatile int mtc_codec_merkle_result = -999;
/* Explicit test-only BSS, avoiding large automatic arrays on the target. */
/* The roundtrip buffer holds only the bundled proof vectors, not an arbitrary wire proof. */
_Static_assert(sizeof(cp1)<=sizeof(cp0) && sizeof(cp2)<=sizeof(cp0) &&
               sizeof(cp3)<=sizeof(cp0) && sizeof(cp4)<=sizeof(cp0),
               "Update offline roundtrip capacity for larger proof vectors");
static uint8_t output[MTC_MERKLE_MAX_ENTRY_BYTES], roundtrip[sizeof(cp0)];
static MtcProofView parsed;
static MtcLogEntryView parsed_entry;

static void check(int actual, int expected)
{
    ++mtc_codec_checks;
    if (actual != expected) {
        ++mtc_codec_failures;
        if (mtc_codec_first_failure == 0) {
            mtc_codec_first_failure = mtc_codec_checks;
            mtc_codec_expected = expected; mtc_codec_actual = actual;
            mtc_codec_failure_phase = mtc_codec_phase;
            mtc_codec_failure_vector = mtc_codec_vector;
            mtc_codec_failure_offset = mtc_codec_offset;
        }
    }
}
static int filled(const void *buffer, size_t len, uint8_t value)
{
    const uint8_t *p = (const uint8_t *)buffer;
    size_t i;
    for (i = 0; i < len; ++i) if (p[i] != value) return 0;
    return 1;
}
static int append(size_t *offset, const uint8_t *data, size_t len)
{
    if (*offset > sizeof(roundtrip) || len > sizeof(roundtrip) - *offset) return 0;
    if (len != 0) memcpy(roundtrip + *offset, data, len);
    *offset += len; return 1;
}
static int put(size_t *offset, uint64_t value, unsigned width)
{
    uint8_t bytes[6];
    unsigned i;
    for (i = width; i != 0; --i) { bytes[i - 1] = (uint8_t)value; value >>= 8; }
    return append(offset, bytes, width);
}
static int proof_matches(const ProofVector *v)
{
    size_t i, signature_bytes = 0, n = 0;
    if (parsed.start != v->start || parsed.end != v->end ||
        parsed.signature_count != v->signatures || parsed.extensions.len != v->ext_len ||
        parsed.inclusion.len != v->inclusion_len ||
        memcmp(parsed.extensions.data, v->extensions, v->ext_len) != 0 ||
        memcmp(parsed.inclusion.data, v->inclusion, v->inclusion_len) != 0) return 0;
    for (i = 0; i < parsed.signature_count; ++i)
        signature_bytes += 3 + parsed.signatures[i].identity.len + parsed.signatures[i].signature.len;
    if (!put(&n, parsed.extensions.len, 2) || !append(&n, parsed.extensions.data, parsed.extensions.len) ||
        !put(&n, parsed.start, 6) || !put(&n, parsed.end, 6) ||
        !put(&n, parsed.inclusion.len, 2) || !append(&n, parsed.inclusion.data, parsed.inclusion.len) ||
        !put(&n, signature_bytes, 3)) return 0;
    for (i = 0; i < parsed.signature_count; ++i) {
        MtcCosignature *s = &parsed.signatures[i];
        if (!put(&n, s->identity.len, 1) || !append(&n, s->identity.data, s->identity.len) ||
            !put(&n, s->signature.len, 2) || !append(&n, s->signature.data, s->signature.len)) return 0;
    }
    return n == v->len && memcmp(roundtrip, v->wire, n) == 0;
}
int test_mtc_codec_run(void)
{
    size_t i, j, written;
    uint8_t digest[32];
    int result;
    mtc_codec_done = mtc_codec_passed = mtc_codec_checks = 0;
    mtc_codec_failures = mtc_codec_first_failure = 0;
    mtc_codec_failure_phase = mtc_codec_failure_vector = mtc_codec_failure_offset = 0;
    mtc_codec_result = mtc_codec_expected = mtc_codec_actual = -999;
    mtc_codec_expected_checks = MTC_CODEC_EXPECTED_CHECKS;
    mtc_codec_merkle_result = test_mtc_merkle_run();
    mtc_codec_phase = 1;
    for (i = 0; i < sizeof(codec_proofs) / sizeof(codec_proofs[0]); ++i) {
        const ProofVector *v = &codec_proofs[i];
        mtc_codec_vector = (uint32_t)i; mtc_codec_offset = 0;
        result = mtc_proof_parse(v->wire, v->len, &parsed);
        check(result, 0); check(result == 0 && proof_matches(v), 1);
        /* Every strict prefix must be rejected without publishing a view. */
        for (j = 0; j < v->len; ++j) {
            mtc_codec_offset = (uint32_t)j;
            memset(&parsed, 0xa5, sizeof(parsed));
            check(mtc_proof_parse(v->wire, j, &parsed) != 0, 1);
            check(filled(&parsed, sizeof(parsed), 0xa5), 1);
        }
    }
    mtc_codec_phase = 2;
    for (i = 0; i < sizeof(codec_tbs) / sizeof(codec_tbs[0]); ++i) {
        const TbsVector *v = &codec_tbs[i];
        mtc_codec_vector = (uint32_t)i; mtc_codec_offset = 0;
        memset(output, 0xa5, sizeof(output)); memset(digest, 0xa5, sizeof(digest)); written = 0;
        result = mtc_log_entry_from_tbs(v->tbs, v->tbs_len, v->extensions, v->ext_len,
                                        output, sizeof(output), &written);
        check(result, 0); check(written == v->entry_len, 1);
        check(memcmp(output, v->entry, v->entry_len), 0);
        check(mtc_log_entry_parse(output, written, &parsed_entry), 0);
        check(mtc_merkle_leaf_hash(output, written, digest), 0);
        check(memcmp(digest, v->leaf, sizeof(digest)), 0);
        check(filled(output + v->entry_len, sizeof(output) - v->entry_len, 0xa5), 1);
    }
    mtc_codec_phase = 3;
    for (i = 0; i < sizeof(codec_entries) / sizeof(codec_entries[0]); ++i) {
        const EntryVector *v = &codec_entries[i];
        size_t ext_len = ((size_t)v->wire[0] << 8) | v->wire[1];
        mtc_codec_vector = (uint32_t)i; mtc_codec_offset = 0;
        result = mtc_log_entry_parse(v->wire, v->len, &parsed_entry); check(result, 0);
        check(result == 0 && parsed_entry.entry_type == v->type &&
              parsed_entry.extensions.len == ext_len &&
              parsed_entry.payload.len == v->len - 4 - ext_len &&
              memcmp(parsed_entry.extensions.data, v->wire + 2, ext_len) == 0 &&
              memcmp(parsed_entry.payload.data, v->wire + 4 + ext_len, parsed_entry.payload.len) == 0, 1);
    }
    mtc_codec_phase = 4;
    for (i = 0; i < sizeof(codec_bad) / sizeof(codec_bad[0]); ++i) {
        const BadVector *v = &codec_bad[i];
        mtc_codec_vector = (uint32_t)i; mtc_codec_offset = 0;
        memset(&parsed, 0xa5, sizeof(parsed)); memset(&parsed_entry, 0xa5, sizeof(parsed_entry));
        memset(output, 0xa5, sizeof(output)); written = 123;
        if (v->kind == 0) {
            check(mtc_proof_parse(v->wire, v->len, &parsed) != 0, 1);
            check(filled(&parsed, sizeof(parsed), 0xa5), 1);
        } else if (v->kind == 1) {
            check(mtc_log_entry_parse(v->wire, v->len, &parsed_entry) != 0, 1);
            check(filled(&parsed_entry, sizeof(parsed_entry), 0xa5), 1);
        } else {
            check(mtc_log_entry_from_tbs(v->wire, v->len, v->extensions, v->ext_len,
                                         output, sizeof(output), &written) != 0, 1);
            check(filled(output, sizeof(output), 0xa5) && written == 123, 1);
        }
    }
    mtc_codec_phase = 5;
    for (i = 0; i < 2; ++i) {
        const ProofVector *p = &codec_proofs[i]; const TbsVector *t = &codec_tbs[i];
        const uint8_t *expected_root = i == 0 ? codec_root0 : codec_root1;
        mtc_codec_vector = (uint32_t)i; mtc_codec_offset = 0;
        result = mtc_proof_parse(p->wire, p->len, &parsed); written = 0;
        if (result == 0) result = mtc_log_entry_from_tbs(t->tbs, t->tbs_len,
            parsed.extensions.data, parsed.extensions.len, output, sizeof(output), &written);
        if (result == 0) result = mtc_merkle_leaf_hash(output, written, digest);
        check(result, 0);
        if (result == 0) result = mtc_merkle_verify(digest, 0, parsed.start, parsed.end,
            parsed.inclusion.data, parsed.inclusion.len, expected_root);
        check(result, 0);
    }
    mtc_codec_phase = 6; mtc_codec_vector = mtc_codec_offset = 0;
    check(mtc_proof_parse(NULL, 0, &parsed), MTC_CODEC_ERR_ARGUMENT);
    check(mtc_proof_parse(codec_proofs[0].wire, codec_proofs[0].len, NULL), MTC_CODEC_ERR_ARGUMENT);
    check(mtc_proof_parse(codec_proofs[0].wire, MTC_CODEC_MAX_PROOF + 1, &parsed), MTC_CODEC_ERR_LIMIT);
    check(mtc_log_entry_parse(NULL, 0, &parsed_entry), MTC_CODEC_ERR_ARGUMENT);
    check(mtc_log_entry_parse(codec_entries[0].wire, codec_entries[0].len, NULL), MTC_CODEC_ERR_ARGUMENT);
    check(mtc_log_entry_parse(codec_entries[0].wire, MTC_MERKLE_MAX_ENTRY_BYTES + 1, &parsed_entry), MTC_CODEC_ERR_LIMIT);
    check(mtc_log_entry_from_tbs(NULL, 0, NULL, 0, output, sizeof(output), &written), MTC_CODEC_ERR_ARGUMENT);
    check(mtc_log_entry_from_tbs(codec_tbs[0].tbs, codec_tbs[0].tbs_len, NULL, 1,
                                  output, sizeof(output), &written), MTC_CODEC_ERR_ARGUMENT);
    check(mtc_log_entry_from_tbs(codec_tbs[0].tbs, codec_tbs[0].tbs_len, NULL, 0,
                                  NULL, 0, &written), MTC_CODEC_ERR_ARGUMENT);
    check(mtc_log_entry_from_tbs(codec_tbs[0].tbs, codec_tbs[0].tbs_len, NULL, 0,
                                  output, sizeof(output), NULL), MTC_CODEC_ERR_ARGUMENT);
    check(mtc_log_entry_from_tbs(codec_tbs[0].tbs, MTC_CODEC_MAX_TBS + 1, NULL, 0,
                                  output, sizeof(output), &written), MTC_CODEC_ERR_LIMIT);
    check(mtc_log_entry_from_tbs(codec_tbs[0].tbs, codec_tbs[0].tbs_len, codec_tbs[0].tbs,
                                  MTC_CODEC_MAX_EXTENSIONS + 1, output, sizeof(output), &written), MTC_CODEC_ERR_LIMIT);
    memset(output, 0xa5, sizeof(output)); written = 123;
    check(mtc_log_entry_from_tbs(codec_tbs[0].tbs, codec_tbs[0].tbs_len,
        codec_tbs[0].extensions, codec_tbs[0].ext_len, output, codec_tbs[0].entry_len - 1, &written), MTC_CODEC_ERR_CAPACITY);
    check(filled(output, sizeof(output), 0xa5), 1); check(written == 123, 1);
    check(mtc_log_entry_parse(codec_entries[0].wire, 3, &parsed_entry), MTC_CODEC_ERR_WIRE);
    mtc_codec_passed = mtc_codec_merkle_result == 0 && mtc_codec_failures == 0 &&
                      mtc_codec_checks == MTC_CODEC_EXPECTED_CHECKS;
    mtc_codec_result = mtc_codec_passed ? 0 : -14300;
    mtc_codec_done = 1;
    return mtc_codec_result;
}
