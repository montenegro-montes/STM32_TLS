/* P-256 functional consistency: keygen, ECDH, ECDSA and negative verification.
 * Random keys exist only for this test. This is not an ECC known-answer test.
 */
#include "crypto_tests.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>
#include <string.h>

#if !defined(HAVE_ECC) || defined(WC_NO_RNG) || \
    !defined(HAVE_ECC_DHE) || !defined(HAVE_ECC_SIGN) || !defined(HAVE_ECC_VERIFY)
#error "This test requires ECC keygen, P-256, ECDH, ECDSA sign/verify and RNG"
#endif

volatile int ecc_test_result = CRYPTO_TEST_NOT_RUN;
/* 1=RNG, 2=key init, 3=keygen, 4=key checks, 5=ECDH,
 * 6=sign, 7=verify, 8=reject modified hash, 9=done, 10=cleanup error */
volatile uint32_t ecc_test_stage = 0;
volatile int ecc_verify_result = CRYPTO_TEST_NOT_RUN;
volatile int ecc_negative_verify_result = CRYPTO_TEST_NOT_RUN;

int test_ecc(void)
{
    /* SHA256("abc"): fixed input digest, no timing measurement here. */
    static const byte digest[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,
        0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,
        0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    WC_RNG rng;
    ecc_key alice, bob;
    byte ab[32] = {0}, ba[32] = {0};
    byte signature[80] = {0}, changed_digest[32];
    word32 ab_len = sizeof(ab), ba_len = sizeof(ba);
    word32 signature_len = sizeof(signature);
    int ret, free_ret, valid;
    int rng_ready = 0, alice_ready = 0, bob_ready = 0;
    ecc_test_result = CRYPTO_TEST_NOT_RUN;
    ecc_verify_result = ecc_negative_verify_result = CRYPTO_TEST_NOT_RUN;
    ecc_test_stage = 1;
    ret = wc_InitRng(&rng);
    if (ret != 0) goto cleanup;
    rng_ready = 1;
    ecc_test_stage = 2;
    ret = wc_ecc_init(&alice);
    if (ret != 0) goto cleanup;
    alice_ready = 1;
    ret = wc_ecc_init(&bob);
    if (ret != 0) goto cleanup;
    bob_ready = 1;
    /* Supplies blinding randomness too when ECC_TIMING_RESISTANT is enabled. */
    ret = wc_ecc_set_rng(&alice, &rng);
    if (ret == 0) ret = wc_ecc_set_rng(&bob, &rng);
    if (ret != 0) goto cleanup;
    ecc_test_stage = 3;
    ret = wc_ecc_make_key_ex(&rng, 32, &alice, ECC_SECP256R1);
    if (ret == 0) ret = wc_ecc_make_key_ex(&rng, 32, &bob, ECC_SECP256R1);
    if (ret != 0) goto cleanup;
    ecc_test_stage = 4;
    ret = wc_ecc_check_key(&alice);
    if (ret == 0) ret = wc_ecc_check_key(&bob);
    if (ret != 0) goto cleanup;
    ecc_test_stage = 5;
    ret = wc_ecc_shared_secret(&alice, &bob, ab, &ab_len);
    if (ret == 0) ret = wc_ecc_shared_secret(&bob, &alice, ba, &ba_len);
    if (ret != 0) goto cleanup;
    if (ab_len != 32 || ba_len != 32 || memcmp(ab, ba, 32) != 0) {
        ret = CRYPTO_TEST_MISMATCH;
        goto cleanup;
    }
    ecc_test_stage = 6;
    ret = wc_ecc_sign_hash(digest, (word32)sizeof(digest), signature,
        &signature_len, &rng, &alice);
    if (ret != 0) goto cleanup;
    ecc_test_stage = 7;
    valid = 0;
    ret = wc_ecc_verify_hash(signature, signature_len, digest,
        (word32)sizeof(digest), &valid, &alice);
    ecc_verify_result = valid;
    if (ret != 0) goto cleanup;
    if (valid != 1) { ret = CRYPTO_TEST_MISMATCH; goto cleanup; }
    ecc_test_stage = 8;
    memcpy(changed_digest, digest, sizeof(changed_digest));
    changed_digest[sizeof(changed_digest) - 1] ^= 1;
    valid = 0;
    ret = wc_ecc_verify_hash(signature, signature_len, changed_digest,
        (word32)sizeof(changed_digest), &valid, &alice);
    ecc_negative_verify_result = valid;
    /* A validly encoded signature on the wrong digest must give valid == 0. */
    if (ret != 0) goto cleanup;
    if (valid != 0) { ret = CRYPTO_TEST_MISMATCH; goto cleanup; }
    ret = CRYPTO_TEST_OK;
cleanup:
    /* Free only initialized objects; retain the first operational error. */
    if (bob_ready) {
        free_ret = wc_ecc_free(&bob);
        if (ret == 0 && free_ret != 0) { ret = free_ret; ecc_test_stage = 10; }
    }
    if (alice_ready) {
        free_ret = wc_ecc_free(&alice);
        if (ret == 0 && free_ret != 0) { ret = free_ret; ecc_test_stage = 10; }
    }
    if (rng_ready) {
        free_ret = wc_FreeRng(&rng);
        if (ret == 0 && free_ret != 0) { ret = free_ret; ecc_test_stage = 10; }
    }
    /* Functional test scratch buffers, never exported as application keys. */
    memset(ab, 0, sizeof(ab));
    memset(ba, 0, sizeof(ba));
    if (ret == 0) ecc_test_stage = 9;
    ecc_test_result = ret;
    return ret;
}
