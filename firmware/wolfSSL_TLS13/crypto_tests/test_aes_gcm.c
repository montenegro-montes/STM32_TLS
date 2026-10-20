/* Functional AES-128-GCM KAT. Test-only all-zero key/IV; never use in TLS. */
#include "crypto_tests.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <string.h>

#if defined(NO_AES) || !defined(HAVE_AESGCM) || defined(NO_AES_DECRYPT)
#error "This test requires AES-GCM encryption and decryption in wolfSSL"
#endif

volatile int aes_gcm_test_result = CRYPTO_TEST_NOT_RUN;
/* 1=init, 2=key, 3=encrypt, 4=compare, 5=decrypt, 6=reject bad tag, 7=done */
volatile uint32_t aes_gcm_test_stage = 0;
volatile int aes_gcm_bad_tag_result = CRYPTO_TEST_NOT_RUN;

int test_aes_gcm(void)
{
    static const byte key[16] = {0};
    static const byte iv[12] = {0};
    static const byte plaintext[16] = {0};
    static const byte expected_ciphertext[16] = {
        0x03,0x88,0xda,0xce,0x60,0xb6,0xa3,0x92,
        0xf3,0x28,0xc2,0xb9,0x71,0xb2,0xfe,0x78
    };
    static const byte expected_tag[16] = {
        0xab,0x6e,0x47,0xd4,0x2c,0xec,0x13,0xbd,
        0xf5,0x3a,0x67,0xb2,0x12,0x57,0xbd,0xdf
    };
    Aes aes;
    byte ciphertext[16] = {0}, tag[16] = {0}, recovered[16] = {0};
    byte bad_tag[16];
    int ret;
    aes_gcm_test_result = CRYPTO_TEST_NOT_RUN;
    aes_gcm_bad_tag_result = CRYPTO_TEST_NOT_RUN;
    aes_gcm_test_stage = 1;
    ret = wc_AesInit(&aes, NULL, INVALID_DEVID);
    if (ret != 0) { aes_gcm_test_result = ret; return ret; }
    aes_gcm_test_stage = 2;
    ret = wc_AesGcmSetKey(&aes, key, (word32)sizeof(key));
    if (ret != 0) goto cleanup;
    aes_gcm_test_stage = 3;
    ret = wc_AesGcmEncrypt(&aes, ciphertext, plaintext,
        (word32)sizeof(plaintext), iv, (word32)sizeof(iv),
        tag, (word32)sizeof(tag), NULL, 0);
    if (ret != 0) goto cleanup;
    aes_gcm_test_stage = 4;
    if (memcmp(ciphertext, expected_ciphertext, sizeof(ciphertext)) != 0 ||
        memcmp(tag, expected_tag, sizeof(tag)) != 0) {
        ret = CRYPTO_TEST_MISMATCH;
        goto cleanup;
    }
    aes_gcm_test_stage = 5;
    ret = wc_AesGcmDecrypt(&aes, recovered, expected_ciphertext,
        (word32)sizeof(expected_ciphertext), iv, (word32)sizeof(iv),
        expected_tag, (word32)sizeof(expected_tag), NULL, 0);
    if (ret != 0) goto cleanup;
    if (memcmp(recovered, plaintext, sizeof(recovered)) != 0) {
        ret = CRYPTO_TEST_MISMATCH;
        goto cleanup;
    }
    aes_gcm_test_stage = 6;
    memcpy(bad_tag, expected_tag, sizeof(bad_tag));
    bad_tag[sizeof(bad_tag) - 1] ^= 1;
    /* Output of this intentionally failing decrypt is discarded regardless. */
    aes_gcm_bad_tag_result = wc_AesGcmDecrypt(&aes, recovered,
        expected_ciphertext, (word32)sizeof(expected_ciphertext),
        iv, (word32)sizeof(iv), bad_tag, (word32)sizeof(bad_tag), NULL, 0);
    memset(recovered, 0, sizeof(recovered));
    if (aes_gcm_bad_tag_result != AES_GCM_AUTH_E) {
        ret = aes_gcm_bad_tag_result == 0 ? CRYPTO_TEST_MISMATCH :
              aes_gcm_bad_tag_result;
        goto cleanup;
    }
    ret = CRYPTO_TEST_OK;
    aes_gcm_test_stage = 7;
cleanup:
    wc_AesFree(&aes);
    aes_gcm_test_result = ret;
    return ret;
}
