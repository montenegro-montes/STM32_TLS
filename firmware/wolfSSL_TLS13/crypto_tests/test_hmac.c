#include "crypto_tests.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <string.h>
#if defined(NO_HMAC) || defined(NO_SHA256)
#error "crypto_tests requires HMAC and SHA-256 in the existing configuration"
#endif
volatile int hmac_test_result = CRYPTO_TEST_NOT_RUN;
volatile uint8_t hmac_first_byte = 0;
uint8_t hmac_digest[32];

int test_hmac(void)
{
    /* Preserve the attached main.c's exact inputs, excluding trailing NULs. */
    static const byte key[] = "secret";
    static const byte msg[] = "hello";
    static const byte expected[32] = {
        0x88, 0xaa, 0xb3, 0xed, 0xe8, 0xd3, 0xad, 0xf9, 0x4d, 0x26, 0xab, 0x90, 0xd3, 0xba, 0xfd, 0x4a, 0x20, 0x83, 0x07, 0x0c, 0x3b, 0xcc, 0xe9, 0xc0, 0x14, 0xee, 0x04, 0xa4, 0x43, 0x84, 0x7c, 0x0b
    };
    Hmac hmac;
    int ret;
    hmac_test_result = CRYPTO_TEST_NOT_RUN;
    hmac_first_byte = 0;
    memset(hmac_digest, 0, sizeof(hmac_digest));
    ret = wc_HmacInit(&hmac, NULL, INVALID_DEVID);
    /* Free only a successfully initialized object; never read failed output. */
    if (ret != 0) { hmac_test_result = ret; return ret; }
    ret = wc_HmacSetKey(&hmac, WC_SHA256, key, (word32)(sizeof(key) - 1));
    if (ret == 0) ret = wc_HmacUpdate(&hmac, msg, (word32)(sizeof(msg) - 1));
    if (ret == 0) ret = wc_HmacFinal(&hmac, hmac_digest);
    wc_HmacFree(&hmac);
    if (ret == 0) {
        hmac_first_byte = hmac_digest[0];
        if (memcmp(hmac_digest, expected, sizeof(expected)) != 0)
            ret = CRYPTO_TEST_MISMATCH;
    }
    hmac_test_result = ret;
    return ret;
}
