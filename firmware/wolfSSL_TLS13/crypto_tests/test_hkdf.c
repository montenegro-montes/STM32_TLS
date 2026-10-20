#include "crypto_tests.h"
#include <wolfssl/wolfcrypt/settings.h>
/* wc_HKDF is declared in hmac.h, not dependent on kdf.h inclusion. */
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <string.h>
#if defined(NO_HMAC) || defined(NO_SHA256) || !defined(HAVE_HKDF)
#error "crypto_tests requires HMAC, SHA-256 and HAVE_HKDF"
#endif
volatile int hkdf_test_result = CRYPTO_TEST_NOT_RUN;
volatile uint8_t hkdf_first_byte = 0;
uint8_t hkdf_okm[42];

int test_hkdf(void)
{
    /* RFC 5869 Appendix A.1, SHA-256 Test Case 1: all 42 OKM bytes. */
    static const byte ikm[22] = {
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
    };
    static const byte salt[13] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c
    };
    static const byte info[10] = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9
    };
    static const byte expected[42] = {
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65
    };
    int ret;
    hkdf_test_result = CRYPTO_TEST_NOT_RUN;
    hkdf_first_byte = 0;
    memset(hkdf_okm, 0, sizeof(hkdf_okm));
    ret = wc_HKDF(WC_SHA256, ikm, (word32)sizeof(ikm),
                  salt, (word32)sizeof(salt), info, (word32)sizeof(info),
                  hkdf_okm, (word32)sizeof(hkdf_okm));
    if (ret == 0) {
        hkdf_first_byte = hkdf_okm[0];
        if (memcmp(hkdf_okm, expected, sizeof(expected)) != 0)
            ret = CRYPTO_TEST_MISMATCH;
    }
    hkdf_test_result = ret;
    return ret;
}
