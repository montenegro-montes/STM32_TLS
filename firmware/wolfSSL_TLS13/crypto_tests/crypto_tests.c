#include "crypto_tests.h"
volatile int crypto_tests_result = CRYPTO_TEST_NOT_RUN;
volatile uint32_t crypto_tests_done = 0;
volatile uint32_t crypto_tests_passed = 0;
volatile uint32_t crypto_tests_failed = 0;
volatile uint32_t crypto_tests_pending = 0;

int crypto_tests_run(void)
{
    typedef int (*test_fn)(void);
    static const test_fn tests[] = {
        test_sha256, test_hmac, test_hkdf,
        test_aes_gcm, test_ecc, test_rng
    };
    int first_error = 0;
    crypto_tests_done = 0;
    crypto_tests_result = CRYPTO_TEST_NOT_RUN;
    crypto_tests_passed = crypto_tests_failed = crypto_tests_pending = 0;
    bench_status = hmac_test_result = hkdf_test_result = CRYPTO_TEST_NOT_RUN;
    aes_gcm_test_result = ecc_test_result = rng_test_result = CRYPTO_TEST_NOT_RUN;
    for (uint32_t i = 0; i < sizeof(tests) / sizeof(tests[0]); ++i) {
        int ret = tests[i]();
        if (ret == CRYPTO_TEST_OK) ++crypto_tests_passed;
        else if (ret == CRYPTO_TEST_PENDING) ++crypto_tests_pending;
        else {
            ++crypto_tests_failed;
            if (first_error == 0) first_error = ret;
        }
    }
    crypto_tests_result = first_error != 0 ? first_error :
        (crypto_tests_pending != 0 ? CRYPTO_TEST_PENDING : CRYPTO_TEST_OK);
    crypto_tests_done = 1;
    return crypto_tests_result;
}
