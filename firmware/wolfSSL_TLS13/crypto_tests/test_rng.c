/* Functional smoke checks ONLY: these do not measure entropy or RNG quality. */
#include "crypto_tests.h"
#include "main.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/random.h>
#include <string.h>

#ifdef WC_NO_RNG
#error "This test requires the wolfCrypt RNG"
#endif

extern RNG_HandleTypeDef hrng; /* Existing handle initialized by main.c. */
volatile int rng_test_result = CRYPTO_TEST_NOT_RUN;
volatile int rng_hw_result = CRYPTO_TEST_NOT_RUN;
volatile int rng_wc_result = CRYPTO_TEST_NOT_RUN;
/* 1=HAL draw, 2=HAL checks, 3=wc_InitRng, 4=wc draws, 5=wc checks, 6=done */
volatile uint32_t rng_test_stage = 0;
/* Debugger-visible test samples; not used as seeds or keys by this package. */
uint8_t rng_hw_samples[64];
uint8_t rng_wc_samples[64];
/* HAL failure only: not a wolfSSL error code. */
#define CT_RNG_HAL_ERROR (-10100)

static int all_zero(const uint8_t* p, uint32_t n)
{
    uint8_t combined = 0;
    for (uint32_t i = 0; i < n; ++i) combined |= p[i];
    return combined == 0;
}

int test_rng(void)
{
    WC_RNG rng;
    int ret, free_ret;
    rng_test_result = rng_hw_result = rng_wc_result = CRYPTO_TEST_NOT_RUN;
    memset(rng_hw_samples, 0, sizeof(rng_hw_samples));
    memset(rng_wc_samples, 0, sizeof(rng_wc_samples));
    rng_test_stage = 1;
    for (uint32_t i = 0; i < sizeof(rng_hw_samples); i += 4) {
        uint32_t word = 0;
        HAL_StatusTypeDef status = HAL_RNG_GenerateRandomNumber(&hrng, &word);
        rng_hw_result = (int)status;
        if (status != HAL_OK) {
            rng_test_result = CT_RNG_HAL_ERROR;
            return rng_test_result;
        }
        memcpy(&rng_hw_samples[i], &word, sizeof(word));
    }
    rng_test_stage = 2;
    if (all_zero(rng_hw_samples, 32) || all_zero(rng_hw_samples + 32, 32) ||
        memcmp(rng_hw_samples, rng_hw_samples + 32, 32) == 0) {
        rng_hw_result = rng_test_result = CRYPTO_TEST_MISMATCH;
        return rng_test_result;
    }
    rng_hw_result = CRYPTO_TEST_OK;
    rng_test_stage = 3;
    ret = wc_InitRng(&rng);
    if (ret != 0) {
        rng_wc_result = rng_test_result = ret;
        return ret;
    }
    rng_test_stage = 4;
    ret = wc_RNG_GenerateBlock(&rng, rng_wc_samples, 32);
    if (ret == 0) ret = wc_RNG_GenerateBlock(&rng, rng_wc_samples + 32, 32);
    if (ret == 0) {
        rng_test_stage = 5;
        if (all_zero(rng_wc_samples, 32) || all_zero(rng_wc_samples + 32, 32) ||
            memcmp(rng_wc_samples, rng_wc_samples + 32, 32) == 0)
            ret = CRYPTO_TEST_MISMATCH;
    }
    free_ret = wc_FreeRng(&rng);
    if (ret == 0) ret = free_ret;
    if (ret == 0) rng_test_stage = 6;
    rng_wc_result = rng_test_result = ret;
    return ret;
}
