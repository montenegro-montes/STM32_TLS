#include "crypto_tests.h"
#include "main.h"  /* STM32 HAL + CMSIS DWT and CoreDebug definitions. */
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <string.h>
#ifdef NO_SHA256
#error "crypto_tests requires SHA-256 in the existing wolfSSL configuration"
#endif

volatile uint32_t sha_cycles[BENCH_SIZES][BENCH_REPS];
volatile uint32_t sha_update_cycles[BENCH_SIZES][BENCH_REPS];
volatile uint32_t sha_final_cycles[BENCH_SIZES][BENCH_REPS];
volatile uint32_t sha_sizes[BENCH_SIZES] = {32, 256, 1024, 4096};
volatile int bench_status = CRYPTO_TEST_NOT_RUN;
volatile uint32_t bench_completed = 0;
volatile uint32_t bench_clock_hz = 0;
static uint8_t buffer[4096];
static const uint32_t expected_sizes[BENCH_SIZES] = {32, 256, 1024, 4096};
/* SHA256 of byte[i] = i & 0xff, independently generated on the host. */
static const uint8_t expected[BENCH_SIZES][32] = {
    {0x63, 0x0d, 0xcd, 0x29, 0x66, 0xc4, 0x33, 0x66, 0x91, 0x12, 0x54, 0x48, 0xbb, 0xb2, 0x5b, 0x4f, 0xf4, 0x12, 0xa4, 0x9c, 0x73, 0x2d, 0xb2, 0xc8, 0xab, 0xc1, 0xb8, 0x58, 0x1b, 0xd7, 0x10, 0xdd},
    {0x40, 0xaf, 0xf2, 0xe9, 0xd2, 0xd8, 0x92, 0x2e, 0x47, 0xaf, 0xd4, 0x64, 0x8e, 0x69, 0x67, 0x49, 0x71, 0x58, 0x78, 0x5f, 0xbd, 0x1d, 0xa8, 0x70, 0xe7, 0x11, 0x02, 0x66, 0xbf, 0x94, 0x48, 0x80},
    {0x78, 0x5b, 0x07, 0x51, 0xfc, 0x2c, 0x53, 0xdc, 0x14, 0xa4, 0xce, 0x3d, 0x80, 0x0e, 0x69, 0xef, 0x9c, 0xe1, 0x00, 0x9e, 0xb3, 0x27, 0xcc, 0xf4, 0x58, 0xaf, 0xe0, 0x9c, 0x24, 0x2c, 0x26, 0xc9},
    {0xc8, 0xf5, 0xd0, 0x34, 0x1d, 0x54, 0xd9, 0x51, 0xa7, 0x1b, 0x13, 0x6e, 0x6e, 0x2a, 0xfc, 0xb1, 0x4d, 0x11, 0xed, 0x84, 0x89, 0xa7, 0xae, 0x12, 0x6a, 0x8f, 0xee, 0x0d, 0xf6, 0xec, 0xf1, 0x93},
};

static void DWT_Init(void)
{
    CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
    DWT->CYCCNT = 0;
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
}
static uint32_t DWT_GetCycles(void) { return DWT->CYCCNT; }

int test_sha256(void)
{
    uint8_t digest[WC_SHA256_DIGEST_SIZE];
    wc_Sha256 sha;
    uint32_t t0, t1, t2;
    int ret;
    bench_status = CRYPTO_TEST_NOT_RUN;
    bench_completed = 0;
    bench_clock_hz = HAL_RCC_GetHCLKFreq();
    for (uint32_t s = 0; s < BENCH_SIZES; ++s) {
        for (uint32_t r = 0; r < BENCH_REPS; ++r) {
            sha_cycles[s][r] = 0;
            sha_update_cycles[s][r] = 0;
            sha_final_cycles[s][r] = 0;
        }
        if (sha_sizes[s] != expected_sizes[s]) {
            bench_status = CRYPTO_TEST_BAD_SIZE;
            return bench_status;
        }
    }
    for (uint32_t i = 0; i < sizeof(buffer); ++i) buffer[i] = (uint8_t)(i & 0xff);
    DWT_Init();
    t0 = DWT_GetCycles();
    for (uint32_t i = 0; i < 32; ++i) { __NOP(); }
    if (DWT_GetCycles() == t0) {
        bench_status = CRYPTO_TEST_NO_COUNTER;
        return bench_status;
    }
    for (uint32_t s = 0; s < BENCH_SIZES; ++s) {
        uint32_t size = sha_sizes[s];
        for (uint32_t r = 0; r < BENCH_REPS; ++r) {
            ret = wc_InitSha256(&sha);
            if (ret != 0) { bench_status = ret; return ret; }
            t0 = DWT_GetCycles();
            ret = wc_Sha256Update(&sha, buffer, size);
            t1 = DWT_GetCycles();
            if (ret == 0) ret = wc_Sha256Final(&sha, digest);
            t2 = DWT_GetCycles();
            wc_Sha256Free(&sha);
            if (ret != 0) { bench_status = ret; return ret; }
            /* Full digest comparison is OUTSIDE the measured interval. */
            if (memcmp(digest, expected[s], sizeof(digest)) != 0) {
                bench_status = CRYPTO_TEST_MISMATCH;
                return bench_status;
            }
            sha_update_cycles[s][r] = t1 - t0;
            sha_final_cycles[s][r] = t2 - t1;
            sha_cycles[s][r] = t2 - t0;
            ++bench_completed;
        }
    }
    bench_status = CRYPTO_TEST_OK;
    return CRYPTO_TEST_OK;
}
