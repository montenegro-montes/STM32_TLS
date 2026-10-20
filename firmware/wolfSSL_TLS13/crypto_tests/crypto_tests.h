#ifndef CRYPTO_TESTS_H
#define CRYPTO_TESTS_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
#define BENCH_REPS 100
#define BENCH_SIZES 4
/* Local codes: never interpret a pending/not-run status as success. */
#define CRYPTO_TEST_OK          0
#define CRYPTO_TEST_PENDING     1
#define CRYPTO_TEST_NOT_RUN    (-999)
#define CRYPTO_TEST_MISMATCH   (-10000)
#define CRYPTO_TEST_NO_COUNTER (-10001)
#define CRYPTO_TEST_BAD_SIZE   (-10002)

extern volatile uint32_t sha_cycles[BENCH_SIZES][BENCH_REPS];
extern volatile uint32_t sha_update_cycles[BENCH_SIZES][BENCH_REPS];
extern volatile uint32_t sha_final_cycles[BENCH_SIZES][BENCH_REPS];
extern volatile uint32_t sha_sizes[BENCH_SIZES];
extern volatile int bench_status;
extern volatile uint32_t bench_completed, bench_clock_hz;
extern volatile int hmac_test_result, hkdf_test_result;
extern volatile uint8_t hmac_first_byte, hkdf_first_byte;
extern uint8_t hmac_digest[32], hkdf_okm[42];
extern volatile int aes_gcm_test_result, ecc_test_result, rng_test_result;
extern volatile int crypto_tests_result;
extern volatile uint32_t crypto_tests_done, crypto_tests_passed;
extern volatile uint32_t crypto_tests_failed, crypto_tests_pending;

int test_sha256(void);
int test_hmac(void);
int test_hkdf(void);
int test_aes_gcm(void);
int test_ecc(void);
int test_rng(void);
/* Executes all six tests; returns first failure, else PENDING, else OK. */
int crypto_tests_run(void);
#ifdef __cplusplus
}
#endif
#endif
