#ifndef STM32_TEST_MTC_AUTH_H
#define STM32_TEST_MTC_AUTH_H
#include <stdint.h>
extern volatile uint32_t mtc_auth_done, mtc_auth_passed, mtc_auth_checks, mtc_auth_expected_checks;
extern volatile uint32_t mtc_auth_failures, mtc_auth_first_failure;
extern volatile uint32_t mtc_auth_phase, mtc_auth_vector, mtc_auth_failure_phase, mtc_auth_failure_vector;
extern volatile int mtc_auth_result, mtc_auth_expected, mtc_auth_actual, mtc_auth_codec_result;
extern volatile uint64_t mtc_auth_test_epoch;
int test_mtc_auth_run(void);
#endif
