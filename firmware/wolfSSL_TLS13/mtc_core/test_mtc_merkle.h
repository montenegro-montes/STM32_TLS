#ifndef STM32_TEST_MTC_MERKLE_H
#define STM32_TEST_MTC_MERKLE_H
#include <stdint.h>
extern volatile uint32_t mtc_selftest_done, mtc_selftest_passed;
extern volatile uint32_t mtc_selftest_checks, mtc_selftest_expected_checks;
extern volatile uint32_t mtc_selftest_failures, mtc_selftest_first_failure;
extern volatile int mtc_selftest_result;
extern volatile int mtc_selftest_expected, mtc_selftest_actual;
int test_mtc_merkle_run(void);
#endif
