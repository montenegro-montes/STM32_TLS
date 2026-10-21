#ifndef STM32_TEST_MTC_TLS_LANDMARK_H
#define STM32_TEST_MTC_TLS_LANDMARK_H
#include <stdint.h>
extern volatile uint32_t mtc_tl_done,mtc_tl_passed,mtc_tl_checks,mtc_tl_failures;
extern volatile uint32_t mtc_tl_case,mtc_tl_first_failure,mtc_tl_completed,mtc_tl_expected_checks;
extern volatile int mtc_tl_result,mtc_tl_regression_result,mtc_tl_expected,mtc_tl_actual;
int test_mtc_tls_landmark_run(void);
#endif
