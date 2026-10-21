#ifndef STM32_TEST_MTC_LANDMARK_H
#define STM32_TEST_MTC_LANDMARK_H
#include <stdint.h>
extern volatile uint32_t mtc_lm_done,mtc_lm_passed,mtc_lm_checks,mtc_lm_expected_checks;
extern volatile uint32_t mtc_lm_failures,mtc_lm_first_failure,mtc_lm_phase,mtc_lm_case;
extern volatile uint32_t mtc_lm_failure_phase,mtc_lm_failure_case;
extern volatile int mtc_lm_result,mtc_lm_expected,mtc_lm_actual,mtc_lm_regression_result,mtc_lm_auth_result;
int test_mtc_landmark_run(void);
#endif
