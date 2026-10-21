#ifndef STM32_TEST_MTC_CREDENTIAL_H
#define STM32_TEST_MTC_CREDENTIAL_H
#include <stdint.h>
extern volatile uint32_t mtc_cred_done, mtc_cred_passed, mtc_cred_checks, mtc_cred_expected_checks;
extern volatile uint32_t mtc_cred_failures, mtc_cred_first_failure;
extern volatile uint32_t mtc_cred_phase, mtc_cred_vector, mtc_cred_offset;
extern volatile uint32_t mtc_cred_failure_phase, mtc_cred_failure_vector, mtc_cred_failure_offset;
extern volatile int mtc_cred_result, mtc_cred_expected, mtc_cred_actual, mtc_cred_auth_result;
int test_mtc_credential_run(void);
#endif
