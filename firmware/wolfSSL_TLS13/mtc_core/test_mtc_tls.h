#ifndef STM32_TEST_MTC_TLS_H
#define STM32_TEST_MTC_TLS_H
#include <stdint.h>
extern volatile uint32_t mtc_tls_done,mtc_tls_passed,mtc_tls_checks,mtc_tls_failures;
extern volatile uint32_t mtc_tls_expected_checks,mtc_tls_case,mtc_tls_first_failure,mtc_tls_failure_case;
extern volatile int mtc_tls_result,mtc_tls_expected,mtc_tls_actual,mtc_tls_credential_result;
int test_mtc_tls_run(void);
#endif
