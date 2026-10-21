#ifndef TEST_TLS_VERIFICATION_H
#define TEST_TLS_VERIFICATION_H
#include "main.h"
#include "lab_phase_timing.h"
extern volatile LabPhaseTiming tls_verify_timing;
#define TLS_VERIFY_VALID       0
#define TLS_VERIFY_WRONG_CA    1
#define TLS_VERIFY_WRONG_NAME  2
#define TLS_VERIFY_EXPIRED     3
#define TLS_VERIFY_FUTURE      4
/* Change case at the initial main breakpoint, before running this test. */
extern volatile int tls_verify_case, tls_verify_executed_case;
extern volatile int tls_verify_result, tls_verify_stage;
extern volatile int tls_verify_expected_error, tls_verify_actual_error;
extern volatile int tls_verify_time_result, tls_verify_cleanup_error;
extern volatile uint32_t tls_verify_done, tls_verify_passed;
extern volatile uint32_t tls_verify_handshake_ok;
int test_tls_verification_run(UART_HandleTypeDef* uart);
#endif
