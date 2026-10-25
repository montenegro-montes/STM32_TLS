#ifndef TEST_TLS_HYBRID_H
#define TEST_TLS_HYBRID_H
#include "main.h"
#include "lab_phase_timing.h"
extern volatile LabPhaseTiming tls_hybrid_timing;
extern volatile int tls_hybrid_result, tls_hybrid_error, tls_hybrid_stage;
extern volatile int tls_hybrid_time_result, tls_hybrid_verify_result;
extern volatile uint32_t tls_hybrid_done, tls_hybrid_handshake_ok;
extern char tls_hybrid_version[24], tls_hybrid_cipher[80];
extern volatile uint32_t tls_hybrid_use_x25519;
int tls_hybrid_run(UART_HandleTypeDef* uart);
extern volatile uint32_t tls_hybrid_group_ok, tls_hybrid_application_ok;
extern volatile uint32_t tls_hybrid_passed;
extern char tls_hybrid_group[48];
#endif
