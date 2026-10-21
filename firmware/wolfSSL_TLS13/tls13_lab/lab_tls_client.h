#ifndef LAB_TLS_CLIENT_H
#define LAB_TLS_CLIENT_H
#include "main.h"
#include "lab_phase_timing.h"
extern volatile LabPhaseTiming lab_tls_timing;
extern volatile int lab_tls_result, lab_tls_error, lab_tls_stage;
extern volatile int lab_tls_time_result, lab_tls_verify_result;
extern volatile uint32_t lab_tls_done, lab_tls_handshake_ok;
extern char lab_tls_version[24], lab_tls_cipher[80];
int lab_tls_run(UART_HandleTypeDef* uart);
#endif
