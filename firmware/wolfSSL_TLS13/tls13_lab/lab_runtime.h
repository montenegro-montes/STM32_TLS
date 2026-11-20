#ifndef LAB_RUNTIME_H
#define LAB_RUNTIME_H
#include "main.h"
#include <stdint.h>
/* Campaign and legacy selection dispatch over the existing framed UART. */
#define LAB_RUNTIME_READY 6u
#define LAB_RUNTIME_SELECT 7u
#define LAB_RUNTIME_SELECT_ACK 8u
#define LAB_RUNTIME_BAUD_REQUEST 23u
#define LAB_RUNTIME_BAUD_ACK 24u
#define LAB_RUNTIME_BAUD_CONFIRM 25u
#define LAB_RUNTIME_BAUD_CONFIRM_ACK 26u
typedef void (*LabRuntimeFinish)(uint8_t, uint8_t, uint8_t, uint8_t, int32_t);
int lab_runtime_run(UART_HandleTypeDef *uart, LabRuntimeFinish finish);
/* Mode 14 holds the library globally; legacy clients keep their old lifecycle. */
int lab_runtime_crypto_init(void);
int lab_runtime_crypto_cleanup(void);
uint32_t lab_runtime_timeout_ms(void);
int lab_runtime_attempt_expired(void);
void lab_runtime_handshake_event(uint8_t event);
void lab_runtime_handshake_finish(void);
int lab_runtime_busy_control(uint8_t type, const uint8_t *payload, uint16_t length);
extern uint8_t lab_runtime_signature;
/* Explicit v2 selection includes generated P-256 (profile zero). */
extern uint8_t lab_runtime_signature_selected;
uint32_t lab_clock_reference_enabled(void);
int lab_signature_check(void *ssl);
int lab_signature_profile_supported(unsigned profile);
extern volatile uint32_t lab_runtime_choice, lab_runtime_done;
extern volatile int lab_runtime_result;
#endif
