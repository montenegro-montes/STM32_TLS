#ifndef LAB_RUNTIME_H
#define LAB_RUNTIME_H
#include "main.h"
#include <stdint.h>
/* Requested reset-driven menu. This module only dispatches existing TLS clients. */
#define LAB_RUNTIME_READY 6u
#define LAB_RUNTIME_SELECT 7u
#define LAB_RUNTIME_SELECT_ACK 8u
typedef void (*LabRuntimeFinish)(uint8_t, uint8_t, uint8_t, uint8_t, int32_t);
int lab_runtime_run(UART_HandleTypeDef *uart, LabRuntimeFinish finish);
extern volatile uint32_t lab_runtime_choice, lab_runtime_done;
extern volatile int lab_runtime_result;
#endif
