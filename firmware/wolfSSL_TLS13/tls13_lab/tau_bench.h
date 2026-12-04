#ifndef TAU_BENCH_H
#define TAU_BENCH_H

#include "main.h"

/* Isolated mode 21: raw CSV over LPUART1, no TLS connection. */
int tau_bench_run(UART_HandleTypeDef *uart);

#ifdef LAB_TAU_ISR_METRICS
extern volatile uint64_t tau_isr_cycles;
extern volatile uint32_t tau_isr_calls;
#endif
#ifdef LAB_TAU_IRQ_GPIO
extern volatile uint8_t tau_irq_gpio_active;
#endif

#endif
