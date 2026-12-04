#ifndef TAU_IRQ_PROBE_H
#define TAU_IRQ_PROBE_H

#include <stdint.h>
#include "stm32l4xx.h"

#ifdef LAB_TAU_IRQ_PROBE
extern volatile uint32_t tau_irq_cycles, tau_irq_calls;
extern volatile uint8_t tau_irq_probe_active;
void tau_irq_overhead_measure(void);
void tau_irq_probe_reset(void);
void tau_irq_probe_stop(void);
/* Appends 32 bytes to the post-handshake UART diagnostic payload. */
void tau_irq_report(uint8_t *out);
#define TAU_IRQ_ENTER() \
    uint8_t _tau_irq_count = tau_irq_probe_active; \
    uint32_t _tau_irq_start = DWT->CYCCNT
#define TAU_IRQ_EXIT() do { \
    if (_tau_irq_count) { \
        tau_irq_cycles += (uint32_t)(DWT->CYCCNT - _tau_irq_start); \
        ++tau_irq_calls; \
    } \
} while (0)
#else
#define TAU_IRQ_ENTER() ((void)0)
#define TAU_IRQ_EXIT() ((void)0)
#endif
#endif
