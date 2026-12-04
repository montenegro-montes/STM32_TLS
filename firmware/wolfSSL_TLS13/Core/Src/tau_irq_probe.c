/* Adapted from Downloads/tau_irq_probe.c for the mode-14 framed UART report.
 * LPTIM2 is unused by this firmware (weak Default_Handler in the vector table).
 * The synthetic result includes dispatch/return and C handler prologue/epilogue;
 * it is not an isolated measurement of hardware NVIC stacking.
 */
#include "tau_irq_probe.h"

#ifdef LAB_TAU_IRQ_PROBE
#define TAU_PROBE_IRQN LPTIM2_IRQn
#define NREP 1001

volatile uint32_t tau_irq_cycles, tau_irq_calls;
volatile uint8_t tau_irq_probe_active;
static volatile uint32_t probe_t_in, probe_t_out;
static uint32_t v_total[NREP], v_inner[NREP], v_base[NREP], v_entry[NREP];
static uint32_t med_base, med_inner, med_total, med_entry, med_overhead;

void LPTIM2_IRQHandler(void)
{
    probe_t_in = DWT->CYCCNT;
    probe_t_out = DWT->CYCCNT;
}

static uint32_t median(uint32_t *a, uint32_t n)
{
    for (uint32_t i = 1; i < n; ++i) {
        uint32_t x = a[i], j = i;
        while (j && a[j - 1] > x) { a[j] = a[j - 1]; --j; }
        a[j] = x;
    }
    return a[n / 2];
}

void tau_irq_overhead_measure(void)
{
    CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
    NVIC_DisableIRQ(TAU_PROBE_IRQN);
    NVIC_ClearPendingIRQ(TAU_PROBE_IRQN);
    for (uint32_t i = 0; i < NREP; ++i) {
        uint32_t t0 = DWT->CYCCNT;
        NVIC_SetPendingIRQ(TAU_PROBE_IRQN);
        __DSB(); __ISB();
        v_base[i] = DWT->CYCCNT - t0;
        NVIC_ClearPendingIRQ(TAU_PROBE_IRQN);
    }
    NVIC_SetPriority(TAU_PROBE_IRQN, 5);
    NVIC_EnableIRQ(TAU_PROBE_IRQN);
    for (uint32_t i = 0; i < NREP; ++i) {
        uint32_t t0 = DWT->CYCCNT;
        NVIC_SetPendingIRQ(TAU_PROBE_IRQN);
        __DSB(); __ISB();
        v_total[i] = DWT->CYCCNT - t0;
        v_inner[i] = probe_t_out - probe_t_in;
        v_entry[i] = probe_t_in - t0;
    }
    NVIC_DisableIRQ(TAU_PROBE_IRQN);
    NVIC_ClearPendingIRQ(TAU_PROBE_IRQN);
    med_base = median(v_base, NREP);
    med_inner = median(v_inner, NREP);
    med_total = median(v_total, NREP);
    med_entry = median(v_entry, NREP);
    med_overhead = med_total > med_base + med_inner ?
                   med_total - med_base - med_inner : 0;
}

void tau_irq_probe_reset(void)
{
    tau_irq_probe_active = 0;
    tau_irq_cycles = 0;
    tau_irq_calls = 0;
    tau_irq_probe_active = 1;
}

void tau_irq_probe_stop(void)
{
    tau_irq_probe_active = 0;
}

static void put32(uint8_t *p, uint32_t n)
{
    p[0] = (uint8_t)(n >> 24); p[1] = (uint8_t)(n >> 16);
    p[2] = (uint8_t)(n >> 8); p[3] = (uint8_t)n;
}

void tau_irq_report(uint8_t *out)
{
    put32(out, 0); put32(out + 4, tau_irq_cycles);
    put32(out + 8, tau_irq_calls);
    put32(out + 12, med_base);
    put32(out + 16, med_inner);
    put32(out + 20, med_total);
    put32(out + 24, med_entry);
    put32(out + 28, med_overhead);
}
#endif
