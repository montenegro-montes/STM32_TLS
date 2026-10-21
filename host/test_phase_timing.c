/* Host-only semantic test. No wolfSSL, MCU HAL, UART or network is exercised.
 * cc -std=c99 -Wall -Wextra -Werror -I firmware/wolfSSL_TLS13/tls13_lab \
 *    host/test_phase_timing.c -o /tmp/test_phase_timing && /tmp/test_phase_timing */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
static uint32_t tick;
static uint32_t HAL_GetTick(void) { return tick; }
#include "lab_phase_timing.h"

int main(void)
{
    volatile LabPhaseTiming timing, copied;
    LabPhaseClock clock;
    unsigned i;
    tick=100;lab_phase_begin(&timing,&clock);
    assert(!timing.done && !timing.observed_mask);
    for(i=0;i<LAB_PHASE_COUNT;++i) assert(timing.elapsed_ms[i]==UINT32_MAX);
    tick=103;lab_phase_next(&timing,&clock,5);
    tick=110;lab_phase_next(&timing,&clock,4);
    tick=115;lab_phase_next(&timing,&clock,5);
    tick=119;lab_phase_next(&timing,&clock,6);
    /* Observed zero duration is distinct from unobserved application phases. */
    lab_phase_next(&timing,&clock,11);
    tick=122;lab_phase_finish(&timing,&clock);
    assert(timing.done && timing.total_elapsed_ms==22);
    assert(timing.elapsed_ms[0]==3 && timing.elapsed_ms[5]==11);
    assert(timing.elapsed_ms[4]==5 && timing.elapsed_ms[6]==0);
    assert(timing.elapsed_ms[11]==3);
    assert(timing.observed_mask==((1u<<0)|(1u<<4)|(1u<<5)|(1u<<6)|(1u<<11)));
    assert(timing.elapsed_ms[8]==UINT32_MAX && !(timing.observed_mask&(1u<<8)));
    copied=timing;assert(copied.elapsed_ms[5]==11 && copied.done);
    tick=999;lab_phase_finish(&timing,&clock);
    assert(timing.total_elapsed_ms==22); /* Idempotent finish. */
    lab_phase_next(&timing,&clock,1);assert(timing.observed_mask==copied.observed_mask);
    /* Unsigned tick wrap: no negative or truncated result. */
    tick=UINT32_MAX-2u;lab_phase_begin(&timing,&clock);
    tick=2;lab_phase_next(&timing,&clock,6);
    tick=7;lab_phase_finish(&timing,&clock);
    assert(timing.elapsed_ms[0]==5 && timing.elapsed_ms[6]==5);
    assert(timing.total_elapsed_ms==10);
    /* New/invalid/disabled invocation clears all old measurements. */
    tick=20;lab_phase_begin(&timing,&clock);lab_phase_finish(&timing,&clock);
    assert(timing.done && timing.total_elapsed_ms==0 && timing.observed_mask==1);
    assert(timing.elapsed_ms[6]==UINT32_MAX);
    puts("PASS: phase accumulation, absence/zero, wrap, reset, copy and early finish");
    return 0;
}
