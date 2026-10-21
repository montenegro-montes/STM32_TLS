/* Inclusive HAL-tick wall timing; no transport or verification changes. */
#ifndef LAB_PHASE_TIMING_H
#define LAB_PHASE_TIMING_H
#include <stdint.h>
#define LAB_PHASE_COUNT 12u
typedef struct {
    uint32_t elapsed_ms[LAB_PHASE_COUNT];
    uint32_t observed_mask;
    uint32_t total_elapsed_ms;
    uint32_t done;
} LabPhaseTiming;
typedef struct {
    uint32_t phase, phase_start, total_start, active;
} LabPhaseClock;
static inline void lab_phase_begin(volatile LabPhaseTiming *out, LabPhaseClock *clock)
{
    unsigned i;
    uint32_t now=HAL_GetTick();
    out->done=0;
    for(i=0;i<LAB_PHASE_COUNT;++i) out->elapsed_ms[i]=UINT32_MAX;
    out->observed_mask=0; out->total_elapsed_ms=0;
    clock->phase=0; clock->phase_start=clock->total_start=now; clock->active=1;
}
static inline void lab_phase_record(volatile LabPhaseTiming *out, LabPhaseClock *clock,
                                    uint32_t now)
{
    uint32_t bit, elapsed;
    if(!clock->active || clock->phase>=LAB_PHASE_COUNT) return;
    bit=(uint32_t)1u<<clock->phase;
    elapsed=(uint32_t)(now-clock->phase_start);
    if(out->observed_mask & bit) out->elapsed_ms[clock->phase]+=elapsed;
    else out->elapsed_ms[clock->phase]=elapsed;
    out->observed_mask |= bit;
}
static inline void lab_phase_next(volatile LabPhaseTiming *out, LabPhaseClock *clock,
                                  uint32_t next)
{
    uint32_t now;
    if(!clock->active || next>=LAB_PHASE_COUNT) return;
    now=HAL_GetTick(); lab_phase_record(out,clock,now);
    clock->phase=next; clock->phase_start=now;
}
static inline void lab_phase_finish(volatile LabPhaseTiming *out, LabPhaseClock *clock)
{
    uint32_t now;
    if(!clock->active) return;
    now=HAL_GetTick(); lab_phase_record(out,clock,now);
    out->total_elapsed_ms=(uint32_t)(now-clock->total_start);
    clock->active=0; out->done=1;
}
#endif
