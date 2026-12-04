#include "lab_trace.h"
#include "lab_energy.h"
#include "lab_runtime.h"
#include "lab_metrics.h"
#include "tau_bench.h"
#include "tau_irq_probe.h"
#include <string.h>

#define LAB_TRACE_CAP 40u
_Static_assert(48u+LAB_TRACE_CAP*9u<=UART_TLS_PAYLOAD_MAX,"Trace report exceeds UART payload");
typedef struct { uint8_t code; uint32_t tick, cycle; } LabTracePoint;
static LabTracePoint points[LAB_TRACE_CAP];
static uint8_t count, overflow, cycle_valid, active;
static uint8_t cycle_initialized, anchor_valid;
static uint8_t connect_open, close_open;
static uint32_t anchor_tick, anchor_cycle, anchor_hz;

/* Bounded detailed spans; every invocation, including retry/error, is retained.
 * No per-span allocation, serial output or GPIO toggling. */
#define LAB_METRIC_CAP 1024u
#define LAB_METRIC_NONE 65535u
typedef struct {
 uint32_t algorithm, start_tick, start_cycle, end_tick, end_cycle, bytes;
 int32_t result;
 uint16_t parent, position;
 uint8_t kind, flags;
} LabMetricEntry;
static LabMetricEntry metrics[LAB_METRIC_CAP];
static uint16_t metric_count, metric_top=LAB_METRIC_NONE;
static uint8_t metric_overflow;
#ifdef LAB_TAU_PROCESS_GPIO
static uint8_t metric_gpio_marked[LAB_METRIC_CAP];
static uint16_t metric_gpio_depth;
#endif

LabMetricScope lab_metric_begin(uint8_t kind,uint32_t algorithm,uint16_t position)
{
 LabMetricScope scope={LAB_METRIC_NONE,metric_top,-2147483647,NULL};
 if (!active || !LAB_TLS_METRICS) return scope;
 if(metric_count>=LAB_METRIC_CAP){metric_overflow=1;return scope;}
 scope.slot=metric_count++;
 LabMetricEntry *p=&metrics[scope.slot];
 memset(p,0,sizeof(*p));p->kind=kind;p->algorithm=algorithm;
 p->parent=metric_top;
 p->position=position==LAB_METRIC_NONE && metric_top!=LAB_METRIC_NONE ?
     metrics[metric_top].position:position;
 p->start_tick=HAL_GetTick();p->start_cycle=cycle_valid?DWT->CYCCNT:0;
#ifdef LAB_TAU_PROCESS_GPIO
 if(connect_open && (kind==LAB_M_AEAD_DECRYPT || kind==LAB_M_TRANSCRIPT_HASH)){
     if(metric_gpio_depth++==0u)GPIOC->BSRR=GPIO_PIN_9;
     metric_gpio_marked[scope.slot]=1u;
 } else metric_gpio_marked[scope.slot]=0u;
#endif
 metric_top=scope.slot;return scope;
}
int lab_metric_return(LabMetricScope *scope,int result)
{scope->result=result;return result;}
void lab_metric_bytes(LabMetricScope *scope,uint32_t bytes)
{if(scope->slot!=LAB_METRIC_NONE)metrics[scope->slot].bytes=bytes;}
void lab_metric_end(LabMetricScope *scope)
{
 if(scope->slot==LAB_METRIC_NONE)return;
 LabMetricEntry *p=&metrics[scope->slot];
 p->end_cycle=cycle_valid?DWT->CYCCNT:0;p->end_tick=HAL_GetTick();
 p->result=scope->result;p->flags=1u;
#ifdef LAB_TAU_PROCESS_GPIO
 if(metric_gpio_marked[scope->slot] && metric_gpio_depth){
     if(--metric_gpio_depth==0u)GPIOC->BSRR=(uint32_t)GPIO_PIN_9<<16;
     metric_gpio_marked[scope->slot]=0u;
 }
#endif
 if(scope->valid && scope->result==0)p->flags|=(uint8_t)(2u|(*scope->valid==1?4u:0u));
 if(metric_top!=scope->slot)metric_overflow=1;
 metric_top=scope->previous;scope->slot=LAB_METRIC_NONE;
}

static void put32(uint8_t *p, uint32_t n)
{
    p[0]=(uint8_t)(n>>24); p[1]=(uint8_t)(n>>16);
    p[2]=(uint8_t)(n>>8); p[3]=(uint8_t)n;
}
static void put64(uint8_t *p, uint64_t n)
{
    put32(p,(uint32_t)(n>>32));put32(p+4,(uint32_t)n);
}

void lab_trace_begin(void)
{
    lab_energy_init();
    lab_energy_handshake_level(0u);
    count=overflow=0;active=1;
#ifdef LAB_TAU_IRQ_GPIO
    tau_irq_gpio_active=0;
#endif
    connect_open=close_open=0;
    metric_count=0;metric_top=LAB_METRIC_NONE;metric_overflow=0;
#ifdef LAB_TAU_PROCESS_GPIO
    metric_gpio_depth=0;GPIOC->BSRR=(uint32_t)GPIO_PIN_9<<16;
#endif
    CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
    if (!cycle_initialized) { DWT->CYCCNT=0; cycle_initialized=1u; }
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
    cycle_valid=(DWT->CTRL & DWT_CTRL_CYCCNTENA_Msk) != 0;
}

void lab_trace_mark(uint8_t event)
{
    uint8_t slot=count;
    if(!active)return;
#ifdef LAB_TAU_IRQ_GPIO
    if(event==LAB_EV_CONNECT_BEGIN){
        tau_isr_cycles=0; tau_isr_calls=0; tau_irq_gpio_active=1;
    } else if(event==LAB_EV_CONNECT_END){
        tau_irq_gpio_active=0;
    }
#endif
#ifdef LAB_TAU_IRQ_PROBE
    if(event==LAB_EV_CONNECT_BEGIN)tau_irq_probe_reset();
    else if(event==LAB_EV_CONNECT_END)tau_irq_probe_stop();
#endif
    if(event==LAB_EV_CONNECT_BEGIN)connect_open=1;
    if(event==LAB_EV_CONNECT_END)connect_open=0;
    if(event==LAB_EV_CLOSE_BEGIN)close_open=1;
    if(event==LAB_EV_CLOSE_END)close_open=0;
    lab_runtime_handshake_event(event);
    lab_energy_event(event);
    if(slot>=LAB_TRACE_CAP){overflow=1;return;}
    points[slot].code=event;
    points[slot].tick=HAL_GetTick();
    points[slot].cycle=cycle_valid?DWT->CYCCNT:0;
    if (event == LAB_EV_ENERGY_SYNC && cycle_valid) {
        anchor_tick=points[slot].tick;anchor_cycle=points[slot].cycle;
        anchor_hz=SystemCoreClock;anchor_valid=1u;
    }
    count=(uint8_t)(slot+1u);
}

void lab_trace_finish_connect(void)
{
 if(connect_open)lab_trace_mark(LAB_EV_CONNECT_END);
 if(close_open)lab_trace_mark(LAB_EV_CLOSE_END);
}

int lab_trace_energy_anchor(uint32_t *tick, uint32_t *cycle, uint32_t *hz)
{
    if (!anchor_valid || !tick || !cycle || !hz) return 0;
    *tick=anchor_tick;*cycle=anchor_cycle;*hz=anchor_hz;return 1;
}

int lab_trace_tx_drain(UartTlsIo *io)
{
 LAB_SCOPE(scope,LAB_M_TX_DRAIN,0,65535u);
 uint32_t start=HAL_GetTick();
 if(!io || !io->uart)return LAB_RETURN(scope,-1);
 while(!__HAL_UART_GET_FLAG(io->uart,UART_FLAG_TC)){
     if((uint32_t)(HAL_GetTick()-start)>=1000u || lab_runtime_attempt_expired())
         return LAB_RETURN(scope,-1);
 }
 lab_trace_mark(LAB_EV_TX_DRAIN_END);
 return LAB_RETURN(scope,0);
}

int lab_trace_report(UART_HandleTypeDef *uart, UartTlsIo *io,
                     uint8_t mode, uint8_t group, uint8_t scenario,
                     uint8_t passed, int32_t result, uint32_t checks,
                     uint64_t serial, uint8_t signer_mask,
                     int32_t local_landmark_result)
{
    uint8_t payload[48u+LAB_TRACE_CAP*9u];
    uint8_t boot[8], session[8], n=count;
#ifdef LAB_TAU_IRQ_PROBE
    uint8_t uart_report[117];
#elif defined(LAB_TAU_ISR_METRICS)
    uint8_t uart_report[85];
#else
    uint8_t uart_report[65];
#endif
    uint32_t i, offset=(mode==19u||mode==20u)?48u:44u;
    int ret;
    if(!uart||!io||!io->session_ready)return -1;
    { LAB_SCOPE(scope,LAB_M_UART_RX_TOTAL,0,65535u);
      LAB_BYTES(scope,io->rx_bytes);(void)LAB_RETURN(scope,0); }
    { LAB_SCOPE(scope,LAB_M_UART_TX_TOTAL,0,65535u);
      LAB_BYTES(scope,io->tx_bytes);(void)LAB_RETURN(scope,0); }
    active=0;
    memcpy(boot,io->boot_id,8);memcpy(session,io->session_id,8);
    /* Snapshot before io_start clears transport state. Export outside TLS windows. */
    memcpy(uart_report,boot,8);memcpy(uart_report+8,session,8);
#ifdef LAB_TAU_IRQ_PROBE
    uart_report[16]=4; /* Adds synthetic IRQ calibration and full UART handler. */
#elif defined(LAB_TAU_ISR_METRICS)
#ifdef LAB_TAU_IRQ_GPIO
    uart_report[16]=3; /* ISR counters and PC8 pulses cover connect_begin to connect_end. */
#else
    uart_report[16]=2;
#endif
#else
    uart_report[16]=1;
#endif
    { uint32_t values[12]={io->rx_fault,io->overflow_count,io->hal_error,
        io->framing_errors,io->stale_frames,io->rx_high_water,
        (io->head-io->tail)&(UART_TLS_RX_CAPACITY-1u),UART_TLS_RX_CAPACITY,
        io->first_fault_reason,io->first_fault_tick,io->rx_bytes,io->tx_bytes};
      for(uint32_t j=0;j<12u;++j)put32(uart_report+17u+4u*j,values[j]); }
#ifdef LAB_TAU_ISR_METRICS
    put64(uart_report+65,tau_isr_cycles);
    put32(uart_report+73,tau_isr_calls);
    put32(uart_report+77,FLASH->ACR);
    put32(uart_report+81,SCB->CCR);
#endif
#ifdef LAB_TAU_IRQ_PROBE
    tau_irq_report(uart_report+85);
#endif
    if(uart_tls_io_start(io,uart)!=HAL_OK)return -1;
    if(uart_tls_frame_send(io,20u,uart_report,sizeof(uart_report))!=0){
        (void)uart_tls_io_stop(io);return -1;
    }
    /* Extension type 19 precedes the unchanged v1 report. Session IDs bind all
     * fragments; no fragment is emitted until the complete attempt is over. */
    for(uint16_t first=0;first<metric_count || first==0;first+=13u){
        uint8_t extra[24u+13u*36u];uint32_t at=24;
        uint8_t rows=(uint8_t)(metric_count-first>13u?13u:metric_count-first);
        memcpy(extra,boot,8);memcpy(extra+8,session,8);extra[16]=1;
        extra[17]=(uint8_t)((metric_overflow?1u:0u)|(LAB_TLS_METRICS?2u:0u));
        extra[18]=(uint8_t)(metric_count>>8);extra[19]=(uint8_t)metric_count;
        extra[20]=(uint8_t)(first>>8);extra[21]=(uint8_t)first;
        extra[22]=rows;extra[23]=0;
        for(uint16_t j=first;j<first+rows;++j){
            LabMetricEntry *p=&metrics[j];
            extra[at++]=(uint8_t)(p->parent>>8);extra[at++]=(uint8_t)p->parent;
            extra[at++]=p->kind;extra[at++]=p->flags;
            put32(extra+at,p->algorithm);at+=4;
            extra[at++]=(uint8_t)(p->position>>8);extra[at++]=(uint8_t)p->position;
            extra[at++]=0;extra[at++]=0;
            put32(extra+at,(uint32_t)p->result);at+=4;
            put32(extra+at,p->start_tick);at+=4;put32(extra+at,p->start_cycle);at+=4;
            put32(extra+at,p->end_tick);at+=4;put32(extra+at,p->end_cycle);at+=4;
            put32(extra+at,p->bytes);at+=4;
        }
        if(uart_tls_frame_send(io,19u,extra,(uint16_t)at)!=0){
            (void)uart_tls_io_stop(io);return -1;
        }
    }
    memcpy(payload,boot,8);memcpy(payload+8,session,8);
    payload[16]=(mode==19u||mode==20u)?2u:1u;
    payload[17]=mode;payload[18]=passed?1u:0u;
    payload[19]=(uint8_t)((cycle_valid?1u:0u)|(overflow?2u:0u));
    put32(payload+20,(uint32_t)result);
    payload[24]=n;
    put32(payload+25,SystemCoreClock);
    payload[29]=group;
    payload[30]=scenario;
    put32(payload+31,checks);
    put64(payload+35,serial);
    payload[43]=signer_mask;
    if(payload[16]==2u)put32(payload+44,(uint32_t)local_landmark_result);
    for(i=0;i<n;++i){
        payload[offset++]=points[i].code;
        put32(payload+offset,points[i].tick);offset+=4;
        put32(payload+offset,points[i].cycle);offset+=4;
    }
    ret=uart_tls_frame_send(io,UART_TLS_F_REPORT,payload,(uint16_t)offset);
    if(uart_tls_io_stop(io)!=HAL_OK)ret=-1;
    return ret;
}
