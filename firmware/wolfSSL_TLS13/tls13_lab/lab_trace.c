#include "lab_trace.h"
#include "lab_energy.h"
#include <string.h>

#define LAB_TRACE_CAP 40u
_Static_assert(44u+LAB_TRACE_CAP*9u<=UART_TLS_PAYLOAD_MAX,"Trace report exceeds UART payload");
typedef struct { uint8_t code; uint32_t tick, cycle; } LabTracePoint;
static LabTracePoint points[LAB_TRACE_CAP];
static uint8_t count, overflow, cycle_valid, active;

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
    count=overflow=0;active=1;
    CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
    DWT->CYCCNT=0;
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
    cycle_valid=(DWT->CTRL & DWT_CTRL_CYCCNTENA_Msk) != 0;
}

void lab_trace_mark(uint8_t event)
{
    uint8_t slot=count;
    if(!active)return;
    lab_energy_event(event);
    if(slot>=LAB_TRACE_CAP){overflow=1;return;}
    points[slot].code=event;
    points[slot].tick=HAL_GetTick();
    points[slot].cycle=cycle_valid?DWT->CYCCNT:0;
    count=(uint8_t)(slot+1u);
}

int lab_trace_report(UART_HandleTypeDef *uart, UartTlsIo *io,
                     uint8_t mode, uint8_t group, uint8_t scenario,
                     uint8_t passed, int32_t result, uint32_t checks,
                     uint64_t serial, uint8_t signer_mask)
{
    uint8_t payload[44u+LAB_TRACE_CAP*9u];
    uint8_t boot[8], session[8], n=count;
    uint32_t i, offset=44;
    int ret;
    if(!uart||!io||!io->session_ready)return -1;
    active=0;
    memcpy(boot,io->boot_id,8);memcpy(session,io->session_id,8);
    if(uart_tls_io_start(io,uart)!=HAL_OK)return -1;
    memcpy(payload,boot,8);memcpy(payload+8,session,8);
    payload[16]=1;payload[17]=mode;payload[18]=passed?1u:0u;
    payload[19]=(uint8_t)((cycle_valid?1u:0u)|(overflow?2u:0u));
    put32(payload+20,(uint32_t)result);
    payload[24]=n;
    put32(payload+25,SystemCoreClock);
    payload[29]=group;
    payload[30]=scenario;
    put32(payload+31,checks);
    put64(payload+35,serial);
    payload[43]=signer_mask;
    for(i=0;i<n;++i){
        payload[offset++]=points[i].code;
        put32(payload+offset,points[i].tick);offset+=4;
        put32(payload+offset,points[i].cycle);offset+=4;
    }
    ret=uart_tls_frame_send(io,UART_TLS_F_REPORT,payload,(uint16_t)offset);
    if(uart_tls_io_stop(io)!=HAL_OK)ret=-1;
    return ret;
}
