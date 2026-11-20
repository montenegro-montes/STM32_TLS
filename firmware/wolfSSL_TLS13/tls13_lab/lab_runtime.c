/* Persistent campaign dispatcher; existing TLS clients retain verification policy. */
#include "lab_runtime.h"
#include "mtc_codec.h"
#include "lab_energy.h"
#include "lab_trace.h"
#include "uart_tls_io.h"
#include "test_tls_verification.h"
#include "test_tls_hybrid.h"
#include "mtc_network_client.h"
#include "lab_tls_client.h"
#include <string.h>
extern UartTlsIo lab_uart;
extern RNG_HandleTypeDef hrng;
volatile uint32_t lab_runtime_choice = 0, lab_runtime_done = 0;
volatile int lab_runtime_result = -999;
static uint8_t sync_started, sync_selected;
#define LAB_SYNC_PROBE 9u
#define LAB_SYNC_PROBE_ACK 10u
#define LAB_SYNC_CAPABILITY 0x8000u
#define CAM_START 11u
#define CAM_ACK 12u
#define CAM_NEXT 13u
#define CAM_GO 14u
#define CAM_RESULT 15u
#define CAM_DONE 16u
#define CAM_REJECT 17u
#define CAM_GO_ACK 18u
#define CAM_CAPABILITY 0x4000u
static uint8_t crypto_held, campaign_active, attempt_active, marker, measured;
uint8_t lab_runtime_signature;
uint8_t lab_runtime_signature_selected;
static uint8_t campaign[28], campaign_length, rejected[9], rejection_pending;
static uint16_t warmups, handshakes;
static uint32_t attempt_timeout, attempt_start, connect_tick, connect_cycle;
static uint32_t connect_ms, connect_cycles;
static uint8_t connect_started, connect_finished;
static uint8_t unsafe_attempt;

int lab_runtime_crypto_init(void) { return crypto_held ? WOLFSSL_SUCCESS : wolfSSL_Init(); }
int lab_runtime_crypto_cleanup(void) { return crypto_held ? WOLFSSL_SUCCESS : wolfSSL_Cleanup(); }
uint32_t lab_runtime_timeout_ms(void) { return attempt_active ? attempt_timeout : 0u; }
int lab_runtime_attempt_expired(void)
{ return attempt_active && (uint32_t)(HAL_GetTick()-attempt_start) >= attempt_timeout; }
void lab_runtime_handshake_event(uint8_t event)
{
    if (!campaign_active || !attempt_active) return;
    if (event == LAB_EV_CONNECT_BEGIN && !connect_started) {
        connect_started=1u; connect_tick=HAL_GetTick(); connect_cycle=DWT->CYCCNT;
        if (marker && measured) lab_energy_handshake_level(1u);
    } else if (event == LAB_EV_CONNECT_END) lab_runtime_handshake_finish();
}
void lab_runtime_handshake_finish(void)
{
    if (!campaign_active || !attempt_active || !connect_started || connect_finished) return;
    lab_energy_handshake_level(0u);
    connect_ms=(uint32_t)(HAL_GetTick()-connect_tick);
    connect_cycles=(uint32_t)(DWT->CYCCNT-connect_cycle);
    connect_finished=1u;
}
int lab_runtime_busy_control(uint8_t type, const uint8_t *payload, uint16_t length)
{
    if (!campaign_active || type != CAM_START) return 0;
    /* Queue rejection until outside the measured interval; never queue a new run. */
    if (length >= 17u) {
        memcpy(rejected,payload+9,8); rejected[8]=1u; rejection_pending=1u;
    }
    return 1;
}
static uint16_t get16(const uint8_t *p) { return (uint16_t)((p[0]<<8)|p[1]); }
static uint32_t get32(const uint8_t *p)
{ return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
static void put16(uint8_t *p,uint16_t n) { p[0]=(uint8_t)(n>>8);p[1]=(uint8_t)n; }
static void put32(uint8_t *p,uint32_t n)
{ p[0]=(uint8_t)(n>>24);p[1]=(uint8_t)(n>>16);p[2]=(uint8_t)(n>>8);p[3]=(uint8_t)n; }

static int set_runtime_baud(UART_HandleTypeDef *uart, uint32_t baud)
{
    if (HAL_UART_DeInit(uart)!=HAL_OK) return -1;
    uart->Init.BaudRate=baud;
    return HAL_UART_Init(uart)==HAL_OK ? 0 : -1;
}

static int wait_selection(UART_HandleTypeDef *uart)
{
    uint8_t ready[12], nonce[8];
    uint32_t next = HAL_GetTick();
    uint16_t mask = 0x015fu | CAM_CAPABILITY | 0x0400u | 0x0800u | 0x1000u;
    if (lab_energy_marker_enabled()) mask |= LAB_SYNC_CAPABILITY;
    /* READY readback indicates configuration, never calibrated accuracy. */
    if (lab_clock_reference_enabled()) mask |= 0x2000u;
#if defined(WOLFSSL_HAVE_MLKEM) && defined(WOLFSSL_PQC_HYBRIDS)
    mask |= 0x02a0u;
#if defined(HAVE_CURVE25519) && !defined(WOLFSSL_NO_ML_KEM_768)
    mask |= 0x8000u; /* Extended X25519 hybrid campaign choices. */
#endif
#endif
    if (uart_tls_io_start(&lab_uart, uart) != HAL_OK) return -16001;
    for (unsigned int i = 0; i < 2u; ++i) {
        uint32_t word;
        if (HAL_RNG_GenerateRandomNumber(&hrng, &word) != HAL_OK) {
            (void)uart_tls_io_stop(&lab_uart); return -16002;
        }
        memcpy(nonce + 4u * i, &word, 4);
    }
    memcpy(ready, nonce, 8); ready[8] = 1;
    ready[9] = (uint8_t)(mask >> 8); ready[10] = (uint8_t)mask;
    ready[11] = lab_energy_marker_enabled();
    for (;;) {
        uint8_t type;
        uint16_t length;
        int status;
        uint32_t now = HAL_GetTick();
        if ((int32_t)(now - next) >= 0) {
            if (uart_tls_frame_send(&lab_uart, LAB_RUNTIME_READY, ready, sizeof(ready))) {
                (void)uart_tls_io_stop(&lab_uart); return -16003;
            }
            next = now + 1000u;
        }
        status = uart_tls_frame_receive(&lab_uart, 0u, &type, &length);
        if (status < 0) { (void)uart_tls_io_stop(&lab_uart); return -16004; }
        if (!status) { __WFI(); continue; }
        if (type == LAB_RUNTIME_BAUD_REQUEST && length == 12u &&
            !memcmp(lab_uart.frame_out, nonce, 8) &&
            (get32(lab_uart.frame_out+8)==230400u ||
             get32(lab_uart.frame_out+8)==460800u ||
             get32(lab_uart.frame_out+8)==921600u) &&
            uart->Init.BaudRate==115200u) {
            uint8_t baud_reply[12], response_type;
            uint16_t response_length;
            uint32_t requested=get32(lab_uart.frame_out+8);
            uint32_t began, announce;
            memcpy(baud_reply,lab_uart.frame_out,sizeof(baud_reply));
            if (uart_tls_frame_send(&lab_uart,LAB_RUNTIME_BAUD_ACK,baud_reply,sizeof(baud_reply)) ||
                uart_tls_io_stop(&lab_uart)!=HAL_OK) return -16014;
            if (set_runtime_baud(uart,requested) || uart_tls_io_start(&lab_uart,uart)!=HAL_OK)
                return -16015;
            began=HAL_GetTick();announce=began;
            for (;;) {
                uint32_t tick=HAL_GetTick();
                if ((uint32_t)(tick-began)>=5000u) {
                    if (uart_tls_io_stop(&lab_uart)!=HAL_OK || set_runtime_baud(uart,115200u) ||
                        uart_tls_io_start(&lab_uart,uart)!=HAL_OK) return -16016;
                    next=HAL_GetTick();
                    break;
                }
                if ((int32_t)(tick-announce)>=0) {
                    if (uart_tls_frame_send(&lab_uart,LAB_RUNTIME_BAUD_CONFIRM,
                                            baud_reply,sizeof(baud_reply))) return -16017;
                    announce=tick+200u;
                }
                status=uart_tls_frame_receive(&lab_uart,50u,&response_type,&response_length);
                if (status<0) return -16018;
                if (status && response_type==LAB_RUNTIME_BAUD_CONFIRM_ACK &&
                    response_length==sizeof(baud_reply) &&
                    !memcmp(lab_uart.frame_out,baud_reply,sizeof(baud_reply))) {
                    next=HAL_GetTick();
                    break;
                }
            }
            continue;
        }
        if (type == CAM_START) {
            uint8_t reply[9]={0};
            if (length >= 17u) memcpy(reply,lab_uart.frame_out+9,8);
            if ((length!=27u && length!=28u) || memcmp(lab_uart.frame_out,nonce,8) ||
                lab_uart.frame_out[8]!=(length==27u?1u:2u) || lab_uart.frame_out[17]<1u ||
                lab_uart.frame_out[17]>18u ||
                !(mask & (lab_uart.frame_out[17]>=11u ? 0x8000u : (1u<<(lab_uart.frame_out[17]-1u)))) ||
                get16(lab_uart.frame_out+18)>32u || !get16(lab_uart.frame_out+20) ||
                (uint32_t)get16(lab_uart.frame_out+18)+get16(lab_uart.frame_out+20)>128u ||
                get32(lab_uart.frame_out+22)<1000u || get32(lab_uart.frame_out+22)>300000u ||
                lab_uart.frame_out[26]>1u ||
                (lab_uart.frame_out[26] && !lab_energy_marker_enabled()) ||
                (length==28u && !lab_signature_profile_supported(lab_uart.frame_out[27]))) {
                reply[8]=2u;
                if (uart_tls_frame_send(&lab_uart,CAM_REJECT,reply,sizeof(reply))) return -16009;
                continue;
            }
            memset(campaign,0,sizeof(campaign));memcpy(campaign,lab_uart.frame_out,length);
            campaign_length=(uint8_t)length;lab_runtime_signature=campaign[27];
            lab_runtime_signature_selected=length==28u;
            mtc_codec_set_extended_profile(lab_runtime_signature!=0u);
            warmups=get16(campaign+18);handshakes=get16(campaign+20);
            attempt_timeout=get32(campaign+22);marker=campaign[26];
            lab_runtime_choice=campaign[17]; campaign_active=1u;
            lab_energy_select_trigger(0u);lab_energy_handshake_level(0u);
            if (uart_tls_frame_send(&lab_uart,CAM_ACK,campaign,campaign_length)) return -16010;
            if (uart_tls_io_stop(&lab_uart)!=HAL_OK) return -16006;
            return 2;
        }
        /* Separate bounded calibration request on the existing control channel.
         * No UART diagnostics inside the load pattern; preserve all edge times. */
        if (type == LAB_SYNC_PROBE && length == 9u &&
            !memcmp(lab_uart.frame_out, nonce, 8) && lab_uart.frame_out[8] == 2u &&
            lab_energy_marker_enabled()) {
            uint8_t reply[122];
            volatile uint32_t load=0x13579bdfu;
            memcpy(reply,lab_uart.frame_out,9u);
            lab_energy_select_trigger(0u);lab_trace_begin();
            put32(reply+9,SystemCoreClock);reply[13]=12u;
            for (unsigned int edge=0;edge<12u;++edge) {
                uint8_t high=(edge&1u)?0u:1u;
                uint32_t start;
                lab_energy_handshake_level(high);
                reply[14u+edge*9u]=high;
                put32(reply+15u+edge*9u,HAL_GetTick());
                put32(reply+19u+edge*9u,DWT->CYCCNT);
                start=HAL_GetTick();
                while ((uint32_t)(HAL_GetTick()-start)<1000u) {
                    /* Keep the core clock running in both levels: WFI can stop
                     * CYCCNT and would invalidate the elapsed-time comparison. */
                    if(high) { load=(load*1664525u+1013904223u)^(load>>7); }
                    else { __NOP(); }
                }
            }
            lab_energy_handshake_level(0u);sync_started=0u;sync_selected=0u;
            if (uart_tls_frame_send(&lab_uart,LAB_SYNC_PROBE_ACK,reply,sizeof(reply))) {
                (void)uart_tls_io_stop(&lab_uart);return -16008;
            }
            continue;
        }
        if (type == LAB_SYNC_PROBE && length == 9u &&
            !memcmp(lab_uart.frame_out, nonce, 8) && lab_uart.frame_out[8] == 1u &&
            lab_energy_marker_enabled()) {
            if (!sync_started) {
                lab_energy_select_trigger(1u);
                lab_trace_begin();
                lab_trace_mark(LAB_EV_ENERGY_SYNC);
                sync_started = 1u;
            }
            uint8_t anchored[21];uint32_t tick,cycle,hz;
            memcpy(anchored,lab_uart.frame_out,9u);
            if (!lab_trace_energy_anchor(&tick,&cycle,&hz)) {
                (void)uart_tls_io_stop(&lab_uart); return -16008;
            }
            put32(anchored+9,tick);put32(anchored+13,cycle);put32(anchored+17,hz);
            if (uart_tls_frame_send(&lab_uart, LAB_SYNC_PROBE_ACK, anchored, sizeof(anchored))) {
                (void)uart_tls_io_stop(&lab_uart); return -16008;
            }
            continue;
        }
        if (type != LAB_RUNTIME_SELECT || (length != 10u && length != 11u) ||
            memcmp(lab_uart.frame_out, nonce, 8) || lab_uart.frame_out[8] != 1u ||
            lab_uart.frame_out[9] < 1u || lab_uart.frame_out[9] > 18u ||
            (length == 11u && (lab_uart.frame_out[10] != 1u || !sync_started)) ||
            !(mask & (lab_uart.frame_out[9]>=11u ? 0x8000u : (1u << (lab_uart.frame_out[9] - 1u))))) {
            ++lab_uart.stale_frames; continue;
        }
        lab_runtime_choice = lab_uart.frame_out[9];
        sync_selected = length == 11u;
        lab_energy_select_trigger(sync_selected);
        if (uart_tls_frame_send(&lab_uart, LAB_RUNTIME_SELECT_ACK, lab_uart.frame_out, length)) {
            (void)uart_tls_io_stop(&lab_uart); return -16005;
        }
        if (uart_tls_io_stop(&lab_uart) != HAL_OK) return -16006;
        return 0;
    }
}

static int run_selected(UART_HandleTypeDef *uart, LabRuntimeFinish finish)
{
    uint8_t mode, group, scenario, passed;
    int result;
    if (!sync_selected) lab_trace_begin();
    if (lab_runtime_choice <= 5u) {
        tls_verify_case = (int)(lab_runtime_choice - 1u);
        result = test_tls_verification_run(uart);
        mode = 2; group = 1; scenario = (uint8_t)tls_verify_executed_case;
        passed = (uint8_t)(tls_verify_done && tls_verify_passed);
    } else if (lab_runtime_choice == 6u || lab_runtime_choice == 11u) {
        tls_hybrid_use_x25519 = (lab_runtime_choice == 11u);
        result = tls_hybrid_run(uart);
        mode = 3; group = tls_hybrid_use_x25519 ? 3 : 2; scenario = 255;
        passed = (uint8_t)(tls_hybrid_done && tls_hybrid_passed);
    } else {
        MtcNetworkGroup requested = lab_runtime_choice >= 12u ? MTC_NETWORK_X25519_HYBRID : (lab_runtime_choice == 8u || lab_runtime_choice == 10u)
                                    ? MTC_NETWORK_HYBRID : MTC_NETWORK_P256;
        if (lab_runtime_choice == 18u) {
            result = mtc_network_local_landmark_corrupted_fixture_run(uart, requested);
            mode = 20;
        } else if (lab_runtime_choice == 17u) {
            result = mtc_network_local_landmark_expired_fixture_run(uart, requested);
            mode = 19;
        } else if (lab_runtime_choice == 16u) {
            result = mtc_network_coverage_reconnect_fixture_run(uart, requested);
            mode = 18;
        } else if (lab_runtime_choice == 15u) {
            result = mtc_network_reconnect_fixture_run(uart, requested);
            mode = 17;
        } else if (lab_runtime_choice == 14u) {
            result = mtc_network_landmark_unavailable_fixture_run(uart, requested);
            mode = 16;
        } else if (lab_runtime_choice <= 8u || lab_runtime_choice == 12u) {
            result = mtc_network_fixture_run(uart, requested); mode = 9;
        } else {
            result = mtc_network_landmark_fixture_run(uart, requested); mode = 13;
        }
        group = (uint8_t)mtc_net_group_profile; scenario = 255;
        passed = (uint8_t)(mtc_net_done && mtc_net_passed);
    }
    unsafe_attempt=(uint8_t)(lab_uart.rx_fault || lab_uart.overflow_count ||
        (lab_runtime_choice>=7u && lab_runtime_choice!=11u && !mtc_net_cleanup_ok) ||
        (lab_runtime_choice<=5u && tls_verify_cleanup_error) ||
        (lab_runtime_choice==1u && lab_tls_stage==12) ||
        ((lab_runtime_choice==6u || lab_runtime_choice==11u) && tls_hybrid_stage==12));
    if(unsafe_attempt && !result){result=-16013;passed=0u;}
    finish(mode, group, scenario, passed, result);
    lab_runtime_result = result; lab_runtime_done = 1;
    return result;
}

static int wait_go(uint16_t index)
{
    uint8_t next[11],type;
    uint16_t length;
    uint32_t began=HAL_GetTick(),announce=began;
    memcpy(next,campaign+9,8);put16(next+8,index);next[10]=index>=warmups;
    for (;;) {
        uint32_t now=HAL_GetTick();
        if(rejection_pending) {
            if(uart_tls_frame_send(&lab_uart,CAM_REJECT,rejected,sizeof(rejected)))return -16003;
            rejection_pending=0;
        }
        if ((uint32_t)(now-began)>=attempt_timeout) return -16011;
        if ((int32_t)(now-announce)>=0) {
            if (uart_tls_frame_send(&lab_uart,CAM_NEXT,next,sizeof(next))) return -16003;
            announce=now+1000u;
        }
        int status=uart_tls_frame_receive(&lab_uart,100u,&type,&length);
        if(status<0)return -16004;
        if(status && type==CAM_GO && length==sizeof(next) && !memcmp(next,lab_uart.frame_out,length)) {
            if(uart_tls_frame_send(&lab_uart,CAM_GO_ACK,next,sizeof(next)))return -16005;
            return 0;
        }
    }
}

int lab_runtime_run(UART_HandleTypeDef *uart, LabRuntimeFinish finish)
{
    uint16_t completed=0,warm_done=0,measured_done=0,passed=0,failed=0,accepted=0,warm_failed=0;
    int result;
    uint8_t summary[25];
    lab_runtime_done=lab_runtime_choice=0;lab_runtime_result=-999;
    sync_started=sync_selected=campaign_active=attempt_active=rejection_pending=0;
    lab_runtime_signature=0u;
    lab_runtime_signature_selected=0u;
    mtc_codec_set_extended_profile(0u);
    /* Preserve a legacy single-edge marker until the host has stopped capture.
     * Campaign completion already forces LOW; accepting a new campaign does too. */
    lab_energy_select_trigger(0u);lab_energy_init();
    if (!uart || !finish) return -16007;
    if (uart_tls_io_recover(&lab_uart)!=HAL_OK) return -16006;
    /* Every new campaign starts at the bootstrap speed, including after DONE. */
    if (uart->Init.BaudRate!=115200u && set_runtime_baud(uart,115200u)) return -16015;
    if (!crypto_held) {
        if (wolfSSL_Init()!=WOLFSSL_SUCCESS) return -16012;
        crypto_held=1u;
    }
    result=wait_selection(uart);
    if(result!=2) {
        if(result) return result;
        return run_selected(uart,finish); /* Existing SELECT remains supported. */
    }
    result=0;
    for(uint16_t index=0;index<(uint16_t)(warmups+handshakes);++index) {
        uint8_t row[35];
        int ret,ssl_error,handshake_ok;
        if(uart_tls_io_recover(&lab_uart)!=HAL_OK ||
           uart_tls_io_start(&lab_uart,uart)!=HAL_OK) {result=-16004;break;}
        result=wait_go(index);
        if(uart_tls_io_stop(&lab_uart)!=HAL_OK) {result=-16006;break;}
        if(result)break;
        measured=index>=warmups;connect_started=connect_finished=0;
        connect_ms=connect_cycles=0;attempt_start=HAL_GetTick();attempt_active=1u;
        ret=run_selected(uart,finish);
        lab_runtime_handshake_finish();attempt_active=0u;lab_energy_handshake_level(0u);
        if(lab_runtime_choice<=5u) {ssl_error=tls_verify_actual_error;handshake_ok=tls_verify_handshake_ok;}
        else if(lab_runtime_choice==6u || lab_runtime_choice==11u) {ssl_error=tls_hybrid_error;handshake_ok=tls_hybrid_handshake_ok;}
        else {ssl_error=mtc_net_native_error;handshake_ok=mtc_net_handshake_ok;}
        memcpy(row,campaign+9,8);put16(row+8,index);row[10]=measured;
        row[11]=(uint8_t)lab_runtime_choice;row[12]=ret==0;row[13]=handshake_ok!=0;
        put32(row+14,(uint32_t)ret);put32(row+18,(uint32_t)ssl_error);
        put32(row+22,connect_ms);put32(row+26,connect_cycles);put32(row+30,SystemCoreClock);
        row[34]=(uint8_t)((connect_started?1u:0u)|(connect_finished?2u:0u)|
            ((connect_finished && ((uint64_t)connect_ms+1u)*SystemCoreClock/1000u<UINT32_MAX &&
              (DWT->CTRL & DWT_CTRL_CYCCNTENA_Msk))?4u:0u));
        ++completed;
        if(measured) {++measured_done;if(ret==0)++passed;else ++failed;if(handshake_ok)++accepted;}
        else {++warm_done;if(ret)++warm_failed;}
        if(uart_tls_io_recover(&lab_uart)!=HAL_OK ||
           uart_tls_io_start(&lab_uart,uart)!=HAL_OK) {result=-16004;break;}
        if(uart_tls_frame_send(&lab_uart,CAM_RESULT,row,sizeof(row))) result=-16003;
        if(rejection_pending) {
            if(uart_tls_frame_send(&lab_uart,CAM_REJECT,rejected,sizeof(rejected)))result=-16003;
            rejection_pending=0;
        }
        if(uart_tls_io_stop(&lab_uart)!=HAL_OK)result=-16006;
        if(result)break;
        /* A transport/parser/cleanup fault aborts, ordinary TLS rejection does not. */
        if(unsafe_attempt) {result=-16013;break;}
    }
    lab_energy_handshake_level(0u);attempt_active=0u;
    memcpy(summary,campaign+9,8);summary[8]=result?2u:((failed || warm_failed)?1u:0u);
    put16(summary+9,completed);put16(summary+11,warm_done);put16(summary+13,measured_done);
    put16(summary+15,passed);put16(summary+17,failed);put16(summary+19,accepted);
    put32(summary+21,(uint32_t)result);
    if(uart_tls_io_recover(&lab_uart)==HAL_OK && uart_tls_io_start(&lab_uart,uart)==HAL_OK) {
        if(uart_tls_frame_send(&lab_uart,CAM_DONE,summary,sizeof(summary)))result=-16003;
        if(uart_tls_io_stop(&lab_uart)!=HAL_OK)result=-16006;
    } else result=-16004;
    campaign_active=0u;lab_runtime_done=1u;lab_runtime_result=result;
    return result;
}
