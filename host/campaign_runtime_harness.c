/* Native behavioral harness for the actual lab_runtime.c. HAL/TLS are mocked;
 * this is not an ARM execution, TLS interoperability or power measurement. */
#include <assert.h>
#include <stdint.h>
#include <string.h>
#define LAB_RUNTIME_H
#define LAB_ENERGY_H
#define LAB_TRACE_H
#define UART_TLS_IO_H
#define TEST_TLS_VERIFICATION_H
#define TEST_TLS_HYBRID_H
#define STM32_MTC_NETWORK_CLIENT_H
#define LAB_TLS_CLIENT_H
#define LAB_RUNTIME_READY 6u
#define LAB_RUNTIME_SELECT 7u
#define LAB_RUNTIME_SELECT_ACK 8u
#define LAB_EV_CONNECT_BEGIN 2u
#define LAB_EV_CONNECT_END 3u
#define LAB_EV_ENERGY_SYNC 25u
#define HAL_OK 0
#define WOLFSSL_SUCCESS 1
#define DWT_CTRL_CYCCNTENA_Msk 1u
typedef int UART_HandleTypeDef;
typedef int RNG_HandleTypeDef;
typedef int HAL_StatusTypeDef;
typedef int MtcNetworkGroup;
#define MTC_NETWORK_P256 1
#define MTC_NETWORK_HYBRID 2
#define MTC_NETWORK_X25519_HYBRID 3
volatile uint32_t tls_hybrid_use_x25519;
typedef void (*LabRuntimeFinish)(uint8_t,uint8_t,uint8_t,uint8_t,int32_t);
typedef struct {uint8_t frame_out[520];uint32_t rx_fault,overflow_count,stale_frames;} UartTlsIo;
static struct {uint32_t CYCCNT,CTRL;} dwt={0,1};
#define DWT (&dwt)
UartTlsIo lab_uart;
RNG_HandleTypeDef hrng;
uint32_t SystemCoreClock=80000000u;
uint32_t lab_clock_reference_enabled(void) { return 0u; }
volatile int tls_verify_case,tls_verify_executed_case,tls_verify_actual_error,tls_verify_cleanup_error;
volatile uint32_t tls_verify_done,tls_verify_passed,tls_verify_handshake_ok;
volatile int tls_hybrid_error,tls_hybrid_stage,lab_tls_stage,mtc_net_native_error;
volatile uint32_t tls_hybrid_done,tls_hybrid_passed,tls_hybrid_handshake_ok;
volatile uint32_t mtc_net_done,mtc_net_passed,mtc_net_group_profile,mtc_net_cleanup_ok,mtc_net_handshake_ok;
static uint32_t tick,rng;
static unsigned crypto_init_calls,crypto_cleanup_calls,campaign_number,attempts,results,dones,rejections;
static unsigned marker_high,marker_rises,warmup_rises,current_index,invalid_sent;
static uint8_t pending_type,pending_payload[520],active_request[28];
static uint16_t pending_length,active_length;
static unsigned extended_profile;
static int io_active;
uint32_t HAL_GetTick(void){return tick;}
#define __WFI() ((void)(++tick))
#define __NOP() ((void)(++tick))
int wolfSSL_Init(void){++crypto_init_calls;return 1;}
int wolfSSL_Cleanup(void){++crypto_cleanup_calls;return 1;}
int lab_signature_profile_supported(unsigned p){return p<=6u || p==8u || p==10u || p==12u || p==14u || p==16u;}
void mtc_codec_set_extended_profile(unsigned enabled){extended_profile=enabled;}
HAL_StatusTypeDef HAL_RNG_GenerateRandomNumber(RNG_HandleTypeDef *h,uint32_t *out)
{(void)h;*out=++rng;return HAL_OK;}
HAL_StatusTypeDef uart_tls_io_start(UartTlsIo *io,UART_HandleTypeDef *u)
{(void)u;assert(!io_active);io_active=1;memset(io,0,sizeof(*io));return HAL_OK;}
HAL_StatusTypeDef uart_tls_io_stop(UartTlsIo *io)
{(void)io;assert(io_active);io_active=0;return HAL_OK;}
HAL_StatusTypeDef uart_tls_io_recover(UartTlsIo *io)
{(void)io;io_active=0;return HAL_OK;}
void lab_energy_init(void){}
uint8_t lab_energy_marker_enabled(void){return 1;}
void lab_energy_select_trigger(uint8_t on){assert(!on);}
void lab_energy_handshake_level(uint8_t high)
{
    if(high && !marker_high){++marker_rises;if(campaign_number==0 && current_index==0)++warmup_rises;}
    marker_high=high;
}
void lab_runtime_handshake_event(uint8_t event);
void lab_runtime_handshake_finish(void);
void lab_trace_begin(void){dwt.CYCCNT=0;lab_energy_handshake_level(0);}
int lab_trace_energy_anchor(uint32_t *a,uint32_t *b,uint32_t *c)
{*a=tick;*b=dwt.CYCCNT;*c=SystemCoreClock;return 1;}
void lab_trace_mark(uint8_t event){lab_runtime_handshake_event(event);}
int uart_tls_frame_send(UartTlsIo*,uint8_t,const uint8_t*,uint16_t);
int uart_tls_frame_receive(UartTlsIo*,uint32_t,uint8_t*,uint16_t*);
int test_tls_verification_run(UART_HandleTypeDef*);
int tls_hybrid_run(UART_HandleTypeDef *u){(void)u;assert(tls_hybrid_use_x25519);tls_hybrid_done=tls_hybrid_passed=1;return 0;}
int mtc_network_fixture_run(UART_HandleTypeDef *u,MtcNetworkGroup g){(void)u;assert(g==MTC_NETWORK_X25519_HYBRID);mtc_net_group_profile=g;mtc_net_done=mtc_net_passed=mtc_net_cleanup_ok=1;return 0;}
int mtc_network_landmark_unavailable_fixture_run(UART_HandleTypeDef *u,MtcNetworkGroup g){(void)u;assert(g==MTC_NETWORK_X25519_HYBRID);mtc_net_group_profile=g;mtc_net_done=mtc_net_passed=mtc_net_cleanup_ok=1;return 0;}
int mtc_network_local_landmark_expired_fixture_run(UART_HandleTypeDef *u,MtcNetworkGroup g){(void)u;assert(g==MTC_NETWORK_X25519_HYBRID);mtc_net_group_profile=g;mtc_net_done=mtc_net_passed=mtc_net_cleanup_ok=1;return 0;}
int mtc_network_local_landmark_corrupted_fixture_run(UART_HandleTypeDef *u,MtcNetworkGroup g){(void)u;assert(g==MTC_NETWORK_X25519_HYBRID);mtc_net_group_profile=g;mtc_net_done=mtc_net_passed=mtc_net_cleanup_ok=1;return 0;}
int mtc_network_reconnect_fixture_run(UART_HandleTypeDef *u,MtcNetworkGroup g){(void)u;assert(g==MTC_NETWORK_X25519_HYBRID);mtc_net_group_profile=g;mtc_net_done=mtc_net_passed=mtc_net_cleanup_ok=1;return 0;}
int mtc_network_coverage_reconnect_fixture_run(UART_HandleTypeDef *u,MtcNetworkGroup g){(void)u;assert(g==MTC_NETWORK_X25519_HYBRID);mtc_net_group_profile=g;mtc_net_done=mtc_net_passed=mtc_net_cleanup_ok=1;return 0;}
int mtc_network_landmark_fixture_run(UART_HandleTypeDef *u,MtcNetworkGroup g){(void)u;assert(g==MTC_NETWORK_X25519_HYBRID);mtc_net_group_profile=g;mtc_net_done=mtc_net_passed=mtc_net_cleanup_ok=1;return 0;}

#include LAB_RUNTIME_SOURCE

static void queue(uint8_t kind,const uint8_t *p,uint16_t n)
{assert(!pending_length);pending_type=kind;pending_length=n;memcpy(pending_payload,p,n);}
static void start_request(const uint8_t *ready,int invalid)
{
    memset(active_request,0,sizeof(active_request));
    memcpy(active_request,ready,8);active_request[8]=1;active_request[9]=(uint8_t)(campaign_number+1);
    active_request[17]=1;put16(active_request+18,invalid?33u:(campaign_number==0?1u:0u));
    put16(active_request+20,campaign_number==1?2u:1u);
    put32(active_request+22,1000u);active_request[26]=1;
    active_length=27;
    if(campaign_number==1){active_request[8]=2;active_request[27]=0;active_length=28;}
    if(campaign_number==3){active_request[8]=2;active_request[27]=18;active_length=28;}
    queue(CAM_START,active_request,active_length);
}
int uart_tls_frame_send(UartTlsIo *io,uint8_t kind,const uint8_t *p,uint16_t n)
{
    (void)io;assert(io_active);
    if(kind==LAB_RUNTIME_READY)start_request(p,campaign_number==0 && !invalid_sent++);
    else if(kind==CAM_ACK){assert(n==active_length);assert(get16(p+18)<=1);}
    else if(kind==CAM_NEXT){
        current_index=get16(p+8);
        if(campaign_number!=2)queue(CAM_GO,p,n); /* Third campaign exercises GO timeout. */
    } else if(kind==CAM_RESULT){
        assert(!marker_high);assert(n==35);++results;
        if(campaign_number==1 && current_index==0){assert((int32_t)get32(p+14)==-11004);assert(p[34]==0);}
        else {assert(get32(p+14)==0);assert((p[34]&3u)==3u);}
    } else if(kind==CAM_REJECT){
        assert(!marker_high);++rejections;
        if(p[8]==2) {
            if(campaign_number==3)active_request[27]=16;
            else put16(active_request+18,1);
            queue(CAM_START,active_request,active_length);
        }
        else assert(p[8]==1);
    } else if(kind==CAM_DONE){
        assert(!marker_high);assert(n==25);++dones;
        if(campaign_number==0){assert(p[8]==0);assert(get16(p+9)==2);}
        if(campaign_number==1){assert(p[8]==1);assert(get16(p+17)==1);}
        if(campaign_number==2){assert(p[8]==2);assert(get16(p+9)==0);assert((int32_t)get32(p+21)==-16011);}
    }
    return 0;
}
int uart_tls_frame_receive(UartTlsIo *io,uint32_t wait,uint8_t *kind,uint16_t *n)
{
    if(!pending_length){tick+=wait;return 0;}
    *kind=pending_type;*n=pending_length;memcpy(io->frame_out,pending_payload,*n);pending_length=0;
    return 1;
}
int test_tls_verification_run(UART_HandleTypeDef *uart)
{
    (void)uart;++attempts;
    assert(lab_runtime_signature==(campaign_number==3?16u:0u));
    assert(lab_runtime_signature_selected==(campaign_number==1 || campaign_number==3));
    assert(extended_profile==(campaign_number==3));
    tls_verify_executed_case=tls_verify_case;tls_verify_done=1;tls_verify_cleanup_error=0;
    assert(lab_runtime_crypto_init()==1);assert(lab_runtime_crypto_cleanup()==1);
    tls_verify_passed=tls_verify_handshake_ok=!(campaign_number==1 && current_index==0);
    tls_verify_actual_error=tls_verify_passed?0:2;
    if(!tls_verify_passed)return -11004; /* Failure before connect; duration stays absent. */
    lab_trace_mark(LAB_EV_CONNECT_BEGIN);
    uint8_t extra[27]={0};extra[9]=99;
    assert(lab_runtime_busy_control(CAM_START,extra,sizeof(extra))==1);
    tick+=5;dwt.CYCCNT+=400000;
    lab_trace_mark(LAB_EV_CONNECT_END);
    assert(!marker_high);
    return 0;
}
static void report(uint8_t mode,uint8_t group,uint8_t scenario,uint8_t passed,int32_t result)
{(void)mode;(void)group;(void)scenario;(void)passed;(void)result;assert(!marker_high);}
int main(void)
{
    UART_HandleTypeDef uart=0;
    for(campaign_number=0;campaign_number<4;++campaign_number){
        int ret=lab_runtime_run(&uart,report);
        assert(ret==(campaign_number==2?-16011:0));
        assert(!campaign_active && !attempt_active && !io_active && !marker_high);
    }
    assert(crypto_init_calls==1 && crypto_cleanup_calls==0);
    assert(attempts==5 && results==5 && dones==4 && rejections>=4);
    assert(marker_rises==3 && warmup_rises==0);
    /* New routes dispatch to their own group, including correct UART verdicts. */
    for (unsigned choice=11; choice<=18; ++choice) {
        lab_runtime_choice=choice;
        assert(run_selected(&uart,report)==0);
    }
    return 0;
}
