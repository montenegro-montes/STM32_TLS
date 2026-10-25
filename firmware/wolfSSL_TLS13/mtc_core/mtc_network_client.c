/* MTC TLS network client. */
#include "mtc_network_client.h"
#include "../tls13_lab/lab_application.h"
#include "mtc_network_native.h"
#include "mtc_tls_landmark.h"
#include "uart_tls_io.h"
#include "uart_tls_time.h"
#include "lab_trace.h"
#include "lab_metrics.h"
#include "lab_runtime.h"
#include <wolfssl/error-ssl.h>
#include <string.h>
#if !defined(WOLFSSL_TLS13) || defined(NO_CERTS) || defined(NO_ASN_TIME)
#error "The network candidate requires TLS 1.3, certificates and validity checks"
#endif

volatile uint32_t mtc_net_done=0, mtc_net_passed=0, mtc_net_stage=0, mtc_net_failure_stage=0;
volatile uint32_t mtc_net_handshake_ok=0, mtc_net_credential_ok=0, mtc_net_application_ok=0;
volatile uint32_t mtc_net_group_ok=0, mtc_net_close_ok=0, mtc_net_cleanup_ok=0;
volatile uint32_t mtc_net_offered=0, mtc_net_available=0, mtc_net_signer_mask=0;
volatile uint32_t mtc_net_native_certverify_ok=0, mtc_net_native_finished_state_ok=0;
volatile uint32_t mtc_net_requested_group=0, mtc_net_negotiated_group=0;
volatile uint32_t mtc_net_rx_fault=0, mtc_net_overflow_count=0, mtc_net_framing_errors=0;
volatile uint64_t mtc_net_serial=0;
volatile int mtc_net_result=-999, mtc_net_native_error=0, mtc_net_time_result=-999;
volatile int mtc_net_authority_result=-999, mtc_net_adapter_result=-999, mtc_net_cleanup_result=-999;
char mtc_net_version[24], mtc_net_cipher[80], mtc_net_curve[48];
extern UartTlsIo lab_uart;
static MtcAuthWorkspace auth_work;
static MtcAuthority authority;
static MtcLandmarkStore landmark_store;
static MtcTlsConfig binding;
static char dns[MTC_CRED_MAX_DNS+1];
static int busy;
volatile uint32_t mtc_net_profile=0;
volatile uint32_t mtc_net_group_profile=0;
volatile int mtc_net_landmark_store_result=-999;
/* Inclusive target wall times at HAL tick resolution, NOT CPU-only timings.
 * Arrays use the existing stage numbers. UINT32_MAX means not observed. */
volatile uint32_t mtc_net_phase_elapsed_ms[12];
volatile uint32_t mtc_net_phase_observed_mask=0, mtc_net_total_elapsed_ms=0;
static uint32_t phase_start_tick, total_start_tick;
static void timed_stage(uint32_t next)
{
    uint32_t now=HAL_GetTick();
    if (mtc_net_stage<12u) {
        mtc_net_phase_elapsed_ms[mtc_net_stage]=(uint32_t)(now-phase_start_tick);
        mtc_net_phase_observed_mask |= (uint32_t)1u << mtc_net_stage;
    }
    phase_start_tick=now;
    mtc_net_stage=next;
}

static uint64_t current_clock(void *argument)
{
    time_t now;
    (void)argument;
    now=uart_tls_time(NULL);
    if (!lab_time_ready || now==(time_t)-1 || now<=0) return 0;
    return (uint64_t)now;
}
static int expired(uint32_t start, uint32_t timeout)
{ return (uint32_t)(HAL_GetTick()-start)>=timeout || current_clock(NULL)==0; }
static int retryable(WOLFSSL *ssl, int ret)
{
    mtc_net_native_error=wolfSSL_get_error(ssl,ret);
    return mtc_net_native_error==WOLFSSL_ERROR_WANT_READ ||
           mtc_net_native_error==WOLFSSL_ERROR_WANT_WRITE;
}
static void copy_text(char *out, size_t capacity, const char *in)
{
    size_t n=0;
    if (in) while (n+1<capacity && in[n]) { out[n]=in[n]; ++n; }
    out[n]=0;
}
static void observe(WOLFSSL *ssl, int bound)
{
    MtcTlsStatus adapter;
    MtcNetworkNativeStatus native;
    if (bound && mtc_tls_status(ssl,&adapter)==0) {
        mtc_net_adapter_result=adapter.last_result;
        mtc_net_offered=adapter.offered; mtc_net_available=adapter.available;
        mtc_net_signer_mask=adapter.signer_mask; mtc_net_serial=adapter.serial;
        mtc_net_credential_ok=adapter.credential_verified && adapter.signer_mask==(mtc_net_profile==2u?0u:3u) &&
            adapter.offered && adapter.available && adapter.last_result==0;
    }
    if (mtc_network_native_status(ssl,&native)==0) {
        mtc_net_native_certverify_ok=native.certificate_verify;
        mtc_net_native_finished_state_ok=native.finished_state;
        mtc_net_negotiated_group=native.named_group;
    }
}
static void reset_evidence(void)
{
    unsigned phase;
    mtc_net_done=mtc_net_passed=mtc_net_stage=mtc_net_failure_stage=0;
    mtc_net_profile=0;mtc_net_group_profile=0;mtc_net_landmark_store_result=-999;
    for (phase=0;phase<12u;++phase) mtc_net_phase_elapsed_ms[phase]=UINT32_MAX;
    mtc_net_phase_observed_mask=0;
    mtc_net_total_elapsed_ms=0;
    phase_start_tick=total_start_tick=HAL_GetTick();
    mtc_net_handshake_ok=mtc_net_credential_ok=mtc_net_application_ok=0;
    mtc_net_group_ok=mtc_net_close_ok=mtc_net_cleanup_ok=0;
    mtc_net_offered=mtc_net_available=mtc_net_signer_mask=0;
    mtc_net_native_certverify_ok=mtc_net_native_finished_state_ok=0;
    mtc_net_requested_group=mtc_net_negotiated_group=0;
    mtc_net_rx_fault=mtc_net_overflow_count=mtc_net_framing_errors=0;
    mtc_net_serial=0; mtc_net_result=mtc_net_time_result=-999;
    mtc_net_authority_result=mtc_net_adapter_result=mtc_net_cleanup_result=-999;
    mtc_net_native_error=0; mtc_net_version[0]=mtc_net_cipher[0]=mtc_net_curve[0]=0;
}
static int network_run(UART_HandleTypeDef *uart, const MtcNetworkConfig *config,
    const MtcLandmarkProvision *provision, const uint8_t *mts1, size_t mts1_len)
{
    #define request lab_application_request
    #define expected lab_application_response
    WOLFSSL_CTX *ctx=NULL;
    WOLFSSL *ssl=NULL;
    MtcNetworkNativeStatus native;
    char response[sizeof(expected)-1];
    uint32_t start;
    unsigned offset;
    int group=0, ret, result=MTC_NETWORK_ERR_NATIVE;
    int initialized=0, io_started=0, bound=0, cleanup=0;
    /* Reject re-entry without destroying evidence/state of the active call. */
    if (busy) return MTC_NETWORK_ERR_ARGUMENT;
    busy=1; reset_evidence();
    mtc_net_profile=provision?2u:1u;
    if(provision&&(!mts1||!mts1_len)){result=MTC_NETWORK_ERR_ARGUMENT;goto finish;}
    if (!uart || !config || !config->pins || !config->policy || !config->expected_dns ||
        !config->expected_dns_len || config->expected_dns_len>MTC_CRED_MAX_DNS ||
        memchr(config->expected_dns,0,config->expected_dns_len) ||
        !config->representation_root.data || !config->representation_root.len ||
        config->representation_root.len>MTC_AUTH_MAX_CERT ||
        !config->ca_certificate.data || !config->ca_certificate.len ||
        config->ca_certificate.len>MTC_AUTH_MAX_CERT ||
        !config->authority_config.data || !config->authority_config.len ||
        config->authority_config.len>MTC_AUTH_MAX_CONFIG ||
        !config->phase_timeout_ms || config->phase_timeout_ms>300000u) {
        result=MTC_NETWORK_ERR_ARGUMENT; goto finish;
    }
    if (config->group==MTC_NETWORK_P256) group=WOLFSSL_ECC_SECP256R1;
    else if (config->group==MTC_NETWORK_HYBRID) {
#if defined(WOLFSSL_HAVE_MLKEM) && defined(WOLFSSL_PQC_HYBRIDS) && !defined(WOLFSSL_NO_ML_KEM_768)
        group=WOLFSSL_SECP256R1MLKEM768;
#else
        result=MTC_NETWORK_ERR_DISABLED; goto finish;
#endif
    } else if (config->group==MTC_NETWORK_X25519_HYBRID) {
#if defined(HAVE_CURVE25519) && defined(WOLFSSL_HAVE_MLKEM) && defined(WOLFSSL_PQC_HYBRIDS) && !defined(WOLFSSL_NO_ML_KEM_768)
        group=WOLFSSL_X25519MLKEM768;
#else
        result=MTC_NETWORK_ERR_DISABLED; goto finish;
#endif
    } else { result=MTC_NETWORK_ERR_ARGUMENT; goto finish; }
    mtc_net_requested_group=(uint32_t)group;
    mtc_net_group_profile=(uint32_t)config->group;
    memcpy(dns,config->expected_dns,config->expected_dns_len); dns[config->expected_dns_len]=0;
    timed_stage(1);
    if (uart_tls_io_start(&lab_uart,uart)!=HAL_OK) { result=MTC_NETWORK_ERR_UART; goto finish; }
    io_started=1; timed_stage(2);
    /* Existing live-UTC bootstrap; the campaign dispatcher supplies its timeout. */
    mtc_net_time_result=uart_tls_time_sync(&lab_uart);
    if (mtc_net_time_result || !current_clock(NULL)) { result=MTC_NETWORK_ERR_UART; goto finish; }
    timed_stage(3);
    lab_trace_mark(LAB_EV_TIME_READY);
    ret=lab_runtime_crypto_init();
    if (ret!=WOLFSSL_SUCCESS) { mtc_net_native_error=ret; goto finish; }
    initialized=1; timed_stage(4);
    lab_trace_mark(LAB_EV_AUTHORITY_BEGIN);
    mtc_net_authority_result=mtc_authority_authenticate(
        config->representation_root.data,config->representation_root.len,
        config->ca_certificate.data,config->ca_certificate.len,
        config->authority_config.data,config->authority_config.len,
        config->pins,current_clock(NULL),&auth_work,&authority);
    lab_trace_mark(LAB_EV_AUTHORITY_END);
    if (mtc_net_authority_result) { result=mtc_net_authority_result; goto finish; }
    if(provision){
        lab_trace_mark(LAB_EV_LANDMARK_IMPORT_BEGIN);
        mtc_net_landmark_store_result=mtc_landmark_import(&authority,provision,mts1,
            mts1_len,current_clock(NULL),&landmark_store);
        lab_trace_mark(LAB_EV_LANDMARK_IMPORT_END);
        if(mtc_net_landmark_store_result){result=mtc_net_landmark_store_result;goto finish;}
    }
    timed_stage(5);
    { LAB_SCOPE(scope, LAB_M_CTX_CREATE, 0, 65535u); ctx=wolfSSL_CTX_new(wolfTLSv1_3_client_method()); (void)LAB_RETURN(scope, ctx ? 0 : -1); }
    if (!ctx) goto finish;
    { LAB_SCOPE(context_scope, LAB_M_CTX_CONFIG, 0, 65535u);
    (void)wolfSSL_CTX_set_session_cache_mode(ctx,WOLFSSL_SESS_CACHE_OFF);
    (void)wolfSSL_CTX_no_ticket_TLSv13(ctx);
    wolfSSL_CTX_SetIORecv(ctx,uart_tls_io_recv); wolfSSL_CTX_SetIOSend(ctx,uart_tls_io_send);
    wolfSSL_CTX_set_verify(ctx,WOLFSSL_VERIFY_PEER,NULL);
    ret=wolfSSL_CTX_set_cipher_list(ctx,"TLS13-AES128-GCM-SHA256");
    (void)LAB_RETURN(context_scope, ret); }
    if (ret!=WOLFSSL_SUCCESS) { mtc_net_native_error=ret; goto finish; }
    /* Preserve native verification policy too; only the conventional pinned
     * representation root is loaded here, not the special MTC CA certificate. */
    ret=wolfSSL_CTX_load_verify_buffer(ctx,config->representation_root.data,
        (long)config->representation_root.len,WOLFSSL_FILETYPE_ASN1);
    if (ret!=WOLFSSL_SUCCESS) { mtc_net_native_error=ret; goto finish; }
    { LAB_SCOPE(scope, LAB_M_SESSION_CREATE, 0, 65535u); ssl=wolfSSL_new(ctx); (void)LAB_RETURN(scope, ssl ? 0 : -1); } if (!ssl) goto finish;
    { LAB_SCOPE(session_scope, LAB_M_SESSION_CONFIG, 0, 65535u);
    wolfSSL_SetIOReadCtx(ssl,&lab_uart); wolfSSL_SetIOWriteCtx(ssl,&lab_uart);
    ret=wolfSSL_check_domain_name(ssl,dns);
    if (ret==WOLFSSL_SUCCESS) ret=wolfSSL_UseSNI(ssl,WOLFSSL_SNI_HOST_NAME,dns,(unsigned short)config->expected_dns_len);
    if (ret==WOLFSSL_SUCCESS) ret=wolfSSL_set_groups(ssl,&group,1);
    if (ret==WOLFSSL_SUCCESS) { LAB_SCOPE(scope, LAB_M_EPHEMERAL_SETUP, 0, 65535u); ret=wolfSSL_UseKeyShare(ssl,(word16)group); (void)LAB_RETURN(scope, ret); }
    if (ret!=WOLFSSL_SUCCESS) { mtc_net_native_error=ret; goto finish; }
    binding.authority=&authority; binding.policy=config->policy;
    binding.expected_dns=dns; binding.expected_dns_len=config->expected_dns_len;
    binding.clock=current_clock; binding.clock_argument=NULL;
    ret=provision?mtc_tls_bind_landmark(ssl,&binding,&landmark_store):
                  mtc_tls_bind(ssl,&binding);
    if (ret) { mtc_net_adapter_result=ret; result=ret; goto finish; }
    bound=1; timed_stage(6); start=HAL_GetTick();
    (void)LAB_RETURN(session_scope, 0); }
    lab_trace_mark(LAB_EV_CONNECT_BEGIN);
    for (;;) {
        if (expired(start,config->phase_timeout_ms)) { result=MTC_NETWORK_ERR_TIMEOUT; goto finish; }
        ret=wolfSSL_connect(ssl);
        if(lab_runtime_attempt_expired()){result=MTC_NETWORK_ERR_TIMEOUT;goto finish;}
        if (ret==WOLFSSL_SUCCESS) break;
        if (!retryable(ssl,ret)) goto finish;
    }
    lab_trace_mark(LAB_EV_CONNECT_END);
    if(lab_trace_tx_drain(&lab_uart)){result=MTC_NETWORK_ERR_UART;goto finish;}
    if(lab_signature_check(ssl)){result=-16021;goto finish;}
    timed_stage(7); observe(ssl,bound);
    copy_text(mtc_net_version,sizeof(mtc_net_version),wolfSSL_get_version(ssl));
    copy_text(mtc_net_cipher,sizeof(mtc_net_cipher),wolfSSL_get_cipher(ssl));
    copy_text(mtc_net_curve,sizeof(mtc_net_curve),wolfSSL_get_curve_name(ssl));
    if (mtc_network_native_status(ssl,&native) || !native.peer_certificate ||
        !native.certificate_verify || !native.finished_state || !native.verify_peer ||
        native.resumed_or_psk || native.dtls || !mtc_net_credential_ok ||
        strcmp(mtc_net_version,"TLSv1.3") ||
        (strcmp(mtc_net_cipher,"TLS_AES_128_GCM_SHA256") &&
         strcmp(mtc_net_cipher,"TLS13-AES128-GCM-SHA256"))) {
        result=MTC_NETWORK_ERR_HANDSHAKE; goto finish;
    }
    mtc_net_handshake_ok=1;
    if (native.named_group!=(unsigned)group) { result=MTC_NETWORK_ERR_GROUP; goto finish; }
    mtc_net_group_ok=1;
    timed_stage(8); offset=0; start=HAL_GetTick();
    lab_trace_mark(LAB_EV_CHECKS_END);
    { LAB_SCOPE(app_scope, LAB_M_APP_SEND, 0, 65535u);
    while (offset<sizeof(request)-1) {
        if (expired(start,config->phase_timeout_ms)) { result=MTC_NETWORK_ERR_TIMEOUT; goto finish; }
        ret=wolfSSL_write(ssl,request+offset,(int)(sizeof(request)-1-offset));
        if (ret>0) offset+=(unsigned)ret;
        else if (!retryable(ssl,ret)) goto finish;
        LAB_BYTES(app_scope, offset);
    }
    (void)LAB_RETURN(app_scope, 0); }
    lab_trace_mark(LAB_EV_APP_SEND_END);
    timed_stage(9); offset=0; start=HAL_GetTick();
    { LAB_SCOPE(app_scope, LAB_M_APP_RECV, 0, 65535u);
    while (offset<sizeof(response)) {
        if (expired(start,config->phase_timeout_ms)) { result=MTC_NETWORK_ERR_TIMEOUT; goto finish; }
        ret=wolfSSL_read(ssl,response+offset,(int)(sizeof(response)-offset));
        if (ret>0) offset+=(unsigned)ret;
        else if (!retryable(ssl,ret)) goto finish;
        LAB_BYTES(app_scope, offset);
    }
    if (memcmp(response,expected,sizeof(response))) { result=MTC_NETWORK_ERR_APPLICATION; goto finish; }
    mtc_net_application_ok=1;
    (void)LAB_RETURN(app_scope, 0); }
    lab_trace_mark(LAB_EV_APPLICATION_END);
    timed_stage(10); start=HAL_GetTick();
    lab_trace_mark(LAB_EV_CLOSE_BEGIN);
    for (;;) {
        if (expired(start,config->phase_timeout_ms)) { result=MTC_NETWORK_ERR_TIMEOUT; goto finish; }
        ret=wolfSSL_shutdown(ssl);
        if (ret==WOLFSSL_SUCCESS) break;
        if (ret!=WOLFSSL_SHUTDOWN_NOT_DONE && !retryable(ssl,ret)) goto finish;
    }
    if(lab_runtime_attempt_expired()){result=MTC_NETWORK_ERR_TIMEOUT;goto finish;}
    mtc_net_close_ok=1; result=0;
    lab_trace_mark(LAB_EV_CLOSE_END);
finish:
    lab_trace_finish_connect();
    lab_runtime_handshake_finish();
    if (result) mtc_net_failure_stage=mtc_net_stage;
    {
        uint32_t previous_stage=mtc_net_stage;
        timed_stage(11);
        mtc_net_stage=previous_stage; /* Preserve original failure diagnostics. */
    }
    if (ssl) observe(ssl,bound);
    if (io_started) {
        mtc_net_rx_fault=lab_uart.rx_fault; mtc_net_overflow_count=lab_uart.overflow_count;
        mtc_net_framing_errors=lab_uart.framing_errors;
        if (!result && (mtc_net_rx_fault || mtc_net_overflow_count)) {
            result=MTC_NETWORK_ERR_UART; mtc_net_failure_stage=11;
        }
    }
    if (bound && mtc_tls_unbind(ssl)!=0) cleanup=MTC_NETWORK_ERR_CLEANUP;
    lab_trace_mark(LAB_EV_FREE_BEGIN);
    if (ssl) wolfSSL_free(ssl);
    if (ctx) wolfSSL_CTX_free(ctx);
    if (initialized && lab_runtime_crypto_cleanup()!=WOLFSSL_SUCCESS) cleanup=MTC_NETWORK_ERR_CLEANUP;
    if (io_started && uart_tls_io_stop(&lab_uart)!=HAL_OK) cleanup=MTC_NETWORK_ERR_CLEANUP;
    memset(&authority,0,sizeof(authority)); memset(&auth_work,0,sizeof(auth_work));
    memset(&landmark_store,0,sizeof(landmark_store));
    memset(&binding,0,sizeof(binding)); memset(dns,0,sizeof(dns));
    lab_trace_mark(LAB_EV_FREE_END);
    mtc_net_cleanup_result=cleanup; mtc_net_cleanup_ok=cleanup==0;
    if (!result && cleanup) { result=cleanup; mtc_net_failure_stage=11; }
    if (!result && !(mtc_net_handshake_ok && mtc_net_credential_ok && mtc_net_group_ok &&
        mtc_net_application_ok && mtc_net_close_ok && mtc_net_cleanup_ok)) {
        result=MTC_NETWORK_ERR_HANDSHAKE; mtc_net_failure_stage=11;
    }
    mtc_net_passed=result==0;
    mtc_net_result=result; if (!result) { mtc_net_stage=12; mtc_net_native_error=0; }
    /* End cleanup timing even on failure; retain the original final stage. */
    mtc_net_phase_elapsed_ms[11]=(uint32_t)(HAL_GetTick()-phase_start_tick);
    mtc_net_phase_observed_mask |= (uint32_t)1u << 11;
    mtc_net_total_elapsed_ms=(uint32_t)(HAL_GetTick()-total_start_tick);
    busy=0; mtc_net_done=1;
    return result;
}

int mtc_network_run(UART_HandleTypeDef *uart, const MtcNetworkConfig *config)
{
    return network_run(uart,config,NULL,NULL,0);
}
int mtc_network_run_landmark(UART_HandleTypeDef *uart,const MtcNetworkConfig *config,
    const MtcLandmarkProvision *provision,const uint8_t *mts1,size_t mts1_len)
{
    if(!provision)return MTC_NETWORK_ERR_ARGUMENT;
    return network_run(uart,config,provision,mts1,mts1_len);
}
