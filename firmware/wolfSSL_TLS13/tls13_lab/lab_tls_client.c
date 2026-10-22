/* Single-connection TLS 1.3 client for the UART laboratory. No UART printf. */
#include "lab_tls_client.h"
#include "lab_trace.h"
#include "uart_tls_io.h"
#include "uart_tls_time.h"
#include "lab_ca_der.h" /* Generated on the Mac, contains ONLY the public CA. */
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <wolfssl/error-ssl.h>
#include <string.h>

volatile LabPhaseTiming lab_tls_timing;
static LabPhaseClock lab_tls_phase_clock;
#define PHASE_BEGIN() lab_phase_begin(&lab_tls_timing,&lab_tls_phase_clock)
#define PHASE_NEXT(n) lab_phase_next(&lab_tls_timing,&lab_tls_phase_clock,(n))
#define PHASE_FINISH() lab_phase_finish(&lab_tls_timing,&lab_tls_phase_clock)

volatile int lab_tls_result = -999, lab_tls_error = 0, lab_tls_stage = 0;
volatile int lab_tls_time_result = -999, lab_tls_verify_result = -999;
volatile uint32_t lab_tls_done = 0, lab_tls_handshake_ok = 0;
char lab_tls_version[24], lab_tls_cipher[80];
/* Static lifetime is required by interrupt callbacks. About 16 KiB RAM. */
UartTlsIo lab_uart;

static int retryable(WOLFSSL* ssl, int ret)
{
    lab_tls_error = wolfSSL_get_error(ssl, ret);
    return lab_tls_error == WOLFSSL_ERROR_WANT_READ ||
           lab_tls_error == WOLFSSL_ERROR_WANT_WRITE;
}
static int expired(uint32_t start)
{
    return (uint32_t)(HAL_GetTick() - start) >= 30000u ||
           uart_tls_time(NULL) == (time_t)-1;
}
static void copy_name(char* dst, unsigned int capacity, const char* src)
{
    unsigned int i = 0;
    if (src != NULL) while (i + 1u < capacity && src[i]) {
        dst[i] = src[i]; ++i;
    }
    dst[i] = 0;
}

int lab_tls_run(UART_HandleTypeDef* uart)
{
    static const char name[] = "stm32-lab.local";
    static const char request[] = "STM32 TLS13 PING\n";
    static const char expected[] = "MAC TLS13 PONG\n";
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    char response[sizeof(expected) - 1];
    int ret, result = -11000, initialized = 0, io_started = 0;
    unsigned int offset;
    uint32_t start;
    int groups[1] = {WOLFSSL_ECC_SECP256R1};
    PHASE_BEGIN();
    lab_tls_result = -999; lab_tls_error = 0; lab_tls_done = 0;
    lab_tls_handshake_ok = 0; lab_tls_verify_result = -999;
    lab_tls_time_result = -999;
    lab_tls_version[0] = lab_tls_cipher[0] = 0;
    PHASE_NEXT(1);
    lab_tls_stage = 1; /* IRQ transport and laboratory clock bootstrap. */
    if (uart_tls_io_start(&lab_uart, uart) != HAL_OK) {
        result = -11003; goto cleanup;
    }
    io_started = 1;
    PHASE_NEXT(2);
    lab_tls_time_result = uart_tls_time_sync(&lab_uart);
    if (lab_tls_time_result != 0) { result = -11004; goto cleanup; }
    PHASE_NEXT(3);
    lab_trace_mark(LAB_EV_TIME_READY);
    lab_tls_stage = 2;
    ret = wolfSSL_Init();
    if (ret != WOLFSSL_SUCCESS) { lab_tls_error = ret; goto cleanup; }
    initialized = 1;
    PHASE_NEXT(5);
    lab_tls_stage = 3;
    ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (ctx == NULL) goto cleanup;
    wolfSSL_CTX_SetIORecv(ctx, uart_tls_io_recv);
    wolfSSL_CTX_SetIOSend(ctx, uart_tls_io_send);
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
    ret = wolfSSL_CTX_set_cipher_list(ctx, "TLS13-AES128-GCM-SHA256");
    if (ret != WOLFSSL_SUCCESS) { lab_tls_error = ret; goto cleanup; }
    PHASE_NEXT(4);
    lab_tls_stage = 4;
    lab_trace_mark(LAB_EV_CA_LOAD_BEGIN);
    ret = wolfSSL_CTX_load_verify_buffer(ctx, lab_ca_der,
        (long)sizeof(lab_ca_der), WOLFSSL_FILETYPE_ASN1);
    lab_trace_mark(LAB_EV_CA_LOAD_END);
    if (ret != WOLFSSL_SUCCESS) { lab_tls_error = ret; goto cleanup; }
    PHASE_NEXT(5);
    lab_tls_stage = 5;
    ssl = wolfSSL_new(ctx);
    if (ssl == NULL) goto cleanup;
    wolfSSL_SetIOReadCtx(ssl, &lab_uart);
    wolfSSL_SetIOWriteCtx(ssl, &lab_uart);
    ret = wolfSSL_check_domain_name(ssl, name);
    if (ret != WOLFSSL_SUCCESS) { lab_tls_error = ret; goto cleanup; }
    ret = wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, name,
        (unsigned short)(sizeof(name) - 1));
    if (ret != WOLFSSL_SUCCESS) { lab_tls_error = ret; goto cleanup; }
    ret = wolfSSL_set_groups(ssl, groups, 1);
    if (ret != WOLFSSL_SUCCESS) { lab_tls_error = ret; goto cleanup; }
    ret = wolfSSL_UseKeyShare(ssl, WOLFSSL_ECC_SECP256R1);
    if (ret != WOLFSSL_SUCCESS) { lab_tls_error = ret; goto cleanup; }
    PHASE_NEXT(6);
    lab_tls_stage = 6;
    lab_trace_mark(LAB_EV_CONNECT_BEGIN);
    start = HAL_GetTick();
    for (;;) {
        if (expired(start)) { result = -11001; goto cleanup; }
        ret = wolfSSL_connect(ssl);
        if (ret == WOLFSSL_SUCCESS) break;
        if (!retryable(ssl, ret)) goto cleanup;
    }
    lab_trace_mark(LAB_EV_CONNECT_END);
    PHASE_NEXT(7);
    lab_tls_stage = 7;
    /* Successful connect with VERIFY_PEER, hostname check and no override
     * callback is the verification evidence; no OpenSSL-extra API required. */
    lab_tls_verify_result = 0;
    copy_name(lab_tls_version, sizeof(lab_tls_version), wolfSSL_get_version(ssl));
    copy_name(lab_tls_cipher, sizeof(lab_tls_cipher), wolfSSL_get_cipher(ssl));
    if (strcmp(lab_tls_version, "TLSv1.3") != 0) {
        result = -11005; goto cleanup;
    }
    lab_tls_handshake_ok = 1;
    PHASE_NEXT(8);
    lab_tls_stage = 8;
    lab_trace_mark(LAB_EV_CHECKS_END);
    offset = 0; start = HAL_GetTick();
    while (offset < sizeof(request) - 1u) {
        if (expired(start)) { result = -11001; goto cleanup; }
        ret = wolfSSL_write(ssl, request + offset,
            (int)(sizeof(request) - 1u - offset));
        if (ret > 0) offset += (unsigned int)ret;
        else if (!retryable(ssl, ret)) goto cleanup;
    }
    PHASE_NEXT(9);
    lab_tls_stage = 9;
    offset = 0; start = HAL_GetTick();
    while (offset < sizeof(response)) {
        if (expired(start)) { result = -11001; goto cleanup; }
        ret = wolfSSL_read(ssl, response + offset,
            (int)(sizeof(response) - offset));
        if (ret > 0) offset += (unsigned int)ret;
        else if (!retryable(ssl, ret)) goto cleanup;
    }
    if (memcmp(response, expected, sizeof(response)) != 0) {
        result = -11002; goto cleanup;
    }
    PHASE_NEXT(10);
    lab_tls_stage = 10;
    lab_trace_mark(LAB_EV_APPLICATION_END);
    start = HAL_GetTick();
    for (;;) {
        if (expired(start)) { result = -11001; goto cleanup; }
        ret = wolfSSL_shutdown(ssl);
        if (ret == WOLFSSL_SUCCESS) break;
        if (ret != WOLFSSL_SHUTDOWN_NOT_DONE && !retryable(ssl, ret))
            goto cleanup;
    }
    result = 0;
    lab_tls_error = 0;
    lab_tls_stage = 11;
cleanup:
    PHASE_NEXT(11);
    if (ssl != NULL) wolfSSL_free(ssl);
    if (ctx != NULL) wolfSSL_CTX_free(ctx);
    if (initialized) (void)wolfSSL_Cleanup();
    if (io_started && uart_tls_io_stop(&lab_uart) != HAL_OK && result == 0) {
        result = -11003;
        lab_tls_stage = 12;
    }
    lab_tls_result = result;
    PHASE_FINISH();
    lab_tls_done = 1;
    return result;
}
