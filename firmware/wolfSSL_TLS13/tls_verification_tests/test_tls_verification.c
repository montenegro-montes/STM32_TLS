/* Independent certificate verification test. Existing positive client untouched.
 * A negative case passes ONLY for its exact wolfSSL certificate error at connect.
 * UART/time/setup failure or a timeout never counts as an expected rejection.
 */
#include "test_tls_verification.h"
#include "lab_tls_client.h"
#include "lab_trace.h"
#include "lab_runtime.h"
#include "uart_tls_io.h"
#include "uart_tls_time.h"
#include "lab_ca_der.h"
#include "signature_material.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/ssl.h>
#include <wolfssl/error-ssl.h>

#if defined(NO_CERTS) || defined(NO_ASN_TIME)
#error "The verification tests require certificates and validity checks enabled"
#endif
extern UartTlsIo lab_uart; /* Reuse existing static transport, no second ISR owner. */
volatile LabPhaseTiming tls_verify_timing;
static LabPhaseClock tls_verify_phase_clock;
#define PHASE_BEGIN() lab_phase_begin(&tls_verify_timing,&tls_verify_phase_clock)
#define PHASE_NEXT(n) lab_phase_next(&tls_verify_timing,&tls_verify_phase_clock,(n))
#define PHASE_FINISH() lab_phase_finish(&tls_verify_timing,&tls_verify_phase_clock)

volatile int tls_verify_case = TLS_VERIFY_VALID;
volatile int tls_verify_executed_case = -999;
volatile int tls_verify_result = -999, tls_verify_stage = 0;
volatile int tls_verify_expected_error = -999, tls_verify_actual_error = -999;
volatile int tls_verify_time_result = -999, tls_verify_cleanup_error = 0;
volatile uint32_t tls_verify_done = 0, tls_verify_passed = 0;
volatile uint32_t tls_verify_handshake_ok = 0;

#define TV_UNEXPECTED_ACCEPT (-12001)
#define TV_SETUP_FAILURE     (-12002)
#define TV_TIMEOUT           (-12003)
#define TV_WRONG_REJECTION   (-12004)
#define TV_TRANSPORT_FAILURE (-12005)
#define TV_INVALID_CASE      (-12006)

int test_tls_verification_run(UART_HandleTypeDef* uart)
{
    static const char server_name[] = "stm32-lab.local";
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int selected = tls_verify_case;
    int result = TV_SETUP_FAILURE, ret, expected;
    int initialized = 0, io_started = 0;
    int groups[1] = {WOLFSSL_ECC_SECP256R1};
    uint32_t start;
    PHASE_BEGIN();
    tls_verify_executed_case = selected;
    tls_verify_done = tls_verify_passed = tls_verify_handshake_ok = 0;
    tls_verify_result = tls_verify_actual_error = tls_verify_time_result = -999;
    tls_verify_cleanup_error = 0;
    tls_verify_stage = 0;
    switch (selected) {
        case TLS_VERIFY_VALID: expected = 0; break;
        case TLS_VERIFY_WRONG_CA: expected = ASN_NO_SIGNER_E; break;
        case TLS_VERIFY_WRONG_NAME: expected = DOMAIN_NAME_MISMATCH; break;
        case TLS_VERIFY_EXPIRED: expected = ASN_AFTER_DATE_E; break;
        case TLS_VERIFY_FUTURE: expected = ASN_BEFORE_DATE_E; break;
        default:
            tls_verify_expected_error = -999;
            tls_verify_result = TV_INVALID_CASE;
            PHASE_FINISH();
            tls_verify_done = 1;
            return tls_verify_result;
    }
    tls_verify_expected_error = expected;
    /* Positive control reuses the client that already passed PING/PONG+shutdown. */
    if (selected == TLS_VERIFY_VALID) {
        PHASE_NEXT(1);
        tls_verify_stage = 1;
        ret = lab_tls_run(uart);
        tls_verify_timing = lab_tls_timing; /* Same measured positive-client interval. */
        tls_verify_actual_error = lab_tls_error;
        tls_verify_time_result = lab_tls_time_result;
        tls_verify_handshake_ok = lab_tls_handshake_ok;
        result = (ret == 0 && lab_tls_handshake_ok == 1 && lab_tls_stage == 11 &&
                  lab_uart.rx_fault == 0 && lab_uart.overflow_count == 0)
                  ? 0 : TV_SETUP_FAILURE;
        goto verdict;
    }
    PHASE_NEXT(1);
    tls_verify_stage = 1;
    if (uart_tls_io_start(&lab_uart, uart) != HAL_OK) {
        result = TV_TRANSPORT_FAILURE; goto cleanup;
    }
    io_started = 1;
    PHASE_NEXT(2);
    tls_verify_time_result = uart_tls_time_sync(&lab_uart);
    if (tls_verify_time_result != 0) goto cleanup;
    PHASE_NEXT(3);
    tls_verify_stage = 2;
    ret = lab_runtime_crypto_init();
    if (ret != WOLFSSL_SUCCESS) { tls_verify_actual_error = ret; goto cleanup; }
    initialized = 1;
    PHASE_NEXT(5);
    tls_verify_stage = 3;
    ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (ctx == NULL) goto cleanup;
    (void)wolfSSL_CTX_set_session_cache_mode(ctx,WOLFSSL_SESS_CACHE_OFF);
    (void)wolfSSL_CTX_no_ticket_TLSv13(ctx);
    wolfSSL_CTX_SetIORecv(ctx, uart_tls_io_recv);
    wolfSSL_CTX_SetIOSend(ctx, uart_tls_io_send);
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
    ret = wolfSSL_CTX_set_cipher_list(ctx, "TLS13-AES128-GCM-SHA256");
    if (ret != WOLFSSL_SUCCESS) { tls_verify_actual_error = ret; goto cleanup; }
    PHASE_NEXT(4);
    tls_verify_stage = 4;
    ret = lab_signature_load_ca(ctx, lab_ca_der, sizeof(lab_ca_der));
    if (ret != WOLFSSL_SUCCESS) { tls_verify_actual_error = ret; goto cleanup; }
    PHASE_NEXT(5);
    tls_verify_stage = 5;
    ssl = wolfSSL_new(ctx);
    if (ssl == NULL) goto cleanup;
    wolfSSL_SetIOReadCtx(ssl, &lab_uart);
    wolfSSL_SetIOWriteCtx(ssl, &lab_uart);
    ret = wolfSSL_check_domain_name(ssl, server_name);
    if (ret != WOLFSSL_SUCCESS) { tls_verify_actual_error = ret; goto cleanup; }
    ret = wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, server_name,
        (unsigned short)(sizeof(server_name) - 1));
    if (ret != WOLFSSL_SUCCESS) { tls_verify_actual_error = ret; goto cleanup; }
    ret = wolfSSL_set_groups(ssl, groups, 1);
    if (ret != WOLFSSL_SUCCESS) { tls_verify_actual_error = ret; goto cleanup; }
    ret = wolfSSL_UseKeyShare(ssl, WOLFSSL_ECC_SECP256R1);
    if (ret != WOLFSSL_SUCCESS) { tls_verify_actual_error = ret; goto cleanup; }
    PHASE_NEXT(6);
    tls_verify_stage = 6;
    lab_trace_mark(LAB_EV_CONNECT_BEGIN);
    start = HAL_GetTick();
    for (;;) {
        if ((uint32_t)(HAL_GetTick() - start) >= 30000u ||
            uart_tls_time(NULL) == (time_t)-1) {
            result = TV_TIMEOUT; goto cleanup;
        }
        ret = wolfSSL_connect(ssl);
        if (lab_runtime_attempt_expired()) { result=TV_TIMEOUT; goto cleanup; }
        if (ret == WOLFSSL_SUCCESS) {
            tls_verify_handshake_ok = 1;
            tls_verify_actual_error = 0;
            result = TV_UNEXPECTED_ACCEPT; goto cleanup;
        }
        tls_verify_actual_error = wolfSSL_get_error(ssl, ret);
        if (tls_verify_actual_error == WOLFSSL_ERROR_WANT_READ ||
            tls_verify_actual_error == WOLFSSL_ERROR_WANT_WRITE) continue;
        /* An unrelated error must fail this test, not masquerade as rejection. */
        result = tls_verify_actual_error == expected ? 0 : TV_WRONG_REJECTION;
        break;
    }
cleanup:
    lab_runtime_handshake_finish();
    PHASE_NEXT(11);
    if (lab_uart.rx_fault || lab_uart.overflow_count) result = TV_TRANSPORT_FAILURE;
    if (ssl != NULL) wolfSSL_free(ssl);
    if (ctx != NULL) wolfSSL_CTX_free(ctx);
    if (initialized) (void)lab_runtime_crypto_cleanup();
    if (io_started) {
        tls_verify_cleanup_error = (int)uart_tls_io_stop(&lab_uart);
        if (tls_verify_cleanup_error != (int)HAL_OK) result = TV_TRANSPORT_FAILURE;
    }
verdict:
    tls_verify_result = result;
    tls_verify_passed = result == 0 ? 1u : 0u;
    if (result == 0) tls_verify_stage = 8;
    if (selected != TLS_VERIFY_VALID) PHASE_FINISH();
    tls_verify_done = 1;
    return result;
}
