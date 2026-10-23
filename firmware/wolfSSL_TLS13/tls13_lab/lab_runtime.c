/* One runtime selection per reset; existing TLS verification is unchanged. */
#include "lab_runtime.h"
#include "lab_energy.h"
#include "lab_trace.h"
#include "uart_tls_io.h"
#include "test_tls_verification.h"
#include "test_tls_hybrid.h"
#include "mtc_network_client.h"
#include <string.h>
extern UartTlsIo lab_uart;
extern RNG_HandleTypeDef hrng;
volatile uint32_t lab_runtime_choice = 0, lab_runtime_done = 0;
volatile int lab_runtime_result = -999;
static uint8_t sync_started, sync_selected;
#define LAB_SYNC_PROBE 9u
#define LAB_SYNC_PROBE_ACK 10u
#define LAB_SYNC_CAPABILITY 0x8000u

static int wait_selection(UART_HandleTypeDef *uart)
{
    uint8_t ready[12], nonce[8];
    uint32_t next = HAL_GetTick();
    uint16_t mask = 0x015fu;
    if (lab_energy_marker_enabled()) mask |= LAB_SYNC_CAPABILITY;
#if defined(WOLFSSL_HAVE_MLKEM) && defined(WOLFSSL_PQC_HYBRIDS)
    mask |= 0x02a0u;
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
        if (type == LAB_SYNC_PROBE && length == 9u &&
            !memcmp(lab_uart.frame_out, nonce, 8) && lab_uart.frame_out[8] == 1u &&
            lab_energy_marker_enabled()) {
            if (!sync_started) {
                lab_energy_select_trigger(1u);
                lab_trace_begin();
                lab_trace_mark(LAB_EV_ENERGY_SYNC);
                sync_started = 1u;
            }
            if (uart_tls_frame_send(&lab_uart, LAB_SYNC_PROBE_ACK, lab_uart.frame_out, 9u)) {
                (void)uart_tls_io_stop(&lab_uart); return -16008;
            }
            continue;
        }
        if (type != LAB_RUNTIME_SELECT || (length != 10u && length != 11u) ||
            memcmp(lab_uart.frame_out, nonce, 8) || lab_uart.frame_out[8] != 1u ||
            lab_uart.frame_out[9] < 1u || lab_uart.frame_out[9] > 10u ||
            (length == 11u && (lab_uart.frame_out[10] != 1u || !sync_started)) ||
            !(mask & (1u << (lab_uart.frame_out[9] - 1u)))) {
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

int lab_runtime_run(UART_HandleTypeDef *uart, LabRuntimeFinish finish)
{
    uint8_t mode, group, scenario, passed;
    int result;
    lab_runtime_done = lab_runtime_choice = 0; lab_runtime_result = -999;
    sync_started = sync_selected = 0;
    lab_energy_select_trigger(0u);
    if (!uart || !finish) return -16007;
    lab_energy_init();
    result = wait_selection(uart);
    if (result) { lab_runtime_result = result; lab_runtime_done = 1; return result; }
    if (!sync_selected) lab_trace_begin();
    if (lab_runtime_choice <= 5u) {
        tls_verify_case = (int)(lab_runtime_choice - 1u);
        result = test_tls_verification_run(uart);
        mode = 2; group = 1; scenario = (uint8_t)tls_verify_executed_case;
        passed = (uint8_t)(tls_verify_done && tls_verify_passed);
    } else if (lab_runtime_choice == 6u) {
        result = tls_hybrid_run(uart);
        mode = 3; group = 2; scenario = 255;
        passed = (uint8_t)(tls_hybrid_done && tls_hybrid_passed);
    } else {
        MtcNetworkGroup requested = (lab_runtime_choice == 8u || lab_runtime_choice == 10u)
                                    ? MTC_NETWORK_HYBRID : MTC_NETWORK_P256;
        if (lab_runtime_choice <= 8u) {
            result = mtc_network_fixture_run(uart, requested); mode = 9;
        } else {
            result = mtc_network_landmark_fixture_run(uart, requested); mode = 13;
        }
        group = (uint8_t)mtc_net_group_profile; scenario = 255;
        passed = (uint8_t)(mtc_net_done && mtc_net_passed);
    }
    finish(mode, group, scenario, passed, result);
    lab_runtime_result = result; lab_runtime_done = 1;
    return result;
}
