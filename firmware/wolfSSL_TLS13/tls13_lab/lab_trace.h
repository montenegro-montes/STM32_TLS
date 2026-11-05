#ifndef LAB_TRACE_H
#define LAB_TRACE_H

#include "uart_tls_io.h"
#include <stdint.h>

/* Logical events are recorded in RAM. They are not power-sample markers. */
enum {
    LAB_EV_TIME_READY = 1, LAB_EV_CONNECT_BEGIN, LAB_EV_CONNECT_END,
    LAB_EV_CHECKS_END, LAB_EV_APPLICATION_END, LAB_EV_RUN_END,
    LAB_EV_CA_LOAD_BEGIN, LAB_EV_CA_LOAD_END,
    LAB_EV_AUTHORITY_BEGIN, LAB_EV_AUTHORITY_END,
    LAB_EV_LANDMARK_IMPORT_BEGIN, LAB_EV_LANDMARK_IMPORT_END,
    LAB_EV_CERT_BEGIN, LAB_EV_CERT_END,
    LAB_EV_MTC_PARSE_BEGIN, LAB_EV_MTC_PARSE_END,
    LAB_EV_MERKLE_BEGIN, LAB_EV_MERKLE_END,
    LAB_EV_COSIGN_BEGIN, LAB_EV_COSIGN_END,
    LAB_EV_LANDMARK_PROOF_BEGIN, LAB_EV_LANDMARK_PROOF_END,
    LAB_EV_PEER_KEY_BEGIN, LAB_EV_PEER_KEY_END,
    LAB_EV_ENERGY_SYNC, LAB_EV_APP_SEND_END, LAB_EV_CLOSE_BEGIN,
    LAB_EV_CLOSE_END, LAB_EV_FREE_BEGIN, LAB_EV_FREE_END, LAB_EV_TX_DRAIN_END
};

enum {
    LAB_CHECK_CREDENTIAL = 1u << 0,
    LAB_CHECK_CERT_VERIFY = 1u << 1,
    LAB_CHECK_FINISHED = 1u << 2,
    LAB_CHECK_GROUP = 1u << 3,
    LAB_CHECK_APPLICATION = 1u << 4,
    LAB_CHECK_CLOSE = 1u << 5,
    LAB_CHECK_CLEANUP = 1u << 6,
    LAB_CHECK_OFFERED = 1u << 7,
    LAB_CHECK_AVAILABLE = 1u << 8,
    LAB_CHECK_HANDSHAKE = 1u << 9
};

void lab_trace_begin(void);
void lab_trace_mark(uint8_t event);
void lab_trace_finish_connect(void);
int lab_trace_tx_drain(UartTlsIo *io);
/* Last physical probe origin; the free-running cycle counter is not reset
 * between attempts. Tick/cycle pairs allow offline wrap resolution. */
int lab_trace_energy_anchor(uint32_t *tick, uint32_t *cycle, uint32_t *hz);
/* Sends after the measured run; does not change the client verdict. */
int lab_trace_report(UART_HandleTypeDef *uart, UartTlsIo *io,
                     uint8_t mode, uint8_t group, uint8_t scenario,
                     uint8_t passed, int32_t result, uint32_t checks,
                     uint64_t serial, uint8_t signer_mask,
                     int32_t local_landmark_result);

#endif
