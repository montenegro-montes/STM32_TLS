#ifndef UART_TLS_IO_H
#define UART_TLS_IO_H
#include "main.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfio.h>
/* Buffer the server flight while slow SLH-DSA certificate checks occupy
 * the foreground. The 64 KiB default adds 48 KiB versus the optional
 * 16 KiB MTC experiment; diagnostics report actual peak occupancy. */
#ifndef UART_TLS_RX_CAPACITY
#define UART_TLS_RX_CAPACITY 65536u
#endif
#define UART_TLS_DATA_MAX 512u
#define UART_TLS_PAYLOAD_MAX (8u + UART_TLS_DATA_MAX)
#define UART_TLS_FRAME_MAX (4u + UART_TLS_PAYLOAD_MAX + 2u)
#define UART_TLS_F_HELLO 1u
#define UART_TLS_F_TIME 2u
#define UART_TLS_F_ACK 3u
#define UART_TLS_F_DATA 4u
#define UART_TLS_F_REPORT 5u
#define UART_TLS_F_RETRY_INTENT 21u
#define UART_TLS_F_RETRY_ACK 22u
/* Foreground owns the frame parser; ISR only produces raw ring bytes. */
typedef struct {
    UART_HandleTypeDef* uart;
    uint8_t rx[UART_TLS_RX_CAPACITY], irq_byte;
    volatile uint32_t head, tail, rx_bytes, tx_bytes;
    volatile uint32_t overflow_count, hal_error, rx_fault;
    volatile uint32_t rx_high_water, first_fault_reason, first_fault_tick;
    uint32_t rx_wait_ms;
    uint8_t boot_id[8], session_id[8];
    uint32_t session_ready;
    uint8_t frame_buf[UART_TLS_FRAME_MAX];
    uint8_t frame_out[UART_TLS_PAYLOAD_MAX];
    uint8_t tx_frame[2u * UART_TLS_FRAME_MAX + 2u];
    uint8_t pending[UART_TLS_DATA_MAX];
    uint32_t frame_used, frame_started, frame_escape, frame_drop;
    uint32_t pending_len, pending_offset;
    volatile uint32_t framing_errors, stale_frames;
} UartTlsIo;
HAL_StatusTypeDef uart_tls_io_start(UartTlsIo* io, UART_HandleTypeDef* uart);
HAL_StatusTypeDef uart_tls_io_stop(UartTlsIo* io);
HAL_StatusTypeDef uart_tls_io_recover(UartTlsIo* io);
void uart_tls_io_rx_complete(UART_HandleTypeDef* uart);
void uart_tls_io_error(UART_HandleTypeDef* uart);
int uart_tls_io_recv(WOLFSSL* ssl, char* buf, int size, void* context);
int uart_tls_io_send(WOLFSSL* ssl, char* buf, int size, void* context);
/* Framed control API. send: 0 OK, -1 failure. receive: 1 frame, 0 wait, -1 fault.
 * receive publishes payload in io->frame_out, invalidated by the next receive.
 */
int uart_tls_frame_send(UartTlsIo* io, uint8_t type,
    const uint8_t* payload, uint16_t length);
int uart_tls_frame_receive(UartTlsIo* io, uint32_t wait_ms,
    uint8_t* type, uint16_t* length);
#endif
