/* v3 framing: 7e delimiters, 7d escaping, version/type/length/payload/CRC16.
 * CRC detects line errors; TLS provides authentication of TLS data.
 */
#include "uart_tls_io.h"
#include "lab_metrics.h"
#include "lab_runtime.h"
#include "tau_bench.h"
#include <wolfssl/error-ssl.h>
#include <string.h>
static UartTlsIo* volatile active_io;
#ifdef LAB_TAU_ISR_METRICS
volatile uint64_t tau_isr_cycles;
volatile uint32_t tau_isr_calls;
#ifdef LAB_TAU_IRQ_GPIO
volatile uint8_t tau_irq_gpio_active;
#define TAU_ISR_COUNT() (tau_irq_gpio_active)
#else
#define TAU_ISR_COUNT() (1)
#endif
#define TAU_ISR_ENTER() uint32_t tau_isr_start = DWT->CYCCNT
#define TAU_ISR_EXIT() do { if (TAU_ISR_COUNT()) { tau_isr_cycles += (uint32_t)(DWT->CYCCNT - tau_isr_start); ++tau_isr_calls; } } while (0)
#else
#define TAU_ISR_ENTER() ((void)0)
#define TAU_ISR_EXIT() ((void)0)
#endif
#define RX_MASK (UART_TLS_RX_CAPACITY - 1u)
#if (UART_TLS_RX_CAPACITY & (UART_TLS_RX_CAPACITY - 1u)) != 0
#error "UART_TLS_RX_CAPACITY must be a power of two"
#endif
/* First failure is retained until the post-attempt report; no ISR output. */
static void uart_fault(UartTlsIo* io, uint32_t reason)
{
    if (!io->first_fault_reason) {
        io->first_fault_reason=reason; io->first_fault_tick=HAL_GetTick();
    }
    io->rx_fault=1;
}
static uint16_t crc_byte(uint16_t crc, uint8_t byte)
{
    crc ^= (uint16_t)((uint16_t)byte << 8);
    for (unsigned int i = 0; i < 8; ++i)
        crc = (uint16_t)((crc & 0x8000u) ? (crc << 1) ^ 0x1021u : crc << 1);
    return crc;
}
HAL_StatusTypeDef uart_tls_io_start(UartTlsIo* io, UART_HandleTypeDef* uart)
{
    HAL_StatusTypeDef status;
    if (!io || !uart || active_io) return HAL_ERROR;
    memset(io, 0, sizeof(*io));
#ifdef LAB_TAU_ISR_METRICS
    tau_isr_cycles = 0;
    tau_isr_calls = 0;
#ifdef LAB_TAU_IRQ_GPIO
    tau_irq_gpio_active = 0;
#endif
#endif
    io->uart = uart; io->rx_wait_ms = 100; active_io = io;
    status = HAL_UART_Receive_IT(uart, &io->irq_byte, 1);
    if (status != HAL_OK) { uart_fault(io,1u); active_io = NULL; }
    return status;
}
HAL_StatusTypeDef uart_tls_io_stop(UartTlsIo* io)
{
    HAL_StatusTypeDef status;
    if (!io || active_io != io) return HAL_ERROR;
    status = HAL_UART_AbortReceive(io->uart);
    if (status == HAL_OK) active_io = NULL;
    else uart_fault(io,2u);
    return status;
}
void uart_tls_io_rx_complete(UART_HandleTypeDef* uart)
{
    UartTlsIo* io = active_io;
    uint32_t head, next;
    if (!io || uart != io->uart || io->rx_fault) return;
    TAU_ISR_ENTER();
    head = io->head; next = (head + 1u) & RX_MASK;
    if (next == io->tail) { ++io->overflow_count; uart_fault(io,3u); TAU_ISR_EXIT(); return; }
    io->rx[head] = io->irq_byte;
    __DMB(); io->head = next; ++io->rx_bytes;
    uint32_t occupied=(next-io->tail)&RX_MASK;
    if(occupied>io->rx_high_water)io->rx_high_water=occupied;
    if (HAL_UART_Receive_IT(uart, &io->irq_byte, 1) != HAL_OK) uart_fault(io,4u);
    TAU_ISR_EXIT();
}
HAL_StatusTypeDef uart_tls_io_recover(UartTlsIo* io)
{
    /* Foreground only, after all TLS objects have been freed. No HAL re-init. */
    if (active_io != io) return HAL_OK;
    HAL_StatusTypeDef status=HAL_UART_AbortReceive(io->uart);
    if(status==HAL_OK)active_io=NULL;
    return status;
}
void uart_tls_io_error(UART_HandleTypeDef* uart)
{
    UartTlsIo* io = active_io;
    if (io && uart == io->uart) {
        io->hal_error |= HAL_UART_GetError(uart); uart_fault(io,5u);
    }
}
static void stuff(UartTlsIo* io, uint32_t* offset, uint8_t byte)
{
    if (byte == 0x7eu || byte == 0x7du) {
        io->tx_frame[(*offset)++] = 0x7d;
        byte ^= 0x20;
    }
    io->tx_frame[(*offset)++] = byte;
}
int uart_tls_frame_send(UartTlsIo* io, uint8_t type,
    const uint8_t* payload, uint16_t length)
{
    LAB_SCOPE(lab_scope, LAB_M_UART_SEND, type, 65535u);

    uint8_t header[4] = {3, type, (uint8_t)(length >> 8), (uint8_t)length};
    uint32_t offset = 0;
    uint16_t crc = 0xffff;
    if (!io || active_io != io || io->rx_fault || length > UART_TLS_PAYLOAD_MAX ||
        (!payload && length)) return LAB_RETURN(lab_scope, (-1));
    io->tx_frame[offset++] = 0x7e;
    for (unsigned int i = 0; i < sizeof(header); ++i) {
        crc = crc_byte(crc, header[i]); stuff(io, &offset, header[i]);
    }
    for (unsigned int i = 0; i < length; ++i) {
        crc = crc_byte(crc, payload[i]); stuff(io, &offset, payload[i]);
    }
    stuff(io, &offset, (uint8_t)(crc >> 8));
    stuff(io, &offset, (uint8_t)crc);
    io->tx_frame[offset++] = 0x7e;
    HAL_StatusTypeDef tx_status;
    {
        LAB_SCOPE(tx_scope, LAB_M_UART_TX_BLOCKING, type, 65535u);
        tx_status = HAL_UART_Transmit(io->uart, io->tx_frame,
                                      (uint16_t)offset, 1000);
        (void)LAB_RETURN(tx_scope, tx_status);
    }
    if (tx_status != HAL_OK) {
        io->hal_error |= HAL_UART_GetError(io->uart); uart_fault(io,6u); return LAB_RETURN(lab_scope, (-1));
    }
    LAB_BYTES(lab_scope, offset);
    io->tx_bytes += offset;
    return LAB_RETURN(lab_scope, (0));
}
static int finish_frame(UartTlsIo* io, uint8_t* type, uint16_t* length)
{
    uint32_t used = io->frame_used;
    uint16_t crc = 0xffff, wanted;
    if (used < 6u || io->frame_escape || io->frame_drop) return 0;
    wanted = (uint16_t)(((uint16_t)io->frame_buf[2] << 8) | io->frame_buf[3]);
    if (io->frame_buf[0] != 3 || wanted > UART_TLS_PAYLOAD_MAX ||
        used != (uint32_t)wanted + 6u) return 0;
    for (uint32_t i = 0; i < used - 2u; ++i) crc = crc_byte(crc, io->frame_buf[i]);
    if (io->frame_buf[used - 2u] != (uint8_t)(crc >> 8) ||
        io->frame_buf[used - 1u] != (uint8_t)crc) return 0;
    *type = io->frame_buf[1]; *length = wanted;
    memcpy(io->frame_out, io->frame_buf + 4, wanted);
    if (lab_runtime_busy_control(*type, io->frame_out, wanted)) return 2;
    return 1;
}
int uart_tls_frame_receive(UartTlsIo* io, uint32_t wait_ms,
    uint8_t* type, uint16_t* length)
{
    uint32_t start = HAL_GetTick();
    if (!io || active_io != io || !type || !length) return -1;
    for (;;) {
        if (io->rx_fault) return -1;
        if (io->head == io->tail) {
            if ((uint32_t)(HAL_GetTick() - start) >= wait_ms) return 0;
            continue;
        }
        uint32_t tail = io->tail;
        __DMB(); uint8_t byte = io->rx[tail];
        __DMB(); io->tail = (tail + 1u) & RX_MASK;
        if (byte == 0x7e) {
            int complete = 0;
            if (io->frame_started && io->frame_used) {
                complete = finish_frame(io, type, length);
                if (!complete) ++io->framing_errors;
            }
            io->frame_started = 1; io->frame_used = 0;
            io->frame_escape = io->frame_drop = 0;
            if (complete == 1) return 1;
            continue;
        }
        if (!io->frame_started || io->frame_drop) continue;
        if (io->frame_escape) { byte ^= 0x20; io->frame_escape = 0; }
        else if (byte == 0x7d) { io->frame_escape = 1; continue; }
        if (io->frame_used >= UART_TLS_FRAME_MAX) { io->frame_drop = 1; continue; }
        io->frame_buf[io->frame_used++] = byte;
    }
}
int uart_tls_io_send(WOLFSSL* ssl, char* buf, int size, void* context)
{
    LAB_SCOPE(lab_scope, LAB_M_TLS_SEND, 0, 65535u);

    UartTlsIo* io = (UartTlsIo*)context;
    uint8_t payload[UART_TLS_PAYLOAD_MAX];
    uint16_t count;
    (void)ssl;
    if (!io || !io->session_ready || !buf || size <= 0) return LAB_RETURN(lab_scope, (WOLFSSL_CBIO_ERR_GENERAL));
    if (lab_runtime_attempt_expired()) return LAB_RETURN(lab_scope, (WOLFSSL_CBIO_ERR_GENERAL));
    count = (uint16_t)(size > (int)UART_TLS_DATA_MAX ? UART_TLS_DATA_MAX : (unsigned int)size);
    memcpy(payload, io->session_id, 8); memcpy(payload + 8, buf, count);
    if (uart_tls_frame_send(io, UART_TLS_F_DATA, payload, count + 8u) != 0)
        return LAB_RETURN(lab_scope, (WOLFSSL_CBIO_ERR_GENERAL));
    return LAB_RETURN(lab_scope, (count));
}
int uart_tls_io_recv(WOLFSSL* ssl, char* buf, int size, void* context)
{
    LAB_SCOPE(lab_scope, LAB_M_TLS_RECV, 0, 65535u);

    UartTlsIo* io = (UartTlsIo*)context;
    uint32_t start = HAL_GetTick();
    (void)ssl;
    if (!io || active_io != io || !io->session_ready || !buf || size <= 0)
        return LAB_RETURN(lab_scope, (WOLFSSL_CBIO_ERR_GENERAL));
    for (;;) {
        if (lab_runtime_attempt_expired()) return LAB_RETURN(lab_scope, (WOLFSSL_CBIO_ERR_GENERAL));
        if (io->rx_fault) return LAB_RETURN(lab_scope, (WOLFSSL_CBIO_ERR_GENERAL));
        if (io->pending_offset < io->pending_len) {
            uint32_t count = io->pending_len - io->pending_offset;
            if (count > (uint32_t)size) count = (uint32_t)size;
            {
                LAB_SCOPE(copy_scope, LAB_M_UART_RX_COPY, 0, 65535u);
                memcpy(buf, io->pending + io->pending_offset, count);
                LAB_BYTES(copy_scope, count);
                (void)LAB_RETURN(copy_scope, (int)count);
            }
            io->pending_offset += count; return LAB_RETURN(lab_scope, ((int)count));
        }
        uint32_t elapsed = (uint32_t)(HAL_GetTick() - start);
        if (elapsed >= io->rx_wait_ms) return LAB_RETURN(lab_scope, (WOLFSSL_CBIO_ERR_WANT_READ));
        uint8_t type;
        uint16_t length;
        int status;
        {
            LAB_SCOPE(frame_scope, LAB_M_UART_RX_FRAME, 0, 65535u);
            status = uart_tls_frame_receive(io, io->rx_wait_ms - elapsed,
                                            &type, &length);
            (void)LAB_RETURN(frame_scope, status);
        }
        if (status < 0) return LAB_RETURN(lab_scope, (WOLFSSL_CBIO_ERR_GENERAL));
        if (!status) return LAB_RETURN(lab_scope, (WOLFSSL_CBIO_ERR_WANT_READ));
        if (type != UART_TLS_F_DATA || length <= 8u ||
            memcmp(io->frame_out, io->session_id, 8) != 0) {
            ++io->stale_frames; continue;
        }
        io->pending_len = length - 8u; io->pending_offset = 0;
        memcpy(io->pending, io->frame_out + 8, io->pending_len);
    }
}
