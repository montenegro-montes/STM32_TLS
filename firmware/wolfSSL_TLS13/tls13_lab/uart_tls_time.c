/* Lab v3 bootstrap: keep announcing a new boot until a server is available.
 * Boot/session IDs correlate traffic; they do NOT authenticate the UTC source.
 */
#include "uart_tls_time.h"
#include "lab_runtime.h"
#include <string.h>
extern RNG_HandleTypeDef hrng;
volatile uint32_t lab_time_ready = 0, lab_time_epoch = 0;
static uint32_t time_tick;

int uart_tls_time_sync(UartTlsIo* io)
{
    uint32_t next_hello = HAL_GetTick();
    uint32_t began = next_hello;
    uint8_t ack[16];
    lab_time_ready = lab_time_epoch = 0; io->session_ready = 0;
    for (unsigned int i = 0; i < 2; ++i) {
        uint32_t word;
        if (HAL_RNG_GenerateRandomNumber(&hrng, &word) != HAL_OK) return -11;
        memcpy(io->boot_id + i * 4u, &word, 4);
    }
    /* Legacy bootstrap can wait; campaigns bound it with their attempt timeout. */
    for (;;) {
        if (lab_runtime_timeout_ms() &&
            (uint32_t)(HAL_GetTick() - began) >= lab_runtime_timeout_ms()) return -12;
        uint8_t type;
        uint16_t length;
        uint32_t now = HAL_GetTick();
        if ((int32_t)(now - next_hello) >= 0) {
            if (uart_tls_frame_send(io, UART_TLS_F_HELLO, io->boot_id, 8) != 0) return -1;
            next_hello = now + 1000u;
        }
        int status = uart_tls_frame_receive(io, 100, &type, &length);
        if (status < 0) return -3;
        if (!status) continue;
        if (type != UART_TLS_F_TIME || length != 20u ||
            memcmp(io->frame_out, io->boot_id, 8) != 0) {
            ++io->stale_frames; continue;
        }
        const uint8_t* p = io->frame_out + 8;
        uint32_t epoch = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                         ((uint32_t)p[2] << 8) | p[3];
        if (epoch < 1767225600u || epoch > 2147480000u ||
            (time_t)epoch < 0 || (uint64_t)(time_t)epoch != epoch) return -8;
        lab_time_epoch = epoch; time_tick = HAL_GetTick(); lab_time_ready = 1;
        memcpy(io->session_id, io->frame_out + 12, 8);
        memcpy(ack, io->boot_id, 8); memcpy(ack + 8, io->session_id, 8);
        if (uart_tls_frame_send(io, UART_TLS_F_ACK, ack, sizeof(ack)) != 0) {
            lab_time_ready = 0; return -9;
        }
        io->session_ready = 1;
        return 0;
    }
}
time_t uart_tls_time(time_t* timer)
{
    time_t now = (time_t)-1;
    uint32_t elapsed = (uint32_t)(HAL_GetTick() - time_tick);
    if (lab_time_ready && elapsed < 3600000u)
        now = (time_t)(lab_time_epoch + elapsed / 1000u);
    else lab_time_ready = 0;
    if (timer) *timer = now;
    return now;
}
int64_t uart_tls_time_ms(void)
{
    uint32_t elapsed = (uint32_t)(HAL_GetTick() - time_tick);
    if (!lab_time_ready || elapsed >= 3600000u) { lab_time_ready = 0; return 0; }
    return (int64_t)lab_time_epoch * 1000 + elapsed;
}
