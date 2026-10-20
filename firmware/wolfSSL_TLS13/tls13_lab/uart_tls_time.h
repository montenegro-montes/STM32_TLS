#ifndef UART_TLS_TIME_H
#define UART_TLS_TIME_H
#include <stdint.h>
#include <time.h>
#include "uart_tls_io.h"
extern volatile uint32_t lab_time_ready, lab_time_epoch;
int uart_tls_time_sync(UartTlsIo* io);
time_t uart_tls_time(time_t* timer);
int64_t uart_tls_time_ms(void);
#endif
