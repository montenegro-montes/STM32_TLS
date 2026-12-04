/* Isolated, RAM-only per-byte benchmark. Flash the mode-21 ELF separately. */
#include "tau_bench.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <stdio.h>
#include <string.h>

#define TAU_REPS 31u
#define TAU_NSIZES 7u
#define TAU_MAXN 16384u
#define TAU_TESTS 3u

static const uint16_t tau_sizes[TAU_NSIZES] = {256, 512, 1024, 2048, 4096, 8192, 16384};
static const char *const tau_names[TAU_TESTS] = {"copy", "aes_gcm_dec", "sha256_update"};
typedef struct { uint32_t cycles; uint16_t n; uint8_t test; } TauRow;
static TauRow tau_rows[TAU_TESTS * TAU_NSIZES * TAU_REPS];
static uint8_t tau_src[TAU_MAXN], tau_dst[TAU_MAXN], tau_ct[TAU_MAXN], tau_pt[TAU_MAXN];
static volatile uint8_t tau_copy_sink;
static const uint8_t tau_key[16] = {0}, tau_iv[12] = {0};
static const uint8_t tau_aad[5] = {0x17, 0x03, 0x03, 0, 0};

static int tau_line(UART_HandleTypeDef *uart, const char *line)
{
    size_t n = strlen(line);
    return n <= UINT16_MAX && HAL_UART_Transmit(uart, (uint8_t *)line,
        (uint16_t)n, 1000) == HAL_OK ? 0 : -1;
}

static void tau_row(uint32_t *used, uint8_t test, uint16_t n, uint32_t cycles)
{
    TauRow *r = &tau_rows[(*used)++];
    r->test = test; r->n = n; r->cycles = cycles;
}

int tau_bench_run(UART_HandleTypeDef *uart)
{
    Aes aes;
    wc_Sha256 sha;
    uint8_t tag[16];
    uint32_t used = 0;
    char line[96];
    int ret;
    if (!uart) return -1;
    CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
    DWT->CYCCNT = 0;
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
    if (!(DWT->CTRL & DWT_CTRL_CYCCNTENA_Msk)) return -2;
    SystemCoreClockUpdate();
    for (uint32_t i = 0; i < TAU_MAXN; ++i) tau_src[i] = (uint8_t)(i * 31u + 7u);
    ret = wc_AesInit(&aes, NULL, INVALID_DEVID);
    if (ret != 0) return -3;
    ret = wc_AesGcmSetKey(&aes, tau_key, sizeof(tau_key));
    if (ret != 0) { wc_AesFree(&aes); return -4; }
    for (uint32_t s = 0; s < TAU_NSIZES; ++s) {
        uint16_t n = tau_sizes[s];
        ret = wc_AesGcmEncrypt(&aes, tau_ct, tau_src, n, tau_iv, sizeof(tau_iv),
                               tag, sizeof(tag), tau_aad, sizeof(tau_aad));
        if (ret != 0) { wc_AesFree(&aes); return -5; }
        for (uint32_t rep = 0; rep < TAU_REPS; ++rep) {
            uint32_t mask = __get_PRIMASK();
            __disable_irq();
            __asm__ volatile ("" ::: "memory");
            uint32_t start = DWT->CYCCNT;
            memcpy(tau_dst, tau_src, n);
            /* Force the whole destination to exist before reading the clock. */
            __asm__ volatile ("" : : "m" (tau_dst) : "memory");
            uint32_t end = DWT->CYCCNT;
            __set_PRIMASK(mask);
            tau_copy_sink ^= tau_dst[rep % n]; /* Keep the copy observable. */
            tau_row(&used, 0, n, end - start);

            mask = __get_PRIMASK(); __disable_irq();
            __asm__ volatile ("" ::: "memory");
            start = DWT->CYCCNT;
            ret = wc_AesGcmDecrypt(&aes, tau_pt, tau_ct, n, tau_iv, sizeof(tau_iv),
                                   tag, sizeof(tag), tau_aad, sizeof(tau_aad));
            __asm__ volatile ("" ::: "memory");
            end = DWT->CYCCNT; __set_PRIMASK(mask);
            if (ret != 0 || memcmp(tau_pt, tau_src, n) != 0) {
                wc_AesFree(&aes); return -6;
            }
            tau_row(&used, 1, n, end - start);

            ret = wc_InitSha256(&sha);
            if (ret != 0) { wc_AesFree(&aes); return -7; }
            mask = __get_PRIMASK(); __disable_irq();
            __asm__ volatile ("" ::: "memory");
            start = DWT->CYCCNT;
            ret = wc_Sha256Update(&sha, tau_src, n);
            __asm__ volatile ("" ::: "memory");
            end = DWT->CYCCNT; __set_PRIMASK(mask);
            wc_Sha256Free(&sha);
            if (ret != 0) { wc_AesFree(&aes); return -8; }
            tau_row(&used, 2, n, end - start);
        }
    }
    wc_AesFree(&aes);
    snprintf(line, sizeof(line), "# clk_hz=%lu reps=%u first_discard=1\r\n",
             (unsigned long)SystemCoreClock, TAU_REPS);
    if (tau_line(uart, line) != 0) return -9;
    snprintf(line, sizeof(line), "# flash_acr=0x%08lx scb_ccr=0x%08lx\r\n",
             (unsigned long)FLASH->ACR, (unsigned long)SCB->CCR);
    if (tau_line(uart, line) != 0 || tau_line(uart, "test,n,cycles\r\n") != 0) return -9;
    for (uint32_t i = 0; i < used; ++i) {
        TauRow *r = &tau_rows[i];
        snprintf(line, sizeof(line), "%s,%u,%lu\r\n", tau_names[r->test],
                 r->n, (unsigned long)r->cycles);
        if (tau_line(uart, line) != 0) return -9;
    }
    snprintf(line, sizeof(line), "# done rows=%lu\r\n", (unsigned long)used);
    return tau_line(uart, line);
}
