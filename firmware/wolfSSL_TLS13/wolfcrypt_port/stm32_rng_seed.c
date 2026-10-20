/* STM32L4 HAL entropy source for wolfCrypt Hash-DRBG.
 * Add this file to wolfcrypt_port, then configure CUSTOM_RAND_GENERATE_SEED.
 * main.c must initialize hrng before any wolfCrypt RNG/ECC calls.
 * Bare-metal, single-threaded use of the existing HAL RNG handle.
 */
#include "main.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <string.h>

extern RNG_HandleTypeDef hrng;
volatile uint32_t stm32_rng_seed_calls = 0;
volatile int stm32_rng_seed_hal_status = -999;
volatile uint32_t stm32_rng_seed_hal_error = 0;

/* Uses built-in types because user_settings.h is read before wolfSSL types.h.
 * On this ARM GCC target byte = unsigned char and word32 = unsigned int.
 */
int stm32_rng_seed(unsigned char* output, unsigned int size)
{
    unsigned int offset = 0;
    ++stm32_rng_seed_calls;
    if (output == NULL && size != 0) return BAD_FUNC_ARG;
    while (offset < size) {
        uint32_t word = 0;
        unsigned int count = size - offset;
        HAL_StatusTypeDef status = HAL_RNG_GenerateRandomNumber(&hrng, &word);
        stm32_rng_seed_hal_status = (int)status;
        stm32_rng_seed_hal_error = HAL_RNG_GetError(&hrng);
        if (status != HAL_OK) {
            /* Fail closed: do not substitute a constant or software fallback. */
            memset(output, 0, size);
            return RNG_FAILURE_E;
        }
        if (count > sizeof(word)) count = (unsigned int)sizeof(word);
        memcpy(output + offset, &word, count);
        offset += count;
    }
    return 0;
}
