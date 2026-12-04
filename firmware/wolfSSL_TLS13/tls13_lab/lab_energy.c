#include "main.h"
#include "lab_trace.h"
#include "lab_energy.h"
#include "lab_energy_config.h"
static uint8_t trigger_selected;
static uint8_t gpio_initialized;

void lab_energy_select_trigger(uint8_t enabled)
{
    trigger_selected = enabled ? 1u : 0u;
}

void lab_energy_init(void)
{
#if LAB_ENERGY_GPIO_ENABLED
    if (gpio_initialized) return;
    GPIO_InitTypeDef config = {0};
    LAB_ENERGY_GPIO_CLOCK_ENABLE();
    /* Refuse to overwrite another peripheral's configured PF13 mode. The .ioc
     * and MSP sources also have to remain free of this pin (checked offline). */
    if ((LAB_ENERGY_GPIO_PORT->MODER & (3u << (13u * 2u))) != (3u << (13u * 2u))) return;
    HAL_GPIO_WritePin(LAB_ENERGY_GPIO_PORT, LAB_ENERGY_GPIO_PIN, GPIO_PIN_RESET);
    config.Pin = LAB_ENERGY_GPIO_PIN;
    config.Mode = GPIO_MODE_OUTPUT_PP;
    config.Pull = GPIO_NOPULL;
    config.Speed = GPIO_SPEED_FREQ_LOW;
    HAL_GPIO_Init(LAB_ENERGY_GPIO_PORT, &config);
    gpio_initialized = 1u;
#endif
}

void lab_energy_handshake_level(uint8_t high)
{
#if LAB_ENERGY_GPIO_ENABLED
    if (gpio_initialized)
        HAL_GPIO_WritePin(LAB_ENERGY_GPIO_PORT, LAB_ENERGY_GPIO_PIN,
                          high ? GPIO_PIN_SET : GPIO_PIN_RESET);
#else
    (void)high;
#endif
}

void lab_energy_event(uint8_t event)
{
#if LAB_ENERGY_GPIO_ENABLED
#ifdef LAB_TAU_HANDSHAKE_GPIO
    /* Dedicated no-meter timing build: PF13 brackets wolfSSL_connect().
     * This deliberately replaces the meter trigger's hold-high semantics. */
    if (event == LAB_EV_CONNECT_BEGIN) lab_energy_handshake_level(1u);
    else if (event == LAB_EV_CONNECT_END) lab_energy_handshake_level(0u);
#else
    if (trigger_selected && event == LAB_EV_ENERGY_SYNC)
        HAL_GPIO_WritePin(LAB_ENERGY_GPIO_PORT, LAB_ENERGY_GPIO_PIN, GPIO_PIN_SET);
    /* Hold high through cleanup/report. Next reset occurs after host stop/disarm.
     * TGI accepts either edge, so there must be no end-of-TLS falling edge. */
#endif
#else
    (void)event;
#endif
}

uint8_t lab_energy_marker_enabled(void)
{
    return gpio_initialized;
}
