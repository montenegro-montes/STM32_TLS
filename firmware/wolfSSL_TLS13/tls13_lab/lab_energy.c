#include "main.h"
#include "lab_trace.h"
#include "lab_energy.h"
#include "lab_energy_config.h"
static uint8_t trigger_selected;

void lab_energy_select_trigger(uint8_t enabled)
{
    trigger_selected = enabled ? 1u : 0u;
}

void lab_energy_init(void)
{
#if LAB_ENERGY_GPIO_ENABLED
    GPIO_InitTypeDef config = {0};
    LAB_ENERGY_GPIO_CLOCK_ENABLE();
    HAL_GPIO_WritePin(LAB_ENERGY_GPIO_PORT, LAB_ENERGY_GPIO_PIN, GPIO_PIN_RESET);
    config.Pin = LAB_ENERGY_GPIO_PIN;
    config.Mode = GPIO_MODE_OUTPUT_PP;
    config.Pull = GPIO_NOPULL;
    config.Speed = GPIO_SPEED_FREQ_LOW;
    HAL_GPIO_Init(LAB_ENERGY_GPIO_PORT, &config);
#endif
}

void lab_energy_event(uint8_t event)
{
#if LAB_ENERGY_GPIO_ENABLED
    if (trigger_selected && event == LAB_EV_ENERGY_SYNC)
        HAL_GPIO_WritePin(LAB_ENERGY_GPIO_PORT, LAB_ENERGY_GPIO_PIN, GPIO_PIN_SET);
    /* Hold high through cleanup/report. Next reset occurs after host stop/disarm.
     * TGI accepts either edge, so there must be no end-of-TLS falling edge. */
#else
    (void)event;
#endif
}

uint8_t lab_energy_marker_enabled(void)
{
    return LAB_ENERGY_GPIO_ENABLED ? 1u : 0u;
}
