#ifndef LAB_ENERGY_CONFIG_H
#define LAB_ENERGY_CONFIG_H
/* Optional NUCLEO-L4R5ZI-P D7/PF13 (CN10 pin 2) -> V3PWR TGI, common GND.
 * Compiled support does not emit a trigger unless the host requests it.
 * Set ENABLED to 0 to build without any energy GPIO initialization. */
#ifndef LAB_ENERGY_GPIO_ENABLED
#define LAB_ENERGY_GPIO_ENABLED 1
#endif
#if LAB_ENERGY_GPIO_ENABLED
#ifndef LAB_ENERGY_GPIO_PORT
#define LAB_ENERGY_GPIO_PORT GPIOF
#endif
#ifndef LAB_ENERGY_GPIO_PIN
#define LAB_ENERGY_GPIO_PIN GPIO_PIN_13
#endif
#ifndef LAB_ENERGY_GPIO_CLOCK_ENABLE
#define LAB_ENERGY_GPIO_CLOCK_ENABLE() __HAL_RCC_GPIOF_CLK_ENABLE()
#endif
#if !defined(LAB_ENERGY_GPIO_PORT) || !defined(LAB_ENERGY_GPIO_PIN) || !defined(LAB_ENERGY_GPIO_CLOCK_ENABLE)
#error Define the actual energy marker GPIO port, pin and clock-enable macro
#endif
#endif
#endif
