#ifndef LAB_ENERGY_H
#define LAB_ENERGY_H
#include <stdint.h>
void lab_energy_init(void);
void lab_energy_event(uint8_t event);
uint8_t lab_energy_marker_enabled(void);
void lab_energy_select_trigger(uint8_t enabled);
void lab_energy_handshake_level(uint8_t high);
#endif
