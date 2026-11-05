#ifndef LAB_SIGNATURE_MATERIAL_H
#define LAB_SIGNATURE_MATERIAL_H
#include "mtc_network_client.h"
typedef struct {
    unsigned profile;
    MtcSlice root,ca,authority,mts1;
    MtcTrustPins pins;
    uint8_t mts1_pin[32],ca_id[64];size_t ca_id_len;
    uint64_t valid_from,valid_until;
    uint8_t a2_landmark_certificate_sha256[32];
} LabSignatureMaterial;
const LabSignatureMaterial *lab_signature_material(unsigned profile);
int lab_signature_load_ca(void *ctx,const uint8_t *baseline,size_t baseline_len);
/* landmark: 0=Standalone, 1=Landmark, 2=A1, 3=selection retry, 4=A2. */
int lab_signature_mtc_run(UART_HandleTypeDef *uart,MtcNetworkGroup group,int landmark);
#endif
