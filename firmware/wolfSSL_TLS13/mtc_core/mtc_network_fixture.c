/* Explicit laboratory-only provisioning; no embedded private key or old clock. */
#include "mtc_network_fixture.h"
#include "signature_material.h"
#include "lab_runtime.h"
int mtc_network_fixture_run(UART_HandleTypeDef *uart, MtcNetworkGroup group)
{
    if(lab_runtime_signature_selected)return lab_signature_mtc_run(uart,group,0);
    /* Explicit empty local revocation list, not global revocation assurance. */
    static const MtcCredentialPolicy policy={NULL,0};
    MtcNetworkConfig config;
    config.representation_root.data=network_root_der;
    config.representation_root.len=sizeof(network_root_der);
    config.ca_certificate.data=network_ca_der; config.ca_certificate.len=sizeof(network_ca_der);
    config.authority_config.data=network_authority_mca2;
    config.authority_config.len=sizeof(network_authority_mca2);
    config.pins=&network_trust_pins; config.policy=&policy;
    config.expected_dns=MTC_NETWORK_EXPECTED_DNS;
    config.expected_dns_len=sizeof(MTC_NETWORK_EXPECTED_DNS)-1;
    config.group=group; config.phase_timeout_ms=120000u;
    return mtc_network_run(uart,&config);
}
