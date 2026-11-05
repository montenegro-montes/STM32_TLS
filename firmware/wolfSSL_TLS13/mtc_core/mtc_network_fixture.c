/* Explicit laboratory-only provisioning; no embedded private key or old clock. */
#include "mtc_network_fixture.h"
#include "signature_material.h"
#include "lab_runtime.h"
static int run_fixture(UART_HandleTypeDef *uart, MtcNetworkGroup group,
                       int landmark_unavailable)
{
    if(lab_runtime_signature_selected)
        return lab_signature_mtc_run(uart,group,landmark_unavailable?2:0);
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
    return landmark_unavailable?
        mtc_network_run_landmark_unavailable(uart,&config):mtc_network_run(uart,&config);
}
int mtc_network_reconnect_fixture_run(UART_HandleTypeDef *uart,MtcNetworkGroup group)
{
    if(group!=MTC_NETWORK_X25519_HYBRID || !lab_runtime_signature_selected)
        return MTC_NETWORK_ERR_ARGUMENT;
    return lab_signature_mtc_run(uart,group,3);
}
int mtc_network_coverage_reconnect_fixture_run(UART_HandleTypeDef *uart,MtcNetworkGroup group)
{
    if(group!=MTC_NETWORK_X25519_HYBRID || !lab_runtime_signature_selected)
        return MTC_NETWORK_ERR_ARGUMENT;
    return lab_signature_mtc_run(uart,group,4);
}
int mtc_network_local_landmark_expired_fixture_run(UART_HandleTypeDef *uart,MtcNetworkGroup group)
{
    if(group!=MTC_NETWORK_X25519_HYBRID || !lab_runtime_signature_selected)
        return MTC_NETWORK_ERR_ARGUMENT;
    return lab_signature_mtc_run(uart,group,5);
}
int mtc_network_local_landmark_corrupted_fixture_run(UART_HandleTypeDef *uart,MtcNetworkGroup group)
{
    if(group!=MTC_NETWORK_X25519_HYBRID || !lab_runtime_signature_selected)
        return MTC_NETWORK_ERR_ARGUMENT;
    return lab_signature_mtc_run(uart,group,6);
}
int mtc_network_fixture_run(UART_HandleTypeDef *uart, MtcNetworkGroup group)
{ return run_fixture(uart,group,0); }
int mtc_network_landmark_unavailable_fixture_run(UART_HandleTypeDef *uart,
                                                  MtcNetworkGroup group)
{ return run_fixture(uart,group,1); }
