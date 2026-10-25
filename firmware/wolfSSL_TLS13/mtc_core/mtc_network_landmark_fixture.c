/* One explicitly provisioned laboratory landmark TLS network profile. */
#include "mtc_network_fixture.h"
#include "mtc_network_landmark_fixture.h"
#include "signature_material.h"
#include "lab_runtime.h"
#include <string.h>
int mtc_network_landmark_fixture_run(UART_HandleTypeDef *uart,MtcNetworkGroup group)
{
    static const MtcCredentialPolicy policy={NULL,0};
    MtcNetworkConfig config;MtcLandmarkProvision provision;
    memset(&config,0,sizeof(config));memset(&provision,0,sizeof(provision));
    config.representation_root.data=network_root_der;
    config.representation_root.len=sizeof(network_root_der);
    config.ca_certificate.data=network_ca_der;config.ca_certificate.len=sizeof(network_ca_der);
    config.authority_config.data=network_authority_mca2;
    config.authority_config.len=sizeof(network_authority_mca2);
    config.pins=&network_trust_pins;config.policy=&policy;
    config.expected_dns=MTC_NETWORK_EXPECTED_DNS;
    config.expected_dns_len=sizeof(MTC_NETWORK_EXPECTED_DNS)-1;
    config.group=group;config.phase_timeout_ms=120000u;
    if(lab_runtime_signature_selected)return lab_signature_mtc_run(uart,group,1);
    /* Canonical binary OID bytes for caID 32473.101, not its text form. */
    { static const uint8_t ca_id[]={0x81,0xfd,0x59,0x65};
      memcpy(provision.ca_binary,ca_id,sizeof(ca_id));
      provision.ca_binary_len=sizeof(ca_id); }
    memcpy(provision.mts1_sha256,network_landmark_mts1_pin,32);
    provision.log_number=1;provision.retained_landmark=1;
    provision.valid_from=MTC_NETWORK_LANDMARK_VALID_FROM;
    provision.valid_until=MTC_NETWORK_LANDMARK_VALID_UNTIL;
    return mtc_network_run_landmark(uart,&config,&provision,
        network_landmark_mts1,sizeof(network_landmark_mts1));
}
