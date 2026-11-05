/* Public trust material is generated explicitly; existing baseline is untouched. */
#include "signature_material.h"
#include "lab_runtime.h"
#include <string.h>
#if defined(__has_include)
#if __has_include("signature_fixture_profiles.h")
#include "signature_fixture_profiles.h"
#define LAB_SIGNATURE_MATERIAL_PROVISIONED
#endif
#endif
const LabSignatureMaterial *lab_signature_material(unsigned profile)
{
#ifdef LAB_SIGNATURE_MATERIAL_PROVISIONED
    size_t i;for(i=0;i<sizeof(lab_signature_materials)/sizeof(lab_signature_materials[0]);++i)
        if(lab_signature_materials[i].profile==profile)return &lab_signature_materials[i];
#else
    (void)profile;
#endif
    return NULL;
}
int lab_signature_load_ca(void *context,const uint8_t *baseline,size_t length)
{
    const LabSignatureMaterial *p=lab_runtime_signature_selected?lab_signature_material(lab_runtime_signature):NULL;
    if(lab_runtime_signature_selected&&!p)return -16022;
    return wolfSSL_CTX_load_verify_buffer((WOLFSSL_CTX*)context,
        p?p->root.data:baseline,(long)(p?p->root.len:length),WOLFSSL_FILETYPE_ASN1);
}
int lab_signature_mtc_run(UART_HandleTypeDef *uart,MtcNetworkGroup group,int landmark)
{
    const LabSignatureMaterial *p=lab_signature_material(lab_runtime_signature);
    static const MtcCredentialPolicy policy={NULL,0};
    static const char name[]="server.mtc.example.com";
    MtcNetworkConfig config;MtcLandmarkProvision provision;
    if(!p)return -16022;
    memset(&config,0,sizeof(config));memset(&provision,0,sizeof(provision));
    config.representation_root=p->root;config.ca_certificate=p->ca;config.authority_config=p->authority;
    config.pins=&p->pins;config.policy=&policy;config.expected_dns=name;
    config.expected_dns_len=sizeof(name)-1;config.group=group;config.phase_timeout_ms=300000u;
    if(!landmark)return mtc_network_run(uart,&config);
    if(landmark==2)return mtc_network_run_landmark_unavailable(uart,&config);
    if(landmark!=1&&landmark!=3&&landmark!=4&&landmark!=5&&landmark!=6)
        return MTC_NETWORK_ERR_ARGUMENT;
    if(landmark==4){
        static const uint8_t zero[32]={0};
        if(lab_runtime_signature<3u||lab_runtime_signature>5u||
           memcmp(p->a2_landmark_certificate_sha256,zero,32)==0)
            return MTC_NETWORK_ERR_ARGUMENT;
        config.a2_expected_certificate_sha256=p->a2_landmark_certificate_sha256;
    }
    memcpy(provision.ca_binary,p->ca_id,p->ca_id_len);provision.ca_binary_len=p->ca_id_len;
    memcpy(provision.mts1_sha256,p->mts1_pin,32);provision.log_number=1;
    provision.retained_landmark=landmark==3?2:1;
    provision.valid_from=p->valid_from;provision.valid_until=p->valid_until;
    return landmark==5?
        mtc_network_run_local_landmark_expired(uart,&config,&provision,p->mts1.data,p->mts1.len):landmark==6?
        mtc_network_run_local_landmark_corrupted(uart,&config,&provision,p->mts1.data,p->mts1.len):landmark==4?
        mtc_network_run_coverage_reconnect(uart,&config,&provision,p->mts1.data,p->mts1.len):landmark==3?
        mtc_network_run_reconnect(uart,&config,&provision,p->mts1.data,p->mts1.len):
        mtc_network_run_landmark(uart,&config,&provision,p->mts1.data,p->mts1.len);
}
