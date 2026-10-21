#include "test_mtc_credential.h"
#include "mtc_credential.h"
#include "test_mtc_auth.h"
#include "mtc_credential_vectors.h"
#include <string.h>
volatile uint32_t mtc_cred_done=0,mtc_cred_passed=0,mtc_cred_checks=0,mtc_cred_expected_checks=MTC_CRED_EXPECTED_CHECKS;
volatile uint32_t mtc_cred_failures=0,mtc_cred_first_failure=0;
volatile uint32_t mtc_cred_phase=0,mtc_cred_vector=0,mtc_cred_offset=0;
volatile uint32_t mtc_cred_failure_phase=0,mtc_cred_failure_vector=0,mtc_cred_failure_offset=0;
volatile int mtc_cred_result=-999,mtc_cred_expected=-999,mtc_cred_actual=-999,mtc_cred_auth_result=-999;
static MtcAuthWorkspace auth_workspace;
static MtcCredentialWorkspace workspace;
static MtcAuthority authority,context;
static MtcVerifiedCredential result,good;
static MtcRevokedSerialRange ranges[2];
static void check(int actual,int expected)
{
    ++mtc_cred_checks;
    if(actual!=expected){++mtc_cred_failures;if(!mtc_cred_first_failure){
        mtc_cred_first_failure=mtc_cred_checks;mtc_cred_expected=expected;mtc_cred_actual=actual;
        mtc_cred_failure_phase=mtc_cred_phase;mtc_cred_failure_vector=mtc_cred_vector;
        mtc_cred_failure_offset=mtc_cred_offset;
    }}
}
static int cleared(const void *data,size_t len)
{
    const uint8_t *p=(const uint8_t *)data;size_t i;
    for(i=0;i<len;++i)if(p[i])return 0;
    return 1;
}
static void make_policy(unsigned mode,MtcCredentialPolicy *p)
{
    p->revoked=NULL;p->revoked_count=0;
    if(mode==1){ranges[0].first=ranges[0].last=MTC_CRED_MIN_SERIAL;p->revoked=ranges;p->revoked_count=1;}
    if(mode==2){ranges[0].first=ranges[0].last=MTC_CRED_MAX_SERIAL+1;p->revoked=ranges;p->revoked_count=1;}
    if(mode==3){ranges[0].first=MTC_CRED_MIN_SERIAL;ranges[0].last=MTC_CRED_MAX_SERIAL;p->revoked=ranges;p->revoked_count=1;}
    if(mode==4){ranges[0].first=MTC_CRED_MIN_SERIAL+1;ranges[0].last=MTC_CRED_MIN_SERIAL;p->revoked=ranges;p->revoked_count=1;}
    if(mode==5){ranges[0].first=MTC_CRED_MIN_SERIAL;ranges[0].last=MTC_CRED_MIN_SERIAL+2;
        ranges[1].first=MTC_CRED_MIN_SERIAL+2;ranges[1].last=MTC_CRED_MAX_SERIAL;p->revoked=ranges;p->revoked_count=2;}
    if(mode==6){ranges[0].first=MTC_CRED_MIN_SERIAL+2;ranges[0].last=MTC_CRED_MAX_SERIAL;
        ranges[1].first=MTC_CRED_MIN_SERIAL;ranges[1].last=MTC_CRED_MIN_SERIAL+1;p->revoked=ranges;p->revoked_count=2;}
    if(mode==7){p->revoked=NULL;p->revoked_count=1;}
    if(mode==8){p->revoked=ranges;p->revoked_count=MTC_CRED_MAX_REVOKED_RANGES+1;}
    if(mode==10){ranges[0].first=0;ranges[0].last=MTC_CRED_MIN_SERIAL-1;
        ranges[1].first=MTC_CRED_MIN_SERIAL+1;ranges[1].last=MTC_CRED_MAX_SERIAL;p->revoked=ranges;p->revoked_count=2;}
}
int test_mtc_credential_run(void)
{
    MtcTrustPins pins;MtcCredentialPolicy policy,empty={NULL,0};size_t i;int status;
    const CredentialVector *v=&credential_vectors[0];
    mtc_cred_done=mtc_cred_passed=mtc_cred_checks=mtc_cred_failures=mtc_cred_first_failure=0;
    mtc_cred_failure_phase=mtc_cred_failure_vector=mtc_cred_failure_offset=0;
    mtc_cred_result=mtc_cred_expected=mtc_cred_actual=-999;mtc_cred_expected_checks=MTC_CRED_EXPECTED_CHECKS;
    memset(&good,0,sizeof(good));
    mtc_cred_auth_result=test_mtc_auth_run();
    mtc_cred_phase=1;mtc_cred_vector=mtc_cred_offset=0;
    memcpy(pins.root_sha256,cred_root_pin,32);memcpy(pins.authority_sha256,cred_config_pin,32);
    status=mtc_authority_authenticate(cred_root,sizeof(cred_root),cred_ca,sizeof(cred_ca),cred_config,sizeof(cred_config),
                                     &pins,MTC_CRED_TEST_EPOCH,&auth_workspace,&authority);
    check(status,0);check(authority.authenticated!=0,1);
    mtc_cred_phase=2;
    for(i=0;i<sizeof(credential_vectors)/sizeof(credential_vectors[0]);++i){
        v=&credential_vectors[i];mtc_cred_vector=(uint32_t)i;mtc_cred_offset=0;
        context=authority;result=good;make_policy(v->policy,&policy);
        if(v->context==1)context.authenticated=0;
        if(v->context==2)context.valid_until=MTC_CRED_TEST_EPOCH-1;
        if(v->context==3)context.authenticated=1;
        status=mtc_standalone_verify_credential(&context,v->cert,v->cert_len,(const char *)v->dns,v->dns_len,
            v->now,v->policy==9?NULL:&policy,&workspace,&result);
        check(status,v->expected);
        if(v->expected==0){
            check(result.verified,1);
            check(result.serial==v->serial&&result.index==(v->serial&UINT64_C(0xffffffffffff))&&
                  result.log_number==MTC_CRED_LOG&&result.signer_mask==3,1);
            check(result.peer_spki.len==v->spki_len&&result.peer_spki.data&&memcmp(result.peer_spki.data,v->spki,v->spki_len)==0,1);
            check(memcmp(result.subtree_root,v->root,32),0);
            check(result.matched_dns.len==v->matched_len&&result.matched_dns.data&&memcmp(result.matched_dns.data,v->matched,v->matched_len)==0,1);
            if(status==0)good=result;
        }else{
            check(result.verified,0);check(cleared(&result,sizeof(result)),1);
        }
    }
    mtc_cred_phase=3;mtc_cred_vector=0;v=&credential_vectors[0];
    for(i=0;i<v->cert_len;++i){
        mtc_cred_offset=(uint32_t)i;result=good;
        status=mtc_standalone_verify_credential(&authority,v->cert,i,(const char *)v->dns,v->dns_len,
                                               MTC_CRED_TEST_EPOCH,&empty,&workspace,&result);
        check(status!=0,1);check(cleared(&result,sizeof(result)),1);
    }
    mtc_cred_phase=4;mtc_cred_vector=mtc_cred_offset=0;result=good;
    check(mtc_standalone_verify_credential(NULL,v->cert,v->cert_len,(const char *)v->dns,v->dns_len,
        MTC_CRED_TEST_EPOCH,&empty,&workspace,&result),MTC_CRED_ERR_ARGUMENT);
    check(mtc_standalone_verify_credential(&authority,NULL,0,(const char *)v->dns,v->dns_len,
        MTC_CRED_TEST_EPOCH,&empty,&workspace,&result),MTC_CRED_ERR_ARGUMENT);
    check(mtc_standalone_verify_credential(&authority,v->cert,v->cert_len,NULL,0,
        MTC_CRED_TEST_EPOCH,&empty,&workspace,&result),MTC_CRED_ERR_ARGUMENT);
    check(mtc_standalone_verify_credential(&authority,v->cert,v->cert_len,(const char *)v->dns,v->dns_len,
        MTC_CRED_TEST_EPOCH,&empty,NULL,&result),MTC_CRED_ERR_ARGUMENT);
    check(mtc_standalone_verify_credential(&authority,v->cert,v->cert_len,(const char *)v->dns,v->dns_len,
        MTC_CRED_TEST_EPOCH,&empty,&workspace,NULL),MTC_CRED_ERR_ARGUMENT);
    check(mtc_standalone_verify_credential(&authority,v->cert,v->cert_len,(const char *)v->dns,v->dns_len,
        MTC_CRED_TEST_EPOCH,NULL,&workspace,&result),MTC_CRED_ERR_ARGUMENT);
    check(mtc_standalone_verify_credential(&authority,v->cert,MTC_CRED_MAX_CERT+1,(const char *)v->dns,v->dns_len,
        MTC_CRED_TEST_EPOCH,&empty,&workspace,&result),MTC_CRED_ERR_LIMIT);
    check(mtc_standalone_verify_credential(&authority,v->cert,v->cert_len,(const char *)v->dns,0,
        MTC_CRED_TEST_EPOCH,&empty,&workspace,&result),MTC_CRED_ERR_ARGUMENT);
    check(mtc_standalone_verify_credential(&authority,v->cert,v->cert_len,(const char *)v->dns,MTC_CRED_MAX_DNS+1,
        MTC_CRED_TEST_EPOCH,&empty,&workspace,&result),MTC_CRED_ERR_ARGUMENT);
    check(mtc_standalone_verify_credential(&authority,v->cert,0,(const char *)v->dns,v->dns_len,
        MTC_CRED_TEST_EPOCH,&empty,&workspace,&result),MTC_CRED_ERR_FORMAT);
    policy.revoked=NULL;policy.revoked_count=MTC_CRED_MAX_REVOKED_RANGES+1;
    check(mtc_standalone_verify_credential(&authority,v->cert,v->cert_len,(const char *)v->dns,v->dns_len,
        MTC_CRED_TEST_EPOCH,&policy,&workspace,&result),MTC_CRED_ERR_LIMIT);
    policy.revoked=NULL;policy.revoked_count=1;
    check(mtc_standalone_verify_credential(&authority,v->cert,v->cert_len,(const char *)v->dns,v->dns_len,
        MTC_CRED_TEST_EPOCH,&policy,&workspace,&result),MTC_CRED_ERR_POLICY);
    check(mtc_standalone_verify_credential(&authority,v->cert,v->cert_len,"",1,
        MTC_CRED_TEST_EPOCH,&empty,&workspace,&result),MTC_CRED_ERR_ARGUMENT);
    check(mtc_standalone_verify_credential(&authority,v->cert,v->cert_len,(const char *)v->dns,v->dns_len,
        UINT64_MAX,&empty,&workspace,&result),MTC_CRED_ERR_AUTHORITY);
    check(result.verified,0);check(cleared(&result,sizeof(result)),1);
    mtc_cred_passed=mtc_cred_auth_result==0&&mtc_cred_failures==0&&mtc_cred_checks==MTC_CRED_EXPECTED_CHECKS;
    mtc_cred_result=mtc_cred_passed?0:-14700;mtc_cred_done=1;return mtc_cred_result;
}
