/* Offline full landmark credential tests; no UART, socket, TLS or metrics. */
#include "test_mtc_landmark_credential.h"
#include "test_mtc_landmark.h"
#include "mtc_landmark_credential.h"
#include "mtc_tls_vectors.h"
#include "mtc_landmark_vectors.h"
#include "mtc_landmark_credential_vectors.h"
#include <string.h>
volatile uint32_t mtc_lc_done=0,mtc_lc_passed=0,mtc_lc_checks=0;
volatile uint32_t mtc_lc_expected_checks=MTC_LC_EXPECTED_CHECKS;
volatile uint32_t mtc_lc_failures=0,mtc_lc_first_failure=0,mtc_lc_phase=0,mtc_lc_vector=0;
volatile uint32_t mtc_lc_failure_phase=0,mtc_lc_failure_vector=0;
volatile int mtc_lc_result=-999,mtc_lc_expected=-999,mtc_lc_actual=-999;
volatile int mtc_lc_regression_result=-999,mtc_lc_auth_result=-999;
static MtcAuthority authority,context;
static MtcAuthWorkspace auth_workspace;
static MtcCredentialWorkspace workspace;
static MtcLandmarkProvision provision;
static MtcLandmarkStore store,baseline;
static MtcVerifiedCredential result,known_good;
static MtcRevokedSerialRange revoked[2];
static uint8_t selected[MTC_LANDMARK_MAX_ID];
static void check(int actual,int expected)
{
    ++mtc_lc_checks;
    if(actual!=expected){++mtc_lc_failures;if(!mtc_lc_first_failure){
        mtc_lc_first_failure=mtc_lc_checks;mtc_lc_actual=actual;mtc_lc_expected=expected;
        mtc_lc_failure_phase=mtc_lc_phase;mtc_lc_failure_vector=mtc_lc_vector;
    }}
}
static int cleared(const void *data,size_t length)
{
    const uint8_t *p=(const uint8_t*)data;size_t i;
    for(i=0;i<length;++i)if(p[i])return 0;
    return 1;
}
static void make_policy(unsigned mode,MtcCredentialPolicy *policy)
{
    uint64_t first=authority.min_serial,last=authority.max_serial;
    policy->revoked=NULL;policy->revoked_count=0;
    if(mode==1){revoked[0].first=revoked[0].last=first;policy->revoked=revoked;policy->revoked_count=1;}
    if(mode==2){revoked[0].first=revoked[0].last=last+1;policy->revoked=revoked;policy->revoked_count=1;}
    if(mode==3){revoked[0].first=first;revoked[0].last=last;policy->revoked=revoked;policy->revoked_count=1;}
    if(mode==4){revoked[0].first=first+1;revoked[0].last=first;policy->revoked=revoked;policy->revoked_count=1;}
    if(mode==5){revoked[0].first=first;revoked[0].last=first+2;
        revoked[1].first=first+2;revoked[1].last=first+3;policy->revoked=revoked;policy->revoked_count=2;}
    if(mode==6){revoked[0].first=first+2;revoked[0].last=first+3;
        revoked[1].first=first;revoked[1].last=first+1;policy->revoked=revoked;policy->revoked_count=2;}
    if(mode==7){policy->revoked=NULL;policy->revoked_count=1;}
    if(mode==8){policy->revoked=revoked;policy->revoked_count=MTC_CRED_MAX_REVOKED_RANGES+1;}
    if(mode==10){revoked[0].first=0;revoked[0].last=first-1;
        revoked[1].first=first+1;revoked[1].last=last;policy->revoked=revoked;policy->revoked_count=2;}
}
static int import_root(const LcRootFixture *fixture)
{
    memset(&provision,0,sizeof(provision));
    memcpy(provision.ca_binary,authority.ca_binary,authority.ca_binary_len);
    provision.ca_binary_len=authority.ca_binary_len;provision.log_number=1;
    provision.retained_landmark=1;provision.valid_from=MTC_LC_TEST_EPOCH-10000;
    provision.valid_until=MTC_LC_TEST_EPOCH+10000;memcpy(provision.mts1_sha256,fixture->pin,32);
    return mtc_landmark_import(&authority,&provision,fixture->wire,fixture->length,MTC_LC_TEST_EPOCH,&store);
}
int test_mtc_landmark_credential_run(void)
{
    MtcTrustPins pins;MtcCredentialPolicy policy,empty={NULL,0};size_t i;int ret,expected;
    const LcVector *base=&lc_vectors[0];
    mtc_lc_done=mtc_lc_passed=mtc_lc_checks=mtc_lc_failures=mtc_lc_first_failure=0;
    mtc_lc_phase=mtc_lc_vector=mtc_lc_failure_phase=mtc_lc_failure_vector=0;
    mtc_lc_result=mtc_lc_expected=mtc_lc_actual=mtc_lc_regression_result=mtc_lc_auth_result=-999;
    mtc_lc_expected_checks=MTC_LC_EXPECTED_CHECKS;
    memset(&known_good,0,sizeof(known_good));memset(&baseline,0,sizeof(baseline));
    mtc_lc_regression_result=test_mtc_landmark_run();check(mtc_lc_regression_result,0);
    if(mtc_lc_regression_result)goto done;
    mtc_lc_phase=1;
    memcpy(pins.root_sha256,tls_cred_root_pin,32);memcpy(pins.authority_sha256,tls_cred_config_pin,32);
    mtc_lc_auth_result=mtc_authority_authenticate(tls_cred_root,sizeof(tls_cred_root),
        tls_cred_ca,sizeof(tls_cred_ca),tls_cred_config,sizeof(tls_cred_config),
        &pins,MTC_LC_TEST_EPOCH,&auth_workspace,&authority);
    check(mtc_lc_auth_result,0);if(mtc_lc_auth_result)goto done;
    mtc_lc_phase=2;
    for(i=0;i<sizeof(lc_vectors)/sizeof(lc_vectors[0]);++i){
        const LcVector *v=&lc_vectors[i];const LcRootFixture *fixture=&lc_roots[v->fixture];
        mtc_lc_vector=(uint32_t)i;ret=import_root(fixture);check(ret,0);if(ret)goto done;
        context=authority;make_policy(v->policy,&policy);
        if(v->context==1)context.authenticated=0;
        if(v->context==2)context.valid_until=MTC_LC_TEST_EPOCH-1;
        if(v->context==3)context.authenticated=1;
        memset(&result,0xa5,sizeof(result));
        ret=mtc_landmark_verify_credential(&context,&store,lm_individual_id,sizeof(lm_individual_id),
            v->cert,v->cert_len,(const char*)v->dns,v->dns_len,v->now,
            v->policy==9?NULL:&policy,&workspace,&result);
        check(ret,v->expected);
        if(v->expected==0){
            check(result.verified,1);
            check(result.peer_spki.data&&result.peer_spki.len==v->spki_len&&
                memcmp(result.peer_spki.data,v->spki,v->spki_len)==0,1);
            check(memcmp(result.subtree_root,fixture->root,32)==0,1);
            check(result.serial==v->serial&&result.index==(v->serial&UINT64_C(0xffffffffffff))&&
                result.log_number==1&&result.signer_mask==0,1);
            check(result.matched_dns.data&&result.matched_dns.len==v->matched_len&&
                memcmp(result.matched_dns.data,v->matched,v->matched_len)==0,1);
            if(i==0&&ret==0){known_good=result;baseline=store;}
        }else check(cleared(&result,sizeof(result)),1);
    }
    mtc_lc_phase=3;
    for(i=0;i<base->cert_len;++i){
        mtc_lc_vector=(uint32_t)i;result=known_good;
        ret=mtc_landmark_verify_credential(&authority,&baseline,lm_individual_id,sizeof(lm_individual_id),
            base->cert,i,(const char*)base->dns,base->dns_len,MTC_LC_TEST_EPOCH,&empty,&workspace,&result);
        check(ret!=0,1);check(cleared(&result,sizeof(result)),1);
    }
    mtc_lc_phase=4;
    for(i=0;i<8;++i){
        const MtcAuthority *a=&authority;const MtcLandmarkStore *s=&baseline;
        const uint8_t *id=lm_individual_id,*cert=base->cert;const char *dns=(const char*)base->dns;
        const MtcCredentialPolicy *p=&empty;MtcCredentialWorkspace *w=&workspace;MtcVerifiedCredential *out=&result;
        mtc_lc_vector=(uint32_t)i;result=known_good;
        switch(i){case 0:a=NULL;break;case 1:s=NULL;break;case 2:id=NULL;break;
        case 3:cert=NULL;break;case 4:dns=NULL;break;case 5:p=NULL;break;
        case 6:w=NULL;break;case 7:out=NULL;break;}
        ret=mtc_landmark_verify_credential(a,s,id,sizeof(lm_individual_id),cert,base->cert_len,
            dns,base->dns_len,MTC_LC_TEST_EPOCH,p,w,out);
        check(ret,MTC_CRED_ERR_ARGUMENT);if(out)check(cleared(out,sizeof(*out)),1);
    }
    mtc_lc_phase=5;
    for(i=0;i<9;++i){
        const uint8_t *id=selected,*cert=base->cert;size_t id_len=sizeof(lm_individual_id),cert_len=base->cert_len;
        store=baseline;memcpy(selected,lm_individual_id,id_len);result=known_good;
        mtc_lc_vector=(uint32_t)i;expected=MTC_LANDMARK_ERR_SCOPE;
        switch(i){
        case 0:store.provisioned=1;expected=MTC_LANDMARK_ERR_STATE;break;
        case 1:store.valid_until=MTC_LC_TEST_EPOCH-1;expected=MTC_LANDMARK_ERR_DATE;break;
        case 2:store.ca_binary[0]^=1;break;
        case 3:store.log_number=2;break;
        case 4:selected[id_len-1]^=1;expected=MTC_LANDMARK_ERR_SELECTION;break;
        case 5:id=lm_group_id;id_len=sizeof(lm_group_id);expected=MTC_LANDMARK_ERR_SELECTION;break;
        case 6:--id_len;expected=MTC_LANDMARK_ERR_SELECTION;break;
        case 7:store.subtrees[0].root[0]^=1;expected=MTC_LANDMARK_ERR_PROOF;break;
        case 8:cert=tls_cv0_cert;cert_len=sizeof(tls_cv0_cert);expected=MTC_LANDMARK_ERR_PROFILE;break;
        }
        ret=mtc_landmark_verify_credential(&authority,&store,id,id_len,cert,cert_len,
            (const char*)base->dns,base->dns_len,MTC_LC_TEST_EPOCH,&empty,&workspace,&result);
        check(ret,expected);check(cleared(&result,sizeof(result)),1);
    }
done:
    mtc_lc_passed=mtc_lc_failures==0&&mtc_lc_checks==MTC_LC_EXPECTED_CHECKS&&mtc_lc_regression_result==0;
    mtc_lc_result=mtc_lc_passed?0:-15500;mtc_lc_done=1;return mtc_lc_result;
}
