/* Offline provisioned landmark membership. No TLS, host clock or board I/O. */
#include "test_mtc_landmark.h"
#include "test_mtc_tls.h"
#include "mtc_landmark.h"
#include "mtc_tls_vectors.h"
#include "mtc_landmark_vectors.h"
#include <string.h>
volatile uint32_t mtc_lm_done=0,mtc_lm_passed=0,mtc_lm_checks=0;
volatile uint32_t mtc_lm_expected_checks=MTC_LM_EXPECTED_CHECKS;
volatile uint32_t mtc_lm_failures=0,mtc_lm_first_failure=0,mtc_lm_phase=0,mtc_lm_case=0;
volatile uint32_t mtc_lm_failure_phase=0,mtc_lm_failure_case=0;
volatile int mtc_lm_result=-999,mtc_lm_expected=-999,mtc_lm_actual=-999;
volatile int mtc_lm_regression_result=-999,mtc_lm_auth_result=-999;
/* Explicit test BSS keeps the bounded mutation buffers off the target stack. */
static MtcAuthWorkspace auth_work;
static MtcAuthority authority,changed_authority;
static MtcLandmarkProvision provision,changed_provision;
static MtcLandmarkStore good,store;
static MtcLandmarkEvidence evidence;
static MtcProofView parsed;
static uint8_t entry[MTC_MERKLE_MAX_ENTRY_BYTES],bad_entry[MTC_MERKLE_MAX_ENTRY_BYTES+1];
static uint8_t wire[MTC_LANDMARK_MAX_MTS1+1],bad_proof[MTC_CODEC_MAX_PROOF];
static uint8_t id[MTC_LANDMARK_MAX_ID];
static void check(int actual,int expected)
{
    ++mtc_lm_checks;
    if(actual!=expected){++mtc_lm_failures;if(!mtc_lm_first_failure){
        mtc_lm_first_failure=mtc_lm_checks;mtc_lm_actual=actual;mtc_lm_expected=expected;
        mtc_lm_failure_phase=mtc_lm_phase;mtc_lm_failure_case=mtc_lm_case;
    }}
}
static int cleared(const void *data,size_t length)
{
    const uint8_t *p=(const uint8_t*)data;size_t i;
    for(i=0;i<length;++i)if(p[i])return 0;
    return 1;
}
static int membership(const MtcAuthority *a,const MtcLandmarkStore *s,
    const uint8_t *selected,size_t selected_len,uint64_t index,
    const uint8_t *leaf_entry,size_t entry_len,const uint8_t *proof,size_t proof_len,uint64_t now)
{
    memset(&evidence,0xa5,sizeof(evidence));
    return mtc_landmark_verify_entry(a,s,selected,selected_len,index,leaf_entry,entry_len,proof,proof_len,now,&evidence);
}
int test_mtc_landmark_run(void)
{
    MtcTrustPins pins;size_t i,n,entry_len=0;int ret,expected;uint64_t now;
    mtc_lm_done=mtc_lm_passed=mtc_lm_checks=mtc_lm_failures=mtc_lm_first_failure=0;
    mtc_lm_phase=mtc_lm_case=mtc_lm_failure_phase=mtc_lm_failure_case=0;
    mtc_lm_result=mtc_lm_expected=mtc_lm_actual=-999;
    mtc_lm_regression_result=mtc_lm_auth_result=-999;
    mtc_lm_expected_checks=MTC_LM_EXPECTED_CHECKS;
    mtc_lm_regression_result=test_mtc_tls_run();check(mtc_lm_regression_result,0);
    if(mtc_lm_regression_result)goto done;
    mtc_lm_phase=1;
    memcpy(pins.root_sha256,tls_cred_root_pin,32);memcpy(pins.authority_sha256,tls_cred_config_pin,32);
    mtc_lm_auth_result=mtc_authority_authenticate(tls_cred_root,sizeof(tls_cred_root),
        tls_cred_ca,sizeof(tls_cred_ca),tls_cred_config,sizeof(tls_cred_config),
        &pins,MTC_TLS_TEST_EPOCH,&auth_work,&authority);
    check(mtc_lm_auth_result,0);if(mtc_lm_auth_result)goto done;
    memset(&provision,0,sizeof(provision));
    memcpy(provision.ca_binary,authority.ca_binary,authority.ca_binary_len);
    provision.ca_binary_len=authority.ca_binary_len;provision.log_number=1;
    provision.retained_landmark=1;provision.valid_from=MTC_TLS_TEST_EPOCH;
    provision.valid_until=MTC_TLS_TEST_EPOCH+10000;memcpy(provision.mts1_sha256,lm_mts1_pin,32);
    ret=mtc_landmark_import(&authority,&provision,lm_mts1,sizeof(lm_mts1),MTC_TLS_TEST_EPOCH,&good);
    check(ret,0);check(good.provisioned!=0,1);check(good.count==1,1);
    check(memcmp(good.subtrees[0].root,lm_expected_root,32)==0,1);
    if(ret)goto done;
    ret=mtc_landmark_anchor_id(&good,1,MTC_TLS_TEST_EPOCH,id,sizeof(id),&n);check(ret,0);
    check(n==sizeof(lm_individual_id)&&memcmp(id,lm_individual_id,n)==0,1);
    ret=mtc_landmark_anchor_id(&good,2,MTC_TLS_TEST_EPOCH,id,sizeof(id),&n);check(ret,0);
    check(n==sizeof(lm_group_id)&&memcmp(id,lm_group_id,n)==0,1);
    ret=mtc_proof_parse(lm_proof,sizeof(lm_proof),&parsed);check(ret,0);if(ret)goto done;
    ret=mtc_log_entry_from_tbs(lm_tbs,sizeof(lm_tbs),parsed.extensions.data,parsed.extensions.len,
        entry,sizeof(entry),&entry_len);check(ret,0);if(ret)goto done;
    ret=membership(&authority,&good,lm_individual_id,sizeof(lm_individual_id),0,
        entry,entry_len,lm_proof,sizeof(lm_proof),MTC_TLS_TEST_EPOCH);
    check(ret,0);check(evidence.verified,1);check(memcmp(evidence.root,lm_expected_root,32)==0,1);
    check(evidence.start==0&&evidence.end==8&&evidence.index==0,1);
    mtc_lm_phase=2;
    for(i=0;i<22;++i){
        const MtcAuthority *a=&authority;const MtcLandmarkProvision *p=&changed_provision;
        const uint8_t *input=wire;size_t length=sizeof(lm_mts1);
        mtc_lm_case=(uint32_t)i;changed_provision=provision;changed_authority=authority;
        memcpy(wire,lm_mts1,sizeof(lm_mts1));now=MTC_TLS_TEST_EPOCH;
        expected=MTC_LANDMARK_ERR_FORMAT;
        switch(i){
        case 0:a=NULL;expected=MTC_LANDMARK_ERR_ARGUMENT;break;
        case 1:p=NULL;expected=MTC_LANDMARK_ERR_ARGUMENT;break;
        case 2:input=NULL;expected=MTC_LANDMARK_ERR_ARGUMENT;break;
        case 3:length=MTC_LANDMARK_MAX_MTS1+1;expected=MTC_LANDMARK_ERR_LIMIT;break;
        case 4:wire[0]^=1;break;
        case 5:wire[5]=0;expected=MTC_LANDMARK_ERR_LIMIT;break;
        case 6:wire[5]=MTC_LANDMARK_MAX_SUBTREES+1;expected=MTC_LANDMARK_ERR_LIMIT;break;
        case 7:--length;break;
        case 8:wire[length++]=0;break;
        case 9:wire[7]=2;expected=MTC_LANDMARK_ERR_SCOPE;break;
        case 10:wire[13]=1;break;
        case 11:memset(wire+14,0,6);break;
        case 12:changed_provision.mts1_sha256[0]^=1;expected=MTC_LANDMARK_ERR_PIN;break;
        case 13:changed_provision.ca_binary[0]^=1;expected=MTC_LANDMARK_ERR_SCOPE;break;
        case 14:changed_provision.log_number=2;expected=MTC_LANDMARK_ERR_SCOPE;break;
        case 15:changed_provision.retained_landmark=0;expected=MTC_LANDMARK_ERR_SCOPE;break;
        case 16:changed_provision.retained_landmark=MTC_MERKLE_UINT48_LIMIT;expected=MTC_LANDMARK_ERR_SCOPE;break;
        case 17:--now;expected=MTC_LANDMARK_ERR_DATE;break;
        case 18:now+=10001;expected=MTC_LANDMARK_ERR_DATE;break;
        case 19:changed_authority.authenticated=1;a=&changed_authority;expected=MTC_LANDMARK_ERR_SCOPE;break;
        case 20:wire[5]=2;memcpy(wire+length,wire+6,46);length+=46;break;
        case 21:changed_provision.valid_from=changed_provision.valid_until+1;expected=MTC_LANDMARK_ERR_DATE;break;
        }
        memset(&store,0xa5,sizeof(store));
        ret=mtc_landmark_import(a,p,input,length,now,&store);
        check(ret,expected);check(cleared(&store,sizeof(store)),1);
    }
    mtc_lm_phase=3;
    for(i=0;i<18;++i){
        const MtcAuthority *a=&authority;const MtcLandmarkStore *s=&store;
        const uint8_t *selected=lm_individual_id,*e=entry,*p=lm_proof;
        size_t id_len=sizeof(lm_individual_id),elen=entry_len,plen=sizeof(lm_proof);uint64_t index=0;
        mtc_lm_case=(uint32_t)i;store=good;changed_authority=authority;now=MTC_TLS_TEST_EPOCH;
        expected=MTC_LANDMARK_ERR_ARGUMENT;
        switch(i){
        case 0:a=NULL;break;
        case 1:s=NULL;break;
        case 2:selected=NULL;break;
        case 3:e=NULL;break;
        case 4:p=NULL;break;
        case 5:store.provisioned=1;expected=MTC_LANDMARK_ERR_STATE;break;
        case 6:--now;expected=MTC_LANDMARK_ERR_DATE;break;
        case 7:now+=10001;expected=MTC_LANDMARK_ERR_DATE;break;
        case 8:changed_authority.authenticated=1;a=&changed_authority;expected=MTC_LANDMARK_ERR_SCOPE;break;
        case 9:changed_authority.log_number=2;a=&changed_authority;expected=MTC_LANDMARK_ERR_SCOPE;break;
        case 10:memcpy(id,lm_individual_id,id_len);id[id_len-1]^=1;selected=id;expected=MTC_LANDMARK_ERR_SELECTION;break;
        case 11:selected=lm_group_id;id_len=sizeof(lm_group_id);expected=MTC_LANDMARK_ERR_SELECTION;break;
        case 12:index=16;expected=MTC_LANDMARK_ERR_SCOPE;break;
        case 13:memcpy(bad_proof,lm_proof,plen);bad_proof[16]^=1;p=bad_proof;expected=MTC_LANDMARK_ERR_PROOF;break;
        case 14:memcpy(bad_proof,lm_proof,plen);bad_proof[13]=4;p=bad_proof;expected=MTC_LANDMARK_ERR_SCOPE;break;
        case 15:p=lm_signed_proof;plen=sizeof(lm_signed_proof);expected=MTC_LANDMARK_ERR_PROFILE;break;
        case 16:memcpy(bad_entry,entry,elen);bad_entry[elen++]=0;e=bad_entry;expected=MTC_LANDMARK_ERR_FORMAT;break;
        case 17:store.subtrees[0].root[0]^=1;expected=MTC_LANDMARK_ERR_PROOF;break;
        }
        ret=membership(a,s,selected,id_len,index,e,elen,p,plen,now);
        check(ret,expected);check(cleared(&evidence,sizeof(evidence)),1);
    }
    mtc_lm_phase=4;
    for(i=0;i<sizeof(lm_mts1);++i){
        mtc_lm_case=(uint32_t)i;memset(&store,0xa5,sizeof(store));
        ret=mtc_landmark_import(&authority,&provision,lm_mts1,i,MTC_TLS_TEST_EPOCH,&store);
        check(ret!=0,1);check(cleared(&store,sizeof(store)),1);
    }
    mtc_lm_phase=5;
    for(i=0;i<sizeof(lm_proof);++i){
        mtc_lm_case=(uint32_t)i;
        ret=membership(&authority,&good,lm_individual_id,sizeof(lm_individual_id),0,
            entry,entry_len,lm_proof,i,MTC_TLS_TEST_EPOCH);
        check(ret!=0,1);check(cleared(&evidence,sizeof(evidence)),1);
    }
    mtc_lm_phase=6;
    for(i=1;i<=2;++i){
        mtc_lm_case=(uint32_t)i;memset(id,0xa5,sizeof(id));n=999;
        ret=mtc_landmark_anchor_id(&good,(unsigned)i,MTC_TLS_TEST_EPOCH,id,0,&n);
        check(ret,MTC_LANDMARK_ERR_LIMIT);check(n==0,1);check(id[0]==0xa5,1);
    }
    store=good;changed_provision=provision;changed_provision.mts1_sha256[0]^=1;
    ret=mtc_landmark_import(&authority,&changed_provision,lm_mts1,sizeof(lm_mts1),MTC_TLS_TEST_EPOCH,&store);
    check(ret,MTC_LANDMARK_ERR_PIN);check(cleared(&store,sizeof(store)),1);
    ret=membership(&authority,&store,lm_individual_id,sizeof(lm_individual_id),0,
        entry,entry_len,lm_proof,sizeof(lm_proof),MTC_TLS_TEST_EPOCH);
    check(ret,MTC_LANDMARK_ERR_STATE);check(cleared(&evidence,sizeof(evidence)),1);
done:
    mtc_lm_passed=mtc_lm_failures==0&&mtc_lm_checks==MTC_LM_EXPECTED_CHECKS&&mtc_lm_regression_result==0;
    mtc_lm_result=mtc_lm_passed?0:-15300;mtc_lm_done=1;return mtc_lm_result;
}
