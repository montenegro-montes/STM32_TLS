#include "test_mtc_auth.h"
#include "mtc_auth.h"
#include "test_mtc_codec.h"
#include "mtc_auth_vectors.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <string.h>
volatile uint32_t mtc_auth_done=0,mtc_auth_passed=0,mtc_auth_checks=0,mtc_auth_expected_checks=MTC_AUTH_EXPECTED_CHECKS;
volatile uint32_t mtc_auth_failures=0,mtc_auth_first_failure=0;
volatile uint32_t mtc_auth_phase=0,mtc_auth_vector=0,mtc_auth_failure_phase=0,mtc_auth_failure_vector=0;
volatile int mtc_auth_result=-999,mtc_auth_expected=-999,mtc_auth_actual=-999,mtc_auth_codec_result=-999;
volatile uint64_t mtc_auth_test_epoch=MTC_AUTH_TEST_EPOCH;
static MtcAuthWorkspace workspace;
static MtcAuthority authority,changed;
static uint8_t entry[MTC_MERKLE_MAX_ENTRY_BYTES];
static void check(int actual,int expected)
{
    ++mtc_auth_checks;
    if(actual!=expected){++mtc_auth_failures;if(!mtc_auth_first_failure){
        mtc_auth_first_failure=mtc_auth_checks;mtc_auth_expected=expected;mtc_auth_actual=actual;
        mtc_auth_failure_phase=mtc_auth_phase;mtc_auth_failure_vector=mtc_auth_vector;
    }}
}
static int digest(const uint8_t *data,size_t len,uint8_t output[32])
{
    wc_Sha256 sha;int r=wc_InitSha256(&sha);if(r)return r;
    r=wc_Sha256Update(&sha,data,(word32)len);if(!r)r=wc_Sha256Final(&sha,output);wc_Sha256Free(&sha);return r;
}
static void pins(MtcTrustPins *p)
{memcpy(p->root_sha256,auth_root_pin,32);memcpy(p->authority_sha256,auth_config_pin,32);}
static int load(const uint8_t *root,size_t rlen,const uint8_t *ca,size_t clen,
                 const uint8_t *cfg,size_t n,const MtcTrustPins *p,uint64_t now,MtcAuthority *a)
{return mtc_authority_authenticate(root,rlen,ca,clen,cfg,n,p,now,&workspace,a);}
int test_mtc_auth_run(void)
{
    MtcTrustPins trusted;size_t i,written=0;int r;unsigned mask=0;
    MtcProofView proof;uint8_t leaf[32],calculated[32];
    mtc_auth_done=mtc_auth_passed=mtc_auth_checks=mtc_auth_failures=mtc_auth_first_failure=0;
    mtc_auth_failure_phase=mtc_auth_failure_vector=0;
    mtc_auth_result=mtc_auth_expected=mtc_auth_actual=-999;
    mtc_auth_expected_checks=MTC_AUTH_EXPECTED_CHECKS;mtc_auth_test_epoch=MTC_AUTH_TEST_EPOCH;
    mtc_auth_codec_result=test_mtc_codec_run();
    mtc_auth_phase=1;mtc_auth_vector=0;pins(&trusted);
    r=load(auth_root,sizeof(auth_root),auth_ca,sizeof(auth_ca),auth_config,sizeof(auth_config),&trusted,MTC_AUTH_TEST_EPOCH,&authority);
    check(r,0);check(authority.authenticated!=0,1);
    check(authority.log_number==MTC_AUTH_TEST_LOG&&authority.min_serial==MTC_AUTH_TEST_MIN&&authority.max_serial==MTC_AUTH_TEST_MAX,1);
    mtc_auth_phase=2;
    for(i=0;i<sizeof(bad_authorities)/sizeof(bad_authorities[0]);++i){
        const BadAuthorityVector *v=&bad_authorities[i];
        const uint8_t *root=auth_root,*ca=auth_ca,*cfg=auth_config;
        size_t rlen=sizeof(auth_root),clen=sizeof(auth_ca),n=sizeof(auth_config);
        mtc_auth_vector=(uint32_t)i;pins(&trusted);r=0;
        if(v->kind==0){ca=v->data;clen=v->len;}
        else if(v->kind==1){root=v->data;rlen=v->len;if(v->repin)r=digest(root,rlen,trusted.root_sha256);}
        else if(v->kind==2){cfg=v->data;n=v->len;if(v->repin)r=digest(cfg,n,trusted.authority_sha256);}
        else if(v->kind==3){memcpy(trusted.root_sha256,v->data,32);memcpy(trusted.authority_sha256,v->data+32,32);}
        /* Seed a prior valid context: every failed load must invalidate it. */
        changed=authority;
        if(!r)r=load(root,rlen,ca,clen,cfg,n,&trusted,v->now,&changed);
        check(r!=0,1);check(changed.authenticated==0,1);
    }
    pins(&trusted);
    check(load(auth_root,sizeof(auth_root),auth_ca,sizeof(auth_ca),auth_config,sizeof(auth_config),&trusted,MTC_AUTH_TEST_EPOCH,&authority),0);
    mtc_auth_phase=3;
    for(i=0;i<sizeof(auth_proofs)/sizeof(auth_proofs[0]);++i){
        const AuthProofVector *v=&auth_proofs[i];mtc_auth_vector=(uint32_t)i;changed=authority;
        if(v->context==1)++changed.log_number;
        if(v->context==2)changed.ca_id[strlen(changed.ca_id)-1]^=1;
        mask=99;r=mtc_auth_verify_subtree(&changed,v->proof,v->len,v->root,v->now,&mask);
        if(v->accepted)check(r,0);else check(r!=0,1);
        check(mask,v->accepted?3:0);
    }
    mtc_auth_phase=4;mtc_auth_vector=0;
    r=mtc_proof_parse(auth_proof,sizeof(auth_proof),&proof);
    if(!r)r=mtc_log_entry_from_tbs(auth_tbs,sizeof(auth_tbs),proof.extensions.data,proof.extensions.len,
                                  entry,sizeof(entry),&written);
    if(!r)r=mtc_merkle_leaf_hash(entry,written,leaf);
    if(!r)r=mtc_merkle_evaluate(leaf,0,proof.start,proof.end,proof.inclusion.data,proof.inclusion.len,calculated);
    check(r,0);check(r==0&&memcmp(calculated,auth_subtree,32)==0&&memcmp(leaf,auth_leaf,32)==0,1);
    if(!r)r=mtc_auth_verify_subtree(&authority,auth_proof,sizeof(auth_proof),calculated,MTC_AUTH_TEST_EPOCH,&mask);
    check(r==0&&mask==3,1);
    mtc_auth_phase=5;mtc_auth_vector=0;pins(&trusted);
    check(load(NULL,0,auth_ca,sizeof(auth_ca),auth_config,sizeof(auth_config),&trusted,MTC_AUTH_TEST_EPOCH,&changed),MTC_AUTH_ERR_ARGUMENT);
    check(load(auth_root,sizeof(auth_root),auth_ca,sizeof(auth_ca),auth_config,sizeof(auth_config),NULL,MTC_AUTH_TEST_EPOCH,&changed),MTC_AUTH_ERR_ARGUMENT);
    check(mtc_authority_authenticate(auth_root,sizeof(auth_root),auth_ca,sizeof(auth_ca),auth_config,sizeof(auth_config),
                                     &trusted,MTC_AUTH_TEST_EPOCH,NULL,&changed),MTC_AUTH_ERR_ARGUMENT);
    check(load(auth_root,sizeof(auth_root),auth_ca,sizeof(auth_ca),auth_config,sizeof(auth_config),&trusted,MTC_AUTH_TEST_EPOCH,NULL),MTC_AUTH_ERR_ARGUMENT);
    check(load(auth_root,MTC_AUTH_MAX_CERT+1,auth_ca,sizeof(auth_ca),auth_config,sizeof(auth_config),&trusted,MTC_AUTH_TEST_EPOCH,&changed),MTC_AUTH_ERR_LIMIT);
    check(load(auth_root,sizeof(auth_root),auth_ca,sizeof(auth_ca),auth_config,MTC_AUTH_MAX_CONFIG+1,&trusted,MTC_AUTH_TEST_EPOCH,&changed),MTC_AUTH_ERR_LIMIT);
    check(mtc_auth_verify_subtree(NULL,auth_proof,sizeof(auth_proof),auth_subtree,MTC_AUTH_TEST_EPOCH,&mask),MTC_AUTH_ERR_ARGUMENT);
    check(mtc_auth_verify_subtree(&authority,auth_proof,sizeof(auth_proof),auth_subtree,MTC_AUTH_TEST_EPOCH,NULL),MTC_AUTH_ERR_ARGUMENT);
    memset(&changed,0,sizeof(changed));
    check(mtc_auth_verify_subtree(&changed,auth_proof,sizeof(auth_proof),auth_subtree,MTC_AUTH_TEST_EPOCH,&mask),MTC_AUTH_ERR_POLICY);
    check(mtc_auth_verify_subtree(&authority,auth_proof,sizeof(auth_proof),auth_subtree,MTC_AUTH_AFTER_EPOCH,&mask),MTC_AUTH_ERR_DATE);
    check(mtc_auth_verify_subtree(&authority,NULL,0,auth_subtree,MTC_AUTH_TEST_EPOCH,&mask),MTC_AUTH_ERR_ARGUMENT);
    check(mask,0);
    mtc_auth_passed=mtc_auth_codec_result==0&&mtc_auth_failures==0&&mtc_auth_checks==MTC_AUTH_EXPECTED_CHECKS;
    mtc_auth_result=mtc_auth_passed?0:-14500;mtc_auth_done=1;return mtc_auth_result;
}
