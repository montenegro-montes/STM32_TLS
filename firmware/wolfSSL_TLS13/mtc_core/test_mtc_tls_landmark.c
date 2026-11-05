/* Offline landmark TLS adapter contract; no handshake or target I/O. */
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/internal.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include "mtc_tls_landmark.h"
#include "mtc_tls_port.h"
#include "test_mtc_tls_landmark.h"
#include "test_mtc_landmark_credential.h"
#include "mtc_tls_vectors.h"
#include "mtc_landmark_vectors.h"
#include "mtc_tls_landmark_vectors.h"
#include <string.h>
#define LANDMARK_TLS_CASES 12u
#define LANDMARK_TLS_CHECKS 238u
volatile uint32_t mtc_tl_done=0,mtc_tl_passed=0,mtc_tl_checks=0,mtc_tl_failures=0;
volatile uint32_t mtc_tl_case=0,mtc_tl_first_failure=0,mtc_tl_completed=0;
volatile uint32_t mtc_tl_expected_checks=LANDMARK_TLS_CHECKS;
volatile int mtc_tl_result=-999,mtc_tl_regression_result=-999;
volatile int mtc_tl_expected=-999,mtc_tl_actual=-999;
static MtcAuthWorkspace auth_work;
static MtcAuthority authority;
static MtcLandmarkProvision provision;
static MtcLandmarkStore store,changed_store;
static MtcTlsConfig config;
static MtcTlsStatus status;
static MtcCredentialPolicy policy={NULL,0};
static byte message[sizeof(tls_cv0_cert)+64],hello[4096],ee[64],point[65];
static uint64_t test_now;
static uint64_t offline_clock(void *argument){(void)argument;return test_now;}
static void check(int actual,int expected)
{
    ++mtc_tl_checks;
    if(actual!=expected){++mtc_tl_failures;if(!mtc_tl_first_failure){
        mtc_tl_first_failure=mtc_tl_checks;mtc_tl_expected=expected;mtc_tl_actual=actual;
    }}
}
static void put16(byte *p,word32 n){p[0]=(byte)(n>>8);p[1]=(byte)n;}
static void put24(byte *p,word32 n){p[0]=(byte)(n>>16);p[1]=(byte)(n>>8);p[2]=(byte)n;}
static unsigned get16(const byte *p){return ((unsigned)p[0]<<8)|p[1];}
static word32 certificate_message(const byte *cert,word32 length)
{
    byte *b=message+5;word32 size=length+13u;
    memset(message,0,sizeof(message));b[0]=0;put24(b+1,length+9u);put24(b+4,length);
    memcpy(b+7,cert,length);put16(b+7+length,4);
    put16(b+9+length,MTC_TLS_EXTENSION);put16(b+11+length,0);return size;
}
static word16 available_extension(const byte *id,size_t length)
{
    put16(ee,MTC_TLS_EXTENSION);put16(ee+2,(word32)length+3u);
    put16(ee+4,(word32)length+1u);ee[6]=(byte)length;
    memcpy(ee+7,id,length);return (word16)(length+7u);
}
static int group_offered(word32 length)
{
    word32 at=2;unsigned count=0;
    if(length<2||get16(hello)!=length-2)return 0;
    while(at<length){word32 n;
        if(length-at<4)return 0;n=get16(hello+at+2);
        if(n>length-at-4)return 0;
        if(get16(hello+at)==MTC_TLS_EXTENSION){
            if(n!=sizeof(lm_group_id)+3u||get16(hello+at+4)!=n-2u||
               hello[at+6]!=sizeof(lm_group_id)||
               memcmp(hello+at+7,lm_group_id,sizeof(lm_group_id)))return 0;
            ++count;
        }at+=n+4u;
    }return count==1;
}
int test_mtc_tls_landmark_run(void)
{
    WOLFSSL_CTX *ctx=NULL;WOLFSSL *ssl=NULL;MtcTrustPins pins;
    word32 i,size,written,index,body_size,point_len;word16 ee_size;
    int ret,initialized=0,negative,parse_ok,bind_ok;
    mtc_tl_done=mtc_tl_passed=mtc_tl_checks=mtc_tl_failures=0;
    mtc_tl_case=mtc_tl_first_failure=mtc_tl_completed=0;
    mtc_tl_expected_checks=LANDMARK_TLS_CHECKS;
    mtc_tl_result=mtc_tl_regression_result=mtc_tl_expected=mtc_tl_actual=-999;
    mtc_tl_regression_result=test_mtc_landmark_credential_run();
    check(mtc_tl_regression_result,0);if(mtc_tl_regression_result)goto cleanup;
    memcpy(pins.root_sha256,tls_cred_root_pin,32);
    memcpy(pins.authority_sha256,tls_cred_config_pin,32);
    ret=mtc_authority_authenticate(tls_cred_root,sizeof(tls_cred_root),
        tls_cred_ca,sizeof(tls_cred_ca),tls_cred_config,sizeof(tls_cred_config),
        &pins,MTC_TLS_TEST_EPOCH,&auth_work,&authority);
    check(ret,0);if(ret)goto cleanup;
    memset(&provision,0,sizeof(provision));
    memcpy(provision.ca_binary,authority.ca_binary,authority.ca_binary_len);
    provision.ca_binary_len=authority.ca_binary_len;provision.log_number=1;
    provision.retained_landmark=1;provision.valid_from=MTC_TLS_TEST_EPOCH;
    provision.valid_until=MTC_TLS_TEST_EPOCH+10000;
    memcpy(provision.mts1_sha256,lm_mts1_pin,32);
    ret=mtc_landmark_import(&authority,&provision,lm_mts1,sizeof(lm_mts1),
        MTC_TLS_TEST_EPOCH,&store);check(ret,0);if(ret)goto cleanup;
    ret=wolfSSL_Init();check(ret,WOLFSSL_SUCCESS);
    if(ret!=WOLFSSL_SUCCESS)goto cleanup;initialized=1;
    ctx=wolfSSL_CTX_new(wolfTLSv1_3_client_method());check(ctx!=NULL,1);
    if(!ctx)goto cleanup;wolfSSL_CTX_set_verify(ctx,WOLFSSL_VERIFY_PEER,NULL);
    ret=wolfSSL_CTX_set_cipher_list(ctx,"TLS13-AES128-GCM-SHA256");
    check(ret,WOLFSSL_SUCCESS);if(ret!=WOLFSSL_SUCCESS)goto cleanup;
    config.authority=&authority;config.policy=&policy;config.clock=offline_clock;
    config.clock_argument=NULL;
    for(i=0;i<LANDMARK_TLS_CASES;++i){
        mtc_tl_case=i;test_now=MTC_TLS_TEST_EPOCH;changed_store=store;
        config.expected_dns=i==6?"wrong.example.com":"server.mtc.example.com";
        config.expected_dns_len=strlen(config.expected_dns);negative=i!=0&&i!=11;
        ssl=wolfSSL_new(ctx);check(ssl!=NULL,1);if(!ssl)goto cleanup;
        if(i==10)changed_store.subtrees[0].root[0]^=1;
        ret=mtc_tls_bind_landmark(ssl,&config,&changed_store);
        bind_ok=ret==0;check(bind_ok,1);if(!bind_ok)goto cleanup;
        size=0;ret=TLSX_GetRequestSize(ssl,client_hello,&size);check(ret,0);
        if(ret||size>sizeof(hello))goto cleanup;
        memset(hello,0,sizeof(hello));written=0;
        ret=TLSX_WriteRequest(ssl,hello,client_hello,&written);check(ret,0);
        check(written==size,1);check(group_offered(written),1);
        ee_size=available_extension(lm_individual_id,sizeof(lm_individual_id));
        if(i==1)ee_size=available_extension(authority.ca_binary,authority.ca_binary_len);
        if(i==2)ee_size=available_extension(lm_group_id,sizeof(lm_group_id));
        if(i==3)ee[ee_size-1]^=1;
        if(i==4)ee_size=0;
        if(i==5){memcpy(ee+ee_size,ee,ee_size);ee_size=(word16)(ee_size*2u);}
        if(i==11){
            word32 old_list=get16(ee+4),extra=1u+authority.ca_binary_len;
            ee[6u+old_list]=(byte)authority.ca_binary_len;
            memcpy(ee+7u+old_list,authority.ca_binary,authority.ca_binary_len);
            put16(ee+4,old_list+extra);put16(ee+2,old_list+extra+2u);
            ee_size=(word16)(ee_size+extra);
        }
        body_size=certificate_message(i==9?tls_cv0_cert:tls_landmark_cert,
                                     i==9?sizeof(tls_cv0_cert):sizeof(tls_landmark_cert));
        if(i==7)message[5+7+sizeof(tls_landmark_cert)-1]^=1;
        if(i==8)message[5+body_size-1]=1;
        if(i==9)negative=1;
        if(i==10)negative=1;
        ret=TLSX_Parse(ssl,ee,ee_size,encrypted_extensions,NULL);
        parse_ok=i<1||i>5;check(ret==0,parse_ok);
        index=5;ret=mtc_tls_process_peer_certs(ssl,message,&index,body_size);
        check(ret==0,!negative);
        check(index==5u+(negative?0u:body_size),1);
        check(ssl->peerEccDsaKeyPresent!=0,!negative);
        check(ssl->options.havePeerCert!=0,!negative);
        check(ssl->options.peerAuthGood==0&&ssl->options.havePeerVerify==0,1);
        check(mtc_tls_status(ssl,&status),0);
        check(status.offered==1&&status.available==(unsigned)parse_ok,1);
        check(status.standalone_available==(unsigned)(i==1||i==11),1);
        check(status.credential_verified==(unsigned)!negative&&status.signer_mask==0,1);
        check((status.last_result==0)==!negative,1);
        if(!negative){
            point_len=sizeof(point);
            ret=ssl->peerEccDsaKey?wc_ecc_export_x963(ssl->peerEccDsaKey,point,&point_len):-1;
            check(ret==0&&point_len==65,1);
            check(ret==0&&memcmp(point,tls_cv0_spki+sizeof(tls_cv0_spki)-65,65)==0,1);
        }
        check(mtc_tls_unbind(ssl),0);check(mtc_tls_status(ssl,&status),MTC_TLS_ERR_STATE);
        wolfSSL_free(ssl);ssl=NULL;++mtc_tl_completed;
    }
cleanup:
    if(ssl){(void)mtc_tls_unbind(ssl);wolfSSL_free(ssl);}
    if(ctx)wolfSSL_CTX_free(ctx);
    if(initialized)(void)wolfSSL_Cleanup();
    mtc_tl_passed=mtc_tl_completed==LANDMARK_TLS_CASES&&mtc_tl_failures==0&&
                  mtc_tl_regression_result==0&&mtc_tl_checks==LANDMARK_TLS_CHECKS;
    mtc_tl_result=mtc_tl_passed?0:-15300;mtc_tl_done=1;return mtc_tl_result;
}
