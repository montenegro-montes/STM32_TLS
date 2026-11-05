/* local adapter contract test, not a TLS handshake.
 * No socket, UART, Docker, private key, CertificateVerify or Finished is used. */
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/internal.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include "mtc_tls.h"
#include "mtc_tls_port.h"
#include "test_mtc_tls.h"
#include "test_mtc_credential.h"
#include "mtc_tls_vectors.h"
#include <string.h>
#define ADAPTER_CASES 20u
#define ADAPTER_CHECKS 334u
volatile uint32_t mtc_tls_done=0,mtc_tls_passed=0,mtc_tls_checks=0,mtc_tls_failures=0;
volatile uint32_t mtc_tls_expected_checks=ADAPTER_CHECKS,mtc_tls_case=0;
volatile uint32_t mtc_tls_first_failure=0,mtc_tls_failure_case=0;
volatile int mtc_tls_result=-999,mtc_tls_expected=-999,mtc_tls_actual=-999,mtc_tls_credential_result=-999;
static MtcAuthWorkspace auth_workspace;
static MtcAuthority authority;
static MtcCredentialPolicy policy={NULL,0};
static MtcTlsConfig config;
static MtcTlsStatus status;
static byte message[sizeof(tls_cv0_cert)+64],hello[4096],ee[160],point[65];
static uint64_t test_now;
static uint64_t offline_clock(void *argument){(void)argument;return test_now;}
static void check(int actual,int expected)
{
    ++mtc_tls_checks;
    if(actual!=expected){++mtc_tls_failures;if(!mtc_tls_first_failure){
        mtc_tls_first_failure=mtc_tls_checks;mtc_tls_failure_case=mtc_tls_case;
        mtc_tls_actual=actual;mtc_tls_expected=expected;
    }}
}
static void put16(byte *p,word32 n){p[0]=(byte)(n>>8);p[1]=(byte)n;}
static void put24(byte *p,word32 n){p[0]=(byte)(n>>16);p[1]=(byte)(n>>8);p[2]=(byte)n;}
static unsigned get16(const byte *p){return ((unsigned)p[0]<<8)|p[1];}
static word32 certificate_message(void)
{
    byte *b=message+5;word32 n=(word32)sizeof(tls_cv0_cert);
    memset(message,0,sizeof(message));b[0]=0;put24(b+1,n+9u);put24(b+4,n);
    memcpy(b+7,tls_cv0_cert,n);put16(b+7+n,4);put16(b+9+n,MTC_TLS_EXTENSION);put16(b+11+n,0);
    return n+13u;
}
static word16 available_extension(void)
{
    size_t n=authority.ca_binary_len;
    put16(ee,MTC_TLS_EXTENSION);put16(ee+2,(word32)n+3u);put16(ee+4,(word32)n+1u);
    ee[6]=(byte)n;memcpy(ee+7,authority.ca_binary,n);return (word16)(n+7u);
}
static int offered_once(word32 size)
{
    word32 pos=2;unsigned count=0;
    if(size<2||get16(hello)!=size-2)return 0;
    while(pos<size){word32 n;
        if(size-pos<4)return 0;
        n=get16(hello+pos+2);if(n>size-pos-4)return 0;
        if(get16(hello+pos)==MTC_TLS_EXTENSION){
            if(n!=authority.ca_binary_len+3u||get16(hello+pos+4)!=n-2u||
               hello[pos+6]!=authority.ca_binary_len||
               memcmp(hello+pos+7,authority.ca_binary,authority.ca_binary_len))return 0;
            ++count;
        }
        pos+=4u+n;
    }
    return count==1;
}
int test_mtc_tls_run(void)
{
    WOLFSSL_CTX *ctx=NULL;WOLFSSL *ssl=NULL;MtcTrustPins pins;
    word32 i,completed=0,size,written,index,body_size,point_len;word16 ee_size;int ret,initialized=0;
    mtc_tls_done=mtc_tls_passed=mtc_tls_checks=mtc_tls_failures=mtc_tls_first_failure=mtc_tls_failure_case=0;
    mtc_tls_result=mtc_tls_expected=mtc_tls_actual=-999;mtc_tls_expected_checks=ADAPTER_CHECKS;mtc_tls_case=0;
    mtc_tls_credential_result=test_mtc_credential_run();check(mtc_tls_credential_result,0);
    memcpy(pins.root_sha256,tls_cred_root_pin,32);memcpy(pins.authority_sha256,tls_cred_config_pin,32);
    ret=mtc_authority_authenticate(tls_cred_root,sizeof(tls_cred_root),tls_cred_ca,sizeof(tls_cred_ca),
        tls_cred_config,sizeof(tls_cred_config),&pins,MTC_TLS_TEST_EPOCH,&auth_workspace,&authority);
    check(ret,0);check(authority.authenticated!=0,1);
    ret=wolfSSL_Init();check(ret,WOLFSSL_SUCCESS);if(ret!=WOLFSSL_SUCCESS)goto cleanup;initialized=1;
    ctx=wolfSSL_CTX_new(wolfTLSv1_3_client_method());check(ctx!=NULL,1);if(!ctx)goto cleanup;
    wolfSSL_CTX_set_verify(ctx,WOLFSSL_VERIFY_PEER,NULL);
    ret=wolfSSL_CTX_set_cipher_list(ctx,"TLS13-AES128-GCM-SHA256");check(ret,WOLFSSL_SUCCESS);
    config.authority=&authority;config.policy=&policy;config.clock=offline_clock;config.clock_argument=NULL;
    for(i=0;i<ADAPTER_CASES;++i){
        int positive=i==0||i==19,ee_negative=i>=14&&i<=18;
        mtc_tls_case=i;test_now=MTC_TLS_TEST_EPOCH;
        config.expected_dns=i==11?"wrong.example.com":"server.mtc.example.com";
        config.expected_dns_len=strlen(config.expected_dns);
        if(i==12)test_now=UINT64_MAX;
        ssl=wolfSSL_new(ctx);check(ssl!=NULL,1);if(!ssl)goto cleanup;
        ret=mtc_tls_bind(ssl,&config);check(ret,0);if(ret)goto cleanup;
        size=0;ret=TLSX_GetRequestSize(ssl,client_hello,&size);check(ret,0);
        if(size>sizeof(hello))goto cleanup;
        memset(hello,0,sizeof(hello));written=0;
        ret=TLSX_WriteRequest(ssl,hello,client_hello,&written);check(ret,0);
        check(written==size,1);check(offered_once(written),1);
        ee_size=available_extension();body_size=certificate_message();index=5;
        if(i==1)message[5]=1;
        if(i==2)put24(message+6,0);
        if(i==3)put24(message+9,0);
        if(i==4)put24(message+9,MTC_CRED_MAX_CERT);
        if(i==5){body_size-=4;put24(message+6,body_size-4);put16(message+5+body_size-2,0);}
        if(i==6)message[5+body_size-1]=1;
        if(i==7){memcpy(message+5+body_size,message+5+body_size-4,4);body_size+=4;
            put24(message+6,body_size-4);put16(message+5+7+sizeof(tls_cv0_cert),8);}
        if(i==8)message[5+body_size-4]^=1;
        if(i==9)++body_size;
        if(i==10){message[5+body_size++]=0;put24(message+6,body_size-4);}
        if(i==13)message[5+7+sizeof(tls_cv0_cert)-1]^=1;
        if(i==14)ee[ee_size-1]^=1;
        if(i==15){memcpy(ee+ee_size,ee,ee_size);ee_size=(word16)(ee_size*2);}
        if(i==16)ee_size=0;
        if(i==17)--ee_size;
        if(i==18){check(mtc_tls_unbind(ssl),0);check(mtc_tls_bind(ssl,&config),0);}
        if(i==19){
            static const byte landmark_id[]={0x81,0xfd,0x59,0x65,1,1,1};
            word32 old_list=get16(ee+4),extra=1u+sizeof(landmark_id);
            memmove(ee+6u+extra,ee+6u,old_list);
            ee[6]=(byte)sizeof(landmark_id);
            memcpy(ee+7,landmark_id,sizeof(landmark_id));
            put16(ee+4,old_list+extra);put16(ee+2,old_list+extra+2u);
            ee_size=(word16)(ee_size+extra);
        }
        ret=TLSX_Parse(ssl,ee,ee_size,encrypted_extensions,NULL);check(ret==0,!ee_negative);
        ret=mtc_tls_process_peer_certs(ssl,message,&index,body_size);
        check(ret==0,positive);check(index==5u+(positive?body_size:0u),1);
        check(ssl->peerEccDsaKeyPresent!=0,positive);check(ssl->options.havePeerCert!=0,positive);
        check(ssl->options.peerAuthGood==0&&ssl->options.havePeerVerify==0,1);
        check(mtc_tls_status(ssl,&status),0);
        check(status.credential_verified==(unsigned)positive&&status.signer_mask==(positive?3u:0u),1);
        if(positive){
            point_len=sizeof(point);
            ret=ssl->peerEccDsaKey?wc_ecc_export_x963(ssl->peerEccDsaKey,point,&point_len):-1;
            check(ret==0&&point_len==65,1);
            check(ret==0&&memcmp(point,tls_cv0_spki+sizeof(tls_cv0_spki)-65,65)==0,1);
        }
        check(mtc_tls_unbind(ssl),0);check(mtc_tls_status(ssl,&status),MTC_TLS_ERR_STATE);
        wolfSSL_free(ssl);ssl=NULL;++completed;
    }
    check(mtc_tls_bind(NULL,&config),MTC_TLS_ERR_STATE);check(mtc_tls_unbind(NULL),MTC_TLS_ERR_STATE);
cleanup:
    if(ssl){(void)mtc_tls_unbind(ssl);wolfSSL_free(ssl);}
    if(ctx)wolfSSL_CTX_free(ctx);
    if(initialized)(void)wolfSSL_Cleanup();
    mtc_tls_passed=completed==ADAPTER_CASES&&mtc_tls_failures==0&&mtc_tls_checks==ADAPTER_CHECKS&&mtc_tls_credential_result==0;
    mtc_tls_result=mtc_tls_passed?0:-14900;mtc_tls_done=1;return mtc_tls_result;
}
