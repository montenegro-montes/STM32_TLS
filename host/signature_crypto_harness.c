/* Offline native harness: real wolfCrypt and MTC verification, no board/TLS IO. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "mtc_credential.h"
#include "mtc_landmark_credential.h"
#include "mtc_signature.h"
#include "test_mtc_credential.h"
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/coding.h>
/* Deterministic TEST-ONLY seed for verification blinding. Never production RNG. */
int stm32_rng_seed(unsigned char *p,unsigned int n)
{static unsigned x=7;while(n--){x=x*1664525u+1013904223u;*p++=(unsigned char)(x>>24);}return 0;}
time_t uart_tls_time(time_t *p){time_t n=time(NULL);if(p)*p=n;return n;}
int64_t uart_tls_time_ms(void){return (int64_t)time(NULL)*1000;}
void lab_trace_mark(uint8_t event){(void)event;}
static MtcSlice load(const char *folder,const char *name,int pem)
{
    char path[4096];FILE *f;long n;unsigned char *p;MtcSlice s={0};
    snprintf(path,sizeof(path),"%s/%s",folder,name);f=fopen(path,"rb");if(!f)return s;
    fseek(f,0,SEEK_END);n=ftell(f);rewind(f);p=malloc((size_t)n+1);
    if(!p||fread(p,1,(size_t)n,f)!=(size_t)n)exit(2);fclose(f);p[n]=0;
    if(pem){char *begin=strchr((char*)p,'\n'),*end;
        if(!begin)exit(3);end=strstr(begin,"-----END");
        word32 size=(word32)n;unsigned char *der=malloc(size);
        if(!begin||!end||Base64_Decode((byte*)begin,(word32)(end-begin),der,&size))exit(3);
        free(p);p=der;n=size;}
    s.data=p;s.len=(size_t)n;return s;
}
int main(int argc,char **argv)
{
    MtcSlice root,ca,config,cert;MtcTrustPins pins;MtcAuthWorkspace auth;
    MtcAuthority authority;MtcCredentialWorkspace work;MtcVerifiedCredential verified;
    MtcCredentialPolicy policy={NULL,0};int ret;
    MtcLandmarkProvision provision={0};MtcLandmarkStore store;
    uint8_t selected[MTC_LANDMARK_MAX_ID];size_t selected_len;
    MtcSlice mts1,landmark;
    if(argc==1){ret=test_mtc_credential_run();printf("baseline result=%d checks=%u failures=%u\n",ret,
        (unsigned)mtc_cred_checks,(unsigned)mtc_cred_failures);return ret?1:0;}
    if(argc!=3)return 2;
    root=load(argv[1],"root.der",0);ca=load(argv[1],"ca.der",0);config=load(argv[1],"authority.mca2",0);
    cert=load(argv[1],"mtc-standalone/server.pem",1);
    if(!root.data||!ca.data||!config.data||!cert.data)return 3;
    wc_Sha256Hash(root.data,(word32)root.len,pins.root_sha256);
    wc_Sha256Hash(config.data,(word32)config.len,pins.authority_sha256);
    mtc_codec_set_extended_profile(1);
    ret=mtc_authority_authenticate(root.data,root.len,ca.data,ca.len,config.data,config.len,&pins,
                                  strtoull(argv[2],NULL,10),&auth,&authority);
    printf("authority=%d\n",ret);if(ret)return 4;
    ret=mtc_standalone_verify_credential(&authority,cert.data,cert.len,"server.mtc.example.com",22,
                                        strtoull(argv[2],NULL,10),&policy,&work,&verified);
    printf("credential=%d profile=%d\n",ret,ret?-1:mtc_spki_profile(verified.peer_spki));
    if(ret)return 5;
    ((unsigned char*)cert.data)[cert.len-1]^=1;
    ret=mtc_standalone_verify_credential(&authority,cert.data,cert.len,"server.mtc.example.com",22,
                                        strtoull(argv[2],NULL,10),&policy,&work,&verified);
    printf("tampered=%d\n",ret);if(!ret)return 6;
    mts1=load(argv[1],"trusted-subtrees.mts1",0);
    landmark=load(argv[1],"mtc-landmark/server.pem",1);
    if(!mts1.data||!landmark.data)return 7;
    memcpy(provision.ca_binary,authority.ca_binary,authority.ca_binary_len);
    provision.ca_binary_len=authority.ca_binary_len;provision.log_number=1;
    provision.retained_landmark=1;provision.valid_from=authority.valid_from;
    provision.valid_until=authority.valid_until;
    wc_Sha256Hash(mts1.data,(word32)mts1.len,provision.mts1_sha256);
    ret=mtc_landmark_import(&authority,&provision,mts1.data,mts1.len,strtoull(argv[2],NULL,10),&store);
    if(!ret)ret=mtc_landmark_anchor_id(&store,1,strtoull(argv[2],NULL,10),selected,sizeof(selected),&selected_len);
    if(!ret)ret=mtc_landmark_verify_credential(&authority,&store,selected,selected_len,
        landmark.data,landmark.len,"server.mtc.example.com",22,strtoull(argv[2],NULL,10),&policy,&work,&verified);
    printf("landmark=%d\n",ret);return ret?8:0;
}
