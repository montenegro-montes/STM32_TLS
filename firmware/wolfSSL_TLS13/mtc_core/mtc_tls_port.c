/* Pinned wolfSSL af7c4e356a82c6074a4446ff6513596b557ecdc1.
 * Native CertificateVerify and Finished are not replaced or edited. */
#include <wolfssl/wolfcrypt/libwolfssl_sources.h>
#include <wolfssl/internal.h>
#include <wolfssl/error-ssl.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include "mtc_tls.h"
#include "mtc_tls_landmark.h"
#include "mtc_landmark_credential.h"
#include "mtc_tls_port.h"
#include "lab_trace.h"
#include "mtc_signature.h"
#include <string.h>
static WOLFSSL *bound_ssl;
static const MtcTlsConfig *bound_config;
static const MtcLandmarkStore *bound_landmark;
static byte request_id[MTC_LANDMARK_MAX_ID], selected_id[MTC_LANDMARK_MAX_ID];
static size_t request_id_len, selected_id_len;
static MtcTlsStatus state;
static MtcCredentialWorkspace workspace;
static word16 read16(const byte *p){return (word16)(((word16)p[0]<<8)|p[1]);}
static word32 read24(const byte *p){return ((word32)p[0]<<16)|((word32)p[1]<<8)|p[2];}
static void write16(byte *p,word32 n){p[0]=(byte)(n>>8);p[1]=(byte)n;}
static int wire_id_valid(const byte *id,word32 length)
{
    word32 i;int first=1;
    if(!id||length<1u||length>32u)return 0;
    for(i=0;i<length;++i){
        if(first&&id[i]==0x80u)return 0;
        first=(id[i]&0x80u)==0u;
    }
    return first;
}
static int active(WOLFSSL *ssl){return ssl!=NULL&&ssl==bound_ssl;}
static int compatible(WOLFSSL *ssl)
{
    /* Bind runs before ClientHello. The negotiated tls1_3 flag is not set
     * on a fresh wolfSSL_new object; validate its configured version instead. */
    return ssl&&ssl->options.side==WOLFSSL_CLIENT_END&&
        ssl->version.major==SSLv3_MAJOR&&ssl->version.minor==TLSv1_3_MINOR&&
        !ssl->options.dtls&&!ssl->options.resuming&&!ssl->options.isPSK&&
        ssl->options.verifyPeer&&!ssl->options.verifyNone&&
        !TLSX_Find(ssl->extensions,TLSX_PRE_SHARED_KEY)&&
        !(ssl->ctx&&TLSX_Find(ssl->ctx->extensions,TLSX_PRE_SHARED_KEY));
}
static int failed(int result){state.last_result=result;return result;}
int mtc_tls_bind(WOLFSSL *ssl,const MtcTlsConfig *config)
{
    if(bound_ssl||!compatible(ssl)||ssl->options.havePeerCert||
       ssl->options.havePeerVerify||ssl->options.peerAuthGood||ssl->peerEccDsaKey||
       !config||!config->authority||!config->authority->authenticated||
       !config->authority->ca_binary_len||config->authority->ca_binary_len>MTC_CODEC_MAX_SIGNER_ID||
       !config->policy||!config->expected_dns||!config->expected_dns_len||
       config->expected_dns_len>MTC_CRED_MAX_DNS||!config->clock)return MTC_TLS_ERR_STATE;
    bound_ssl=ssl;bound_config=config;bound_landmark=NULL;
    request_id_len=config->authority->ca_binary_len;selected_id_len=request_id_len;
    memcpy(request_id,config->authority->ca_binary,request_id_len);
    memcpy(selected_id,request_id,selected_id_len);
    memset(&state,0,sizeof(state));return 0;
}
int mtc_tls_bind_landmark(WOLFSSL *ssl,const MtcTlsConfig *config,
                          const MtcLandmarkStore *store)
{
    size_t request_len=0,selection_len=0;uint64_t now;int ret;
    if(!store||!config||!config->clock)return MTC_TLS_ERR_STATE;
    ret=mtc_tls_bind(ssl,config);if(ret)return ret;
    now=config->clock(config->clock_argument);
    /* The store is independently provisioned. Both IDs must be current and
     * coherent before any ClientHello can be emitted. */
    ret=mtc_landmark_anchor_id(store,2,now,request_id,sizeof(request_id),&request_len);
    if(!ret)ret=mtc_landmark_anchor_id(store,1,now,selected_id,sizeof(selected_id),&selection_len);
    if(!ret&&(!mtc_authority_is_current(config->authority,now)||
       store->log_number!=config->authority->log_number||
       store->ca_binary_len!=config->authority->ca_binary_len||
       memcmp(store->ca_binary,config->authority->ca_binary,store->ca_binary_len)))
        ret=MTC_LANDMARK_ERR_SCOPE;
    if(ret){(void)mtc_tls_unbind(ssl);return ret;}
    bound_landmark=store;request_id_len=request_len;selected_id_len=selection_len;return 0;
}
int mtc_tls_unbind(WOLFSSL *ssl)
{
    if(!active(ssl))return MTC_TLS_ERR_STATE;
    bound_ssl=NULL;bound_config=NULL;bound_landmark=NULL;
    request_id_len=selected_id_len=0;memset(request_id,0,sizeof(request_id));
    memset(selected_id,0,sizeof(selected_id));memset(&state,0,sizeof(state));
    memset(&workspace,0,sizeof(workspace));return 0;
}
int mtc_tls_status(WOLFSSL *ssl,MtcTlsStatus *out)
{
    if(!active(ssl)||!out)return MTC_TLS_ERR_STATE;
    *out=state;return 0;
}
int mtc_tls_extensions_size(WOLFSSL *ssl,byte msg,word32 *length,MtcNativeSize native)
{
    word32 before,extra;int ret;
    if(!active(ssl))return native(ssl,msg,length);
    if(state.last_result)return state.last_result;
    if(!compatible(ssl)||!length)return failed(MTC_TLS_ERR_STATE);
    before=*length;ret=native(ssl,msg,length);if(ret)return failed(ret);
    if(msg!=client_hello)return 0;
    extra=7u+(word32)request_id_len;
    if(*length==before)extra+=2u;
    if(*length-before>65535u-extra)return failed(MTC_TLS_ERR_WIRE);
    *length+=extra;return 0;
}
int mtc_tls_extensions_write(WOLFSSL *ssl,byte *output,byte msg,word32 *offset,MtcNativeWrite native)
{
    word32 before,n,extra;size_t id_len;int ret;
    if(!active(ssl))return native(ssl,output,msg,offset);
    if(state.last_result)return state.last_result;
    if(!compatible(ssl)||!output||!offset)return failed(MTC_TLS_ERR_STATE);
    before=*offset;ret=native(ssl,output,msg,offset);if(ret)return failed(ret);
    if(msg!=client_hello)return 0;
    n=*offset-before;id_len=request_id_len;extra=7u+(word32)id_len;
    if(n<2u||n>65535u-extra)return failed(MTC_TLS_ERR_WIRE);
    write16(output+n,MTC_TLS_EXTENSION);write16(output+n+2u,3u+(word32)id_len);
    write16(output+n+4u,1u+(word32)id_len);output[n+6u]=(byte)id_len;
    memcpy(output+n+7u,request_id,id_len);
    write16(output,n+extra-2u);*offset+=extra;state.offered=1;return 0;
}
int mtc_tls_extensions_parse(WOLFSSL *ssl,const byte *input,word16 length,
                            byte msg,Suites *suites,MtcNativeParse native)
{
    word32 offset=0,found_at=0,found_len=0,found=0;byte *filtered;int ret;
    int selected_found=0, standalone_found=0;
    if(!active(ssl))return native(ssl,input,length,msg,suites);
    if(state.last_result)return state.last_result;
    if(!compatible(ssl)||!input)return failed(MTC_TLS_ERR_STATE);
    if(length>MTC_TLS_MAX_EXTENSIONS)return failed(MTC_TLS_ERR_WIRE);
    while(offset<length){word32 type,n;
        if((word32)length-offset<4u)return failed(MTC_TLS_ERR_WIRE);
        type=read16(input+offset);n=read16(input+offset+2u);
        if(n>(word32)length-offset-4u)return failed(MTC_TLS_ERR_WIRE);
        if(type==MTC_TLS_EXTENSION){
            word32 at,end;
            if(++found!=1||msg!=encrypted_extensions||!state.offered||state.available||
               n<4u||read16(input+offset+4u)!=n-2u)
                return failed(MTC_TLS_ERR_NEGOTIATION);
            at=offset+6u;end=offset+4u+n;
            while(at<end){
                word32 id_len=input[at++];
                if(id_len<1u||id_len>32u||id_len>end-at||
                   !wire_id_valid(input+at,id_len))
                    return failed(MTC_TLS_ERR_NEGOTIATION);
                if(id_len==selected_id_len&&
                   memcmp(input+at,selected_id,id_len)==0)
                    selected_found=1;
                if(id_len==bound_config->authority->ca_binary_len&&
                   memcmp(input+at,bound_config->authority->ca_binary,id_len)==0)
                    standalone_found=1;
                at+=id_len;
            }
            found_at=offset;found_len=n+4u;
        }
        offset+=n+4u;
    }
    if(msg==encrypted_extensions&&!found)return failed(MTC_TLS_ERR_NEGOTIATION);
    if(found&&!selected_found){
        state.standalone_available=(unsigned)standalone_found;
        return failed(MTC_TLS_ERR_NEGOTIATION);
    }
    if(!found){ret=native(ssl,input,length,msg,suites);return ret?failed(ret):0;}
    filtered=(byte*)XMALLOC(length,ssl->heap,DYNAMIC_TYPE_TMP_BUFFER);
    if(!filtered)return failed(MEMORY_E);
    memcpy(filtered,input,found_at);
    memcpy(filtered+found_at,input+found_at+found_len,length-found_at-found_len);
    /* Only a parsing view is filtered. Input and transcript bytes are unchanged. */
    ret=native(ssl,filtered,(word16)(length-found_len),msg,suites);
    XFREE(filtered,ssl->heap,DYNAMIC_TYPE_TMP_BUFFER);
    if(!ret){state.available=1;state.standalone_available=(unsigned)standalone_found;}
    return ret?failed(ret):0;
}
int mtc_tls_process_peer_certs(WOLFSSL *ssl,byte *input,word32 *index,word32 size)
{
    word32 begin,pos,cert_len,ext_len,key_index=0;int ret;MtcVerifiedCredential credential;
    if(!active(ssl)){
        lab_trace_mark(LAB_EV_CERT_BEGIN);
        ret=ProcessPeerCerts(ssl,input,index,size);
        lab_trace_mark(LAB_EV_CERT_END);
        return ret;
    }
    if(state.last_result)return state.last_result;
    if(!compatible(ssl)||!input||!index||!state.offered||!state.available||
       state.credential_verified||ssl->options.havePeerCert||ssl->peerEccDsaKey)
        return failed(MTC_TLS_ERR_STATE);
    lab_trace_mark(LAB_EV_CERT_BEGIN);
    begin=*index;pos=begin;
    /* Empty request context, exactly one server entry, exact EOF, empty marker.
     * Other entry extensions are outside this first restricted profile. */
    if(size<4u||input[pos++]!=0)return failed(MTC_TLS_ERR_WIRE);
    if(read24(input+pos)!=size-4u)return failed(MTC_TLS_ERR_WIRE);
    pos+=3u;
    if(size-4u<5u)return failed(MTC_TLS_ERR_WIRE);
    cert_len=read24(input+pos);pos+=3u;
    if(!cert_len||cert_len>MTC_CRED_MAX_CERT||cert_len>size-(pos-begin)-2u)
        return failed(MTC_TLS_ERR_WIRE);
    ext_len=read16(input+pos+cert_len);
    if(ext_len!=4u||size-(pos-begin)-cert_len-2u!=ext_len||
       read16(input+pos+cert_len+2u)!=MTC_TLS_EXTENSION||
       read16(input+pos+cert_len+4u)!=0)return failed(MTC_TLS_ERR_WIRE);
    if(bound_landmark)
        ret=mtc_landmark_verify_credential(bound_config->authority,bound_landmark,
            selected_id,selected_id_len,input+pos,cert_len,
            bound_config->expected_dns,bound_config->expected_dns_len,
            bound_config->clock(bound_config->clock_argument),bound_config->policy,
            &workspace,&credential);
    else
        ret=mtc_standalone_verify_credential(bound_config->authority,input+pos,cert_len,
            bound_config->expected_dns,bound_config->expected_dns_len,
            bound_config->clock(bound_config->clock_argument),bound_config->policy,&workspace,&credential);
    if(ret){
        /* A2 is an opt-in, exact-certificate lab fixture. The ordinary
         * verifier still rejects the first connection. A generic scope or
         * malformed-proof error never grants a retry. */
        if(ret==MTC_LANDMARK_ERR_SCOPE && bound_landmark &&
           bound_config->a2_expected_certificate_sha256){
            byte digest[WC_SHA256_DIGEST_SIZE];
            if(wc_Sha256Hash(input+pos,cert_len,digest)==0 &&
               memcmp(digest,bound_config->a2_expected_certificate_sha256,
                      sizeof(digest))==0)
                return failed(MTC_TLS_ERR_A2_COVERAGE);
        }
        return failed(ret);
    }
    lab_trace_mark(LAB_EV_PEER_KEY_BEGIN);
    {int profile=mtc_spki_profile(credential.peer_spki);
    if(profile>=3&&profile<=5){
        static const int levels[]={2,3,5};
        ret=AllocKey(ssl,DYNAMIC_TYPE_MLDSA,(void**)&ssl->peerMlDsaKey);
        if(!ret)ret=wc_MlDsaKey_SetParams(ssl->peerMlDsaKey,levels[profile-3]);
        if(!ret)ret=wc_MlDsaKey_PublicKeyDecode(ssl->peerMlDsaKey,credential.peer_spki.data,
                                            (word32)credential.peer_spki.len,&key_index);
        if(ret||key_index!=credential.peer_spki.len){
            if(ssl->peerMlDsaKey)FreeKey(ssl,DYNAMIC_TYPE_MLDSA,(void**)&ssl->peerMlDsaKey);
            ssl->peerMlDsaKeyPresent=0;return failed(MTC_TLS_ERR_KEY);}
        ssl->peerMlDsaKeyPresent=1;
    }else if(profile>=6){
        ret=AllocKey(ssl,DYNAMIC_TYPE_SLHDSA,(void**)&ssl->peerSlhDsaKey);
        if(!ret)ret=wc_SlhDsaKey_PublicKeyDecode(credential.peer_spki.data,&key_index,
                                              ssl->peerSlhDsaKey,(word32)credential.peer_spki.len);
        if(ret||key_index!=credential.peer_spki.len){
            if(ssl->peerSlhDsaKey)FreeKey(ssl,DYNAMIC_TYPE_SLHDSA,(void**)&ssl->peerSlhDsaKey);
            ssl->peerSlhDsaKeyPresent=0;return failed(MTC_TLS_ERR_KEY);}
        ssl->peerSlhDsaKeyPresent=1;
    }else{
    ret=AllocKey(ssl,DYNAMIC_TYPE_ECC,(void**)&ssl->peerEccDsaKey);
    if(!ret)ret=wc_EccPublicKeyDecode(credential.peer_spki.data,&key_index,
                                    ssl->peerEccDsaKey,(word32)credential.peer_spki.len);
    if(ret||key_index!=credential.peer_spki.len||wc_ecc_size(ssl->peerEccDsaKey)<ssl->options.minEccKeySz){
        if(ssl->peerEccDsaKey)FreeKey(ssl,DYNAMIC_TYPE_ECC,(void**)&ssl->peerEccDsaKey);
        ssl->peerEccDsaKeyPresent=0;return failed(MTC_TLS_ERR_KEY);
    }
    ssl->peerEccDsaKeyPresent=1;
    }}
    lab_trace_mark(LAB_EV_PEER_KEY_END);
    /* Do not set peerAuthGood or havePeerVerify. Native CertificateVerify must
     * verify with this imported key; native Finished must verify the transcript. */
    ssl->options.havePeerCert=1;
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL) || \
    defined(OPENSSL_ALL)
    /* Match the optional member declaration in the pinned internal.h. */
    ssl->peerVerifyRet=0;
#endif
    state.credential_verified=1;state.signer_mask=credential.signer_mask;state.serial=credential.serial;
    *index=begin+size;state.last_result=0;
    lab_trace_mark(LAB_EV_CERT_END);
    return 0;
}
