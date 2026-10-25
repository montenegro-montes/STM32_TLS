/* Algorithm-agile verification only. No private key or trust decision here. */
#include "mtc_signature.h"
#include "lab_metrics.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include <wolfssl/wolfcrypt/wc_slhdsa.h>
#include <string.h>

static int item(MtcSlice *s,unsigned tag,MtcSlice *body)
{
    size_t n,k,i;if(s->len<2 || s->data[0]!=tag)return 0;
    n=s->data[1];i=2;
    if(n&128){k=n&127;if(!k||k>4||s->len<2+k||!s->data[2])return 0;
        n=0;while(k--)n=(n<<8)|s->data[i++];if(n<128)return 0;}
    if(n>s->len-i)return 0;
    body->data=s->data+i;body->len=n;s->data+=i+n;s->len-=i+n;return 1;
}
static int same(MtcSlice s,const unsigned char *p,size_t n)
{return s.len==n&&!memcmp(s.data,p,n);}
static int algorithm(MtcSlice body,int key)
{
    static const unsigned char ec[]={0x2a,0x86,0x48,0xce,0x3d,2,1};
    static const unsigned char p256[]={0x2a,0x86,0x48,0xce,0x3d,3,1,7};
    static const unsigned char p384[]={0x2b,0x81,4,0,34},p521[]={0x2b,0x81,4,0,35};
    static const unsigned char nist[]={0x60,0x86,0x48,1,0x65,3,4,3};
    static const unsigned char ecdsa[]={0x2a,0x86,0x48,0xce,0x3d,4,3};
    MtcSlice oid,curve;if(!item(&body,6,&oid))return -1;
    if(key&&same(oid,ec,sizeof(ec))){
        if(!item(&body,6,&curve)||body.len)return -1;
        if(same(curve,p256,sizeof(p256)))return 0;
        if(same(curve,p384,sizeof(p384)))return 1;
        if(same(curve,p521,sizeof(p521)))return 2;
        return -1;}
    if(body.len)return -1; /* NIST PQ algorithm parameters MUST be absent. */
    if(oid.len==9&&!memcmp(oid.data,nist,8)&&oid.data[8]>=17&&oid.data[8]<=31)
        return oid.data[8]-14;
    if(!key&&oid.len==8&&!memcmp(oid.data,ecdsa,7)&&oid.data[7]>=2&&oid.data[7]<=4)
        return oid.data[7]-2;
    return -1;
}
int mtc_signature_algorithm_profile(MtcSlice input)
{MtcSlice body;if(!item(&input,0x30,&body)||input.len)return -1;return algorithm(body,0);}
static int parse(MtcSlice input,MtcSlice *bits)
{
    MtcSlice seq,alg;int id;
    if(!item(&input,0x30,&seq)||input.len||!item(&seq,0x30,&alg)||
       !item(&seq,3,bits)||seq.len||!bits->len||bits->data[0])return -1;
    bits->data++;bits->len--;id=algorithm(alg,1);
    if(id<0)return -1;
    if(id<3){static const size_t n[]={65,97,133};if(bits->len!=n[id]||bits->data[0]!=4)return -1;}
    else if(id<6){static const size_t n[]={1312,1952,2592};if(bits->len!=n[id-3])return -1;}
    else {unsigned variant=(unsigned)(id-6)%6;size_t n=32+16*(variant/2);if(bits->len!=n)return -1;}
    return id;
}
int mtc_spki_profile(MtcSlice input){MtcSlice bits;return parse(input,&bits);}
static enum SlhDsaParam slh_param(int id)
{
    static const enum SlhDsaParam values[]={SLHDSA_SHA2_128S,SLHDSA_SHA2_128F,
        SLHDSA_SHA2_192S,SLHDSA_SHA2_192F,SLHDSA_SHA2_256S,SLHDSA_SHA2_256F,
        SLHDSA_SHAKE128S,SLHDSA_SHAKE128F,SLHDSA_SHAKE192S,SLHDSA_SHAKE192F,
        SLHDSA_SHAKE256S,SLHDSA_SHAKE256F};return values[id-6];
}
int mtc_signature_verify(MtcSlice spki,MtcSlice msg,MtcSlice sig,int check_only)
{
    MtcSlice bits;int id=parse(spki,&bits),ret=-1,valid=0;
    if(id<0)return -1;
    if(id<3){
        ecc_key key;WC_RNG rng;byte digest[64];word32 index=0;
        static const enum wc_HashType hashes[]={WC_HASH_TYPE_SHA256,WC_HASH_TYPE_SHA384,WC_HASH_TYPE_SHA512};
        static const word32 lengths[]={32,48,64};
        if(wc_InitRng(&rng))return -1;
        if(wc_ecc_init(&key)){wc_FreeRng(&rng);return -1;}
        ret=wc_EccPublicKeyDecode(spki.data,&index,&key,(word32)spki.len);
        if(!ret&&index!=spki.len)ret=-1;
        if(!ret)ret=wc_ecc_set_rng(&key,&rng);
        if(!ret)ret=wc_ecc_check_key(&key);
        if(!ret&&!check_only){
            LAB_SCOPE(scope,LAB_M_MTC_AUTH_HASH,hashes[id],65535u);
            ret=wc_Hash(hashes[id],msg.data,(word32)msg.len,digest,lengths[id]);
            (void)LAB_RETURN(scope,ret);
        }
        if(!ret&&!check_only)ret=wc_ecc_verify_hash(sig.data,(word32)sig.len,digest,lengths[id],&valid,&key);
        wc_ecc_free(&key);wc_FreeRng(&rng);
    }else if(id<6){
        wc_MlDsaKey *key=(wc_MlDsaKey*)XMALLOC(sizeof(*key),NULL,DYNAMIC_TYPE_TMP_BUFFER);
        word32 index=0;static const int levels[]={2,3,5};if(!key)return -1;
        ret=wc_MlDsaKey_Init(key,NULL,INVALID_DEVID);
        if(!ret){ret=wc_MlDsaKey_SetParams(key,levels[id-3]);
            if(!ret)ret=wc_MlDsaKey_PublicKeyDecode(key,spki.data,(word32)spki.len,&index);
            if(!ret&&index!=spki.len)ret=-1;
            if(!ret&&!check_only)ret=wc_MlDsaKey_VerifyCtx(key,sig.data,(word32)sig.len,NULL,0,msg.data,(word32)msg.len,&valid);
            wc_MlDsaKey_Free(key);}
        XFREE(key,NULL,DYNAMIC_TYPE_TMP_BUFFER);
    }else{
        SlhDsaKey *key=(SlhDsaKey*)XMALLOC(sizeof(*key),NULL,DYNAMIC_TYPE_TMP_BUFFER);if(!key)return -1;
        ret=wc_SlhDsaKey_Init(key,slh_param(id),NULL,INVALID_DEVID);
        if(!ret){ret=wc_SlhDsaKey_ImportPublic(key,bits.data,(word32)bits.len);
            if(!ret&&!check_only){ret=wc_SlhDsaKey_Verify(key,NULL,0,msg.data,(word32)msg.len,sig.data,(word32)sig.len);valid=ret==0;}
            wc_SlhDsaKey_Free(key);}
        XFREE(key,NULL,DYNAMIC_TYPE_TMP_BUFFER);
    }
    return !ret&&(check_only||valid==1)?0:-1;
}
