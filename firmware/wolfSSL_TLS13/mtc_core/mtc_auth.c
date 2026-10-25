#include "mtc_auth.h"
#include "lab_metrics.h"
#include "mtc_signature.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <stdio.h>
#include <string.h>
#define AUTHENTICATED UINT32_C(0x4d544341)
typedef struct { MtcSlice raw, body; uint8_t tag; } Value;
typedef struct {
    MtcSlice tbs, signature, signature_algorithm, issuer, subject, validity, spki, extensions;
} Certificate;
static const uint8_t ecdsa_sha256[] = {0x30,0x0a,0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x02};
static const uint8_t p256_algorithm[] = {0x30,0x13,0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01,0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07};
static const uint8_t mtc_oid[] = {0x2b,6,1,5,5,7,1,38};
static const uint8_t name_oid[] = {0x2b,6,1,5,5,7,25,3};
static int take(MtcSlice *s, size_t n, MtcSlice *out)
{ if (n>s->len) return 0; out->data=s->data;out->len=n;s->data+=n;s->len-=n;return 1; }
static int number(MtcSlice *s,unsigned width,uint64_t *out)
{
    MtcSlice b;uint64_t v=0;unsigned i;
    if (!take(s,width,&b)) return 0;
    for(i=0;i<width;++i)v=(v<<8)|b.data[i];
    *out=v;return 1;
}
static int vector(MtcSlice *s,unsigned width,MtcSlice *out)
{ uint64_t n;return number(s,width,&n)&&n<=s->len&&take(s,(size_t)n,out); }
static int der(MtcSlice *s,Value *v)
{
    const uint8_t *begin=s->data;uint64_t tag,n,k;
    if(!number(s,1,&tag)||!tag||(tag&31)==31||!number(s,1,&n))return 0;
    if(n&128){k=n&127;if(!k||k>4||k>s->len||s->data[0]==0||!number(s,(unsigned)k,&n)||n<128)return 0;}
    if(n>s->len||!take(s,(size_t)n,&v->body))return 0;
    v->tag=(uint8_t)tag;v->raw.data=begin;v->raw.len=(size_t)(s->data-begin);return 1;
}
static int tagged(MtcSlice *s,uint8_t tag,Value *v){return der(s,v)&&v->tag==tag;}
static int equal(MtcSlice a,MtcSlice b){return a.len==b.len&&memcmp(a.data,b.data,a.len)==0;}
static int bytes(MtcSlice a,const uint8_t *b,size_t n){return a.len==n&&memcmp(a.data,b,n)==0;}
static int hash(MtcSlice input,uint8_t out[32])
{
    LAB_SCOPE(lab_scope, LAB_M_MTC_AUTH_HASH, 0, 65535u);

    wc_Sha256 sha;int r=wc_InitSha256(&sha);
    if(r)return LAB_RETURN(lab_scope, (MTC_AUTH_ERR_CRYPTO));
    r=wc_Sha256Update(&sha,input.data,(word32)input.len);
    if(!r)r=wc_Sha256Final(&sha,out);
    wc_Sha256Free(&sha);
    return LAB_RETURN(lab_scope, (r?MTC_AUTH_ERR_CRYPTO:0));
}
static int identifier(MtcSlice text,char output[MTC_AUTH_MAX_ID_TEXT],uint8_t binary[64],size_t *length)
{
    size_t i=0,n=0;
    if(!text.len||text.len>=MTC_AUTH_MAX_ID_TEXT)return 0;
    while(i<text.len){uint64_t value=0;size_t start=i;uint8_t component[10];unsigned k=0;
        while(i<text.len&&text.data[i]!='.'){
            unsigned digit=(unsigned)text.data[i]-'0';
            if(digit>9||value>(UINT64_MAX-digit)/10)return 0;
            value=value*10+digit;++i;
        }
        if(i==start||(i-start>1&&text.data[start]=='0'))return 0;
        component[k++]=(uint8_t)(value&127);
        while((value>>=7)!=0)component[k++]=(uint8_t)((value&127)|128);
        if(n+k>64)return 0;
        while(k)binary[n++]=component[--k];
        if(i<text.len&&++i==text.len)return 0;
    }
    memcpy(output,text.data,text.len);output[text.len]=0;*length=n;return 1;
}
static int config_parse(MtcSlice wire,MtcAuthority *out)
{
    MtcSlice magic,id;uint64_t count;unsigned i;
    if(!take(&wire,4,&magic)||!bytes(magic,(const uint8_t *)"MCA2",4)||!vector(&wire,1,&id)||
       !identifier(id,out->ca_id,out->ca_binary,&out->ca_binary_len)||
       !number(&wire,2,&count)||count!=2)return 0;
    for(i=0;i<2;++i){MtcTrustedSigner *s=&out->signers[i];
        if(!vector(&wire,1,&id)||!identifier(id,s->text,s->binary,&s->binary_len)||
           !vector(&wire,3,&s->spki)||!s->spki.len||s->spki.len>(mtc_codec_extended_profile()?4096u:256u))return 0;
    }
    if(!number(&wire,2,&out->log_number)||!number(&wire,8,&out->min_serial)||
       !number(&wire,8,&out->max_serial)||wire.len||!out->log_number||
       out->min_serial>out->max_serial||(out->min_serial>>48)!=out->log_number||
       (out->max_serial>>48)!=out->log_number||strcmp(out->ca_id,out->signers[0].text)||
       !strcmp(out->signers[0].text,out->signers[1].text)||equal(out->signers[0].spki,out->signers[1].spki))return 0;
    return 1;
}
static int spki_point(MtcSlice input,MtcSlice *point)
{
    Value sequence,algorithm,key;MtcSlice rest=input;
    if(!tagged(&rest,0x30,&sequence)||rest.len)return 0;
    rest=sequence.body;
    if(!tagged(&rest,0x30,&algorithm)||!bytes(algorithm.raw,p256_algorithm,sizeof(p256_algorithm))||
       !tagged(&rest,3,&key)||rest.len||key.body.len!=66||key.body.data[0]!=0||key.body.data[1]!=4)return 0;
    point->data=key.body.data+1;point->len=65;return 1;
}
static int signature_der(MtcSlice input)
{
    Value sequence,v;MtcSlice rest=input;unsigned i;
    if(!tagged(&rest,0x30,&sequence)||rest.len)return 0;
    rest=sequence.body;
    for(i=0;i<2;++i){
        if(!tagged(&rest,2,&v)||!v.body.len||v.body.len>33||(v.body.data[0]&128)||
           (v.body.len>1&&v.body.data[0]==0&&!(v.body.data[1]&128)))return 0;
    }
    return rest.len==0;
}
static int ecc_verify(MtcSlice spki,MtcSlice message,MtcSlice signature,int check_only)
{
    LAB_SCOPE(lab_scope, LAB_M_MTC_SIGNATURE, check_only, 65535u);

    ecc_key key;WC_RNG rng;MtcSlice point;uint8_t digest[32];int r,valid=0,kr=0,rr=0;
    if(mtc_spki_profile(spki)>0)
        return LAB_RETURN(lab_scope, (mtc_signature_verify(spki,message,signature,check_only)?MTC_AUTH_ERR_SIGNATURE:0));
    if(!spki_point(spki,&point)||(!check_only&&!signature_der(signature)))return LAB_RETURN(lab_scope, (MTC_AUTH_ERR_FORMAT));
    r=wc_InitRng(&rng);if(r)return LAB_RETURN(lab_scope, (MTC_AUTH_ERR_CRYPTO));rr=1;
    r=wc_ecc_init(&key);if(r)goto end;kr=1;
    r=wc_ecc_import_x963_ex(point.data,(word32)point.len,&key,ECC_SECP256R1);
    if(!r)r=wc_ecc_set_rng(&key,&rng);
    if(!r)r=wc_ecc_check_key(&key);
    if(!r&&!check_only){r=hash(message,digest);if(!r)r=wc_ecc_verify_hash(signature.data,(word32)signature.len,digest,32,&valid,&key);}
end:
    if(kr){int f=wc_ecc_free(&key);if(!r)r=f;}
    if(rr){int f=wc_FreeRng(&rng);if(!r)r=f;}
    if(r)return LAB_RETURN(lab_scope, (MTC_AUTH_ERR_CRYPTO));
    return LAB_RETURN(lab_scope, (check_only||valid==1?0:MTC_AUTH_ERR_SIGNATURE));
}
static int certificate_parse(MtcSlice wire,MtcAuthWorkspace *workspace,Certificate *out)
{
    Value outer,tbs,algorithm,signature,v,issuer,subject,validity,spki;MtcSlice rest=wire;
    size_t written;
    if(!tagged(&rest,0x30,&outer)||rest.len)return 0;
    rest=outer.body;
    if(!tagged(&rest,0x30,&tbs)||!tagged(&rest,0x30,&algorithm)||
       (mtc_codec_extended_profile()?mtc_signature_algorithm_profile(algorithm.raw)<0:
        !bytes(algorithm.raw,ecdsa_sha256,sizeof(ecdsa_sha256)))||!tagged(&rest,3,&signature)||
       rest.len||signature.body.len<2||signature.body.data[0]!=0)return 0;
    if(mtc_log_entry_from_tbs(tbs.raw.data,tbs.raw.len,NULL,0,workspace->codec_scratch,
                              sizeof(workspace->codec_scratch),&written))return 0;
    rest=tbs.body;
    if(!tagged(&rest,0xa0,&v)||!tagged(&rest,2,&v)||!tagged(&rest,0x30,&v)||
       !equal(v.raw,algorithm.raw)||!tagged(&rest,0x30,&issuer)||!tagged(&rest,0x30,&validity)||
       !tagged(&rest,0x30,&subject)||!tagged(&rest,0x30,&spki)||!tagged(&rest,0xa3,&v)||rest.len)return 0;
    out->tbs=tbs.raw;out->signature_algorithm=algorithm.raw;
    out->issuer=issuer.raw;out->subject=subject.raw;out->validity=validity.body;
    out->spki=spki.raw;out->extensions=v.body;out->signature.data=signature.body.data+1;out->signature.len=signature.body.len-1;
    return 1;
}
static int decimal(const uint8_t *p,unsigned n,unsigned *value)
{unsigned i,v=0;for(i=0;i<n;++i){if(p[i]<'0'||p[i]>'9')return 0;v=v*10+p[i]-'0';}*value=v;return 1;}
static int epoch(Value v,uint64_t *out)
{
    unsigned y,m,d,hh,mm,ss,offset,days_in_month;uint64_t days=0;unsigned year,month;
    static const unsigned lengths[]={31,28,31,30,31,30,31,31,30,31,30,31};
    if(v.tag==23&&v.body.len==13){if(!decimal(v.body.data,2,&y))return 0;y+=y>=50?1900:2000;offset=2;}
    else if(v.tag==24&&v.body.len==15){if(!decimal(v.body.data,4,&y))return 0;offset=4;}
    else return 0;
    if(y<1970||y>9999||v.body.data[v.body.len-1]!='Z'||!decimal(v.body.data+offset,2,&m)||
       !decimal(v.body.data+offset+2,2,&d)||!decimal(v.body.data+offset+4,2,&hh)||
       !decimal(v.body.data+offset+6,2,&mm)||!decimal(v.body.data+offset+8,2,&ss)||m<1||m>12||hh>23||mm>59||ss>59)return 0;
    days_in_month=lengths[m-1]+(m==2&&y%4==0&&(y%100!=0||y%400==0));
    if(d<1||d>days_in_month)return 0;
    for(year=1970;year<y;++year)days+=365+(year%4==0&&(year%100!=0||year%400==0));
    for(month=1;month<m;++month)days+=lengths[month-1]+(month==2&&y%4==0&&(y%100!=0||y%400==0));
    *out=((days+d-1)*24+hh)*3600+mm*60+ss;return 1;
}
static int dates(Certificate *c,uint64_t now,uint64_t *begin,uint64_t *end)
{
    MtcSlice rest=c->validity;Value before,after;uint64_t first,last;
    if(!der(&rest,&before)||!der(&rest,&after)||rest.len||!epoch(before,&first)||!epoch(after,&last)||
       first>last||now<first||now>last)return 0;
    *begin=first;*end=last;return 1;
}
static int positive_u64(Value v,uint64_t *out)
{
    size_t i=0;uint64_t n=0;
    if(v.tag!=2||!v.body.len||v.body.len>9||(v.body.data[0]&128)||
       (v.body.len>1&&v.body.data[0]==0&&!(v.body.data[1]&128)))return 0;
    if(v.body.len==9){if(v.body.data[0])return 0;i=1;}
    for(;i<v.body.len;++i)n=(n<<8)|v.body.data[i];
    *out=n;return 1;
}
static int ca_name(MtcSlice input,MtcAuthority *authority)
{
    Value v,oid,id;MtcSlice s=input;
    if(!tagged(&s,0x30,&v)||s.len)return 0;
    s=v.body;
    if(!tagged(&s,0x31,&v)||s.len)return 0;
    s=v.body;
    if(!tagged(&s,0x30,&v)||s.len)return 0;
    s=v.body;
    return tagged(&s,6,&oid)&&bytes(oid.body,name_oid,sizeof(name_oid))&&tagged(&s,13,&id)&&!s.len&&
           id.body.len==authority->ca_binary_len&&!memcmp(id.body.data,authority->ca_binary,id.body.len);
}
static int extensions(Certificate *cert,int is_ca,MtcAuthority *authority)
{
    Value sequence,extension,oid,critical,octets,v,min,max;MtcSlice s=cert->extensions,fields,body;
    unsigned found=0;
    static const uint8_t basic[]={0x30,3,1,1,255},ca_usage[]={3,2,2,4},root_usage[]={3,2,1,6};
    if(!tagged(&s,0x30,&sequence)||s.len)return 0;
    s=sequence.body;
    while(s.len){int is_critical=0;
        if(!tagged(&s,0x30,&extension))return 0;
        fields=extension.body;
        if(!tagged(&fields,6,&oid))return 0;
        if(fields.len&&fields.data[0]==1){if(!tagged(&fields,1,&critical)||critical.body.len!=1||critical.body.data[0]!=255)return 0;is_critical=1;}
        if(!tagged(&fields,4,&octets)||fields.len)return 0;
        if(oid.body.len==3&&!memcmp(oid.body.data,"\x55\x1d\x13",3)){
            if((found&1)||!is_critical||!bytes(octets.body,basic,sizeof(basic)))return 0;
            found|=1;
        }else if(oid.body.len==3&&!memcmp(oid.body.data,"\x55\x1d\x0f",3)){
            if((found&2)||!is_critical||!bytes(octets.body,is_ca?ca_usage:root_usage,sizeof(ca_usage)))return 0;
            found|=2;
        }else if(bytes(oid.body,mtc_oid,sizeof(mtc_oid))){uint64_t minimum,maximum;
            if(!is_ca||(found&4)||!is_critical)return 0;
            body=octets.body;
            if(!tagged(&body,0x30,&v)||body.len)return 0;
            body=v.body;
            if(!tagged(&body,0x30,&v)||mtc_signature_algorithm_profile(v.raw)!=mtc_spki_profile(authority->signers[0].spki)||
               !der(&body,&min)||!der(&body,&max)||body.len||!positive_u64(min,&minimum)||
               !positive_u64(max,&maximum)||minimum!=authority->min_serial||maximum!=authority->max_serial)return 0;
            found|=4;
        }else {
            /* Only SKI/AKI metadata is permitted outside this dedicated profile. */
            if(is_critical||oid.body.len!=3||oid.body.data[0]!=0x55||oid.body.data[1]!=0x1d||
               (oid.body.data[2]!=14&&oid.body.data[2]!=35))return 0;
        }
    }
    return found==(is_ca?7u:3u);
}
int mtc_authority_authenticate(const uint8_t *root,size_t root_len,const uint8_t *ca,size_t ca_len,
                               const uint8_t *config,size_t config_len,const MtcTrustPins *pins,
                               uint64_t now,MtcAuthWorkspace *workspace,MtcAuthority *out)
{
    MtcAuthority candidate;Certificate root_cert,ca_cert;MtcSlice root_wire={root,root_len},ca_wire={ca,ca_len},cfg={config,config_len};
    uint8_t digest[32];int r;uint64_t rfirst,rlast,cfirst,clast;MtcSlice empty={NULL,0};
    if(out)memset(out,0,sizeof(*out));
    if(!root||!ca||!config||!pins||!workspace||!out)return MTC_AUTH_ERR_ARGUMENT;
    if(root_len>(mtc_codec_extended_profile()?MTC_AUTH_MAX_CERT:8192u)||
       ca_len>(mtc_codec_extended_profile()?MTC_AUTH_MAX_CERT:8192u)||
       config_len>(mtc_codec_extended_profile()?MTC_AUTH_MAX_CONFIG:2048u))return MTC_AUTH_ERR_LIMIT;
    r=hash(root_wire,digest);if(r)return r;if(memcmp(digest,pins->root_sha256,32))return MTC_AUTH_ERR_PIN;
    r=hash(cfg,digest);if(r)return r;if(memcmp(digest,pins->authority_sha256,32))return MTC_AUTH_ERR_PIN;
    memset(&candidate,0,sizeof(candidate));
    if(!config_parse(cfg,&candidate))return MTC_AUTH_ERR_POLICY;
    if(!certificate_parse(root_wire,workspace,&root_cert)||!certificate_parse(ca_wire,workspace,&ca_cert))return MTC_AUTH_ERR_FORMAT;
    if(!equal(root_cert.issuer,root_cert.subject)||!equal(ca_cert.issuer,root_cert.subject)||
       !extensions(&root_cert,0,&candidate)||!extensions(&ca_cert,1,&candidate)||
       !ca_name(ca_cert.subject,&candidate)||!equal(ca_cert.spki,candidate.signers[0].spki))return MTC_AUTH_ERR_POLICY;
    if(!dates(&root_cert,now,&rfirst,&rlast)||!dates(&ca_cert,now,&cfirst,&clast))return MTC_AUTH_ERR_DATE;
    candidate.valid_from=rfirst>cfirst?rfirst:cfirst;candidate.valid_until=rlast<clast?rlast:clast;
    if(mtc_signature_algorithm_profile(root_cert.signature_algorithm)!=mtc_spki_profile(root_cert.spki)||
       mtc_signature_algorithm_profile(ca_cert.signature_algorithm)!=mtc_spki_profile(root_cert.spki))return MTC_AUTH_ERR_POLICY;
    r=ecc_verify(root_cert.spki,root_cert.tbs,root_cert.signature,0);if(r)return r;
    r=ecc_verify(root_cert.spki,ca_cert.tbs,ca_cert.signature,0);if(r)return r;
    r=ecc_verify(candidate.signers[0].spki,empty,empty,1);if(r)return r;
    r=ecc_verify(candidate.signers[1].spki,empty,empty,1);if(r)return r;
    candidate.authenticated=AUTHENTICATED;*out=candidate;return 0;
}
static void put(uint8_t *out,uint64_t value,unsigned width)
{while(width){out[--width]=(uint8_t)value;value>>=8;}}
static int subtree_message(const MtcAuthority *a,unsigned signer,const MtcProofView *proof,
                            const uint8_t root[32],uint8_t message[400],size_t *len)
{
    char cosigner[128],log[128];int n,m;size_t pos=0;
    n=snprintf(cosigner,sizeof(cosigner),"oid/1.3.6.1.4.1.%s",a->signers[signer].text);
    m=snprintf(log,sizeof(log),"oid/1.3.6.1.4.1.%s.0.%u",a->ca_id,(unsigned)a->log_number);
    if(n<=0||m<=0||n>=(int)sizeof(cosigner)||m>=(int)sizeof(log))return 0;
    memcpy(message,"subtree/v1\n",12);pos=12;
    message[pos++]=(uint8_t)n;memcpy(message+pos,cosigner,(size_t)n);pos+=(size_t)n;
    put(message+pos,0,8);pos+=8;message[pos++]=(uint8_t)m;
    memcpy(message+pos,log,(size_t)m);pos+=(size_t)m;
    put(message+pos,proof->start,8);pos+=8;put(message+pos,proof->end,8);pos+=8;
    memcpy(message+pos,root,32);*len=pos+32;return 1;
}
int mtc_authority_is_current(const MtcAuthority *authority,uint64_t now)
{
    return authority&&authority->authenticated==AUTHENTICATED&&
        authority->ca_binary_len>0&&authority->ca_binary_len<=MTC_CODEC_MAX_SIGNER_ID&&
        authority->log_number>0&&authority->log_number<=65535u&&
        authority->valid_from<=authority->valid_until&&
        now>=authority->valid_from&&now<=authority->valid_until;
}
int mtc_auth_verify_subtree(const MtcAuthority *a,const uint8_t *wire,size_t len,
                           const uint8_t root[32],uint64_t now,unsigned *verified_mask)
{
    MtcProofView proof;uint8_t message[400];size_t i,n;unsigned j,mask=0;int r;
    if(verified_mask)*verified_mask=0;
    if(!a||!wire||!root||!verified_mask)return MTC_AUTH_ERR_ARGUMENT;
    if(a->authenticated!=AUTHENTICATED)return MTC_AUTH_ERR_POLICY;
    if(now<a->valid_from||now>a->valid_until)return MTC_AUTH_ERR_DATE;
    if(mtc_proof_parse(wire,len,&proof))return MTC_AUTH_ERR_FORMAT;
    for(i=0;i<proof.signature_count;++i)for(j=0;j<2;++j){
        MtcSlice id=proof.signatures[i].identity;
        if(id.len==a->signers[j].binary_len&&!memcmp(id.data,a->signers[j].binary,id.len)){
            MtcSlice msg;
            if(!subtree_message(a,j,&proof,root,message,&n))return MTC_AUTH_ERR_POLICY;
            msg.data=message;msg.len=n;
            r=ecc_verify(a->signers[j].spki,msg,proof.signatures[i].signature,0);
            if(r)return r;
            mask|=1u<<j;
        }
    }
    if(mask!=3)return MTC_AUTH_ERR_SIGNATURE;
    *verified_mask=mask;return 0;
}
