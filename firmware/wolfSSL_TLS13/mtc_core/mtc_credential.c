#include "mtc_credential_internal.h"
#include "mtc_signature.h"
#include "lab_trace.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>
#include <string.h>
typedef struct { MtcSlice raw, body; uint8_t tag; } Value;
static const uint8_t proof_algorithm[] = {0x30,0x0a,0x06,0x08,0x2b,6,1,5,5,7,6,67};
static const uint8_t p256_algorithm[] = {0x30,0x13,0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01,0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07};
static const uint8_t name_oid[] = {0x2b,6,1,5,5,7,25,3};
static int take(MtcSlice *s,size_t n,MtcSlice *out)
{
    if(n>s->len)return 0;
    out->data=s->data;out->len=n;s->data+=n;s->len-=n;return 1;
}
static int number(MtcSlice *s,unsigned width,uint64_t *out)
{
    MtcSlice b;uint64_t n=0;unsigned i;
    if(!take(s,width,&b))return 0;
    for(i=0;i<width;++i)n=(n<<8)|b.data[i];
    *out=n;return 1;
}
static int der(MtcSlice *s,Value *v)
{
    const uint8_t *begin=s->data;uint64_t tag,n,k;
    if(!number(s,1,&tag)||!tag||(tag&31)==31||!number(s,1,&n))return 0;
    if(n&128){k=n&127;if(!k||k>4||k>s->len||s->data[0]==0||!number(s,(unsigned)k,&n)||n<128)return 0;}
    if(n>s->len||!take(s,(size_t)n,&v->body))return 0;
    v->tag=(uint8_t)tag;v->raw.data=begin;v->raw.len=(size_t)(s->data-begin);return 1;
}
static int tagged(MtcSlice *s,uint8_t tag,Value *v){return der(s,v)&&v->tag==tag;}
static int bytes(MtcSlice a,const uint8_t *b,size_t n){return a.len==n&&memcmp(a.data,b,n)==0;}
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
static int positive_u64(Value v,uint64_t *out)
{
    size_t i=0;uint64_t n=0;
    if(v.tag!=2||!v.body.len||v.body.len>9||(v.body.data[0]&128)||
       (v.body.len>1&&v.body.data[0]==0&&!(v.body.data[1]&128)))return 0;
    if(v.body.len==9){if(v.body.data[0])return 0;i=1;}
    for(;i<v.body.len;++i)n=(n<<8)|v.body.data[i];
    *out=n;return 1;
}
static int issuer_matches(MtcSlice input,const MtcAuthority *authority)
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
static int dns_valid(const uint8_t *s,size_t n)
{
    size_t i,label=0;int numeric=1;
    if(!s||!n||n>MTC_CRED_MAX_DNS)return 0;
    for(i=0;i<n;++i){uint8_t c=s[i];
        if(c=='.'){
            if(!label||s[i-1]=='-')return 0;
            label=0;continue;
        }
        if(!((c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'))return 0;
        if(!label&&c=='-')return 0;
        if(c<'0'||c>'9')numeric=0;
        if(++label>63)return 0;
    }
    return label!=0&&s[n-1]!='-'&&!numeric;
}
static int dns_equal(MtcSlice name,const char *expected,size_t len)
{
    size_t i;if(name.len!=len)return 0;
    for(i=0;i<len;++i){uint8_t a=name.data[i],b=(uint8_t)expected[i];
        if(a>='A'&&a<='Z')a=(uint8_t)(a+'a'-'A');
        if(b>='A'&&b<='Z')b=(uint8_t)(b+'a'-'A');
        if(a!=b)return 0;
    }
    return 1;
}
static int san(MtcSlice input,const char *expected,size_t len,MtcSlice *matched)
{
    Value sequence,name;MtcSlice s=input;size_t count=0;int found=0;
    if(!tagged(&s,0x30,&sequence)||s.len||!sequence.body.len)return MTC_CRED_ERR_FORMAT;
    s=sequence.body;
    while(s.len){
        if(++count>MTC_CRED_MAX_SAN_NAMES)return MTC_CRED_ERR_LIMIT;
        if(!tagged(&s,0x82,&name))return MTC_CRED_ERR_PURPOSE;
        if(!dns_valid(name.body.data,name.body.len))return MTC_CRED_ERR_NAME;
        if(dns_equal(name.body,expected,len)){*matched=name.body;found=1;}
    }
    return found?0:MTC_CRED_ERR_NAME;
}
static int extensions(MtcSlice input,const char *expected,size_t len,MtcSlice *matched)
{
    Value sequence,extension,oid,critical,octets;MtcSlice s=input,fields;
    unsigned found=0;int r;
    static const uint8_t basic[]={0x30,0},usage[]={3,2,7,0x80};
    static const uint8_t eku[]={0x30,0x0a,6,8,0x2b,6,1,5,5,7,3,1};
    if(!tagged(&s,0x30,&sequence)||s.len)return MTC_CRED_ERR_FORMAT;
    s=sequence.body;
    while(s.len){int is_critical=0;uint8_t type;
        if(!tagged(&s,0x30,&extension))return MTC_CRED_ERR_FORMAT;
        fields=extension.body;
        if(!tagged(&fields,6,&oid))return MTC_CRED_ERR_FORMAT;
        if(fields.len&&fields.data[0]==1){
            if(!tagged(&fields,1,&critical)||critical.body.len!=1||critical.body.data[0]!=255)return MTC_CRED_ERR_FORMAT;
            is_critical=1;
        }
        if(!tagged(&fields,4,&octets)||fields.len)return MTC_CRED_ERR_FORMAT;
        if(oid.body.len!=3||oid.body.data[0]!=0x55||oid.body.data[1]!=0x1d)return MTC_CRED_ERR_PURPOSE;
        type=oid.body.data[2];
        if(type==19){
            if((found&1)||!is_critical||!bytes(octets.body,basic,sizeof(basic)))return MTC_CRED_ERR_PURPOSE;
            found|=1;
        }else if(type==15){
            if((found&2)||!is_critical||!bytes(octets.body,usage,sizeof(usage)))return MTC_CRED_ERR_PURPOSE;
            found|=2;
        }else if(type==37){
            if((found&4)||!bytes(octets.body,eku,sizeof(eku)))return MTC_CRED_ERR_PURPOSE;
            found|=4;
        }else if(type==17){
            if(found&8)return MTC_CRED_ERR_PURPOSE;
            r=san(octets.body,expected,len,matched);if(r)return r;found|=8;
        }else if(is_critical||(type!=14&&type!=35))return MTC_CRED_ERR_PURPOSE;
    }
    if(!(found&8))return MTC_CRED_ERR_NAME;
    return found==15?0:MTC_CRED_ERR_PURPOSE;
}
static int peer_key_valid(MtcSlice input)
{
    Value sequence,algorithm,key;MtcSlice s=input;ecc_key public_key;WC_RNG rng;
    int r,ready=0;
    if(mtc_codec_extended_profile()&&mtc_spki_profile(input)>0) {
        MtcSlice empty={NULL,0};return mtc_signature_verify(input,empty,empty,1)==0;
    }
    if(!tagged(&s,0x30,&sequence)||s.len)return 0;
    s=sequence.body;
    if(!tagged(&s,0x30,&algorithm)||!bytes(algorithm.raw,p256_algorithm,sizeof(p256_algorithm))||
       !tagged(&s,3,&key)||s.len||key.body.len!=66||key.body.data[0]!=0||key.body.data[1]!=4)return 0;
    r=wc_InitRng(&rng);if(r)return 0;
    r=wc_ecc_init(&public_key);if(r)goto done;ready=1;
    r=wc_ecc_import_x963_ex(key.body.data+1,65,&public_key,ECC_SECP256R1);
    if(!r)r=wc_ecc_set_rng(&public_key,&rng);
    if(!r)r=wc_ecc_check_key(&public_key);
done:
    if(ready){int f=wc_ecc_free(&public_key);if(!r)r=f;}
    {int f=wc_FreeRng(&rng);if(!r)r=f;}
    return r==0;
}
static int policy_valid(const MtcCredentialPolicy *policy)
{
    size_t i;
    if(policy->revoked_count>MTC_CRED_MAX_REVOKED_RANGES)return MTC_CRED_ERR_LIMIT;
    if(policy->revoked_count&&!policy->revoked)return MTC_CRED_ERR_POLICY;
    for(i=0;i<policy->revoked_count;++i){
        if(policy->revoked[i].first>policy->revoked[i].last||
           (i&&policy->revoked[i].first<=policy->revoked[i-1].last))return MTC_CRED_ERR_POLICY;
    }
    return 0;
}
int mtc_credential_prepare_unverified(const MtcAuthority *authority,
    const uint8_t *certificate,size_t certificate_len,const char *expected_dns,size_t expected_dns_len,
    uint64_t now,const MtcCredentialPolicy *policy,MtcCredentialWorkspace *workspace,MtcCredentialPrepared *out)
{
    MtcSlice s={certificate,certificate_len},fields,proof_wire,extension_body={NULL,0};
    Value outer,tbs,algorithm,signature,v,serial,issuer,validity,subject,spki,before,after;
    MtcVerifiedCredential candidate;MtcProofView proof;size_t written,i;int r;
    if(out)memset(out,0,sizeof(*out));
    if(!authority||!certificate||!expected_dns||!policy||!workspace||!out)return MTC_CRED_ERR_ARGUMENT;
    if(certificate_len>(mtc_codec_extended_profile()?MTC_CRED_MAX_CERT:16384u))return MTC_CRED_ERR_LIMIT;
    if(!dns_valid((const uint8_t *)expected_dns,expected_dns_len))return MTC_CRED_ERR_ARGUMENT;
    r=policy_valid(policy);if(r)return r;
    if(!authority->authenticated||now<authority->valid_from||now>authority->valid_until)return MTC_CRED_ERR_AUTHORITY;
    if(!tagged(&s,0x30,&outer)||s.len)return MTC_CRED_ERR_FORMAT;
    s=outer.body;
    if(!tagged(&s,0x30,&tbs)||!tagged(&s,0x30,&algorithm)||
       !bytes(algorithm.raw,proof_algorithm,sizeof(proof_algorithm))||!tagged(&s,3,&signature)||
       s.len||signature.body.len<2||signature.body.data[0]!=0)return MTC_CRED_ERR_FORMAT;
    proof_wire.data=signature.body.data+1;proof_wire.len=signature.body.len-1;
    if(mtc_proof_parse(proof_wire.data,proof_wire.len,&proof))return MTC_CRED_ERR_FORMAT;
    if(mtc_log_entry_from_tbs(tbs.raw.data,tbs.raw.len,proof.extensions.data,proof.extensions.len,
                             workspace->entry,sizeof(workspace->entry),&written))return MTC_CRED_ERR_FORMAT;
    fields=tbs.body;
    if(!tagged(&fields,0xa0,&v)||!tagged(&fields,2,&serial)||!tagged(&fields,0x30,&v)||
       !bytes(v.raw,proof_algorithm,sizeof(proof_algorithm))||!tagged(&fields,0x30,&issuer)||
       !tagged(&fields,0x30,&validity)||!tagged(&fields,0x30,&subject)||!tagged(&fields,0x30,&spki))return MTC_CRED_ERR_FORMAT;
    memset(&candidate,0,sizeof(candidate));
    if(!positive_u64(serial,&candidate.serial)||candidate.serial<authority->min_serial||
       candidate.serial>authority->max_serial||(candidate.serial>>48)!=authority->log_number)return MTC_CRED_ERR_SERIAL;
    candidate.log_number=authority->log_number;candidate.index=candidate.serial&UINT64_C(0xffffffffffff);
    if(!issuer_matches(issuer.raw,authority))return MTC_CRED_ERR_ISSUER;
    for(i=0;i<policy->revoked_count;++i)
        if(candidate.serial>=policy->revoked[i].first&&candidate.serial<=policy->revoked[i].last)return MTC_CRED_ERR_REVOKED;
    s=validity.body;
    if(!der(&s,&before)||!der(&s,&after)||s.len||!epoch(before,&candidate.not_before)||
       !epoch(after,&candidate.not_after)||candidate.not_before>candidate.not_after||
       now<candidate.not_before||now>candidate.not_after)return MTC_CRED_ERR_DATE;
    while(fields.len){
        if(!der(&fields,&v))return MTC_CRED_ERR_FORMAT;
        if(v.tag==0xa3)extension_body=v.body;
    }
    if(!extension_body.data)return MTC_CRED_ERR_PURPOSE;
    r=extensions(extension_body,expected_dns,expected_dns_len,&candidate.matched_dns);if(r)return r;
    if(!peer_key_valid(spki.raw))return MTC_CRED_ERR_KEY;
    /* Identity and key shape are checked, but subtree trust is still pending. */
    candidate.peer_spki=spki.raw;out->candidate=candidate;
    out->proof_wire=proof_wire;out->inclusion=proof.inclusion;
    out->start=proof.start;out->end=proof.end;out->entry_len=written;return 0;
}
int mtc_standalone_verify_credential(const MtcAuthority *authority,
    const uint8_t *certificate,size_t certificate_len,const char *expected_dns,size_t expected_dns_len,
    uint64_t now,const MtcCredentialPolicy *policy,MtcCredentialWorkspace *workspace,MtcVerifiedCredential *out)
{
    MtcCredentialPrepared prepared;uint8_t leaf[32];int r;
    if(out)memset(out,0,sizeof(*out));
    if(!out)return MTC_CRED_ERR_ARGUMENT;
    lab_trace_mark(LAB_EV_MTC_PARSE_BEGIN);
    r=mtc_credential_prepare_unverified(authority,certificate,certificate_len,expected_dns,
        expected_dns_len,now,policy,workspace,&prepared);
    lab_trace_mark(LAB_EV_MTC_PARSE_END);
    if(r)return r;
    lab_trace_mark(LAB_EV_MERKLE_BEGIN);
    if(mtc_merkle_leaf_hash(workspace->entry,prepared.entry_len,leaf))return MTC_CRED_ERR_CRYPTO;
    if(mtc_merkle_evaluate(leaf,prepared.candidate.index,prepared.start,prepared.end,
        prepared.inclusion.data,prepared.inclusion.len,prepared.candidate.subtree_root))
        return MTC_CRED_ERR_INCLUSION;
    lab_trace_mark(LAB_EV_MERKLE_END);
    lab_trace_mark(LAB_EV_COSIGN_BEGIN);
    r=mtc_auth_verify_subtree(authority,prepared.proof_wire.data,prepared.proof_wire.len,
        prepared.candidate.subtree_root,now,&prepared.candidate.signer_mask);
    lab_trace_mark(LAB_EV_COSIGN_END);
    if(r==MTC_AUTH_ERR_POLICY||r==MTC_AUTH_ERR_DATE)return MTC_CRED_ERR_AUTHORITY;
    if(r==MTC_AUTH_ERR_CRYPTO)return MTC_CRED_ERR_CRYPTO;
    if(r||prepared.candidate.signer_mask!=3)return MTC_CRED_ERR_SIGNATURE;
    prepared.candidate.verified=1;*out=prepared.candidate;return 0;
}
