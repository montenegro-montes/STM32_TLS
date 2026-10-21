/* Restricted pinned MTS1 trust import and landmark membership, not TLS. */
#include "mtc_landmark.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <string.h>
#define PROVISIONED UINT32_C(0x4d544c4d)
static uint64_t read_number(const uint8_t *p, unsigned n)
{
    uint64_t value=0; unsigned i;
    for(i=0;i<n;++i)value=(value<<8)|p[i];
    return value;
}
static int interval_valid(uint64_t start,uint64_t end)
{
    uint64_t alignment=1;
    if(start>=end||end>=MTC_MERKLE_UINT48_LIMIT)return 0;
    while(alignment<end-start)alignment<<=1;
    return start%alignment==0;
}
static int store_current(const MtcLandmarkStore *store,uint64_t now)
{
    if(!store||store->provisioned!=PROVISIONED||!store->count||
       store->count>MTC_LANDMARK_MAX_SUBTREES||!store->ca_binary_len||
       store->ca_binary_len>MTC_CODEC_MAX_SIGNER_ID||!store->log_number||
       !store->retained_landmark||store->retained_landmark>=MTC_MERKLE_UINT48_LIMIT)
        return MTC_LANDMARK_ERR_STATE;
    if(store->valid_from>store->valid_until||now<store->valid_from||now>store->valid_until)
        return MTC_LANDMARK_ERR_DATE;
    return 0;
}
int mtc_landmark_import(const MtcAuthority *authority,
    const MtcLandmarkProvision *provision,const uint8_t *mts1,size_t length,
    uint64_t now,MtcLandmarkStore *out)
{
    MtcLandmarkStore candidate;uint8_t digest[32];size_t count,i;const uint8_t *p;
    if(out)memset(out,0,sizeof(*out));
    if(!authority||!provision||!mts1||!out)return MTC_LANDMARK_ERR_ARGUMENT;
    if(length>MTC_LANDMARK_MAX_MTS1)return MTC_LANDMARK_ERR_LIMIT;
    if(!mtc_authority_is_current(authority,now))return MTC_LANDMARK_ERR_SCOPE;
    if(!provision->ca_binary_len||provision->ca_binary_len>MTC_CODEC_MAX_SIGNER_ID||
       provision->ca_binary_len!=authority->ca_binary_len||
       memcmp(provision->ca_binary,authority->ca_binary,provision->ca_binary_len)||
       !provision->log_number||provision->log_number!=authority->log_number||
       !provision->retained_landmark||provision->retained_landmark>=MTC_MERKLE_UINT48_LIMIT)
        return MTC_LANDMARK_ERR_SCOPE;
    if(provision->valid_from>provision->valid_until||now<provision->valid_from||
       now>provision->valid_until)return MTC_LANDMARK_ERR_DATE;
    if(length<6||memcmp(mts1,"MTS1",4))return MTC_LANDMARK_ERR_FORMAT;
    count=(size_t)read_number(mts1+4,2);
    if(!count||count>MTC_LANDMARK_MAX_SUBTREES)return MTC_LANDMARK_ERR_LIMIT;
    if(length!=6+count*46u)return MTC_LANDMARK_ERR_FORMAT;
    memset(&candidate,0,sizeof(candidate));p=mts1+6;
    for(i=0;i<count;++i,p+=46){
        MtcLandmarkSubtree *sub=&candidate.subtrees[i];
        if(read_number(p,2)!=provision->log_number)return MTC_LANDMARK_ERR_SCOPE;
        sub->start=read_number(p+2,6);sub->end=read_number(p+8,6);
        if(!interval_valid(sub->start,sub->end)||
           (i&&sub->start<candidate.subtrees[i-1].end))return MTC_LANDMARK_ERR_FORMAT;
        memcpy(sub->root,p+14,32);
    }
    if(wc_Sha256Hash(mts1,(word32)length,digest))return MTC_LANDMARK_ERR_CRYPTO;
    if(memcmp(digest,provision->mts1_sha256,32))return MTC_LANDMARK_ERR_PIN;
    candidate.ca_binary_len=provision->ca_binary_len;
    memcpy(candidate.ca_binary,provision->ca_binary,provision->ca_binary_len);
    candidate.log_number=provision->log_number;candidate.retained_landmark=provision->retained_landmark;
    candidate.valid_from=provision->valid_from>authority->valid_from?provision->valid_from:authority->valid_from;
    candidate.valid_until=provision->valid_until<authority->valid_until?provision->valid_until:authority->valid_until;
    candidate.count=count;candidate.provisioned=PROVISIONED;*out=candidate;return 0;
}
static size_t arc(uint8_t *out,uint64_t value)
{
    uint8_t reverse[7];size_t n=0,i;
    do{reverse[n++]=(uint8_t)(value&127u);value>>=7;}while(value);
    for(i=0;i<n;++i)out[i]=(uint8_t)(reverse[n-1-i]|(i+1<n?128u:0u));
    return n;
}
int mtc_landmark_anchor_id(const MtcLandmarkStore *store,unsigned kind,
    uint64_t now,uint8_t *out,size_t capacity,size_t *written)
{
    uint8_t encoded[MTC_LANDMARK_MAX_ID];size_t n;int ret;
    if(written)*written=0;
    if(!store||!out||!written||(kind!=1&&kind!=2))return MTC_LANDMARK_ERR_ARGUMENT;
    ret=store_current(store,now);if(ret)return ret;
    n=store->ca_binary_len;memcpy(encoded,store->ca_binary,n);
    n+=arc(encoded+n,kind);n+=arc(encoded+n,store->log_number);
    n+=arc(encoded+n,store->retained_landmark);
    if(n>capacity)return MTC_LANDMARK_ERR_LIMIT;
    memcpy(out,encoded,n);*written=n;return 0;
}
int mtc_landmark_verify_entry(const MtcAuthority *authority,
    const MtcLandmarkStore *store,const uint8_t *selected_id,size_t id_len,
    uint64_t index,const uint8_t *entry,size_t entry_len,
    const uint8_t *proof_wire,size_t proof_len,uint64_t now,MtcLandmarkEvidence *out)
{
    MtcProofView proof;MtcLogEntryView parsed;MtcLandmarkEvidence candidate;
    uint8_t individual[MTC_LANDMARK_MAX_ID],leaf[32];size_t n,i;int ret;
    const MtcLandmarkSubtree *trusted=NULL;
    if(out)memset(out,0,sizeof(*out));
    if(!authority||!store||!selected_id||!entry||!proof_wire||!out)return MTC_LANDMARK_ERR_ARGUMENT;
    ret=store_current(store,now);if(ret)return ret;
    if(!mtc_authority_is_current(authority,now)||store->log_number!=authority->log_number||
       store->ca_binary_len!=authority->ca_binary_len||
       memcmp(store->ca_binary,authority->ca_binary,store->ca_binary_len)||
       index>=MTC_MERKLE_UINT48_LIMIT||
       (((uint64_t)store->log_number<<48)|index)<authority->min_serial||
       (((uint64_t)store->log_number<<48)|index)>authority->max_serial)
        return MTC_LANDMARK_ERR_SCOPE;
    if(entry_len>MTC_MERKLE_MAX_ENTRY_BYTES||proof_len>MTC_CODEC_MAX_PROOF)
        return MTC_LANDMARK_ERR_LIMIT;
    ret=mtc_landmark_anchor_id(store,1,now,individual,sizeof(individual),&n);if(ret)return ret;
    if(id_len!=n||memcmp(selected_id,individual,n))return MTC_LANDMARK_ERR_SELECTION;
    if(mtc_proof_parse(proof_wire,proof_len,&proof)||mtc_log_entry_parse(entry,entry_len,&parsed))
        return MTC_LANDMARK_ERR_FORMAT;
    if(proof.signature_count||parsed.entry_type!=1||
       parsed.extensions.len!=proof.extensions.len||
       (parsed.extensions.len&&memcmp(parsed.extensions.data,proof.extensions.data,parsed.extensions.len)))
        return MTC_LANDMARK_ERR_PROFILE;
    for(i=0;i<store->count;++i)
        if(store->subtrees[i].start==proof.start&&store->subtrees[i].end==proof.end){
            trusted=&store->subtrees[i];break;
        }
    if(!trusted)return MTC_LANDMARK_ERR_SCOPE;
    memset(&candidate,0,sizeof(candidate));
    if(mtc_merkle_leaf_hash(entry,entry_len,leaf))return MTC_LANDMARK_ERR_CRYPTO;
    ret=mtc_merkle_evaluate(leaf,index,proof.start,proof.end,proof.inclusion.data,
        proof.inclusion.len,candidate.root);
    if(ret==MTC_MERKLE_ERR_CRYPTO)return MTC_LANDMARK_ERR_CRYPTO;
    if(ret||memcmp(candidate.root,trusted->root,32))return MTC_LANDMARK_ERR_PROOF;
    candidate.index=index;candidate.start=proof.start;candidate.end=proof.end;
    candidate.verified=1;*out=candidate;return 0;
}
