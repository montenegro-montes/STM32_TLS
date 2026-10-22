#include "mtc_landmark_credential.h"
#include "lab_trace.h"
#include "mtc_credential_internal.h"
#include <string.h>
int mtc_landmark_verify_credential(const MtcAuthority *authority,
    const MtcLandmarkStore *store,const uint8_t *selected_id,size_t selected_id_len,
    const uint8_t *certificate,size_t certificate_len,const char *expected_dns,size_t expected_dns_len,
    uint64_t now,const MtcCredentialPolicy *policy,MtcCredentialWorkspace *workspace,MtcVerifiedCredential *out)
{
    MtcCredentialPrepared prepared;MtcLandmarkEvidence membership;int r;
    if(out)memset(out,0,sizeof(*out));
    if(!authority||!store||!selected_id||!certificate||!expected_dns||!policy||!workspace||!out)
        return MTC_CRED_ERR_ARGUMENT;
    if(!mtc_authority_is_current(authority,now))return MTC_CRED_ERR_AUTHORITY;
    lab_trace_mark(LAB_EV_MTC_PARSE_BEGIN);
    r=mtc_credential_prepare_unverified(authority,certificate,certificate_len,expected_dns,
        expected_dns_len,now,policy,workspace,&prepared);
    lab_trace_mark(LAB_EV_MTC_PARSE_END);
    if(r)return r;
    lab_trace_mark(LAB_EV_LANDMARK_PROOF_BEGIN);
    r=mtc_landmark_verify_entry(authority,store,selected_id,selected_id_len,
        prepared.candidate.index,workspace->entry,prepared.entry_len,
        prepared.proof_wire.data,prepared.proof_wire.len,now,&membership);
    lab_trace_mark(LAB_EV_LANDMARK_PROOF_END);
    if(r)return r;
    if(membership.verified!=1)return MTC_LANDMARK_ERR_STATE;
    memcpy(prepared.candidate.subtree_root,membership.root,32);
    prepared.candidate.signer_mask=0;prepared.candidate.verified=1;
    *out=prepared.candidate;return 0;
}
