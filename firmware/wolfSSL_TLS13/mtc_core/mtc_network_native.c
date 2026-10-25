/* Private read-only inspection for wolfSSL af7c4e356a82c6074a4446ff6513596b557ecdc1.
 * Never assigns havePeerVerify, peerAuthGood, handshake state or peer key fields. */
#include <wolfssl/wolfcrypt/libwolfssl_sources.h>
#include <wolfssl/internal.h>
#include "mtc_network_native.h"
#include <string.h>
#include "lab_runtime.h"
#include "signature_material.h"

int lab_signature_profile_supported(unsigned p) { return p<18u && lab_signature_material(p)!=NULL; }
int lab_signature_check(void *connection)
{
    WOLFSSL *ssl=(WOLFSSL*)connection;int p=-1;
    if(!ssl||!ssl->options.havePeerVerify||!ssl->options.peerAuthGood)return -16021;
    switch(ssl->options.peerSigAlgo){
        case ecc_dsa_sa_algo:
            if(ssl->options.peerHashAlgo==sha256_mac)p=0;
            if(ssl->options.peerHashAlgo==sha384_mac)p=1;
            if(ssl->options.peerHashAlgo==sha512_mac)p=2;break;
        case mldsa_44_sa_algo:p=3;break;case mldsa_65_sa_algo:p=4;break;case mldsa_87_sa_algo:p=5;break;
        case slhdsa_sha2_128s_sa_algo:p=6;break;case slhdsa_sha2_128f_sa_algo:p=7;break;
        case slhdsa_sha2_192s_sa_algo:p=8;break;case slhdsa_sha2_192f_sa_algo:p=9;break;
        case slhdsa_sha2_256s_sa_algo:p=10;break;case slhdsa_sha2_256f_sa_algo:p=11;break;
        case slhdsa_shake_128s_sa_algo:p=12;break;case slhdsa_shake_128f_sa_algo:p=13;break;
        case slhdsa_shake_192s_sa_algo:p=14;break;case slhdsa_shake_192f_sa_algo:p=15;break;
        case slhdsa_shake_256s_sa_algo:p=16;break;case slhdsa_shake_256f_sa_algo:p=17;break;
        default:break;
    }
    return p==lab_runtime_signature?0:-16021;
}
int mtc_network_native_status(WOLFSSL *ssl, MtcNetworkNativeStatus *out)
{
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (!ssl) return -1;
    out->peer_certificate = ssl->options.havePeerCert != 0;
    out->certificate_verify = ssl->options.havePeerVerify && ssl->options.peerAuthGood;
    out->finished_state = wolfSSL_is_init_finished(ssl) == 1;
    out->verify_peer = ssl->options.verifyPeer && !ssl->options.verifyNone;
    out->resumed_or_psk = ssl->options.resuming || ssl->options.isPSK;
    out->dtls = ssl->options.dtls != 0;
    out->named_group = ssl->namedGroup;
    return 0;
}
