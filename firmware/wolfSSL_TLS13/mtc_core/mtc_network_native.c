/* Private read-only inspection for wolfSSL af7c4e356a82c6074a4446ff6513596b557ecdc1.
 * Never assigns havePeerVerify, peerAuthGood, handshake state or peer key fields. */
#include <wolfssl/wolfcrypt/libwolfssl_sources.h>
#include <wolfssl/internal.h>
#include "mtc_network_native.h"
#include <string.h>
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
