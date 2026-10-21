#ifndef STM32_MTC_NETWORK_NATIVE_H
#define STM32_MTC_NETWORK_NATIVE_H
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
typedef struct {
    unsigned peer_certificate, certificate_verify, finished_state, verify_peer;
    unsigned resumed_or_psk, dtls, named_group;
} MtcNetworkNativeStatus;
/* Read-only, private-ABI probe for the pinned wolfSSL source version. */
int mtc_network_native_status(WOLFSSL *ssl, MtcNetworkNativeStatus *out);
#endif
