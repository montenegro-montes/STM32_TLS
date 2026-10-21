#ifndef STM32_MTC_TLS_H
#define STM32_MTC_TLS_H
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include "mtc_credential.h"
#define MTC_TLS_EXTENSION 0xca34u
#define MTC_TLS_ERR_STATE (-14801)
#define MTC_TLS_ERR_WIRE (-14802)
#define MTC_TLS_ERR_NEGOTIATION (-14803)
#define MTC_TLS_ERR_KEY (-14804)
#define MTC_TLS_MAX_EXTENSIONS 4096u
typedef uint64_t (*MtcTlsClock)(void *argument);
typedef struct {
    const MtcAuthority *authority;
    const MtcCredentialPolicy *policy;
    const char *expected_dns;
    size_t expected_dns_len;
    MtcTlsClock clock;
    void *clock_argument;
} MtcTlsConfig;
typedef struct {
    unsigned offered, available, credential_verified, signer_mask;
    uint64_t serial;
    int last_result;
} MtcTlsStatus;
/* Proposed integration for the bare-metal single-connection laboratory.
 * Bind before ClientHello; configuration and referenced objects must remain
 * disjoint, alive and immutable until unbind. Unbind BEFORE wolfSSL_free.
 * Runtime callers supply current time; only offline tests use historical time.
 * No PSK/resumption, client authentication, TLS 1.2, DTLS or fallback profile.
 * Status does not assert CertificateVerify or Finished success. */
int mtc_tls_bind(WOLFSSL *ssl,const MtcTlsConfig *config);
int mtc_tls_unbind(WOLFSSL *ssl);
int mtc_tls_status(WOLFSSL *ssl,MtcTlsStatus *out);
#endif
