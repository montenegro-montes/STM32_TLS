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
#define MTC_TLS_ERR_A2_COVERAGE (-14805)
#define MTC_TLS_MAX_EXTENSIONS 4096u
typedef uint64_t (*MtcTlsClock)(void *argument);
typedef struct {
    const MtcAuthority *authority;
    const MtcCredentialPolicy *policy;
    const char *expected_dns;
    size_t expected_dns_len;
    MtcTlsClock clock;
    void *clock_argument;
    /* Lab A2 only: independently pinned exact valid out-of-subtree certificate. */
    const uint8_t *a2_expected_certificate_sha256;
} MtcTlsConfig;
typedef struct {
    unsigned offered, available, credential_verified, signer_mask;
    /* Exact authenticated CA ID found in a well-formed EE list. This
     * only permits a fresh attempt; it does not authenticate the peer. */
    unsigned standalone_available;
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
