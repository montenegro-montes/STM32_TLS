#ifndef STM32_MTC_TLS_LANDMARK_H
#define STM32_MTC_TLS_LANDMARK_H
#include "mtc_tls.h"
#include "mtc_landmark.h"
/* The immutable store must come from independent, authenticated provisioning.
 * Request caID.2.N.L; require exact server selection caID.1.N.L.
 * Native CertificateVerify and Finished remain mandatory. No fallback.
 * Bind before ClientHello; unbind before wolfSSL_free. */
int mtc_tls_bind_landmark(WOLFSSL *ssl, const MtcTlsConfig *config,
                          const MtcLandmarkStore *store);
#endif
