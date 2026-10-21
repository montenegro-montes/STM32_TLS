/* UNAPPLIED PROPOSAL: preserve native transcript, CertificateVerify and Finished. */
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/internal.h>
#include "mtc_tls_port.h"
#define ProcessPeerCerts mtc_tls_process_peer_certs
#include "../../../third_party/wolfssl/src/tls13.c"
#undef ProcessPeerCerts
