#ifndef STM32_MTC_TLS_PORT_H
#define STM32_MTC_TLS_PORT_H
/* Private, version-pinned port boundary. Include wolfssl/internal.h first.
 * Applications use mtc_tls.h. Native struct layouts remain unchanged. */
typedef int (*MtcNativeSize)(WOLFSSL*,byte,word32*);
typedef int (*MtcNativeWrite)(WOLFSSL*,byte*,byte,word32*);
typedef int (*MtcNativeParse)(WOLFSSL*,const byte*,word16,byte,Suites*);
int mtc_tls_extensions_size(WOLFSSL*,byte,word32*,MtcNativeSize);
int mtc_tls_extensions_write(WOLFSSL*,byte*,byte,word32*,MtcNativeWrite);
int mtc_tls_extensions_parse(WOLFSSL*,const byte*,word16,byte,Suites*,MtcNativeParse);
int mtc_tls_process_peer_certs(WOLFSSL*,byte*,word32*,word32);
#endif
