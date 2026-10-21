/* UNAPPLIED PROPOSAL: include the pinned upstream source once, without copying. */
#define TLSX_GetRequestSize mtc_native_TLSX_GetRequestSize
#define TLSX_WriteRequest mtc_native_TLSX_WriteRequest
#define TLSX_Parse mtc_native_TLSX_Parse
#include "../../../third_party/wolfssl/src/tls.c"
#undef TLSX_GetRequestSize
#undef TLSX_WriteRequest
#undef TLSX_Parse
#include "mtc_tls_port.h"
int TLSX_GetRequestSize(WOLFSSL *s,byte m,word32 *n)
{return mtc_tls_extensions_size(s,m,n,mtc_native_TLSX_GetRequestSize);}
int TLSX_WriteRequest(WOLFSSL *s,byte *p,byte m,word32 *n)
{return mtc_tls_extensions_write(s,p,m,n,mtc_native_TLSX_WriteRequest);}
int TLSX_Parse(WOLFSSL *s,const byte *p,word16 n,byte m,Suites *suites)
{return mtc_tls_extensions_parse(s,p,n,m,suites,mtc_native_TLSX_Parse);}
