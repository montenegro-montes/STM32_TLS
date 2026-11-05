/* RAM-only instrumentation. No wolfSSL/HAL headers: safe inside library code. */
#ifndef LAB_METRICS_H
#define LAB_METRICS_H
#include <stdint.h>
#ifndef LAB_TLS_METRICS
#define LAB_TLS_METRICS 1
#endif
enum {
 LAB_M_CV=1, LAB_M_SIGNATURE, LAB_M_ECDHE_KEYGEN, LAB_M_ECDHE_SECRET,
 LAB_M_MLKEM_KEYGEN, LAB_M_MLKEM_DECAPS, LAB_M_X509_CERT,
 LAB_M_X509_SIGNATURE, LAB_M_SERVER_FINISHED, LAB_M_CLIENT_FINISHED,
 LAB_M_FINISHED_HMAC, LAB_M_HKDF, LAB_M_AEAD_ENCRYPT, LAB_M_AEAD_DECRYPT,
 LAB_M_CTX_CREATE, LAB_M_SESSION_CREATE, LAB_M_TLS_CLOSE, LAB_M_LOCAL_FREE,
 LAB_M_TLS_SEND, LAB_M_TLS_RECV, LAB_M_UART_SEND, LAB_M_APP_SEND,
 LAB_M_APP_RECV, LAB_M_MERKLE_HASH, LAB_M_EPHEMERAL_SETUP,
 LAB_M_CTX_CONFIG, LAB_M_SESSION_CONFIG, LAB_M_TX_DRAIN,
 LAB_M_X509_POLICY, LAB_M_TRANSCRIPT_HASH, LAB_M_SIGNATURE_DISPATCH,
 LAB_M_MTC_AUTH_HASH, LAB_M_MTC_SIGNATURE, LAB_M_UART_RX_TOTAL, LAB_M_UART_TX_TOTAL,
 LAB_M_X25519_KEYGEN, LAB_M_X25519_SECRET, LAB_M_CLIENT_HELLO,
 LAB_M_PROCESS_REPLY, LAB_M_SERVER_HELLO, LAB_M_ENCRYPTED_EXTENSIONS,
 LAB_M_UART_RX_FRAME, LAB_M_UART_RX_COPY, LAB_M_UART_TX_BLOCKING
};
typedef struct {
 uint16_t slot, previous; int32_t result; const int *valid;
} LabMetricScope;
LabMetricScope lab_metric_begin(uint8_t kind, uint32_t algorithm, uint16_t position);
int lab_metric_return(LabMetricScope *scope, int result);
void lab_metric_end(LabMetricScope *scope);
void lab_metric_bytes(LabMetricScope *scope, uint32_t bytes);
#if LAB_TLS_METRICS
#define LAB_SCOPE(name,kind,algorithm,position) \
 LabMetricScope name __attribute__((cleanup(lab_metric_end))) = \
 lab_metric_begin(kind,(uint32_t)(algorithm),(uint16_t)(position))
#define LAB_RETURN(name,value) lab_metric_return(&(name),(value))
#define LAB_VALID(name,pointer) ((name).valid=(pointer))
#define LAB_BYTES(name,bytes) lab_metric_bytes(&(name),(bytes))
#else
#define LAB_SCOPE(name,kind,algorithm,position)
#define LAB_RETURN(name,value) (value)
#define LAB_VALID(name,pointer) ((void)0)
#define LAB_BYTES(name,bytes) ((void)0)
#endif
#endif
