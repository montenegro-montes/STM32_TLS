#ifndef USER_SETTINGS_H
#define USER_SETTINGS_H

/* Build with -DLAB_TLS_METRICS=0 for the matched instrumentation overhead check. */
#ifndef LAB_TLS_METRICS
#define LAB_TLS_METRICS 1
#endif

/* STM32L4R5ZI-P - wolfSSL TLS 1.3 */

/* Bare-metal platform */
#define WOLFSSL_NO_SOCK
#define SINGLE_THREADED
#define NO_FILESYSTEM
#define NO_WRITEV
#define NO_OLD_RNGNAME

/* TLS 1.3 */
#define WOLFSSL_TLS13
#define NO_OLD_TLS
#define HAVE_HKDF

/* Cryptography */
#define HAVE_ECC
#define HAVE_CURVE25519
#define HAVE_AESGCM
#define WOLFSSL_SHA256

/* Disable unnecessary algorithms */
#define NO_MD5
#define NO_SHA
#define WOLFSSL_SHA512
#define WOLFSSL_SHA384
#define HAVE_ECC384
#define HAVE_ECC521
/* Server authentication verification; no PQ private keys/signing on the MCU. */
#define WOLFSSL_HAVE_MLDSA
#define WOLFSSL_MLDSA_NO_SIGN
#define WOLFSSL_MLDSA_NO_MAKE_KEY
#define WOLFSSL_MLDSA_VERIFY_SMALL_MEM
#define WOLFSSL_HAVE_SLHDSA
#define WOLFSSL_SLHDSA_SHA2
#define WOLFSSL_SLHDSA_VERIFY_ONLY
/* Exclude fast parameter sets for both SHAKE and SHA2 from the firmware. */
#define WOLFSSL_SLHDSA_PARAM_NO_128F
#define WOLFSSL_SLHDSA_PARAM_NO_192F
#define WOLFSSL_SLHDSA_PARAM_NO_256F
#define WOLFSSL_SLHDSA_PARAM_NO_SHA2_128F
#define WOLFSSL_SLHDSA_PARAM_NO_SHA2_192F
#define WOLFSSL_SLHDSA_PARAM_NO_SHA2_256F
/* MTC standalone carries two SLH-DSA cosignatures in one credential. */
#define MAX_CERT_WIRE_SZ 131072
/* Three on-wire X.509 certificates can each carry an SLH-DSA-256s signature. */
#define MAX_HANDSHAKE_SZ 196608
#define NO_RSA
#define NO_DH
#define NO_DSA
#define NO_PWDBASED
#define NO_DES3

/* Software implementations */
#define NO_ASM

/* Hardware seed source for the wolfCrypt random number generator */
int stm32_rng_seed(unsigned char* output, unsigned int size);
#define CUSTOM_RAND_GENERATE_SEED stm32_rng_seed


/* TLS over the existing ST-LINK UART laboratory transport. */
#define WOLFSSL_USER_IO
#define HAVE_TLS_EXTENSIONS
#define HAVE_SUPPORTED_CURVES
#define HAVE_SNI

/* Controlled laboratory UTC supplied by the Mac before each TLS connection.
 * Not authenticated; no certificate verification bypass is enabled. */
#include <time.h>
time_t uart_tls_time(time_t* timer);
#define XTIME uart_tls_time

#include <stdint.h>
int64_t uart_tls_time_ms(void);
#define XTIME_MS(t) uart_tls_time_ms()

// PQC HYBRID
#define WOLFSSL_HAVE_MLKEM
#define WOLFSSL_PQC_HYBRIDS
#define WOLFSSL_SHA3
#define WOLFSSL_SHAKE128
#define WOLFSSL_SHAKE256
#define WOLFSSL_NO_ML_KEM_512
#define WOLFSSL_NO_ML_KEM_1024
#define WOLFSSL_SMALL_STACK
#define WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM
#define WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM


#endif
