#ifndef STM32_MTC_NETWORK_CLIENT_H
#define STM32_MTC_NETWORK_CLIENT_H
#include "main.h"
#include "mtc_tls.h"
#include "mtc_landmark.h"

typedef enum { MTC_NETWORK_P256 = 1, MTC_NETWORK_HYBRID = 2, MTC_NETWORK_X25519_HYBRID = 3 } MtcNetworkGroup;
typedef struct {
    MtcSlice representation_root, ca_certificate, authority_config;
    const MtcTrustPins *pins;
    const MtcCredentialPolicy *policy;
    const char *expected_dns;
    size_t expected_dns_len;
    MtcNetworkGroup group;
    uint32_t phase_timeout_ms;
    const uint8_t *a2_expected_certificate_sha256;
} MtcNetworkConfig;

#define MTC_NETWORK_ERR_ARGUMENT (-15001)
#define MTC_NETWORK_ERR_NATIVE (-15002)
#define MTC_NETWORK_ERR_TIMEOUT (-15003)
#define MTC_NETWORK_ERR_UART (-15004)
#define MTC_NETWORK_ERR_GROUP (-15005)
#define MTC_NETWORK_ERR_HANDSHAKE (-15006)
#define MTC_NETWORK_ERR_APPLICATION (-15007)
#define MTC_NETWORK_ERR_CLEANUP (-15008)
#define MTC_NETWORK_ERR_DISABLED (-15009)

extern volatile uint32_t mtc_net_profile; /* 1 standalone, 2 landmark */
extern volatile uint32_t mtc_net_group_profile; /* 1 P-256, 2 hybrid */
extern volatile int mtc_net_landmark_store_result;
/* 1 only when an explicitly absent local Landmark store selected Standalone
 * before ClientHello; it does not indicate a TLS retry or verification error. */
extern volatile uint32_t mtc_net_landmark_unavailable;
extern volatile uint32_t mtc_net_standalone_available, mtc_net_retry_count;
extern volatile int mtc_net_first_result;
extern volatile uint32_t mtc_net_done, mtc_net_passed, mtc_net_stage, mtc_net_failure_stage;
extern volatile uint32_t mtc_net_handshake_ok, mtc_net_credential_ok, mtc_net_application_ok;
extern volatile uint32_t mtc_net_group_ok, mtc_net_close_ok, mtc_net_cleanup_ok;
extern volatile uint32_t mtc_net_offered, mtc_net_available, mtc_net_signer_mask;
extern volatile uint32_t mtc_net_native_certverify_ok, mtc_net_native_finished_state_ok;
extern volatile uint32_t mtc_net_requested_group, mtc_net_negotiated_group;
extern volatile uint32_t mtc_net_rx_fault, mtc_net_overflow_count, mtc_net_framing_errors;
extern volatile uint64_t mtc_net_serial;
/* HAL tick milliseconds, inclusive of UART waits/interrupts; unobserved=UINT32_MAX. */
extern volatile uint32_t mtc_net_phase_elapsed_ms[12];
extern volatile uint32_t mtc_net_phase_observed_mask, mtc_net_total_elapsed_ms;
extern volatile int mtc_net_result, mtc_net_native_error, mtc_net_time_result;
extern volatile int mtc_net_authority_result, mtc_net_adapter_result, mtc_net_cleanup_result;
extern char mtc_net_version[24], mtc_net_cipher[80], mtc_net_curve[48];

/* Single foreground invocation; never invoke
 * from an ISR. Inputs/policy/pins are independently provisioned, immutable and
 * disjoint from working storage for the whole invocation. Uses the existing
 * global lab_uart, so no other UART TLS test may run concurrently.
 * Bootstrap inherits the existing indefinite HELLO/TIME wait. Phase deadlines
 * after bootstrap are cooperative; they do not preempt crypto or native calls.
 * No UART printf, historical clock fallback, verification bypass. Inclusive HAL-tick wall metrics only. */
int mtc_network_run(UART_HandleTypeDef *uart, const MtcNetworkConfig *config);
int mtc_network_run_landmark_unavailable(UART_HandleTypeDef *uart,
    const MtcNetworkConfig *config);
int mtc_network_run_local_landmark_expired(UART_HandleTypeDef *uart,
    const MtcNetworkConfig *config, const MtcLandmarkProvision *provision,
    const uint8_t *mts1, size_t mts1_len);
int mtc_network_run_local_landmark_corrupted(UART_HandleTypeDef *uart,
    const MtcNetworkConfig *config, const MtcLandmarkProvision *provision,
    const uint8_t *mts1, size_t mts1_len);
int mtc_network_fixture_run(UART_HandleTypeDef *uart, MtcNetworkGroup group);
int mtc_network_landmark_unavailable_fixture_run(UART_HandleTypeDef *uart,
    MtcNetworkGroup group);
int mtc_network_local_landmark_expired_fixture_run(UART_HandleTypeDef *uart,
    MtcNetworkGroup group);
int mtc_network_local_landmark_corrupted_fixture_run(UART_HandleTypeDef *uart,
    MtcNetworkGroup group);
/* Landmark requires caller-provisioned, immutable MTS1 and metadata. The
 * live clock and pinned digest are checked before ClientHello. */
int mtc_network_run_reconnect(UART_HandleTypeDef *uart,const MtcNetworkConfig *config,
    const MtcLandmarkProvision *provision,const uint8_t *mts1,size_t mts1_len);
int mtc_network_reconnect_fixture_run(UART_HandleTypeDef *uart,MtcNetworkGroup group);
int mtc_network_run_coverage_reconnect(UART_HandleTypeDef *uart,const MtcNetworkConfig *config,
    const MtcLandmarkProvision *provision,const uint8_t *mts1,size_t mts1_len);
int mtc_network_coverage_reconnect_fixture_run(UART_HandleTypeDef *uart,MtcNetworkGroup group);
int mtc_network_run_landmark(UART_HandleTypeDef *uart,const MtcNetworkConfig *config,
    const MtcLandmarkProvision *provision,const uint8_t *mts1,size_t mts1_len);
int mtc_network_landmark_fixture_run(UART_HandleTypeDef *uart,MtcNetworkGroup group);
#endif
