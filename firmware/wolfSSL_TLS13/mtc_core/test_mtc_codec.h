#ifndef STM32_TEST_MTC_CODEC_H
#define STM32_TEST_MTC_CODEC_H
#include <stdint.h>
extern volatile uint32_t mtc_codec_done, mtc_codec_passed;
extern volatile uint32_t mtc_codec_checks, mtc_codec_expected_checks;
extern volatile uint32_t mtc_codec_failures, mtc_codec_first_failure;
extern volatile uint32_t mtc_codec_phase, mtc_codec_vector, mtc_codec_offset;
extern volatile uint32_t mtc_codec_failure_phase, mtc_codec_failure_vector, mtc_codec_failure_offset;
extern volatile int mtc_codec_result, mtc_codec_expected, mtc_codec_actual;
extern volatile int mtc_codec_merkle_result;
int test_mtc_codec_run(void);
#endif
