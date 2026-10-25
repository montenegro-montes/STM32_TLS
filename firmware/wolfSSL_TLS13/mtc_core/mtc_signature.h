#ifndef MTC_SIGNATURE_H
#define MTC_SIGNATURE_H
#include "mtc_codec.h"
/* 0..2 ECDSA, 3..5 ML-DSA, 6..11 SLH-SHA2, 12..17 SLH-SHAKE. */
int mtc_spki_profile(MtcSlice spki);
int mtc_signature_algorithm_profile(MtcSlice algorithm);
int mtc_signature_verify(MtcSlice spki,MtcSlice message,MtcSlice signature,int check_only);
#endif
