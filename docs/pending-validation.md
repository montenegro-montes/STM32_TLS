# Pending STM32 validation phases

Current source is prepared without agent build/test/board execution. Earlier
mode-8 operator evidence (316 checks, zero failures) applies to the earlier
snapshot. The current shared-parser extraction requires a fresh regression.
The selected firmware mode remains 9; help commands never change it or flash.
All comments and instructions are in English.

Firmware mode (`LAB_RUN_TLS13`) and numbered network menu scenario are separate
selectors. Use the repository project `firmware/wolfSSL_TLS13`, clean/build
Release and flash the exact ELF manually. Keep each flashed ELF identity.
No mode-9 or mode-13 handshake PASS, landmark board PASS or energy measurement has been recorded.

| Order | Firmware mode | Host/menu | Final breakpoint | Required observation |
| --- | --- | --- | --- | --- |
| 1 | 8 | None | After `test_mtc_tls_run()` | `mtc_tls_passed=1`, result 0, 316 checks, zero failures; earlier regressions pass |
| 2 | 2 | Existing X.509 scenarios 1-5 | After `test_tls_verification_run()` | Each selected case rejected/accepted as expected; `tls_verify_passed=1` |
| 3 | 3 | Existing hybrid X.509 scenario 6 | After `tls_hybrid_run()` | Exact SecP256r1MLKEM768, application success, `tls_hybrid_passed=1` |
| 4 | 9, `MTC_NETWORK_P256` | Standalone scenario 7 | After `mtc_network_fixture_run()` | `mtc_net_passed=1`; credential/native CertificateVerify/Finished/group/application/close/cleanup checks pass |
| 5 | 9, `MTC_NETWORK_HYBRID` | Standalone scenario 8 | Same | Same with exact SecP256r1MLKEM768 and no classical fallback |
| 6 | 10 | None | After `test_mtc_landmark_run()` | `mtc_lm_passed=1`, result 0, 440 checks, zero failures |
| 7 | 11 | None | After `test_mtc_landmark_credential_run()` | `mtc_lc_passed=1`, result 0, 1308 checks, zero failures |
| 8 | 12 | None | After `test_mtc_tls_landmark_run()` | `mtc_tl_passed=1`, result 0, 11 completed cases, 206 checks, zero failures; all prior offline regressions pass |
| 9 | 13, `MTC_NETWORK_P256` | Landmark scenario 9 | After `mtc_network_landmark_fixture_run()` | `mtc_net_passed=1`, landmark store/credential/native CertificateVerify/Finished/group/application/cleanup checks pass |
| 10 | 13, `MTC_NETWORK_HYBRID` | Landmark scenario 10 | Same | Exact hybrid group, no classical fallback; all other client checks pass |

Offline modes 10, 11 and 12 rerun earlier offline suites. They use explicit fixture
time, not the mode-9 live host clock. Their success does not establish network
negotiation, CertificateVerify or Finished. Keep the selected mode unchanged
until you are ready to build/flash another phase. If a phase fails, preserve
its first error, phase/vector and debugger values before resetting.

For mode 9, close other bridges/serial monitors. Start `./bin/stm32-lab`, select
7 for the first P-256 attempt. The menu checks the matching key in the pinned
source snapshot and asks for a path only if no match is found. Use the
repository Release ELF default. At SERVER READY reset once, let the target
run, then press Enter. For hybrid, rebuild/flash with `MTC_NETWORK_HYBRID` and
select scenario 8. Server status is not a client verdict. Host records link the
backend logs and bridge/boot evidence under `artifacts/mtc-network` and results.

Help commands perform no serial/Docker operations:

```sh
./bin/stm32-lab --phases-help
./bin/stm32-lab --mtc-tls-help
./bin/stm32-lab --mtc-network-help
./bin/stm32-lab --mtc-landmark-help
./bin/stm32-lab --mtc-landmark-credential-help
./bin/stm32-lab --mtc-landmark-tls-help
```

Detailed procedures:

- [Offline adapter](mtc-tls-step.md)
- [Standalone real network](mtc-network-step.md)
- [Landmark store/membership](mtc-landmark-step.md)
- [Complete landmark credential](mtc-landmark-credential-step.md)
- [Landmark TLS adapter and network](mtc-landmark-tls-step.md)

Later work remains explicit: authenticated live RP provisioning and board
landmark handshakes; negative native CertificateVerify/Finished controls;
resource limits, GPIO phase
markers, acquisition synchronization, timing and energy campaigns. The host
metadata's missing timing/energy fields stay null. No experiment, scheduling,
automatic reset/build/flash is triggered by this checklist.

The standalone instruction launcher is also available without loading the
interactive menu or its evidence dependencies:

```sh
./bin/stm32-phases
./bin/stm32-phases --landmark-credential
./bin/stm32-phases --landmark-tls
```
