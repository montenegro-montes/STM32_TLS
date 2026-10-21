# STM32 functional validation record

The operator completed the ten-phase functional matrix on 2026-10-21 using the
repository CubeIDE project and final-breakpoint debugger observations. The four
MTC network attempts also have local host/server records. This table records
operator-observed client results; a server exit code alone is never a client
verdict. The agent did not build, flash or operate the board.

Firmware mode (`LAB_RUN_TLS13`) and numbered network menu scenario are separate
selectors. Each mode/group requires its own build and manual flash.

| Phase | Firmware / host | Operator-observed result |
| --- | --- | --- |
| 1 | Mode 8, offline MTC adapter | PASS: 316 checks, zero failures, result 0; earlier regressions passed. |
| 2 | Mode 2, X.509 scenarios 1-5 | PASS: each valid/negative certificate case produced its expected client verdict. |
| 3 | Mode 3, hybrid X.509 scenario 6 | PASS: SecP256r1MLKEM768, application success and `tls_hybrid_passed=1`. |
| 4 | Mode 9, standalone P-256, scenario 7 | PASS: `mtc_net_passed=1`, result 0, credential, native CertificateVerify/Finished, application and cleanup checks. |
| 5 | Mode 9, standalone hybrid, scenario 8 | PASS: same client checks with `MTC_NETWORK_HYBRID` and `mtc_net_group_ok=1`. |
| 6 | Mode 10, offline landmark store | PASS: 440/440 checks, zero failures, result 0. |
| 7 | Mode 11, offline landmark credential | PASS: 1308 checks, zero failures, result 0. |
| 8 | Mode 12, offline landmark TLS adapter | PASS: 11 cases, 206 checks, zero failures, result 0; regression result 0. |
| 9 | Mode 13, landmark P-256, scenario 9 | PASS: profile 2, landmark store result 0, credential, native TLS, application and cleanup checks. |
| 10 | Mode 13, landmark hybrid, scenario 10 | PASS: profile 2, landmark store result 0, native TLS, group, application and cleanup checks. |

Local, ignored host run IDs for phases 4, 5, 9 and 10, respectively:

- `mtc-standalone-P-256-20261021T130718Z-0e9d01`
- `mtc-standalone-SecP256r1MLKEM768-20261021T145932Z-fde33b`
- `mtc-landmark-P-256-20261021T151446Z-a1ce22`
- `mtc-landmark-SecP256r1MLKEM768-20261021T151747Z-b85506`

Those records report `server_completed` with exit code 0. The hybrid landmark
server log reports TLS 1.3, `TLS_AES_128_GCM_SHA256`, and
`SecP256r1MLKEM768`; its server command restricts the group to that value.
The host JSON retains `client_verdict: null` and `negotiated_group: null` because
it does not import debugger values or parse the negotiated group into those
fields. The client PASS and group checks come from the operator's debugger
captures, not from these null host fields. The ELF hash identifies a selected
file; it is not a readback of the flashed board. Raw captures and screenshots
are local evidence and are not included in Git. Historical reference manifests
retain their preparation-time statuses and hashes; they are provenance records,
not the current validation ledger.

Offline modes 8, 10, 11 and 12 are contract/regression checks; they do not by
themselves demonstrate a TLS handshake. Phases 4, 5, 9 and 10 supply the
separate real-TLS client observations. Functional acceptance does not establish
full Draft-07 conformance, production RP provisioning, or performance/energy
results. Dedicated negative native CertificateVerify/Finished controls,
resource characterization, acquisition synchronization and repeatable timing
and energy campaigns are separate future work.

Detailed procedures remain available through `./bin/stm32-lab --phases-help`
and the linked increment guides. Help commands do not open serial or Docker.
