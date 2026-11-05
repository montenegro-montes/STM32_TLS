# MTC landmark inside TLS: modes 12 and 13

## Status and scope

The operator confirmed the offline mode-12 contract (11 cases, 206 checks,
zero failures) and both real mode-13 TLS profiles on 2026-10-21. The P-256
and SecP256r1MLKEM768 runs reached the final breakpoint with client PASS,
landmark store result 0, native TLS checks and application success. Separate
host server/capture records were completed. The agent did not build, flash
or operate the board. See the [functional validation record](functional-validation.md)
for evidence limits. Select each firmware mode/group explicitly when reproducing.

The landmark binding sends the group identifier `caID.2.1.1` in ClientHello
and requires the exact individual identifier `caID.1.1.1` in EncryptedExtensions.
A bare CA ID, group echo, other landmark or missing/duplicate extension fails.
Only a complete credential covered by the independently pinned subtree store
can install the peer P-256 key. The adapter does not set native peer-authentication
flags: wolfSSL still verifies CertificateVerify and Finished. PSK/resumption,
TLS 1.2, DTLS, mutual authentication and fallback remain disabled in this profile.
The lab store contains both subtrees `[0,8)` and `[8,16)` from the pinned public
N=16 snapshot. Its SHA-256 digest is a local trust decision. Firmware does not
authenticate RP checkpoint evolution, publication, consistency or freshness;
this test cannot establish production landmark trust. No private key is embedded.

## 1. Offline adapter contract (mode 12)

Refresh `firmware/wolfSSL_TLS13` in STM32CubeIDE. In `Core/Src/main.c`, set
`LAB_RUN_TLS13` to `12`, clean/build Release, flash and break at the `__NOP()`
after `test_mtc_tls_landmark_run()`. No host, Docker or serial bridge is needed.
Mode 12 first reruns mode 11 and its earlier offline regressions. It then checks
group offer, individual selection, landmark credential/key import, native
authentication flags, malformed selections/certificates and root mismatch.

Expected debugger values: `mtc_tl_done=1`, `mtc_tl_passed=1`,
`mtc_tl_result=0`, `mtc_tl_completed=11`, `mtc_tl_checks=206`,
`mtc_tl_expected_checks=206`, `mtc_tl_failures=0`,
`mtc_tl_regression_result=0`. Save `mtc_tl_case`, `mtc_tl_first_failure`,
`mtc_tl_actual` and `mtc_tl_expected` if it fails. This is a contract test,
not a handshake. The historical offline fixture clock is used only here.

## 2. Real P-256 and hybrid landmark TLS (mode 13)

Set `LAB_RUN_TLS13` to `13`. The provided branch calls
`mtc_network_landmark_fixture_run(&hlpuart1, MTC_NETWORK_P256)`. Clean/build
Release and flash manually, then set the final breakpoint at the `__NOP()`
after that call. For hybrid, change the argument to `MTC_NETWORK_HYBRID`,
clean/build/flash again and select menu scenario 10. Scenario 9 is P-256.
The launcher auto-checks the matching source-snapshot key used by standalone
and asks for a path only when it is absent or does not match. `--server-key`
remains an explicit override. Use the same matching laboratory key;
the public landmark certificate has the same P-256 SPKI. The launcher checks
the key's public SPKI before starting the server. It also checks the public
certificate hash, MTS1 pin, firmware material hash and real UTC validity.

From the repository root, start the interactive menu and select 9 or 10:

```sh
cd /Users/joseantoniomontenegromontes/STM32CubeIDE/STM32_TLS
./bin/stm32-lab
```

Or use the dedicated runner after the mode-12 board check:

```sh
python3 host/mtc_network_run.py --profile landmark --group P-256 \
  --run --mode12-verified
```

For hybrid replace `P-256` with `SecP256r1MLKEM768` and flash the hybrid
mode-13 build first. At `SERVER READY`, reset the board once, let it RUN and
press Enter. Use one fresh reset for each attempt. The launcher does not
compile or flash; its ELF hash identifies a file, not the bytes on the board.
It owns and stops its bridge and server. Server exit status is not a client PASS.

At the final breakpoint require `mtc_net_profile=2`, `mtc_net_done=1`,
`mtc_net_passed=1`, `mtc_net_result=0`, `mtc_net_landmark_store_result=0`,
`mtc_net_authority_result=0`, `mtc_net_adapter_result=0`,
`mtc_net_offered=1`, `mtc_net_available=1`, `mtc_net_credential_ok=1`,
`mtc_net_signer_mask=0`, `mtc_net_native_certverify_ok=1`,
`mtc_net_native_finished_state_ok=1`, `mtc_net_handshake_ok=1`,
`mtc_net_group_ok=1`, `mtc_net_application_ok=1`,
`mtc_net_close_ok=1`, `mtc_net_cleanup_ok=1`,
`mtc_net_rx_fault=0`, `mtc_net_overflow_count=0`, and
`mtc_net_serial=281474976710656`. Require the negotiated group to equal the
requested group, TLS 1.3 and AES-128-GCM/SHA-256. Save failure stage/native
error and host evidence if any value differs. Never assign expected values
to debugger variables.

The host records its attempted server exchange and transport capture. Current
target timing fields are inclusive HAL-tick milliseconds; they are not CPU
cycles or energy. Resource limits, GPIO acquisition markers and energy
measurements remain separate phases.
