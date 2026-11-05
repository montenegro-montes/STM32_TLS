# MTC increment 7: real standalone TLS, firmware mode 9

## Status

The operator confirmed both mode-9 standalone network groups on 2026-10-21:
P-256 (scenario 7) and SecP256r1MLKEM768 (scenario 8). Final-breakpoint
client values show `mtc_net_passed=1`, result 0 and the credential, native
CertificateVerify/Finished, group, application and cleanup checks passing.
The host has separate completed server/capture records for each group. The
classical five-case and hybrid X.509 regressions were also operator-confirmed.
The agent did not build, flash or operate the board. See the
[functional validation record](functional-validation.md) for evidence limits.

This implements the restricted local Plants-07/TAI-04 standalone profile, with
P-256 credential signatures and two required signers. Landmark, generic TAI-05,
PSK/resumption, client authentication and fallback are outside this increment.

## 1. Build and flash in STM32CubeIDE

Use the repository project `firmware/wolfSSL_TLS13`, not the original sibling.
Refresh the project. The new sources are inside the existing `mtc_core` source
folder; Release already has its include paths. In `Core/Src/main.c`:

```c
#define LAB_RUN_TLS13 9
```

The mode-9 branch is prepared for the first P-256 run:

```c
(void)mtc_network_fixture_run(&hlpuart1, MTC_NETWORK_P256);
__NOP(); /* Breakpoint: inspect mtc_net_* after the real TLS exchange. */
```

Clean/build Release and flash manually. Set the breakpoint on that final
`__NOP()` only. `tls_verify_case` is unused. Do not stop inside UART or crypto
functions during the attempt. The host must observe a fresh reset after server
readiness; resuming from a previous final breakpoint does not start a new test.

## 2. Start the host

Keep Docker Desktop running with the existing saved MTC-capable image. These
firmware/host changes do not require rebuilding that image. Activate the Python
environment already containing pyserial and close other serial monitors/bridges.
From the repository root:

```sh
cd /Users/joseantoniomontenegromontes/STM32CubeIDE/STM32_TLS
./bin/stm32-lab
```

Select **7: MTC standalone / P-256**. The menu explains the build settings and
checks the one key path in the pinned source snapshot against the public
certificate. It asks for a key path only if no match is found; enter that path
without shell quotes. Press Enter at the ELF prompt to use this repository's Release build.
The menu stops its own bridge while the dedicated launcher owns one fresh
bridge/server attempt. When it finishes, the menu reconnects its bridge and
shows the scenario list again. The key is
not copied. Host preflight checks its public SPKI against the fixed certificate
before starting the network attempt; an unrelated X.509 key cannot be substituted.

For instructions without opening the serial port:

```sh
./bin/stm32-lab --mtc-network-help
```

Alternatively, start the dedicated launcher directly:

```sh
python3 host/mtc_network_run.py --run --mode8-verified
```

If the matching snapshot key is absent, the interactive launcher asks for its
path; use `--server-key /absolute/path/to/key` to supply it explicitly.
Without `--run`, the command only prepares metadata, hashes the ELF and checks
the public key via local OpenSSL; it does not open serial or start Docker.
`--mode8-verified` is the operator's declaration of the completed offline test,
not automated proof. Default ELF is `firmware/wolfSSL_TLS13/Release/wolfSSL_TLS13.elf`.
Override with `--elf` only if you flashed another file. The file hash does not
verify flashed bytes. Override `--image` if no immutable image ID is saved in
`artifacts/image/image-id.txt`; use the STM32 laboratory image with its runner.
`--openssl` selects an existing local executable for public-key matching only.
No toolchain, dependencies or images are installed automatically.

## 3. Authorize one fresh board boot

Once **SERVER READY** appears:

1. Reset the board once and let it RUN.
2. Press Enter in the host terminal after that reset.
3. Wait for the final mode-9 breakpoint; do not reset again in this attempt.

The bridge uses the existing attempt/boot permission protocol and live host UTC.
Default host timeout is 300 seconds including reset confirmation. Handshake,
write, read and shutdown each have a 120-second cooperative phase limit;
cryptographic native calls are not preempted. The existing HELLO/TIME bootstrap
can wait indefinitely if the host cancels before time synchronization; reset the
board before a new explicit attempt. No historical clock fallback is used.

## 4. Read the STM32 verdict

At the final mode-9 breakpoint, require:

```text
mtc_net_done                         1
mtc_net_passed                       1
mtc_net_result                       0
mtc_net_authority_result             0
mtc_net_adapter_result               0
mtc_net_offered                      1
mtc_net_available                    1
mtc_net_signer_mask                  3
mtc_net_credential_ok                1
mtc_net_handshake_ok                 1
mtc_net_native_certverify_ok         1
mtc_net_native_finished_state_ok     1
mtc_net_group_ok                     1
mtc_net_application_ok               1
mtc_net_close_ok                     1
mtc_net_cleanup_ok                   1
mtc_net_rx_fault                     0
mtc_net_overflow_count               0
mtc_net_serial                      281474976710656
```

Require `mtc_net_negotiated_group == mtc_net_requested_group` (23 for P-256),
version TLSv1.3 and AES-128-GCM/SHA-256. These are observations, never assignments.
Native CertificateVerify verifies the imported credential key. Native Finished
checks the transcript. After successful native connect, the probe reads native
state and the client exchanges encrypted `PING`/`GNIP` lines, closes TLS and
cleans up. No authentication flags, native verification code or transcript are
rewritten. A positive result is not negative-control coverage.

On failure, save these values before resetting:

```text
mtc_net_failure_stage
mtc_net_result
mtc_net_native_error
mtc_net_time_result
mtc_net_authority_result
mtc_net_adapter_result
mtc_net_cleanup_result
```

Stages: 0 input, 1 UART start, 2 clock bootstrap, 3 wolfSSL initialization,
4 authority authentication, 5 context/root/SNI/group/bind, 6 native connect,
7 authentication/group observations, 8 write, 9 read, 10 shutdown,
11 cleanup/transport/final acceptance, 12 success.

## Fixtures, evidence and measurements

The public fixture is standalone-0000 from the pinned 16-entry snapshot, for
`server.mtc.example.com`, credential ID `32473.101`. The validity intersection
is 2026-10-16T14:18:14Z through 2026-11-15T14:18:14Z. The host and target reject
invalid live dates. The launcher validates the fixed public header and server
PEM hashes, and the explicitly supplied local key's public SPKI. The key is
mounted read-only into the server container and is not embedded in firmware,
copied into the repository or image, or written to results. No private key was
read or copied by the agent. Policy uses an explicit empty local revocation list.

Host evidence lives under `artifacts/mtc-network/<run-id>/`; backend evidence
lives under `artifacts/results/<attempt-id>/` unless overridden with `--results`.
The final host output links both locations. Negotiated group and client verdict
remain null in host metadata until independently observed. Server exit code 0
never establishes STM32 acceptance. No compute timing, energy, peak-memory or
performance results are generated. Missing measurements remain null.

## Reproduction and further controls

Reproduce the hybrid client with a separate `MTC_NETWORK_HYBRID` build and
menu scenario 8 (or launcher group `--group SecP256r1MLKEM768`). Both groups
have operator-observed functional PASS results. The historical
[negative-control plan](../proposals/mtc-network-client/validation-plan.md)
contains additional tests beyond this completed functional matrix. Dedicated
malformed native CertificateVerify/Finished tests, fragmentation, repeated
runs, resource characterization and measurement campaigns are future work.

The proposal remains historical preparation material. Installed source hashes
and backup location are in `mtc-network-reference.json`. Returning to mode 8
reruns its offline checks; it does not remove the installed network sources.
No commit, push or background execution was performed for this increment.

## Communication and timing evidence

See [capture files, timing boundaries and manual acceptance](communication-evidence.md).
