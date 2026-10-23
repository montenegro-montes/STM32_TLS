# STM32_TLS

## Reset-driven measurement menu

The new `bin/stm32-measure` selects TLS over UART with one mode-14 firmware,
one run per board reset and no debugger. Build/flash mode 14 once, then run
`sh ./bin/stm32-measure --no-meter` to save TLS reports, UART/TCP logs, PCAP and
available timing without connecting the energy meter (`--functional-only` is
also accepted). The menu contains X.509/P-256, X.509/SecP256r1MLKEM768, MTC standalone/P-256,
MTC standalone/SecP256r1MLKEM768, MTC landmark/P-256 and MTC landmark/SecP256r1MLKEM768. Negative
X.509 cases remain in `stm32-lab`.
Menu option `c` lists and clears generated artifacts after an explicit `CLEAN`
confirmation, retaining the active lock, repository firmware and host credentials.
Option `p` switches off only VOUT and verifies OFF between runs. On `q`, the
menu offers to switch VOUT off or leave it unchanged; AUX is preserved.
With a direct V3PWR, selecting TLS now requests a 100 ms target power-cycle
reset before acquisition and requires a fresh board READY. `--manual-reset` or
menu `r` disables it. Without a meter, reset stays manual. If the pulse does
not reboot the MCU, the runner requests manual reset and keeps TLS blocked.

The default workflow prepares automatic STLINK-V3PWR current acquisition through
its PWR virtual COM port. Port detection runs before the TLS menu; if the meter
is not found, startup offers retry, manual selection or continuing without it.
Software triggering remains the default. Optional `--sync-gpio` (or menu `s`)
checks PF13/TGI before TLS and falls back to software capture if unavailable.
With new firmware and the cable, analysis can estimate phase energy; trigger
latency and clock drift remain uncalibrated. See
[optional GPIO synchronization](docs/optional-gpio-sync.md). An external-export backend is also available.
See [the complete procedure](docs/reset-measurement-menu.md). Sources are
prepared; no build, hardware run or tests were executed by the agent.

wolfSSL client for NUCLEO-L4R5ZI-P, carrying TLS over LPUART1/ST-LINK VCP.
The project includes operator-validated offline MTC checks and standalone and landmark TLS network clients for P-256 and SecP256r1MLKEM768.

## Saved-run analysis

`stm32-analyze` combines TLS/PCAP checks, the matching STM32 report and trace,
and automatically available whole-acquisition current/power/energy estimates.
If power data are absent or invalid, it displays an unavailable message.

```sh
chmod +x ./bin/stm32-analyze
./bin/stm32-analyze artifacts/pcap/YOUR_ATTEMPT.pcap artifacts/pcap/YOUR_ATTEMPT.keylog
```

Alternatively use `python3 ./bin/stm32-analyze ...` without changing permissions.
The analyzer locates the matching `power/` directory from the host record and
verifies metadata, hashes and sample continuity. It reports acquisition energy
and, only with the optional retained GPIO anchor, estimated phase energy. Missing/incomplete power data leave the TLS analysis
available with a separate power diagnostic. See [analysis details](docs/run-analysis.md).

## Contents

| Path | Contents |
| --- | --- |
| `firmware/wolfSSL_TLS13/` | STM32CubeIDE project, HAL/CMSIS, configuration, cryptographic tests, and classical/hybrid TLS clients |
| `third_party/wolfssl/` | wolfSSL submodule pinned to the baseline commit |
| `host/` | UART bridge v3, Python servers, generators, and public fixtures |
| `docker/` | Dockerfile, manual-attempt runner, and operator instructions |
| `docs/` | Provenance, validation limits, and import manifest |

## Clone the repository

```sh
git clone --recurse-submodules https://github.com/montenegro-montes/STM32_TLS.git
cd STM32_TLS
```

If cloned without submodules:

```sh
git submodule update --init --recursive
```

wolfSSL 5.9.4 is pinned to `af7c4e356a82c6074a4446ff6513596b557ecdc1`.
Do not use `git submodule update --remote` to reproduce this baseline.

## STM32CubeIDE project

Import `firmware/wolfSSL_TLS13` as an existing project and preserve this directory
layout. The 26 links in `wolfcrypt_port` use relative paths to the submodule.
The wolfSSL paths in CubeIDE are relative to `${ProjDirPath}`; the additional
Eclipse SHA-256 link also points to the repository copy.

The project retains `WOLFSSL_USER_SETTINGS` and `Core/Inc/user_settings.h`.
`Core/Src/main.c` supports `LAB_RUN_TLS13=3`: the hybrid client using
`SecP256r1MLKEM768`, AES-128-GCM, ECDSA/X.509 authentication, hostname checks,
and validity checks. Modes 2, 1, and 0 retain the X.509 cases, classical client,
and cryptographic tests. The Release configuration retains the application
include paths; Debug has fewer include paths in the original baseline and
needs review before it is used for these applications.

The operator completed the ten-phase functional matrix on 2026-10-21. The
agent has not built/flashed the firmware or independently verified the
association between source, selected ELF and board contents. See the
[functional validation record](docs/functional-validation.md) for scope and evidence.
The operator's debugger capture confirms all 535 offline Merkle checks pass.
The operator also confirmed all 1,158 proof/entry codec checks and its Merkle
regression pass. The 109 CA/cosignature checks also passed in the operator's
mode-6 capture. Mode 7 also passed: 1,593 complete-credential checks, zero failures.

## Interactive scenario menu

After preparing the Docker image, use the active Python environment containing
pyserial and run:

```sh
./bin/stm32-lab
```

The launcher waits for the ST-LINK VCP, starts the bridge, and then presents the
scenario menu with the required client settings. It prepares run variables and
ELF hashes automatically. It uses the local `mt-tls-lab:local` image and selects
a current X.509 fixture suite, generating a new private suite under `artifacts/`
if needed. Earlier suites and the firmware's CA remain unchanged. This automatic
fixture selection applies to the interactive menu; an explicit `--fixtures`
path is checked but never replaced. Enter selects Release when exactly one Release build
exists; other builds remain selectable.
Firmware builds, flashing, and resets remain manual. Each attempt requires a
new reset after the server becomes ready and an explicit menu confirmation.
See [the Docker guide](docker/README.md#interactive-host-menu) for the full flow,
logs, and manual checks. The operator has confirmed the host coordination flow;
no image rebuild is needed for host-only changes.
Before opening the serial port, `stm32-lab` checks that the Docker daemon is
available and resolves the selected local image to its immutable ID. It repeats
the image check before a network campaign. These checks do not pull or build an
image. Use `--image` to select another existing local image.

Menu option `x` deletes every generated entry under this checkout's `artifacts/`,
including historical PCAP/UART captures, server results, generated X.509 fixtures
and saved image metadata. It lists the entries and requires typing
`DELETE ARTIFACTS`; cancellation changes nothing. The bridge stops before
deletion, the empty menu lock file remains, and the menu exits. Restart
`./bin/stm32-lab` to begin a new set of runs. Source files, firmware builds,
external `--results` directories and installed Docker images are unaffected.
Without Docker or a connected board, use `./bin/stm32-lab --reset-artifacts`
for the same preview and typed confirmation.

## Validated increment: MTC Merkle core

A bounded wolfCrypt implementation and offline board self-test are prepared in
`firmware/wolfSSL_TLS13/mtc_core/`. Run `./bin/stm32-lab --mtc-merkle-help`
for instructions without opening serial or Docker. Build the repository project
with `LAB_RUN_TLS13=4` and inspect `mtc_selftest_*` after its final breakpoint.
See [the increment procedure](docs/mtc-merkle-step.md) for expected values,
acceptance, regressions and rollback. This is a shared primitive used by the validated standalone and landmark
network clients in modes 9 and 13.

## Validated increment: MTC proof/entry codec

The bounded proof parser and v3 log-entry reconstructor are prepared in
`firmware/wolfSSL_TLS13/mtc_core/`. Run `./bin/stm32-lab --mtc-codec-help`
for the offline procedure, or select `p` in the menu. Build/flash manually with
`LAB_RUN_TLS13=5`, then inspect `mtc_codec_*` at the final breakpoint.
Mode 5 reruns the validated 535-check Merkle regression before the codec tests.
See [the codec procedure](docs/mtc-codec-step.md) for expected counts, public
fixture provenance, local limits and rollback. No Docker image rebuild is
needed. Successful parsing/inclusion does not authenticate a CA or cosignature.

## Validated increment: MTC CA and cosignatures

A pinned direct-root P-256/SHA-256 authority loader and two-required-signer
subtree verifier are prepared in `mtc_core/`. Select firmware mode 6, build/flash
manually and inspect `mtc_auth_*` after its final breakpoint. No host process or
Docker image rebuild is needed. `./bin/stm32-lab --mtc-auth-help` and menu option
`a` show the procedure. See [the CA/cosignature increment](docs/mtc-auth-step.md)
for trust pins, the explicit offline fixture clock, expected counts and limits.
Mode 6 alone does not validate a complete MTC server identity or TLS;
later validated modes cover those separate boundaries.

## Validated complete standalone server credential

The restricted standalone credential verifier binds the expected SAN DNS name,
server purpose, leaf dates, issuer, serial/log, local revocation ranges and peer
key to the authenticated Merkle root and required cosignatures. Select firmware
mode 7, build/flash manually, and inspect `mtc_cred_*` at its final breakpoint.
No host process is required. `./bin/stm32-lab --mtc-credential-help` and menu tool
`c` show the [procedure](docs/mtc-credential-step.md). Numbered menu scenario 7
uses network firmware mode 9; firmware mode 7 is the offline self-test.
Credential verification does not prove TLS key possession or negotiation.

## Laboratory on the Mac

The bridge runs on the host; the VCP is not exposed directly to the container:

```text
STM32 ↔ ST-LINK VCP ↔ host/uart_tcp_bridge.py ↔ TCP ↔ TLS server
```

The preserved defaults are `/dev/cu.usbmodem103`, 115200 baud, TCP
`127.0.0.1:4443`, and TLS hostname `stm32-lab.local`. Confirm the actual port.
The board receives laboratory time from the Mac; the current protocol does not
authenticate that time service and does not replace a production time solution.

Recorded Python dependencies, with no automatic installation:

```sh
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r host/requirements.txt
```

The original public certificates are preserved for traceability. CA/server
private keys are not included in Git. Running the original cases requires the
matching keys from the private local backup: place them locally at
`host/certs/ca-key.pem`, `host/certs/server-key.pem`, and
`host/verification_certs/server-key.pem`, preserving their separation and
permissions. Keep the original baseline intact; the interactive menu creates
separate dated fixtures when validity windows expire.

With those keys and the matching firmware/case, the original commands can be
run from the repository root in separate terminals:

```sh
python3 host/tls_verification_server.py --case valid
python3 host/uart_tcp_bridge.py --port /dev/cu.usbmodem103
```

These commands apply to the classical X.509 case and require selecting its
firmware mode. The Python verification server fixes P-256 and cannot serve the
default hybrid mode. The hybrid case requires OpenSSL with support for
`SecP256r1MLKEM768`, `s_server -rev`, and the client's parameters; parameterized
packaging is prepared in [docker/README.md](docker/README.md), including the
classical cases, hybrid positive case, repetitions, and future MTC server
arguments. The operator reported the existing Docker-backed functional cases working.

`generate_certs.py` remains an explicit CA/baseline tool. The menu can invoke
`generate_verification_fixtures.py` for isolated X.509 suites; this generator
rejects existing directories. The first generator targets the CA header in
`firmware/wolfSSL_TLS13/tls13_lab/`. Use a separate laboratory for a new
generation; preserve earlier fixtures and deliberately update the firmware's
public CA. Do not change global system trust.

The original fixtures are dated October 2026. In particular, their `future`
certificate ceased to be future-dated on October 20 at 20:56:18 UTC. The menu
checks the Mac's actual time before selecting an X.509 suite. See
`host/verification_certs/manifest.json` and `docs/baseline.md`.

## Provenance and validation

The import comes from the verified step-0 backup and preserves the firmware
sources unchanged. Import adaptations are limited to links and paths in the
IDE and two host utilities. Each imported file and its original/final hash
are recorded in `docs/import-manifest.json`.

The full backup, including ELF/map files, wolfSSL Git history, the Python
environment, and laboratory private keys, remains local and private. This
repository supports source recovery; it is not a complete image of the Mac or
the board. Previous functional results were reported by the operator; they are
not new executions of this copy. No performance, peak-memory, or energy
measurement campaign has been validated.

The notices and licenses from ST/CMSIS and the wolfSSL submodule are preserved.

## TLS adapter: offline mode 8

The approved adapter is applied to the active project. Its [mode-8 procedure](docs/mtc-tls-step.md)
checks 19 local cases / 316 assertions and reruns the validated credential tests.
The two port files now include pinned upstream sources through short wrappers;
the wolfSSL submodule and native CertificateVerify/Finished implementations are preserved.
No host process is needed. Use `./bin/stm32-lab --mtc-tls-help` or menu tool `t`.
The operator confirmed mode 8 on the board: 316 checks, zero failures, result 0.
The operator also completed the standalone real-TLS tests in mode 9.
The original [proposal](proposals/mtc-tls-adapter/README.md) is retained as historical review material.

## Standalone MTC network: mode 9

The P-256 client and manual host launcher are installed. Follow the
[mode-9 procedure](docs/mtc-network-step.md). Use menu scenario 7 or
`./bin/stm32-mtc --run --mode8-verified`. The launcher checks the one
key in the source snapshot against the pinned certificate and asks for a path
only when it cannot find a match. `--server-key` remains an explicit override.
The repository Release ELF is selected by default. No Docker rebuild is required
for these host/firmware additions if the existing image has the MTC backend.
The operator validated mode 9 with P-256 and SecP256r1MLKEM768 on the board.
The launcher does not build/flash or infer client PASS from server status.
Energy measurement is separate from functional validation.

## Landmark foundation: offline mode 10

A bounded pinned MTS1 store, exact landmark-ID encoding and entry membership
checks are prepared. See [the offline procedure](docs/mtc-landmark-step.md).
Use `./bin/stm32-lab --mtc-landmark-help` or menu tool `l`. The operator
confirmed 440 checks and earlier regressions on the board. Mode 10 alone does
not establish landmark TLS or generate timing/energy results.

## Complete landmark credential: offline mode 11

The full restricted landmark credential verifier and its 1308 checks are
installed. It shares identity/date/purpose/revocation/key checks with standalone,
then requires exact individual selection and pinned-root membership. See
[the mode-11 procedure](docs/mtc-landmark-credential-step.md). The operator
confirmed 1308 checks, zero failures, result 0. Modes 8 and 9 were also
rechecked. Use `./bin/stm32-lab --phases-help` for the completed functional
sequence. Timing and energy measurements are separate work.

## Communication and timing evidence

See [capture files, timing boundaries and manual acceptance](docs/communication-evidence.md).

The six-profile [energy campaign plan](docs/energy-campaign.md) can be created
offline with `./bin/stm32-energy plan`. It records no power samples and does not
assume a validated connection between the NUCLEO-L4R5ZI-P and STLINK-V3PWR.
Network firmware modes 1, 2, 3, 9 and 13 now record target-side trace events
and send a framed client verdict after TLS cleanup. The menu saves a matching
board report with its raw UART evidence, so a measured run can execute without
debugger breakpoints. These target timestamps cannot yet be converted to
per-stage joules: the V3PWR supply path and physical trace-to-sample alignment
still need validation. See the measurement points and limitations in the plan.


## STM32 landmark TLS: modes 12 and 13

Offline firmware mode 12 checks the landmark TLS adapter. Firmware mode 13
uses the independently pinned laboratory subtree store and the real TLS 1.3
client. Numbered menu scenarios 9 and 10 select landmark P-256 and hybrid.
The operator confirmed mode 12 (11 cases, 206 checks) and both mode-13
network profiles on the board. Follow [the landmark TLS procedure](docs/mtc-landmark-tls-step.md)
for reproduction and [the validation record](docs/functional-validation.md)
for observed results and evidence limits.
