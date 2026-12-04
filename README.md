# STM32_TLS

Detailed timing/energy/byte instrumentation: see
[Handshake instrumentation](docs/handshake-instrumentation.md) for exact
boundaries, nested spans, operation-metrics.csv/json, matched on/off builds
and the manual validation procedure. Existing traces and captures remain readable.

`bin/stm32-analyze` includes these operation times/bytes and available raw or
adjusted sampled energy, with separate capture/statistics CSVs for campaigns.
See [saved-run analysis](docs/run-analysis.md) for commands and availability rules.

## Reproduce the paper's energy results

The companion energy data archive for *Evaluating the Energy Efficiency of
Merkle Tree Certificates in Post-Quantum TLS for IoT* contains the campaign
data, energy audits, isolated-operation traces and figure references. After
extracting the archive, run the following from the extracted `energy/` directory
using Python 3.11 in a virtual environment:

```sh
python -m pip install -r requirements.txt
python -B reproduce.py --verify
python -B reproduce.py
```

The reproduction command generates Tables II and V and the setup, handshake
and application energy figures for Levels I, III and V. The archive's README
describes the source data, timing estimates and optional sensitivity analysis.

## Isolated STM32 client cryptography

After flashing the dedicated mode-15 benchmark ELF and connecting the STM32 UART,
PF13/TGI, and STLINK-V3PWR, run a single SHA-256 smoke capture or all operations in the selected
client-side benchmark ELF (the new EC-check ELF has 32):

```sh
./bin/stm32-crypto-bench --operation-id 6 --run-id sha256-check --allow-power-on
./bin/stm32-crypto-bench --run-id full-01 --allow-power-on
```

The launcher detects both serial ports and the saved benchmark ELF. A stopped full run can continue with `./bin/stm32-crypto-bench --resume --run-id full-01 --allow-power-on`; it reuses recent stable meter conditioning when the recorded checks pass. It accepts
`--uart-port`, `--meter-port`, and `--elf` when a specific device or build must
be selected. Use the `summary` subcommand with `--accept-provisional` for
exploratory averages. After a full run, use the `sensitivity` subcommand on the run directory to
assess hypothetical timing shifts for every saved operation. See
[the isolated-crypto guide](docs/isolated-crypto-energy.md) for the flash step,
wiring, operations, raw evidence, and alignment limitation.

## TLS campaigns without debugger or reset

Build and flash the updated mode-14 firmware once. The default `stm32-measure`
now runs consecutive campaigns over the existing UART/TCP bridge and servers:

```sh
./bin/stm32-measure --warmups 1 --handshakes 5
```

Choose a profile, wait for DONE, then choose another without resetting the board.
For explicit consecutive campaigns, including zero warmups:

```sh
./bin/stm32-measure --scenario-choice 1 --campaign-id 0000000000000101 --warmups 0 --handshakes 3
./bin/stm32-measure --scenario-choice 6 --campaign-id 0000000000000102 --warmups 1 --handshakes 3
```

Use the existing Python environment, Docker image and matching local keys.
`--port` selects the board UART explicitly; `--elf` selects the flashed file.
Scenario IDs 1..10 preserve the classical/hybrid X.509 and MTC cases, including
negative X.509 tests. Results, warmups and errors are retained separately under
`artifacts/measurement/campaign-ID/`. Only successful measured full handshakes
contribute to latency statistics; failed slots are never replaced.

To compile in a fresh output tree using already-generated CubeIDE Release
makefiles and the installed ARM toolchain:

```sh
python3 host/build_firmware.py --output artifacts/campaign-build
```

Flash `artifacts/campaign-build/Release/wolfSSL_TLS13.elf` once, then supply that
path with `--elf`. The helper does not flash or overwrite the normal Release ELF.
A fresh clone first needs an initial Release build in CubeIDE to generate its
ignored makefiles. See [campaign instructions](docs/tls-campaigns.md) for limits,
protocol, exact timing boundaries, the manual two-campaign/error test and checks.

PF13 is LOW outside measured connect loops and throughout warmups. Use
`--no-marker` when no GPIO marker is wanted. VOUT supply control is available in
campaigns: `o` checks/enables VOUT at its existing reference, `p` powers it off,
and `u` changes device setup. VOUT is also checked before each campaign; an ON
supply stays ON without reset. Quit offers to turn it off. Close/release
CubeMonitor-Power during these controls. `--no-meter` skips all meter access.
Campaign current acquisition is automatic after the existing PF13/TGI probe
confirms a matching firmware ACK and subsequent current samples. Close
CubeMonitor-Power, run `./bin/stm32-measure`, and select a TLS profile. The runner
checks the cable before sending the campaign, then records one continuous
software-triggered current stream. It does not treat repeated TGI edges as
acquisition stop/retrigger boundaries. If detection fails, it releases the meter
and waits for Enter so manual acquisition can be started before TLS.
TGI requires PF13 -> TGI, common GND, and the V3PWR **TVCC/T_VCC reference**
connected to target VDDIO (3V3 here); the detailed wiring and ST references are
in [campaign instructions](docs/tls-campaigns.md).
Samples and instrument logs are in each campaign's `power/current.csv` and
`power/capture.json`; `campaign.json` contains capture status and whole-acquisition
energy. This includes warmups, pauses and host/server setup; it is not per-handshake
energy. The hardware detection capture is preserved separately in `power-probe/`.
PCAPs and neighboring keylogs are grouped in `artifacts/pcap/campaign-<id>/`,
using `campaign-<id>-warmup-0001` and `campaign-<id>-measured-0001` through
`...-measured-0010` for one warmup and ten measurements. Measured numbering
starts at one independently of warmups; historical captures remain in place.
For deliberate manual capture in CubeMonitor-Power, enable VOUT, exit leaving it
ON, start capture in the GUI, then run `./bin/stm32-measure --no-meter`.
TGI's falling edge is not treated as acquisition stop or as a sampled
marker; detailed energy requires independently validated alignment.

Offline verification:

```sh
python3 -m unittest discover -s host -p 'test_*.py'
sh ./bin/stm32-measure --help
```

The ARM Release build and offline checks were performed; the board, repeated TLS
handshakes, physical GPIO pulses and energy alignment remain pending hardware
validation. No firmware was flashed or meter operated by the agent.

## Legacy measurement workflow

`./bin/stm32-measure --legacy-reset` preserves the earlier one-selection menu,
direct STLINK-V3PWR capture, optional single-edge synchronization, explicit VOUT
power controls and manual/automatic reset options. Its `c` cleanup still requires
`CLEAN`. Campaigns reuse the VOUT supply controls; acquisition and automatic
target resets remain specific to the legacy workflow.
[Legacy procedure](docs/reset-measurement-menu.md),
[legacy GPIO alignment](docs/optional-gpio-sync.md).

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
agent has not flashed the firmware or independently verified the association
between selected ELF and board contents. The newer campaign firmware was
cross-compiled separately; that does not extend the historical board verdict. See the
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
`python3 host/mtc_network_run.py --run --mode8-verified`. The launcher checks the one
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
offline with `python3 host/energy_campaign.py plan`. It records no power samples and does not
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
## Signature campaigns and phase energy

See [signature campaigns](docs/signature-campaigns.md) for isolated credentials,
firmware provisioning, authentication selection for X.509 and all MTC signature
roles, and estimated per-handshake/phase energy with an optional PF13/TGI origin.

Rebuild the runner once to include its credential scripts, retaining the
existing OpenSSL and providers from `mt-tls-mtc:local`. Prepare/reuse credentials
inside Docker and install their public header automatically, without opening
devices or running TLS:

```sh
docker build -f docker/Dockerfile -t mt-tls-lab:local .
./bin/stm32-measure --prepare-signatures all
```

Follow the exact build and ELF paths printed by that command and flash once.
There is no manual header-copy step. Existing valid bundles are reused, including
those previously generated on the Mac. Generation and advanced server-key checks
use Docker's OpenSSL; the Mac's OpenSSL is not used for these operations.
The last prepared bundle is remembered. Campaign execution requires matching
flashed public material. Each campaign
keeps one Docker container alive and starts a fresh server process with separate
results for every warmup/measured attempt. The owned container is removed when
the campaign ends or is cancelled; TLS sessions are not reused.

V3PWR `RecID: N after Calib` messages retain the instrument record index and any
missing samples. Capture continues instead of failing on that metadata. A stream
with gaps has no whole-campaign energy value. Detailed energy is estimated only
for phases fully covered by consecutive samples; phases crossing gaps remain
unavailable. Trigger latency and clock drift remain uncalibrated.

The ASCII capture rate is selectable: `--meter-rate 1000`, `2000`, `5000`,
`10000`, or `20000` (default). For example:

```sh
./bin/stm32-measure --meter-rate 20000 --warmups 1 --handshakes 3
```

20 kHz gives nominal 50 microsecond sample spacing, not a 50 microsecond timing
accuracy guarantee. Higher rates require a separate binary decoder and are not
enabled by this option. Rates and gaps remain recorded in each capture.

Optional CPU-load synchronization experiment (no TLS): rebuild and flash the
updated mode-14 firmware once, disconnect the debugger, keep PF13-to-TGI,
common GND and TVCC-to-target-VDDIO connections. Close CubeMonitor-Power. Let
the instrument thermally stabilize for a few minutes, then run:

```sh
./bin/stm32-measure --calibrate-sync --meter-rate 20000
```

The updated firmware requests an LSE-referenced MSI clock at boot, retaining
the nominal 80 MHz PLL configuration. The MB1312 NUCLEO-L4R5ZI-P default board
configuration supplies an on-board X2 32.768 kHz crystal (ST UM2179, section
7.10); this reference does not require a debugger or ST-LINK clock output.
PC14/PC15 are reserved for X2 and must not be reassigned as GPIOs. No extra
cable or solder-bridge change is required for the factory X2 configuration.
Custom/modified boards must have their crystal routing checked first.

`Lab_ClockReference_Init()` lives in preserved USER CODE sections of
`Core/Src/main.c`, rather than relying on regenerated CubeMX clock settings.
The `.ioc` nominal 80 MHz PLL frequencies remain valid; preserve the helper and
PC14/PC15 reservation when regenerating code. It enables LSE, waits for the HAL
startup timeout (5 s maximum in this project), enables MSI hardware trimming,
and allows one second for settling before UART/RNG initialization. Settling
time and register readback are not frequency-accuracy measurements.

READY capability `0x2000` reports LSERDY plus MSIPLLEN readback. The Mac prints
`MCU clock: LSE-referenced MSI enabled; nominal CPU 80 MHz` during calibration
and saves `clock_reference` in the calibration/campaign report. If X2 does not
start, the firmware retains its unreferenced clock and remains usable; the Mac
reports that no LSE/MSI reference was confirmed. Debugger-only
`lab_clock_reference_result` values are 1 (reference configured), 0 (disabled),
-1 (LSE startup failure), -2 (existing bypass configuration refused), or -3
(reference readback failed). No debugger is needed for normal operation.

For operator validation: rebuild/flash once, run three 20 kHz calibration
experiments, confirm the reference message and zero missing samples, then compare
the new offsets/drifts/residuals with the preserved unreferenced experiments.
Run two consecutive TLS campaigns and check PASS without a reset. Retain the
new ELF identity: enabling the LSE/reference can change baseline current and
clock timing, so do not silently pool results with older firmware. Do not assume
that the previous roughly -0.35 percent relative drift has disappeared until
the new measurements demonstrate it. The meter and load-response uncertainty
still remain. No new hardware result is claimed by the source changes.

To reproduce the original clock policy, build with
`LAB_USE_LSE_MSI_REFERENCE=0`; use a full target power cycle when comparing
baseline current so prior backup-domain oscillator state is not inherited.
Do not change oscillator trim values merely to force a calibration fit.

The existing device setup and VOUT confirmation are reused. After READY, the
meter is armed before a versioned probe on the existing UART control channel.
Firmware alternates arithmetic and a lighter NOP loop for twelve one-second intervals,
toggles PF13 at each transition, stores DWT/tick timestamps, and sends one report
after the pattern. It returns to command waiting without reset. The experiment
does not configure any new GPIO, run TLS, or generate credentials.

Evidence is saved separately under `artifacts/calibration/sync-*/`: the raw
instrument stream, `power/current.csv`, and `calibration.json` containing MCU
edges and the provisional linear clock fit. Repeat the command at least three
times at the intended campaign sample rate. VOUT remains ON after calibration;
use the regular menu's `p` option to turn it off.

The fit uses approximately 1 ms current bins and eleven matching transitions.
It rejects sample gaps, reset, ambiguous/weak current contrast, DWT/tick
disagreement, excessive residuals, or excessive drift. A failed experiment
does not invent calibration coefficients. Arithmetic/NOP contrast may be too small
on this board; in that case an external switched load is required.
Both intervals keep the CPU clock running, because WFI sleep can stop the DWT
cycle counter. No low-power mode or clock configuration is changed.

Fits remain PROVISIONAL: load response and threshold bias are included in the
offset, fit residuals do not establish absolute timing accuracy, and twelve
seconds cannot certify long-campaign drift. They are saved for comparison and
are not applied automatically to TLS energy. Independent electrical validation
is required before reporting calibrated phase energy. Calibration on another
sampling rate or after hardware/clock changes must be repeated. No hardware
validation of this new experiment is claimed.

To explicitly compare an empirical adjustment in a NEW TLS campaign:

```sh
./bin/stm32-measure --warmups 1 --handshakes 3 --sync-calibration artifacts/calibration/sync-20261024T143553Z-cc89e1/calibration.json
```

Replace that path with the experiment intentionally selected for this board,
clock configuration, wiring, voltage, instrument and sample rate. The example
uses 20 kHz, the menu default. This explicit selection overrides automatic
discovery. There is no averaging across experiments. The original `power/current.csv` and MCU timings
are preserved. `phase-energy.csv/json` remain the unadjusted estimates;
`phase-energy-adjusted.csv/json` contain separate empirical estimates using
`sample_time = offset + scale * MCU_elapsed`. The whole-acquisition integration
is unchanged. Phases that map outside the sample span or across gaps remain
unavailable. Missing or invalid adjustment data never silently falls back to
an unadjusted campaign.

The input JSON and source hash are pinned in `sync-calibration.json` and
`campaign.json`; adjusted CSV rows retain the adjustment hash, offset and scale.
`attempts.csv` keeps separate raw/adjusted handshake-energy fields. Capture rate,
voltage, meter identity/firmware, nominal MCU clock and LSE-reference readback
must match; source calibration current-file hashes are checked before use.
These checks cannot prove the same physical target, unchanged wiring,
temperature, or flashed firmware, so those remain operator responsibilities.
Changing the target/clock/wiring or sampling rate requires a new experiment.

Normal startup with a V3PWR automatically looks for the latest compatible
`artifacts/calibration/sync-*/calibration.json`, ordered by its generated UTC
directory name. It checks the current meter identity/firmware, voltage, sample
rate and firmware READY clock-reference state before selecting an experiment.
Actual campaign anchor/clock checks run again before TLS. If no usable experiment
exists, the separate calibration routine runs before the TLS menu; a successful
provisional fit is then selected automatically. This may require confirmation to
enable VOUT, using the existing power control. Board/clock/wiring assumptions and
provisional uncertainty still apply; auto-selection is not electrical validation.
If calibration fails, the program explicitly continues without correction,
preserving the existing raw TLS/current workflow. `--no-meter` skips this setup.
Use `--no-auto-sync` to retain unadjusted estimates without searching or collecting
an experiment, or `--sync-calibration PATH` to override the automatic choice.
Device reconfiguration clears automatic selection and repeats discovery.

Existing offline analyzer output remains the unadjusted estimate; use the
explicitly named adjusted CSV/JSON to compare corrected windows. Adjusted
results remain ESTIMATED, with `clock_drift_calibrated=false` and
`trigger_latency_calibrated=false`: the empirical fit is not independent
electrical validation, and its residual is not absolute timing uncertainty.

Normal `./bin/stm32-measure` startup prepares or verifies ALL signature profiles
and their X.509 D=2/3/4 fixtures through Docker before opening devices or showing
the TLS menu, even if some profiles/depths will not be used in that session.
The same preparation is available explicitly as `--prepare-signatures all`.
Valid existing bundles and chains are reused. If new root/public firmware
material is generated, startup exits with build/flash instructions; restart
after flashing. Adding only intermediate chains to existing valid roots does
not rotate the trust anchor. Alternatively use menu `g` to prepare
all profiles or only the selected one. Selecting a TLS option automatically
creates missing credentials for all signatures. Existing bundles and
baseline keys are never replaced. Missing MT encoder discovery can be resolved
with `--mt-source /path/to/MT`.

After flashing, run the menu with the ELF you built:

```sh
./bin/stm32-measure --image mt-tls-lab:local --elf /path/to/your/wolfSSL_TLS13.elf --warmups 0 --handshakes 1 --handshake-timeout 120 --attempt-timeout 300
```

Menu `a` changes signatures, including authority/cofirmant signatures for MTC.
Menu `d` selects X.509 depth D=2, D=3 (default), or D=4. D counts root and
server: root/server, root/intermediate/server, or root/intermediate1/intermediate2/server.
The active selection appears in the menu and the pre-campaign summary. It does
not change MTC credentials, protocol selections or authority/cofirmant topology.

X.509 chains are generated by the existing credential-preparation process for
ALL profiles before device setup/current capture, under `artifacts/x509-chains/`.
`--prepare-signatures all` includes both MTC profile credentials and every X.509
depth. Explicit `--prepare-signatures selected` prepares every depth for only
the selected signature; normal startup still ensures all profiles are ready.
Campaigns only consume prepared fixtures: missing/changed chains cause a clear
failure, not generation during a measurement. Standalone `--calibrate-sync`
remains independent of credential generation. D=2 reuses the original
generated-profile X.509 fixtures. D=3 and D=4 reuse that exact root and server
private key; intermediates use the selected signature algorithm. The server
leaf issuer/signature necessarily changes with D. KEX group, TLS suite and
server CertificateVerify signature profile remain independent of depth.
Intermediate CA certificates have critical BasicConstraints with pathLen 0
(D=3), or pathLen 1 then 0 (D=4), and critical keyCertSign/cRLSign KeyUsage.
Leaves retain CA=false, digitalSignature, serverAuth and DNS SAN extensions.
No AIA download source is added. Existing roots, signature bundles and MTC
public headers are not replaced by depth generation.

Only the root DER is provisioned as client trust. Each attempt already creates
a fresh wolfSSL context/CertManager, loads only that root and frees the context;
no intermediate cache is carried to the next attempt. Tickets/session caching
remain disabled. OpenSSL serves the leaf via `-cert` and ordered intermediates
via `-cert_chain`: exactly 1, 2 or 3 certificates for D=2, 3 or 4, without the root.
The PCAP analyzer checks the pinned certificate order/count/root exclusion.
Depth and deliberate omission are recorded in campaign JSON, attempt/phase CSVs,
server configuration and offline campaign reports; statistics stay campaign-scoped.
The selected authentication signature is recorded alongside depth as
`signature_profile` in `campaign.json`, individual `*-host.json` files (including
failed attempts), `attempts.csv`, raw/adjusted phase-energy CSV/JSON and offline
capture/statistics CSVs. Server configuration retains the signature profile and
requested TLS signature scheme. For MTC, X.509 depth is null/not applicable.
The runner rejects preparation that changes the frozen signature/depth during
a campaign; offline aggregation also rejects conflicting attempt identities.
The legacy reset workflow remains D=2.

Build the updated runner image once:

```sh
docker build -f docker/Dockerfile -t mt-tls-lab:local .
```

Rebuild/flash the current firmware for the enlarged handshake-message bound
(196608 bytes, allowing three large SLH-DSA certificates). The verifier's
existing chain-depth bound is 9, sufficient for D=4. This does not establish
that every PQ profile fits or succeeds on the MCU; verify the actual build and
board result before treating any configuration as supported.

Operator-run Docker loopback TLS verification (no board or meter):

```sh
./bin/stm32-measure --check-x509-depths --signature 'P-256/SHA-256'
```

This prepares/reuses D=3/4 alongside D=2, checks identical root/server SPKI,
performs fresh TLS 1.3 client connections with root-only trust, hostname/path
verification enabled and default CA path/store disabled, and checks failure
when each required intermediate is omitted. Results/logs are saved under
`artifacts/x509-depth-checks/check-*/`. Docker success establishes only OpenSSL
interoperability; it is not a wolfSSL/STM32 or energy result.

Manual STM32 acceptance sequence, without resetting between commands:

```sh
./bin/stm32-measure --scenario-choice 1 --x509-depth 2 --warmups 0 --handshakes 1
./bin/stm32-measure --scenario-choice 1 --x509-depth 3 --warmups 0 --handshakes 1
./bin/stm32-measure --scenario-choice 1 --x509-depth 4 --warmups 0 --handshakes 1
./bin/stm32-measure --scenario-choice 1 --x509-depth 3 --x509-omit-intermediate 1 --warmups 0 --handshakes 1
./bin/stm32-measure --scenario-choice 1 --x509-depth 4 --x509-omit-intermediate 1 --warmups 0 --handshakes 1
./bin/stm32-measure --scenario-choice 1 --x509-depth 4 --x509-omit-intermediate 2 --warmups 0 --handshakes 1
```

For the first three, require matching STM32 PASS, handshake_success=true and
PCAP chain counts 1/2/3 with no root. For omission cases, require a client
certificate/path verification failure and handshake_success=false, not merely
a server error or timeout. The normal valid scenario must report FAIL in these
deliberately incomplete-chain tests; they are retained as errors and excluded
from successful measurement statistics. Re-run complete D=3/4 afterwards to
check recovery. Compare depth energy with the same signature, group, suite,
server key, firmware, warmup policy and acquisition settings. Do not pool
different D values. These checks are prepared for operator execution; the code
change itself does not claim the board has passed them.

All 12 profiles are generated uniformly, including a new isolated P-256/SHA-256
profile. Normal campaigns use these generated credentials for X.509 and MTC.
The original P-256 reference files are preserved for the legacy workflow.
An older bundle without `profile-00` is retained and a fresh complete bundle is
generated. Rebuild and flash the updated firmware once to select generated
P-256 explicitly; its public header is installed automatically.
Before starting TLS, the selected ELF must contain the bundle's public material;
this file check does not verify the bytes flashed on the board.
Add `--no-meter` for TLS/timing only. Offline crypto/build success does not
establish support in the selected Docker server or physical board validation.

### Application exchange after the handshake

All X.509 and MTC modes send exactly 1000 application bytes from the STM32
to the server and 1000 bytes back (2000 total). Each block includes its final
LF byte; TLS record headers, authentication tags and UART framing are additional.
The request is a deterministic numeric line; the response reverses its 999
content bytes and retains the final LF, preserving the existing OpenSSL
`s_server -rev` backend. Firmware verifies the entire response and handles
partial TLS reads/writes. Python servers verify the entire request.
The OpenSSL backend reverses the received line; PCAP analysis verifies both
directions against the expected payload.

This exchange belongs to `application_inclusive`, outside the handshake marker
and `tls_handshake` interval. Do not compare its application energy directly
with historical PING/PONG runs. The analyzer retains support for those captures.
The Docker configuration records `application_exchange=reverse-line-1000-v1`
and `application_bytes_per_direction=1000`.

Rebuild the application image, then rebuild and flash the firmware in CubeIDE
before starting a new campaign (credentials do not need regeneration):

```bash
docker build -f docker/Dockerfile -t mt-tls-lab:local .
./bin/stm32-measure
```

These changes have not been built or exercised on the board by the editor.


The signature/scenario matrix supports Ctrl+C and checkpoint-based restart:
see [restartable campaign matrix](docs/campaign-matrix.md). Repeating the same
command resumes the unfinished combination after checking firmware/inputs;
completed campaigns are preserved.


V3PWR acquisitions now include initial thermal settling and internal calibration
before TGI arming; see [meter preparation](docs/v3pwr-conditioning.md).
