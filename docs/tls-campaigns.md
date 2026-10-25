# Consecutive TLS campaigns without reset

## Existing execution path and changes

The entry point remains `bin/stm32-measure` -> `host/reset_measurement_menu.py`.
It uses `SCENARIOS`, `prepare_server`, `execute_attempt`, `MeasurementBridge`,
`RuntimeControl`, `SessionControl` and `uart_tcp_bridge.py`. Servers, certificates,
verification policy, UART v3 CRC/escaping and TLS DATA frames are retained.
There is no second serial owner or separate TLS implementation.

Previously, main selected `LAB_RUN_TLS13`, `tls_verify_case` and the MTC group
at build/debug time. Mode 14 accepted one SELECT and waited for a reset. The
clients created/freed SSL and context objects, but also initialized/cleaned the
wolfSSL library each time; TIME bootstrap had no deadline. The old GPIO mode was
a single pre-TLS rising edge held until reset, not a per-handshake pulse.

Now mode 14 initializes HAL, clocks, LPUART1 and hardware RNG once in main, holds
wolfSSL initialization across campaigns and returns to the same READY loop after
DONE. The TLS clients retain their separate contexts, keys, trust verification,
application and close checks. Each attempt creates/frees its own WOLFSSL_CTX and
WOLFSSL; MTC authority/workspace/binding/landmark state is cleared on cleanup.
Session cache is disabled and no session is installed on a new connection;
TLS 1.3 tickets are disabled and resumed handshakes are rejected. The hardware
RNG remains initialized; fresh per-connection TLS randomness is still required.

The HAL UART peripheral is not reinitialized. Its existing foreground/ISR
transport owner is acquired/released for control, bootstrap, TLS and report
phases. Buffers, session IDs, trace, timers and client counters are cleared per
attempt. Parser recovery aborts receive before reuse after a transport fault;
if UART cannot recover, the host cannot establish completion and must report
missing results. No reset or power-cycle command is used by campaign mode.

## Build and flash once

1. Import/refresh this repository's `firmware/wolfSSL_TLS13` in STM32CubeIDE.
2. Keep `#define LAB_RUN_TLS13 14` in `Core/Src/main.c`.
3. Generate the Release makefiles by building Release in CubeIDE. This generated
   directory is ignored by Git, so a fresh clone needs that initial step.
4. Optionally reproduce an isolated build with the existing installed ARM tools:

```sh
python3 host/build_firmware.py --output artifacts/campaign-build
```

The helper uses the existing CubeIDE configuration, stores build.log/build.json,
and does not overwrite the operator's Release ELF. Choose a fresh output path
for another build. Flash `artifacts/campaign-build/Release/wolfSSL_TLS13.elf`
once using CubeIDE or STM32CubeProgrammer; disconnect the debug session and
remove breakpoints. If building/flashing directly in CubeIDE, use its normal
Release ELF instead and omit `--elf` below. Flashing is not performed by the host
campaign program. A new firmware build must be flashed once to advertise campaign
capability; an older mode-14 binary is rejected with an explicit message.

## Run on the Mac

Use the existing Python environment with pyserial, the existing Docker image
and matching local fixture keys. Close other serial monitors/bridges. Retain the
working board power configuration. Current acquisition is automatic after a
successful PF13/TGI probe, with manual fallback if that probe cannot be confirmed.
The existing V3PWR identity discovery and VOUT controls remain available. Close
CubeMonitor-Power while the runner accesses the PWR port. Before each campaign,
the runner checks VOUT and offers to enable it at the existing reference voltage
if OFF. It leaves an already powered target running, without a power cycle.
Menu `o` checks/enables VOUT, `p` switches it off, and `d` changes device setup.
Quitting offers to switch VOUT off. Voltage and AUX settings are preserved.
Use `--no-meter` to skip instrument discovery and all supply control; in that
mode the target must already be powered. Power-control logs are saved under
`artifacts/power-control`, without starting sample acquisition.
From the repository root, launch the interactive menu:

```sh
./bin/stm32-measure --warmups 1 --handshakes 5
```

Choose a TLS profile, wait for DONE, then choose another without resetting the
board. A single separate Nucleo ST-LINK UART is selected automatically, excluding
the V3PWR instrument ports. Multiple boards require selection. Discovery does not
open the meter or guess roles from device suffixes. An explicit board UART can
also be supplied:

```sh
./bin/stm32-measure --port /dev/cu.usbmodem1103 --warmups 1 --handshakes 5
```

Use the actual board UART if its macOS suffix changes. One-shot commands also
allow consecutive campaigns without a board reset, including warmups=0:

```sh
./bin/stm32-measure --scenario-choice 1 --campaign-id 0000000000000101 --warmups 0 --handshakes 3 --elf artifacts/campaign-build/Release/wolfSSL_TLS13.elf
./bin/stm32-measure --scenario-choice 6 --campaign-id 0000000000000102 --warmups 1 --handshakes 3 --elf artifacts/campaign-build/Release/wolfSSL_TLS13.elf
```

Omit `--campaign-id` to generate a fresh 16-hex-digit ID. Existing campaign
directories are never overwritten. Each invocation can reopen the Mac VCP;
DTR/RTS stay deasserted and no target reset is requested. The board remains in
its READY loop. Interactive campaigns reuse the same host menu process; the
existing bridge is kept open across the attempts within each campaign.
Per-attempt cleanup stops that attempt's server and PCAP, not the shared UART
bridge. Each attempt freezes its flushed bridge records and byte ranges into
an independent `*-evidence` directory with rebased offsets and a manifest; this
keeps PCAP byte audits scoped to that connection. The live campaign evidence
continues recording and is finalized when campaign cleanup closes the bridge.
The final DONE/READY transition is not treated as an unexpected board reset.

New campaigns group PCAPs, neighboring keylog links and tcpdump logs under
`artifacts/pcap/campaign-<id>/`. Attempt names use separate one-based phase
numbering: `campaign-<id>-warmup-0001.pcap`, then
`campaign-<id>-measured-0001.pcap` through `...-measured-0010.pcap` for ten
measured attempts. With zero warmups the first file is `...-measured-0001.pcap`.
The `.keylog` has the identical stem. Host records and server run IDs use that
same unique attempt name, so analyzer discovery and hash association still work.
Existing flat/historical captures are preserved; legacy runners retain their layout.

The menu positions 1..6 retain their existing positive profiles. The explicit
`--scenario-choice` uses the existing firmware IDs:

| ID | Scenario | Group |
|---|---|---|
| 1 | X.509 valid | P-256 |
| 2 | X.509 untrusted CA | P-256 |
| 3 | X.509 wrong hostname | P-256 |
| 4 | X.509 expired | P-256 |
| 5 | X.509 not yet valid | P-256 |
| 6 | X.509 valid | SecP256r1MLKEM768 |
| 7 | MTC standalone | P-256 |
| 8 | MTC standalone | SecP256r1MLKEM768 |
| 9 | MTC landmark | P-256 |
| 10 | MTC landmark | SecP256r1MLKEM768 |

`--image`, `--fixtures`, `--standalone-key`, `--landmark-key` and `--openssl`
keep their previous meanings. Keys are neither generated nor committed to make
an authentication test pass. Existing isolated X.509 fixture handling is reused.
Offline cryptographic self-tests remain available through their original modes.

Limits: warmups 0..32, measured >=1, total <=128. `--handshake-timeout 30`
sets the target attempt deadline and the maximum wait for the next GO (1..300 s).
The attempt deadline includes TIME bootstrap, preparation, connect, application
and shutdown. Existing phase limits also apply; the effective bound is the
earlier deadline. Single synchronous cryptographic operations cannot be
preempted by this foreground watchdog, so the bound is checked between operations
and in UART callbacks. `--attempt-timeout` remains the Mac's per-attempt limit,
including server startup; choose it larger than the target timeout.

## Control and recovery

The unchanged UART v3 envelope separates control types from TLS DATA (type 4).
READY (6) advertises capability 0x4000 and an idle-epoch nonce. This nonce now
identifies a READY epoch, not proof of a physical reset. Campaign START (11)
contains nonce[8], version[1], campaign ID[8], scenario[1], warmups[2], measured[2],
timeout_ms[4], marker flag[1], all integers in network byte order. ACK (12) echoes
it exactly. NEXT (13) requests campaign ID/index/phase; GO (14) and GO_ACK (18)
echo those 11 bytes. The Mac waits for the actual server listening event before
GO, then uses the same HELLO/TIME/ACK and one-shot TCP permission as before.
HELLO's historical boot ID now identifies a new TLS connection in campaigns.

RESULT (15) is transmitted after marker-low and cleanup, with campaign ID,
index, warmup/measured, scenario result, handshake acceptance, signed result and
wolfSSL error, elapsed tick milliseconds and optional DWT cycles/core clock.
DONE (16) carries completion/status and counts; REJECT (17) rejects invalid or
busy requests. During a measured connect, a busy rejection is retained in RAM
and sent after marker-low. A new campaign is never queued for later execution.
The existing post-run trace REPORT remains available for individual PCAP analysis.

The target waits at most the configured interval for GO or bootstrap. Ordinary
TLS/connection failures produce failed rows and proceed only to the next
scheduled index, never a replacement. A parser/transport/cleanup fault that makes
reuse unsafe aborts the campaign. When communication recovers, DONE reports an
abort and the next READY epoch accepts another campaign. If RESULT or DONE is
missing, the host records an error and missing indices, never inferred success.
After Ctrl+C or host failure, allow the outstanding target timeout to expire
before expecting the next READY. Server preparation failure may leave the
target waiting for GO until that same bounded timeout.

## Results and timing boundaries

Each `artifacts/measurement/campaign-ID/` contains `campaign.json`, `attempts.csv`,
the supplied ELF/hash, preparation/source identities and the existing per-attempt
host/server/bridge evidence. PCAP/keylogs remain under `artifacts/pcap/`, with
distinct `campaign-ID-a0001`, `a0002`, ... names. Index zero is the first warmup,
or the first measured attempt when warmups=0. Warmups and failures remain in CSV
and JSON; their slots are never renumbered or substituted.

Statistics include only successful measured full handshakes and explicitly count
excluded failures/warmups. Negative certificate scenarios distinguish a successful
scenario (correct rejection) from a successful TLS handshake; rejection produces
no accepted-handshake latency statistic. Missing durations are null/empty, not
zero. A genuine sub-millisecond HAL tick result can be zero. The measured window
is the MCU connect retry loop, including UART/bridge/server waits, interrupts
and all WANT_READ/WANT_WRITE calls. It excludes trust/key-share setup, application
traffic and resource cleanup. It is not CPU-only crypto time or a PCAP duration.
DWT estimates are optional and suppressed near/after a 32-bit counter wrap;
tick resolution, clock assumptions and marker overhead remain explicit limits.

## PF13 and STLINK-V3PWR coordination

Inspection of the current .ioc, main and HAL MSP sources finds no PF13 owner;
LPUART1 uses PG7/PG8. At initialization the marker also refuses to overwrite a
non-reset PF13 mode. PF13 starts LOW. The default campaign flag enables a rising
edge immediately before the measured connect loop and a falling edge on success,
failure or timeout; it stays HIGH across nonblocking retries. Warmups and setup,
application, cleanup, reports and READY stay LOW. Use `--no-marker` if PF13 is
reserved or no marker is wanted; no GPIO cable is needed to run TLS campaigns.

Connect D7/PF13 (CN10 pin 2) to TGI with common ground only after checking the
physical board/shield wiring. Firmware source inspection cannot establish that
an external device leaves the pin free. No diagnostic strings or result frames
are sent by the MCU inside the marked interval; UART TLS traffic continues.

The V3PWR BRIDGE input also requires its **TVCC/T_VCC reference** connected to
the target VDDIO voltage (3V3 for this board's PF13), in addition to PF13 -> TGI
and common GND. TVCC is a reference input, not a power output; do not substitute
the BRIDGE +5V pin. A V3PWR STDC14 debug cable can already provide that reference,
but the Nucleo's separate onboard ST-LINK USB connection does not connect it to
the external V3PWR. Switch OUT/AUX off before changing this wiring.
See [ST AN5999, section 5.1.3](https://www.st.com/resource/en/application_note/an5999-how-to-use-stlinkv3pwr-to-monitor-power-consumption-on-stm32-mcus-and-mpus-stmicroelectronics.pdf)
and [UM3097, BRIDGE connector table](https://www.st.com/resource/en/user_manual/um3097-source-measurement-unit-smu-and-debuggerprogrammer-for-stm32-microcontrollers-stmicroelectronics.pdf).

Campaign mode reuses the existing V3PWR supply and acquisition controls. It never
issues `targrst`. Before sending the campaign it waits up to 20 seconds for READY,
arms the existing hardware-triggered capture and sends the existing framed
PF13 probe command. Detection requires the matching UART probe ACK and current
samples received after the requested edge. Samples received before the edge,
missing samples/ACK, unsupported firmware or a meter error do not establish
successful detection. The probe wait is bounded; both probe evidence and failure
reasons are preserved. This is an operational trigger-path check, not a calibrated
electrical continuity or latency measurement.

With updated anchor-capable firmware, detection success retains the hardware
stream across warmups, measured attempts and pauses. The probe ACK provides its
MCU clock origin; free-running cycles and HAL ticks locate each trace window.
The runner writes estimated handshake/phase energy, with uncalibrated trigger
latency and drift clearly marked. See [signature/energy guide](signature-campaigns.md).
Older firmware keeps the previous stop-probe/start-software capture path and
whole-campaign energy only. Capture stops during campaign cleanup; failed or
incomplete current streams do not become energy results. TLS evidence continues.

On detection failure, it closes the PWR session and switches to manual capture.
The prompt waits for Enter to allow capture in CubeMonitor-Power, or `b` to cancel
before TLS. `--no-meter` skips detection, acquisition and this prompt entirely.
`--no-marker` also prevents automatic capture through this detection policy.

Per-campaign files are `power-probe/` (older firmware detection only), `power/current.csv`
(continuous current), `power/capture.json` (instrument metadata, raw-file hashes,
sample counts/loss and completion), and `campaign.json` (`power`, capture status
and `acquisition_energy_j`). Integration uses the existing trapezoidal integrator
and configured VOUT reference voltage, not sampled voltage. The total includes
warmups/setup/pauses/cleanup, with no baseline subtraction. Updated firmware also
produces `phase-energy.csv`/`.json` containing separate estimated trace windows.
The per-attempt PCAP analyzer automatically discovers the parent campaign and
verifies its identity/membership and preserved file hashes. It labels the energy
as a shared whole-campaign total, separately from any estimated handshake energy.
After any failed capture, detailed and total energy remain unavailable.

For deliberate manual
capture with CubeMonitor-Power, enable VOUT with menu `o`, then exit leaving it
ON. Start capture in CubeMonitor-Power and launch campaigns with `--no-meter`
so the two programs do not compete for the PWR port. Prefer a continuous
software-triggered acquisition covering warmups, measured attempts and DONE;
stop/export manually afterwards. Record the campaign ID, sample rate, voltage
and raw export with it. Both marker edges need independent validated observation
to identify per-handshake windows. TGI may trigger on either edge/retrigger;
a falling edge is not a stop command and the current stream is not automatically
a sampled digital-marker channel. Connecting PF13 alone establishes no detailed
energy result. A logic analyzer/scope or another validated synchronization method
is still required for calibrated per-handshake energy. Trace-origin estimates
remain explicitly uncalibrated until that validation is performed.

The previously verified direct-capture workflow remains accessible explicitly:

```sh
./bin/stm32-measure --legacy-reset
```

Its single-edge synchronization and automatic V3PWR controls are separate from
campaign pulses. Never apply its single-edge energy mapping to campaign data.

## Manual acceptance sequence (hardware pending)

1. Flash the new mode-14 firmware once, detach debug, verify power/UART, and run
   the two one-shot commands above without pressing reset between them.
2. Verify separate IDs/directories: first DONE has 0 warmups +3 measured;
   second has 1 warmup +3 measured. Warmup has no PF13 pulse and is absent from
   statistics. Check every measured pulse rises/falls even on retry/failure.
3. Start another campaign with `--warmups 0 --handshakes 10`. In a second terminal
   identify its currently owned server container and stop that exact container
   during a connection:

```sh
docker ps --filter 'name=stm32-measure-' --format '{{.ID}} {{.Names}}'
docker stop ID_OF_THE_RUNNING_STM32_MEASURE_CONTAINER
```

   Check that the affected scheduled index records a connection/TLS error or
   missing evidence, never success. Do not stop unrelated containers. Subsequent
   safe attempts keep their original indices. DONE is complete-with-errors or
   aborted as appropriate. A new campaign must become possible without reset
   once target cleanup/timeout returns to READY.
4. Test invalid counts, malformed/stale IDs and a START while busy with the offline
   harness first. Check bounded recovery after host interruption and serial loss
   physically. If communication cannot recover, retain logs and report the fault.
5. Verify each required classical/hybrid/MTC profile on the actual board and
   independently validate current-capture alignment before reporting energy.

Offline checks:

```sh
python3 -m unittest discover -s host -p 'test_*.py'
sh ./bin/stm32-measure --help
```

The suite includes the real bridge with synthetic UART/TCP (two campaigns,
warmups=0 and connection refused), and the actual C dispatcher compiled natively
with mocked HAL/TLS (invalid/busy START, marker-low warmups, consecutive campaigns,
one global wolfSSL init, GO timeout and recovery). These are not real TLS on a
board or power validation. The ARM build compiles/links the complete Release
firmware using the pinned wolfSSL and existing CubeIDE flags; it does not flash.


### X25519 + ML-KEM-768 campaigns

The measurement menu appends options 7, 8 and 9 for X.509, MTC standalone
and MTC landmark with `X25519MLKEM768` (TLS group 4588). Existing menu
options retain their numbers. Their runtime choices are 11, 12 and 13.
The firmware advertises support through READY capability `0x8000`; older
firmware is rejected before selecting these routes. UART group profile 3
identifies X25519MLKEM768; profiles 1 and 2 retain their previous meaning.

Rebuild/flash mode-14 firmware after regenerating the IDE build files so the
new `curve25519.c` and `fe_operations.c` sources are compiled. Rebuild the
Docker image and restart the menu. No credential regeneration is needed
solely for this key-exchange change. Offline checks do not establish a board
handshake, timing or energy result for this group.
