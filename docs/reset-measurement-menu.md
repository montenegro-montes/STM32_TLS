# Reset-driven TLS and energy workflow

This document describes `--legacy-reset`. The default launcher now uses
[consecutive campaigns](tls-campaigns.md), with manual instrument acquisition
and a different per-handshake GPIO pulse. Do not reuse single-edge alignment
metadata for campaign pulses.


## Status and boundary

Source files are prepared, not executed. The agent has not built/flashed firmware,
started Docker/serial/meter processes or run tests. The selected firmware mode
is preserved until the operator changes it. Mode-14 runtime and acquisition
validation are pending.

The new launcher `bin/stm32-measure` reuses stm32-lab's server, UART evidence,
packet capture and client-report association. One mode-14 firmware contains all
network choices. Each choice needs a new board boot, not recompilation or
a debugger. With V3PWR configured, the runner now requests a power-cycle reset
automatically before capture. Exactly one selected TLS run is allowed per reset.

The connected meter is STLINK-V3PWR. Its API-1 PWR virtual COM port is supported
by the host backend. Software capture remains the default; no-meter operation
is preserved. Optional PF13/TGI synchronization adds estimated phase energy,
with fallback before TLS if unavailable. See
[optional GPIO synchronization](optional-gpio-sync.md). UART/TCP timestamps
are never substituted for a physical trigger.

## One-time firmware preparation

1. Refresh the repository CubeIDE project `firmware/wolfSSL_TLS13`.
2. Set `#define LAB_RUN_TLS13 14` in `Core/Src/main.c`.
3. Clean/build **Release**, flash once, then disconnect the debug session.
4. Close other serial monitors, bridges and scenario menus.

The flashed application starts with the board reset button. No breakpoint,
Resume, per-case `tls_verify_case` edit or per-group MTC edit is needed. Existing
clients retain their credential, hostname/date, CertificateVerify and Finished
checks. Current laboratory UTC is supplied through the existing TIME protocol.

## First functional check

On normal startup, the runner detects the STLINK-V3PWR ports **before displaying
the TLS menu**. A unique PWR port is displayed together with its board UART when
identified. If detection fails or is ambiguous, choose retry, manual port
selection, continue without a meter, or quit. Manual meter selection lists only
USB VID:PID 0483:3757 ports and accepts a number or path. Continuing without a meter keeps TLS
evidence and available timing, with no power acquisition or export prompts.
No TLS scenario/server preparation occurs until startup setup is complete.
Discovery first reads USB topology. If the PWR role is unavailable, it uses
the documented `whoami` query only on V3PWR candidate ports; close/release
CubeMonitor-Power before startup. Live instrument identity and samples are
checked again immediately before TLS. `--no-meter` skips instrument discovery
and goes directly to the TLS menu.

Use the existing Python environment with pyserial and stm32-lab dependencies.
No dependency installation is attempted. From the repository root, run manually:

```sh
sh ./bin/stm32-measure --legacy-reset --no-meter
```

Optional explicit port and existing image:

```sh
sh ./bin/stm32-measure --legacy-reset --no-meter --port /dev/cu.usbmodem103 --image YOUR_EXISTING_IMAGE
```

`--no-meter` skips instrument discovery, commands, capture and export prompts.
It keeps the same TLS execution, client reports, UART/TCP evidence, PCAP and
available target/host timing. Missing or incomplete evidence remains explicitly
missing; energy is null and marked `not_requested`. `--functional-only` remains
an alias. The board must still be powered, for example through its normal USB
connection when the meter is absent. No energy data is required for these runs.

The shell invocation works without changing executable permissions. The default
ELF is this repository's `firmware/wolfSSL_TLS13/Release/wolfSSL_TLS13.elf`;
`--elf` overrides it. Its hash identifies the supplied file, not flashed bytes.
The ELF is copied into each run directory before starting.

| Option | TLS profile | Group / scenario |
|---|---|---|
| 1 | Classical X.509 | P-256, valid |
| 2 | Classical X.509 | SecP256r1MLKEM768, valid |
| 3 | MTC standalone | P-256 |
| 4 | MTC standalone | SecP256r1MLKEM768 |
| 5 | MTC landmark | P-256 |
| 6 | MTC landmark | SecP256r1MLKEM768 |

The negative X.509 cases remain available in `stm32-lab`; this measurement menu
contains only valid profiles. Authentication remains X.509 in options 1 and 2;
the SecP256r1MLKEM768 option changes the key-exchange group. Menu numbering is mapped to
the existing firmware command IDs, so this host menu change does not require
another firmware build if mode 14 is already flashed. Evidence records both
the displayed option and the actual runtime command ID.

Choose an option. With direct V3PWR acquisition, automatic reset is enabled by
default: after server readiness, `targrst 100m` cycles target power before any
acquisition is armed. A new reset-specific READY must arrive; an instrument ACK
or unchanged READY cannot establish a reset. After eight seconds without a new
READY, the menu requests manual reset, keeping capture/TLS blocked. It never
repeats the power pulse automatically. USB or another supply maintaining MCU
power can prevent a power-cycle reset.

Use `--manual-reset` or menu **r** to disable automatic reset. Without a direct
meter (`--no-meter` or external backend), reset stays manual and an already
waiting mode-14 board is accepted. Reset-command replies, timing, supply
restoration and the fresh READY association are retained in the attempt record. The host waits for the actual server listening event,
sends the mapped profile command, waits for its exact ACK and the
independent TLS boot announcement, then automatically grants one TCP/TIME session.
No Enter/debugger action is needed between READY and TLS start. After the saved
result, choose another option; automatic reset is requested again when enabled.
In manual mode, reset again yourself. Do not reset during a live run.

Standalone and landmark offline validation were already confirmed by the
operator on this board. The measurement menu records those prior confirmations
without asking again. `--mode8-verified` and `--mode12-verified` remain accepted
for compatibility. These are operator statements, not automated validation. Matching local
keys can be supplied with `--standalone-key` / `--landmark-key`.

X.509 preflight reuses a current suite or creates an isolated suite using the
same existing CA, preserving historical files. The chosen suite is frozen for
the menu session; expiry stops later attempts rather than silently rotating
credentials. MTC public hashes, real UTC windows and key matching are checked.

## Clear campaign data

Select **c. Clear campaign data (keep calibration and fixtures)**. The menu
lists only existing campaign output directories: `measurement`, `pcap`,
`results`, `analysis`, `menu` and `mtc-network` under `artifacts/`.
Type `CLEAN` to confirm permanent deletion; Enter cancels. Cleanup runs only
between campaigns with the menu lock held. Close other artifact-writing tools.

Calibration, signature/X.509 fixtures, provisioning metadata, firmware builds,
image metadata, power-control logs and all other artifact entries are retained.
The selected calibration and fixture paths remain active; cleanup does not
regenerate credentials or trigger calibration. Symlinks in the deletion list
are unlinked without traversing their targets. Firmware sources, host keys
and Docker images are retained.

Deletion errors can leave partial campaign output; the menu reports the error.
This change does not execute cleanup or remove existing results.

## Clear all artifacts

Select **x. Clear ALL artifacts (including calibration and fixtures), then exit**
to preview every entry under `artifacts/` except the held menu lock. Type
`DELETE ALL ARTIFACTS` exactly to confirm; Enter cancels. This permanently
removes campaign data, calibrations, generated credentials/private fixture
keys, provisioning metadata and saved builds. Sources, host keys outside
`artifacts/`, backups and Docker images remain untouched.

Full cleanup exits the menu to discard cached paths. Reopen `stm32-measure`
to prepare fresh credentials and calibration; new public material requires
rebuilding/flashing matching firmware. VOUT is unchanged: use `p` before
cleanup if it should be turned off. No cleanup is executed by this change.

## Power capture

After choosing a TLS profile, the runner opens the selected meter PWR port and
checks its API, VOUT power state and voltage reference before starting the UART
bridge/server. If VOUT is OFF, the menu displays its configured voltage and asks
`Enable VOUT now? [y/N]`. After `y`, it sends only `pwr vout on` and verifies
that VOUT reports ON. Enter/no cancels that attempt. It does not change voltage
or AUX, reset the board or start acquisition during preflight. Identity,
operator confirmation, power activation, raw replies and
errors are preserved under `power/`, including attempts with no target response.

Configure the intended STLINK-V3PWR voltage and wiring first; an OFF VOUT can
then be enabled directly by this menu at its existing reference voltage. The target must be
powered through **OUT/VOUT**, with the intended target voltage and wiring; AUX
current is not measured. Close the GUI or release its connection before starting
the menu. Supply configuration and wiring are operator responsibilities.

From the repository root, with the existing Python environment active:

```sh
sh ./bin/stm32-measure --legacy-reset --port /dev/cu.BOARD_UART --meter-port /dev/cu.METER_PWR
```

Replace both example paths with the actual ports, or omit both for automatic
selection on macOS. The menu reads USB topology through `ioreg`: for USB device
0483:3757, interface 1 is UART and interface 4 is PWR. It associates each
`IOCalloutDevice` with its enclosing USB interface and physical device, then
prints the chosen paths. If that metadata is absent, it opens only candidate
ports with USB VID:PID 0483:3757, with bounded timeouts, and sends `whoami`.
The documented `ack STLINK-V3PWR` response must contain the device's 24-digit
hex identity matching its USB serial number when available. No take-control,
power, reset, calibration, start or stop commands are sent during discovery.
The fallback can transmit the identity query through the V3PWR UART while
distinguishing the two VCPs; discovery runs before the TLS attempt. It never
probes Bluetooth, debug-console, HTC or the separate Nucleo ST-LINK UART.
Timeouts/busy ports do not prove a PWR role. Diagnostics are retained in the
attempt metadata. The meter backend verifies identity again before acquisition.

The PWR VCP and board UART must be different. Multiple devices, missing interface
metadata and unsuccessful identity queries retain manual selection. If exactly
two VCPs share a USB serial number/location and one is positively identified as
PWR, the other is its auxiliary UART. When one separate Nucleo ST-LINK UART is
present, it is preferred for the board; V3PWR's UART is not automatically assumed
to be wired to the target. Otherwise the identified V3PWR UART can be selected.
Explicit `--port` and
`--meter-port` remain available; known reversed roles are rejected. Numeric
device suffixes and list ordering are never used to infer roles. This detection
is prepared but has not been validated against the operator's live USB tree.

Choose TLS; automatic or manual reset follows the selected mode. When both
server and runtime firmware are ready,
the default runner rechecks the supply state/reference and configures software triggering,
infinite acquisition, ASCII current output and the requested rate. It starts
capture and waits for the first current sample **before** sending the UART TLS
selection. Capture stops when the attempt ends, before server/PCAP cleanup.
No supply voltage setting or calibration command is sent. The optional
automatic reset occurs before capture; it is a supply power cycle, not NRST.
Only explicitly confirmed VOUT activation is allowed; AUX is not switched.
`pwrend on` preserves the supply state after capture, so VOUT remains ON if
the runner enabled it. Power-off requires an explicit menu action or exit
confirmation. Capture settings
are recorded in `power/commands.jsonl`; they remain configured after the run.

The default rate is 10000 samples/s. `--meter-rate 20000` selects the documented
ASCII maximum; other supported rates are 1000, 2000 and 5000. This initial
backend does not implement the binary 100000 samples/s mode. Short current
pulses may be missed at lower rates; validate bandwidth before comparisons.

`power/serial.raw` preserves received protocol bytes through acquisition end
and available summary. `power/current.csv` contains:

```text
record_id,time_s,current_a,voltage_reference_v
```

`time_s` is a relative record-index axis (index / sampling rate), not a host UTC
timestamp or an established physical trigger origin. The voltage is the
configured reference, not sampled voltage. Record-ID jumps preserve gaps;
missing records are never filled with zeros. API errors, lost power, malformed
records or missing acquisition end leave the capture incomplete. A complete
capture does not establish a successful client verdict or an exact TLS window.
Sample data and command timing are preserved even if TLS fails.

Without optional synchronization, no TLS-window joules are published. TGI is
a hardware trigger input, not a sampled digital-marker channel. `--sync-gpio`
or menu `s` enables a pre-TLS cable probe. Missing cable/support/ACK/samples
returns to software capture before TLS. The discarded probe is preserved in
`power/`; actual fallback samples use `power-software-fallback/`, automatically
located by the analyzer.

For an export from another acquisition workflow, select:

```sh
sh ./bin/stm32-measure --legacy-reset --meter-backend external
```

Choose TLS, start acquisition in the meter software when prompted, then confirm.
Capture idle baseline before and after the run. Once the UART result is saved,
stop acquisition, export its raw file and enter its path. Enter alone leaves
energy pending. A parsing/export failure does not require rerunning TLS: the
client evidence and any copied capture remain preserved.

New mode-14 firmware compiles PF13 support, but emits no rising edge unless
the host explicitly requests the probe. `LAB_ENERGY_GPIO_ENABLED=0` removes
energy GPIO initialization when PF13 must be reserved. Original ten-byte
selection remains the default. The optional probe raises PF13 at `energy_sync`
and holds it HIGH through report/cleanup until reset after host disarm.
There is no falling end marker: TGI accepts either edge and could retrigger.
DWT offsets give phase estimates relative to this single origin.

The external backend below requires an independently acquired legacy
low/high/low marker export. The new single-edge direct-backend probe does not
produce that pulse and must not be treated as such an export.

Only normalized CSV with explicit SI-unit headers is interpreted:

```text
time_s,current_a,voltage_v,marker
```

Convert milliseconds/milliamperes explicitly before using these headers. The
parser requires finite, strictly increasing times, finite current, nonnegative
finite voltage, binary markers and exactly one complete low/high/low pulse.
Trapezoidal integration uses sampled current times voltage from the first high
sample through the following first low sample. Edge uncertainty intervals and
the largest sample gap are recorded. Instrument accuracy/calibration still need
validation. The file is associated with the attempt by operator selection, not
by a boot ID carried in the meter file.

Integration also requires a configured marker advertised by the board and a
matching successful complete target trace. Failed/incomplete runs, unsupported
exports or missing markers keep the raw file and publish no joules.
This marked-CSV integration is specific to the external backend; the direct
STLINK-V3PWR CSV deliberately has no invented `marker` column.

Protocol reference: STMicroelectronics
[UM3291, API version 1](https://www.st.com/resource/en/user_manual/um3291-getting-started-with-stlinkv3pwr-firmware-stmicroelectronics.pdf).
Supply/wiring and measurement guidance:
[AN5999](https://www.st.com/resource/en/application_note/an5999-how-to-use-stlinkv3pwr-to-monitor-power-consumption-on-stm32-mcus-stmicroelectronics.pdf).

## Evidence and compatibility

Between attempts, select **p. Power off VOUT**. With a selected V3PWR, this opens
a fresh idle control session, verifies identity/API, queries VOUT, sends
`pwr vout off` if needed, and requires a subsequent OFF response. Already-OFF
VOUT is reported without switching it on. AUX and voltage settings are never
changed. A failed command or final-state check is reported as unconfirmed.
The action cannot be selected while an attempt is running. In no-meter or
external-backend mode, use `u` to configure the V3PWR before power control.

Selecting `q` with a V3PWR configured asks whether to turn VOUT off before
exiting. Answer `y` to switch it off and verify, Enter/no to leave it unchanged,
or `b` to return. If power-off fails, the menu stays open. Ctrl+C does not
implicitly switch power. Logs and raw replies for separate power-off actions
are saved in `artifacts/power-control/power-off-.../capture.json` and adjacent
files. These are control logs, not energy acquisitions. If other connections
power the target, VOUT OFF does not establish that the whole board is unpowered.

While waiting for mode-14 READY, the bridge publishes UART receive-byte/frame
counts and framing errors. After ten seconds without READY, and periodically
after that, the menu displays whether no bytes arrived or bytes arrived without
an accepted runtime announcement. Opening the ST-LINK VCP only proves host-side
serial access, not MCU power, execution, correct firmware or target UART routing.
Use menu option `u` between attempts to repeat device setup or choose no-meter
mode. For a controlled comparison, keep the same UART explicitly:

```sh
sh ./bin/stm32-measure --legacy-reset --no-meter --port /dev/cu.YOUR_BOARD_UART
```

No acquisition starts before READY. Supply failures and absent READY are
different diagnoses; neither establishes that the UART hardware is defective.

`stm32-analyze PCAP KEYLOG` automatically locates the exact-attempt
`*-host.json` under `artifacts/measurement`, as well as the older `menu`,
`x509-network` and `mtc-network` locations. The host command supplies the TLS
case/group/scenario and X.509 fixture path, while the UART report supplies target
verdict and trace. Existing measurement captures require no rerun after this
discovery fix. Multiple matching records still require explicit `--record`;
missing records require explicit scenario/fixture options and cannot supply a
target verdict. Keep the host record and referenced fixtures with the capture.

The analyzer automatically includes a verified complete software-triggered acquisition:
time-weighted mean current, sampled peak current, mean power and trapezoidal
energy using configured VOUT reference. TLS/phase energy remains unavailable
without synchronization; optional GPIO evidence can supply estimated windows
after additional association and coverage checks. Missing or invalid power data are reported as unavailable.
See [the analysis procedure](run-analysis.md) for units, boundaries, flags and
manual verification commands. No new TLS run is required for retained complete
acquisitions.

Each unique `artifacts/measurement/measure-.../` directory contains
`measurement.json`, the preserved `firmware.elf`, host/server logs, UART/TCP
evidence and existing PCAP references. Supplied samples are saved unchanged as
`power-raw.*`, with size/SHA-256. Source hashes and the operator confirmations
are recorded. Server status is never a client PASS; missing values remain null.

The v3 frame/CRC layout is unchanged. Optional frame kinds are:

- 6 READY: reset nonce (8 bytes), version 1, two-byte capability mask, marker flag;
- 7 SELECT: the same nonce, version 1, option 1-10 (original ten-byte payload);
- 8 SELECT_ACK: exact echo of the accepted SELECT payload;
- 9 SYNC_PROBE / 10 SYNC_PROBE_ACK: nonce plus version, nine bytes, optional;
- capability 0x8000 advertises probe support. Only after a confirmed probe,
  SELECT/ACK adds byte 1 (eleven bytes total) to retain the GPIO trace origin.

Optional report event 25 is `energy_sync`; report layout/version is unchanged.
Default software/no-meter operation sends no probe or extended selection.

The TLS client then generates a distinct HELLO boot ID and follows the original
TIME/ACK/DATA/REPORT protocol. Both IDs are recorded, and the host only grants
the boot observed after the matching selection ACK. Local control files are
one-shot/deadline-bound. CRC, IDs and UART UTC are lab coordination, not remote
authentication. Ordinary stm32-lab does not enable runtime selection.

Original main.c, lab_trace.c and scenario_menu.py are retained as file contents
in `backups/runtime-menu-20261023-before.json`.

## Operator checks (not executed by the agent)

```sh
python3 -m unittest discover -s host -p 'test_runtime_measurement.py'
python3 -m unittest discover -s host -p 'test_stlink_v3pwr.py'
python3 -m unittest discover -s host -p 'test_measurement_cleanup.py'
python3 -m unittest discover -s host -p 'test_stlink_ports.py'
python3 -m unittest discover -s host -p 'test_measurement_startup.py'
python3 -m unittest discover -s host -p 'test_gpio_sync.py'
python3 -m unittest discover -s host -p 'test_board_reset.py'
python3 -m unittest discover -s host -p 'test_phase_energy.py'
python3 -m unittest discover -s host -p 'test_uart_report.py'
```

On target, check options 1 and 2 first, then MTC groups whose prerequisites
passed. The negative X.509 regression cases use `stm32-lab`. Verify no TLS
starts while awaiting selection, stale
commands/missing ACKs grant no TCP, and reset/disconnection invalidates a run.
Check the meter identity, firmware/API, sample count, raw protocol, end/summary
and record-ID gaps before relying on acquisition. Later compare actual marker
edges with the target trace using a validated alignment method. Direct meter
acquisition, wiring, mode-14 behavior, resource use and energy accuracy remain
unvalidated. The agent has only read/edited files and consulted documentation.


## Thermal preparation in the manual menu

The manual menu uses the same pre-capture settling, cooling guard and `calib`
as the matrix. This also applies to `--legacy-reset`, with preparation before
the attempt/GPIO deadlines. A software-trigger fallback retains the thermal
policy instead of opening an unconditioned capture. Power-off or device changes
invalidate the menu's cached reference/preparation; turning VOUT on again
requires the configured initial settling. No-meter/manual external capture
modes do not query or control the V3PWR.

The active configuration shows the internal reference, initial wait and cooling
policy. Option `t` checks temperature and prepares the meter while idle, saving
logs under `artifacts/power-control/thermal-*`; it starts neither TLS nor current
acquisition. The temperature is still checked before every subsequent capture,
so `t` is not an override of cooling protection. VOUT remains ON.
See [thermal policy and limitations](v3pwr-conditioning.md). This reduces
thermal interruptions but cannot guarantee that the instrument will not
self-calibrate during a long capture. The change was not executed on hardware.


## Ctrl+C

Ctrl+C or SIGTERM requests acquisition/owned-server/bridge cleanup and then
VOUT OFF, checked on the identified PWR port. Repeated interrupts are ignored
until cleanup finishes. Evidence is retained; missing samples/end markers are
not fabricated. An unavailable/busy/disconnected meter is reported explicitly
as power-off not confirmed. No-meter/external modes send no power commands.
AUX and output voltage references are not changed, and USB remains powered.
Normal menu q retains its existing explicit power-off choice.
