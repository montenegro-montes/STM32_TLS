# UART, TCP and timing evidence

## Installed and used in operator network runs

The host menu and standalone launcher require a per-attempt tcpdump capture
before starting the server or permitting TCP. The bridge records UART and TCP
bytes automatically. Four local MTC runs on 2026-10-21 reported complete PCAPs,
zero kernel drops and finalized bridge evidence. These observations are host
records, not an independent packet/byte-association audit. The offline Python
tests cover raw-byte preservation, malformed/fragmented frames, unavailable
capture tools, disk-write errors and capture completeness/drop reporting.

## Files

Within `artifacts/menu/<session>/` or `artifacts/mtc-network/<run>/`:

- `<attempt>.pcap`: host loopback traffic involving 127.0.0.1 TCP port 4443,
  full snaplen, both directions. It includes retransmissions and TCP headers;
  it is not the physical UART or a direct MCU Ethernet link. Other local traffic
  on the same port can also appear: correlate the TCP tuple from `tcp_connected`.
- `<attempt>-tcpdump.log`: capture startup/errors and final kernel-drop counters.
- `<attempt>-host.json`: command, outcome, capture status/hash/size/drop count,
  bridge path, host elapsed ns and existing client-verdict fields.
- `bridge-<id>-evidence/events.jsonl`: integer UTC/monotonic ns boundaries,
  byte offsets/lengths, decoded valid frames with full payload in hex,
  boot/session/attempt context, serial/framing errors and TCP endpoint tuples.
- `uart_rx.bin` and `uart_tx.bin`: exact bytes returned by reads / accepted by
  writes, including escaping, CRC, partial frames, noise and malformed input.
- `uart_tx_requested.bin`: complete requested writes. A write exception can
  have unknown partial delivery; these bytes must not be counted as confirmed
  transmission. Even a successful write means OS acceptance, not proof that the
  last UART bit physically left the adapter.
- `tcp_rx.bin` and `tcp_tx.bin`: exact TLS byte streams received/sent by the
  bridge API. Chunk boundaries are not TLS record or TCP packet boundaries.
- `manifest.json`: sizes and SHA-256 of the finalized bridge evidence files.
  It appears on orderly shutdown; absence means finalization is unconfirmed.

UART/TCP recordings are scoped to each bridge lifetime. The bridge is stopped
and its manifest finalized at attempt cleanup before PCAP stops. Subsequent
attempts start a fresh bridge. Use offsets, attempt IDs and boot/session IDs.
Pre-permission bytes can have a null attempt ID. Do not discard them or assign
one speculatively. Raw captures preserve control frames (HELLO/TIME/ACK), not
only TLS DATA. CRC validation does not authenticate a frame.

The private capture directory and attempt session use mode 0700. TLS 1.3 payloads
remain encrypted. No private keys or TLS session secrets are exported. Existing
server stdout and configuration logs are retained independently.

## Capture prerequisites and failures

The host needs tcpdump and permission to capture loopback (`lo0` on macOS,
`lo` on Linux). The runner never invokes sudo or changes device permissions.
If startup is denied, inspect the tcpdump log and configure capture access
separately. Do not run the entire lab as root as a workaround.

A capture error aborts the attempt before permission where possible; a capture
that exits during an attempt invalidates the host run. Forced termination,
missing final drop summary or nonzero kernel drops leave `complete=false`.
A zero drop count is one observation, not proof of end-to-end losslessness.
Existing captures and failed runs are preserved. Do not rerun just to replace
missing analysis. The four operator MTC runs exercised orderly capture startup
and shutdown; byte-level association and failure-path behavior are separate
analysis tasks.

## Timing boundaries

Host byte events bracket serial/socket API calls with `time.monotonic_ns()`;
UTC ns permits cross-file reference but can jump with clock corrections.
The timestamps are host observations, not per-byte UART timestamps. PCAP uses
its capture clock at microsecond precision; do not treat it as the same clock
or nanosecond precision. Capture the full run and compare clocks explicitly.

`host_attempt_elapsed_ns` includes server startup, user confirmation, transport,
execution and cleanup. Neither it nor socket call durations are MCU compute time.
Logging is synchronous and flushed; it adds overhead and can perturb transport.
Use the same instrumentation configuration for comparisons and characterize
that overhead before publishing measurements. Crashes/power loss can still
leave incomplete final writes; files are not fsynced per byte.

Firmware network modes 9 and 13 expose these debugger variables:

- `mtc_net_phase_elapsed_ms[12]`: inclusive HAL tick duration by existing stage.
- `mtc_net_phase_observed_mask`: bit i indicates that phase i was observed.
- `mtc_net_total_elapsed_ms`: start to final cleanup; valid only once done=1.

| Index | Inclusive phase |
| --- | --- |
| 0 | Arguments, group selection, initial setup |
| 1 | UART start |
| 2 | Host time synchronization, including operator/transport waits |
| 3 | wolfSSL initialization |
| 4 | MTC authority authentication |
| 5 | TLS context/key-share preparation and adapter binding |
| 6 | wolfSSL_connect loop, including UART waits and credential verification |
| 7 | Negotiated-state checks |
| 8 | Application write |
| 9 | Application read |
| 10 | TLS shutdown |
| 11 | Cleanup/final result |

Unobserved array slots are UINT32_MAX, never zero. Zero for an observed phase
means below tick resolution. Resolution follows the actual HAL tick configuration
(typically 1 ms), not the integer storage unit. Keep runs below one 32-bit tick
wrap (~49.7 days at 1 ms). Debug halts, interrupts and I/O waits can distort these
inclusive durations. No DWT CPU cycle timing or isolated Merkle/ECDSA/KEM timing
is provided here. Do not sum a whole handshake with its internal operations.

After rebuilding/flashing, read these values only at the final breakpoint with
`mtc_net_done=1`. Save them manually beside the attempt with the ELF identity and
state that they are debugger observations. They are NOT automatically transmitted
over UART or filled into the host record; `target_phase_timing` remains null
until independently associated target evidence is supplied. Automatic target
telemetry and fine-grained CPU instrumentation need a separate validated protocol.
No measurement is claimed by preparing a template or by recording expected values.

## Minimal manual acceptance

1. Rebuild/flash the selected network mode with its phase counters; preserve the ELF identity.
2. Start the usual menu or standalone launcher. Confirm that PCAP becomes ready
   before allowing the attempt; if not, resolve the diagnostic first.
3. Reset once after server readiness, let the board run, and confirm as usual.
4. Preserve both successful and failed attempt directories. On exit, check
   PCAP completeness/drop count and the bridge manifest before analysis.
5. Inspect the existing STM32 verdict and phase counters at the final breakpoint.
   Save the observed values, never assign the expected ones.
6. Verify byte-stream/PCAP association and malformed-frame reconstruction offline.
   Repeat positive/negative/X.509/hybrid regression checks through the new capture
   path before using it for a measurement campaign.

## Coverage for all network clients

UART/PCAP uses the same Bridge and execute_attempt for X.509 menu cases and
both MTC profiles. Firmware mode 13 calls the same measured network_run as
mode 9, so both already expose mtc_net_phase_elapsed_ms,
mtc_net_phase_observed_mask and mtc_net_total_elapsed_ms. For landmark,
phase 4 includes authenticated landmark-store import as well as authority load.
The selected mode and key-exchange group are not changed by this increment.

X.509 modes now expose separate volatile timing structs:

| Firmware mode | Debugger timing values |
| --- | --- |
| 1, classical X.509 client | lab_tls_timing |
| 2, X.509 certificate verification | tls_verify_timing |
| 3, hybrid X.509 | tls_hybrid_timing |
| 9, standalone MTC | existing mtc_net_* timing variables |
| 13, landmark MTC | same existing mtc_net_* timing variables |

For each X.509 struct inspect .elapsed_ms[0..11], .observed_mask,
.total_elapsed_ms and .done at the existing final breakpoint. Require both
the client done flag and timing.done=1. The phase numbers match the table
above. X.509 phase 4 means loading the conventional CA; phase 5 can be visited
twice (context creation and peer setup) and accumulates both intervals.
Handshake, application and shutdown phases remain 6, 8/9 and 10.
Unreached phases stay UINT32_MAX with the observation bit clear.

Mode 2 valid copies lab_tls_timing from its delegated positive client; its
wrapper duration is not added. Expected certificate rejections can have valid
phase-6 timing while handshake_ok=0. Rejections have no application or clean
TLS shutdown measurements; these phases must remain absent. The disabled
hybrid branch resets timing and records only the short disabled-return path.

Source instrumentation for X.509 is installed but has not been built or run on
the target. Only the shared timing helper was exercised in a standalone host
C test with a simulated tick (accumulation, absent/zero phases, early finish,
wraparound and repeated calls). That test does not validate the firmware build
or HAL timing accuracy. Rebuild/flash each desired mode, then repeat its normal
positive/negative regression and preserve the debugger observations manually.
No automatic target-metrics telemetry or isolated cryptographic CPU timing is
added. Existing live capture acceptance remains scoped to its recorded runs.
