# UART, TCP and timing evidence

## Installed and used in operator network runs

The host menu and standalone launcher require a per-attempt tcpdump capture
before starting the server or permitting TCP. The bridge records UART and TCP
bytes automatically. A `tcpdump` exit code of zero and zero kernel drops do
not prove that every TLS byte reached the PCAP. The launcher now compares the
reassembled TCP payload against both bridge byte streams with `tshark` and
marks a mismatch or unavailable audit as capture-incomplete. Keep the original
PCAP and bridge evidence even when this audit fails.

## Files

New X.509 and MTC captures are written to `artifacts/pcap/`. New X.509 run
summaries and per-attempt host records are under `artifacts/x509-network/<run-id>/`;
the menu's shared bridge logs and raw UART/TCP evidence remain under
`artifacts/menu/<session>/`, referenced by each host record. Server results
remain under `artifacts/results/<attempt-id>/`. The menu indexes
earlier captures from `artifacts/menu/<session>/` and
`artifacts/mtc-network/<run>/` there with relative symbolic links. Original
capture files remain in place, so saved paths and hashes keep referring to the
same bytes. Each attempt record contains the exact capture path. The matching
`*-tcpdump.log` for a new capture is also in `artifacts/pcap/`.

Within `artifacts/pcap/` for new captures, and the legacy run directories for
older captures:

- `<attempt>.pcap`: host loopback traffic involving 127.0.0.1 TCP port 4443,
  full snaplen, both directions. It includes retransmissions and TCP headers;
  it is not the physical UART or a direct MCU Ethernet link. Other local traffic
  on the same port can also appear: correlate the TCP tuple from `tcp_connected`.
- `<attempt>.keylog`: relative symbolic link beside the matching PCAP, indexed
  by the exact attempt ID. It resolves to
  `artifacts/results/<server-run-id>/attempt-0001/tls-secrets.keylog`
  (the server run ID ends in `-aNNNN`): private
  NSS-format TLS 1.3 traffic secrets from the server for new attempts. The
  key log is not copied into the PCAP or printed. It is created with mode 0600
  under a private result directory and remains excluded from Git.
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

The private capture directory and attempt session use mode 0700. The PCAP
remains encrypted until a key log is explicitly loaded into Wireshark. Treat
that key log like a private key: anyone holding it together with the matching
PCAP can read the captured application traffic. Do not commit or publish it.
Existing server stdout and configuration logs are retained independently.

In Wireshark, open the PCAP and set **Preferences → Protocols → TLS →
(Pre)-Master-Secret log filename** to the matching attempt's
`tls-secrets.keylog`. The key log must come from the same connection. A server
certificate's private key cannot recover ephemeral TLS 1.3 traffic secrets.
Older runs without an exported key log cannot be decrypted retrospectively.
The key log also cannot restore packets missing from a PCAP.
Analyze an attempt with:

```bash
./bin/stm32-pcap-analyze "artifacts/pcap/<attempt>.pcap" "artifacts/pcap/<attempt>.keylog"
```

The tool associates the key by ClientHello
random, ignores unrelated probe TCP streams, checks the decrypted TLS exchange
and the pinned server certificate, and correlates the matching host record and
STM32 UART verdict when present. Use `--case`, `--group`, `--scenario`,
`--fixtures`, and `--record` for captures outside the standard run layout.
`--json <path>` saves the secrets-free report. A `PASS` means these checks
matched the recorded laboratory attempt; it does not independently establish
firmware contents or MTC Merkle/cosignature validity. Without a host record,
the outcome is `PARTIAL` even when the wire checks pass. A TLS 1.3
`close_notify` alert (description 0) denotes orderly shutdown; an alert with
a different description is a protocol error and is reported separately.
The report also gives captured packet counts by direction, IP and captured
frame bytes, unique TCP payload bytes after sequence-based retransmission
deduplication, and the DER length of the decrypted certificate chain. The
handshake intervals use host PCAP packet timestamps from ClientHello through
client Finished, with server-flight stages shown individually when observable.
Stages carried in the same packet have a zero packet-time interval, not a
zero cryptographic cost. Missing stages remain unavailable. These intervals
include UART bridge and transport waits and cannot be used as STM32 CPU time
or energy measurements. The JSON report retains integer nanoseconds and
the frame number of each observed milestone.
It separates TCP SYN/SYN-ACK/ACK setup from TLS ClientHello-to-client-Finished
timing and reports decoded TLS handshake-message body sizes. Certificate details
include subject, issuer field, serial, validity, SAN DNS names, signature and
public-key algorithms when the entry is X.509 DER. For X.509, a separate
OpenSSL check tests the leaf's chain/signature against the pinned laboratory CA
without time or hostname validation; the STM32 verdict remains the source for
the actual client policy decision. For MTC, the report shows the configured
credential ID and authority pin beside the STM32-reported credential serial and
signer mask. An X.509 issuer field alone never establishes MTC signer identity.
When the matching host record contains target trace points, inclusive STM32
phase intervals are shown separately for CA/authority loading, certificate
processing, MTC parsing, Merkle/cosignature or landmark proof, and application.
They include transport waits where applicable; nested phases must not be summed.
Native TLS CertificateVerify and Finished checks are confirmed by the existing
client verdict but are not separate target-duration markers. Their individual
CPU or energy costs cannot be inferred from a coalesced server packet, a TLS
message length, or the inclusive certificate-processing interval.
See [Wireshark's TLS key-log instructions](https://wiki.wireshark.org/TLS/)
and [OpenSSL 3.4 `s_server` key-log option](https://docs.openssl.org/3.4/man1/openssl-s_server/).

For example, the 2026-10-21 landmark hybrid PCAP with run suffix `b85506`
has 1386 captured client TLS bytes and 1926 captured server TLS bytes. The
bridge saved 1495 and 1977 bytes respectively: the PCAP lacks the last 109
client bytes and 51 server bytes. Three of the four inspected MTC PCAPs from
that day had this same missing tail; the landmark P-256 PCAP matched both
bridge streams. Those files remain historical evidence, not complete packet
captures. The new runner waits briefly for libpcap to drain before stopping
`tcpdump`, then performs the byte audit; the operator must validate this on a
fresh run.

## Capture prerequisites and failures

The host needs tcpdump and permission to capture loopback (`lo0` on macOS,
`lo` on Linux). The runner never invokes sudo or changes device permissions.
If startup is denied, inspect the tcpdump log and configure capture access
separately. Do not run the entire lab as root as a workaround.

A capture error aborts the attempt before permission where possible; a capture
that exits during an attempt invalidates the host run. Forced termination,
missing final drop summary, nonzero kernel drops, an unavailable `tshark`
audit or a TCP payload mismatch leave `complete=false` in new attempt records.
A zero drop count alone is not proof of end-to-end losslessness.
Existing captures and failed runs are preserved. The four earlier operator MTC
runs exercised orderly capture startup and shutdown; their old `complete=true`
fields did not include a byte-level audit.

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
