# Energy campaign preparation

The functional network profiles are X.509, standalone MTC and landmark MTC,
each with P-256 and SecP256r1MLKEM768. The corresponding numbered menu
scenarios are 1, 6, 7, 8, 9 and 10. Firmware modes are 2, 3, 9, 9, 13 and 13.
Each firmware mode/group change requires its own build and manual flash.

The board is NUCLEO-L4R5ZI-P and the instrument is STLINK-V3PWR. There is no
validated power connection yet. The operator does not want to solder and does
not currently have a multimeter. Leave V3PWR OUT disconnected until the board's
actual supply path and possible ST-LINK/UART backfeed have been checked. JP5
is an MCU-current measurement break, while V3PWR OUT is a supply output; do not
connect OUT between JP5 pins as though it were a series ammeter. Board revision,
actual jumper positions and the resulting measured node voltages must be
recorded before deciding whether a no-solder setup yields MCU-only current.
See [UM2179](https://www.st.com/resource/en/user_manual/dm00368330.pdf) and
[AN5999](https://www.st.com/resource/en/application_note/an5999-how-to-use-stlinkv3pwr-to-monitor-power-consumption-on-stm32-mcus-stmicroelectronics.pdf).

Prepare a private plan without starting serial, Docker, the instrument or the
board:

```sh
python3 host/energy_campaign.py plan --output artifacts/energy/pilot-01 --repetitions 1
```

The command refuses an existing directory. The six entries rotate their
starting order over repetitions. This schedule reduces a fixed order effect;
it is not randomization or a statistical power calculation. A pilot should
first establish an electrical configuration, repeatable boundary, sample rate,
instrument export format and noise floor. Only then choose warmups and measured
repetitions. Keep warmups labelled and excluded from measured summaries.

For a no-debug functional trace, refresh the CubeIDE project so the new
`tls13_lab/lab_trace.c` source enters the generated build, build and flash the
selected Release profile, disable all breakpoints, then run `./bin/stm32-lab`.
The menu still requires a fresh reset after SERVER READY and an Enter key to
authorize that boot's TCP connection. Its attempt JSON contains `client_verdict`
and `target_trace` only when a report has the expected boot, session, firmware
mode, group and X.509 verification case. A missing report stays unevaluated; inspect
`lab_trace_report_result` at the final `__NOP()` only as a troubleshooting
fallback. The ELF hash is operator-selected provenance, not flash readback.

## Measurement points

Use the same logical boundaries for all six successful network profiles. The
firmware now records these events in RAM and sends a framed client report after
the run. They are target timestamps, **not yet boundaries in the V3PWR power
samples**. `test_tls_verification_run()` in mode 2 delegates its valid case to
`lab_tls_run()`; the table refers to that delegated client. Modes 9 and 13 use
the same `network_run()` with different MTC provision data.

| Point | Exact client event | Existing timing phase after the event |
| --- | --- | --- |
| S0 | `uart_tls_time_sync()` succeeded; laboratory time is available | 3 |
| S1 | TLS context, trust material, group/key share and MTC binding (if applicable) are ready; immediately before the first `wolfSSL_connect()` | 6 |
| S2 | `wolfSSL_connect()` returned success; before inspecting negotiated state | 7 |
| S3 | The implemented client-specific post-handshake checks have passed; before the first application `wolfSSL_write()` | 8 |
| S4 | The expected application response has been read and compared; before `wolfSSL_shutdown()` | 10 |
| S5 | TLS objects and transport have been cleaned up and the final client result is set | final `done=1` |

For a failed attempt, preserve the last reached point and the actual error.
Do not assign a later endpoint or a zero-length window. The client reports its
own verdict over UART after cleanup; an older firmware can still be inspected
at the final breakpoint. Neither verdict comes from server completion. These
post-handshake checks differ by client: MTC explicitly checks the native
CertificateVerify/Finished state and negotiated group; the existing classical
X.509 client does not expose an equivalent exact negotiated-group verdict.

| Window | Start → end | Use and interpretation |
| --- | --- | --- |
| **Connection setup, primary** | S0 → S3 | Energy and elapsed time to establish and validate a usable connection, excluding host time synchronization and application data. This includes trust preparation, key-share preparation, UART/server waits and final state checks. |
| Preparation | S0 → S1 | wolfSSL initialization, X.509 CA loading or MTC authority authentication, landmark-store import in mode 13, context/key-share preparation and binding. Report the components separately where possible. |
| TLS handshake | S1 → S2 | Full `wolfSSL_connect()` loop, including physical UART, bridge/server waits and cryptographic work. This is **not** MCU cryptographic energy. |
| Post-handshake checks | S2 → S3 | Local negotiated-state and application eligibility checks. Keep this interval visible so the primary endpoint is a validated connection. |
| Application exchange | S3 → S4 | Write request, read response and compare it. X.509 and MTC use different application messages, so do not call this an authentication comparison. |
| Shutdown and cleanup | S4 → S5 | TLS close, object cleanup and UART stop. Report separately from connection setup. |

The primary result is the raw energy in S0→S3, together with duration,
time-weighted mean current and peak current. With a fixed output-voltage
setting, calculate `E_est = V_out × Σ(I_k × Δt_k)` over the selected samples;
label this a nominal-voltage estimate unless voltage during the interval is
also measured. Reject intervals with missing samples or unresolved stream
gaps rather than interpolating them. Retain the raw waveform and acquisition
metadata. Report successful runs by each of the six profiles, with individual
samples and dispersion. Do not pair a P-256
sample with a hybrid sample from another boot merely because their repetition
numbers match. Failed runs remain in the record but are excluded from the
successful-run distribution.

Measure a separate stable post-run idle window with the same firmware, supply,
debugger state and UART wiring. A baseline-subtracted S0→S3 energy can be
reported as a secondary derived metric, alongside the raw value and the exact
idle window used. Never replace an absent baseline with zero. The debugger
must not halt the MCU during a measured interval.

### Authentication and cryptographic subregions

The existing 12-phase HAL-tick counters provide useful *inclusive elapsed
time*, not energy sample boundaries. Phase 4 is X.509 CA loading in modes 1/2/3;
in MTC it includes authority authentication, and in landmark mode it also
includes MTS1 store import. Phase 5 includes `wolfSSL_UseKeyShare()`. Phase 6
includes credential verification inside the TLS callback and all transport
waits. Therefore phase 4 across different authentication formats is not a
like-for-like verification cost, and phase 6 is not isolated ECDSA/ML-KEM cost.

The client report includes target HAL ticks and 32-bit DWT cycle values for
each recorded event. It also carries the reported core clock, mode, group,
case, result code, MTC credential serial, signer mask, client check flags and
trace overflow flag. The MTC flags include checks of wolfSSL's native
CertificateVerify and Finished states. The bridge matches boot and session
IDs; the menu records a self-reported verdict only when the selected mode,
group and case match.

The report is sent **after** S5, outside the connection interval. Run without
breakpoints for timing/energy work; the `__NOP()` remains a debugger fallback.
DWT instrumentation itself can affect energy; keep identical instrumented
firmware and clock settings across compared profiles and measure its overhead
in a pilot. `target_trace_complete` requires the expected ordered client events
for a successful run; it does not indicate valid power alignment or a complete
acquisition.
DWT can wrap during a long handshake, and ticks include IRQ/transport waits;
neither clock is a power sample clock. Reject ambiguous cycle differences and
trace overflow. Keep the raw UART frames and report, not just derived values.

| Recorded region | Event pair | Scope for the article |
| --- | --- | --- |
| X.509 trust loading | `ca_load_begin/end` | Loading the pinned CA into wolfSSL, **not** server-certificate validation. |
| X.509 server certificate | `cert_begin/end` | Native `ProcessPeerCerts`: chain, validity/name checks and key extraction as implemented by wolfSSL. |
| MTC authority | `authority_begin/end` | Local authority authentication before ClientHello; includes its signature/policy work. |
| Landmark provisioning | `landmark_import_begin/end` | Authenticate/import MTS1 each run; report separately from reusable connection cost. |
| MTC credential syntax/policy | `mtc_parse_begin/end` | DER and credential preparation, identity, time and policy checks. |
| Standalone inclusion | `merkle_begin/end` | Leaf hash and Merkle inclusion evaluation. |
| Standalone cosignatures | `cosign_begin/end` | Subtree proof and signer verification; includes parsing and policy checks, not only ECDSA cycles. |
| Landmark membership | `landmark_proof_begin/end` | Verify the selected retained landmark membership. |
| MTC peer key | `peer_key_begin/end` | Allocate and decode the authenticated server public key. |
| Entire certificate processing | `cert_begin/end` | Encloses the MTC subregions and peer-key import. Do not add it to its nested parts. |

Native TLS 1.3 `CertificateVerify` and Finished processing remain inside
`connect_begin/end`. Their resulting wolfSSL states are checked in the MTC
client, but this firmware does **not** isolate their execution cost. P-256 and ML-KEM key-share
operations are also not separately marked. A paper must not label the full
handshake interval as signature, KEM or certificate energy. These more granular
questions require a separately reviewed wolfSSL instrumentation patch and
physical sample alignment. MTC landmark mode currently imports its store on
every run; a reused-state experiment requires a distinct stateful client.

### Acquisition synchronization gate

ST documents the V3PWR TGI input as a way to **start** acquisition on an
external edge; its use needs a valid T_VCC and GND reference. It does not by
itself establish the exact S3 sample for ending the primary window. Before
calculating any interval energy, validate both edges in the exported sample
timeline, for example through a supported power/trace synchronization method
or an independently recorded marker channel. Choose an unused MCU GPIO only
after checking the board revision, pin routing and impact on UART/debugging.
Do not align samples using menu prompts, host timestamps, manual reset time,
the UART report or HAL/DWT values alone. Check V3PWR acquisition settings,
sample gaps/overflows, trigger latency and effective sample rate in the pilot.
See [AN5999, section 5.1.3](https://www.st.com/resource/en/application_note/an5999-how-to-use-stlinkv3pwr-to-monitor-power-consumption-on-stm32-mcus-and-mpus-stmicroelectronics.pdf)
and [UM3291, trigger commands](https://www.st.com/resource/en/user_manual/um3291-getting-started-with-stlinkv3pwr-firmware-stmicroelectronics.pdf).

After a future manual attempt, copy the raw instrument export into the run
folder, optionally with the corresponding host attempt JSON and exact ELF:

```sh
python3 host/energy_campaign.py preserve \
  --campaign artifacts/energy/pilot-01 \
  --run-id r001-x509-p256 \
  --power-file /absolute/path/to/raw-capture.stpm \
  --host-attempt /absolute/path/to/attempt-host.json \
  --elf /absolute/path/to/flashed-build.elf
```

The tool copies and hashes supplied files; it never opens serial, flashes the
board, imports debugger values, parses the instrument format, derives joules or
sets a client PASS. `firmware_elf` identifies a file and is not proof of the
bytes flashed. No host/server success can replace the final STM32 verdict.
Preserve failed attempts and missing captures explicitly. Do not invent zeros.

Host timestamps, TCP PCAP, UART API events and HAL ticks use different
boundaries and cannot by themselves select exact instrument samples. Record
supply voltage, sample rate, clock,
debugger attachment, board revision, jumper positions, warmup policy, fixture
identities, selected MTC signers, credential sizes and client/host evidence for
each run. Do not publish a comparison until the acquisition path and these
boundaries are verified.
