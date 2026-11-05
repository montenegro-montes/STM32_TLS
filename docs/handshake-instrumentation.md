# STM32 handshake instrumentation

This extends the existing NUCLEO-L4R5ZI-P wolfSSL clients and framed UART
bridge. Host PCAP timestamps observe the TCP side of the bridge; they are
neither MCU CPU times nor energy measurements. MCU elapsed spans include
interrupts and are not exclusive CPU-cycle accounting.

## Conserved and corrected measurements

| Block | Exact boundary and scope |
|---|---|
| Global/campaign preparation | Clock, UART and RNG peripherals initialize at boot; mode 14 holds global wolfSSL initialization. Their startup cost is not independently timed by this extension. READY, commands, GO and warmups remain outside measured connect loops. |
| Connection preparation | New context/session, trust import and ephemeral secrets per attempt; only global initialization and public fixture bytes are reused. No chain/session cache is reused. |
| Context/session | Actual new-context/new-session calls are independently timed. Context configuration excludes trust loading. Session configuration includes hostname/SNI/group setup, nested ephemeral setup and MTC binding when applicable. |
| CA/authority/landmark import | Existing event pairs are retained. MTC authority load includes its existing root/authority verification and signer imports. Landmark import authenticates provisioned state, not an online update. |
| Ephemeral setup | Actual wolfSSL_UseKeyShare call, before CONNECT_BEGIN; nested primitives show which key-generation work occurs there. Later invocations inside connect are also retained. |
| Handshake | Continuous CONNECT_BEGIN before the first wolfSSL_connect loop through CONNECT_END on success/error, including WANT_READ/WANT_WRITE retries and waits. Error exits close the window before freeing resources. |
| UART drain | Separate bounded TC check after successful connect return. HAL_UART_Transmit already blocks through TC; no TX DMA queue is used. This normally tiny interval confirms only MCU transmit completion, not server receipt. RX buffers can still contain data. |
| Credential processing | Existing ProcessPeerCerts/MTC adapter windows remain. They exclude subsequent CertificateVerify/Finished. Allocation, imports, policy and error-alert transmission may be included; this is not signature-only time. |
| Post-connect checks | Requested signature/group, negotiated protocol/cipher, non-reuse and native authentication state checks. New descriptive alias: negotiated_parameters_and_authentication_checks. post_connect_checks is retained for compatibility; do not add aliases. Hostname/certificate validation itself occurs inside authentication. |
| Application | Existing 1000 bytes EACH way are preserved, including LF. Separate send/receive spans retain actual positive plaintext byte counts, also on partial attempts. The fixed expected response is 1000 bytes; no short ACK is silently substituted. application_inclusive remains the parent. |
| Cleanup | TLS shutdown loop and local SSL/CTX/crypto/UART release now have separate event pairs. cleanup_inclusive remains their broader parent, including intervening work. Opened close windows end on error too. |

## Added operation spans and hierarchy

All detailed spans record start/end HAL ticks and DWT cycles in RAM.
No print/export/configuration or extra instrument command is added inside them.
Scopes unwind on return and goto; raw API results are preserved.

| Operation / source hook | Included work and interpretation |
|---|---|
| CertificateVerify / src/tls13.c: DoTls13CertificateVerify | Complete handler AFTER the message body is available: signed-message/transcript preparation, digest, dispatch and native checks/freeing. Receive waiting is excluded. Error paths can send an alert. |
| Signature crypto / ecc.c: wc_ecc_verify_hash, wc_mldsa.c: wc_MlDsaKey_VerifyCtx, wc_slhdsa.c: wc_SlhDsaKey_Verify | Actual verification API calls; keys are imported earlier. ECDSA includes DER-signature decoding, PQ APIs include their internal message preparation/hashes. Raw result and validity out-parameter are distinct. EccVerify dispatch is a separate parent, not another primitive operation. |
| ECDHE / src/internal.c: EccMakeKey, EccSharedSecret | Actual execution wrappers including RNG/dispatch/retry handling. Individual calls, including retries, are retained before or inside connect. |
| ML-KEM / wc_mlkem.c: wc_MlKemKey_MakeKey, wc_MlKemKey_Decapsulate | Client KeyGen and Decaps only; no client Encaps or signing-key provisioning is attributed to the handshake. Classical/PQ components are separate. |
| X.509 per certificate / src/internal.c: ProcessPeerCertParse | Composed parse/verify/date/path/constraints block; position is wire index 0=leaf, 1=nearest intermediate. Parsing and policy remain intertwined. |
| X.509 signature / asn.c: ConfirmSignature | Hash construction, key import and signature verification, with signature OID code and inherited certificate position. Primitive calls are children. No new root self-signature verification is added; trust import has no fabricated wire position. |
| X.509 identity/constraints / CheckHostName, ProcessPeerCertCheckKey, CheckChainCAExtKeyUsage | Only actual calls. Other date/restriction checks remain in the composed per-certificate block; no fictitious exclusive separation is claimed. |
| Finished / DoTls13Finished, SendTls13Finished | Native server verify-data processing/comparison plus related derivation/state work; client build-and-send inclusive. BuildTls13HandshakeHmac separately isolates verify-data computation from record construction/send callbacks. It includes transcript/HMAC preparation, not only a compression primitive. |
| HKDF / Tls13HKDFExpandLabel, Tls13HKDFExpandKeyLabel, Tls13_HKDF_Extract | Each helper invocation and result, including label/preparation/dispatch work. Nested cross-cutting category. |
| Transcript / src/internal.c: HashRaw | Transcript UPDATE calls only. Snapshots/finalization elsewhere are not counted here. |
| Records / EncryptTls13, DecryptTls13 | Actual record crypto processing, including nonce/dispatch work. These spans are nested and not additive with their parents. |
| MTC | Existing parse/policy, Merkle proof, cofirm, landmark proof and peer-key import windows are reused. hash_parts adds actual Merkle hash calls including init/prefix/update/final/free/copy. Authority hash and signature-import/hash/verify scopes distinguish preparation from proof-time use by placement/parents. MTC root/authority checks are preserved, not added to X.509. |

Example hierarchy: handshake > CertificateVerify processing >
ECDSA dispatch > signature API. X.509: credential processing >
per-certificate composed block > ConfirmSignature > signature API.
MTC: existing proof/cofirm windows > authority/signature helpers > primitive.
HKDF, transcript and AEAD may lie within these parents. Never sum children
and parents. Internal PQ hash/compression calls are not individually profiled.

Native verification, hostname/date/path checks, anti-resumption policy and
fresh per-attempt cleanup are retained. No board MTC state updater, persistent
TLS connection, amortized application session or batch microbenchmark is added.
If a short operation needs batching, that is a separate future benchmark,
not an exact decomposition of a live handshake.

## Additional spans for handshake residual B

The firmware now records X25519 key generation in preparation A and the
X25519 shared-secret call in handshake B. ClientHello construction/send,
ProcessReply, ServerHello handling and EncryptedExtensions handling are
inclusive message scopes. The offline analysis subtracts already attributed
child windows before labeling their remaining energy; it does not add parent
and child energy. These scopes expose time spent outside the prior crypto,
certificate, Finished and TLS callback windows.

The UART path also records the blocking HAL transmit call, frame receive loop
and pending-data copy as children of the existing UART/TLS callback scopes.
The receive loop includes polling and waiting; its energy is MCU energy during
that wait, not proof of radio or wire energy. These short nested spans are
exported as individual calls and must not be added to their parent callback.
We avoid per-byte probes to limit timing disturbance and RAM span overflow.

The metric IDs are appended to the existing v1 schema, so older captures are
readable and show these operations as absent. New captures require the updated
`host/client_metrics.py` decoder. A missing span is not zero energy. Incomplete
or overflowed captures cannot support an exclusive B breakdown; a nonzero B
residual remains explicitly unattributed until measured by a bounded span.

## Protocol, results and accounting

The existing v3 DATA framing and v1 client verdict stay unchanged. Type 19
control fragments carry detailed spans AFTER the attempt and BEFORE its
verdict. Boot/session IDs, exact indices/count, bounds, flags and parent IDs
are validated. Missing/duplicate/mixed fragments yield UNAVAILABLE; old
firmware/captures yield NOT_INSTRUMENTED. There is no parallel control channel.

The budget is 1024 spans, approximately 40 KiB static RAM. Overflow explicitly
invalidates detailed timing/totals/energy while leaving the TLS verdict and
coarse trace independent. A full export takes about 3.3 s at 115200 baud plus
framing; the host waits at most eight seconds after server exit and stops
waiting when the report arrives. Export is outside phase windows but inside
whole-acquisition energy. Large PQ configurations still need dynamic-RAM and
record-budget validation on the board.

DWT is free-running; nominal frequency is 80 MHz, actual SystemCoreClock is
reported. Start/end ticks resolve multiple uint32 cycle wraps. Disabled
counters, disagreement above 2 ms or spans above the 300 s bound produce null
duration. Preserve integer cycles/ns; ms is derived. A true zero observation
does not stand for missing data.

Each campaign writes operation-metrics.json/csv: campaign, attempt, iteration,
warmup/measured, scenario, signature, X.509-only D, firmware hash, MCU clock,
operation/id/parent, closest coarse parent, placement before/within/after
connect, algorithm namespace/code, certificate index, calls, API result,
validity, cycles/ns, attributable bytes and raw/adjusted energy with status.
An interrupted application/preparation scope retains time/partial bytes,
null API result and the enclosing attempt error. Algorithm codes are scoped
enums/OID sums, not universally TLS schemes; actual CertificateVerify scheme
comes independently from the PCAP. It is not assumed parsed on handler entry.
The campaign preserves wolfSSL version/pin and hashes of modified library files.

Warmups/errors stay in the output but are excluded from statistics. Statistics
require measured target-PASS accepted handshakes and complete PCAP/bridge byte
audit; offline TLS analysis remains an independent verdict. Only disjoint
invocations of the SAME operation can be summed within ONE connection.
No sums across nested categories, different acquisitions or independent
medians are produced. Missing operations are not zero. ML-KEM is inapplicable
to P-256; X.509 chain-position spans are inapplicable to the MTC credential.

Positive TLS callback returns alone count accepted TLS bytes. Negative WANT
returns do not add bytes. UART frame TX includes session IDs/CRC/escaping and
control separately; RX snapshot counts actual ISR bytes through attempt end.
Failed HAL TX may send a prefix: its physical byte count is null.
Callback duration includes waits and is not physical UART wire duration.
mcu_transport_audit contrasts callbacks with bridge totals; the existing
PCAP audit checks the other TCP segment. A callback return is not peer receipt,
and forwarded RX bytes may remain unread. Crypto block bytes are null unless
attribution is unambiguous.

## Synchronization and energy

Existing PF13/D7 to TGI, common GND and VDDIO to TVCC wiring is unchanged.
The hardware-start campaign origin plus MCU ticks/cycles maps RAM spans into
the SAME current.csv. Existing compatible calibration supplies an empirical
offset/scale only in separate adjusted results. Repeat calibration and check
boundaries after firmware/configuration changes; absolute electrical accuracy
is not established by a fit.

The existing integrator clips linear current sample segments to each window
and multiplies charge by the recorded configured VOUT reference (normally
3.3 V). Simultaneous voltage is not acquired; constant voltage is a documented
approximation requiring a stable supply. Energy is never duration times an
assumed power. Gaps, bad provenance/clocks, missing origin, out-of-capture
windows or windows shorter than two sample intervals yield null and a reason.
At 20 kHz, 50 microseconds/sample, that threshold is merely a minimum admission
criterion, not proof of accuracy for a short phase.

operation-metrics preserves energy_j and separate
energy_adjusted_estimated_j, reusing phase-energy integration without another
acquisition. Old raw phase results stay intact. No residual is called
communication/radio energy; no exclusive residual is computed here.
Failed/incomplete coarse traces conservatively retain null energy even if
some detailed execution times are available. No phase-by-phase GPIO selection
across different connections is introduced. TGI starts acquisition only;
do not assume falling-edge capture/stop or both-edge recording.

## Build, checks and manual procedure

In a checkout lacking the library hooks, apply the saved patch ONCE:

```bash
git -C third_party/wolfssl apply --check ../../patches/wolfssl-detailed-metrics.patch
git -C third_party/wolfssl apply ../../patches/wolfssl-detailed-metrics.patch
```

It is already applied in this working tree. The existing wolfcrypt_port
symlinks/includes compile the patched pinned sources; settings are shared
between library and application. The Docker/OpenSSL base is unchanged.
Rebuild the application image only if not already rebuilt for the 1000-byte
exchange. Use NEW output directories from the repository root:

```bash
python3 host/build_firmware.py --output artifacts/instrumented-on --instrumentation on
python3 host/build_firmware.py --output artifacts/instrumented-off --instrumentation off
cd host
python3 -m unittest test_client_metrics test_application_payload test_phase_energy test_uart_report test_tls_pcap_analyzer test_campaigns test_x509_depths test_signature_setup
cd ..
```

Both builds retain historical coarse trace/GPIO. Off disables the NEW detailed
probes, not all existing timers. Alternatively refresh/build/flash in CubeIDE;
LAB_TLS_METRICS defaults to 1. For overhead comparison change only that define
in an equal clean configuration and flash the corresponding selected ELF.

After manually flashing the on ELF, run consecutive campaigns WITHOUT reset:

```bash
./bin/stm32-measure --elf artifacts/instrumented-on/Release/wolfSSL_TLS13.elf --scenario-choice 1 --signature 'P-256/SHA-256' --x509-depth 3 --warmups 0 --handshakes 2
./bin/stm32-measure --elf artifacts/instrumented-on/Release/wolfSSL_TLS13.elf --scenario-choice 2 --signature 'P-256/SHA-256' --x509-depth 4 --warmups 1 --handshakes 2
```

Then use the existing MTC standalone/landmark menu with matching signatures
and groups. Check KeyGen placement, ECDHE/PQ components (no client Encaps),
CV/Finished results and parent links. Repeat X.509 D=2/3/4 positives and omit
each required intermediate with --x509-omit-intermediate. Require a path error,
not a timeout. D=3 remains default; D-1 certificates must be sent, excluding
root, with root-only client trust. MTC keeps D=null.

Exercise wrong CA/name/expired/future, unreachable server, fragmented reads,
error cleanup and a following successful campaign. Failed slots must remain
errors rather than replacement successes. Check physical marker bounds,
warmups LOW, correct capture origin and no export traffic during the marker.
Compare matched on/off firmware for timing/energy overhead. See
instrumentation-validation.json for checks actually executed.

Board handshakes, largest-signature dynamic RAM, D=3/4 rejection behavior,
GPIO alignment, analog calibration and overhead remain physical validation.
The measured system is the STM32 supplied through VOUT over UART, not a
radio and not the Mac/USB bridge.


## UART failure diagnostics

After rebuilding/flashing the updated firmware, frame type 20 exports a
versioned, boot/session-bound transport snapshot before the existing metrics
and verdict. It records RX fault, ring overflow count, accumulated HAL error
mask, CRC/framing and stale-frame counts, peak/current ring occupancy,
capacity, first fault reason/tick, and physical RX/TX counters. The snapshot
is taken before UART report reinitialization clears the original state.
No diagnostic text or extra frame is sent during the measured TLS operation.

The bridge preserves `client_uart_diagnostics` events; the matching host
attempt JSON adds `uart_diagnostics`, and the menu displays the first cause,
overflow count, HAL mask and peak occupancy. Old firmware has no snapshot.
This diagnoses transport failures; it does not implement flow control.
As an initial mitigation for slow SLH-DSA checks, the RX ring is increased
from 16 KiB to 64 KiB (+48 KiB static RAM). This does not guarantee arbitrary
server-flight sizes or verification delays. Check linker RAM usage and the
reported peak/overflow counters; successful linking alone does not establish
sufficient runtime heap/stack. Timing/energy comparisons must identify this
firmware change, and empirical synchronization compatibility must be checked. Values are not retained across MCU resets: a reset or
fatal fault before report export can still leave diagnostics unavailable.
The first cause codes are 1=RX start, 2=RX abort, 3=ring overflow, 4=RX rearm,
5=HAL UART callback, 6=TX failure; zero means no recorded UART fault.
This extension is prepared but has not been built or hardware-tested here.
