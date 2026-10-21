# Prepared standalone MTC network client

This directory preserves the original review package. The client is now installed
in the active firmware project; use `docs/mtc-network-step.md` for current
operator instructions. The historical text below describes the proposal state.

## Current state

This directory contains concrete source files for the next network increment.
**It is not installed in the active project.** The pending adapter contract
(mode 8) and earlier offline tests are unchanged. No compilation, C tests,
Docker, OpenSSL key operation, serial access or board operation was executed
while preparing this package. Public fixture files were generated/copied only;
no private key was read, copied, generated or uploaded.

The active tree already contained CA/cosignature, complete-credential and TLS
adapter increments when this work began. This package builds on those APIs
without duplicating or overwriting them. Existing local CubeIDE settings,
workspace data, source wrappers and pending tests have been preserved.

Before applying this increment, complete the pending target validation described
in `docs/mtc-tls-step.md` and the classical/hybrid regression through the adapter
wrappers. The network candidate is source preparation, not a substitute for that
acceptance. The host flag `--mode8-verified` is an operator declaration, never
proof of target execution or flashed bytes.

## Contents

| Path | Purpose |
| --- | --- |
| `files/firmware/wolfSSL_TLS13/mtc_core/mtc_network_client.c` | One real standalone TLS 1.3 connection over the existing UART transport |
| `files/firmware/wolfSSL_TLS13/mtc_core/mtc_network_native.c` | Read-only inspection of native CertificateVerify, Finished and selected group |
| `files/firmware/wolfSSL_TLS13/mtc_core/mtc_network_fixture.*` | Independently provisioned public CA/root/MCA2 pins and explicit lab policy |
| `files/host/mtc_network_run.py` | Preparation plus opt-in, one-attempt bridge/container orchestration |
| `files/host/mtc_network/` | Public server PEM and hash/date manifest |
| `inputs/` | Frozen public input material for reproduction; no private keys |
| `tools/generate_public_material.py` | Standard-library public-data generator; no verifier/network execution |
| `main-integration.patch` | Review-only main.c delta proposing mode 9, while retaining the selected mode |
| `manifest.json` | Candidate hashes and active input source snapshot |

The copied certificates/MCA2 are small public fixture data. wolfSSL and its
implementation sources are not copied into this candidate.

## Firmware operation

The client accepts either **P-256 only** or **SecP256r1MLKEM768 only**, with
AES-128-GCM/SHA-256 and ECDSA P-256 MTC authentication. The requested group is a
single explicit option; there is no classic fallback counted as hybrid success.
The adapter's existing local Plants-07/TAI-04 profile remains in force; this does
not implement generic TAI-05, retries, PSK/resumption, mutual auth or landmark.

Operation order:

1. Start the existing UART v3 transport and synchronize **current** laboratory
   UTC from the host. The existing clock bootstrap is not replaced.
2. Authenticate the root/CA and pinned two-signer authority policy at that current
   time. Load the conventional pinned representation root into the native
   verification context, retaining `WOLFSSL_VERIFY_PEER` and hostname checks.
3. Configure TLS 1.3, the exact group/key share, cipher and SNI; bind the MTC
   adapter with the authenticated authority, expected DNS name, policy and live
   clock callback. No historical fixture epoch is used in this network client.
4. Call native `wolfSSL_connect()`. After it succeeds, require the MTC offer and
   selection, complete credential verification and signer mask 3, native
   CertificateVerify authentication flags, native finished state, no resumption
   or PSK, and the exact selected group.
5. Send encrypted `PING` plus newline and require exactly `GNIP` plus newline,
   matching the existing patched OpenSSL `s_server -rev` backend. Require TLS
   shutdown completion before allowing the final PASS flag.
6. Snapshot adapter/native evidence, unbind **before** freeing the SSL object,
   free its context, clean up wolfSSL and stop the owned UART transport. A cleanup
   failure prevents PASS. No UART printf is emitted.

The native probe reads the private struct fields from the pinned wolfSSL commit
`af7c4e356a82c6074a4446ff6513596b557ecdc1`. It never writes authentication flags,
peer keys, Finished state or transcript bytes. `wolfSSL_is_init_finished()` is
used because the pinned native code also requires the client's Finished record
to have been flushed. Successful connect plus these observations is planned
runtime evidence; it is not an independently implemented Finished verifier.

The client reuses global `lab_uart` and supports one foreground connection only.
All config/policy/pin inputs must remain immutable, disjoint and alive until
cleanup. The supplied lab policy has an **explicit empty local revocation list**;
it does not assert global revocation assurance. The authority and copied working
state are invalidated on exit. No new wolfSSL feature macros are introduced.

### Deadlines and measurements

Handshake, write, read and shutdown have separate configurable cooperative phase
limits (120 seconds in the fixture wrapper, maximum 300 seconds each). These
limits are checked between native calls, not by preempting cryptographic work.
The host attempt timeout bounds the owned server lifetime independently.

The reused HELLO/TIME bootstrap can still wait indefinitely for the server/host
permission. If the host cancels before time synchronization, the board may remain
at bootstrap until reset. This package does not silently change the validated
UART/bootstrap protocol or claim a hard bound for the entire target run.

No target compute timing, peak-memory, GPIO phase markers, or energy acquisition
is implemented. State numbers are diagnostics, not performance measurements.
The UTC service is the existing unauthenticated laboratory service, not a
production trusted-time solution.

## Public trust and server key

The public snapshot is `browser-server-mtc-example-com-ecdsa-p256-n16-20261016T141813.557652Z-9192643f`.
The certificate is `standalone-0000.der`, server DNS
`server.mtc.example.com`, credential ID `32473.101`,
serial `281474976710656`. The generated PEM has the same DER bytes.
The intersection of root, CA and server validity is **2026-10-16T14:18:14+00:00 through 2026-11-15T14:18:14+00:00**.
The launcher refuses to run outside this window; it does not change dates,
regenerate fixtures, weaken verification or fall back to a historical clock.

The matching laboratory server private key must remain local. The agent has not
located/read/copied it. After installation, the launcher can read it through the
operator's existing OpenSSL executable solely to export/hash its public SPKI.
The private key is not copied into this package, an image or the results. The
container receives a read-only bind mount of the explicitly supplied key file.
The backend requires an unencrypted laboratory key, avoiding interactive password
prompts; the launcher does not install or reconfigure OpenSSL.

Expected public SPKI SHA-256:

```text
a5612de23aa26895a0fdc4216fd9fa8553bdd9258e8df80849462c83f0d43151
```

## Integration preview, not an instruction to replace today's test

`files/` mirrors repository-relative destinations. After mode-8 acceptance, merge
these new files and review `main-integration.patch` against the then-current
main.c, preserving local edits and execution-mode selection. Do not copy a stale
whole main.c over the project or blindly apply if source hashes changed.
Existing `mtc_core` include/source entries cover the new C files. The preview
introduces a mode-9 branch but does **not** set `LAB_RUN_TLS13` to 9.
No changes to the existing Docker image, entrypoint or menu scenarios are required.

For the first future run, select mode 9 manually and retain this call:

```c
(void)mtc_network_fixture_run(&hlpuart1, MTC_NETWORK_P256);
```

For a separate hybrid build/run, explicitly change that argument to
`MTC_NETWORK_HYBRID`. Clean/build Release and flash manually, and stop at the
`__NOP()` immediately after this call. Always hash the ELF actually flashed;
the launcher cannot inspect the compiled group or attest flashed bytes.

### Future host commands, only after integration and prerequisite acceptance

The following paths refer to the **installed** files, not files inside this
candidate directory. They are provided for later operator execution and have
not been run by the agent.

Preparation only (local OpenSSL public-key match and ELF hash; no serial/Docker):

```sh
python3 host/mtc_network_run.py \
  --group P-256 \
  --elf firmware/wolfSSL_TLS13/Release/wolfSSL_TLS13.elf \
  --server-key /path/to/the/matching-laboratory-key.pem
```

One real attempt, after the required target checks pass:

```sh
python3 host/mtc_network_run.py \
  --group P-256 \
  --elf firmware/wolfSSL_TLS13/Release/wolfSSL_TLS13.elf \
  --server-key /path/to/the/matching-laboratory-key.pem \
  --run --mode8-verified
```

Use `--image` to select an existing image if no saved immutable ID is available.
Use `--openssl` to select an existing executable. No dependency install, firmware
build/flash or Docker Desktop startup is performed by this launcher. It shares
the existing menu lock and reuses its board detection, exclusive bridge,
attempt-bound permission and cleanup functions.

At `SERVER READY`, reset the board once, let the new boot run, then press Enter
in the host launcher. Each invocation uses one server connection/attempt. For a
hybrid run, rebuild/flash with the hybrid argument and pass
`--group SecP256r1MLKEM768` to the launcher. A flag only records the operator's
prerequisite assertion; it is not an automated mode-8 test result.

Records live under `artifacts/mtc-network/<run-id>/`, with backend server evidence
under the existing results root. They include immutable image ID, requested
group, ELF identity, public fixture hashes, OpenSSL key-match version, boot and
attempt evidence. Negotiated group, client verdict, target compute time and
energy remain absent/null until independently observed/acquired. Server exit
code 0 means only server execution completed.

## Required client observations

Read at the final mode-9 breakpoint, not during a running handshake:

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

Require `mtc_net_negotiated_group == mtc_net_requested_group` for the exact group
selected in the build. Version must be TLSv1.3, cipher AES-128-GCM/SHA-256.
The displayed curve name is supplementary; numeric group equality is enforced.
`mtc_net_framing_errors` is retained as a transport diagnostic. A zero code before
`done=1`, a previously imported key, a server log or an advertised group is
insufficient evidence of a client PASS.

On failure, preserve `mtc_net_failure_stage`, `mtc_net_result`,
`mtc_net_native_error`, `mtc_net_time_result`, `mtc_net_authority_result`,
`mtc_net_adapter_result` and `mtc_net_cleanup_result` before resetting.
The first nonzero result is retained even if later cleanup also fails.

| Stage | Operation |
| --- | --- |
| 0 | Input/group preflight |
| 1 | UART start |
| 2 | Existing clock bootstrap |
| 3 | wolfSSL initialization |
| 4 | Authority authentication at live time |
| 5 | TLS context, root, SNI/group setup and MTC bind |
| 6 | Native TLS connect |
| 7 | Selection/credential/native authentication/group checks |
| 8 | Encrypted request |
| 9 | Encrypted response |
| 10 | TLS shutdown |
| 11 | Transport/cleanup/final acceptance failure |
| 12 | Successful final state |

Local errors are -15001 argument, -15002 native operation, -15003 deadline,
-15004 UART, -15005 group, -15006 handshake evidence, -15007 application,
-15008 cleanup and -15009 disabled hybrid support. Authority/adapter errors keep
their existing error ranges. A retryable WANT_READ/WANT_WRITE is not treated as
an authentication verdict; the native error field clears on final success.

## Reproduce only public material

The generator and inputs are bundled, so no desktop MTC implementation or private
key is needed to recreate these public bytes. Use a new output directory:

```sh
python3 proposals/mtc-network-client/tools/generate_public_material.py \
  --output artifacts/mtc-network-public-review
```

It creates only the public fixture header/wrapper, server PEM and manifest.
Compare those files with `files/` manually if desired. The generator has been
prepared but not executed as a runtime validation check. Its DER extraction is
fixture tooling, not a second credential verifier or authority policy engine.

See [validation-plan.md](validation-plan.md) for the still-pending runtime matrix.
No automatic commit/push, test scheduling or later background execution is
created by this package.
