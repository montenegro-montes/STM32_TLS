# STM32 TLS Docker laboratory

Prepared for operator execution. The host coordination corrections described
below have been reviewed in source only; the agent has not executed builds,
containers, installations, tests, or board operations for these corrections.
On 2026-10-21 the operator completed the ten-phase functional matrix,
including all four MTC network profiles. The host records and debugger
observations have distinct evidence boundaries; see the
[functional validation record](../docs/functional-validation.md). No
performance or energy campaign is implied by these tests.

## Architecture

### Signature credential preparation

Credential preparation uses the same `/opt/mtc/openssl.sh` executable, libraries,
configuration and providers as the existing verified `mt-tls-mtc:local` image.
The runner Dockerfile only adds coordination/generation scripts; it does not
download, compile, replace or add another OpenSSL. Requested signatures are
checked before key generation. Unsupported algorithms are reported without
upgrading OpenSSL or substituting a host executable.

From the STM32_TLS root:

```sh
docker build -f docker/Dockerfile -t mt-tls-lab:local .
./bin/stm32-measure --prepare-signatures all
```

The second command checks capabilities inside Docker, reuses valid existing
bundles or generates new credentials there, and automatically installs only
the verified public header in the STM32 project. An earlier different public
header is backed up. No manual copy or Mac OpenSSL is used by this path or by
the advanced server-key checks. The MT encoder sources are mounted read-only;
private bundle output is a writable local bind mount. Containers use the
operator's UID/GID, no network, and no serial/measurement devices. Images,
OpenSSL version and encoder hashes are recorded for provenance. Refresh/build
and flash the firmware manually once after new provisioning.

These Docker credential changes and their prepared tests have not been
executed by the agent. Existing ARM/crypto validation records predate them.

```text
STM32 ↔ ST-LINK VCP ↔ Python bridge on Mac ↔ published TCP port ↔ container
```

Keep the bridge on the Mac. Do not map `/dev/cu.usbmodem103` into Docker.
The server listens inside the container; publish port 4443 on host loopback only.

The base image is `mt-tls-mtc:local`. Its MT source reference is
`e52c8d7a46c3484308205a38f09432cd4d962cf5`, with the declared image chain
`mt-tls-lab:local → mt-tls-mtc:local`. The base Dockerfile declares OpenSSL
3.4.7, liboqs 0.16.0, and oqs-provider 0.12.0-rc2. Record actual image identities:
the tag does not prove which source/version is installed.

| Case / group | Backend | Application | STM32 status |
| --- | --- | --- | --- |
| X.509 / P-256 | Python server (legacy fixtures) or patched OpenSSL (generated fixtures) | 1000 bytes each way | New application payload awaits board validation |
| X.509 / SecP256r1MLKEM768 | Patched OpenSSL `s_server -rev` | 1000 bytes each way | New application payload awaits board validation |
| MTC standalone / either group | Patched OpenSSL with `-mtc_id` and `-rev` | 1000 bytes each way | New application payload awaits board validation |
| MTC landmark / either group | Patched OpenSSL with `-mtc_id` and `-rev` | 1000 bytes each way | New application payload awaits board validation |

Python's linked OpenSSL can differ from the patched executable. The runner
records both versions and the backend. Do not treat measurements across these
backends as a controlled server comparison.

## Interactive host menu

After building the image once (steps 1 and 2), activate the Python environment
containing pyserial and run from the repository root:

```sh
./bin/stm32-lab
```

The menu uses the current local `mt-tls-lab:local` tag by default, so a saved
image ID is not needed. Before opening the serial port, it checks the Docker
daemon and resolves that local image to an immutable ID without pulling or
building. It then checks the public CA, all five X.509
certificate validity windows and hashes, and the matching server key. It reuses
an eligible suite in `artifacts/x509-*/` or creates a new private suite there
with `host/generate_verification_fixtures.py`. Existing suites and the firmware
trust anchor are preserved. The generator requires the local laboratory CA key
in `host/certs/ca-key.pem` and `cryptography` in the active Python environment.
An explicit `--fixtures` path stays fixed and fails if invalid; it is never
replaced automatically. Certificate generation does not edit or flash firmware.

The executable performs these steps in order:

1. Check Docker availability and the selected local image.
2. Select or create a current private X.509 suite.
3. Detect the ST-LINK VCP. If absent, wait up to 60 seconds, then offer another
   wait or exit. If several matching boards exist, ask which port to use.
4. Launch the UART bridge and wait for its READY message before showing the menu.
5. Present five classical X.509 cases, the positive hybrid case, and four MTC
   combinations: standalone 7/8 use network mode 9; landmark 9/10 use mode 13.
6. Show the exact `LAB_RUN_TLS13` and `tls_verify_case` settings for the selected
   case. The assignment inside `main()` overrides the header default; change
   that assignment in the project you actually build.
7. Wait while you build/flash manually, select/hash the ELF, recheck the current
   image tag, check the fixture's temporal condition and matching key presence,
   and ask for repetitions. No environment exports or `source` command are needed.
8. Start the existing Docker server image and return to the menu when it exits.

The menu does not build images/firmware, flash/reset the board, edit client
configuration, start Docker Desktop, or install dependencies. Close separately
launched bridges and serial monitors before using it. To select a port or wait
longer:

```sh
./bin/stm32-lab --port /dev/cu.usbmodem103 --board-wait 120
```

Optional `--image`, `--fixtures`, `--results`, and `--attempt-timeout` arguments
override the default image, select a fixed fixture root, output directory, and
per-attempt limit.
Port 4443 remains fixed to match the bridge/server configuration.

Each menu repetition starts a separate container with one server attempt.
The menu continues reading server events and enforcing the timeout while
waiting for your confirmation; an expired prompt cannot authorize another
repetition. At each `SERVER READY`:

1. RESET the board once and let the new boot RUN. Resuming from the previous
   final breakpoint alone does not restart the test.
2. Press Enter in the menu. If no new boot was observed after this server became
   ready, the menu refuses permission and asks you to reset first.
3. Keep only the final breakpoint after the test. Do not reset again after
   confirmation or pause inside the handshake.

The permission is a locked, atomic JSON record bound to the attempt ID, boot ID,
and host monotonic deadline. It is consumed before a bounded TCP connection
attempt; a failed connection does not reuse it against another server.
Cancellation and timeout revoke it. An unexpected reset invalidates an active
attempt. A missing time ACK also terminates the transport attempt after 30 seconds.
Use `b` at the confirmation prompt to cancel the remaining repetitions.
Host errors, timeouts, transport failures, unexpected resets, and nonzero server
exits also stop the remaining repetitions. Start a new run explicitly after
reviewing the failure; a late Enter cannot carry into an automatic retry.

The bridge requests exclusive serial access and the menu checks bridge/port
availability before each attempt. Close existing serial clients first: an
already open monitor may still own or interfere with the device. Use `r` to
reconnect if the board is unplugged or its VCP name changes.

This coordination change is host-only: restart the menu to load it; no Docker
image rebuild or firmware modification is required. A separately launched bridge
without `--session-gate` retains its previous automatic connection behavior.
The agent has not exercised this correction against Docker or the board;
the operator has reported the functional scenarios working.

Bridge logs and selection records are saved under `artifacts/menu/<session>/`.
New X.509 and MTC PCAPs are written to `artifacts/pcap/`; older captures are
indexed there by symbolic links without moving the original evidence.
Each `*-host.json` records the host outcome, selected boot, server exit code,
and correlated bridge events. `BRIDGE_EVENT` JSON lines include UTC and host
monotonic timestamps; they are not target timing or energy measurements.
The menu writes `artifacts/results/<run-id>/menu-summary.json`; each server's
evidence is under the sibling `<run-id>-aNNNN/` directory. A custom `--results`
changes this results root. `q` and Ctrl-C stop
the menu-owned bridge and any running menu-owned server. Other containers and
bridges are not stopped. STM32 verdicts must still be read from the firmware;
server exit status, port detection, and operator-supplied ELF identity are not
proof of a client PASS or of the bytes flashed.

Rebuild the STM32 Docker image after changing `docker/entrypoint.py` or
`host/tls_verification_server.py`. New server attempts write a private
`attempt-0001/tls-secrets.keylog` beneath their server-results directory.
Load that exact file in Wireshark's TLS key-log preference to decrypt a matching
PCAP. Keep it private and out of Git. The host now needs `tshark` to verify
that the PCAP TCP payload matches both TLS byte streams recorded by the bridge;
missing bytes mark the capture incomplete. See
[communication evidence](../docs/communication-evidence.md) for the audit and
the limits of older captures.

The menu separates client edits, build/flash instructions, run setup, and
execution into numbered sections. Debugger values are shown after the server
finishes as expected results, not assignments to add to the client. Bridge
messages are always saved to disk and do not interrupt prompts; select `b` to
view recent messages. Server output is summarized by default, with full output
saved in the session's `*-console.log`. Use `--verbose` for the full live server
output. No image rebuild is needed for changes to this host-side menu.

The operator has reported the menu/bridge functional scenarios working. Energy
acquisition is not implemented; the menu has an information option describing
its prerequisites. Debugger-driven startup is for functional checks and needs
separate treatment before energy campaigns.

## Next MTC increment: offline Merkle test

The shared Merkle primitive has a board-only test in firmware mode 4. Show its
procedure without serial access or Docker:

```sh
./bin/stm32-lab --mtc-merkle-help
```

The menu's `m` option also shows the procedure and stops its bridge. Build/flash
the repository project manually and inspect its final `mtc_selftest_*` values.
No Docker image rebuild is needed for this increment. Full instructions and
limits are in [the MTC Merkle procedure](../docs/mtc-merkle-step.md). The new
primitive was subsequently confirmed by the operator with all 535 checks passing;
the agent has not built or run it.

## MTC proof/entry codec: offline mode 5

The next increment also requires no Docker or host transport. Display its
procedure with `./bin/stm32-lab --mtc-codec-help` or menu option `p`.
Build/flash mode 5 manually, break after `test_mtc_codec_run()`, and read
`mtc_codec_*` plus the automatically rerun `mtc_selftest_*` regression.
See [the codec procedure](../docs/mtc-codec-step.md). This increment remains
confirmed by the operator with 1,158 codec checks passing. Standalone network
scenarios now use mode 9 and await real-handshake validation.

## MTC authority/cosignatures: offline mode 6

Mode 6 adds direct-root CA authentication and the pinned CA-plus-additional-
signer policy. It uses a fixed fixture clock with explicit date-rejection
controls and changes no global clock. It requires no Docker or bridge.
Show instructions with `./bin/stm32-lab --mtc-auth-help` or menu option `a`.
See [the CA/cosignature procedure](../docs/mtc-auth-step.md). This new mode is
confirmed by the operator with all 109 controls passing; TLS remains future work.

## Complete standalone credential: offline mode 7

Mode 7 binds the full server credential to the expected DNS name and explicit
local policy. It requires no Docker or bridge. Display instructions with
`./bin/stm32-lab --mtc-credential-help` or menu tool `c`; build/flash manually
and break after `test_mtc_credential_run()`. See
[the complete-credential procedure](../docs/mtc-credential-step.md).
The operator confirmed 1,593 checks with zero failures in this mode. Menu
scenario 7 uses network firmware mode 9; it is distinct from offline mode 7.

## TLS adapter: offline mode 8

The approved adapter is applied, with 19 local contract cases / 316 assertions
confirmed by the operator on the target (zero failures). No Docker, bridge or server is needed. Refresh,
select firmware mode 8, clean/build Release, flash and break after
`test_mtc_tls_run()`. Instructions: `./bin/stm32-lab --mtc-tls-help` or menu tool `t`.
See [the adapter procedure](../docs/mtc-tls-step.md). This local test does not
establish CertificateVerify, Finished or a real MTC TLS handshake result.
Standalone menu scenarios 7/8 use mode 9; landmark scenarios 9/10 use mode 13.
All four combinations passed the operator's functional target checks.

## Validate the host corrections manually

Restart the menu to load the updated files; no Docker image rebuild is needed:

```sh
./bin/stm32-lab
```

- Run classical valid, untrusted CA, and wrong hostname separately. Match the
  selected client case and read the exact expected values printed by the menu
  at the final breakpoint after `test_tls_verification_run()` in `main.c`.
  Negative tests pass when the expected certificate rejection is observed;
  `tls_verify_handshake_ok=0` is then expected.
- Request two repetitions. Each must require its own reset after `SERVER READY`;
  pressing Enter without a new boot must keep TCP blocked.
- For a timeout check, start with `./bin/stm32-lab --attempt-timeout 30`, select
  one repetition, and leave its confirmation unanswered. It must expire without
  opening TCP. Return to the menu and start a new attempt explicitly.
- Check `b` cancellation and Ctrl-C. Inspect the saved host outcome and confirm
  the menu-owned server and bridge stop as appropriate. Other processes must
  remain untouched.
- With a separate serial monitor already open, verify that bridge startup
  reports the conflict or fails to become ready; close it before normal tests.
  Serial exclusivity depends on the platform and existing open handles.

These are operator checks to perform, not recorded test results. The menu does
not collect firmware verdicts automatically or acquire energy samples.

## 1. Prepare the base image

If the image already exists, review its provenance. Otherwise, explicitly build
the existing base images from the separate MT repository:

```sh
cd /path/to/MT
docker build -f docker/base/Dockerfile -t mt-tls-lab:local .
docker build -f docker/base/Dockerfile.mtc -t mt-tls-mtc:local .
```

These commands execute the steps declared by the existing MT Dockerfiles.
The agent has not run these commands.

## 2. Build this image

Run from STM32_TLS. Prefer a reviewed, committed source revision; Git diffs do
not capture untracked file contents. Use a unique image tag for each revision.

```sh
mkdir -p artifacts/image
export IMAGE=stm32-tls-lab:step1
export BASE_IMAGE=mt-tls-mtc:local

docker image inspect "$BASE_IMAGE" > artifacts/image/base-image.json
git rev-parse HEAD > artifacts/image/source-commit.txt
git status --porcelain=v1 > artifacts/image/source-status.txt
git diff --binary HEAD > artifacts/image/source-changes.patch

docker build \
  -f docker/Dockerfile \
  --build-arg BASE_IMAGE="$BASE_IMAGE" \
  --build-arg SOURCE_COMMIT="$(git rev-parse HEAD)" \
  --build-arg SOURCE_STATE="$(git status --porcelain=v1 | wc -l | tr -d ' ') changed entries" \
  --iidfile artifacts/image/image-id.txt \
  -t "$IMAGE" .

docker image inspect "$IMAGE" > artifacts/image/stm32-image.json
export IMAGE_ID="$(cat artifacts/image/image-id.txt)"
```

Keep this metadata with the results. The build context explicitly allows only
the Dockerfile, runner, and verification server; no keys, certificates,
virtual environments, or firmware binaries are sent to the builder.

Before connecting the board, check the runner interface and OpenSSL version:

```sh
docker run --rm "$IMAGE_ID" --help
docker run --rm --entrypoint /opt/mtc/openssl.sh "$IMAGE_ID" version -a
```

OpenSSL 3.4.7 does not support `list -tls-groups`. Instead, check whether it
accepts the exact hybrid group configuration by starting an isolated server:

```sh
docker run --rm --init \
  --name stm32-group-check \
  --entrypoint /opt/mtc/openssl.sh \
  "$IMAGE_ID" \
  s_server \
  -accept 127.0.0.1:4443 \
  -tls1_3 \
  -groups SecP256r1MLKEM768 \
  -ciphersuites TLS_AES_128_GCM_SHA256 \
  -nocert
```

This check requires no board or certificates and publishes no host port.
If it reaches `ACCEPT`, OpenSSL accepts the configuration. The message
`Using default temp DH parameters` does not identify a negotiated group.
An invalid-group or `SSL_CONF_cmd` error must be investigated; do not substitute
a classical group and label it a hybrid success.

The server remains waiting. Stop it from another Mac terminal:

```sh
docker stop stm32-group-check
```

Reaching `ACCEPT` completes only this configuration check. It does not validate
a TLS handshake or prove hybrid negotiation with the STM32. The `-nocert` option
is exclusively for this check and must not be used for functional authentication
tests. Continue with step 3 after stopping the check container.

## 3. Fixtures and firmware identity

Restore the matching laboratory key locally as
`host/verification_certs/server-key.pem`, which is ignored by Git. Public
fixtures are already versioned. Do not exchange keys between fixture sets or
regenerate the existing fixtures to make a test pass. A CA private key is not
needed to run the servers.

From the repository root, prepare and load these variables automatically:

```sh
python3 host/prepare_run.py && source artifacts/run-env.sh
```

The helper sets the fixture/results paths, creates the results directory,
calculates the ELF SHA-256, and loads the saved Docker image ID when available.
It searches both Release and Debug in this repository and the original sibling
`wolfSSL_TLS13` project, with no configuration preference. Automatic selection
requires exactly one candidate in the standalone helper. The interactive menu
lists all candidates and defaults to Release when exactly one Release ELF exists;
press Enter to accept it or select another build. If several Release builds
exist, choose explicitly. The helper stops if ambiguous or absent. Supply a path:

```sh
python3 host/prepare_run.py --elf /path/to/the/ELF/you/flashed.elf && source artifacts/run-env.sh
```

`source` loads the generated variables into the current terminal. The generated
files are local under `artifacts/`, excluded from Git. This helper does not
build, flash, access Docker, or talk to the board. A detected ELF is not proof
that it was flashed: check the printed path, especially when using the original
sibling project. Re-run the helper after every firmware rebuild/flash or mode
change. It cannot infer the selected firmware mode from the filename.

Review `host/verification_certs/manifest.json` before testing. The original
`future` certificate becomes valid on 2026-10-20 at 20:56:18 UTC. The positive
fixture expires on 2026-10-21 at 20:56:18 UTC. The bridge uses the Mac's real
time. A fixture label is not proof of its current condition. The runner checks
the selected certificate hash but does not authenticate the manifest or provide
a controlled laboratory clock.

## 4. Bridge on the Mac

Use a separate terminal with the bridge's Python environment active:

```sh
python3 host/uart_tcp_bridge.py \
  --port /dev/cu.usbmodem103 \
  --host 127.0.0.1 \
  --tcp-port 4443
```

Confirm the actual VCP name. Start the server, wait for its listening message,
and then reset the board. Keep the bridge running between attempts. This
increment does not flash or reset the STM32.

## 5. Classical X.509 cases

Select `LAB_RUN_TLS13=2` and the matching verification case. The valid case can
also use `LAB_RUN_TLS13=1`. Rebuild/flash yourself when changing the selection
and update `FIRMWARE_ID`.

| Scenario | Firmware selection | Required client result |
| --- | --- | --- |
| `valid` | `TLS_VERIFY_VALID` | Verified TLS, expected response, orderly shutdown |
| `wrong-ca` | `TLS_VERIFY_WRONG_CA` | Untrusted CA rejection |
| `wrong-name` | `TLS_VERIFY_WRONG_NAME` | Hostname mismatch rejection |
| `expired` | `TLS_VERIFY_EXPIRED` | Expired certificate rejection |
| `future` | `TLS_VERIFY_FUTURE` | Not-yet-valid certificate rejection |

Choose one scenario at a time:

```sh
export SCENARIO=valid
export RUN_ID="x509-p256-${SCENARIO}-$(date -u +%Y%m%dT%H%M%SZ)"

docker run --rm --init \
  --name stm32-tls-server \
  -p 127.0.0.1:4443:4443 \
  -e LAB_IMAGE_ID="$IMAGE_ID" \
  -v "$STM32_FIXTURES:/fixtures:ro" \
  -v "$STM32_RESULTS:/results" \
  "$IMAGE_ID" \
  --case x509 --group P-256 --scenario "$SCENARIO" \
  --run-id "$RUN_ID" --firmware-id "$FIRMWARE_ID" \
  --repetitions 1 --attempt-timeout 300
```

For each negative case, change `SCENARIO`, select its matching firmware case,
and create a new `RUN_ID` before repeating. Read and preserve the STM32's
`tls_verify_*` values. A timeout, UART failure, server alert, or wrong rejection
reason is not a negative-test PASS.

One TCP connection consumes an attempt, including failed handshakes. Do not
probe this port with health checks or unrelated clients during the runs.

## 6. Hybrid X.509 positive case

Select `LAB_RUN_TLS13=3`, flash that build, and update `FIRMWARE_ID`.

```sh
export RUN_ID="x509-hybrid-valid-$(date -u +%Y%m%dT%H%M%SZ)"

docker run --rm --init \
  --name stm32-tls-server \
  -p 127.0.0.1:4443:4443 \
  -e LAB_IMAGE_ID="$IMAGE_ID" \
  -v "$STM32_FIXTURES:/fixtures:ro" \
  -v "$STM32_RESULTS:/results" \
  "$IMAGE_ID" \
  --case x509 --group SecP256r1MLKEM768 --scenario valid \
  --run-id "$RUN_ID" --firmware-id "$FIRMWARE_ID" \
  --repetitions 1 --attempt-timeout 300
```

Require `tls_hybrid_group_ok=1`, `tls_hybrid_application_ok=1`, and
`tls_hybrid_passed=1`, with actual group `SecP256r1MLKEM768`. This firmware
is a positive hybrid test; it does not implement the full classical negative
suite yet.

## 7. Repetitions and evidence

In the interactive menu, enter the repetition count when prompted. Each
repetition launches its own container with `--repetitions 1`, its own attempt ID,
and a fresh reset/permission sequence. Host failures and timeouts are recorded and stop the remaining repetitions;
`b` at confirmation or Ctrl-C also cancels them.

For the manual Docker commands, `--repetitions N` repeats within the runner.
The standalone bridge has no interactive permission control. Wait for each
server's listening message and reset the board for every attempt; a stale boot
can otherwise consume the server connection. Prefer the menu for coordinated
functional tests. Both workflows include waiting in their timeout. A nonzero
server status indicates execution errors/timeouts; a zero status still does
not establish a client PASS.

The runner refuses to overwrite an existing run directory:

```text
artifacts/results/<run-id>/
  configuration.json
  openssl-version.txt
  attempt-0001/
    server.log
    server.jsonl       # Classical Python backend only
    execution.json
  summary.json
```

Records include UTC timestamps, configuration, script hashes, supplied image
and firmware identities, server backend/version, timeouts, and exit codes.
Actual group, client verdict, STM32 compute time, and energy remain `null`
until separate client/acquisition evidence is available. UTC timestamps are
correlation metadata, not STM32 compute measurements.

## 8. Future MTC server arguments

These branches configure the existing MT server; they do not implement MTC in
the STM32. Use them only after the client, its authenticated trust configuration,
and matching fixtures exist. Reuse the Docker invocation with these argument
fragments, replacing paths/IDs with values from the actual authenticated fixture:

```sh
--case mtc-standalone --group P-256 --scenario valid \
--mtc-cert mtc/standalone.pem --mtc-key mtc/server-key.pem \
--mtc-id 32473.101 \
--run-id "$RUN_ID" --firmware-id "$FIRMWARE_ID" --repetitions 1
```

```sh
--case mtc-landmark --group P-256 --scenario valid \
--mtc-cert mtc/landmark.pem --mtc-key mtc/server-key.pem \
--mtc-id 32473.101.1.1.1 \
--run-id "$RUN_ID" --firmware-id "$FIRMWARE_ID" --repetitions 1
```

These are not standalone shell commands. Example IDs assume CA `32473.101`,
log 1, landmark 1. The server selects an individual landmark ID; the future
client must separately advertise/validate its requested group. Choosing
`SecP256r1MLKEM768` changes key exchange independently of authentication.
The runner rejects MTC negative scenarios until dedicated fixtures and
specific client rejection checks are implemented.

## 9. Future energy campaigns

The target matrix is X.509, MTC standalone, and MTC landmark, each with P-256
and SecP256r1MLKEM768. Record credential signature profiles separately from key
exchange, plus chain/proof sizes, signer identities/count, landmark state,
clocks, firmware, and warmup policy.

This runner acquires no energy data. Before campaigns, add client phase markers,
the observed group/authentication mode, errors, and a sample ID correlated with
external acquisition. Synchronize the instrument with GPIO markers. Control
the effect of manual reset and debugger attachment before measuring power.

Separate whole-handshake energy over UART, cryptographic regions, credential
validation, transport/server waits, and initial trust preparation. For landmark,
measure state authentication separately from connections reusing that state.
Distinguish target-only power from ST-LINK/debugger consumption. Preserve
individual samples, failures, and missing acquisitions. Do not substitute zero
for missing data or infer STM32 compute/energy from container or bridge timings.

## Standalone MTC network: mode 9

Follow [the installed network procedure](../docs/mtc-network-step.md).
Menu scenario 7 selects P-256; scenario 8 requires a separately built hybrid
firmware. Both share the existing bridge, reset permission and single-attempt
container runner. Firmware/host additions do not require an image rebuild when
the saved image already contains the patched MTC OpenSSL backend.
The matching private laboratory key is supplied locally and mounted read-only;
it is never copied into the project or image. Both mode-9 groups passed the
operator's target checks.

## Landmark foundation: offline mode 10

A bounded pinned MTS1 store, exact landmark-ID encoding and entry membership
checks are prepared. See [the offline procedure](../docs/mtc-landmark-step.md).
Use `./bin/stm32-lab --mtc-landmark-help` or menu tool `l`. The operator
confirmed 440 checks and earlier regressions. Mode 10 alone does not establish
landmark TLS or generate timing/energy results.

## Complete landmark credential: offline mode 11

The full restricted landmark credential verifier and its 1308 checks are
installed. It shares identity/date/purpose/revocation/key checks with standalone,
then requires exact individual selection and pinned-root membership. See
[the mode-11 procedure](../docs/mtc-landmark-credential-step.md). The operator
confirmed 1308 checks and the earlier regressions. Mode 11 alone does not
validate landmark TLS or produce time/energy measurements.


## STM32 landmark TLS: mode 13

The existing MTC-capable image can serve `mtc-landmark` for the new firmware
mode 13. The host launcher selects the profile with `--profile landmark`;
see [the project procedure](../docs/mtc-landmark-tls-step.md). Both P-256 and hybrid mode-13 profiles passed the operator's board checks.
See [the validation record](../docs/functional-validation.md) for evidence limits.
